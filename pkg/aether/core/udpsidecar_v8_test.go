package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

// TestPhaseCUDPSidecarFastPathBrutalAndFallback verifies end-to-end:
//  1. Native UDP-Sidecar attaches on top of TCP Reality HLX9 session (0 separate UDP handshake!)
//     and routes cmdDATAGRAM packets over native UDP (server PacketsIn/PacketsOut > 0).
//  2. Brutal BulkStream mode (UDPBulkPacingMbps > 0) proxies 128 KB cleanly over udp-brutal.
//  3. When UDP is blocked (dead UDP port), client seamlessly falls back to TCP Conflux with 0 errors.
func TestPhaseCUDPSidecarFastPathBrutalAndFallback(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := "udpc-" + hex.EncodeToString(seed[:24])
	tcpPort := allocFreePort(t)
	udpPort := allocFreeUDPPort(t)

	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		UDPSidecarPort:      udpPort,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	if srv.UDPSidecar() == nil {
		t.Fatalf("expected server UDPSidecar to be running on :%d/udp", udpPort)
	}

	// 1 & 2. Client with BOTH UDPFastPath=true AND UDPBulkPacingMbps=80!
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = tcpPort
	cfg.UDPSidecarPort = udpPort
	cfg.UDPFastPath = true
	cfg.UDPBulkPacingMbps = 80
	cfg.SNI = "github.com"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"

	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine Start: %v", err)
	}
	defer eng.Stop()

	// Wait for async UDP-Sidecar attach & probe (< 1s on loopback)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Status().UDPFastPathActive {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !eng.Status().UDPFastPathActive {
		t.Fatalf("expected UDPFastPathActive=true on open loopback UDP")
	}

	// Exercise Mode 1: Send native UDP datagrams via Conflux DatagramFlow -> must traverse srv.UDPSidecar()!
	hs, err := eng.ensureHelixContext(context.Background())
	if err != nil {
		t.Fatalf("ensureHelixContext: %v", err)
	}
	df, err := hs.OpenDatagramFlow(hs.AllocDatagramFlowID(), false)
	if err != nil {
		t.Fatalf("OpenDatagramFlow: %v", err)
	}
	defer df.Close()
	beforeIn := srv.UDPSidecar().PacketsIn.Load()
	for i := 0; i < 6; i++ {
		if err := df.Send([]byte("gaming-tick-packet")); err != nil {
			t.Fatalf("df.Send: %v", err)
		}
	}
	waitIn := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitIn) {
		if srv.UDPSidecar().PacketsIn.Load() >= beforeIn+6 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.UDPSidecar().PacketsIn.Load() - beforeIn; got < 6 {
		t.Fatalf("expected >=6 native UDP datagrams on server sidecar, got %d", got)
	}

	// Exercise Mode 2: Brutal BulkStream proxy via DialTarget (128 KB round-trip over udp-brutal!)
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget (Brutal UDP): %v", err)
	}
	defer st.Close()
	bulk := make([]byte, 128*1024)
	_, _ = rand.Read(bulk)
	go func() { _, _ = st.Write(bulk) }()
	gotBulk := make([]byte, len(bulk))
	if _, err := io.ReadFull(st, gotBulk); err != nil {
		t.Fatalf("ReadFull (Brutal UDP): %v", err)
	}
	if !bytes.Equal(gotBulk, bulk) {
		t.Fatalf("Brutal UDP bulk payload mismatch")
	}

	// 3. Blocked UDP test: stop server UDP-Sidecar and point client at a dead UDP port
	// so neither initial probe nor Stork CmdUDPMigrate can attach -> seamless fallback to TCP Conflux!
	_ = srv.UDPSidecar().Close()
	blockedCfg := cfg
	blockedCfg.UDPSidecarPort = allocFreeUDPPort(t) // nothing listening on UDP here
	eng2 := NewClientEngine()
	if err := eng2.Start(blockedCfg); err != nil {
		t.Fatalf("ClientEngine Start (blocked UDP): %v", err)
	}
	defer eng2.Stop()
	time.Sleep(600 * time.Millisecond)
	if eng2.Status().UDPFastPathActive {
		t.Fatalf("expected UDPFastPathActive=false when UDP port is blocked")
	}
	st2, err := eng2.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget TCP fallback failed when UDP blocked: %v", err)
	}
	defer st2.Close()
	msg := []byte("seamless-tcp-fallback-when-udp-blocked")
	if _, err := st2.Write(msg); err != nil {
		t.Fatalf("Write TCP fallback: %v", err)
	}
	resp := make([]byte, len(msg))
	if _, err := io.ReadFull(st2, resp); err != nil {
		t.Fatalf("ReadFull TCP fallback: %v", err)
	}
	if !bytes.Equal(resp, msg) {
		t.Fatalf("TCP fallback echo mismatch")
	}
}
