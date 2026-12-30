package core

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/telemetry"
)

func readTelemetryJSONL(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	var out []string
	for _, de := range entries {
		if de.IsDir() || !strings.HasPrefix(de.Name(), prefix) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("open %s: %v", de.Name(), err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				out = append(out, s)
			}
		}
		_ = f.Close()
	}
	return out
}

func r0FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestR0FieldTelemetryServerAndClientE2E(t *testing.T) {
	srvTelDir := t.TempDir()
	cliTelDir := t.TempDir()

	// Local loopback donor for deterministic zero-internet fallback + parity testing
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	defer donorLn.Close()
	go func() {
		for {
			c, aerr := donorLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, io.LimitReader(conn, 4096))
			}(c)
		}
	}()

	// Local upstream echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var pskRaw [24]byte
	_, _ = rand.Read(pskRaw[:])
	psk := hex.EncodeToString(pskRaw[:])

	var seed [32]byte
	_, _ = rand.Read(seed[:])

	tcpPort := r0FreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorLn.Addr().String(),
		StealthProfile:      StealthBalanced,
		AllowPrivateForTest: true,
		TelemetryDir:        srvTelDir,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	eng := NewClientEngine()
	eng.DisableBenignSampler(true)
	if err := eng.SetTelemetryDir(cliTelDir, "pc", false, false); err != nil {
		_ = srv.Close()
		t.Fatalf("SetTelemetryDir: %v", err)
	}
	eng.SetNetworkType("wifi", "test_init")

	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.Carrier = CarrierHelix
	cfg.TCPPort = tcpPort
	cfg.SNI = "github.com"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.SocksAddr = fmt.Sprintf("127.0.0.1:%d", r0FreePort(t))
	cfg.HTTPAddr = fmt.Sprintf("127.0.0.1:%d", r0FreePort(t))
	cfg.UDPRelay = false
	cfg.SplitTunnel = false

	if err := eng.Start(cfg); err != nil {
		eng.CloseTelemetry()
		_ = srv.Close()
		t.Fatalf("eng.Start: %v", err)
	}

	// 1. Send authenticated traffic through Helix tunnel
	st, err := eng.DialTarget(echoLn.Addr().String())
	if err != nil {
		eng.Stop()
		eng.CloseTelemetry()
		_ = srv.Close()
		t.Fatalf("DialTarget: %v", err)
	}
	payload := []byte("hello-r0-field-telemetry-v822")
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("stream read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
	_ = st.Close()

	// 2. Fire an unauthenticated TLS probe at the server to verify VPS probe fallback capture
	probeConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), 2*time.Second)
	if err == nil {
		tProbe := tls.Client(probeConn, &tls.Config{
			ServerName:         "github.com",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		_ = tProbe.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_ = tProbe.Handshake()
		_ = tProbe.Close()
	}

	// 3. Simulate Wi-Fi -> Cellular transition event
	eng.SetNetworkType("cellular", "test_handover")
	eng.TriggerNetworkHandover()

	// Check Status().Telemetry is populated
	engSt := eng.Status()
	if engSt.Telemetry == nil || !engSt.Telemetry.Enabled || engSt.Telemetry.NetType != "cellular" {
		t.Fatalf("unexpected EngineStatus.Telemetry: %+v", engSt.Telemetry)
	}

	// Tear down cleanly so all open TapConns flush to disk before srv.Close() closes srv.Telemetry.
	eng.Stop()
	eng.CloseTelemetry()
	time.Sleep(200 * time.Millisecond)
	_ = srv.Close()

	cliTraces := readTelemetryJSONL(t, cliTelDir, "traces_")
	if len(cliTraces) < 1 {
		t.Fatalf("expected >=1 client helix trace, got 0")
	}
	foundCliHelix := false
	for _, line := range cliTraces {
		if strings.Contains(line, psk) {
			t.Fatalf("SECRET LEAK: PSK appeared in client trace!")
		}
		var fr telemetry.FlowRecord
		if err := json.Unmarshal([]byte(line), &fr); err != nil {
			t.Fatalf("unmarshal client trace: %v", err)
		}
		if fr.Meta.Label == "helix_client" && fr.Meta.HostRole == "pc" && len(fr.TLSRecords) >= 4 {
			foundCliHelix = true
		}
	}
	if !foundCliHelix {
		t.Fatalf("client helix trace missing expected records: %v", cliTraces)
	}

	srvTraces := readTelemetryJSONL(t, srvTelDir, "traces_")
	foundSrvHelix := false
	foundSrvProbe := false
	for _, line := range srvTraces {
		if strings.Contains(line, psk) || strings.Contains(line, "127.0.0.1") {
			t.Fatalf("PRIVACY/SECRET LEAK in server trace: %s", line)
		}
		var fr telemetry.FlowRecord
		if err := json.Unmarshal([]byte(line), &fr); err != nil {
			t.Fatalf("unmarshal server trace: %v", err)
		}
		if fr.Meta.Label == "helix_vps_direct" && len(fr.Meta.PeerHash) == 16 && len(fr.TLSRecords) >= 4 {
			foundSrvHelix = true
		}
		if fr.Meta.Label == "vps_probe_fallback" && len(fr.Meta.PeerHash) == 16 {
			foundSrvProbe = true
		}
	}
	if !foundSrvHelix {
		t.Fatalf("server missing helix_vps_direct trace (total=%d)", len(srvTraces))
	}
	if !foundSrvProbe {
		t.Fatalf("server missing vps_probe_fallback trace (total=%d)", len(srvTraces))
	}

	srvEvents := readTelemetryJSONL(t, srvTelDir, "dpi_events_")
	cliEvents := readTelemetryJSONL(t, cliTelDir, "dpi_events_")
	if len(srvEvents) < 2 || len(cliEvents) < 2 {
		t.Fatalf("expected dpi events on both sides: srv=%d cli=%d", len(srvEvents), len(cliEvents))
	}
}
