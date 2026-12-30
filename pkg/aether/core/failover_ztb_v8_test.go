package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/ztb"
)

func allocFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func allocFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreeUDPPort: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startLocalEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startLocalDummyDonor(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("DONOR-OK"))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestPhaseBFailoverManagerTieringAndHysteresis(t *testing.T) {
	cfg := Config{
		ServerHost: "1.1.1.1",
		PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef",
		Endpoints: []EndpointConfig{
			{Name: "ru-bridge", Tier: TierBridge, ServerHost: "10.0.0.3", TCPPort: 443, ExitStaticPub: "EXIT1"},
			{Name: "cf-cdn", Tier: TierCDN, ServerHost: "10.0.0.2", TCPPort: 443},
			{Name: "eu-slow", Tier: TierDirect, Priority: 2, ServerHost: "10.0.0.11", TCPPort: 443, ServerStaticPub: "EXIT1"},
			{Name: "eu-fast", Tier: TierDirect, Priority: 1, ServerHost: "10.0.0.10", TCPPort: 443, ServerStaticPub: "EXIT1"},
		},
	}
	fm := NewFailoverManager(cfg)
	if fm.Count() != 4 {
		t.Fatalf("expected 4 endpoints, got %d", fm.Count())
	}
	// Verify tier ordering: Stage 1 (priority 1, then 2) -> Stage 2 -> Stage 3
	_, ep0 := fm.Active()
	if ep0.Name != "eu-fast" || ep0.Tier != TierDirect {
		t.Fatalf("expected first active to be eu-fast[direct], got %s[%s]", ep0.Name, ep0.Tier)
	}
	// Verify SameExitAlternate finds eu-slow / ru-bridge sharing EXIT1
	altIdx, altEp, ok := fm.SameExitAlternate()
	if !ok || altIdx <= 0 || altEp.EffectiveExitStaticPub(cfg) != "EXIT1" {
		t.Fatalf("expected SameExitAlternate for EXIT1, got ok=%v idx=%d ep=%+v", ok, altIdx, altEp)
	}

	// Simulate Stage 1 & Stage 2 dead -> SelectBestEndpoint MUST escalate cleanly to Stage 3 (ru-bridge)
	idx, ep, _, err := fm.SelectBestEndpoint(context.Background(), 0, func(_ context.Context, _ int, cand EndpointConfig) (time.Duration, error) {
		if cand.Name == "ru-bridge" {
			return 25 * time.Millisecond, nil
		}
		return 0, errors.New("blocked by whitelist")
	})
	if err != nil {
		t.Fatalf("SelectBestEndpoint failed: %v", err)
	}
	if ep.Name != "ru-bridge" || ep.Tier != TierBridge {
		t.Fatalf("expected escalation to ru-bridge[bridge], got %s[%s]", ep.Name, ep.Tier)
	}
	changed, sameExit := fm.SetActive(idx)
	if !changed || !sameExit {
		t.Fatalf("expected changed=true sameExit=true (EXIT1 == EXIT1), got changed=%v sameExit=%v", changed, sameExit)
	}

	// Verify hysteresis recovery does NOT flap immediately, then fires after interval.
	now := time.Now()
	if fm.ShouldTryPrimaryRecovery(now.Add(10 * time.Second)) {
		t.Fatalf("primary recovery fired too early (flapping risk)")
	}
	if !fm.ShouldTryPrimaryRecovery(now.Add(3 * time.Minute)) {
		t.Fatalf("primary recovery did not fire after backoff")
	}
}

// TestPhaseBMultiServerFailoverAndZTBv2ZeroTrust verifies end-to-end:
//  1. Primary Stage 1 Direct EU VPS is dead/unreachable (simulating ISP ASN block / mobile whitelist).
//  2. Client automatically escalates to Stage 3 RU ZTB v2 Bridge (Raw Reality-to-Reality + MUFFLER).
//  3. E2E HLX9 X-Wing handshake pins ExitStaticPub with ExitPSK strictly distinct from BridgePSK.
//  4. Zero plaintext or secret payload is EVER visible inside the untrusted RU Bridge!
func TestPhaseBMultiServerFailoverAndZTBv2ZeroTrust(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	var exitSeed, bridgeSeed [32]byte
	_, _ = rand.Read(exitSeed[:])
	_, _ = rand.Read(bridgeSeed[:])
	exitPSK := "exit-" + hex.EncodeToString(exitSeed[:24])
	bridgePSK := "bridge-" + hex.EncodeToString(bridgeSeed[:24])
	bridgeRelayPSK := "relay-" + hex.EncodeToString(bridgeSeed[8:32])

	// 1. Start Foreign Exit VPS
	exitPort := allocFreePort(t)
	exitSrv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             exitPort,
		PSK:                 exitPSK,
		BridgeRelayPSK:      bridgeRelayPSK,
		ServerStaticSeed:    exitSeed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer exit: %v", err)
	}
	defer exitSrv.Close()

	// 2. Start Untrusted RU ZTB v2 Bridge (holds ONLY bridgePSK for Hop-1 + hop2 transport token, ZERO E2E plaintext!)
	const secretPayload = "PHASE-B-ZTB-V2-SUPER-SECRET-INSTAGRAM-E2E-PAYLOAD-2026"
	var spyMu sync.Mutex
	sawPlaintext := false
	bridgePort := allocFreePort(t)
	br, err := ztb.Start(ztb.Config{
		ListenAddr:        "127.0.0.1:" + itoa(bridgePort),
		BridgeSNI:         "vk.com",
		BridgeDonor:       donorAddr,
		BridgePSK:         bridgePSK,
		BridgeStaticSeed:  bridgeSeed[:],
		UpstreamAddr:      "127.0.0.1:" + itoa(exitPort),
		UpstreamSNI:       "github.com",
		UpstreamPSK:       bridgeRelayPSK,
		UpstreamStaticPub: exitSrv.ServerStaticPub(),
		UpstreamCertPin:   exitSrv.CertPinHex(),
		MaxJitterMs:       2,
		SkipInitialProbe:  true,
		OnInspectWire: func(raw []byte) {
			if bytes.Contains(raw, []byte(secretPayload)) {
				spyMu.Lock()
				sawPlaintext = true
				spyMu.Unlock()
			}
		},
	})
	if err != nil {
		t.Fatalf("ztb.Start v2: %v", err)
	}
	defer br.Close()

	// 3. Allocate a guaranteed-dead port simulating a blocked Stage 1 Direct EU VPS!
	deadPort := allocFreePort(t)

	cfg := Config{
		Name:            "Multi-Tier Pool",
		ServerHost:      "127.0.0.1",
		TCPPort:         deadPort,
		PSK:             exitPSK,
		ServerStaticPub: exitSrv.ServerStaticPubB64(),
		ServerCertPin:   exitSrv.CertPinB64(),
		SNI:             "github.com",
		Carrier:         CarrierHelix,
		SocksAddr:       "127.0.0.1:0",
		HTTPAddr:        "127.0.0.1:0",
		UDPRelay:        true,
		Endpoints: []EndpointConfig{
			{
				Name:            "EU-Direct-Blocked",
				Tier:            TierDirect,
				Priority:        1,
				ServerHost:      "127.0.0.1",
				TCPPort:         deadPort,
				PSK:             exitPSK,
				ServerStaticPub: exitSrv.ServerStaticPubB64(),
				ServerCertPin:   exitSrv.CertPinB64(),
				SNI:             "github.com",
			},
			{
				Name:            "RU-ZTB-Bridge-v2",
				Tier:            TierBridge,
				Priority:        1,
				ServerHost:      "127.0.0.1",
				TCPPort:         bridgePort,
				PSK:             bridgePSK,
				ServerStaticPub: EncodeKey32(br.BridgeStaticPub()),
				ServerCertPin:   br.CertPinHex(),
				ExitStaticPub:   exitSrv.ServerStaticPubB64(),
				ExitPSK:         exitPSK,
				SNI:             "vk.com",
			},
		},
	}

	// Verify URI round-trip preserves multi-endpoint pool cleanly!
	poolURI := cfg.ToURI()
	parsedCfg, err := ParseURI(poolURI)
	if err != nil {
		t.Fatalf("ParseURI pool: %v", err)
	}
	if len(parsedCfg.NormalizedEndpoints()) != 2 {
		t.Fatalf("expected 2 endpoints after URI round-trip, got %d", len(parsedCfg.NormalizedEndpoints()))
	}
	parsedCfg.SocksAddr = "127.0.0.1:0"
	parsedCfg.HTTPAddr = "127.0.0.1:0"

	eng := NewClientEngine()
	if err := eng.Start(parsedCfg); err != nil {
		t.Fatalf("ClientEngine Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget via failover ZTB v2 failed: %v", err)
	}
	defer st.Close()

	msg := bytes.Repeat([]byte(secretPayload), 120) // ~6.5 KB
	go func() { _, _ = st.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull via ZTB v2 failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload mismatch through ZTB v2 bridge")
	}

	status := eng.Status()
	if status.ActiveEndpoint != "RU-ZTB-Bridge-v2" || status.ActiveTier != TierBridge {
		t.Fatalf("expected failover to RU-ZTB-Bridge-v2[bridge], got %s[%s]", status.ActiveEndpoint, status.ActiveTier)
	}
	if status.Failovers < 1 {
		t.Fatalf("expected Failovers >= 1, got %d", status.Failovers)
	}
	if br.DirectStreams.Load() < 1 || br.RechunkedWrites.Load() < 1 {
		t.Fatalf("expected ZTB v2 DirectStreams>=1 & RechunkedWrites>=1, got direct=%d rechunk=%d",
			br.DirectStreams.Load(), br.RechunkedWrites.Load())
	}
	spyMu.Lock()
	leaked := sawPlaintext
	spyMu.Unlock()
	if leaked {
		t.Fatalf("ZERO-TRUST VIOLATION: ZTB v2 bridge saw E2E plaintext!")
	}
}

func TestPhaseBMultiLineURIParsing(t *testing.T) {
	u1 := DefaultConfig("1.2.3.4", "psk-one-0123456789abcdef0123456789abcdef").ToURI()
	u2 := DefaultConfig("5.6.7.8", "psk-two-0123456789abcdef0123456789abcdef").ToURI()
	cfg, err := ParseURI(u1 + "\n# comment line\n" + u2)
	if err != nil {
		t.Fatalf("ParseURI multi-line: %v", err)
	}
	eps := cfg.NormalizedEndpoints()
	if len(eps) != 2 || eps[0].ServerHost != "1.2.3.4" || eps[1].ServerHost != "5.6.7.8" {
		t.Fatalf("unexpected parsed multi-line endpoints: %+v", eps)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
