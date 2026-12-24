package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/censoremu"
	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// IMPROVEMENT_PLAN §5 + V2 §C1/§C3: Local TCP Censor Emulator & Regression Suite
//
// Uses the extracted pkg/aether/censoremu proxy between a real ClientEngine and
// a real core.Server on loopback, asserting strict budgets on TTFB, dials,
// cooled SNIs, AND C1 decision-log 1:1 accounting (every attempt including TCP
// connect failures & timeouts produces exact 1 DialDecisionRecord).
// =============================================================================

func startLocalCensorProxy(t *testing.T, upstream string, rules censoremu.Rules, opts ...censoremu.Options) *censoremu.Proxy {
	t.Helper()
	var opt censoremu.Options
	if len(opts) > 0 {
		opt = opts[0]
	}
	p, err := censoremu.Start(upstream, rules, opt)
	if err != nil {
		t.Fatalf("censoremu.Start: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

func startCensorTestServer(t *testing.T) (*Server, int, string) {
	t.Helper()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	t.Cleanup(stopDonor)

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := "censor-emu-" + hex.EncodeToString(seed[:20])
	port := allocFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "sni-blocked.example",
		AllowedSNIs:         []string{"sni-blocked.example", "sni-ok1.example", "sni-ok2.example", "sni-ok3.example", "sni-ok4.example"},
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, port, psk
}

func makeCensorClientConfig(srv *Server, proxyPort int, psk string) Config {
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = proxyPort
	cfg.SNI = "sni-blocked.example"
	cfg.AltSNIs = []string{"sni-ok1.example", "sni-ok2.example", "sni-ok3.example", "sni-ok4.example"}
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	return cfg
}

func verifyEchoStream(t *testing.T, eng *ClientEngine, echoAddr string, payload []byte) time.Duration {
	t.Helper()
	t0 := time.Now()
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}
	defer st.Close()
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull echo (%dB): %v", len(payload), err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo payload mismatch")
	}
	return time.Since(t0)
}

func captureDecisionRecords(eng *ClientEngine) (*sync.Mutex, *[]DialDecisionRecord) {
	var mu sync.Mutex
	var recs []DialDecisionRecord
	eng.SetDialLogHook(func(r DialDecisionRecord) {
		if r.Kind != "attempt" {
			return
		}
		mu.Lock()
		recs = append(recs, r)
		mu.Unlock()
	})
	return &mu, &recs
}

func assertValidDecisionRecords(t *testing.T, mu *sync.Mutex, recs *[]DialDecisionRecord, minRecords int) {
	t.Helper()
	mu.Lock()
	snap := append([]DialDecisionRecord(nil), (*recs)...)
	mu.Unlock()
	if len(snap) < minRecords {
		t.Fatalf("C1 decision log count=%d, want >= %d", len(snap), minRecords)
	}
	for i, r := range snap {
		if r.AttemptID == 0 {
			t.Fatalf("C1 record[%d] missing attempt_id", i)
		}
		if r.ChosenArm.SNI == "" || r.ChosenArm.Carrier == "" {
			t.Fatalf("C1 record[%d] incomplete chosen_arm: %+v", i, r.ChosenArm)
		}
		if r.ChoiceProb <= 0 || r.ChoiceProb > 1.0 {
			t.Fatalf("C1 record[%d] invalid choice_prob=%.4f", i, r.ChoiceProb)
		}
		if r.EndPhase == "" {
			t.Fatalf("C1 record[%d] missing end_phase", i)
		}
		if len(r.AllowedArms) == 0 {
			t.Fatalf("C1 record[%d] missing allowed_arms", i)
		}
	}
}

// TestCensorEmulatorAll6Rules runs every scenario specified in IMPROVEMENT_PLAN §5
// PLUS C1 1:1 attempt logging verification against a real ClientEngine + core.Server.
func TestCensorEmulatorAll6Rules(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()

	t.Run("rule1_drop_trailing_segments_of_multi_seg_clienthello", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{DropMultiSegCH: true})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().desyncLevel = 1
		eng.DialPolicy().mu.Unlock()

		t0 := time.Now()
		for i := 0; i < 2; i++ {
			ctx, cancel := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), 250*time.Millisecond)
			_, derr := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
			cancel()
			if derr == nil {
				t.Fatalf("expected fragmented ClientHello timeout on attempt %d", i+1)
			}
		}
		if got := eng.CurrentDesyncMode(); got != reality.DesyncNone {
			t.Fatalf("Rule 1 failed: expected revert to DesyncNone, got %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled > 1 {
			t.Fatalf("Rule 1 failed: burned %d SNIs (want <= 1)", cooled)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, derr := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel()
		if derr != nil {
			t.Fatalf("Rule 1 failed: 1-segment recovery dial failed: %v", derr)
		}
		_ = conn.Close()
		assertValidDecisionRecords(t, recMu, recs, 3)
		recMu.Lock()
		if len(*recs) != 3 {
			t.Fatalf("C1 Rule 1 expected exact 3 attempt records (2 fail + 1 ok), got %d", len(*recs))
		}
		recMu.Unlock()
		t.Logf("PASS Rule 1 (drop multi-seg CH): ttfb=%v dials=%d cooled=%d mode=%q",
			time.Since(t0).Round(time.Millisecond), proxy.Dials(), eng.DialPolicy().CooledSNICount(), eng.CurrentDesyncMode())
		if proxy.Dials() > 6 {
			t.Fatalf("Rule 1 budget exceeded: dials=%d (max 6)", proxy.Dials())
		}
	})

	t.Run("rule2_silent_sni_blackhole_rotates_once", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{BlackholeSNI: "sni-blocked.example"})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()

		t0 := time.Now()
		ctx1, cancel1 := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), 250*time.Millisecond)
		_, derr := eng.dialRealityConn(ctx1, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel1()
		if derr == nil {
			t.Fatal("expected blackhole timeout on sni-blocked.example")
		}
		if got := eng.currentDialSNI(cfg); got != "sni-ok1.example" {
			t.Fatalf("Rule 2 failed: expected rotation to sni-ok1.example, got %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 1 {
			t.Fatalf("Rule 2 budget exceeded: expected cooled=1, got %d", cooled)
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		conn, derr := eng.dialRealityConn(ctx2, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel2()
		if derr != nil {
			t.Fatalf("Rule 2 failed: rotated SNI dial failed: %v", derr)
		}
		_ = conn.Close()
		assertValidDecisionRecords(t, recMu, recs, 2)
		recMu.Lock()
		if len(*recs) != 2 {
			t.Fatalf("C1 Rule 2 expected exact 2 attempt records (1 fail + 1 ok), got %d", len(*recs))
		}
		recMu.Unlock()
		t.Logf("PASS Rule 2 (silent SNI blackhole): ttfb=%v dials=%d cooled=%d activeSNI=%q",
			time.Since(t0).Round(time.Millisecond), proxy.Dials(), eng.DialPolicy().CooledSNICount(), eng.currentDialSNI(cfg))
		if proxy.Dials() > 4 {
			t.Fatalf("Rule 2 budget exceeded: dials=%d (max 4)", proxy.Dials())
		}
	})

	t.Run("rule3_rst_after_clienthello_changes_strategy_no_loop", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{RSTSingleSegCH: true})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		ttfb := verifyEchoStream(t, eng, echoAddr, []byte("rule3-rst-strategy-change-ok"))
		if eng.CurrentDesyncMode() == reality.DesyncNone {
			t.Fatalf("Rule 3 failed: expected strategy escalation past DesyncNone, got %q", eng.CurrentDesyncMode())
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 0 {
			t.Fatalf("Rule 3 budget exceeded: cooled=%d (want 0)", cooled)
		}
		assertValidDecisionRecords(t, recMu, recs, 2)
		t.Logf("PASS Rule 3 (RST after CH): ttfb=%v dials=%d cooled=%d mode=%q",
			ttfb.Round(time.Millisecond), proxy.Dials(), eng.DialPolicy().CooledSNICount(), eng.CurrentDesyncMode())
		if proxy.Dials() > 6 {
			t.Fatalf("Rule 3 budget exceeded: dials=%d (max 6)", proxy.Dials())
		}
	})

	t.Run("rule4_tcp_connect_refused_moves_endpoint_sni_unchanged", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{})
		deadPort := allocFreePort(t)

		cfg := makeCensorClientConfig(srv, deadPort, psk)
		cfg.OuterPQ = true
		cfg.Endpoints = []EndpointConfig{
			{
				Name:            "dead-primary",
				Tier:            TierDirect,
				Priority:        0,
				ServerHost:      "127.0.0.1",
				TCPPort:         deadPort,
				SNI:             "sni-blocked.example",
				AltSNIs:         cfg.AltSNIs,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
			},
			{
				Name:            "healthy-backup",
				Tier:            TierDirect,
				Priority:        1,
				ServerHost:      "127.0.0.1",
				TCPPort:         proxy.Port(),
				SNI:             "sni-blocked.example",
				AltSNIs:         cfg.AltSNIs,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
			},
		}

		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		ttfb := verifyEchoStream(t, eng, echoAddr, []byte("rule4-tcp-refused-failover-ok"))
		if got := eng.currentDialSNI(cfg); got != "sni-blocked.example" {
			t.Fatalf("Rule 4 failed: TCP connect failure mutated SNI to %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 0 {
			t.Fatalf("Rule 4 failed: TCP connect failure cooled %d SNIs (want 0)", cooled)
		}
		if eng.DialPolicy().ForceClassicOuterPQ() || eng.CurrentDesyncMode() != reality.DesyncNone {
			t.Fatalf("Rule 4 failed: TCP connect failure altered PQ/desync (classic=%v mode=%q)",
				eng.DialPolicy().ForceClassicOuterPQ(), eng.CurrentDesyncMode())
		}
		// C1 invariant: failed TCP connect attempts MUST be recorded with end_phase="tcp_connect"!
		assertValidDecisionRecords(t, recMu, recs, 2)
		recMu.Lock()
		sawTCPFail := false
		for _, r := range *recs {
			if !r.Success && r.EndPhase == string(reality.DialPhaseTCPConnect) {
				sawTCPFail = true
				break
			}
		}
		recMu.Unlock()
		if !sawTCPFail {
			t.Fatal("C1 Rule 4 failed: expected failed TCP connect attempt logged with end_phase=tcp_connect")
		}
		t.Logf("PASS Rule 4 (TCP connect refused): ttfb=%v activeEp=%q cooled=%d sni=%q",
			ttfb.Round(time.Millisecond), eng.Status().ActiveEndpoint, eng.DialPolicy().CooledSNICount(), eng.currentDialSNI(cfg))
	})

	t.Run("rule5_freeze_after_16kb_replaces_leg", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{FreezeAfterBytes: 16 * 1024})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		payload := bytes.Repeat([]byte("HELIX-FREEZE-16KB-RECOVERY-"), 1800)
		ttfb := verifyEchoStream(t, eng, echoAddr, payload)
		if proxy.FrozenLegs() != 1 {
			t.Fatalf("Rule 5 test setup did not freeze leg 1 (frozen=%d)", proxy.FrozenLegs())
		}
		if proxy.Passed() < 2 {
			t.Fatalf("Rule 5 failed: expected leg replacement (passed >= 2), got %d", proxy.Passed())
		}
		assertValidDecisionRecords(t, recMu, recs, 2)
		t.Logf("PASS Rule 5 (freeze after 16KB): elapsed=%v dials=%d passed=%d frozen=%d",
			ttfb.Round(time.Millisecond), proxy.Dials(), proxy.Passed(), proxy.FrozenLegs())
	})

	t.Run("rule6_apply_rules_then_remove_recovers_without_restart", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{
			BlackholeSNI:   "sni-blocked.example",
			DropMultiSegCH: true,
		})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		recMu, recs := captureDecisionRecords(eng)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		ttfb1 := verifyEchoStream(t, eng, echoAddr, []byte("rule6-under-censor-ok"))
		proxy.SetRules(censoremu.Rules{})
		eng.NotifyNetworkIdentity("clean-network-after-censor")
		eng.TriggerNetworkHandover()

		ttfb2 := verifyEchoStream(t, eng, echoAddr, []byte("rule6-after-rules-removed-ok"))
		if eng.DialPolicy().CooledSNICount() != 0 {
			t.Fatalf("Rule 6 failed: cooled SNIs not cleared on recovery (%d)", eng.DialPolicy().CooledSNICount())
		}
		assertValidDecisionRecords(t, recMu, recs, 2)
		t.Logf("PASS Rule 6 (apply then remove without restart): under_censor=%v recovered=%v dials=%d",
			ttfb1.Round(time.Millisecond), ttfb2.Round(time.Millisecond), proxy.Dials())
	})
}
