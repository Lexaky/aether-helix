package core

import (
	"bytes"
	"context"
	"testing"
	"time"

	"proto-lab/pkg/aether/censoremu"
	"proto-lab/pkg/aether/reality"
)

func plainDrop(p *DialPolicy, cands []string) DialDecision {
	return p.Observe(DialEvent{
		Kind: DialEventDialTimeout, AttemptID: p.NextAttemptID(), Phase: reality.DialPhaseClientHelloSent,
		SNI: p.CurrentSNI(cands, ""), DesyncMode: reality.DesyncNone, Candidates: cands,
	})
}

// A path that passes tcp_oob handshakes but freezes the flows must not keep tcp_oob forever.
func TestDialPolicyFrozenOOBFlowsRevertToPlain(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	p := NewDialPolicy(func() time.Time { return now })
	cands := []string{"a.example", "b.example", "c.example", "d.example"}
	p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: "lte", Candidates: cands})
	freeze := func() DialDecision {
		return p.Observe(DialEvent{Kind: DialEventEarlyCurtain, Curtain: true, AckedBytes: 2048, RxBytes: 20000, Candidates: cands})
	}
	escalate := func() {
		t.Helper()
		for i := 0; i < silentDropStrikes; i++ {
			plainDrop(p, cands)
		}
		if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
			t.Fatalf("silent drops did not select tcp_oob, got %q", got)
		}
		p.Observe(DialEvent{Kind: DialEventDialSuccess, SNI: p.CurrentSNI(cands, ""), DesyncMode: reality.DesyncTCPOOB, Candidates: cands})
		now = now.Add(4 * time.Second) // step over the 3 s curtain debounce
	}

	escalate()
	freeze()
	if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
		t.Fatalf("a single freeze must not drop tcp_oob, got %q", got)
	}
	now = now.Add(5 * time.Second)
	if d := freeze(); d.Reason != "oob_flow_freeze_reverted" || d.NextDesyncMode != reality.DesyncNone {
		t.Fatalf("second freeze should revert to plain, got %+v", d)
	}
	if prof, ok := p.RememberedProfile("lte"); !ok || prof.DesyncMode != reality.DesyncNone {
		t.Fatalf("freezing tcp_oob is still remembered for this network: %+v", prof)
	}

	// The curtain ladder must not lead back into the freezing mode.
	for i := 0; i < 5; i++ {
		now = now.Add(time.Minute)
		if d := freeze(); d.NextDesyncMode == reality.DesyncTCPOOB {
			t.Fatalf("curtain %d climbed back to tcp_oob: %+v", i, d)
		}
	}

	// But when plain hellos are dropped outright, tcp_oob is still the better option.
	p.ResetForStart("")
	p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: "lte-2", Candidates: cands})
	escalate()
	freeze()
	now = now.Add(5 * time.Second)
	freeze()
	escalate()

	// Freezes further apart than the window are unrelated.
	if d := freeze(); d.ThrottledBurn {
		t.Fatalf("freeze was throttled, so the window check below would prove nothing: %+v", d)
	}
	now = now.Add(oobFreezeWindow + time.Second)
	freeze()
	if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
		t.Fatalf("freezes outside the window reverted tcp_oob, got %q", got)
	}
}

// A plain leg that succeeds while tcp_oob is only a guess proves that plain hellos work.
func TestDialPolicyPlainSuccessCancelsUnprovenOOB(t *testing.T) {
	p := NewDialPolicy(nil)
	cands := []string{"a.example", "b.example", "c.example"}
	for i := 0; i < silentDropStrikes; i++ {
		plainDrop(p, cands)
	}
	if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
		t.Fatalf("silent drops did not select tcp_oob, got %q", got)
	}
	p.Observe(DialEvent{Kind: DialEventDialSuccess, SNI: "c.example", DesyncMode: reality.DesyncNone, Candidates: cands})
	if got := p.CurrentDesyncMode(""); got != reality.DesyncNone {
		t.Fatalf("plain success left tcp_oob active: %q", got)
	}
}

// Yota LTE 2026-12-26: every ClientHello without an urgent byte is dropped, whatever its SNI.
func TestCensorEmulatorYotaSilentDropNeedsURG(t *testing.T) {
	srv, srvPort, psk := startCensorTestServer(t)
	proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{DropCHWithoutURG: true})
	cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
	eng := NewClientEngine()
	eng.DisableBenignSampler(true)
	eng.mu.Lock()
	eng.cfg = cfg
	eng.mu.Unlock()

	dial := func(budget time.Duration) error {
		ctx, cancel := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), budget)
		defer cancel()
		conn, err := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	// Tampering that does not carry an urgent byte must stay blocked, as it was in the field.
	for _, mode := range []string{reality.DesyncTLSRec, reality.DesyncTLSRecSoft, reality.DesyncTCPSplit} {
		opts, err := eng.buildRealityDialOptions(cfg)
		if err != nil {
			t.Fatal(err)
		}
		opts.DesyncMode = mode
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		conn, err := reality.DialRealityWithOptions(ctx, proxy.Addr(), cfg.SNI, cfg.PSK, true, opts)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("mode %s passed a filter that requires URG", mode)
		}
	}
	for i := 0; i < silentDropStrikes; i++ {
		if err := dial(300 * time.Millisecond); err == nil {
			t.Fatalf("plain ClientHello %d passed a filter that requires URG", i)
		}
	}
	if got := eng.CurrentDesyncMode(); got != reality.DesyncTCPOOB {
		t.Fatalf("engine did not switch to tcp_oob after %d silent drops, got %q", silentDropStrikes, got)
	}
	if err := dial(3 * time.Second); err != nil {
		t.Fatalf("tcp_oob failed through the emulated filter: %v", err)
	}
}

// tcp_oob is hedged only while the network has shown neither a working plain hello nor a reason to
// avoid tcp_oob, and a hedge that wins becomes the mode of the network.
func TestDialPolicyHedgeWithOOB(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	p := NewDialPolicy(func() time.Time { return now })
	cands := []string{"a.example", "b.example"}
	success := func(mode string) {
		p.Observe(DialEvent{Kind: DialEventDialSuccess, SNI: "a.example", DesyncMode: mode, Candidates: cands})
	}
	network := func(id string) {
		p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: id, Candidates: cands})
	}

	network("wifi")
	if !p.HedgeWithOOB("") || p.HedgeWithOOB(DesyncPresetTLSRec) {
		t.Fatal("an unknown network must allow the hedge in auto mode only")
	}
	success(reality.DesyncNone)
	if p.HedgeWithOOB("") {
		t.Fatal("hedging although plain hellos work here")
	}
	// A stray tcp_oob success must not move a network where plain hellos work.
	success(reality.DesyncTCPOOB)
	if got := p.CurrentDesyncMode(""); got != reality.DesyncNone {
		t.Fatalf("proven plain network switched to %q", got)
	}

	network("lte")
	success(reality.DesyncTCPOOB)
	if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
		t.Fatalf("winning hedge was not adopted, mode %q", got)
	}
	network("wifi")
	if p.HedgeWithOOB("") {
		t.Fatal("the remembered profile lost that plain hellos work")
	}
	network("lte")
	if got := p.CurrentDesyncMode(""); got != reality.DesyncTCPOOB {
		t.Fatalf("adopted mode was not remembered, got %q", got)
	}

	// A hedge that times out is not repeated until oobRetryAfter has passed.
	network("dead")
	p.Observe(DialEvent{
		Kind: DialEventDialTimeout, AttemptID: p.NextAttemptID(), Phase: reality.DialPhaseClientHelloSent,
		SNI: "a.example", DesyncMode: reality.DesyncTCPOOB, Candidates: cands,
	})
	if p.HedgeWithOOB("") {
		t.Fatal("hedging again right after a failed hedge")
	}
	now = now.Add(oobRetryAfter)
	if !p.HedgeWithOOB("") {
		t.Fatal("a failed hedge disabled tcp_oob for longer than oobRetryAfter")
	}
}

func startOOBTestEngine(t *testing.T, rules censoremu.Rules, prepare func(*ClientEngine)) (*ClientEngine, *censoremu.Proxy) {
	t.Helper()
	srv, srvPort, psk := startCensorTestServer(t)
	proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), rules)
	eng := NewClientEngine()
	eng.DisableBenignSampler(true)
	if prepare != nil {
		prepare(eng)
	}
	if err := eng.Start(makeCensorClientConfig(srv, proxy.Port(), psk)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(eng.Stop)
	return eng, proxy
}

// The first connect on a Yota-like network must not wait for the plain leg to time out (4 s).
func TestCensorEmulatorColdStartHedgesOOB(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	var start time.Time
	eng, _ := startOOBTestEngine(t, censoremu.Rules{DropCHWithoutURG: true}, func(*ClientEngine) { start = time.Now() })
	verifyEchoStream(t, eng, echoAddr, []byte("cold start"))
	elapsed := time.Since(start)
	if elapsed >= 4*time.Second {
		t.Fatalf("cold start took %v, the hedge did not help", elapsed)
	}
	if got := eng.CurrentDesyncMode(); got != reality.DesyncTCPOOB {
		t.Fatalf("mode after the hedge won = %q", got)
	}
	t.Logf("cold start through a URG-only filter: %v", elapsed.Round(time.Millisecond))
}

// A path that freezes urgent-byte flows but passes plain ones must end up on plain hellos.
func TestCensorEmulatorFrozenOOBFlowsRecover(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	eng, proxy := startOOBTestEngine(t, censoremu.Rules{FreezeURGAfterBytes: 20 * 1024}, func(eng *ClientEngine) {
		p := eng.DialPolicy()
		// A remembered network profile survives Start.
		p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: "lte"})
		p.Observe(DialEvent{Kind: DialEventDialSuccess, SNI: "sni-ok1.example", DesyncMode: reality.DesyncTCPOOB})
		if got := eng.CurrentDesyncMode(); got != reality.DesyncTCPOOB {
			t.Fatalf("setup: mode %q", got)
		}
	})
	elapsed := verifyEchoStream(t, eng, echoAddr, bytes.Repeat([]byte("freeze"), 40000))
	if proxy.FrozenLegs() == 0 {
		t.Fatal("setup: no flow was frozen")
	}
	if got := eng.CurrentDesyncMode(); got == reality.DesyncTCPOOB {
		t.Fatalf("still on tcp_oob after %d frozen flows", proxy.FrozenLegs())
	}
	t.Logf("recovered in %v after %d frozen flows, mode %q", elapsed.Round(time.Millisecond), proxy.FrozenLegs(), eng.CurrentDesyncMode())
}
