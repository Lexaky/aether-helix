package core

import (
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/reality"
)

// TestDialPolicyDeterministicNoSleep verifies IMPROVEMENT_PLAN §2.1–§2.6 with an injected clock
// (zero time.Sleep calls):
//   - §2.1: 6 rapid curtains during suppression cool at most 1 SNI; 30s IP-curtain throttle holds past 3s debounce.
//   - §2.2: DialPhaseTCPConnect timeout changes 0 SNI/desync/PQ state.
//   - §2.3: Duplicate AttemptID counts as at most 1 strike.
//   - §2.4: Same-network route flap preserves learned state; genuine network switch resets & restores profiles.
//   - §2.5: Fragmentation suppression persists past 10m on the same network (replacing global 10m timer),
//           keyed strictly by local salted hash (no plaintext network identity stored).
func TestDialPolicyDeterministicNoSleep(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	p := NewDialPolicy(func() time.Time { return now })
	cands := []string{"sni1.example", "sni2.example", "sni3.example", "sni4.example", "sni5.example", "sni6.example", "sni7.example", "sni8.example"}

	// Network key is salted and never exposes raw SSID/interface text.
	rawHome := "Wi-Fi#4|gw=192.168.1.1|HomeSSID"
	homeKey := p.NetworkKey(rawHome)
	if homeKey == "" || strings.Contains(homeKey, "HomeSSID") || strings.Contains(homeKey, "192.168") {
		t.Fatalf("NetworkKey leaked plaintext identity: %q", homeKey)
	}

	// Bind to Home network.
	p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawHome, Candidates: cands})

	// §2.2: TCP connect timeout changes 0 state.
	d := p.Observe(DialEvent{
		Kind:       DialEventDialTimeout,
		AttemptID:  p.NextAttemptID(),
		Phase:      reality.DialPhaseTCPConnect,
		SNI:        "sni1.example",
		DesyncMode: reality.DesyncTLSRecSoft,
		OuterPQ:    true,
		Candidates: cands,
	})
	if !d.IgnoreForSNI || p.CooledSNICount() != 0 || p.ForceClassicOuterPQ() || p.CurrentSNI(cands, "") != "sni1.example" {
		t.Fatalf("§2.2 failed: %+v", d)
	}

	// Escalate to tlsrec_soft via ClientHello RST.
	d = p.Observe(DialEvent{
		Kind:       DialEventClientHelloRST,
		Phase:      reality.DialPhaseClientHelloSent,
		SNI:        "sni1.example",
		Candidates: cands,
	})
	if d.NextDesyncMode != reality.DesyncTLSRecSoft {
		t.Fatalf("expected tlsrec_soft after RST, got %q", d.NextDesyncMode)
	}

	// §2.3: Two parallel Happy Eyeballs legs with SAME AttemptID count as 1 strike (do NOT revert yet).
	att1 := p.NextAttemptID()
	for i := 0; i < 2; i++ {
		p.Observe(DialEvent{
			Kind:       DialEventDialTimeout,
			AttemptID:  att1,
			Phase:      reality.DialPhaseClientHelloSent,
			SNI:        "sni1.example",
			DesyncMode: reality.DesyncTLSRecSoft,
			OuterPQ:    true,
			Candidates: cands,
		})
	}
	if p.CurrentDesyncMode("") != reality.DesyncTLSRecSoft || p.ForceClassicOuterPQ() {
		t.Fatalf("§2.3 failed: duplicate attemptID triggered 2-strike fallback")
	}

	// Second distinct attempt triggers BOTH fragmentation revert AND OuterPQ classical fallback.
	att2 := p.NextAttemptID()
	d = p.Observe(DialEvent{
		Kind:       DialEventDialTimeout,
		AttemptID:  att2,
		Phase:      reality.DialPhaseClientHelloSent,
		SNI:        p.CurrentSNI(cands, ""),
		DesyncMode: reality.DesyncTLSRecSoft,
		OuterPQ:    true,
		Candidates: cands,
	})
	if !d.RevertedFrag || !d.TriggeredPQFall || d.NextDesyncMode != reality.DesyncNone || !d.FragSuppressed {
		t.Fatalf("expected 2nd attempt to revert fragmentation & PQ: %+v", d)
	}

	// §2.5: Advance clock by 20 minutes (> old 10m global timer!) on SAME network -> MUST STAY SUPPRESSED!
	now = now.Add(20 * time.Minute)
	if !p.IsFragSuppressed("") {
		t.Fatal("§2.5 failed: fragmentation suppression expired after 20m on same network")
	}

	// Record a working SNI on Home network.
	p.Observe(DialEvent{
		Kind:       DialEventDialSuccess,
		SNI:        "sni3.example",
		DesyncMode: reality.DesyncNone,
		OuterPQ:    false,
		Carrier:    "direct",
		Candidates: cands,
	})

	// §2.1: 6 rapid early curtains during suppression cool at most 1 SNI.
	for i := 0; i < 6; i++ {
		p.Observe(DialEvent{
			Kind:       DialEventEarlyCurtain,
			SNI:        p.CurrentSNI(cands, ""),
			Curtain:    true,
			AckedBytes: 4096,
			RxBytes:    8192,
			Candidates: cands,
		})
	}
	if cooled := p.CooledSNICount(); cooled > 1 {
		t.Fatalf("§2.1 failed: 6 rapid curtains cooled %d SNIs (want <=1)", cooled)
	}
	// Advance 5s (past 3s debounce) -> 2nd rotation arms 30s IP-curtain throttle, then 4 more stalls at +5s hold!
	now = now.Add(5 * time.Second)
	p.Observe(DialEvent{Kind: DialEventEarlyCurtain, Curtain: true, AckedBytes: 4096, RxBytes: 8192, Candidates: cands})
	cooledBefore := p.CooledSNICount()
	for i := 0; i < 4; i++ {
		now = now.Add(5 * time.Second)
		dec := p.Observe(DialEvent{Kind: DialEventEarlyCurtain, Curtain: true, AckedBytes: 4096, RxBytes: 8192, Candidates: cands})
		if !dec.ThrottledBurn {
			t.Fatalf("§2.1 IP-curtain throttle did not fire at step %d: %+v", i, dec)
		}
	}
	if p.CooledSNICount() != cooledBefore {
		t.Fatalf("§2.1 IP-curtain throttle leaked cooled SNIs %d -> %d", cooledBefore, p.CooledSNICount())
	}

	// §2.4: Same-network route flap on Windows MUST preserve suppression and ForceClassicPQ!
	flapDec := p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawHome, Candidates: cands})
	if !flapDec.SameNetworkFlap || !flapDec.FragSuppressed || !flapDec.ForceClassicPQ {
		t.Fatalf("§2.4 same-network flap wiped learned state: %+v", flapDec)
	}

	// §2.4 + §2.5: Switch to a DIFFERENT network (LTE) -> clears Home suppression & ForceClassicPQ cleanly!
	rawLTE := "Cellular#9|gw=10.0.0.1|LTE"
	lteDec := p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawLTE, Candidates: cands})
	if lteDec.SameNetworkFlap || lteDec.FragSuppressed || lteDec.ForceClassicPQ || lteDec.RestoredNetwork {
		t.Fatalf("§2.4 switching to new LTE network kept stale Home state: %+v", lteDec)
	}
	// Learn working SNI on LTE.
	p.Observe(DialEvent{Kind: DialEventDialSuccess, SNI: "sni5.example", DesyncMode: reality.DesyncNone, OuterPQ: true, Carrier: "h2connect", Candidates: cands})

	// Switch BACK to Home network -> restores Home profile (WorkingSNI=sni3.example, FragSuppressed=true, ForceClassicPQ=true)!
	backHome := p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawHome, Candidates: cands})
	if !backHome.RestoredNetwork || !backHome.FragSuppressed || !backHome.ForceClassicPQ || backHome.NextSNI != "sni3.example" {
		t.Fatalf("§2.5 returning to Home network failed to restore profile: %+v", backHome)
	}

	// Switch BACK to LTE -> restores LTE profile (WorkingSNI=sni5.example, FragSuppressed=false, ForceClassicPQ=false)!
	backLTE := p.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawLTE, Candidates: cands})
	if !backLTE.RestoredNetwork || backLTE.FragSuppressed || backLTE.ForceClassicPQ || backLTE.NextSNI != "sni5.example" {
		t.Fatalf("§2.5 returning to LTE network failed to restore profile: %+v", backLTE)
	}
}
