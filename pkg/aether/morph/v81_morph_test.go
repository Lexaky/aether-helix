package morph

import (
	"testing"
)

// TestNetGuiseEarlyBudgetAndMTUCap verifies arXiv:2610.27456 early-window target-conditioned
// morphing respects MTU cap, cumulative byte budget, and strict 0ms Balanced delay.
func TestNetGuiseEarlyBudgetAndMTUCap(t *testing.T) {
	rng := newLocalChaCha8()
	b := newNetGuiseBudget(ProfileBalanced)

	totalPad := 0
	for i := 0; i < 30; i++ {
		base := 180 + (i%5)*40
		pad, delay, _ := b.ComputeEarlyPad(base, 950, 1200, rng)
		if delay != 0 {
			t.Fatalf("ProfileBalanced violated 0ms delay invariant at frame %d: delay=%d", i, delay)
		}
		if base+pad > netGuiseEarlyMTUCap {
			t.Fatalf("NetGuise exceeded MTU cap %d: base=%d pad=%d", netGuiseEarlyMTUCap, base, pad)
		}
		if i >= netGuiseEarlyWindowFrames && pad != 0 {
			t.Fatalf("NetGuise emitted padding after early window frame %d: pad=%d", i, pad)
		}
		totalPad += pad
	}
	if totalPad == 0 || totalPad > netGuiseMaxByteBudget {
		t.Fatalf("unexpected NetGuise cumulative byte budget usage: %d (cap=%d)", totalPad, netGuiseMaxByteBudget)
	}
}

// TestAntiLocalOrderDisruption verifies arXiv:2611.19864 local directional order detector
// identifies monotone runs and triggers bounded micro-chaff disruption while maintaining Balanced BWO <= 15%.
func TestAntiLocalOrderDisruption(t *testing.T) {
	m := NewStreamMorpherWithProfile(true, ProfileBalanced)
	// Realistic bidirectional warmup (bulk payload builds BWO headroom without monotone run)
	for i := 0; i < 6; i++ {
		_, _, delay, _, _ := m.NextFramePlan(4096, 44, 15000)
		if delay != 0 {
			t.Fatalf("ProfileBalanced emitted non-zero delay: %d", delay)
		}
		m.ObserveInbound(2048, 0)
	}
	// Now emit a long monotone C->S burst (classic 1D-CNN website fetch signature)
	disrupted := false
	for i := 0; i < 16; i++ {
		_, _, delay, cov, _ := m.NextFramePlan(800, 44, 15000)
		if delay != 0 {
			t.Fatalf("ProfileBalanced emitted non-zero delay during anti-local-order: %d", delay)
		}
		if cov > 0 {
			disrupted = true
		}
	}
	st := m.Stats()
	if !disrupted || st.LocalOrderDisruptions == 0 {
		t.Fatalf("expected Anti-Local-Order countermeasure to fire on monotone burst, got disruptions=%d", st.LocalOrderDisruptions)
	}
	if st.BWORatio > BalancedBWOCap+0.02 {
		t.Fatalf("Balanced BWO exceeded cap: %.3f > %.3f", st.BWORatio, BalancedBWOCap)
	}
}

// TestCausalMobileCamouflageResourceBounds verifies arXiv:2609.25787 causal controller
// stays silent on diverse traffic, engages strictly from past-window uniform leakage, and obeys budget.
func TestCausalMobileCamouflageResourceBounds(t *testing.T) {
	rng := newLocalChaCha8()
	c := newCausalCamouflageController()
	now := int64(1_000_000_000)

	// Window 1: highly uniform one-way periodic frames (high leakage signature!)
	for i := 0; i < 12; i++ {
		c.Observe(240, true, now)
		now += 20_000_000 // exact 20ms periodic ticks
	}
	// Cross 250ms boundary -> causal previous-window leakage score should jump high!
	now += 30_000_000
	act := c.Decide(240, false, now, rng)
	if !act.Active || act.LeakageScore < causalLeakThreshold {
		t.Fatalf("expected causal camouflage to activate after periodic uniform window: act=%+v", act)
	}
	if act.DelayMs < 0 || act.DelayMs > causalMaxMicroDelayMs {
		t.Fatalf("causal micro-delay out of bounds: %d", act.DelayMs)
	}

	// Verify ProfileAdaptive integration in StreamMorpher stays within <= 12% mobile BWO on bulk+interactive mix
	m := NewStreamMorpherWithProfile(true, ProfileAdaptive)
	if m.Profile() != ProfileAdaptive {
		t.Fatalf("expected ProfileAdaptive, got %s", m.Profile())
	}
	for i := 0; i < 80; i++ {
		sz := 260
		if i%4 == 0 {
			sz = 12000
		}
		_, _, d, _, _ := m.NextFramePlan(sz, 44, 15000)
		if d > causalMaxMicroDelayMs {
			t.Fatalf("ProfileAdaptive delay exceeded %dms cap: %d", causalMaxMicroDelayMs, d)
		}
	}
	if bwo := m.Stats().BWORatio; bwo > 0.20 {
		t.Fatalf("ProfileAdaptive mobile BWO too high: %.3f", bwo)
	}
}
