package morph

import (
	"math"
	randv2 "math/rand/v2"
)

// =============================================================================
// Helix v8.1 P0.2:
//   1. NetGuise Budgeted Early-Window Adversarial Morpher (arXiv:2610.27456)
//      Target-conditioned padding strictly over the first N_early records under
//      hard MTU, cumulative byte-overhead, and latency budgets (0ms in Balanced,
//      zero overhead after early window -> preserves steady-state bulk throughput).
//   2. Anti-Local-Order Countermeasure (arXiv:2611.19864 "Local Order Matters")
//      Tracks directional run-lengths and local 2-gram directional entropy H2
//      across the last 16 frames; triggers bidirectional micro-chaff / stream
//      interleave hints whenever monotonic runs expose local ordering to 1D-CNNs!
// =============================================================================

const (
	netGuiseEarlyWindowFrames = 16   // First 16 records targeted by early-stage ML-DPI
	netGuiseEarlyMTUCap       = 1380 // Stay strictly below 1-MSS Ethernet/LTE MTU during early window
	netGuiseMaxByteBudget     = 1400 // Hard cumulative extra pad budget across early window in Balanced
	localOrderHistCap         = 16
	localOrderRunThreshold    = 4 // >=4 consecutive same-direction records exposes local order to 1D-CNN
)

// NetGuiseBudget caps early-window adversarial perturbation resources (arXiv:2610.27456).
type NetGuiseBudget struct {
	MaxFrames      int
	MTUCap         int
	MaxExtraBytes  int
	MaxCumDelayMs  int
	usedFrames     int
	usedExtraBytes int
	usedDelayMs    int
}

func newNetGuiseBudget(prof StealthProfile) NetGuiseBudget {
	b := NetGuiseBudget{
		MaxFrames:     netGuiseEarlyWindowFrames,
		MTUCap:        netGuiseEarlyMTUCap,
		MaxExtraBytes: netGuiseMaxByteBudget,
		MaxCumDelayMs: 0, // Strict 0ms delay invariant in ProfileBalanced!
	}
	if prof == ProfileAdaptive {
		b.MaxExtraBytes = 1800
		b.MaxCumDelayMs = 8
	} else if prof == ProfileDAITAMax {
		b.MaxFrames = 32
		b.MaxExtraBytes = 4096
		b.MaxCumDelayMs = 24
	}
	return b
}

// ComputeEarlyPad computes a target-conditioned NetGuise padding length and optional
// micro-delay that aligns `baseWireLen` toward `targetSlotLen` while strictly respecting
// MTU, cumulative byte overhead, and cumulative latency budgets.
func (b *NetGuiseBudget) ComputeEarlyPad(
	baseWireLen int,
	targetSlotLen int,
	maxAllowedPad int,
	rng *randv2.ChaCha8,
) (padLen int, delayMs int, applied bool) {
	if b.usedFrames >= b.MaxFrames || maxAllowedPad <= 0 {
		return 0, 0, false
	}
	b.usedFrames++

	remBytes := b.MaxExtraBytes - b.usedExtraBytes
	if remBytes <= 0 {
		return 0, 0, false
	}

	// Clamp target slot strictly within MTU cap during early window so TCP doesn't split unexpectedly.
	target := targetSlotLen
	if target > b.MTUCap {
		// Map large targets onto realistic early HTTP/2 request/response band [180..1280]B
		target = 180 + localRandIntn(rng, 980)
	}
	if target <= baseWireLen {
		// Already >= target: apply only tiny jitter (0..32B) if within MTU & byte budget
		if baseWireLen+32 <= b.MTUCap && remBytes >= 32 {
			j := localRandIntn(rng, 33)
			if j > maxAllowedPad {
				j = maxAllowedPad
			}
			b.usedExtraBytes += j
			return j, 0, j > 0
		}
		return 0, 0, false
	}

	want := target - baseWireLen
	// Never push total wire length over MTU cap during early window!
	if baseWireLen+want > b.MTUCap {
		want = b.MTUCap - baseWireLen
	}
	if want > remBytes {
		want = remBytes
	}
	if want > maxAllowedPad {
		want = maxAllowedPad
	}
	if want < 0 {
		want = 0
	}
	b.usedExtraBytes += want

	if b.MaxCumDelayMs > b.usedDelayMs && want > 0 {
		remDelay := b.MaxCumDelayMs - b.usedDelayMs
		d := 1 + localRandIntn(rng, 3) // 1..3ms adversarial timing jitter
		if d > remDelay {
			d = remDelay
		}
		b.usedDelayMs += d
		delayMs = d
	}
	return want, delayMs, want > 0 || delayMs > 0
}

// LocalOrderTracker detects structured local packet ordering exploitable by lightweight
// CPU 1D-CNNs (arXiv:2611.19864 "Local Order Matters") even under volume-based padding defenses.
type LocalOrderTracker struct {
	dirs         [localOrderHistCap]int8 // +1 = TX, -1 = RX
	head         int
	count        int
	monotoneRun  int
	lastDir      int8
	disruptions  int64
	lastDisruptF int64
}

// Record appends a directional event (+1 for TX, -1 for RX) and updates monotone run length.
func (t *LocalOrderTracker) Record(dir int8) {
	if dir >= 0 {
		dir = 1
	} else {
		dir = -1
	}
	t.dirs[t.head] = dir
	t.head = (t.head + 1) % localOrderHistCap
	if t.count < localOrderHistCap {
		t.count++
	}
	if dir == t.lastDir {
		t.monotoneRun++
	} else {
		t.lastDir = dir
		t.monotoneRun = 1
	}
}

// BigramEntropyBits computes Shannon entropy H2 in [0..2] bits over consecutive directional pairs
// {(TX,TX), (TX,RX), (RX,TX), (RX,RX)} in the active 16-packet window.
func (t *LocalOrderTracker) BigramEntropyBits() float64 {
	if t.count < 4 {
		return 2.0 // too few samples to judge
	}
	var bins [4]int
	start := (t.head - t.count + localOrderHistCap) % localOrderHistCap
	prev := t.dirs[start]
	pairs := 0
	for i := 1; i < t.count; i++ {
		cur := t.dirs[(start+i)%localOrderHistCap]
		idx := 0
		if prev < 0 {
			idx |= 2
		}
		if cur < 0 {
			idx |= 1
		}
		bins[idx]++
		prev = cur
		pairs++
	}
	if pairs == 0 {
		return 2.0
	}
	h := 0.0
	fp := float64(pairs)
	for _, c := range bins {
		if c > 0 {
			p := float64(c) / fp
			h -= p * math.Log2(p)
		}
	}
	return h
}

// RecommendDisruption decides whether local directional ordering is too predictable for a
// CPU 1D-CNN (arXiv:2611.19864) and returns a compact cover/interleave target length (0 = none).
func (t *LocalOrderTracker) RecommendDisruption(
	frameCount int64,
	isBulk bool,
	prof StealthProfile,
	rng *randv2.ChaCha8,
) (coverLen int, shouldDisrupt bool) {
	// In ProfileBalanced, scope Anti-Local-Order micro-chaff strictly to the early ML-DPI
	// classification window (first 32 records, where arXiv:2611.19864 1D-CNNs operate).
	// Firing past the early window on <4 KiB steady-state frames breaks batch corking and
	// cuts 1400B TCP throughput in half while burning BWO budget!
	if prof == ProfileBalanced && (frameCount >= 32 || (isBulk && frameCount >= 24)) {
		return 0, false
	}
	// Cooldown of at least 3 frames between micro-chaff disruptions to keep BWO tiny.
	if frameCount-t.lastDisruptF < 3 {
		return 0, false
	}
	h2 := t.BigramEntropyBits()
	runThresh := localOrderRunThreshold
	if prof == ProfileDAITAMax {
		runThresh = 3
	}
	if t.monotoneRun >= runThresh || (t.count >= 8 && h2 < 0.72) {
		// Compact HTTP/2 WINDOW_UPDATE/PING/small-DATA cover range [56..196]B
		return 56 + localRandIntn(rng, 141), true
	}
	return 0, false
}

// MarkDisrupted commits telemetry and cooldown once a micro-chaff frame is accepted by the BWO guard.
func (t *LocalOrderTracker) MarkDisrupted(frameCount int64) {
	t.disruptions++
	t.lastDisruptF = frameCount
	// Reset monotone run because a bidirectional/cover disruption broke the directional run.
	t.monotoneRun = 0
}
