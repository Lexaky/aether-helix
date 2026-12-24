package morph

import "strings"

// StealthProfile selects the traffic-shaping operating point.
type StealthProfile string

const (
	// ProfileBalanced targets <= 15% bandwidth overhead (BWO) and strictly 0 ms added delay.
	ProfileBalanced StealthProfile = "balanced"
	// ProfileAdaptive (v8.1, arXiv:2609.25787) runs causal resource-aware mobile camouflage (<= 12% BWO, 0..6ms adaptive jitter).
	ProfileAdaptive StealthProfile = "adaptive"
	// ProfileDAITAMax is EXPERIMENTAL/DEPRECATED (IMPROVEMENT_PLAN §8.3): costs +188.6% BWO without lowering post-HS ML AUC.
	ProfileDAITAMax StealthProfile = "daita-max"

	// BalancedBWOCap is the strict maximum overhead fraction (15%) for ProfileBalanced.
	BalancedBWOCap = 0.15
	// DAITAMaxBWOMult is the strict maximum wire/payload multiplier (2.4x) for ProfileDAITAMax.
	DAITAMaxBWOMult = 2.40
)

// NormalizeProfile canonicalizes profile names, defaulting unknown/empty values to ProfileBalanced.
func NormalizeProfile(raw string) StealthProfile {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "daita-max", "daita_max", "daitamax", "paranoid", "max":
		return ProfileDAITAMax
	case "adaptive", "mobile", "battery", "causal":
		return ProfileAdaptive
	default:
		return ProfileBalanced
	}
}

// SACAction is the zero-allocation control decision for stream shaping.
// Per IMPROVEMENT_PLAN_V2 §5.B4 (see docs/research/experiments/B1-B4-2026-12-25.md),
// the untraceable 21.3 KB INT8 SAC MLP weights were empirically shown to provide zero
// advantage over neutral constants at equal BWO and were deleted in v8.3.0.
type SACAction struct {
	PadScale       float32 // [-1..+1]: modulates padding around Palette cluster slot (0.0 neutral constant)
	SplitBias      float32 // [-1..+1]: modulates chunk splitting aggressiveness (0.0 neutral constant)
	CoverProb      float32 // [0..1]: probability of emitting a direction-balancing cover frame
	CoverTargetLen int     // Suggested cover frame wire length (0 in ProfileBalanced after B4)
	DelayMs        int     // Recommended pacing delay in ms (STRICTLY 0 in ProfileBalanced!)
}

// threeChannelWindow tracks 50ms rolling (size, direction-ratio, IAT) features with 0 allocations.
// Uses two 25ms half-windows (cur + prev) for O(1) sliding-window updates.
type threeChannelWindow struct {
	bucketStartNs int64
	curTxBytes    int64
	curRxBytes    int64
	curTxPkts     int32
	curRxPkts     int32
	prevTxBytes   int64
	prevRxBytes   int64
	prevTxPkts    int32
	prevRxPkts    int32
	lastTxNs      int64
	lastRxNs      int64
	ewmaIATMs     float32
}

const halfWindowNs = 25_000_000 // 25ms -> cur+prev spans ~50ms

func (w *threeChannelWindow) advance(nowNs int64) {
	if w.bucketStartNs == 0 {
		w.bucketStartNs = nowNs
		return
	}
	dt := nowNs - w.bucketStartNs
	if dt < halfWindowNs {
		return
	}
	if dt >= 2*halfWindowNs {
		w.prevTxBytes, w.prevRxBytes = 0, 0
		w.prevTxPkts, w.prevRxPkts = 0, 0
	} else {
		w.prevTxBytes, w.prevRxBytes = w.curTxBytes, w.curRxBytes
		w.prevTxPkts, w.prevRxPkts = w.curTxPkts, w.curRxPkts
	}
	w.curTxBytes, w.curRxBytes = 0, 0
	w.curTxPkts, w.curRxPkts = 0, 0
	w.bucketStartNs = nowNs
}

func (w *threeChannelWindow) peekIATMs(nowNs int64) float32 {
	w.advance(nowNs)
	if w.lastTxNs > 0 && nowNs > w.lastTxNs {
		iatMs := float32(nowNs-w.lastTxNs) / 1e6
		if iatMs > 500 {
			iatMs = 500
		}
		return iatMs
	}
	return 0
}

func (w *threeChannelWindow) recordTx(wireBytes int, nowNs int64) float32 {
	w.advance(nowNs)
	var iatMs float32
	if w.lastTxNs > 0 && nowNs > w.lastTxNs {
		iatMs = float32(nowNs-w.lastTxNs) / 1e6
		if iatMs > 500 {
			iatMs = 500
		}
		if w.ewmaIATMs == 0 {
			w.ewmaIATMs = iatMs
		} else {
			w.ewmaIATMs = 0.8*w.ewmaIATMs + 0.2*iatMs
		}
	}
	w.lastTxNs = nowNs
	w.curTxBytes += int64(wireBytes)
	w.curTxPkts++
	return iatMs
}

func (w *threeChannelWindow) recordRx(wireBytes int, nowNs int64) {
	w.advance(nowNs)
	w.lastRxNs = nowNs
	w.curRxBytes += int64(wireBytes)
	w.curRxPkts++
}

func (w *threeChannelWindow) ratios(nowNs int64) (byteDirRatio, pktDirRatio, burstNorm float32) {
	w.advance(nowNs)
	txB := float32(w.curTxBytes + w.prevTxBytes)
	rxB := float32(w.curRxBytes + w.prevRxBytes)
	totB := txB + rxB
	if totB > 0 {
		byteDirRatio = txB / totB
	} else {
		byteDirRatio = 0.5
	}
	txP := float32(w.curTxPkts + w.prevTxPkts)
	rxP := float32(w.curRxPkts + w.prevRxPkts)
	totP := txP + rxP
	if totP > 0 {
		pktDirRatio = txP / totP
	} else {
		pktDirRatio = 0.5
	}
	burstNorm = totB / 65536.0
	if burstNorm > 1.0 {
		burstNorm = 1.0
	}
	return byteDirRatio, pktDirRatio, burstNorm
}
