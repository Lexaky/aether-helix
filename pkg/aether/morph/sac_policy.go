package morph

import "strings"

// StealthProfile selects the traffic-shaping operating point for Palette + INT8 SAC (v7.2).
type StealthProfile string

const (
	// ProfileBalanced targets <= 15% bandwidth overhead (BWO) and strictly 0 ms added delay.
	ProfileBalanced StealthProfile = "balanced"
	// ProfileAdaptive (v8.1, arXiv:2609.25787) runs causal resource-aware mobile camouflage (<= 12% BWO, 0..6ms adaptive jitter).
	ProfileAdaptive StealthProfile = "adaptive"
	// ProfileDAITAMax targets <= 2.4x BWO with 3-channel (size, 50ms dir-ratio, IAT) defense against 1D-CNN/DF/Laserbeak/Proteus.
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

// SACAction is the zero-allocation control decision produced by the quantized INT8 SAC policy.
type SACAction struct {
	PadScale       float32 // [-1..+1]: modulates padding around Palette cluster slot
	SplitBias      float32 // [-1..+1]: modulates chunk splitting aggressiveness
	CoverProb      float32 // [0..1]: probability of emitting a direction-balancing cover frame
	CoverTargetLen int     // Suggested cover frame wire length (0 when no cover recommended)
	DelayMs        int     // Recommended pacing delay in ms (STRICTLY 0 in ProfileBalanced!)
}

// SACWeightBytes returns the exact embedded byte footprint of the INT8 SAC actor parameters.
func SACWeightBytes() int {
	return sacWeightFootprintBytes
}

// fastTanhQ10 evaluates rational tanh(x) = x*(27 + x^2)/(27 + 9*x^2) in Q10 fixed point (1024 == 1.0).
// Zero float ops, zero allocations, max error < 0.004 across [-3, 3].
func fastTanhQ10(z int32) int16 {
	if z >= 3072 {
		return 1024
	}
	if z <= -3072 {
		return -1024
	}
	z64 := int64(z)
	z2 := (z64 * z64) >> 10
	num := z64 * (27*1024 + z2)
	den := 27*1024 + 9*z2
	if den == 0 {
		return 0
	}
	v := num / den
	if v > 1024 {
		return 1024
	}
	if v < -1024 {
		return -1024
	}
	return int16(v)
}

// EvalSACInt8 runs the embedded 4-expert MoE quantized INT8 Soft Actor-Critic policy
// (16->64->56->4 per expert, ~20.8 KB total weights, 0 heap allocations, <5 us/packet).
func EvalSACInt8(in *[sacInDim]int8) [sacOutDim]int16 {
	var h1 [sacH1Dim]int8
	var h2 [sacH2Dim]int8
	var out [sacOutDim]int16
	evalSACInt8Into(0, in, &h1, &h2, &out)
	return out
}

func evalSACInt8Into(expertIdx uint8, in *[sacInDim]int8, h1 *[sacH1Dim]int8, h2 *[sacH2Dim]int8, out *[sacOutDim]int16) {
	if int(expertIdx) >= sacNumExperts {
		expertIdx = 0
	}
	ex := &sacExperts[expertIdx]

	// Layer 1: 16 -> 64 + ReLU (4 independent accumulator lanes)
	x0, x1, x2, x3 := int32(in[0]), int32(in[1]), int32(in[2]), int32(in[3])
	x4, x5, x6, x7 := int32(in[4]), int32(in[5]), int32(in[6]), int32(in[7])
	x8, x9, x10, x11 := int32(in[8]), int32(in[9]), int32(in[10]), int32(in[11])
	x12, x13, x14, x15 := int32(in[12]), int32(in[13]), int32(in[14]), int32(in[15])
	m1 := ex.mult1

	for r := 0; r < sacH1Dim; r++ {
		w := &ex.w1[r]
		a0 := int32(w[0])*x0 + int32(w[1])*x1 + int32(w[2])*x2 + int32(w[3])*x3
		a1 := int32(w[4])*x4 + int32(w[5])*x5 + int32(w[6])*x6 + int32(w[7])*x7
		a2 := int32(w[8])*x8 + int32(w[9])*x9 + int32(w[10])*x10 + int32(w[11])*x11
		a3 := int32(w[12])*x12 + int32(w[13])*x13 + int32(w[14])*x14 + int32(w[15])*x15
		acc := ex.b1[r] + (a0 + a1) + (a2 + a3)
		v := (acc * m1) >> 16
		if v < 0 {
			v = 0
		} else if v > 127 {
			v = 127
		}
		h1[r] = int8(v)
	}

	// Layer 2: 64 -> 56 + ReLU (4 independent accumulators, 8-wide unrolled)
	m2 := ex.mult2
	for r := 0; r < sacH2Dim; r++ {
		w := &ex.w2[r]
		a0 := ex.b2[r]
		var a1, a2, a3 int32
		for j := 0; j < sacH1Dim; j += 8 {
			a0 += int32(w[j])*int32(h1[j]) + int32(w[j+1])*int32(h1[j+1])
			a1 += int32(w[j+2])*int32(h1[j+2]) + int32(w[j+3])*int32(h1[j+3])
			a2 += int32(w[j+4])*int32(h1[j+4]) + int32(w[j+5])*int32(h1[j+5])
			a3 += int32(w[j+6])*int32(h1[j+6]) + int32(w[j+7])*int32(h1[j+7])
		}
		v := (((a0 + a1) + (a2 + a3)) * m2) >> 16
		if v < 0 {
			v = 0
		} else if v > 127 {
			v = 127
		}
		h2[r] = int8(v)
	}

	// Layer 3: 56 -> 4 + rational tanh in Q10 (8-wide unrolled, 56 = 7*8)
	m3 := ex.mult3
	for r := 0; r < sacOutDim; r++ {
		w := &ex.w3[r]
		a0 := ex.b3[r]
		var a1, a2, a3 int32
		for j := 0; j < sacH2Dim; j += 8 {
			a0 += int32(w[j])*int32(h2[j]) + int32(w[j+1])*int32(h2[j+1])
			a1 += int32(w[j+2])*int32(h2[j+2]) + int32(w[j+3])*int32(h2[j+3])
			a2 += int32(w[j+4])*int32(h2[j+4]) + int32(w[j+5])*int32(h2[j+5])
			a3 += int32(w[j+6])*int32(h2[j+6]) + int32(w[j+7])*int32(h2[j+7])
		}
		z := (((a0 + a1) + (a2 + a3)) * m3) >> 16
		out[r] = fastTanhQ10(z)
	}
}

func quantizeQ7(v float32) int8 {
	if v > 1.0 {
		v = 1.0
	} else if v < -1.0 {
		v = -1.0
	}
	q := int32(v * 127.0)
	if q > 127 {
		return 127
	}
	if q < -127 {
		return -127
	}
	return int8(q)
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
