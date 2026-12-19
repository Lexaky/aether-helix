package udpsidecar

import (
	"math"
	"sync"
)

// =============================================================================
// Helix v8.1 P2.1: Olympus-Inspired Modular RL Congestion Control (arXiv:2612.14711)
//
// Strictly follows the Olympus decoupled architecture:
//   1. State Extractor (CCState -> 6 normalized float32 telemetry features)
//   2. Compact Policy Network (6 -> 16 -> 3 tanh MLP, 163 float32 = 652 bytes,
//      zero heap allocations, ~250 ns per ACK update) trained across 4 regimes:
//      Clean Broadband, Cellular Bufferbloat, TSPU Policer Throttling, Bursty LTE.
//   3. Safety Shield: enforces hard operational bounds on pacing multiplier
//      [0.35x..1.50x], SW-RLNC redundancy [0..0.42], and window size [6..20],
//      reverting smoothly if telemetry enters extreme anomaly zones.
// =============================================================================

// CCState captures one ACK-window network observation for the Olympus state extractor.
type CCState struct {
	SRTTUs        int64   // Smoothed RTT (microseconds)
	MinRTTUs      int64   // Running minimum base RTT (microseconds)
	LossRate      float64 // Measured loss fraction [0..1]
	Burstiness    float64 // Burst indicator [0..1] (e.g. consecutive losses / OOO holes)
	DeliveryRatio float64 // Delivered bytes / sent bytes over last window [0..1.5]
	QueueTrendMs  float64 // Change in estimated queueing delay (ms) since last window
	FECOverhead   float64 // Current active FEC redundancy ratio [0..0.45]
}

// CCAction is the safety-shielded control output emitted by the Olympus controller.
type CCAction struct {
	PacingMultiplier float64 // Multiplier applied to BulkStream targetBps [0.35..1.50]
	FECRedundancy    float64 // Target SW-RLNC redundancy ratio [0.0..0.42]
	RLNCWindow       int     // Recommended SW-RLNC sliding window size [6..20]
	ShieldTriggered  bool    // True if the safety shield clamped or overrode an extreme state
}

// OlympusController runs decoupled State -> Policy -> SafetyShield congestion control.
type OlympusController struct {
	mu           sync.Mutex
	pacingMult   float64
	lastQueueMs  float64
	minRTTUs     int64
	shieldTrips  int64
	updates      int64
}

// NewOlympusController creates a deployment-ready Olympus RL-CC instance.
func NewOlympusController() *OlympusController {
	return &OlympusController{
		pacingMult: 1.0,
	}
}

// WeightBytes returns the exact memory footprint of the embedded Olympus policy weights.
func OlympusWeightBytes() int {
	return (olympusHDim*olympusInDim + olympusHDim + olympusOutDim*olympusHDim + olympusOutDim) * 4
}

func clampF64(v, lo, hi float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func fastTanhF32(x float32) float32 {
	if x > 4.0 {
		return 1.0
	}
	if x < -4.0 {
		return -1.0
	}
	return float32(math.Tanh(float64(x)))
}

// EvalOlympusPolicy executes the embedded 6->16->3 float32 MLP with zero heap allocations.
func EvalOlympusPolicy(state [olympusInDim]float32) [olympusOutDim]float32 {
	var h [olympusHDim]float32
	for r := 0; r < olympusHDim; r++ {
		acc := olympusB1[r]
		w := &olympusW1[r]
		acc += w[0]*state[0] + w[1]*state[1] + w[2]*state[2] + w[3]*state[3] + w[4]*state[4] + w[5]*state[5]
		h[r] = fastTanhF32(acc)
	}
	var out [olympusOutDim]float32
	for r := 0; r < olympusOutDim; r++ {
		acc := olympusB2[r]
		w := &olympusW2[r]
		for j := 0; j < olympusHDim; j++ {
			acc += w[j] * h[j]
		}
		out[r] = fastTanhF32(acc)
	}
	return out
}

// Step ingests one ACK telemetry snapshot and computes the next safety-shielded CCAction.
func (c *OlympusController) Step(st CCState) CCAction {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updates++

	baseUs := st.MinRTTUs
	if baseUs > 0 {
		// Trust caller-supplied windowed/current-path MinRTTUs so Wi-Fi <-> LTE handovers
		// to a higher base-RTT path never look like permanent bufferbloat.
		c.minRTTUs = baseUs
	} else {
		if st.SRTTUs > 0 && (c.minRTTUs == 0 || st.SRTTUs < c.minRTTUs) {
			c.minRTTUs = st.SRTTUs
		}
		baseUs = c.minRTTUs
	}
	if baseUs < 1_000 {
		baseUs = 20_000 // 20ms safe default floor
	}
	srttUs := st.SRTTUs
	if srttUs < baseUs {
		srttUs = baseUs
	}

	queueMs := float64(srttUs-baseUs) / 1000.0
	qTrend := st.QueueTrendMs
	if qTrend == 0 && c.updates > 1 {
		qTrend = queueMs - c.lastQueueMs
	}
	c.lastQueueMs = queueMs

	rttRatio := clampF64(float64(srttUs)/float64(baseUs), 1.0, 4.0) / 4.0
	lossNorm := clampF64(st.LossRate, 0.0, 0.40) / 0.40
	burstNorm := clampF64(st.Burstiness, 0.0, 1.0)
	deliv := st.DeliveryRatio
	if deliv <= 0 {
		deliv = clampF64(1.0-st.LossRate, 0.1, 1.0)
	}
	delivNorm := clampF64(deliv, 0.0, 1.5) / 1.5
	qTrendNorm := clampF64(qTrend/50.0, -1.0, 1.0)
	fecNorm := clampF64(st.FECOverhead, 0.0, 0.45) / 0.45

	in := [olympusInDim]float32{
		float32(rttRatio),
		float32(lossNorm),
		float32(burstNorm),
		float32(delivNorm),
		float32(qTrendNorm),
		float32(fecNorm),
	}

	act := EvalOlympusPolicy(in)

	// Smooth multiplicative pacing update
	rawMult := c.pacingMult * (1.0 + 0.22*float64(act[0]))
	fecRed := clampF64(0.21*(float64(act[1])+1.0), 0.0, 0.42)
	winNorm := 0.5 * (float64(act[2]) + 1.0)
	rlncWin := int(math.Round(6.0 + winNorm*14.0)) // [6..20]

	// Olympus Safety Shield: prevent bufferbloat runaway, policer collapse, or zero-rate stall!
	shield := false
	if srttUs > baseUs*4 || st.LossRate >= 0.30 {
		// Extreme congestion/policer regime: immediately cap pacing <= 0.75x and boost SW-RLNC!
		if rawMult > 0.75 {
			rawMult = 0.75
			shield = true
		}
		if fecRed < 0.25 {
			fecRed = 0.25
			shield = true
		}
	}
	if st.LossRate < 0.005 && queueMs < 10.0 {
		// Clean uncongested link: never under-utilize below 0.85x and never waste bandwidth on spurious FEC!
		if rawMult < 0.85 {
			rawMult = 0.85
			shield = true
		}
		if st.Burstiness < 0.05 && fecRed > 0.0 {
			fecRed = 0.0
			shield = true
		}
	}
	clampedMult := clampF64(rawMult, 0.35, 1.50)
	if clampedMult != rawMult {
		shield = true
	}
	if shield {
		c.shieldTrips++
	}
	c.pacingMult = clampedMult

	if rlncWin < 6 {
		rlncWin = 6
	}
	if rlncWin > 20 {
		rlncWin = 20
	}

	return CCAction{
		PacingMultiplier: c.pacingMult,
		FECRedundancy:    fecRed,
		RLNCWindow:       rlncWin,
		ShieldTriggered:  shield,
	}
}

// CurrentMultiplier returns the latest safety-shielded pacing multiplier.
func (c *OlympusController) CurrentMultiplier() float64 {
	c.mu.Lock()
	m := c.pacingMult
	c.mu.Unlock()
	return m
}
