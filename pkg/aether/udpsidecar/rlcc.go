package udpsidecar

import (
	"math"
	"sync"
)

// =============================================================================
// Helix v8.3 Direction D: Bounded BBRv3 + Hybrid SW-RLNC Congestion Controller
//
// Empirical Direction D evaluation (docs/research/experiments/D-2026-12-26.md)
// applied the pre-committed V2 §7 decision rule:
//   - Fair D1-D3 packet-level eval (equal 1.15x target, 4.5x residual-loss penalty):
//     BBRv3+SW-RLNC beat retrained Olympus 6->16->3 MLP on held-out regimes
//     (+0.3543 vs +0.2355; handover residual loss 5.41% vs 14.32%).
//   - Real Go BulkStream WAN emulator (D4, 4 regimes):
//     Olympus MLP trailed BBRv3+SW-RLNC by -6.29% mean goodput (7.04 vs 7.51 Mbps),
//     failing the >= +10% survival bar.
//   - Shared bottleneck with RFC 9438 TCP CUBIC (D5):
//     BBRv3+SW-RLNC achieved Jain=0.989 (TCP share 55.4%, 0 queue drops) vs Brutal
//     Jain=0.625 (TCP share 11.3%, 617 queue drops).
//
// Therefore the opaque 652-byte MLP weight table (rlcc_weights.go) was removed
// and replaced with this zero-allocation, deterministic BBRv3+SW-RLNC heuristic
// behind the same Safety Shield invariants.
// =============================================================================

// CCState captures one ACK-window network observation for the rate controller.
type CCState struct {
	SRTTUs        int64   // Smoothed RTT (microseconds)
	MinRTTUs      int64   // Running minimum base RTT (microseconds)
	LossRate      float64 // Measured loss fraction [0..1]
	Burstiness    float64 // Burst indicator [0..1] (0.0=none, 0.5=isolated OOO, 1.0=burst >=2)
	DeliveryRatio float64 // Useful source delivery fraction (1 - loss) / (1 + fecOH) [0..1.5]
	QueueTrendMs  float64 // Change in estimated queueing delay (ms) since last window
	FECOverhead   float64 // Current active FEC redundancy ratio [0..0.45]
}

// CCAction is the safety-shielded control output emitted by the rate controller.
type CCAction struct {
	PacingMultiplier float64 // Multiplier applied to BulkStream targetBps [0.35..1.50]
	FECRedundancy    float64 // Target SW-RLNC redundancy ratio [0.0..0.42]
	RLNCWindow       int     // Recommended SW-RLNC sliding window size [6..20]
	ShieldTriggered  bool    // True if the safety shield clamped or overrode an extreme state
}

// OlympusController runs deterministic BBRv3-style pacing + Hybrid SW-RLNC sizing
// guarded by hard Safety Shield operational bounds. The exported type name is kept
// for API compatibility after removing the opaque MLP weights in Direction D.
type OlympusController struct {
	mu          sync.Mutex
	pacingMult  float64
	lastQueueMs float64
	minRTTUs    int64
	shieldTrips int64
	updates     int64
}

// NewOlympusController creates a deployment-ready bounded BBRv3+SW-RLNC controller.
func NewOlympusController() *OlympusController {
	return &OlympusController{
		pacingMult: 1.0,
	}
}

// OlympusWeightBytes returns 0: Direction D replaced the 652-byte MLP weight table
// with a deterministic BBRv3+SW-RLNC heuristic (docs/research/experiments/D-2026-12-26.md).
func OlympusWeightBytes() int {
	return 0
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

// Step ingests one ACK telemetry snapshot and computes the next safety-shielded CCAction
// with zero heap allocations.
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
	if math.IsNaN(qTrend) || math.IsInf(qTrend, 0) {
		qTrend = 0
	}
	if qTrend == 0 && c.updates > 1 {
		qTrend = queueMs - c.lastQueueMs
	}
	c.lastQueueMs = queueMs

	loss := clampF64(st.LossRate, 0.0, 1.0)
	burst := clampF64(st.Burstiness, 0.0, 1.0)

	// 1. Deterministic BBRv3-style queue-aware pacing multiplier:
	//    - Drain queue whenever SRTT > 1.35*minRTT or queue is growing rapidly (> 8 ms/step).
	//    - Back off smoothly under sustained non-trivial loss (> 8%) so we never starve TCP.
	//    - Hold high utilization on clean uncongested links and probe periodically.
	rawMult := c.pacingMult
	switch {
	case srttUs > baseUs*4 || loss >= 0.30:
		rawMult *= 0.80
	case float64(srttUs) > float64(baseUs)*1.35 || qTrend > 8.0:
		rawMult *= 0.88
	case loss > 0.08:
		rawMult *= 0.92
	case loss < 0.005 && queueMs < 10.0:
		rawMult = math.Max(0.95, rawMult*1.05)
	case c.updates%8 == 0:
		rawMult *= 1.08
	default:
		rawMult *= 1.02
	}

	// 2. Deterministic Hybrid Block / SW-RLNC FEC sizing anchored on empirical crossover p* = 0.030.
	fecRed := 0.0
	rlncWin := 8
	if loss >= CrossoverLossThreshold || burst >= 0.5 {
		fecRed = clampF64(loss*1.35+0.06, 0.10, 0.42)
		if burst >= 0.5 {
			rlncWin = 14
		} else {
			rlncWin = 12
		}
		if loss >= 0.15 && burst >= 0.9 {
			rlncWin = 16
		}
	} else if loss >= 0.01 {
		fecRed = 1.0 / 6.0
		rlncWin = 10
	}

	// 3. Safety Shield: enforce hard operational invariants on every input (including NaN/Inf).
	shield := false
	if srttUs > baseUs*4 || loss >= 0.30 {
		shield = true
		if rawMult > 0.75 {
			rawMult = 0.75
		}
		if fecRed < 0.25 {
			fecRed = 0.25
		}
	}
	if loss < 0.005 && queueMs < 10.0 {
		if rawMult < 0.85 {
			rawMult = 0.85
			shield = true
		}
		if burst < 0.05 && fecRed > 0.0 {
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
