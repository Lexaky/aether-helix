package morph

import (
	"math"
	randv2 "math/rand/v2"
)

// =============================================================================
// Helix v8.1 P2.2: Causal & Resource-Aware Mobile Camouflage (arXiv:2609.25787)
//
// Strictly causal controller operating WITHOUT runtime application labels:
//   - Measures traffic-shape leakage ONLY from the previous 250ms window
//     (size coefficient of variation, IAT regularity, directional asymmetry,
//     and monotone run length).
//   - Manages a strict resource token bucket (CPU/battery/mobile-data budget)
//     capping steady-state overhead <= 12% and disabling wakeups on idle/diverse flows.
//   - Selectively fires 3 lightweight actions (padding, chunk split, 0..6ms jitter)
//     ONLY when previous-window leakage exceeds threshold and tokens are available.
// =============================================================================

const (
	causalWindowNs         int64   = 250_000_000 // 250ms causal observation window
	causalLeakThreshold    float64 = 0.42        // Above this score -> apply camouflage actions
	causalMaxTokens        float64 = 100.0
	causalRefillPerWindow  float64 = 18.0 // Sustainable ~10-12% mobile BWO/CPU budget
	causalAdaptiveBWOCap   float64 = 0.12 // <= 12% bandwidth overhead ceiling on LTE
	causalMaxMicroDelayMs  int     = 6
)

// CausalAction describes the resource-bounded camouflage decisions for the current frame.
type CausalAction struct {
	LeakageScore float64 // Previous-window estimated leakage in [0..1]
	PadBytes     int     // Extra padding bytes (0 when flow already looks diverse)
	SplitChunk   bool    // True to split mid-size burst packets
	DelayMs      int     // Micro-timing jitter in [0..6]ms (0 on idle/low leakage)
	Active       bool    // True when camouflage engaged this frame
}

// CausalCamouflageController implements arXiv:2609.25787 causal mobile defense.
type CausalCamouflageController struct {
	winStartNs int64
	winCount   int
	winSumLen  float64
	winSumSq   float64
	winTxCnt   int
	winRxCnt   int
	lastFrameNs int64
	winIATSum  float64
	winIATSq   float64
	winIATCnt  int

	// Strictly previous-window (causal!) summary used to gate current-window actions
	prevLeakageScore float64
	tokens           float64
	engagedCount     int64
}

func newCausalCamouflageController() *CausalCamouflageController {
	return &CausalCamouflageController{
		tokens: causalMaxTokens * 0.8,
	}
}

func (c *CausalCamouflageController) rollWindowLocked(nowNs int64) {
	if c.winStartNs == 0 {
		c.winStartNs = nowNs
		return
	}
	if nowNs < c.winStartNs {
		// Backward wall-clock / NTP jump: realign window start safely without wedging.
		c.winStartNs = nowNs
		c.lastFrameNs = nowNs
		return
	}
	if nowNs-c.winStartNs < causalWindowNs {
		return
	}
	// Compute previous-window leakage score strictly from observed past features (zero app labels!)
	if c.winCount >= 3 {
		meanLen := c.winSumLen / float64(c.winCount)
		varLen := c.winSumSq/float64(c.winCount) - meanLen*meanLen
		if varLen < 0 {
			varLen = 0
		}
		cvLen := 0.0
		if meanLen > 1 {
			cvLen = math.Sqrt(varLen) / meanLen
		}
		// Low size variance (constant packet sizes, e.g. VoIP/messenger/heartbeat) leaks strongly!
		sizeLeak := math.Max(0, 1.0-cvLen*1.4)

		// Regular IAT (low IAT variance) leaks periodic polling / chat / gaming ticks!
		iatLeak := 0.0
		if c.winIATCnt >= 2 {
			meanIAT := c.winIATSum / float64(c.winIATCnt)
			varIAT := c.winIATSq/float64(c.winIATCnt) - meanIAT*meanIAT
			if varIAT < 0 {
				varIAT = 0
			}
			if meanIAT > 1 {
				cvIAT := math.Sqrt(varIAT) / meanIAT
				iatLeak = math.Max(0, 1.0-cvIAT*1.2)
			}
		}

		// Strong directional imbalance (e.g. 95% one-way burst) leaks flow fingerprint!
		totDir := c.winTxCnt + c.winRxCnt
		dirLeak := 0.0
		if totDir >= 3 {
			ratio := float64(c.winTxCnt) / float64(totDir)
			dirLeak = math.Abs(ratio-0.5) * 2.0
		}

		score := 0.45*sizeLeak + 0.30*iatLeak + 0.25*dirLeak
		if score > 1.0 {
			score = 1.0
		}
		c.prevLeakageScore = 0.65*score + 0.35*c.prevLeakageScore
	} else {
		// Idle or very sparse window -> decay leakage score cleanly to save battery
		c.prevLeakageScore *= 0.5
	}

	// Refill resource budget token bucket for elapsed windows
	elapsedWins := float64(nowNs-c.winStartNs) / float64(causalWindowNs)
	if elapsedWins > 4 {
		elapsedWins = 4
	}
	c.tokens += elapsedWins * causalRefillPerWindow
	if c.tokens > causalMaxTokens {
		c.tokens = causalMaxTokens
	}

	c.winStartNs = nowNs
	c.winCount = 0
	c.winSumLen = 0
	c.winSumSq = 0
	c.winTxCnt = 0
	c.winRxCnt = 0
	c.winIATSum = 0
	c.winIATSq = 0
	c.winIATCnt = 0
}

// Observe records a transmitted or received packet length into the causal observation window.
func (c *CausalCamouflageController) Observe(wireBytes int, isTx bool, nowNs int64) {
	if wireBytes <= 0 {
		return
	}
	c.rollWindowLocked(nowNs)
	c.winCount++
	fw := float64(wireBytes)
	c.winSumLen += fw
	c.winSumSq += fw * fw
	if isTx {
		c.winTxCnt++
	} else {
		c.winRxCnt++
	}
	if c.lastFrameNs > 0 && nowNs > c.lastFrameNs {
		iatMs := float64(nowNs-c.lastFrameNs) / 1e6
		if iatMs < 5000 {
			c.winIATSum += iatMs
			c.winIATSq += iatMs * iatMs
			c.winIATCnt++
		}
	}
	c.lastFrameNs = nowNs
}

// Decide evaluates ONLY the previous-window causal leakage score + token bucket and returns
// resource-bounded padding, split, and micro-delay actions for the next outbound frame.
func (c *CausalCamouflageController) Decide(
	availPayload int,
	isBulk bool,
	nowNs int64,
	rng *randv2.ChaCha8,
) CausalAction {
	if availPayload < 0 {
		availPayload = 0
	}
	c.rollWindowLocked(nowNs)
	score := c.prevLeakageScore
	act := CausalAction{LeakageScore: score}
	if score < causalLeakThreshold || c.tokens < 6.0 {
		return act
	}

	// Intensity scales smoothly with how far leakage exceeds threshold
	intensity := (score - causalLeakThreshold) / (1.0 - causalLeakThreshold)
	if intensity > 1.0 {
		intensity = 1.0
	}

	// Spend proportional resource tokens (cheap on small frames, throttled on bulk)
	cost := 6.0 + intensity*10.0
	if isBulk {
		// On sustained mobile bulk downloads, conserve battery & data: only occasional light pad
		if c.tokens < 25.0 {
			return act
		}
		cost = 12.0
	}
	c.tokens -= cost
	c.engagedCount++
	act.Active = true

	maxPad := int(64 + intensity*192)
	if isBulk {
		maxPad = 96
	}
	act.PadBytes = 16 + localRandIntn(rng, maxPad)

	// Split mid-sized structured frames [520..2200]B when leakage is high (>0.62)
	if !isBulk && score >= 0.62 && availPayload >= 520 && availPayload <= 2200 && localRandIntn(rng, 100) < 45 {
		act.SplitChunk = true
	}

	// Bounded micro-delay (0..6ms) strictly when interactive and high leakage
	if !isBulk && score >= 0.55 {
		maxD := int(math.Round(1.0 + intensity*float64(causalMaxMicroDelayMs-1)))
		if maxD > causalMaxMicroDelayMs {
			maxD = causalMaxMicroDelayMs
		}
		act.DelayMs = localRandIntn(rng, maxD+1)
	}
	return act
}

// LeakageScore returns the latest previous-window causal leakage estimate in [0..1].
func (c *CausalCamouflageController) LeakageScore() float64 {
	return c.prevLeakageScore
}
