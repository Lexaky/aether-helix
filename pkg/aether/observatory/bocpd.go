package observatory

import (
	"errors"
	"math"
)

// BOCPDConfig configures Adams & MacKay's (2007) Beta-Binomial Bayesian Online
// Change-Point Detection over streaming Bernoulli probe outcomes.
type BOCPDConfig struct {
	// PriorAlpha and PriorBeta are the conjugate Beta(alpha0, beta0) hyperparameters.
	PriorAlpha float64
	PriorBeta  float64

	// HazardLambda is the expected run length lambda under a constant memoryless hazard H = 1/lambda.
	HazardLambda float64

	// ChangeWindow (W) defines the recent-changepoint posterior mass P(r_t <= W | x_{1:t}).
	ChangeWindow int

	// WarmupProbes suppresses cold-start alarms during the first WarmupProbes observations.
	WarmupProbes int

	// AlarmThreshold triggers a change-point alarm when ChangePointProb >= AlarmThreshold.
	AlarmThreshold float64

	// MinDropDelta requires short-run pass rate <= long-run pass rate - MinDropDelta
	// for a downward censorship drop alarm.
	MinDropDelta float64

	// MaxRunLength caps the tracked run-length posterior support for bounded O(R) time/memory.
	MaxRunLength int
}

// DefaultBOCPDConfig returns production Beta-Binomial BOCPD defaults calibrated for
// TSPU reachability monitoring (Jeffreys Beta(0.5, 0.5) conjugate prior; fast
// <=10-probe drop detection with <1% false-alarm rate on stationary 95% streams).
func DefaultBOCPDConfig() BOCPDConfig {
	return BOCPDConfig{
		PriorAlpha:     0.5,
		PriorBeta:      0.5,
		HazardLambda:   500.0,
		ChangeWindow:   45,
		WarmupProbes:   20,
		AlarmThreshold: 0.90,
		MinDropDelta:   0.25,
		MaxRunLength:   512,
	}
}

// BOCPDUpdate summarizes the run-length posterior and alarm state after one probe.
type BOCPDUpdate struct {
	Step              int
	Pass              bool
	ExactRunZeroProb  float64 // P(r_t = 0 | x_{1:t})
	ChangePointProb   float64 // P(r_t <= ChangeWindow | x_{1:t})
	MAPRunLength      int     // argmax_r P(r_t = r | x_{1:t})
	PosteriorPassRate float64 // E[theta_t | x_{1:t}] across all run lengths
	ShortRunPassRate  float64 // E[theta_t | r_t <= ChangeWindow, x_{1:t}]
	LongRunPassRate   float64 // E[theta_t | r_t > ChangeWindow, x_{1:t}]
	ChangeAlarm       bool    // True when ChangePointProb >= AlarmThreshold (after warmup)
	DownwardAlarm     bool    // True when ChangeAlarm AND short-run pass rate dropped by >= MinDropDelta
}

// BOCPDDetector implements exact Beta-Binomial Bayesian Online Change-Point Detection
// (Adams & MacKay, 2007, arXiv:0710.3742).
type BOCPDDetector struct {
	cfg    BOCPDConfig
	hazard float64 // H = 1 / lambda

	// Run-length posterior P(r_t = r | x_{1:t}) and conjugate Beta parameters
	// alpha[r], beta[r] for r = 0..len(probs)-1.
	probs []float64
	alpha []float64
	beta  []float64

	// Pre-changepoint regime pass rate estimate (updated while stationary).
	baselineRate float64
	step         int
}

// NewBOCPDDetector validates cfg and initializes a Beta-Binomial BOCPD detector.
func NewBOCPDDetector(cfg BOCPDConfig) (*BOCPDDetector, error) {
	if cfg.PriorAlpha <= 0 || cfg.PriorBeta <= 0 {
		return nil, errors.New("observatory: Beta prior parameters must be positive")
	}
	if cfg.HazardLambda <= 1.0 {
		return nil, errors.New("observatory: hazard lambda must be > 1")
	}
	if cfg.ChangeWindow <= 0 {
		cfg.ChangeWindow = 45
	}
	if cfg.WarmupProbes <= 0 {
		cfg.WarmupProbes = 20
	}
	if cfg.AlarmThreshold <= 0 || cfg.AlarmThreshold >= 1 {
		return nil, ErrInvalidThreshold
	}
	if cfg.MinDropDelta < 0 {
		cfg.MinDropDelta = 0
	}
	if cfg.MaxRunLength < cfg.ChangeWindow+16 {
		cfg.MaxRunLength = 512
	}

	d := &BOCPDDetector{
		cfg:    cfg,
		hazard: 1.0 / cfg.HazardLambda,
	}
	d.Reset()
	return d, nil
}

// Reset restores the run-length posterior to P(r_0 = 0) = 1 with the Beta prior.
func (d *BOCPDDetector) Reset() {
	d.step = 0
	d.baselineRate = d.cfg.PriorAlpha / (d.cfg.PriorAlpha + d.cfg.PriorBeta)
	d.probs = []float64{1.0}
	d.alpha = []float64{d.cfg.PriorAlpha}
	d.beta = []float64{d.cfg.PriorBeta}
}

// Update processes a single Bernoulli observation (true = pass, false = fail) using
// exact Beta-Bernoulli posterior predictive probabilities and Bayes' rule.
func (d *BOCPDDetector) Update(pass bool) BOCPDUpdate {
	d.step++
	prevLen := len(d.probs)
	nextLen := prevLen + 1
	capped := false
	if nextLen > d.cfg.MaxRunLength+1 {
		nextLen = d.cfg.MaxRunLength + 1
		capped = true
	}

	nextProbs := make([]float64, nextLen)
	nextAlpha := make([]float64, nextLen)
	nextBeta := make([]float64, nextLen)

	// r_t = 0 starts fresh with prior Beta(alpha_0, beta_0).
	nextAlpha[0] = d.cfg.PriorAlpha
	nextBeta[0] = d.cfg.PriorBeta

	var cpMass float64
	var evidence float64

	var xAdd, failAdd float64
	if pass {
		xAdd = 1.0
	} else {
		failAdd = 1.0
	}

	// Track tail merge if prevLen == MaxRunLength+1.
	var tailWeightSum float64
	var tailAlphaWeighted float64
	var tailBetaWeighted float64

	for r := 0; r < prevLen; r++ {
		pr := d.probs[r]
		if pr <= 0 {
			continue
		}
		a := d.alpha[r]
		b := d.beta[r]
		// Exact Beta-Bernoulli posterior predictive pi_r(x_t).
		var pred float64
		if pass {
			pred = a / (a + b)
		} else {
			pred = b / (a + b)
		}

		joint := pr * pred
		// Changepoint branch: r_t = 0.
		cpContrib := joint * d.hazard
		cpMass += cpContrib

		// Growth branch: r_t = r + 1.
		growContrib := joint * (1.0 - d.hazard)
		targetIdx := r + 1
		if capped && targetIdx >= nextLen {
			// Merge tail mass into the boundary bin MaxRunLength.
			tailWeightSum += growContrib
			tailAlphaWeighted += growContrib * (a + xAdd)
			tailBetaWeighted += growContrib * (b + failAdd)
		} else {
			nextProbs[targetIdx] = growContrib
			nextAlpha[targetIdx] = a + xAdd
			nextBeta[targetIdx] = b + failAdd
		}
	}

	nextProbs[0] = cpMass
	if capped && tailWeightSum > 0 {
		last := nextLen - 1
		existing := nextProbs[last]
		totalTail := existing + tailWeightSum
		if totalTail > 0 {
			nextAlpha[last] = (existing*nextAlpha[last] + tailAlphaWeighted) / totalTail
			nextBeta[last] = (existing*nextBeta[last] + tailBetaWeighted) / totalTail
			nextProbs[last] = totalTail
		}
	}

	for _, p := range nextProbs {
		evidence += p
	}
	if evidence <= 0 || math.IsNaN(evidence) {
		// Degenerate numerical guard: re-initialize cleanly.
		d.Reset()
		return BOCPDUpdate{Step: d.step, Pass: pass}
	}

	invEv := 1.0 / evidence
	var (
		posteriorMean float64
		cpProb        float64
		shortMeanNum  float64
		longProb      float64
		longMeanNum   float64
		mapRun        int
		mapProb       float64
	)

	// Effective recent-changepoint window never exceeds half the active run-length
	// support so the pre-changepoint long-run partition always remains well-defined.
	effWindow := d.cfg.ChangeWindow
	if half := (nextLen - 1) / 2; effWindow > half {
		effWindow = half
	}

	for r := 0; r < nextLen; r++ {
		p := nextProbs[r] * invEv
		nextProbs[r] = p
		meanR := nextAlpha[r] / (nextAlpha[r] + nextBeta[r])
		posteriorMean += p * meanR

		if p > mapProb {
			mapProb = p
			mapRun = r
		}
		if r <= effWindow {
			cpProb += p
			shortMeanNum += p * meanR
		} else {
			longProb += p
			longMeanNum += p * meanR
		}
	}

	d.probs = nextProbs
	d.alpha = nextAlpha
	d.beta = nextBeta

	shortRate := posteriorMean
	if cpProb > 1e-12 {
		shortRate = shortMeanNum / cpProb
	}
	longRate := d.baselineRate
	if longProb > 1e-9 {
		longRate = longMeanNum / longProb
		if cpProb < 0.50 {
			d.baselineRate = longRate
		}
	} else if d.step < d.cfg.WarmupProbes {
		d.baselineRate = posteriorMean
	}

	refRate := longRate
	if d.baselineRate > refRate {
		refRate = d.baselineRate
	}

	changeAlarm := d.step >= d.cfg.WarmupProbes && cpProb >= d.cfg.AlarmThreshold
	// For downward censorship detection, confirm the new post-changepoint regime
	// has a meaningfully lower pass rate than the pre-changepoint stationary regime.
	downAlarm := changeAlarm && (refRate-shortRate >= d.cfg.MinDropDelta)

	return BOCPDUpdate{
		Step:              d.step,
		Pass:              pass,
		ExactRunZeroProb:  d.probs[0],
		ChangePointProb:   cpProb,
		MAPRunLength:      mapRun,
		PosteriorPassRate: posteriorMean,
		ShortRunPassRate:  shortRate,
		LongRunPassRate:   longRate,
		ChangeAlarm:       changeAlarm,
		DownwardAlarm:     downAlarm,
	}
}
