// Package observatory implements Approaches N25 and N26 for Aether-Helix v6.0:
//
//   - N25 (TSPU Observatory): Page's (1954) exact Bernoulli LLR CUSUM detector and
//     Adams & MacKay's (2007) Beta-Binomial Bayesian Online Change-Point Detection
//     (BOCPD) over streaming reachability probes, emitting automated policy-switch
//     recommendations (signed WATER v2 WATM hot-swap or carrier failover).
//   - N26 (Pre-Registration Experiment Power Calculator): exact normal-approximation
//     sample size calculation (unpooled & Fleiss pooled), Wilson 95% confidence
//     intervals, and two-proportion z-test p-values.
package observatory

import (
	"errors"
	"math"
)

var (
	ErrInvalidRate      = errors.New("observatory: probability parameter must lie strictly in (0, 1)")
	ErrInvalidThreshold = errors.New("observatory: alarm threshold must be positive")
	ErrInvalidAlpha     = errors.New("observatory: alpha must lie strictly in (0, 1)")
	ErrInvalidPower     = errors.New("observatory: statistical power must lie strictly in (0, 1)")
	ErrEqualProportions = errors.New("observatory: p1 and p2 must differ to compute sample size")
	ErrInvalidCounts    = errors.New("observatory: invalid trial or success counts")
)

// CUSUMConfig configures Page's (1954) Bernoulli Log-Likelihood Ratio CUSUM detector.
type CUSUMConfig struct {
	// BaselinePassRate (p0) is the nominal in-control pass rate (e.g. 0.95).
	BaselinePassRate float64

	// DegradedPassRate (p1 < p0) is the alternative pass rate for downward drop detection (e.g. 0.40).
	DegradedPassRate float64

	// RecoveryPassRate (p1_up > p0) is the alternative pass rate for upward shift detection (optional).
	RecoveryPassRate float64

	// DownwardThreshold (h_down) triggers a downward drop alarm when C_down >= h_down.
	DownwardThreshold float64

	// UpwardThreshold (h_up) triggers an upward shift alarm when C_up >= h_up (if TwoSided).
	UpwardThreshold float64

	// TwoSided enables simultaneous monitoring for upward shifts (e.g. carrier recovery).
	TwoSided bool
}

// DefaultCUSUMConfig returns production TSPU drop-detection defaults calibrated for
// p0=0.95 baseline: detects 95%->25% collapse in ~5 probes with <0.5% false alarms.
func DefaultCUSUMConfig() CUSUMConfig {
	return CUSUMConfig{
		BaselinePassRate:  0.95,
		DegradedPassRate:  0.40,
		RecoveryPassRate:  0.99,
		DownwardThreshold: 8.5,
		UpwardThreshold:   8.5,
		TwoSided:          true,
	}
}

// CUSUMUpdate reports the detector state after ingesting one Bernoulli probe outcome.
type CUSUMUpdate struct {
	Step              int
	Pass              bool
	DownwardStat      float64
	UpwardStat        float64
	DownwardAlarm     bool
	UpwardAlarm       bool
	EmpiricalPassRate float64
}

// CUSUMDetector implements Page's (1954) optimal Bernoulli LLR CUSUM detector.
type CUSUMDetector struct {
	cfg CUSUMConfig

	// Precomputed exact Bernoulli LLR increments.
	downPassLLR float64 // ln(p1 / p0) < 0
	downFailLLR float64 // ln((1 - p1) / (1 - p0)) > 0
	upPassLLR   float64 // ln(p1_up / p0) > 0
	upFailLLR   float64 // ln((1 - p1_up) / (1 - p0)) < 0

	cDown     float64
	cUp       float64
	step      int
	passCount int
}

// NewCUSUMDetector validates cfg and constructs a Bernoulli LLR CUSUM detector.
func NewCUSUMDetector(cfg CUSUMConfig) (*CUSUMDetector, error) {
	if cfg.BaselinePassRate <= 0 || cfg.BaselinePassRate >= 1 {
		return nil, ErrInvalidRate
	}
	if cfg.DegradedPassRate <= 0 || cfg.DegradedPassRate >= cfg.BaselinePassRate {
		return nil, ErrInvalidRate
	}
	if cfg.DownwardThreshold <= 0 {
		return nil, ErrInvalidThreshold
	}

	d := &CUSUMDetector{
		cfg:         cfg,
		downPassLLR: math.Log(cfg.DegradedPassRate / cfg.BaselinePassRate),
		downFailLLR: math.Log((1 - cfg.DegradedPassRate) / (1 - cfg.BaselinePassRate)),
	}

	if cfg.TwoSided {
		if cfg.RecoveryPassRate <= cfg.BaselinePassRate || cfg.RecoveryPassRate >= 1 {
			// Default recovery target midpoint between p0 and 1 if unspecified
			cfg.RecoveryPassRate = cfg.BaselinePassRate + 0.5*(1-cfg.BaselinePassRate)
			d.cfg.RecoveryPassRate = cfg.RecoveryPassRate
		}
		if cfg.UpwardThreshold <= 0 {
			d.cfg.UpwardThreshold = cfg.DownwardThreshold
		}
		d.upPassLLR = math.Log(d.cfg.RecoveryPassRate / cfg.BaselinePassRate)
		d.upFailLLR = math.Log((1 - d.cfg.RecoveryPassRate) / (1 - cfg.BaselinePassRate))
	}

	return d, nil
}

// Update ingests a single Bernoulli probe outcome (true = pass, false = fail)
// and returns the updated CUSUM statistics and alarm flags.
func (d *CUSUMDetector) Update(pass bool) CUSUMUpdate {
	d.step++
	if pass {
		d.passCount++
		d.cDown = math.Max(0, d.cDown+d.downPassLLR)
		if d.cfg.TwoSided {
			d.cUp = math.Max(0, d.cUp+d.upPassLLR)
		}
	} else {
		d.cDown = math.Max(0, d.cDown+d.downFailLLR)
		if d.cfg.TwoSided {
			d.cUp = math.Max(0, d.cUp+d.upFailLLR)
		}
	}

	return CUSUMUpdate{
		Step:              d.step,
		Pass:              pass,
		DownwardStat:      d.cDown,
		UpwardStat:        d.cUp,
		DownwardAlarm:     d.cDown >= d.cfg.DownwardThreshold,
		UpwardAlarm:       d.cfg.TwoSided && d.cUp >= d.cfg.UpwardThreshold,
		EmpiricalPassRate: float64(d.passCount) / float64(d.step),
	}
}

// Reset clears accumulated CUSUM state after a policy switch or epoch reset.
func (d *CUSUMDetector) Reset() {
	d.cDown = 0
	d.cUp = 0
	d.step = 0
	d.passCount = 0
}

// DownwardStat returns the current downward CUSUM statistic C_t^down.
func (d *CUSUMDetector) DownwardStat() float64 {
	return d.cDown
}

// UpwardStat returns the current upward CUSUM statistic C_t^up.
func (d *CUSUMDetector) UpwardStat() float64 {
	return d.cUp
}
