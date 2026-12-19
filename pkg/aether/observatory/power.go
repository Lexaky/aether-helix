package observatory

import (
	"fmt"
	"math"
)

// NormalCDF returns the standard normal cumulative distribution function Phi(z)
// accurate to IEEE-754 float64 precision using math.Erfc.
func NormalCDF(z float64) float64 {
	return 0.5 * math.Erfc(-z/math.Sqrt2)
}

func normalPDF(z float64) float64 {
	return math.Exp(-0.5*z*z) / math.Sqrt(2*math.Pi)
}

// NormalInvCDF computes the standard normal quantile Phi^{-1}(p) for p in (0, 1)
// using Acklam's rational approximation refined by two Halley steps (full float64 precision).
func NormalInvCDF(p float64) (float64, error) {
	if p <= 0 || p >= 1 || math.IsNaN(p) {
		return 0, fmt.Errorf("%w: got %v", ErrInvalidRate, p)
	}

	const (
		a1 = -3.969683028665376e+01
		a2 = 2.209460984245205e+02
		a3 = -2.759285104469687e+02
		a4 = 1.383577518672690e+02
		a5 = -3.066479806614716e+01
		a6 = 2.506628277459239e+00

		b1 = -5.447609879822406e+01
		b2 = 1.615858368580409e+02
		b3 = -1.556989798598866e+02
		b4 = 6.680131188771972e+01
		b5 = -1.328068155288572e+01

		c1 = -7.784894002430293e-03
		c2 = -3.223964580411365e-01
		c3 = -2.400758277161838e+00
		c4 = -2.549732539343734e+00
		c5 = 4.374664141464968e+00
		c6 = 2.938163982698783e+00

		d1 = 7.784695709041462e-03
		d2 = 3.224671290700398e-01
		d3 = 2.445134137142996e+00
		d4 = 3.754408661907416e+00

		pLow  = 0.02425
		pHigh = 1.0 - pLow
	)

	var x float64
	switch {
	case p < pLow:
		q := math.Sqrt(-2 * math.Log(p))
		x = (((((c1*q+c2)*q+c3)*q+c4)*q+c5)*q + c6) / ((((d1*q+d2)*q+d3)*q+d4)*q + 1)
	case p <= pHigh:
		q := p - 0.5
		r := q * q
		x = (((((a1*r+a2)*r+a3)*r+a4)*r+a5)*r + a6) * q / (((((b1*r+b2)*r+b3)*r+b4)*r+b5)*r + 1)
	default:
		q := math.Sqrt(-2 * math.Log(1-p))
		x = -(((((c1*q+c2)*q+c3)*q+c4)*q+c5)*q + c6) / ((((d1*q+d2)*q+d3)*q+d4)*q + 1)
	}

	// Two Halley refinement iterations guarantee ~1e-15 accuracy.
	for i := 0; i < 2; i++ {
		err := NormalCDF(x) - p
		pdf := normalPDF(x)
		if pdf == 0 {
			break
		}
		u := err / pdf
		x -= u / (1 + 0.5*x*u)
	}
	return x, nil
}

// PowerPlan holds the exact N26 pre-registration sample size calculations for comparing
// two binomial pass-rate proportions p1 vs p2 at significance level alpha and power 1-beta.
type PowerPlan struct {
	P1       float64
	P2       float64
	Alpha    float64
	Power    float64
	TwoSided bool

	ZAlpha float64
	ZBeta  float64

	// Unpooled exact normal-approximation formula:
	//   n = (z_{1-alpha/2} + z_{1-beta})^2 * [p1(1-p1) + p2(1-p2)] / (p1 - p2)^2
	ExactSampleSizePerArm float64
	SampleSizePerArm      int
	TotalSampleSize       int

	// Fleiss/Kelsey pooled null-variance normal-approximation formula:
	//   n_pooled = (z_{1-alpha/2}*sqrt(2*pbar*(1-pbar)) + z_{1-beta}*sqrt(p1(1-p1)+p2(1-p2)))^2 / (p1 - p2)^2
	PooledExactSampleSizePerArm float64
	PooledSampleSizePerArm      int
	PooledTotalSampleSize       int

	// Continuity-corrected Fleiss per-arm sample size.
	ContinuityCorrectedPerArm int
}

// CalculateSampleSize computes the required per-arm sample size for a two-arm
// A/B censorship resilience experiment (Approach N26 Pre-Registration Power Calculator).
func CalculateSampleSize(p1, p2, alpha, power float64, twoSided bool) (PowerPlan, error) {
	if p1 <= 0 || p1 >= 1 || p2 <= 0 || p2 >= 1 {
		return PowerPlan{}, ErrInvalidRate
	}
	if math.Abs(p1-p2) < 1e-12 {
		return PowerPlan{}, ErrEqualProportions
	}
	if alpha <= 0 || alpha >= 1 {
		return PowerPlan{}, ErrInvalidAlpha
	}
	if power <= 0 || power >= 1 {
		return PowerPlan{}, ErrInvalidPower
	}

	alphaQuantile := 1.0 - alpha
	if twoSided {
		alphaQuantile = 1.0 - alpha/2.0
	}
	zAlpha, err := NormalInvCDF(alphaQuantile)
	if err != nil {
		return PowerPlan{}, err
	}
	zBeta, err := NormalInvCDF(power)
	if err != nil {
		return PowerPlan{}, err
	}

	delta := math.Abs(p1 - p2)
	deltaSq := delta * delta
	varSum := p1*(1-p1) + p2*(1-p2)

	// Exact normal-approx unpooled formula:
	// n = (z_{1-alpha/2} + z_{1-beta})^2 * [p1(1-p1) + p2(1-p2)] / (p1 - p2)^2
	nExact := (zAlpha + zBeta) * (zAlpha + zBeta) * varSum / deltaSq
	nCeil := int(math.Ceil(nExact))

	// Exact Fleiss pooled-null-variance formula:
	pBar := 0.5 * (p1 + p2)
	pooledNum := zAlpha*math.Sqrt(2*pBar*(1-pBar)) + zBeta*math.Sqrt(varSum)
	nPooledExact := (pooledNum * pooledNum) / deltaSq
	nPooledCeil := int(math.Ceil(nPooledExact))

	// Fleiss continuity correction:
	// n_cc = (n_pooled / 4) * (1 + sqrt(1 + 4 / (n_pooled * |p1 - p2|)))^2
	ccFactor := 1.0 + math.Sqrt(1.0+4.0/(nPooledExact*delta))
	nCC := int(math.Ceil(0.25 * nPooledExact * ccFactor * ccFactor))

	return PowerPlan{
		P1:                          p1,
		P2:                          p2,
		Alpha:                       alpha,
		Power:                       power,
		TwoSided:                    twoSided,
		ZAlpha:                      zAlpha,
		ZBeta:                       zBeta,
		ExactSampleSizePerArm:       nExact,
		SampleSizePerArm:            nCeil,
		TotalSampleSize:             2 * nCeil,
		PooledExactSampleSizePerArm: nPooledExact,
		PooledSampleSizePerArm:      nPooledCeil,
		PooledTotalSampleSize:       2 * nPooledCeil,
		ContinuityCorrectedPerArm:   nCC,
	}, nil
}

// ConfidenceInterval represents a binomial proportion confidence interval.
type ConfidenceInterval struct {
	Point      float64
	Lower      float64
	Upper      float64
	Confidence float64
	Successes  int
	Trials     int
}

// WilsonCI computes the exact Wilson (1927) score confidence interval for k successes in n trials.
func WilsonCI(successes, trials int, confidence float64) (ConfidenceInterval, error) {
	if trials <= 0 || successes < 0 || successes > trials {
		return ConfidenceInterval{}, ErrInvalidCounts
	}
	if confidence <= 0 || confidence >= 1 {
		return ConfidenceInterval{}, ErrInvalidAlpha
	}
	z, err := NormalInvCDF(1.0 - (1.0-confidence)/2.0)
	if err != nil {
		return ConfidenceInterval{}, err
	}

	n := float64(trials)
	pHat := float64(successes) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := (pHat + z2/(2.0*n)) / denom
	halfWidth := (z / denom) * math.Sqrt(pHat*(1.0-pHat)/n+z2/(4.0*n*n))

	low := math.Max(0.0, center-halfWidth)
	high := math.Min(1.0, center+halfWidth)

	return ConfidenceInterval{
		Point:      pHat,
		Lower:      low,
		Upper:      high,
		Confidence: confidence,
		Successes:  successes,
		Trials:     trials,
	}, nil
}

// WilsonCI95 returns the 95% Wilson score confidence interval.
func WilsonCI95(successes, trials int) (ConfidenceInterval, error) {
	return WilsonCI(successes, trials, 0.95)
}

// ZTestResult holds the full inference results of a two-proportion z-test.
type ZTestResult struct {
	P1             float64
	P2             float64
	Diff           float64 // P1 - P2
	PooledP        float64
	StdErrPooled   float64
	ZStat          float64
	PValueTwoSided float64
	PValueGreater  float64 // H1: p1 > p2
	PValueLess     float64 // H1: p1 < p2
	Alpha          float64
	Significant    bool
	Arm1CI95       ConfidenceInterval
	Arm2CI95       ConfidenceInterval
	DiffCI95       [2]float64
}

// TwoProportionZTest performs an exact pooled two-proportion z-test comparing
// arm 1 (k1/n1) against arm 2 (k2/n2), returning z-statistic, two-sided and
// one-sided p-values, and Wilson 95% CIs for both arms.
func TwoProportionZTest(k1, n1, k2, n2 int, alpha float64) (ZTestResult, error) {
	if n1 <= 0 || n2 <= 0 || k1 < 0 || k1 > n1 || k2 < 0 || k2 > n2 {
		return ZTestResult{}, ErrInvalidCounts
	}
	if alpha <= 0 || alpha >= 1 {
		return ZTestResult{}, ErrInvalidAlpha
	}

	ci1, err := WilsonCI95(k1, n1)
	if err != nil {
		return ZTestResult{}, err
	}
	ci2, err := WilsonCI95(k2, n2)
	if err != nil {
		return ZTestResult{}, err
	}

	p1 := float64(k1) / float64(n1)
	p2 := float64(k2) / float64(n2)
	diff := p1 - p2
	pPool := float64(k1+k2) / float64(n1+n2)
	sePool := math.Sqrt(pPool * (1.0 - pPool) * (1.0/float64(n1) + 1.0/float64(n2)))

	var z float64
	if sePool > 0 {
		z = diff / sePool
	}
	pTwoSided := math.Erfc(math.Abs(z) / math.Sqrt2)
	pGreater := 1.0 - NormalCDF(z)
	pLess := NormalCDF(z)

	// Newcombe-Wilson 95% confidence interval for the difference p1 - p2.
	diffLow := diff - math.Sqrt((p1-ci1.Lower)*(p1-ci1.Lower)+(ci2.Upper-p2)*(ci2.Upper-p2))
	diffHigh := diff + math.Sqrt((ci1.Upper-p1)*(ci1.Upper-p1)+(p2-ci2.Lower)*(p2-ci2.Lower))

	return ZTestResult{
		P1:             p1,
		P2:             p2,
		Diff:           diff,
		PooledP:        pPool,
		StdErrPooled:   sePool,
		ZStat:          z,
		PValueTwoSided: pTwoSided,
		PValueGreater:  pGreater,
		PValueLess:     pLess,
		Alpha:          alpha,
		Significant:    pTwoSided < alpha,
		Arm1CI95:       ci1,
		Arm2CI95:       ci2,
		DiffCI95:       [2]float64{diffLow, diffHigh},
	}, nil
}
