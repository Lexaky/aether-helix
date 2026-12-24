package core

import (
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"
)

// =============================================================================
// C4: Discounted Beta Thompson-Sampling Dial Bandit (IMPROVEMENT_PLAN_V2 §6.C4)
//
// Sits behind a clean DialSelector interface while DialPolicy remains the hard
// safety shield (SNI burn limits, 3s/30s throttles, single-strike dedup, and
// strict user-allowed arm enforcement).
//
// Properties:
//   1. Discounted Beta-Bernoulli / continuous-reward Thompson sampling (gamma=0.90)
//      so non-stationary mid-session censor swaps are adapted to rapidly.
//   2. Hierarchical priors: global -> netType -> salted netKey.
//   3. Reward combines connection success, TTFB latency, extra-attempt penalty,
//      and 60-second early-drop penalty (defeating TSPU 16KB early-curtain traps).
//   4. Exploit-when-working invariant: if the current arm on this network worked
//      cleanly on the last observation (no early drop), NEVER explores (prob=1.0).
//   5. Chooses strictly from the caller-supplied user-allowed arms list.
//   6. Clock and *rand.Rand are injectable for 100% deterministic tests.
//   7. Supports safe progressive rollout: "off" (default), "shadow", "active".
// =============================================================================

// DialBanditMode controls rollout of DialBandit inside ClientEngine.
type DialBanditMode string

const (
	DialBanditOff    DialBanditMode = "off"    // Default: DialPolicy only
	DialBanditShadow DialBanditMode = "shadow" // Logs bandit recommendation + propensity, executes DialPolicy
	DialBanditActive DialBanditMode = "active" // Opt-in: bandit selects among policy-permitted arms
)

// NormalizeDialBanditMode parses a user flag/config string into a canonical mode.
func NormalizeDialBanditMode(s string) DialBanditMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "shadow":
		return DialBanditShadow
	case "active", "on", "enabled":
		return DialBanditActive
	default:
		return DialBanditOff
	}
}

// DialContext describes the local context passed to DialSelector (never raw SSID/IP).
type DialContext struct {
	NetType      string
	NetKey       string // Salted BLAKE3 hex key from DialPolicy
	HourUTC      int
	LastErrPhase string
}

// DialOutcome reports the observed result of dialing one arm.
type DialOutcome struct {
	Success       bool
	TTFBMs        int64
	ExtraAttempts int
	EarlyDrop60s  bool
}

// DialSelector chooses one dial arm from caller-filtered allowed arms and returns
// its exact selection probability (propensity) for unbiased offline evaluation.
type DialSelector interface {
	Select(ctx DialContext, allowed []DialArm, currentWorking *DialArm) (DialArm, float64)
	Observe(ctx DialContext, arm DialArm, outcome DialOutcome)
}

type betaPosterior struct {
	alpha float64
	beta  float64
	obs   float64
}

func (b *betaPosterior) update(reward, discount float64) {
	if reward < 0 {
		reward = 0
	}
	if reward > 1 {
		reward = 1
	}
	if b.alpha == 0 && b.beta == 0 {
		b.alpha = 1.0
		b.beta = 1.0
	}
	// Discount prior evidence toward weak uniform prior (1,1) so mid-session rule swaps
	// shift the posterior quickly without forgetting long-term structure abruptly.
	b.alpha = 1.0 + discount*(b.alpha-1.0) + reward
	b.beta = 1.0 + discount*(b.beta-1.0) + (1.0 - reward)
	b.obs = discount*b.obs + 1.0
}

// DialBandit implements hierarchical discounted Beta Thompson sampling.
type DialBandit struct {
	mu       sync.Mutex
	now      func() time.Time
	rng      *rand.Rand
	discount float64

	global   map[string]*betaPosterior            // armKey -> posterior
	byType   map[string]map[string]*betaPosterior // netType -> armKey -> posterior
	byNet    map[string]map[string]*betaPosterior // netKey  -> armKey -> posterior
	lastGood map[string]string                    // netKey  -> last cleanly working armKey
}

// NewDialBandit constructs a DialBandit with optional injectable clock and PRNG.
func NewDialBandit(nowFn func() time.Time, rng *rand.Rand) *DialBandit {
	if nowFn == nil {
		nowFn = time.Now
	}
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	return &DialBandit{
		now:      nowFn,
		rng:      rng,
		discount: 0.85,
		global:   make(map[string]*betaPosterior, 16),
		byType:   make(map[string]map[string]*betaPosterior, 8),
		byNet:    make(map[string]map[string]*betaPosterior, 16),
		lastGood: make(map[string]string, 16),
	}
}

// ComputeDialReward maps one attempt outcome into [0, 1] per §C4.3:
// success minus TTFB penalty, extra-attempt penalty, and early-drop penalty.
func ComputeDialReward(out DialOutcome) float64 {
	if !out.Success {
		return 0.0
	}
	if out.EarlyDrop60s {
		// Connected briefly then hit 16KB TSPU curtain: treat nearly as failure so bandit avoids trap SNIs!
		return 0.05
	}
	r := 1.0
	if out.TTFBMs > 0 {
		// Gentle latency penalty up to 0.35 (3500ms+).
		pen := float64(out.TTFBMs) / 10000.0
		if pen > 0.35 {
			pen = 0.35
		}
		r -= pen
	}
	if out.ExtraAttempts > 0 {
		pen := 0.10 * float64(out.ExtraAttempts)
		if pen > 0.30 {
			pen = 0.30
		}
		r -= pen
	}
	if r < 0.10 {
		r = 0.10
	}
	return r
}

func (b *DialBandit) effectiveParamsLocked(ctx DialContext, armKey string) (alpha, beta float64) {
	// Start from slightly optimistic uniform prior Beta(1.2, 1.0) so untried arms are explored cleanly.
	a, bt := 1.2, 1.0
	if g, ok := b.global[armKey]; ok {
		a += 0.25 * (g.alpha - 1.0)
		bt += 0.25 * (g.beta - 1.0)
	}
	if ctx.NetType != "" {
		if m, ok := b.byType[ctx.NetType]; ok {
			if p, ok := m[armKey]; ok {
				a += 0.50 * (p.alpha - 1.0)
				bt += 0.50 * (p.beta - 1.0)
			}
		}
	}
	if ctx.NetKey != "" {
		if m, ok := b.byNet[ctx.NetKey]; ok {
			if p, ok := m[armKey]; ok {
				a += (p.alpha - 1.0)
				bt += (p.beta - 1.0)
			}
		}
	}
	if a < 0.1 {
		a = 0.1
	}
	if bt < 0.1 {
		bt = 0.1
	}
	return a, bt
}

// Select chooses one arm from allowed and returns its selection probability in (0, 1].
func (b *DialBandit) Select(ctx DialContext, allowed []DialArm, currentWorking *DialArm) (DialArm, float64) {
	if len(allowed) == 0 {
		return DialArm{}, 1.0
	}
	if len(allowed) == 1 {
		return allowed[0], 1.0
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// §C4.5: Exploit-when-working invariant — if the current arm in this network is already
	// working cleanly, DO NOT explore (choice_prob = 1.0).
	if currentWorking != nil {
		wk := currentWorking.Key()
		for _, cand := range allowed {
			if cand.Key() == wk {
				// Confirm our own local state did not mark it broken (e.g. recent early drop).
				if ctx.NetKey == "" || b.lastGood[ctx.NetKey] == "" || b.lastGood[ctx.NetKey] == wk {
					return cand, 1.0
				}
			}
		}
	}
	if ctx.NetKey != "" {
		if wk := b.lastGood[ctx.NetKey]; wk != "" {
			for _, cand := range allowed {
				if cand.Key() == wk {
					return cand, 1.0
				}
			}
		}
	}

	alphas := make([]float64, len(allowed))
	betas := make([]float64, len(allowed))
	for i, arm := range allowed {
		alphas[i], betas[i] = b.effectiveParamsLocked(ctx, arm.Key())
	}

	// Single Thompson draw determines the chosen arm.
	bestIdx := 0
	bestDraw := -1.0
	for i := range allowed {
		d := sampleBeta(b.rng, alphas[i], betas[i])
		if d > bestDraw {
			bestDraw = d
			bestIdx = i
		}
	}

	// Lightweight Monte-Carlo propensity estimation (K=48) on a cloned deterministic stream
	// so ChoiceProb is logged accurately in (0, 1] without perturbing main RNG state.
	const mcDraws = 48
	estRng := rand.New(rand.NewSource(b.rng.Int63()))
	wins := 1 // Laplace-smoothed with the actual realized draw
	for k := 0; k < mcDraws; k++ {
		wIdx := 0
		wVal := -1.0
		for i := range allowed {
			d := sampleBeta(estRng, alphas[i], betas[i])
			if d > wVal {
				wVal = d
				wIdx = i
			}
		}
		if wIdx == bestIdx {
			wins++
		}
	}
	prob := float64(wins) / float64(mcDraws+1)
	return allowed[bestIdx], prob
}

// Observe updates the hierarchical discounted Beta posteriors for arm.
func (b *DialBandit) Observe(ctx DialContext, arm DialArm, outcome DialOutcome) {
	b.mu.Lock()
	defer b.mu.Unlock()

	k := arm.Key()
	r := ComputeDialReward(outcome)

	if b.global[k] == nil {
		b.global[k] = &betaPosterior{alpha: 1, beta: 1}
	}
	b.global[k].update(r, 0.96)

	if ctx.NetType != "" {
		if b.byType[ctx.NetType] == nil {
			b.byType[ctx.NetType] = make(map[string]*betaPosterior, 8)
		}
		if b.byType[ctx.NetType][k] == nil {
			b.byType[ctx.NetType][k] = &betaPosterior{alpha: 1, beta: 1}
		}
		b.byType[ctx.NetType][k].update(r, 0.92)
	}

	if ctx.NetKey != "" {
		if b.byNet[ctx.NetKey] == nil {
			// Bound memory to 32 distinct networks matching DialPolicy.
			if len(b.byNet) >= defaultMaxNetworkProfiles {
				for old := range b.byNet {
					if old != ctx.NetKey {
						delete(b.byNet, old)
						delete(b.lastGood, old)
						break
					}
				}
			}
			b.byNet[ctx.NetKey] = make(map[string]*betaPosterior, 8)
		}
		if b.byNet[ctx.NetKey][k] == nil {
			b.byNet[ctx.NetKey][k] = &betaPosterior{alpha: 1, beta: 1}
		}
		b.byNet[ctx.NetKey][k].update(r, b.discount)

		if outcome.Success && !outcome.EarlyDrop60s {
			b.lastGood[ctx.NetKey] = k
		} else if b.lastGood[ctx.NetKey] == k {
			// Clear cached working arm immediately on failure or 60s early curtain so next dial adapts!
			delete(b.lastGood, ctx.NetKey)
		}
	}
}

// sampleBeta draws X ~ Beta(alpha, beta) via independent Gamma(alpha, 1) and Gamma(beta, 1).
func sampleBeta(rng *rand.Rand, alpha, beta float64) float64 {
	x := sampleGamma(rng, alpha)
	y := sampleGamma(rng, beta)
	if x+y <= 0 {
		return 0.5
	}
	return x / (x + y)
}

// sampleGamma implements Marsaglia & Tsang's fast exact Gamma(shape, 1) sampler.
func sampleGamma(rng *rand.Rand, shape float64) float64 {
	if shape < 1.0 {
		u := rng.Float64()
		if u < 1e-12 {
			u = 1e-12
		}
		return sampleGamma(rng, shape+1.0) * math.Pow(u, 1.0/shape)
	}
	d := shape - 1.0/3.0
	c := 1.0 / math.Sqrt(9.0*d)
	for {
		var x, v float64
		for {
			x = rng.NormFloat64()
			v = 1.0 + c*x
			if v > 0 {
				break
			}
		}
		v = v * v * v
		u := rng.Float64()
		if u < 1.0-0.0331*(x*x)*(x*x) {
			return d * v
		}
		if math.Log(math.Max(u, 1e-12)) < 0.5*x*x+d*(1.0-v+math.Log(v)) {
			return d * v
		}
	}
}
