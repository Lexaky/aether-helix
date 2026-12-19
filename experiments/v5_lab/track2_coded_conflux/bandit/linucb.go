package bandit

import (
	"math"
	"sync"
)

// Peekaboo LinUCB Contextual Bandit (Pure-Go 6-Dimensional Disjoint LinUCB
// with 6x6 Gauss-Jordan inversion and exponential forgetting factor gamma=0.985
// for rapid adaptation to non-stationary TSPU throttling).

const (
	Dim     = 6
	NumArms = 4

	ArmTCP1         = 0
	ArmTCP2         = 1
	ArmUDP          = 2
	ArmHumaFallback = 3

	DefaultAlpha = 0.35
	DefaultGamma = 0.985
)

var ArmNames = [NumArms]string{
	ArmTCP1:         "TCP#1",
	ArmTCP2:         "TCP#2",
	ArmUDP:          "UDP",
	ArmHumaFallback: "Huma-Fallback",
}

// Context holds the 6-dimensional path telemetry feature vector for an arm:
//   x_a = [1.0, normRTT, normJitter, lossEWMA, inflightRatio, normThroughput]
type Context struct {
	RTTMs          float64
	JitterMs       float64
	LossEWMA       float64
	InflightRatio  float64
	ThroughputMbps float64
}

// Vector returns the normalized 6D context vector x_a.
func (c Context) Vector() [Dim]float64 {
	return [Dim]float64{
		1.0,
		clamp01(c.RTTMs / 500.0),
		clamp01(c.JitterMs / 100.0),
		clamp01(c.LossEWMA),
		clamp01(c.InflightRatio),
		clamp01(c.ThroughputMbps / 30.0),
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// ComputeReward evaluates a path transmission outcome, rewarding goodput while
// strongly penalizing tail latency and packet drops.
func ComputeReward(goodputMbps, tailLatencyMs, lossRate float64) float64 {
	r := (goodputMbps / 20.0) - 0.70*(tailLatencyMs/400.0) - 4.5*lossRate
	if r < -2.5 {
		r = -2.5
	}
	if r > 2.5 {
		r = 2.5
	}
	return r
}

type armModel struct {
	A     [Dim][Dim]float64
	invA  [Dim][Dim]float64
	b     [Dim]float64
	theta [Dim]float64
	pulls int64
}

// LinUCB implements 6D LinUCB with exponential forgetting (gamma=0.985) and a
// pooled contextual prior across {TCP#1, TCP#2, UDP, Huma-Fallback}.
// Each arm maintains its own 6x6 matrix A_a (inverted via Gauss-Jordan) and vector b_a;
// unselected arms gently forget toward the pooled physical prior theta_pool rather than zero,
// enabling sub-second reclamation of recovered paths (e.g., when TSPU lifts a throttle on TCP#1).
type LinUCB struct {
	mu         sync.Mutex
	alpha      float64
	gamma      float64
	idleGamma  float64
	ridgeFloor float64
	arms       [NumArms]armModel
	pool       armModel
}

func NewLinUCB(alpha, gamma float64) *LinUCB {
	if alpha <= 0 {
		alpha = DefaultAlpha
	}
	if gamma <= 0 || gamma > 1 {
		gamma = DefaultGamma
	}
	l := &LinUCB{
		alpha:      alpha,
		gamma:      gamma,
		idleGamma:  0.988,
		ridgeFloor: 0.12,
	}
	for a := 0; a < NumArms; a++ {
		l.arms[a].A = identity6()
		l.arms[a].invA = identity6()
	}
	l.pool.A = identity6()
	l.pool.invA = identity6()
	return l
}

// Select scores all arms using p_a = theta_a^T x_a + alpha * sqrt(x_a^T A_a^{-1} x_a)
// and returns the arm with highest UCB score (respecting optional eligibility mask).
func (l *LinUCB) Select(ctxs [NumArms]Context) (int, [NumArms]float64) {
	return l.SelectAllowed(ctxs, [NumArms]bool{true, true, true, true})
}

func (l *LinUCB) SelectAllowed(ctxs [NumArms]Context, allowed [NumArms]bool) (int, [NumArms]float64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	var scores [NumArms]float64
	bestArm := -1
	bestScore := math.Inf(-1)

	for a := 0; a < NumArms; a++ {
		if !allowed[a] {
			scores[a] = math.Inf(-1)
			continue
		}
		x := ctxs[a].Vector()
		am := &l.arms[a]

		// Exploitation term: theta_a^T * x
		mean := dot6(am.theta, x)

		// Exploration bonus: alpha * sqrt(x^T * A_a^{-1} * x)
		invAx := matVec6(am.invA, x)
		quad := dot6(x, invAx)
		if quad < 0 {
			quad = 0
		}
		ucb := mean + l.alpha*math.Sqrt(quad)
		scores[a] = ucb

		if ucb > bestScore {
			bestScore = ucb
			bestArm = a
		}
	}
	if bestArm < 0 {
		bestArm = ArmTCP1
	}
	return bestArm, scores
}

// Update ingests (arm, context, reward) using exponential forgetting gamma=0.985
// and refreshes A_a^{-1} via 6x6 Gauss-Jordan inversion.
func (l *LinUCB) Update(arm int, ctx Context, reward float64) {
	if arm < 0 || arm >= NumArms {
		return
	}
	x := ctx.Vector()

	l.mu.Lock()
	defer l.mu.Unlock()

	// 1. Update pooled contextual model (learns universal transport physics across all arms)
	l.pool.pulls++
	for i := 0; i < Dim; i++ {
		l.pool.b[i] = l.gamma*l.pool.b[i] + reward*x[i]
		for j := 0; j < Dim; j++ {
			v := l.gamma*l.pool.A[i][j] + x[i]*x[j]
			if i == j {
				v += (1.0 - l.gamma) * l.ridgeFloor
			}
			l.pool.A[i][j] = v
		}
	}
	l.refreshInverseLocked(&l.pool)

	// 2. Update chosen arm with forgetting factor gamma + ridge floor anchored at pool prior
	am := &l.arms[arm]
	am.pulls++
	for i := 0; i < Dim; i++ {
		am.b[i] = l.gamma*am.b[i] + (1.0-l.gamma)*l.ridgeFloor*l.pool.theta[i] + reward*x[i]
		for j := 0; j < Dim; j++ {
			v := l.gamma*am.A[i][j] + x[i]*x[j]
			if i == j {
				v += (1.0 - l.gamma) * l.ridgeFloor
			}
			am.A[i][j] = v
		}
	}
	l.refreshInverseLocked(am)

	// 3. Gently decay unselected arms' covariance toward (I, theta_pool) so non-stationary
	//    path recoveries (e.g., TSPU lifting a throttle on TCP#1) immediately inherit shared
	//    context physics AND widen UCB uncertainty for fast sub-second re-entry!
	for other := 0; other < NumArms; other++ {
		if other == arm {
			continue
		}
		om := &l.arms[other]
		for i := 0; i < Dim; i++ {
			om.b[i] = l.idleGamma*om.b[i] + (1.0-l.idleGamma)*l.pool.theta[i]
			for j := 0; j < Dim; j++ {
				v := l.idleGamma * om.A[i][j]
				if i == j {
					v += (1.0 - l.idleGamma) * 1.0
				}
				om.A[i][j] = v
			}
		}
		l.refreshInverseLocked(om)
	}
}

func (l *LinUCB) refreshInverseLocked(am *armModel) {
	inv, ok := Invert6x6(am.A)
	if !ok {
		// Fallback ridge stabilization if ever ill-conditioned
		for i := 0; i < Dim; i++ {
			am.A[i][i] += 0.1
		}
		inv, ok = Invert6x6(am.A)
		if !ok {
			inv = identity6()
		}
	}
	am.invA = inv
	am.theta = matVec6(am.invA, am.b)
}

// Weights returns a snapshot of the learned theta vectors for diagnostics/JSON output.
func (l *LinUCB) Weights() [NumArms][Dim]float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out [NumArms][Dim]float64
	for a := 0; a < NumArms; a++ {
		out[a] = l.arms[a].theta
	}
	return out
}

// Pulls returns total selection updates per arm.
func (l *LinUCB) Pulls() [NumArms]int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out [NumArms]int64
	for a := 0; a < NumArms; a++ {
		out[a] = l.arms[a].pulls
	}
	return out
}

// Invert6x6 performs pure-Go 6x6 Gauss-Jordan elimination with partial pivoting.
func Invert6x6(m [Dim][Dim]float64) ([Dim][Dim]float64, bool) {
	var aug [Dim][2 * Dim]float64
	for i := 0; i < Dim; i++ {
		for j := 0; j < Dim; j++ {
			aug[i][j] = m[i][j]
		}
		aug[i][Dim+i] = 1.0
	}

	for col := 0; col < Dim; col++ {
		// Partial pivoting: choose row with largest |value| in current column
		pivRow := col
		maxAbs := math.Abs(aug[col][col])
		for r := col + 1; r < Dim; r++ {
			if v := math.Abs(aug[r][col]); v > maxAbs {
				maxAbs = v
				pivRow = r
			}
		}
		if maxAbs < 1e-12 {
			return [Dim][Dim]float64{}, false
		}
		if pivRow != col {
			aug[col], aug[pivRow] = aug[pivRow], aug[col]
		}

		// Scale pivot row so pivot becomes 1
		piv := aug[col][col]
		invPiv := 1.0 / piv
		for k := col; k < 2*Dim; k++ {
			aug[col][k] *= invPiv
		}

		// Eliminate column across all other rows
		for r := 0; r < Dim; r++ {
			if r == col {
				continue
			}
			f := aug[r][col]
			if f == 0 {
				continue
			}
			for k := col; k < 2*Dim; k++ {
				aug[r][k] -= f * aug[col][k]
			}
		}
	}

	var inv [Dim][Dim]float64
	for i := 0; i < Dim; i++ {
		for j := 0; j < Dim; j++ {
			inv[i][j] = aug[i][Dim+j]
		}
	}
	return inv, true
}

func identity6() [Dim][Dim]float64 {
	var m [Dim][Dim]float64
	for i := 0; i < Dim; i++ {
		m[i][i] = 1.0
	}
	return m
}

func dot6(a, b [Dim]float64) float64 {
	return a[0]*b[0] + a[1]*b[1] + a[2]*b[2] + a[3]*b[3] + a[4]*b[4] + a[5]*b[5]
}

func matVec6(m [Dim][Dim]float64, v [Dim]float64) [Dim]float64 {
	var out [Dim]float64
	for i := 0; i < Dim; i++ {
		out[i] = dot6(m[i], v)
	}
	return out
}

// StaticBLEST implements a classical RTT/inflight-only BLEST multipath scheduler
// as the baseline comparison for Peekaboo LinUCB in Experiment 2C.
// Because Static BLEST only tracks RTT + inflight (not loss/goodput rewards),
// it struggles under loss-only degradation (e.g. UDP 15% loss at low RTT) and
// reacts slowly when a throttled path has low initial inflight or stale EWMA RTT.
type StaticBLEST struct {
	ewmaRTT [NumArms]float64
	alpha   float64
}

func NewStaticBLEST() *StaticBLEST {
	return &StaticBLEST{
		ewmaRTT: [NumArms]float64{160, 160, 155, 190},
		alpha:   0.08, // slow classical SRTT smoothing (RFC 6298 alpha=1/8..1/12)
	}
}

// Select picks the arm with lowest estimated blocking completion time:
//   score_a = ewmaRTT_a * (1 + 1.2 * inflightRatio_a)
// Completely unaware of lossEWMA or non-stationary goodput collapse.
func (b *StaticBLEST) Select(ctxs [NumArms]Context) int {
	bestArm := 0
	bestEst := math.Inf(1)
	for a := 0; a < NumArms; a++ {
		// Slow SRTT update
		if ctxs[a].RTTMs > 0 {
			b.ewmaRTT[a] = (1.0-b.alpha)*b.ewmaRTT[a] + b.alpha*ctxs[a].RTTMs
		}
		est := b.ewmaRTT[a] * (1.0 + 1.2*clamp01(ctxs[a].InflightRatio))
		if est < bestEst {
			bestEst = est
			bestArm = a
		}
	}
	return bestArm
}
