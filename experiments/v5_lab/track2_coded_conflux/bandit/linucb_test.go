package bandit

import (
	"math"
	"testing"
)

func TestInvert6x6Accuracy(t *testing.T) {
	// Well-conditioned non-trivial symmetric positive-definite 6x6 matrix (A = I + sum x x^T)
	A := identity6()
	samples := [][Dim]float64{
		{1, 0.3, 0.2, 0.01, 0.4, 0.8},
		{1, 0.6, 0.5, 0.15, 0.9, 0.1},
		{1, 0.2, 0.1, 0.00, 0.2, 0.9},
		{1, 0.8, 0.4, 0.08, 0.7, 0.3},
		{1, 0.4, 0.7, 0.03, 0.5, 0.6},
		{1, 0.5, 0.3, 0.12, 0.1, 0.5},
	}
	for _, x := range samples {
		for i := 0; i < Dim; i++ {
			for j := 0; j < Dim; j++ {
				A[i][j] += x[i] * x[j]
			}
		}
	}
	inv, ok := Invert6x6(A)
	if !ok {
		t.Fatal("Invert6x6 failed on SPD matrix")
	}
	// Verify A * inv == I within 1e-9
	for i := 0; i < Dim; i++ {
		for j := 0; j < Dim; j++ {
			sum := 0.0
			for k := 0; k < Dim; k++ {
				sum += A[i][k] * inv[k][j]
			}
			want := 0.0
			if i == j {
				want = 1.0
			}
			if math.Abs(sum-want) > 1e-9 {
				t.Fatalf("(A*inv)[%d][%d] = %g, want %g", i, j, sum, want)
			}
		}
	}
}

func TestLinUCBAdaptsToThrottlingAndRecovery(t *testing.T) {
	b := NewLinUCB(DefaultAlpha, DefaultGamma)

	// Phase 1: TCP#1 is best (20 Mbps, 160ms, 0.5% loss)
	ctxs := [NumArms]Context{
		ArmTCP1:         {RTTMs: 160, JitterMs: 10, LossEWMA: 0.005, InflightRatio: 0.2, ThroughputMbps: 20},
		ArmTCP2:         {RTTMs: 165, JitterMs: 12, LossEWMA: 0.005, InflightRatio: 0.2, ThroughputMbps: 18},
		ArmUDP:          {RTTMs: 155, JitterMs: 15, LossEWMA: 0.01, InflightRatio: 0.2, ThroughputMbps: 16},
		ArmHumaFallback: {RTTMs: 190, JitterMs: 20, LossEWMA: 0.005, InflightRatio: 0.1, ThroughputMbps: 8},
	}
	for i := 0; i < 80; i++ {
		arm, _ := b.Select(ctxs)
		r := ComputeReward(ctxs[arm].ThroughputMbps, ctxs[arm].RTTMs, ctxs[arm].LossEWMA)
		b.Update(arm, ctxs[arm], r)
	}

	// Phase 2: TCP#1 throttled to 1 Mbps + 300ms RTT!
	ctxs[ArmTCP1] = Context{RTTMs: 300, JitterMs: 50, LossEWMA: 0.05, InflightRatio: 0.9, ThroughputMbps: 1}
	tcp1Late := 0
	for i := 0; i < 120; i++ {
		arm, _ := b.Select(ctxs)
		r := ComputeReward(ctxs[arm].ThroughputMbps, ctxs[arm].RTTMs, ctxs[arm].LossEWMA)
		b.Update(arm, ctxs[arm], r)
		if i >= 40 && arm == ArmTCP1 {
			tcp1Late++
		}
	}
	if tcp1Late > 10 {
		t.Fatalf("LinUCB failed to steer off throttled TCP#1: selected %d/80 times", tcp1Late)
	}

	// Phase 3: TCP#1 recovers and becomes fastest again (22 Mbps, 150ms)
	ctxs[ArmTCP1] = Context{RTTMs: 150, JitterMs: 8, LossEWMA: 0.002, InflightRatio: 0.15, ThroughputMbps: 22}
	tcp1Reclaimed := 0
	for i := 0; i < 120; i++ {
		arm, _ := b.Select(ctxs)
		r := ComputeReward(ctxs[arm].ThroughputMbps, ctxs[arm].RTTMs, ctxs[arm].LossEWMA)
		b.Update(arm, ctxs[arm], r)
		if i >= 40 && arm == ArmTCP1 {
			tcp1Reclaimed++
		}
	}
	if tcp1Reclaimed < 40 {
		t.Fatalf("LinUCB failed to reclaim recovered TCP#1: selected only %d/80 times", tcp1Reclaimed)
	}
}
