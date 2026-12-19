package observatory

import (
	"math"
	"math/rand"
	"sort"
	"testing"
)

func TestCUSUMAndBOCPDDetectionLagAndFalseAlarmRate(t *testing.T) {
	rng := rand.New(rand.NewSource(20261217))

	const (
		numTrials       = 1000
		stationaryLen   = 150
		preChangeLen    = 80
		postChangeMax   = 40
		baselineRate    = 0.95
		degradedRate    = 0.25
	)

	cusumCfg := DefaultCUSUMConfig()
	bocpdCfg := DefaultBOCPDConfig()

	// 1. Measure False-Alarm Rate (FAR) on 1,000 stationary 95% streams (150 probes each).
	var cusumFalseAlarms, bocpdFalseAlarms int
	for trial := 0; trial < numTrials; trial++ {
		cDet, err := NewCUSUMDetector(cusumCfg)
		if err != nil {
			t.Fatalf("NewCUSUMDetector: %v", err)
		}
		bDet, err := NewBOCPDDetector(bocpdCfg)
		if err != nil {
			t.Fatalf("NewBOCPDDetector: %v", err)
		}
		var cTripped, bTripped bool
		for i := 0; i < stationaryLen; i++ {
			pass := rng.Float64() < baselineRate
			if cu := cDet.Update(pass); cu.DownwardAlarm {
				cTripped = true
			}
			if bu := bDet.Update(pass); bu.DownwardAlarm {
				bTripped = true
			}
		}
		if cTripped {
			cusumFalseAlarms++
		}
		if bTripped {
			bocpdFalseAlarms++
		}
	}

	cusumFAR := float64(cusumFalseAlarms) / float64(numTrials)
	bocpdFAR := float64(bocpdFalseAlarms) / float64(numTrials)

	if cusumFAR >= 0.01 {
		t.Fatalf("CUSUM false-alarm rate = %.3f%% (%d/%d), want < 1.0%%", cusumFAR*100, cusumFalseAlarms, numTrials)
	}
	if bocpdFAR >= 0.01 {
		t.Fatalf("BOCPD false-alarm rate = %.3f%% (%d/%d), want < 1.0%%", bocpdFAR*100, bocpdFalseAlarms, numTrials)
	}

	// 2. Measure Detection Lag on 1,000 abrupt TSPU drops (95% -> 25%).
	cusumLags := make([]int, 0, numTrials)
	bocpdLags := make([]int, 0, numTrials)
	var cusumMissed, bocpdMissed int

	for trial := 0; trial < numTrials; trial++ {
		cDet, _ := NewCUSUMDetector(cusumCfg)
		bDet, _ := NewBOCPDDetector(bocpdCfg)

		var cPreTrip, bPreTrip bool
		for i := 0; i < preChangeLen; i++ {
			pass := rng.Float64() < baselineRate
			if cDet.Update(pass).DownwardAlarm {
				cPreTrip = true
			}
			if bDet.Update(pass).DownwardAlarm {
				bPreTrip = true
			}
		}

		cLag, bLag := -1, -1
		for k := 1; k <= postChangeMax; k++ {
			pass := rng.Float64() < degradedRate
			cu := cDet.Update(pass)
			bu := bDet.Update(pass)
			if !cPreTrip && cLag < 0 && cu.DownwardAlarm {
				cLag = k
			}
			if !bPreTrip && bLag < 0 && bu.DownwardAlarm {
				bLag = k
			}
		}
		if !cPreTrip {
			if cLag < 0 {
				cusumMissed++
			} else {
				cusumLags = append(cusumLags, cLag)
			}
		}
		if !bPreTrip {
			if bLag < 0 {
				bocpdMissed++
			} else {
				bocpdLags = append(bocpdLags, bLag)
			}
		}
	}

	if cusumMissed > 0 || bocpdMissed > 0 {
		t.Fatalf("missed detections in %d trials: cusumMissed=%d bocpdMissed=%d", numTrials, cusumMissed, bocpdMissed)
	}

	meanAndP95 := func(vals []int) (mean float64, median int, p95 int) {
		sort.Ints(vals)
		var sum int
		for _, v := range vals {
			sum += v
		}
		mean = float64(sum) / float64(len(vals))
		median = vals[len(vals)/2]
		p95 = vals[int(0.95*float64(len(vals)))]
		return
	}

	cMean, cMed, cP95 := meanAndP95(cusumLags)
	bMean, bMed, bP95 := meanAndP95(bocpdLags)

	if cMean > 10.0 {
		t.Fatalf("CUSUM mean detection lag = %.2f probes, want <= 10", cMean)
	}
	if bMean > 10.0 {
		t.Fatalf("BOCPD mean detection lag = %.2f probes, want <= 10", bMean)
	}
	if cP95 > 12 || bP95 > 12 {
		t.Fatalf("p95 detection lag too high: CUSUM p95=%d, BOCPD p95=%d", cP95, bP95)
	}

	t.Logf("CUSUM (1000 trials): stationary95%% FAR=%.3f%% (%d/%d), 95%%->25%% lag mean=%.2f median=%d p95=%d probes",
		cusumFAR*100, cusumFalseAlarms, numTrials, cMean, cMed, cP95)
	t.Logf("BOCPD (1000 trials): stationary95%% FAR=%.3f%% (%d/%d), 95%%->25%% lag mean=%.2f median=%d p95=%d probes",
		bocpdFAR*100, bocpdFalseAlarms, numTrials, bMean, bMed, bP95)
}

func TestObservatoryAutomatedPolicySwitchAndEscalation(t *testing.T) {
	obs, err := NewObservatory(DefaultObservatoryConfig("tspu-msk-v6"))
	if err != nil {
		t.Fatalf("NewObservatory: %v", err)
	}
	if obs.CurrentCarrier() != "masque-quic" {
		t.Fatalf("initial carrier = %s, want masque-quic", obs.CurrentCarrier())
	}

	// Phase 1: 60 stationary healthy probes (19 passes, 1 occasional miss -> 95%).
	for i := 0; i < 60; i++ {
		pass := (i+1)%20 != 0
		rec := obs.Observe(pass)
		if rec.Action != PolicyKeepCurrent {
			t.Fatalf("unexpected policy switch during healthy phase at probe %d: %+v", i+1, rec)
		}
	}

	// Phase 2: Abrupt TSPU censorship drop (95% -> 25%: fail, fail, fail, pass, fail, fail, fail...).
	dropPattern := []bool{false, false, false, true, false, false, false, true, false, false}
	var firstSwitch PolicyRecommendation
	var firstLag int
	for k, pass := range dropPattern {
		rec := obs.Observe(pass)
		if rec.Action != PolicyKeepCurrent {
			firstSwitch = rec
			firstLag = k + 1
			break
		}
	}
	if firstSwitch.Action != PolicyWaterV2HotSwap {
		t.Fatalf("expected PolicyWaterV2HotSwap on initial TSPU drop, got %v (lag=%d)", firstSwitch.Action, firstLag)
	}
	if firstLag > 10 {
		t.Fatalf("first policy switch lag = %d probes, want <= 10", firstLag)
	}
	t.Logf("Phase 2 triggered %s in %d probes via %s (%s)",
		firstSwitch.Action, firstLag, firstSwitch.TriggerSource, firstSwitch.Reason)

	// Commit WATER v2 WATM hot-swap.
	carrierAfterSwap := obs.ApplyPolicySwitch(firstSwitch.Action)
	if carrierAfterSwap != "masque-quic" {
		t.Fatalf("WATM hot-swap should stay on masque-quic, got %s", carrierAfterSwap)
	}

	// Phase 3: Persistent block even after WATM hot-swap -> escalate to carrier failover.
	var secondSwitch PolicyRecommendation
	for k := 0; k < 15; k++ {
		pass := k%4 == 3 // 25% pass rate persists
		rec := obs.Observe(pass)
		if rec.Action != PolicyKeepCurrent {
			secondSwitch = rec
			break
		}
	}
	if secondSwitch.Action != PolicyCarrierFailover {
		t.Fatalf("expected PolicyCarrierFailover on persistent block, got %v", secondSwitch.Action)
	}
	if secondSwitch.RecommendedCarrier != "anytls-tcp" {
		t.Fatalf("expected failover to anytls-tcp, got %s", secondSwitch.RecommendedCarrier)
	}
	nextCarrier := obs.ApplyPolicySwitch(secondSwitch.Action)
	if nextCarrier != "anytls-tcp" {
		t.Fatalf("ApplyPolicySwitch failover returned %s, want anytls-tcp", nextCarrier)
	}
	t.Logf("Phase 3 escalated to %s -> %s (%s)", secondSwitch.Action, nextCarrier, secondSwitch.Reason)
}

func TestN26PowerCalculatorWilsonCIAndZTest(t *testing.T) {
	// 1. Verify NormalInvCDF precision against reference quantiles.
	quantileTests := []struct {
		p    float64
		want float64
	}{
		{0.975, 1.959963984540054},
		{0.80, 0.8416212335729143},
		{0.95, 1.6448536269514722},
		{0.90, 1.2815515655446004},
		{0.50, 0.0},
		{0.025, -1.959963984540054},
	}
	for _, qt := range quantileTests {
		got, err := NormalInvCDF(qt.p)
		if err != nil {
			t.Fatalf("NormalInvCDF(%v): %v", qt.p, err)
		}
		if math.Abs(got-qt.want) > 1e-12 {
			t.Fatalf("NormalInvCDF(%v) = %.15f, want %.15f", qt.p, got, qt.want)
		}
		if back := NormalCDF(got); math.Abs(back-qt.p) > 1e-12 {
			t.Fatalf("NormalCDF(NormalInvCDF(%v)) = %.15f", qt.p, back)
		}
	}

	// 2. N26 Canonical Example: 90% vs 80% @ alpha=0.05 (two-sided), power=0.80.
	plan, err := CalculateSampleSize(0.90, 0.80, 0.05, 0.80, true)
	if err != nil {
		t.Fatalf("CalculateSampleSize: %v", err)
	}
	// Exact unpooled: (1.959964 + 0.841621)^2 * (0.09 + 0.16) / 0.01 = 196.222 -> 197/arm.
	if math.Abs(plan.ExactSampleSizePerArm-196.222) > 0.01 || plan.SampleSizePerArm != 197 {
		t.Fatalf("unpooled 90%% vs 80%% = %.3f (ceil %d), want 196.222 (ceil 197)",
			plan.ExactSampleSizePerArm, plan.SampleSizePerArm)
	}
	// Exact Fleiss pooled: 198.963 -> 199/arm!
	if math.Abs(plan.PooledExactSampleSizePerArm-198.963) > 0.01 || plan.PooledSampleSizePerArm != 199 {
		t.Fatalf("pooled 90%% vs 80%% = %.3f (ceil %d), want 198.963 (ceil 199)",
			plan.PooledExactSampleSizePerArm, plan.PooledSampleSizePerArm)
	}
	t.Logf("N26 Power (90%% vs 80%%, alpha=0.05, power=0.80): unpooled=%.2f (%d/arm, %d total), Fleiss pooled=%.2f (%d/arm, %d total), Fleiss-CC=%d/arm",
		plan.ExactSampleSizePerArm, plan.SampleSizePerArm, plan.TotalSampleSize,
		plan.PooledExactSampleSizePerArm, plan.PooledSampleSizePerArm, plan.PooledTotalSampleSize,
		plan.ContinuityCorrectedPerArm)

	// Additional power plan check: 95% vs 85% @ alpha=0.05, power=0.90.
	plan90, err := CalculateSampleSize(0.95, 0.85, 0.05, 0.90, true)
	if err != nil {
		t.Fatalf("CalculateSampleSize(95 vs 85 @ 0.90): %v", err)
	}
	if plan90.SampleSizePerArm != 184 || plan90.PooledSampleSizePerArm != 188 {
		t.Fatalf("95%% vs 85%% @ 90%% power: got unpooled=%d pooled=%d, want 184 / 188",
			plan90.SampleSizePerArm, plan90.PooledSampleSizePerArm)
	}
	t.Logf("N26 Power (95%% vs 85%%, alpha=0.05, power=0.90): unpooled=%.2f (%d/arm), Fleiss pooled=%.2f (%d/arm)",
		plan90.ExactSampleSizePerArm, plan90.SampleSizePerArm, plan90.PooledExactSampleSizePerArm, plan90.PooledSampleSizePerArm)

	// 3. Wilson 95% Confidence Intervals.
	ci, err := WilsonCI95(90, 100)
	if err != nil {
		t.Fatalf("WilsonCI95(90, 100): %v", err)
	}
	// Exact Wilson 95% CI for 90/100: [0.8256, 0.9448].
	if math.Abs(ci.Lower-0.8256) > 0.001 || math.Abs(ci.Upper-0.9448) > 0.001 {
		t.Fatalf("WilsonCI95(90,100) = [%.4f, %.4f], want [0.8256, 0.9448]", ci.Lower, ci.Upper)
	}
	// Boundary edge cases: 0/100 and 100/100.
	ciZero, err := WilsonCI95(0, 100)
	if err != nil || ciZero.Lower != 0 || ciZero.Upper <= 0.03 || ciZero.Upper >= 0.04 {
		t.Fatalf("WilsonCI95(0,100) unexpected: %+v err=%v", ciZero, err)
	}
	ciFull, err := WilsonCI95(100, 100)
	if err != nil || ciFull.Upper != 1 || ciFull.Lower <= 0.96 || ciFull.Lower >= 0.97 {
		t.Fatalf("WilsonCI95(100,100) unexpected: %+v err=%v", ciFull, err)
	}
	t.Logf("Wilson 95%% CI(90/100) = [%.4f, %.4f]; CI(0/100)=[%.4f, %.4f]; CI(100/100)=[%.4f, %.4f]",
		ci.Lower, ci.Upper, ciZero.Lower, ciZero.Upper, ciFull.Lower, ciFull.Upper)

	// 4. Two-Proportion Z-Test: 180/200 (90%) vs 160/200 (80%).
	zt, err := TwoProportionZTest(180, 200, 160, 200, 0.05)
	if err != nil {
		t.Fatalf("TwoProportionZTest: %v", err)
	}
	// p_pool = 340/400 = 0.85, SE = sqrt(0.85*0.15*(1/200+1/200)) = 0.035707, z = 0.10/0.035707 = 2.80056, p = 0.00510.
	if math.Abs(zt.ZStat-2.80056) > 0.001 || math.Abs(zt.PValueTwoSided-0.00510) > 0.0002 || !zt.Significant {
		t.Fatalf("TwoProportionZTest(180/200 vs 160/200) unexpected: z=%.5f p=%.5f sig=%v",
			zt.ZStat, zt.PValueTwoSided, zt.Significant)
	}
	if zt.DiffCI95[0] <= 0 || zt.DiffCI95[1] <= zt.Diff {
		t.Fatalf("unexpected DiffCI95: %v", zt.DiffCI95)
	}

	// Null / non-significant case: 180/200 vs 178/200.
	ztNull, err := TwoProportionZTest(180, 200, 178, 200, 0.05)
	if err != nil {
		t.Fatalf("TwoProportionZTest(null): %v", err)
	}
	if ztNull.Significant || ztNull.PValueTwoSided <= 0.05 {
		t.Fatalf("expected non-significant result for 180/200 vs 178/200: p=%.4f", ztNull.PValueTwoSided)
	}
	t.Logf("TwoProportionZTest(180/200 vs 160/200): z=%.4f p=%.5f sig=%v diffCI95=[%.4f, %.4f]",
		zt.ZStat, zt.PValueTwoSided, zt.Significant, zt.DiffCI95[0], zt.DiffCI95[1])
}
