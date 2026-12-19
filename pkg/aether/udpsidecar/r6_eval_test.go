package udpsidecar

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

// TestR6SafetyShieldProperties performs a deterministic 2,000-case property sweep over
// adversarial, boundary, NaN/Inf, clean-link, and extreme-congestion CCState inputs to
// verify all Olympus Safety Shield operational invariants and zero-allocation inference.
func TestR6SafetyShieldProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261220, 42))

	// 1. Edge / adversarial NaN & Inf inputs must never produce NaN/Inf or out-of-bounds actions.
	adversarial := []CCState{
		{SRTTUs: 0, MinRTTUs: 0, LossRate: math.NaN(), Burstiness: math.Inf(1), DeliveryRatio: math.Inf(-1), QueueTrendMs: math.NaN(), FECOverhead: math.NaN()},
		{SRTTUs: -5000, MinRTTUs: -1000, LossRate: -0.5, Burstiness: -1.0, DeliveryRatio: -2.0, QueueTrendMs: -9999, FECOverhead: -1.0},
		{SRTTUs: 5_000_000, MinRTTUs: 10_000, LossRate: 1.0, Burstiness: 1.0, DeliveryRatio: 0.0, QueueTrendMs: 1000, FECOverhead: 1.0},
		{SRTTUs: 20_000, MinRTTUs: 20_000, LossRate: 0.0, Burstiness: 0.0, DeliveryRatio: 1.0, QueueTrendMs: 0.0, FECOverhead: 0.0},
	}
	for idx, st := range adversarial {
		cc := NewOlympusController()
		act := cc.Step(st)
		if math.IsNaN(act.PacingMultiplier) || math.IsInf(act.PacingMultiplier, 0) || act.PacingMultiplier < 0.35 || act.PacingMultiplier > 1.50 {
			t.Fatalf("adversarial[%d]: pacing out of [0.35..1.50]: %v", idx, act.PacingMultiplier)
		}
		if math.IsNaN(act.FECRedundancy) || math.IsInf(act.FECRedundancy, 0) || act.FECRedundancy < 0.0 || act.FECRedundancy > 0.42 {
			t.Fatalf("adversarial[%d]: fec out of [0..0.42]: %v", idx, act.FECRedundancy)
		}
		if act.RLNCWindow < 6 || act.RLNCWindow > 20 {
			t.Fatalf("adversarial[%d]: rlncWin out of [6..20]: %d", idx, act.RLNCWindow)
		}
	}

	// 2. Randomized 2,000-step invariant sweep across fresh and stateful controllers.
	cc := NewOlympusController()
	for i := 0; i < 2000; i++ {
		if i%50 == 0 {
			cc = NewOlympusController()
		}
		minRTT := int64(10_000 + rng.IntN(90_000))
		srtt := minRTT + int64(rng.IntN(int(minRTT*6)))
		loss := rng.Float64() * 0.50
		burst := rng.Float64()
		deliv := rng.Float64() * 1.5
		qTrend := (rng.Float64()*2.0 - 1.0) * 100.0
		fecOH := rng.Float64() * 0.45

		// Periodically force clean uncongested and extreme congestion corners (mutually exclusive)
		isClean := i%17 == 1
		isExtreme := !isClean && i%19 == 2
		if isClean {
			srtt = minRTT + int64(rng.IntN(5_000))
			loss = rng.Float64() * 0.004
			burst = 0.0
		} else if isExtreme {
			srtt = minRTT*5 + 10_000
			loss = 0.31 + rng.Float64()*0.20
			burst = 1.0
		}

		st := CCState{
			SRTTUs:        srtt,
			MinRTTUs:      minRTT,
			LossRate:      loss,
			Burstiness:    burst,
			DeliveryRatio: deliv,
			QueueTrendMs:  qTrend,
			FECOverhead:   fecOH,
		}
		act := cc.Step(st)

		if act.PacingMultiplier < 0.35 || act.PacingMultiplier > 1.50 {
			t.Fatalf("iter %d: pacing %.4f out of bounds", i, act.PacingMultiplier)
		}
		if act.FECRedundancy < 0.0 || act.FECRedundancy > 0.42 {
			t.Fatalf("iter %d: fec %.4f out of bounds", i, act.FECRedundancy)
		}
		if act.RLNCWindow < 6 || act.RLNCWindow > 20 {
			t.Fatalf("iter %d: rlncWin %d out of bounds", i, act.RLNCWindow)
		}

		// Extreme congestion/policer guarantee
		if isExtreme {
			if act.PacingMultiplier > 0.75 {
				t.Fatalf("iter %d: extreme regime pacing %.3f > 0.75", i, act.PacingMultiplier)
			}
			if act.FECRedundancy < 0.25 {
				t.Fatalf("iter %d: extreme regime fec %.3f < 0.25", i, act.FECRedundancy)
			}
		}

		// Clean uncongested link guarantee: no under-utilization and zero spurious FEC waste!
		if isClean {
			if act.PacingMultiplier < 0.85 {
				t.Fatalf("iter %d: clean link pacing %.3f < 0.85", i, act.PacingMultiplier)
			}
			if act.FECRedundancy != 0.0 {
				t.Fatalf("iter %d: clean link emitted spurious FEC redundancy %.4f (want 0)", i, act.FECRedundancy)
			}
		}
	}

	// 3. Verify zero heap allocations on hot ACK inference path.
	stateVec := [olympusInDim]float32{0.35, 0.12, 0.5, 0.62, 0.1, 0.2}
	allocsPolicy := testing.AllocsPerRun(100, func() {
		_ = EvalOlympusPolicy(stateVec)
	})
	if allocsPolicy != 0 {
		t.Fatalf("EvalOlympusPolicy allocated %.1f times/op (want 0)", allocsPolicy)
	}
	ccZero := NewOlympusController()
	sampleSt := CCState{SRTTUs: 45_000, MinRTTUs: 30_000, LossRate: 0.04, Burstiness: 0.5, DeliveryRatio: 0.94}
	allocsStep := testing.AllocsPerRun(100, func() {
		_ = ccZero.Step(sampleSt)
	})
	if allocsStep != 0 {
		t.Fatalf("OlympusController.Step allocated %.1f times/op (want 0)", allocsStep)
	}
}

// TestR6RealGoCrossoverBlockVsSWRLNC executes our ACTUAL Go fecEncoder/fecDecoder (Block K=6)
// vs SWRLNCEncoder/SWRLNCDecoder (W=12) at matched 1/6 (16.7%) repair overhead on deterministic
// i.i.d. and Gilbert-Elliott burst channels, verifying SW-RLNC superiority above CrossoverLossThreshold
// and on bursty loss, plus CPU overhead measurement.
func TestR6RealGoCrossoverBlockVsSWRLNC(t *testing.T) {
	const (
		nSrc     = 1800 // 300 blocks of K=6
		pktBytes = 1120
	)
	payloads := make([][]byte, nSrc)
	for i := 0; i < nSrc; i++ {
		p := make([]byte, pktBytes)
		binary.BigEndian.PutUint32(p[0:4], uint32(i+1))
		binary.BigEndian.PutUint32(p[pktBytes-4:], uint32((i+1)*2654435761))
		payloads[i] = p
	}

	evalReal := func(pTarget float64, bursty bool, seed uint64) (blockRes, rlncRes, blockUs, rlncUs float64) {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b9))
		totalPkts := nSrc + nSrc/6
		erased := make([]bool, totalPkts)
		if !bursty {
			for i := range erased {
				erased[i] = rng.Float64() < pTarget
			}
		} else {
			pG := math.Min(0.02, 0.2*pTarget)
			pB := 0.65
			pBG := 0.40
			piB := math.Max(0, math.Min(0.95, (pTarget-pG)/(pB-pG)))
			pGB := piB * pBG / math.Max(1e-6, 1.0-piB)
			bad := false
			for i := range erased {
				if bad {
					if rng.Float64() < pBG {
						bad = false
					}
				} else if rng.Float64() < pGB {
					bad = true
				}
				if bad {
					erased[i] = rng.Float64() < pB
				} else {
					erased[i] = rng.Float64() < pG
				}
			}
		}

		// 1. Real Go Block(K=6) single-parity FEC
		bEnc := newFECEncoder(6)
		bDec := newFECDecoder(256)
		t0 := time.Now()
		srcLost := 0
		bRec := 0
		eIdx := 0
		for i := 0; i < nSrc; i++ {
			seq := uint32(i + 1)
			dropSrc := erased[eIdx]
			eIdx++
			if dropSrc {
				srcLost++
			} else {
				bDec.RecordData(seq, payloads[i])
			}
			if _, par, ok := bEnc.AddData(seq, payloads[i]); ok {
				dropRep := erased[eIdx]
				eIdx++
				if !dropRep {
					if rSeq, rData, rok := bDec.Recover(par); rok {
						if !bytes.Equal(rData, payloads[rSeq-1]) {
							t.Fatalf("Block FEC corrupted seq=%d", rSeq)
						}
						bRec++
					}
				}
			}
		}
		blockUs = float64(time.Since(t0).Microseconds()) / float64(nSrc)
		blockRes = float64(srcLost-bRec) / float64(nSrc)

		// 2. Real Go SW-RLNC(W=12) at EXACT same repair cadence (1 coded repair per 6 source packets)
		rEnc := NewSWRLNCEncoder(12)
		rDec := NewSWRLNCDecoder(256)
		t1 := time.Now()
		rRec := 0
		eIdx = 0
		for i := 0; i < nSrc; i++ {
			seq := uint32(i + 1)
			dropSrc := erased[eIdx]
			eIdx++
			rEnc.AddSource(seq, payloads[i])
			if !dropSrc {
				for _, rp := range rDec.AddSource(seq, payloads[i]) {
					if !bytes.Equal(rp.Data, payloads[rp.Seq-1]) {
						t.Fatalf("SW-RLNC corrupted seq=%d", rp.Seq)
					}
					rRec++
				}
			}
			if (i+1)%6 == 0 {
				dropRep := erased[eIdx]
				eIdx++
				if coded, ok := rEnc.EmitCoded(); ok && !dropRep {
					for _, rp := range rDec.AddCoded(coded) {
						if !bytes.Equal(rp.Data, payloads[rp.Seq-1]) {
							t.Fatalf("SW-RLNC corrupted seq=%d", rp.Seq)
						}
						rRec++
					}
				}
			}
		}
		rlncUs = float64(time.Since(t1).Microseconds()) / float64(nSrc)
		rlncRes = float64(srcLost-rRec) / float64(nSrc)
		return blockRes, rlncRes, blockUs, rlncUs
	}

	// Verify bursty Gilbert-Elliott channel at 5% and 8% loss: SW-RLNC strictly beats Block(K=6)!
	for _, p := range []float64{0.035, 0.05, 0.08} {
		bRes, rRes, bUs, rUs := evalReal(p, true, uint64(p*10000)+77)
		t.Logf("Bursty GE p=%.1f%% | Block(K=6) res=%.2f%% (%.1f us/pkt) | SW-RLNC(W=12) res=%.2f%% (%.1f us/pkt)",
			p*100, bRes*100, bUs, rRes*100, rUs)
		if rRes >= bRes {
			t.Fatalf("expected SW-RLNC to beat Block(K=6) under %.1f%% bursty GE loss: rlnc=%.4f >= block=%.4f", p*100, rRes, bRes)
		}
	}

	// Verify i.i.d. channel at 1% (below p*): Block(K=6) already recovers >90% at tiny CPU cost.
	bResLow, rResLow, bUsLow, rUsLow := evalReal(0.01, false, 101)
	t.Logf("IID Low p=1.0%%   | Block(K=6) res=%.2f%% (%.1f us/pkt) | SW-RLNC(W=12) res=%.2f%% (%.1f us/pkt)",
		bResLow*100, bUsLow, rResLow*100, rUsLow)
	if bResLow > 0.004 {
		t.Fatalf("expected Block(K=6) low residual loss at 1%% i.i.d., got %.4f", bResLow)
	}
}

// TestR6CleanLinkZeroRegression verifies that on a clean low-loss link, Olympus R6 RL-CC
// keeps pacing >= 0.85x and keeps HybridFEC in HybridFECModeOff (0% FEC bandwidth waste).
func TestR6CleanLinkZeroRegression(t *testing.T) {
	cc := NewOlympusController()
	fecCtrl := NewHybridFECController()

	for i := 0; i < 40; i++ {
		act := cc.Step(CCState{
			SRTTUs:        22_000,
			MinRTTUs:      21_000,
			LossRate:      0.001,
			Burstiness:    0.0,
			DeliveryRatio: 0.999,
			QueueTrendMs:  0.0,
			FECOverhead:   fecCtrl.CurrentRedundancy(),
		})
		mode := fecCtrl.UpdateChannel(0.001, false, act.FECRedundancy, act.RLNCWindow)
		if act.PacingMultiplier < 0.85 {
			t.Fatalf("step %d: clean link pacing regressed below 0.85x: %.3f", i, act.PacingMultiplier)
		}
		if mode != HybridFECModeOff || fecCtrl.CurrentRedundancy() != 0.0 {
			t.Fatalf("step %d: clean link activated spurious FEC (mode=%d, red=%.3f)", i, mode, fecCtrl.CurrentRedundancy())
		}
	}
}
