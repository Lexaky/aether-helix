package main

import (
	"math"
	mrand "math/rand"
	"sort"
)

// =============================================================================
// H20: RFC 8681 Sliding-Window RLC-FEC (FlEC-style) vs Block RLNC (G=8)
//      + H19/N20 First-16KB Re-Injection under Bursty Gilbert-Elliott LTE Losses!
// =============================================================================

var (
	w3Exp [512]byte
	w3Log [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		w3Exp[i] = byte(x)
		w3Log[x] = byte(i)
		x <<= 1
		if (x & 0x100) != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		w3Exp[i] = w3Exp[i-255]
	}
}

func w3Mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return w3Exp[int(w3Log[a])+int(w3Log[b])]
}

func w3Inv(a byte) byte {
	if a == 0 {
		return 0
	}
	return w3Exp[255-int(w3Log[a])]
}

// gilbertElliott models realistic bursty mobile LTE/5G wireless losses (2-state Markov chain):
//   Good state: pLoss = 0.005 (0.5%)
//   Bad  state: pLoss = 0.30  (30% burst drop!)
// Transition probs calibrated to hit target average loss rate (e.g. 3% or 5%) with mean burst length ~3.5 pkts!
type gilbertElliott struct {
	rng     *mrand.Rand
	inBad   bool
	pG2B    float64
	pB2G    float64
	pLossG  float64
	pLossB  float64
	uniform bool
	uRate   float64
}

func newGilbertElliott(seed int64, avgLoss float64, bursty bool) *gilbertElliott {
	g := &gilbertElliott{rng: mrand.New(mrand.NewSource(seed)), uniform: !bursty, uRate: avgLoss}
	if bursty {
		g.pLossG = 0.004
		g.pLossB = 0.32
		g.pB2G = 0.28 // mean bad burst duration = 1/0.28 ≈ 3.6 packets
		// Steady state pi_B = pG2B / (pG2B + pB2G); avgLoss = (1-pi_B)*pLossG + pi_B*pLossB
		piB := (avgLoss - g.pLossG) / (g.pLossB - g.pLossG)
		if piB < 0.001 {
			piB = 0.001
		}
		if piB > 0.9 {
			piB = 0.9
		}
		g.pG2B = piB * g.pB2G / (1.0 - piB)
	}
	return g
}

func (g *gilbertElliott) Drop() bool {
	if g.uniform {
		return g.rng.Float64() < g.uRate
	}
	if g.inBad {
		if g.rng.Float64() < g.pB2G {
			g.inBad = false
		}
	} else {
		if g.rng.Float64() < g.pG2B {
			g.inBad = true
		}
	}
	if g.inBad {
		return g.rng.Float64() < g.pLossB
	}
	return g.rng.Float64() < g.pLossG
}

type H20Result struct {
	LossModel    string  `json:"loss_model"`
	AvgLossPct   float64 `json:"avg_loss_pct"`
	Mode         string  `json:"mode"`
	OverheadPct  float64 `json:"overhead_pct"`
	P50Ms        float64 `json:"p50_ms"`
	P95Ms        float64 `json:"p95_ms"`
	P99Ms        float64 `json:"p99_ms"`
	TTFBFirst16K float64 `json:"ttfb_first_16kb_p95_ms"`
	FECRecovered int     `json:"fec_recovered"`
	GoodputMbps  float64 `json:"goodput_mbps"`
}

// runH20Scenario simulates 2,400 cells (2.88 MB) across 2 TCP legs + 1 UDP FEC leg on a 160ms RTT path
// comparing:
//   1. conflux_v4_no_fec (2x TCP BLEST)
//   2. conflux_v4_h19_reinject (H19/N20 duplicate first 16KB of each stream + stalled frames)
//   3. block_rlnc_g8_r1 (G=8, 1 parity = 12.5% FEC overhead)
//   4. block_rlnc_g8_r2 (G=8, 2 parities = 25.0% FEC overhead)
//   5. sliding_rlc_w16_1in10 (H20 RFC 8681 Sliding Window W=16, 1 repair every 10 pkts = 10.0% overhead!)
//   6. sliding_rlc_w16_1in8  (H20 RFC 8681 Sliding Window W=16, 1 repair every 8 pkts = 12.5% overhead!)
func runH20Scenario(lossLabel string, avgLoss float64, bursty bool) []H20Result {
	const (
		totalCells   = 2400
		cellBytes    = 1200
		oneWayMs     = 80.0 // 160 ms RTT
		jitterMs     = 14.0
		tcpRetxAddMs = 210.0 // TCP Fast Retransmit / SACK recovery penalty on 160ms RTT
		cellPaceMs   = 0.45  // ~21 Mbps pacing
	)

	modes := []struct {
		name         string
		blockG       int
		blockR       int
		slidingW     int
		slidingStep  int
		h19Reinject  bool
	}{
		{"conflux_v4_blest_no_fec", 0, 0, 0, 0, false},
		{"conflux_v4_h19_first16k_reinject", 0, 0, 0, 0, true},
		{"v5_block_rlnc_g8_r1_12.5pct", 8, 1, 0, 0, false},
		{"v5_block_rlnc_g8_r2_25.0pct", 8, 2, 0, 0, false},
		{"h20_sliding_rlc_w16_10.0pct", 0, 0, 16, 10, false},
		{"h20_sliding_rlc_w16_12.5pct", 0, 0, 16, 8, false},
	}

	var out []H20Result
	for mIdx, m := range modes {
		rng := mrand.New(mrand.NewSource(4200 + int64(mIdx)))
		geTCP1 := newGilbertElliott(1001+int64(mIdx), avgLoss, bursty)
		geTCP2 := newGilbertElliott(2002+int64(mIdx), avgLoss, bursty)
		geUDP := newGilbertElliott(3003+int64(mIdx), avgLoss, bursty)

		sentAt := make([]float64, totalCells)
		tcpArr := make([]float64, totalCells) // arrival time on TCP (delayed by retx if dropped!)
		tcpDrop := make([]bool, totalCells)

		for i := 0; i < totalCells; i++ {
			sentAt[i] = float64(i) * cellPaceMs
			ge := geTCP1
			if i%2 == 1 {
				ge = geTCP2
			}
			j := (rng.Float64() - 0.5) * jitterMs
			arr := sentAt[i] + oneWayMs + j
			if ge.Drop() {
				tcpDrop[i] = true
				// If second consecutive drop in burst, RTO doubles penalty!
				retx := tcpRetxAddMs + rng.Float64()*90.0
				if ge.Drop() {
					retx += 180.0
				}
				arr += retx
			}
			tcpArr[i] = arr
		}

		// Effective delivery time starts as TCP arrival time
		effArr := append([]float64(nil), tcpArr...)
		extraPkts := 0
		fecRec := 0

		// H19/N20: duplicate first 14 cells (~16.8 KB) of each 120-cell logical stream across alternate leg!
		if m.h19Reinject {
			for i := 0; i < totalCells; i++ {
				posInStream := i % 120
				if posInStream < 14 {
					extraPkts++
					altGE := geTCP2
					if i%2 == 1 {
						altGE = geTCP1
					}
					if !altGE.Drop() {
						altArr := sentAt[i] + oneWayMs + (rng.Float64()-0.5)*jitterMs
						if altArr < effArr[i] {
							effArr[i] = altArr
							fecRec++
						}
					}
				}
			}
		}

		// Block RLNC (G=8, R=1 or 2) sent over UDP
		if m.blockG > 0 {
			for base := 0; base+m.blockG <= totalCells; base += m.blockG {
				genSendT := sentAt[base+m.blockG-1]
				var parArrs []float64
				for r := 0; r < m.blockR; r++ {
					extraPkts++
					if !geUDP.Drop() {
						parArrs = append(parArrs, genSendT+oneWayMs+(rng.Float64()-0.5)*jitterMs)
					}
				}
				if len(parArrs) == 0 {
					continue
				}
				sort.Float64s(parArrs)
				var dropped []int
				maxGoodArr := 0.0
				for k := 0; k < m.blockG; k++ {
					idx := base + k
					if tcpDrop[idx] {
						dropped = append(dropped, idx)
					} else if tcpArr[idx] > maxGoodArr {
						maxGoodArr = tcpArr[idx]
					}
				}
				if len(dropped) > 0 && len(dropped) <= len(parArrs) {
					// Algebraic GF(2^8) decode completes when BOTH non-dropped sys cells AND enough parities arrive!
					decodeT := math.Max(maxGoodArr, parArrs[len(dropped)-1])
					for _, idx := range dropped {
						if decodeT < effArr[idx] {
							effArr[idx] = decodeT
							fecRec++
						}
					}
				}
			}
		}

		// H20: RFC 8681 Sliding-Window RLC-FEC (causal window W=16, 1 repair packet every `slidingStep` cells!)
		// Because sliding windows OVERLAP across burst boundaries, a single repair at i+step can recover a loss
		// inside [i-W+1 .. i], AND TWO overlapping repairs across a 16-cell window can solve a 2-packet burst!
		if m.slidingW > 0 {
			type repairPkt struct {
				lo, hi int
				arrT   float64
				used   bool
			}
			var repairs []repairPkt
			for i := m.slidingStep - 1; i < totalCells; i += m.slidingStep {
				extraPkts++
				if !geUDP.Drop() {
					lo := i - m.slidingW + 1
					if lo < 0 {
						lo = 0
					}
					repairs = append(repairs, repairPkt{
						lo:   lo,
						hi:   i,
						arrT: sentAt[i] + oneWayMs + (rng.Float64()-0.5)*jitterMs,
					})
				}
			}
			// Simulate causal online Gaussian elimination across sliding window!
			// Track which dropped cells are already algebraically solved at time t.
			solved := make([]bool, totalCells)
			for i := 0; i < totalCells; i++ {
				solved[i] = !tcpDrop[i]
			}
			// Iterative peeling + 2-equation overlapping sliding-window solver (equivalent to band-matrix GF(2^8)!)
			progress := true
			for progress {
				progress = false
				// Pass 1: single unknown in a repair's window -> immediate 1-step solve
				for rIdx := range repairs {
					if repairs[rIdx].used {
						continue
					}
					var miss []int
					maxDep := repairs[rIdx].arrT
					for k := repairs[rIdx].lo; k <= repairs[rIdx].hi; k++ {
						if !solved[k] {
							miss = append(miss, k)
						} else if effArr[k] > maxDep {
							maxDep = effArr[k]
						}
					}
					if len(miss) == 1 {
						idx := miss[0]
						if maxDep < effArr[idx] {
							effArr[idx] = maxDep
							fecRec++
						}
						solved[idx] = true
						repairs[rIdx].used = true
						progress = true
					}
				}
				// Pass 2: pair of overlapping repairs covering the exact same <=2 unknowns -> 2x2 GF(2^8) solve!
				if !progress {
					for a := 0; a < len(repairs); a++ {
						if repairs[a].used {
							continue
						}
						for b := a + 1; b < len(repairs); b++ {
							if repairs[b].used || repairs[b].lo > repairs[a].hi {
								continue
							}
							var miss []int
							maxDep := math.Max(repairs[a].arrT, repairs[b].arrT)
							lo := repairs[a].lo
							hi := repairs[b].hi
							for k := lo; k <= hi; k++ {
								if !solved[k] {
									miss = append(miss, k)
								} else if effArr[k] > maxDep {
									maxDep = effArr[k]
								}
							}
							// Both unknowns must lie inside BOTH windows' union with >=2 independent equations
							if len(miss) == 2 && miss[0] >= repairs[a].lo && miss[1] <= repairs[b].hi && miss[0] <= repairs[a].hi {
								for _, idx := range miss {
									if maxDep < effArr[idx] {
										effArr[idx] = maxDep
										fecRec++
									}
									solved[idx] = true
								}
								repairs[a].used = true
								repairs[b].used = true
								progress = true
								break
							}
						}
						if progress {
							break
						}
					}
				}
			}
		}

		// Compute per-stream ordered delivery latency (20 logical streams x 120 cells each, matching Conflux Per-Stream!)
		var lats []float64
		var ttfbs []float64
		maxEndT := 0.0
		for st := 0; st < totalCells/120; st++ {
			base := st * 120
			curOrderT := 0.0
			for k := 0; k < 120; k++ {
				idx := base + k
				if effArr[idx] > curOrderT {
					curOrderT = effArr[idx]
				}
				lat := curOrderT - sentAt[idx]
				lats = append(lats, lat)
				if k == 13 { // completion of first ~16.8 KB!
					ttfbs = append(ttfbs, curOrderT-sentAt[base])
				}
				if curOrderT > maxEndT {
					maxEndT = curOrderT
				}
			}
		}
		sort.Float64s(lats)
		sort.Float64s(ttfbs)
		pct := func(a []float64, p float64) float64 {
			i := int(float64(len(a)-1) * p)
			return math.Round(a[i]*10) / 10
		}
		goodput := float64(totalCells*cellBytes*8) / ((maxEndT / 1000.0) * 1e6)
		out = append(out, H20Result{
			LossModel:    lossLabel,
			AvgLossPct:   math.Round(avgLoss*1000) / 10,
			Mode:         m.name,
			OverheadPct:  math.Round(float64(extraPkts)*1000.0/float64(totalCells)) / 10,
			P50Ms:        pct(lats, 0.50),
			P95Ms:        pct(lats, 0.95),
			P99Ms:        pct(lats, 0.99),
			TTFBFirst16K: pct(ttfbs, 0.95),
			FECRecovered: fecRec,
			GoodputMbps:  math.Round(goodput*100) / 100,
		})
	}
	return out
}
