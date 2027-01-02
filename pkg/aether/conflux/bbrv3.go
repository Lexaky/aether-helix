package conflux

import (
	"math"
	"sync"
	"sync/atomic"
)

// =============================================================================
// Stage 2 (v7.2): BBRv3 Per-Leg Congestion Controller + Per-Leg ACK Tracking
//                 + Adaptive Sliding-Window RLNC Rate Controller
//
// Based on draft-ietf-ccwg-bbr (BBRv3):
//   - 2% loss threshold (bbrv3LossThresh = 0.02): tolerates isolated wireless
//     drops without collapsing throughput, while capping inflight_hi when loss
//     exceeds 2% or ECN congestion is signaled.
//   - 15% headroom below inflight_hi during ProbeBW_CRUISE for low queueing
//     delay and TCP coexistence fairness.
//   - Per-leg ACK/loss tracking (draft-ietf-quic-multipath style) with atomic
//     cached metrics so the hot-path scheduler performs ZERO mutex locks!
// =============================================================================

type BBRState uint8

const (
	BBRStartup BBRState = iota
	BBRDrain
	BBRProbeBWDown
	BBRProbeBWCruise
	BBRProbeBWRefill
	BBRProbeBWUp
	BBRProbeRTT
)

func (s BBRState) String() string {
	switch s {
	case BBRStartup:
		return "STARTUP"
	case BBRDrain:
		return "DRAIN"
	case BBRProbeBWDown:
		return "PROBE_BW_DOWN"
	case BBRProbeBWCruise:
		return "PROBE_BW_CRUISE"
	case BBRProbeBWRefill:
		return "PROBE_BW_REFILL"
	case BBRProbeBWUp:
		return "PROBE_BW_UP"
	case BBRProbeRTT:
		return "PROBE_RTT"
	default:
		return "UNKNOWN"
	}
}

const (
	bbrv3LossThresh        = 0.02 // BBRv3 2% loss threshold
	bbrv3ECNThresh         = 0.50 // BBRv3 50% ECN marking threshold
	bbrv3Headroom          = 0.15 // BBRv3 15% headroom below inflight_hi
	bbrv3Beta              = 0.70 // Multiplicative backoff factor on loss > 2%
	bbrv3StartupGain       = 2.77 // 2 / ln(2) pacing gain in Startup
	bbrv3DrainGain         = 0.50 // Drain queue built during Startup
	bbrv3ProbeUpGain       = 1.25
	bbrv3ProbeDnGain       = 0.75
	bbrv3MinCwnd           = 64 * 1024        // 64 KiB minimum cwnd
	bbrv3InitCwnd          = 4 * 1024 * 1024  // 4 MiB generous initial cwnd (preserves loopback/LAN line rate)
	bbrv3WANInitBulk       = 1024 * 1024      // 1 MiB client WAN initial bulk inflight (eliminates Round-1 2MB DL throttle while safe on LTE)
	bbrv3MaxCwnd           = 64 * 1024 * 1024 // 64 MiB upper cwnd bound
	bbrv3MinLegQueueBytes  = 128 * 1024       // M-05: 128 KiB per-leg data queue floor
	bbrv3MaxLegQueueBytes  = 4 * 1024 * 1024  // M-05: 4 MiB per-leg data queue cap
	bbrv3MinBulkInflight   = 256 * 1024       // M-05: >= 16-frame ACK threshold so delayed-ACK never stalls
	bbrv3LowRTTInflightMin = 4 * 1024 * 1024  // M-05: generous floor for <15ms loopback/LAN links
	bbrv3BWWindowSize      = 10
	bbrv3ProbeRTTInt       = int64(10_000_000_000) // 10s minRTT filter window
)

type legBBRv3 struct {
	mu sync.Mutex

	state            BBRState
	roundCount       uint64
	bwMeasuredRounds uint64                     // rounds completed since bwMeasured became true
	bwWin            [bbrv3BWWindowSize]float64 // bytes/sec samples over last 10 rounds
	bwWinIdx         int
	btlBwBps         float64 // max delivery rate (bytes/sec)
	bwMeasured       bool    // true once first genuine non-app-limited bulk sample replaces optimistic initial guess
	minRTTUs         int64   // windowed min RTT (us)
	minRTTSetNs      int64   // UnixNano when minRTT was refreshed
	minRTTMeasured   bool    // true once first real ACK RTT sample replaces synthetic placeholder
	initMeasured     bool    // true when constructed with clean client handshake RTT (enables conservative LTE WAN start)

	// Round-level delivery/loss/ECN tracking:
	roundStartNs       int64
	lastAckNs          int64
	roundDelivered     int64
	prevRoundDelivered int64
	roundLost          int64
	roundECN           int64
	roundTotalAcked    int64
	roundMinRTTUs      int64 // minimum RTT sample observed during current round (detects standing queue!)
	lastRoundMinRTTUs  int64 // previous completed round's minimum RTT sample
	prevRoundBw        float64
	fullBwCount        int

	// BBRv3 inflight bounds & headroom:
	inflightHi int64 // 0 = unbounded (not yet loss/ECN limited)
	inflightLo int64 // 0 = unbounded

	// Fast-path lock-free round accumulators (avoids b.mu contention on every ACK!)
	roundStartAtomic      atomic.Int64
	lastStallNs           atomic.Int64 // P0-1a: lock-free timestamp of last pacing/txQueue stall in checkBulkCapacity()
	pendingDelivered      atomic.Int64
	cwndBytes             atomic.Int64
	pacingBps             atomic.Int64
	btlBwAtomic           atomic.Int64
	minRTTAtomic          atomic.Int64
	minRTTMeasuredAtomic  atomic.Bool
	legQueueCapAtomic     atomic.Int64
	bulkInflightCapAtomic atomic.Int64
	lossRateMilli         atomic.Int64 // EWMA loss rate in per-mille (0..1000)
	ecnRateMilli          atomic.Int64
	stateAtomic           atomic.Uint32
	bwMeasuredAtomic      atomic.Bool
	deliveredTotal        atomic.Int64
	lostTotal             atomic.Int64
}

func newLegBBRv3(initRTTUs int64, nowNs int64) *legBBRv3 {
	return newLegBBRv3WithMeasured(initRTTUs, false, nowNs)
}

func newLegBBRv3WithMeasured(initRTTUs int64, measuredInit bool, nowNs int64) *legBBRv3 {
	if initRTTUs < 500 {
		initRTTUs = 50_000
		measuredInit = false
	}
	b := &legBBRv3{
		state:          BBRStartup,
		minRTTUs:       initRTTUs,
		minRTTSetNs:    nowNs,
		minRTTMeasured: measuredInit,
		initMeasured:   measuredInit,
		roundStartNs:   nowNs,
		btlBwBps:       50 * 1024 * 1024, // 50 MB/s optimistic initial estimate until measured
	}
	b.roundStartAtomic.Store(nowNs)
	b.cwndBytes.Store(bbrv3InitCwnd)
	b.pacingBps.Store(int64(b.btlBwBps * bbrv3StartupGain))
	b.btlBwAtomic.Store(int64(b.btlBwBps))
	b.minRTTAtomic.Store(initRTTUs)
	b.minRTTMeasuredAtomic.Store(measuredInit)
	b.legQueueCapAtomic.Store(b.computeLegQueueCapLocked())
	initBulkCap := int64(bbrv3InitCwnd)
	if measuredInit && initRTTUs >= 15_000 {
		// On a measured WAN client leg, start at 1 MiB so Round 1 never stalls a 2 MB download
		// while still staying safe against LTE startup bufferbloat; BBRStartup ramps 2.77x/RTT!
		initBulkCap = bbrv3WANInitBulk
	}
	b.bulkInflightCapAtomic.Store(initBulkCap)
	b.stateAtomic.Store(uint32(BBRStartup))
	return b
}

// MarkStall records lock-free that this leg was skipped by the bulk gate due to pacing or
// txQueue throttling during the current round, preventing BBRStartup from treating a locally
// throttled round as bottleneck saturation.
func (b *legBBRv3) MarkStall(nowNs int64) {
	if b == nil || nowNs <= 0 {
		return
	}
	for {
		cur := b.lastStallNs.Load()
		if nowNs <= cur || b.lastStallNs.CompareAndSwap(cur, nowNs) {
			return
		}
	}
}

// OnAck records delivered bytes and RTT/ECN feedback for this leg (lock-free between 5ms rounds!).
func (b *legBBRv3) OnAck(ackedBytes int64, rttUs int64, inflightBytes int64, ecnMarked bool, nowNs int64) {
	if ackedBytes <= 0 {
		return
	}
	b.deliveredTotal.Add(ackedBytes)
	b.pendingDelivered.Add(ackedBytes)

	// Fast lock-free path when inside an active round and no ECN mark
	if !ecnMarked && nowNs-b.roundStartAtomic.Load() < 5_000_000 {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if rttUs > 0 && rttUs <= 5_000_000 {
		if rttUs < 500 {
			rttUs = 500
		}
		if !b.minRTTMeasured || b.minRTTUs == 0 || rttUs <= b.minRTTUs || (nowNs-b.minRTTSetNs) > bbrv3ProbeRTTInt {
			b.minRTTUs = rttUs
			b.minRTTSetNs = nowNs
			b.minRTTMeasured = true
			b.minRTTAtomic.Store(rttUs)
			b.minRTTMeasuredAtomic.Store(true)
		}
		if b.roundMinRTTUs == 0 || rttUs < b.roundMinRTTUs {
			b.roundMinRTTUs = rttUs
		}
	}

	roundDurNs := b.minRTTUs * 1000
	if roundDurNs < 5_000_000 {
		roundDurNs = 5_000_000
	}

	// If this is the very first non-ECN ACK on a WAN leg (>=15ms RTT) or arrives after a long
	// (>3*roundDur) complete ACK silence, anchor roundStartNs to this ACK arrival so idle time
	// never divides sampleBw down to a fake rate, while preserving prevRoundDelivered for OnLoss!
	idleGap := !ecnMarked && ((b.lastAckNs == 0 && b.minRTTUs >= 15_000 && !b.bwMeasured) ||
		(b.lastAckNs > 0 && nowNs-b.lastAckNs > 3*roundDurNs))
	b.lastAckNs = nowNs

	if pend := b.pendingDelivered.Swap(0); pend > 0 {
		if idleGap {
			b.prevRoundDelivered = pend
			b.roundDelivered = 0
			b.roundTotalAcked = 0
			b.roundStartNs = nowNs
			b.roundStartAtomic.Store(nowNs)
			b.roundMinRTTUs = rttUs
		} else {
			b.roundDelivered += pend
			b.roundTotalAcked += pend
		}
	}
	if ecnMarked {
		b.roundECN += ackedBytes
	}

	// Smoothly decay EWMA loss rate on clean deliveries.
	oldLoss := b.lossRateMilli.Load()
	if oldLoss > 0 {
		decayed := (oldLoss * 49) / 50
		b.lossRateMilli.Store(decayed)
	}

	// Advance round once elapsed >= max(minRTT, 5ms).
	if !idleGap && nowNs-b.roundStartNs >= roundDurNs {
		b.finishRoundLocked(inflightBytes, nowNs)
	}
}

// OnLoss records lost bytes detected via RTO on this leg and applies BBRv3 2% loss threshold.
func (b *legBBRv3) OnLoss(lostBytes int64, inflightBytes int64, nowNs int64) {
	if lostBytes <= 0 {
		lostBytes = 1024
	}
	b.lostTotal.Add(lostBytes)

	b.mu.Lock()
	defer b.mu.Unlock()

	if pend := b.pendingDelivered.Swap(0); pend > 0 {
		b.roundDelivered += pend
		b.roundTotalAcked += pend
	}
	b.roundLost += lostBytes

	// Compute instantaneous loss fraction over current + previous round window so isolated
	// loss right after a round boundary does not spuriously appear as 100% loss!
	deliveredWin := b.roundDelivered
	if b.prevRoundDelivered > deliveredWin {
		deliveredWin = b.prevRoundDelivered
	}
	denom := deliveredWin + b.roundLost
	if denom < lostBytes {
		denom = lostBytes
	}
	instLoss := float64(b.roundLost) / float64(denom)
	if instLoss > 1.0 {
		instLoss = 1.0
	}
	oldMilli := b.lossRateMilli.Load()
	newMilli := int64(instLoss * 1000.0)
	// Fast-attack EWMA (alpha = 0.35) so adaptive RLNC & BBRv3 react promptly to real loss!
	ewma := (oldMilli*65 + newMilli*35) / 100
	if ewma == 0 && newMilli > 0 {
		ewma = newMilli
	}
	b.lossRateMilli.Store(ewma)

	// BBRv3 2% loss threshold check:
	if instLoss >= bbrv3LossThresh {
		capInflight := inflightBytes
		if capInflight < bbrv3MinCwnd {
			capInflight = bbrv3MinCwnd
		}
		if capInflight > bbrv3MaxCwnd {
			capInflight = bbrv3MaxCwnd
		}
		if b.inflightHi <= 0 || capInflight < b.inflightHi {
			b.inflightHi = capInflight
		}
		b.inflightLo = int64(float64(capInflight) * bbrv3Beta)
		if b.inflightLo < bbrv3MinCwnd {
			b.inflightLo = bbrv3MinCwnd
		}
		if b.inflightLo > bbrv3MaxCwnd {
			b.inflightLo = bbrv3MaxCwnd
		}
		if b.state == BBRStartup {
			b.state = BBRDrain
		} else if b.state == BBRProbeBWUp {
			b.state = BBRProbeBWDown
		}
		b.recomputeWindowLocked()
	}
}

func (b *legBBRv3) finishRoundLocked(inflightBytes int64, nowNs int64) {
	elapsedSec := float64(nowNs-b.roundStartNs) / 1e9
	if elapsedSec < 0.001 {
		elapsedSec = 0.001
	}
	b.roundCount++

	stallNs := b.lastStallNs.Swap(0)
	stallLimited := stallNs > 0 && stallNs >= b.roundStartNs
	wasMeasured := b.bwMeasured

	// Update windowed max delivery rate filter with app-limited & stall-limited protection:
	// ignore small app-limited samples (e.g. a 32-64 KiB HTTP response with low inflight) and
	// pacing/txQueue-stalled downward samples so they never collapse btlBwBps & curBdp to 64 KiB!
	if b.roundDelivered > 0 {
		sampleBw := float64(b.roundDelivered) / elapsedSec
		curBdp := b.bdpBytesLocked()
		accept := false
		if !b.bwMeasured {
			// Accept genuine bulk rounds:
			//  - >= 256 KiB delivered in one RTT, OR
			//  - >= 64 KiB delivered with >= 64 KiB still inflight, OR
			//  - >= 8 KiB delivered with sustained >= 256 KiB inflight backlog (slow 2-10 Mbps LTE
			//    links where 1-RTT BDP is < 64 KiB, preventing permanent unmeasured bufferbloat!).
			// Small app-limited HTTP responses (e.g. 48 KiB with inflight < 64 KiB) are ignored.
			genuineBulk := b.roundDelivered >= bbrv3MinBulkInflight ||
				(b.roundDelivered >= 64*1024 && inflightBytes >= 64*1024) ||
				(b.roundDelivered >= 8*1024 && inflightBytes >= bbrv3MinBulkInflight)
			if ((!stallLimited || inflightBytes >= bbrv3MinBulkInflight/2) && genuineBulk) || (b.roundDelivered >= 4096 && sampleBw >= b.btlBwBps) {
				b.bwMeasured = true
				b.bwMeasuredAtomic.Store(true)
				accept = true
			}
		} else {
			// Only suppress downward samples on stallLimited when inflight is NOT saturating BDP;
			// if inflight >= curBdp/2 (or BBRStartup probing), real bandwidth drops MUST converge!
			appLimited := b.roundDelivered < 4096 ||
				(inflightBytes < curBdp/2 && b.roundDelivered < bbrv3MinBulkInflight) ||
				(b.roundDelivered < curBdp/2 && inflightBytes < curBdp/2) ||
				(stallLimited && b.state != BBRStartup && inflightBytes < curBdp/2)
			if !appLimited || sampleBw >= b.btlBwBps {
				accept = true
			}
		}
		if accept {
			b.bwWin[b.bwWinIdx] = sampleBw
			b.bwWinIdx = (b.bwWinIdx + 1) % bbrv3BWWindowSize
			maxBw := 0.0
			for _, v := range b.bwWin {
				if v > maxBw {
					maxBw = v
				}
			}
			if maxBw > 0 {
				b.btlBwBps = maxBw
			}
		}
	}

	// Evaluate round loss & ECN rates against BBRv3 thresholds.
	denom := b.roundDelivered + b.roundLost
	roundLossRate := 0.0
	if denom > 0 {
		roundLossRate = float64(b.roundLost) / float64(denom)
	}
	roundECNRate := 0.0
	if b.roundTotalAcked > 0 {
		roundECNRate = float64(b.roundECN) / float64(b.roundTotalAcked)
		b.ecnRateMilli.Store(int64(roundECNRate * 1000.0))
	}

	congested := roundLossRate >= bbrv3LossThresh || roundECNRate >= bbrv3ECNThresh
	if congested {
		capVal := inflightBytes
		if capVal < bbrv3MinCwnd {
			capVal = bbrv3MinCwnd
		}
		if capVal > bbrv3MaxCwnd {
			capVal = bbrv3MaxCwnd
		}
		if b.inflightHi <= 0 || capVal < b.inflightHi {
			b.inflightHi = capVal
		}
		b.inflightLo = int64(float64(capVal) * bbrv3Beta)
		if b.inflightLo < bbrv3MinCwnd {
			b.inflightLo = bbrv3MinCwnd
		}
		if b.inflightLo > bbrv3MaxCwnd {
			b.inflightLo = bbrv3MaxCwnd
		}
	}

	// Standing-queue detection on WAN links (>=15ms minRTT): if EVERY ACK sample across the
	// entire completed round experienced >= max(30ms, 20%*minRTT) of queueing delay above minRTT,
	// the bottleneck buffer is standing — exit Startup to Drain promptly rather than piling 3 rounds!
	queueThreshUs := b.minRTTUs / 5
	if queueThreshUs < 30_000 {
		queueThreshUs = 30_000
	}
	standingQueue := b.minRTTMeasured && b.bwMeasured && b.minRTTUs >= 15_000 &&
		b.roundMinRTTUs > b.minRTTUs+queueThreshUs

	// State machine transitions (BBRv3 Startup -> Drain -> ProbeBW cycle):
	switch b.state {
	case BBRStartup:
		if congested || standingQueue {
			b.state = BBRDrain
		} else if !b.bwMeasured {
			// Do not count startup plateau rounds before a real bulk bandwidth measurement exists.
			b.fullBwCount = 0
		} else if !wasMeasured {
			// First genuine bulk round established measured baseline; start plateau tracking next round.
			b.fullBwCount = 0
			b.prevRoundBw = b.btlBwBps
		} else {
			curBdp := b.bdpBytesLocked()
			appLimitedRound := inflightBytes < curBdp/2 && b.roundDelivered < bbrv3MinBulkInflight
			if b.prevRoundBw > 0 && b.btlBwBps >= b.prevRoundBw*1.25 {
				// Genuine >=25% bandwidth growth always resets fullBwCount.
				b.fullBwCount = 0
				b.prevRoundBw = b.btlBwBps
			} else if appLimitedRound || (stallLimited && inflightBytes < curBdp/2) {
				// Hold fullBwCount on app-limited or under-filled stalled rounds until a genuine
				// bandwidth-probing round completes (saturated Startup rounds still converge!).
			} else if b.prevRoundBw > 0 && b.btlBwBps < b.prevRoundBw*1.25 {
				if inflightBytes >= curBdp/2 || b.roundDelivered >= curBdp/2 {
					b.fullBwCount++
					if b.fullBwCount >= 3 {
						// If no standing queue formed, enter Cruise directly instead of carving a 25% Drain hole!
						if b.roundMinRTTUs == 0 || b.roundMinRTTUs <= b.minRTTUs+15_000 {
							b.state = BBRProbeBWCruise
						} else {
							b.state = BBRDrain
						}
					}
				}
				b.prevRoundBw = b.btlBwBps
			} else {
				b.fullBwCount = 0
				b.prevRoundBw = b.btlBwBps
			}
		}
	case BBRDrain:
		bdp := b.bdpBytesLocked()
		queueDrained := b.roundMinRTTUs > 0 && b.roundMinRTTUs <= b.minRTTUs+15_000
		if inflightBytes <= bdp || queueDrained {
			b.state = BBRProbeBWCruise
		}
	case BBRProbeBWDown:
		b.state = BBRProbeBWCruise
	case BBRProbeBWCruise:
		// Periodically probe for more bandwidth every 8 rounds
		if b.roundCount%8 == 0 {
			b.state = BBRProbeBWRefill
		}
	case BBRProbeBWRefill:
		b.state = BBRProbeBWUp
	case BBRProbeBWUp:
		if congested {
			b.state = BBRProbeBWDown
		} else {
			// Gentle expansion of inflight_hi when probing cleanly without >2% loss.
			// CODE-P1-03: Cap strictly at bbrv3MaxCwnd BEFORE/AFTER multiply to prevent int64 wrap to math.MinInt64!
			if b.inflightHi > 0 {
				if b.inflightHi >= bbrv3MaxCwnd {
					b.inflightHi = bbrv3MaxCwnd
				} else {
					nextHi := float64(b.inflightHi) * 1.15
					if math.IsNaN(nextHi) || math.IsInf(nextHi, 0) || nextHi <= 0 || nextHi >= float64(bbrv3MaxCwnd) {
						b.inflightHi = bbrv3MaxCwnd
					} else {
						b.inflightHi = int64(nextHi)
					}
				}
			} else if b.inflightHi < 0 {
				b.inflightHi = bbrv3MaxCwnd
			}
			b.state = BBRProbeBWDown
		}
	case BBRProbeRTT:
		b.state = BBRProbeBWCruise
	}

	if b.bwMeasured {
		b.bwMeasuredRounds++
	}

	b.roundStartNs = nowNs
	b.roundStartAtomic.Store(nowNs)
	b.prevRoundDelivered = b.roundDelivered
	b.lastRoundMinRTTUs = b.roundMinRTTUs
	b.roundMinRTTUs = 0
	b.roundDelivered = 0
	b.roundLost = 0
	b.roundECN = 0
	b.roundTotalAcked = 0
	b.recomputeWindowLocked()
}

func (b *legBBRv3) bdpBytesLocked() int64 {
	rttSec := float64(b.minRTTUs) / 1e6
	if rttSec < 0.001 {
		rttSec = 0.001
	}
	raw := b.btlBwBps * rttSec
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw >= float64(bbrv3MaxCwnd) {
		return bbrv3MaxCwnd
	}
	bdp := int64(raw)
	if bdp < bbrv3MinCwnd {
		bdp = bbrv3MinCwnd
	}
	return bdp
}

func (b *legBBRv3) computeLegQueueCapLocked() int64 {
	rttSec := float64(b.minRTTUs) / 1e6
	if rttSec < 0.001 {
		rttSec = 0.001
	}
	raw := 1.5 * b.btlBwBps * rttSec
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw >= float64(bbrv3MaxLegQueueBytes) {
		return bbrv3MaxLegQueueBytes
	}
	capB := int64(raw)
	if capB < bbrv3MinLegQueueBytes {
		capB = bbrv3MinLegQueueBytes
	}
	return capB
}

func (b *legBBRv3) recomputeWindowLocked() {
	bdp := b.bdpBytesLocked()
	var pacingGain, cwndGain, bulkGain float64
	switch b.state {
	case BBRStartup:
		pacingGain = bbrv3StartupGain
		cwndGain = 2.0
		// When Startup sees near-zero standing queue (<=10ms), use 2.77x Startup gain so a
		// window-limited Round 1 (2 MiB initial window on 300 Mbit/s WAN) ramps without stalling!
		if b.lastRoundMinRTTUs == 0 || b.lastRoundMinRTTUs <= b.minRTTUs+10_000 {
			bulkGain = bbrv3StartupGain
		} else {
			bulkGain = 2.0
		}
	case BBRDrain:
		pacingGain = 0.75
		cwndGain = 2.0
		bulkGain = 0.90
	case BBRProbeBWDown:
		pacingGain = bbrv3ProbeDnGain
		cwndGain = 2.0
		bulkGain = 1.0
		if b.minRTTMeasured && b.lastRoundMinRTTUs > 0 && b.lastRoundMinRTTUs <= b.minRTTUs+25_000 {
			pacingGain = 0.92
		}
	case BBRProbeBWCruise:
		pacingGain = 1.0
		cwndGain = 2.0
		bulkGain = 1.25
		if b.btlBwBps < 8*1024*1024 {
			bulkGain = 1.08
		}
		// If a standing queue (>20ms above minRTT) persists during Cruise on WAN, trim pacing & inflight gently to drain it!
		if b.minRTTMeasured && b.minRTTUs >= 15_000 && b.lastRoundMinRTTUs > b.minRTTUs+20_000 {
			pacingGain = 0.88
			bulkGain = 1.0
		}
	case BBRProbeBWRefill:
		pacingGain = 1.0
		cwndGain = 2.0
		bulkGain = 1.15
		if b.btlBwBps < 8*1024*1024 {
			bulkGain = 1.08
		}
	case BBRProbeBWUp:
		pacingGain = 1.12
		cwndGain = 2.25
		bulkGain = 1.18
		if b.btlBwBps < 8*1024*1024 {
			pacingGain = 1.08
			bulkGain = 1.12
		}
	case BBRProbeRTT:
		pacingGain = 1.0
		cwndGain = 0.5
		bulkGain = 0.75
	}

	cwnd := int64(float64(bdp) * cwndGain)
	// Apply BBRv3 inflight_hi headroom during CRUISE/DOWN so queues stay shallow!
	if b.inflightHi > 0 {
		headroomCap := int64(float64(b.inflightHi) * (1.0 - bbrv3Headroom))
		if b.state == BBRProbeBWCruise || b.state == BBRProbeBWDown {
			if cwnd > headroomCap {
				cwnd = headroomCap
			}
		} else if b.state != BBRProbeBWUp && cwnd > b.inflightHi {
			cwnd = b.inflightHi
		}
	}
	if b.inflightLo > 0 && cwnd > b.inflightLo && b.state == BBRProbeBWDown {
		cwnd = b.inflightLo
	}
	if cwnd < bbrv3MinCwnd {
		cwnd = bbrv3MinCwnd
	}
	if cwnd > bbrv3MaxCwnd {
		cwnd = bbrv3MaxCwnd
	}

	b.cwndBytes.Store(cwnd)
	b.btlBwAtomic.Store(int64(b.btlBwBps))
	b.minRTTAtomic.Store(b.minRTTUs)
	b.legQueueCapAtomic.Store(b.computeLegQueueCapLocked())

	// M-05: Bulk inflight bound keeps WAN/LTE bottleneck queues shallow (preventing 700ms bufferbloat!)
	// while keeping loopback/LAN (<15ms RTT) and cold-start warmup completely unthrottled.
	var bulkCap int64
	if !b.minRTTMeasured || b.minRTTUs < 15_000 {
		bulkCap = cwnd
		if bulkCap < bbrv3LowRTTInflightMin {
			bulkCap = bbrv3LowRTTInflightMin
		}
	} else if !b.bwMeasured {
		// Server legs (!initMeasured) keep their 4 MiB Startup ceiling (bounded by peer StreamReceiveWindow)
		// until a genuine bulk round measures bandwidth, so prior small HTTP responses never throttle a
		// subsequent 2 MB download down to 1 MiB. Client WAN legs (initMeasured) stay at bbrv3WANInitBulk (1 MiB).
		if !b.initMeasured && b.state == BBRStartup && b.inflightHi == 0 &&
			(b.lastRoundMinRTTUs == 0 || b.lastRoundMinRTTUs <= b.minRTTUs+10_000) {
			bulkCap = bbrv3InitCwnd
		} else {
			bulkCap = bbrv3WANInitBulk
		}
	} else {
		rawBulk := float64(bdp) * bulkGain
		if math.IsNaN(rawBulk) || math.IsInf(rawBulk, 0) || rawBulk >= float64(bbrv3MaxCwnd) {
			bulkCap = bbrv3MaxCwnd
		} else {
			bulkCap = int64(rawBulk)
		}
		if b.inflightHi > 0 && b.state != BBRProbeBWUp {
			hiCap := b.inflightHi
			if b.state == BBRProbeBWCruise || b.state == BBRProbeBWDown {
				hiCap = int64(float64(b.inflightHi) * (1.0 - bbrv3Headroom))
			}
			if bulkCap > hiCap {
				bulkCap = hiCap
			}
		}
		if bulkCap < bbrv3MinBulkInflight {
			bulkCap = bbrv3MinBulkInflight
		}
		// Never shrink a server leg's bulkCap below its initial 4 MiB Startup window during the first
		// 2 genuine bulk rounds when there is strictly zero standing queue (<=10ms), preventing
		// peer-window-bubble Round 1 from stalling a 100-300 Mbit/s download mid-flight!
		if !b.initMeasured && b.state == BBRStartup && b.bwMeasuredRounds <= 2 && b.inflightHi == 0 &&
			(b.lastRoundMinRTTUs == 0 || b.lastRoundMinRTTUs <= b.minRTTUs+10_000) &&
			bulkCap < bbrv3InitCwnd {
			bulkCap = bbrv3InitCwnd
		}
		if bulkCap > bbrv3MaxCwnd {
			bulkCap = bbrv3MaxCwnd
		}
	}
	b.bulkInflightCapAtomic.Store(bulkCap)

	const maxPacingBps = 10.0 * 1024 * 1024 * 1024 // 10 GB/s safe ceiling against int64 overflow
	paceF := b.btlBwBps * pacingGain
	if math.IsNaN(paceF) || math.IsInf(paceF, 0) || paceF > maxPacingBps {
		paceF = maxPacingBps
	}
	if paceF < 64*1024 {
		paceF = 64 * 1024
	}
	b.pacingBps.Store(int64(paceF))
	b.stateAtomic.Store(uint32(b.state))
}

func (b *legBBRv3) State() BBRState             { return BBRState(b.stateAtomic.Load()) }
func (b *legBBRv3) Cwnd() int64                 { return b.cwndBytes.Load() }
func (b *legBBRv3) PacingBps() int64            { return b.pacingBps.Load() }
func (b *legBBRv3) BtlBwBps() int64             { return b.btlBwAtomic.Load() }
func (b *legBBRv3) BwMeasured() bool            { return b.bwMeasuredAtomic.Load() }
func (b *legBBRv3) MinRTTUs() int64             { return b.minRTTAtomic.Load() }
func (b *legBBRv3) MinRTTMeasured() bool        { return b.minRTTMeasuredAtomic.Load() }
func (b *legBBRv3) LegQueueCapBytes() int64     { return b.legQueueCapAtomic.Load() }
func (b *legBBRv3) BulkInflightCapBytes() int64 { return b.bulkInflightCapAtomic.Load() }
func (b *legBBRv3) LossRate() float64           { return float64(b.lossRateMilli.Load()) / 1000.0 }
func (b *legBBRv3) InflightHi() int64 {
	b.mu.Lock()
	hi := b.inflightHi
	b.mu.Unlock()
	return hi
}

// congestionPenaltyMs returns an estimated queueing penalty in ms for BLEST scheduling (lock-free!).
func (b *legBBRv3) congestionPenaltyMs(inflightBytes int64) float64 {
	cwnd := b.cwndBytes.Load()
	pen := 0.0
	if cwnd > 0 && inflightBytes > cwnd {
		over := float64(inflightBytes-cwnd) / float64(cwnd)
		pen += over * 40.0
	}
	lossMilli := b.lossRateMilli.Load()
	if lossMilli >= 20 { // >= 2% BBRv3 loss threshold
		pen += float64(lossMilli) * 0.5
	}
	return pen
}

// AdaptiveRLNCEmitInterval selects the dynamic sliding-window RLNC repair cadence:
//   - Returns 0 (0% FEC) on reliable TCP/HTTPS transports (!hasLossyLeg) OR when lossRate < 0.3% (0.003).
//   - Returns 16 (1/16 = 6.25% FEC) when 0.3% <= lossRate < 1.5%.
//   - Returns 8  (1/8  = 12.5% FEC) when 1.5% <= lossRate < 5.0%.
//   - Returns 4  (1/4  = 25.0% FEC) when lossRate >= 5.0%.
func AdaptiveRLNCEmitInterval(hasLossyLeg bool, lossRate float64) int {
	if !hasLossyLeg || lossRate < 0.003 {
		return 0
	}
	if lossRate < 0.015 {
		return 16
	}
	if lossRate < 0.05 {
		return 8
	}
	return 4
}
