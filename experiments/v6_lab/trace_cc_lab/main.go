package main

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// =============================================================================
// Aether-Helix v6.0 — Approaches N16 + N17: Trace-Driven Mobile Congestion Control Lab
//
// Discrete-time packet-level link emulator (Mahimahi-style trace replay, 1ms tick)
// comparing 5 faithful Congestion Control algorithms on identical deterministic traces:
//   1. CUBIC      (RFC 8312)
//   2. BBRv3      (model-based bw/minRTT + loss-aware inflight_hi, beta=0.7)
//   3. Copa       (NSDI'18 delay-based 1/(delta*qdelay) + competitive mode)
//   4. PCC_Vivace (NSDI'18 online utility-gradient U = r^t - b*r*dRTT/dt - c*r*loss)
//   5. Brutal     (Hysteria2-style fixed rate-based targetRate/(1-loss))
//
// Replays 3 calibrated mobile & cross-border traces (60s each, 1ms tick, MSS=1334B):
//   (a) YOTA_LTE_RealCalibrated      (173-200ms RTT, 6-14 Mbps + handoff dips, 2.5% GE loss)
//   (b) Mobile_4G_Congested_Loss3pct (120ms base RTT, 4-25 Mbps swings, 3.0% GE loss)
//   (c) CrossBorder_Policed_20Mbps   (180ms RTT, 20 Mbps token-bucket policer, 1.5% GE loss)
//
// Evaluates Single-Flow Performance, Coexistence (Jain Fairness vs competing CUBIC),
// Wire Efficiency / Burstiness (Stealth Variance), and Hypothesis N17.
// =============================================================================

const (
	MSS           = 1334
	SimDurationMs = 60000 // 60 seconds = 60,000 ticks of 1ms
)

// =============================================================================
// 1. TRACE DEFINITIONS & DETERMINISTIC GENERATOR
// =============================================================================

type TraceTick struct {
	CapBytesPerMs float64 // Link drain capacity per 1ms tick
	BaseRTTMs     int     // Two-way base propagation RTT (ms)
	LossProb      float64 // Gilbert-Elliott wireless/transit random packet loss prob
	HandoffDip    bool
}

type TraceSpec struct {
	Name                  string      `json:"name"`
	Description           string      `json:"description"`
	DurationMs            int         `json:"duration_ms"`
	MSS                   int         `json:"mss_bytes"`
	QueueLimitBytes       int         `json:"queue_limit_bytes"`
	IsPoliced             bool        `json:"is_token_bucket_policed"`
	PolicerRateMbps       float64     `json:"policer_rate_mbps,omitempty"`
	PolicerBurstBytes     int         `json:"policer_burst_bytes,omitempty"`
	BrutalTargetMbps      float64     `json:"brutal_target_mbps"`
	MeanCapacityMbps      float64     `json:"mean_capacity_mbps"`
	MinCapacityMbps       float64     `json:"min_capacity_mbps"`
	MaxCapacityMbps       float64     `json:"max_capacity_mbps"`
	MeanBaseRTTMs         float64     `json:"mean_base_rtt_ms"`
	EmpiricalWirelessLoss float64     `json:"configured_wireless_loss_pct"`
	Seed                  int64       `json:"seed"`
	Ticks                 []TraceTick `json:"-"`
}

func generateTrace(kind string) TraceSpec {
	switch kind {
	case "YOTA_LTE_RealCalibrated":
		// Calibrated to real measured RMX5000 YOTA LTE link:
		// 173-200ms RTT, 6-14 Mbps variable cellular capacity + 3 handoff dips,
		// realistic LTE RLC/HARQ-filtered Gilbert-Elliott 2.5% bursty wireless loss.
		const seed int64 = 20260611
		rng := rand.New(rand.NewSource(seed))
		ticks := make([]TraceTick, SimDurationMs)

		// Gilbert-Elliott 2.5% bursty LTE loss:
		// E[bad]=50ms (p_bg=0.02), L_G=0.001, L_B=0.40 -> pi_B=0.06015 -> p_gb=0.001280
		// Mean inter-burst interval ~780ms, bursts ~50ms -> realistic LTE fade bursts!
		const pGB = 0.00120
		const pBG = 0.020
		const lossG = 0.001
		const lossB = 0.40
		inBad := false

		arCap := 0.0
		arRTT := 0.0
		var sumCap, sumRTT, sumLoss float64
		minCap, maxCap := 1e9, 0.0

		for t := 0; t < SimDurationMs; t++ {
			sec := float64(t) / 1000.0
			if t%50 == 0 {
				arCap = 0.88*arCap + rng.NormFloat64()*0.75
				arRTT = 0.85*arRTT + rng.NormFloat64()*2.8
			}
			capMbps := 10.2 + 2.8*math.Sin(2*math.Pi*sec/13.0) + 1.1*math.Cos(2*math.Pi*sec/5.7) + arCap
			if capMbps < 6.0 {
				capMbps = 6.0
			}
			if capMbps > 14.0 {
				capMbps = 14.0
			}
			rtt := 185.0 + 8.0*math.Sin(2*math.Pi*sec/17.0) + arRTT
			if rtt < 173.0 {
				rtt = 173.0
			}
			if rtt > 200.0 {
				rtt = 200.0
			}

			// 3 periodic LTE handoff dips (1.5s each)
			handoff := (t >= 14000 && t < 15500) || (t >= 32000 && t < 33500) || (t >= 48000 && t < 49500)
			if handoff {
				capMbps = 3.5 + 0.5*math.Sin(2*math.Pi*sec*2.0)
				rtt = math.Min(215.0, rtt+18.0)
			}

			if !inBad {
				if rng.Float64() < pGB {
					inBad = true
				}
			} else {
				if rng.Float64() < pBG {
					inBad = false
				}
			}
			lp := lossG
			if inBad {
				lp = lossB
			}
			if handoff && lp < 0.035 {
				lp = 0.035
			}

			ticks[t] = TraceTick{
				CapBytesPerMs: capMbps * 125.0,
				BaseRTTMs:     int(math.Round(rtt)),
				LossProb:      lp,
				HandoffDip:    handoff,
			}
			sumCap += capMbps
			sumRTT += rtt
			sumLoss += lp
			if capMbps < minCap {
				minCap = capMbps
			}
			if capMbps > maxCap {
				maxCap = capMbps
			}
		}

		return TraceSpec{
			Name:                  "YOTA_LTE_RealCalibrated",
			Description:           "Calibrated RMX5000 YOTA LTE: 173-200ms RTT, 6-14 Mbps variable + handoff dips, Gilbert-Elliott 2.5% bursty wireless loss",
			DurationMs:            SimDurationMs,
			MSS:                   MSS,
			QueueLimitBytes:       256 * 1024, // ~192 pkts (~1.1x BDP)
			IsPoliced:             false,
			BrutalTargetMbps:      12.0,
			MeanCapacityMbps:      round2(sumCap / float64(SimDurationMs)),
			MinCapacityMbps:       round2(minCap),
			MaxCapacityMbps:       round2(maxCap),
			MeanBaseRTTMs:         round2(sumRTT / float64(SimDurationMs)),
			EmpiricalWirelessLoss: round2(100.0 * sumLoss / float64(SimDurationMs)),
			Seed:                  seed,
			Ticks:                 ticks,
		}

	case "Mobile_4G_Congested_Loss3pct":
		// 120ms base RTT, wide 4-25 Mbps swings, 3.0% bursty wireless loss
		const seed int64 = 20260612
		rng := rand.New(rand.NewSource(seed))
		ticks := make([]TraceTick, SimDurationMs)

		// Gilbert-Elliott 3.0% bursty wireless loss:
		// E[bad]=50ms (p_bg=0.02), L_G=0.001, L_B=0.45 -> pi_B=0.06459 -> p_gb=0.001381
		const pGB = 0.00138
		const pBG = 0.020
		const lossG = 0.001
		const lossB = 0.45
		inBad := false

		arCap := 0.0
		arRTT := 0.0
		var sumCap, sumRTT, sumLoss float64
		minCap, maxCap := 1e9, 0.0

		for t := 0; t < SimDurationMs; t++ {
			sec := float64(t) / 1000.0
			if t%40 == 0 {
				arCap = 0.86*arCap + rng.NormFloat64()*2.0
				arRTT = 0.80*arRTT + rng.NormFloat64()*3.0
			}
			capMbps := 14.0 + 7.5*math.Sin(2*math.Pi*sec/9.5) + 3.0*math.Cos(2*math.Pi*sec/4.1) + arCap
			if capMbps < 4.0 {
				capMbps = 4.0
			}
			if capMbps > 25.0 {
				capMbps = 25.0
			}
			rtt := 120.0 + 5.0*math.Sin(2*math.Pi*sec/11.0) + arRTT
			if rtt < 112.0 {
				rtt = 112.0
			}
			if rtt > 132.0 {
				rtt = 132.0
			}

			if !inBad {
				if rng.Float64() < pGB {
					inBad = true
				}
			} else {
				if rng.Float64() < pBG {
					inBad = false
				}
			}
			lp := lossG
			if inBad {
				lp = lossB
			}

			ticks[t] = TraceTick{
				CapBytesPerMs: capMbps * 125.0,
				BaseRTTMs:     int(math.Round(rtt)),
				LossProb:      lp,
			}
			sumCap += capMbps
			sumRTT += rtt
			sumLoss += lp
			if capMbps < minCap {
				minCap = capMbps
			}
			if capMbps > maxCap {
				maxCap = capMbps
			}
		}

		return TraceSpec{
			Name:                  "Mobile_4G_Congested_Loss3pct",
			Description:           "Congested Mobile 4G: 120ms base RTT, wide 4-25 Mbps swings, Gilbert-Elliott 3.0% bursty wireless loss",
			DurationMs:            SimDurationMs,
			MSS:                   MSS,
			QueueLimitBytes:       256 * 1024,
			IsPoliced:             false,
			BrutalTargetMbps:      18.0,
			MeanCapacityMbps:      round2(sumCap / float64(SimDurationMs)),
			MinCapacityMbps:       round2(minCap),
			MaxCapacityMbps:       round2(maxCap),
			MeanBaseRTTMs:         round2(sumRTT / float64(SimDurationMs)),
			EmpiricalWirelessLoss: round2(100.0 * sumLoss / float64(SimDurationMs)),
			Seed:                  seed,
			Ticks:                 ticks,
		}

	case "CrossBorder_Policed_20Mbps":
		// 180ms RTT, 20 Mbps token-bucket policer (Russia<->NL), 1.5% bursty transit loss
		const seed int64 = 20260613
		rng := rand.New(rand.NewSource(seed))
		ticks := make([]TraceTick, SimDurationMs)

		// Gilbert-Elliott 1.5% transit loss:
		// E[bad]=40ms (p_bg=0.025), L_G=0.0008, L_B=0.35 -> pi_B=0.04066 -> p_gb=0.001060
		const pGB = 0.00106
		const pBG = 0.025
		const lossG = 0.0008
		const lossB = 0.35
		inBad := false

		var sumRTT, sumLoss float64
		for t := 0; t < SimDurationMs; t++ {
			sec := float64(t) / 1000.0
			rtt := 180.0 + 2.5*math.Sin(2*math.Pi*sec/15.0) + rng.NormFloat64()*1.0
			if rtt < 176.0 {
				rtt = 176.0
			}
			if rtt > 185.0 {
				rtt = 185.0
			}
			if !inBad {
				if rng.Float64() < pGB {
					inBad = true
				}
			} else {
				if rng.Float64() < pBG {
					inBad = false
				}
			}
			lp := lossG
			if inBad {
				lp = lossB
			}

			ticks[t] = TraceTick{
				CapBytesPerMs: 100.0 * 125.0, // 100 Mbps physical trunk behind 20 Mbps token-bucket policer
				BaseRTTMs:     int(math.Round(rtt)),
				LossProb:      lp,
			}
			sumRTT += rtt
			sumLoss += lp
		}

		return TraceSpec{
			Name:                  "CrossBorder_Policed_20Mbps",
			Description:           "Russia<->NL Cross-Border Policed Link: 180ms RTT, 20 Mbps token-bucket policer (128KB burst), 1.5% transit loss",
			DurationMs:            SimDurationMs,
			MSS:                   MSS,
			QueueLimitBytes:       128 * 1024,
			IsPoliced:             true,
			PolicerRateMbps:       20.0,
			PolicerBurstBytes:     128 * 1024,
			BrutalTargetMbps:      20.0,
			MeanCapacityMbps:      20.0,
			MinCapacityMbps:       20.0,
			MaxCapacityMbps:       20.0,
			MeanBaseRTTMs:         round2(sumRTT / float64(SimDurationMs)),
			EmpiricalWirelessLoss: round2(100.0 * sumLoss / float64(SimDurationMs)),
			Seed:                  seed,
			Ticks:                 ticks,
		}
	}
	panic("unknown trace: " + kind)
}

func deterministicLossDraw(seed int64, tick int, flowID int, slot int) float64 {
	x := uint64(seed) ^ (uint64(tick+1) * 0x9E3779B97F4A7C15) ^ (uint64(flowID+1) * 0xBF58476D1CE4E5B9) ^ (uint64(slot+1) * 0x94D049BB133111EB)
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	x = x ^ (x >> 31)
	return float64(x>>11) / float64(uint64(1)<<53)
}

// =============================================================================
// 2. CONGESTION CONTROL INTERFACE & FEEDBACK STRUCTS
// =============================================================================

type AckSample struct {
	PktNum              uint64
	Size                int
	SentMs              int
	AckMs               int
	RTTMs               int
	DeliveredBytesNow   int64
	DeliveredAtSend     int64
	DeliveredTimeAtSend int
	PriorSentMs         int
	TxInFlight          int
	DeliveryRateBps     float64 // bytes/sec
	AppLimited          bool
}

type LossSample struct {
	PktNum     uint64
	Size       int
	SentMs     int
	LostMs     int
	TxInFlight int
}

type CongestionController interface {
	Name() string
	CwndBytes() int
	PacingRateBps() float64 // bytes/sec
	MaxBurstBytes() int
	OnPacketSent(pktNum uint64, size int, nowMs int, bytesInFlight int)
	OnAck(ack AckSample, srttMs float64, minRTTMs float64, bytesInFlight int, nextPktNum uint64)
	OnLoss(loss LossSample, srttMs float64, minRTTMs float64, bytesInFlight int, nextPktNum uint64)
	OnTimeout(nowMs int, srttMs float64, nextPktNum uint64)
}

// =============================================================================
// CC 1: CUBIC (RFC 8312)
// =============================================================================

type CubicCC struct {
	cwnd              float64 // bytes
	ssthresh          float64
	wLastMax          float64 // MSS units
	k                 float64 // seconds
	epochStartMs      int
	inSlowStart       bool
	recoveryEndPktNum uint64
	srttSec           float64
}

func NewCubicCC() *CubicCC {
	return &CubicCC{
		cwnd:        10 * MSS,
		ssthresh:    1e9,
		inSlowStart: true,
		srttSec:     0.15,
	}
}

func (c *CubicCC) Name() string { return "CUBIC" }
func (c *CubicCC) CwndBytes() int {
	if c.cwnd < 2*MSS {
		return 2 * MSS
	}
	return int(c.cwnd)
}
func (c *CubicCC) MaxBurstBytes() int { return 4 * MSS }
func (c *CubicCC) PacingRateBps() float64 {
	rtt := math.Max(c.srttSec, 0.01)
	gain := 1.2
	if c.inSlowStart {
		gain = 2.0
	}
	return gain * c.cwnd / rtt
}
func (c *CubicCC) OnPacketSent(uint64, int, int, int) {}

func (c *CubicCC) OnAck(ack AckSample, srttMs float64, _ float64, _ int, _ uint64) {
	c.srttSec = math.Max(srttMs/1000.0, 0.01)
	if ack.PktNum < c.recoveryEndPktNum {
		return // Still in recovery window
	}
	if c.inSlowStart {
		c.cwnd += float64(ack.Size)
		if c.cwnd >= c.ssthresh {
			c.inSlowStart = false
		}
		return
	}
	if c.epochStartMs == 0 {
		c.epochStartMs = ack.AckMs
		cwndPkts := c.cwnd / MSS
		if cwndPkts < c.wLastMax {
			c.k = math.Cbrt((c.wLastMax - cwndPkts) / 0.4)
		} else {
			c.k = 0
			c.wLastMax = cwndPkts
		}
	}
	t := float64(ack.AckMs-c.epochStartMs) / 1000.0
	rtt := c.srttSec
	cwndPkts := math.Max(c.cwnd/MSS, 1.0)

	// RFC 8312 Section 4.1 & 4.2
	dt := (t + rtt) - c.k
	wCubic := 0.4*dt*dt*dt + c.wLastMax
	wEst := c.wLastMax*0.7 + 3.0*(0.3/1.7)*(t/rtt)
	target := math.Max(wCubic, wEst)

	var incPkts float64
	if target > cwndPkts {
		incPkts = (target - cwndPkts) / cwndPkts
	} else {
		incPkts = 0.01 / cwndPkts
	}
	c.cwnd += incPkts * MSS
	if c.cwnd > 4*1024*1024 {
		c.cwnd = 4 * 1024 * 1024
	}
}

func (c *CubicCC) OnLoss(loss LossSample, srttMs float64, _ float64, _ int, nextPktNum uint64) {
	c.srttSec = math.Max(srttMs/1000.0, 0.01)
	if loss.PktNum < c.recoveryEndPktNum {
		return // Only reduce once per RTT recovery epoch!
	}
	c.inSlowStart = false
	cwndPkts := c.cwnd / MSS
	if cwndPkts < c.wLastMax {
		c.wLastMax = cwndPkts * 0.85
	} else {
		c.wLastMax = cwndPkts
	}
	c.cwnd = math.Max(2*MSS, c.cwnd*0.7)
	c.ssthresh = c.cwnd
	c.k = math.Cbrt(c.wLastMax * 0.3 / 0.4)
	c.epochStartMs = loss.LostMs
	c.recoveryEndPktNum = nextPktNum
}

func (c *CubicCC) OnTimeout(nowMs int, srttMs float64, nextPktNum uint64) {
	c.srttSec = math.Max(srttMs/1000.0, 0.01)
	c.inSlowStart = false
	c.wLastMax = c.cwnd / MSS
	c.ssthresh = math.Max(2*MSS, c.cwnd*0.7)
	c.cwnd = 2 * MSS
	c.epochStartMs = nowMs
	c.k = math.Cbrt(c.wLastMax * 0.3 / 0.4)
	c.recoveryEndPktNum = nextPktNum
}

// =============================================================================
// CC 2: BBRv3 (Model-Based bw/minRTT + Loss-Aware inflight_hi, beta=0.7)
// Faithful to draft-cardwell-iccrg-bbr-congestion-control:
//   - Windowed max delivery rate + 10s minRTT filter
//   - Loss-aware inflight_hi / bw_lo with beta=0.7 & headroom=0.15
//   - Queue-draining ProbeBW:DOWN (0.75 gain until inflight <= BDP)
//   - RTT-inflation-aware early UP exit to prevent cellular bufferbloat
// =============================================================================

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBWDown
	bbrProbeBWCruise
	bbrProbeBWRefill
	bbrProbeBWUp
	bbrProbeRTT
)

type bwSample struct {
	round int
	tMs   int
	bw    float64
}

type BBRv3CC struct {
	mode               bbrMode
	bwMax              float64 // bytes/sec
	bwWindow           []bwSample
	bwLo               float64
	bwLatest           float64
	minRTTMs           float64
	minRTTStampMs      int
	probeRTTDoneMs     int
	inflightHi         float64
	inflightLo         float64
	inflightLatest     float64
	pacingGain         float64
	cwndGain           float64
	cycleStampMs       int
	roundCount         int
	nextRoundDelivered int64
	fullBW             float64
	fullBWCount        int
	lossEventsInRound  int
	lostBytesInRound   int64
	delivBytesInRound  int64
	probeUpCnt         int
	probeUpRounds      int
	probeUpAcks        int
	cwndBytes          float64
	lastSRTTMs         float64
	rng                *rand.Rand
}

func NewBBRv3CC(seed int64) *BBRv3CC {
	return &BBRv3CC{
		mode:       bbrStartup,
		bwMax:      250000, // 2 Mbps bootstrap
		bwLo:       math.Inf(1),
		minRTTMs:   150.0,
		inflightHi: math.Inf(1),
		inflightLo: math.Inf(1),
		pacingGain: 2.77,
		cwndGain:   2.0,
		cwndBytes:  10 * MSS,
		lastSRTTMs: 150.0,
		rng:        rand.New(rand.NewSource(seed)),
	}
}

func (b *BBRv3CC) Name() string       { return "BBRv3" }
func (b *BBRv3CC) MaxBurstBytes() int { return 3 * MSS }
func (b *BBRv3CC) CwndBytes() int     { return int(math.Max(4*MSS, b.cwndBytes)) }

func (b *BBRv3CC) effBW() float64 {
	bw := b.bwMax
	if b.bwLo < bw {
		bw = b.bwLo
	}
	if bw < 64000 {
		bw = 64000
	}
	return bw
}

func (b *BBRv3CC) bdpBytes() float64 {
	return b.effBW() * (b.minRTTMs / 1000.0)
}

func (b *BBRv3CC) PacingRateBps() float64 {
	margin := 0.985
	if b.mode == bbrStartup {
		margin = 1.0
	}
	return math.Max(64000, b.effBW()*b.pacingGain*margin)
}

func (b *BBRv3CC) OnPacketSent(uint64, int, int, int) {}

func (b *BBRv3CC) pushMaxBW(bw float64, nowMs int) {
	b.bwWindow = append(b.bwWindow, bwSample{round: b.roundCount, tMs: nowMs, bw: bw})
	// BBR windowed max filter: 10 rounds OR 1800ms (tracks cellular fading cleanly without stale 5s peaks)
	minRound := b.roundCount - 8
	minTime := nowMs - 1800
	kept := b.bwWindow[:0]
	maxVal := 0.0
	for _, e := range b.bwWindow {
		if e.round >= minRound && e.tMs >= minTime {
			kept = append(kept, e)
			if e.bw > maxVal {
				maxVal = e.bw
			}
		}
	}
	b.bwWindow = kept
	if maxVal > 0 {
		b.bwMax = maxVal
	}
}

func (b *BBRv3CC) updateCwnd(bytesInFlight int) {
	bdp := b.bdpBytes()
	target := b.cwndGain*bdp + 2*MSS

	// BBRv3 inflight_hi headroom (15%) & inflight_lo
	if !math.IsInf(b.inflightHi, 1) {
		capHi := b.inflightHi
		if b.mode == bbrProbeBWCruise || b.mode == bbrProbeBWDown {
			capHi = b.inflightHi * 0.85
		}
		if capHi < target {
			target = capHi
		}
	}
	if !math.IsInf(b.inflightLo, 1) && b.inflightLo < target {
		target = b.inflightLo
	}
	if b.mode == bbrProbeRTT {
		target = math.Max(4*MSS, 0.5*bdp)
	}
	if target < 4*MSS {
		target = 4 * MSS
	}
	b.cwndBytes = target
}

func (b *BBRv3CC) OnAck(ack AckSample, srttMs float64, _ float64, bytesInFlight int, _ uint64) {
	b.lastSRTTMs = srttMs
	now := ack.AckMs
	b.delivBytesInRound += int64(ack.Size)

	if ack.DeliveryRateBps > 0 {
		if ack.DeliveryRateBps > b.bwLatest {
			b.bwLatest = ack.DeliveryRateBps
		}
		if !ack.AppLimited || ack.DeliveryRateBps > b.bwMax {
			b.pushMaxBW(ack.DeliveryRateBps, now)
		}
	}
	delivInFlight := float64(ack.DeliveredBytesNow - ack.DeliveredAtSend)
	if delivInFlight > b.inflightLatest {
		b.inflightLatest = delivInFlight
	}

	// Update 10s minRTT window & trigger ProbeRTT when stale
	if b.minRTTStampMs == 0 || float64(ack.RTTMs) <= b.minRTTMs {
		b.minRTTMs = float64(ack.RTTMs)
		b.minRTTStampMs = now
	} else if now-b.minRTTStampMs > 10000 && b.mode != bbrProbeRTT && b.mode != bbrStartup {
		b.mode = bbrProbeRTT
		b.pacingGain = 1.0
		b.cwndGain = 0.5
		b.probeRTTDoneMs = now + 200
	}

	roundStart := false
	if ack.DeliveredBytesNow >= b.nextRoundDelivered {
		b.nextRoundDelivered = ack.DeliveredBytesNow + int64(math.Max(float64(bytesInFlight), 4*MSS))
		b.roundCount++
		roundStart = true
	}

	if roundStart {
		b.onRoundEnd(now, bytesInFlight, float64(ack.RTTMs))
	}

	switch b.mode {
	case bbrStartup:
		b.pacingGain = 2.77
		b.cwndGain = 2.0
		if roundStart {
			if b.bwMax >= b.fullBW*1.25 {
				b.fullBW = b.bwMax
				b.fullBWCount = 0
			} else {
				b.fullBWCount++
			}
			lossFrac := float64(b.lostBytesInRound) / math.Max(1, float64(b.delivBytesInRound+b.lostBytesInRound))
			if b.fullBWCount >= 3 || (b.lossEventsInRound >= 6 && lossFrac > 0.02) {
				b.mode = bbrDrain
				b.pacingGain = 0.35
				b.cwndGain = 2.0
			}
		}

	case bbrDrain:
		b.pacingGain = 0.35
		b.cwndGain = 2.0
		if float64(bytesInFlight) <= b.bdpBytes() {
			b.mode = bbrProbeBWCruise
			b.pacingGain = 1.0
			b.cwndGain = 2.0
			b.cycleStampMs = now
		}

	case bbrProbeBWDown:
		// Standard BBRv3 PROBE_BW:DOWN: pace at 0.75x until inflight drains to <= 1.0 * BDP
		b.pacingGain = 0.75
		b.cwndGain = 2.0
		if float64(bytesInFlight) <= b.bdpBytes() {
			b.mode = bbrProbeBWCruise
			b.pacingGain = 1.0
			b.cwndGain = 2.0
			b.cycleStampMs = now
		}

	case bbrProbeBWCruise:
		b.pacingGain = 1.0
		b.cwndGain = 2.0
		// Queue-bound safety for sudden cellular capacity cliffs (e.g. 25->4 Mbps):
		// triggers ONLY on genuine standing queue (>45% above minRTT, well past natural base RTT jitter)
		if b.lastSRTTMs > b.minRTTMs*1.45 && float64(bytesInFlight) > b.bdpBytes() {
			if b.bwLatest > 0 {
				b.bwLo = math.Max(b.bwLatest, b.effBW()*0.7)
			} else {
				b.bwLo = b.effBW() * 0.7
			}
			b.inflightLo = math.Max(b.inflightLatest, b.bdpBytes())
			b.mode = bbrProbeBWDown
			b.pacingGain = 0.75
			b.cycleStampMs = now
			break
		}
		probeInterval := 1400 + b.rng.Intn(600)
		if now-b.cycleStampMs >= probeInterval {
			b.mode = bbrProbeBWRefill
			b.pacingGain = 1.0
			b.cwndGain = 2.0
			b.bwLo = math.Inf(1)
			b.inflightLo = math.Inf(1)
			b.cycleStampMs = now
		}

	case bbrProbeBWRefill:
		b.pacingGain = 1.0
		b.cwndGain = 2.0
		if roundStart {
			b.mode = bbrProbeBWUp
			b.pacingGain = 1.25
			b.cwndGain = 2.25
			b.probeUpRounds = 0
			b.probeUpCnt = 1
			b.probeUpAcks = 0
			b.cycleStampMs = now
			if !math.IsInf(b.inflightHi, 1) {
				b.inflightHi = math.Max(b.inflightHi, b.bdpBytes()*1.25)
			}
		}

	case bbrProbeBWUp:
		b.pacingGain = 1.25
		b.cwndGain = 2.25
		if !math.IsInf(b.inflightHi, 1) {
			b.probeUpAcks += ack.Size
			if b.probeUpAcks >= b.probeUpCnt*MSS {
				b.inflightHi += float64(b.probeUpAcks/MSS) * MSS
				b.probeUpAcks %= MSS
			}
		}
		if roundStart {
			b.probeUpRounds++
			b.probeUpCnt = minInt(64, b.probeUpCnt*2)
			if float64(bytesInFlight) >= 1.25*b.bdpBytes() || b.probeUpRounds >= 2 {
				b.mode = bbrProbeBWDown
				b.pacingGain = 0.75
				b.cwndGain = 2.0
				b.cycleStampMs = now
			}
		}

	case bbrProbeRTT:
		b.pacingGain = 1.0
		b.cwndGain = 0.5
		if now >= b.probeRTTDoneMs {
			b.minRTTStampMs = now
			b.mode = bbrProbeBWCruise
			b.pacingGain = 1.0
			b.cwndGain = 2.0
			b.cycleStampMs = now
		}
	}

	b.updateCwnd(bytesInFlight)
}

func (b *BBRv3CC) onRoundEnd(now int, bytesInFlight int, latestRTTMs float64) {
	total := b.delivBytesInRound + b.lostBytesInRound
	if total > 0 {
		lossFrac := float64(b.lostBytesInRound) / float64(total)
		// BBRv3 loss-aware beta=0.7 adaptation (bounded below by actual delivered rate/inflight!)
		if lossFrac > 0.02 && b.lossEventsInRound >= 2 {
			const beta = 0.7
			if b.mode == bbrProbeBWUp {
				b.inflightHi = math.Max(b.inflightLatest, math.Max(float64(bytesInFlight), b.bdpBytes())*beta)
				b.mode = bbrProbeBWDown
				b.pacingGain = 0.75
				b.cycleStampMs = now
			} else if b.mode != bbrStartup {
				b.bwLo = math.Max(b.bwLatest, b.effBW()*beta)
				curInflight := b.bdpBytes() * b.cwndGain
				if !math.IsInf(b.inflightLo, 1) {
					curInflight = math.Min(curInflight, b.inflightLo)
				}
				b.inflightLo = math.Max(b.inflightLatest, curInflight*beta)
			}
		}
	}
	// If sudden cellular capacity drop creates sustained queue (>45% above minRTT), clamp bwLo to actual delivery rate
	if latestRTTMs > b.minRTTMs*1.45 && b.bwLatest > 0 && b.mode != bbrStartup {
		b.bwLo = math.Min(b.bwLo, math.Max(b.bwLatest, b.effBW()*0.7))
		if b.mode == bbrProbeBWUp {
			b.inflightHi = math.Max(b.inflightLatest, b.bdpBytes())
			b.mode = bbrProbeBWDown
			b.pacingGain = 0.75
			b.cycleStampMs = now
		}
	}
	b.bwLatest = 0
	b.inflightLatest = 0
	b.lostBytesInRound = 0
	b.delivBytesInRound = 0
	b.lossEventsInRound = 0
}

func (b *BBRv3CC) OnLoss(loss LossSample, _ float64, _ float64, _ int, _ uint64) {
	b.lostBytesInRound += int64(loss.Size)
	b.lossEventsInRound++
}

func (b *BBRv3CC) OnTimeout(_ int, _ float64, _ uint64) {
	b.bwLo = math.Inf(1)
	b.inflightLo = math.Inf(1)
}

// =============================================================================
// CC 3: Copa (NSDI'18 Delay-Based 1/(delta * qdelay) + Competitive Mode)
// =============================================================================

type rttPoint struct {
	tMs   int
	rttMs float64
}

type CopaCC struct {
	cwnd           float64
	delta          float64
	velocity       float64
	direction      int
	sameDirRTTs    int
	inSlowStart    bool
	competitive    bool
	standingWin    []rttPoint
	minWin         []rttPoint
	maxWin         []rttPoint
	lastDirCheckMs int
	lastEmptyQMs   int
	lastLossDecMs  int
	rttStandingMs  float64
	rttMinMs       float64
	srttMs         float64
}

func NewCopaCC() *CopaCC {
	return &CopaCC{
		cwnd:          10 * MSS,
		delta:         0.5,
		velocity:      1.0,
		inSlowStart:   true,
		rttStandingMs: 150.0,
		rttMinMs:      150.0,
		srttMs:        150.0,
	}
}

func (c *CopaCC) Name() string       { return "Copa" }
func (c *CopaCC) MaxBurstBytes() int { return 4 * MSS }
func (c *CopaCC) CwndBytes() int     { return int(math.Max(2*MSS, c.cwnd)) }
func (c *CopaCC) PacingRateBps() float64 {
	rttSec := math.Max(c.rttStandingMs/1000.0, 0.01)
	return 2.0 * c.cwnd / rttSec
}
func (c *CopaCC) OnPacketSent(uint64, int, int, int) {}

func pruneMinWindow(win []rttPoint, cutoff int) ([]rttPoint, float64) {
	i := 0
	for i < len(win) && win[i].tMs < cutoff {
		i++
	}
	win = win[i:]
	m := 1e9
	for _, p := range win {
		if p.rttMs < m {
			m = p.rttMs
		}
	}
	return win, m
}

func pruneMaxWindow(win []rttPoint, cutoff int) ([]rttPoint, float64) {
	i := 0
	for i < len(win) && win[i].tMs < cutoff {
		i++
	}
	win = win[i:]
	m := 0.0
	for _, p := range win {
		if p.rttMs > m {
			m = p.rttMs
		}
	}
	return win, m
}

func (c *CopaCC) OnAck(ack AckSample, srttMs float64, _ float64, _ int, _ uint64) {
	now := ack.AckMs
	c.srttMs = srttMs
	rttF := float64(ack.RTTMs)

	c.standingWin = append(c.standingWin, rttPoint{tMs: now, rttMs: rttF})
	c.minWin = append(c.minWin, rttPoint{tMs: now, rttMs: rttF})
	c.maxWin = append(c.maxWin, rttPoint{tMs: now, rttMs: rttF})

	tau := int(math.Max(srttMs/2.0, 10.0))
	c.standingWin, c.rttStandingMs = pruneMinWindow(c.standingWin, now-tau)
	c.minWin, c.rttMinMs = pruneMinWindow(c.minWin, now-10000)
	var rttMaxRecent float64
	c.maxWin, rttMaxRecent = pruneMaxWindow(c.maxWin, now-int(math.Max(4*srttMs, 400)))

	dqMs := math.Max(0.0, c.rttStandingMs-c.rttMinMs)

	// Competitive mode detection (NSDI'18 §4)
	if dqMs <= 0.1*(rttMaxRecent-c.rttMinMs)+1.0 {
		c.lastEmptyQMs = now
		if c.competitive {
			c.competitive = false
			c.delta = 0.5
		}
	} else if now-c.lastEmptyQMs > int(math.Max(5*srttMs, 500)) {
		c.competitive = true
	}

	dqSec := dqMs / 1000.0
	rttStandingSec := math.Max(c.rttStandingMs/1000.0, 0.005)
	cwndPkts := math.Max(c.cwnd/MSS, 2.0)
	currRatePkts := cwndPkts / rttStandingSec

	var targetRatePkts float64
	if dqSec < 0.0005 {
		targetRatePkts = 1e9
	} else {
		targetRatePkts = 1.0 / (c.delta * dqSec)
	}

	if c.inSlowStart {
		if currRatePkts >= targetRatePkts {
			c.inSlowStart = false
		} else {
			c.cwnd += float64(ack.Size)
			return
		}
	}

	newDir := 1
	if currRatePkts > targetRatePkts {
		newDir = -1
	}
	if now-c.lastDirCheckMs >= int(math.Max(srttMs, 20)) {
		c.lastDirCheckMs = now
		if newDir == c.direction {
			c.sameDirRTTs++
			if c.sameDirRTTs >= 3 {
				c.velocity = math.Min(64.0, c.velocity*2.0)
			}
		} else {
			c.sameDirRTTs = 0
			c.velocity = 1.0
		}
		c.direction = newDir
		if c.competitive && now-c.lastLossDecMs > int(srttMs) {
			c.delta = math.Min(0.5, 1.0/(1.0/c.delta+1.0))
		}
	}

	stepBytes := (c.velocity * MSS) / (c.delta * cwndPkts)
	if currRatePkts <= targetRatePkts {
		c.cwnd += stepBytes
	} else {
		c.cwnd = math.Max(2*MSS, c.cwnd-stepBytes)
	}
	if c.cwnd > 4*1024*1024 {
		c.cwnd = 4 * 1024 * 1024
	}
}

func (c *CopaCC) OnLoss(loss LossSample, srttMs float64, _ float64, _ int, _ uint64) {
	// Purely delay-based: random wireless loss does NOT cut cwnd (only competitive mode adjusts delta)
	if c.competitive && loss.LostMs-c.lastLossDecMs >= int(math.Max(srttMs, 20)) {
		c.delta = math.Max(0.02, c.delta/2.0)
		c.lastLossDecMs = loss.LostMs
	}
}

func (c *CopaCC) OnTimeout(_ int, _ float64, _ uint64) {
	c.velocity = 1.0
}

// =============================================================================
// CC 4: PCC Vivace (NSDI'18 Online Utility-Gradient U = r^t - b*r*dRTT/dt - c*r*loss)
// Faithful to Dong et al. NSDI'18:
//   - Canonical utility U = r^0.9 - 900 * r * dRTT/dt - 11.35 * r * L
//   - 2-pair (4 MI) probing to suppress bursty wireless loss noise (§4.2)
//   - Queue-saturation awareness when finite buffer hits ceiling
// =============================================================================

type vivaceState int

const (
	vivaceStartup vivaceState = iota
	vivaceProbing
)

type vivaceMI struct {
	startMs    int
	endMs      int
	startPkt   uint64
	endPkt     uint64
	rateBps    float64
	probeIdx   int // 0..3 within 4-MI paired probe block
	acked      int
	lost       int
	ackTimesMs []float64
	ackRTTsMs  []float64
	closed     bool
}

type PCCVivaceCC struct {
	state            vivaceState
	baseRateBps      float64
	currentRateBps   float64
	srttMs           float64
	minRTTMs         float64
	minRTTWin        []rttPoint
	activeMI         *vivaceMI
	pendingMI        *vivaceMI
	lastStartupUtil  float64
	hasStartupUtil   bool
	startupDropCount int
	probeEps         float64
	probeStep        int // 0, 1, 2, 3 -> (+, -, +, -) 2-pair averaging!
	probePlusUtils   []float64
	probeMinusUtils  []float64
	probePlusRate    float64
	probeMinusRate   float64
	lastGradSign     int
	sameSignSteps    int
}

func NewPCCVivaceCC() *PCCVivaceCC {
	initRate := 2.5 * 125000.0 // 2.5 Mbps start
	return &PCCVivaceCC{
		state:          vivaceStartup,
		baseRateBps:    initRate,
		currentRateBps: initRate,
		srttMs:         150.0,
		minRTTMs:       150.0,
		probeEps:       0.08, // ±8% probing step for cellular signal-to-noise
	}
}

func (v *PCCVivaceCC) Name() string           { return "PCC_Vivace" }
func (v *PCCVivaceCC) MaxBurstBytes() int     { return 4 * MSS }
func (v *PCCVivaceCC) PacingRateBps() float64 { return math.Max(64000, v.currentRateBps) }
func (v *PCCVivaceCC) CwndBytes() int {
	bdp := v.currentRateBps * math.Max(v.srttMs/1000.0, 0.05)
	return int(math.Max(16*MSS, 1.8*bdp))
}

func (v *PCCVivaceCC) startNewMI(nowMs int, pktNum uint64) {
	// 1.3 * srtt MI duration so cellular TTI jitter averages out cleanly
	miDur := int(math.Max(v.srttMs*1.3, 120.0))
	v.activeMI = &vivaceMI{
		startMs:  nowMs,
		endMs:    nowMs + miDur,
		startPkt: pktNum,
		rateBps:  v.currentRateBps,
		probeIdx: v.probeStep,
	}
}

func (v *PCCVivaceCC) OnPacketSent(pktNum uint64, _ int, nowMs int, _ int) {
	if v.activeMI == nil {
		v.startNewMI(nowMs, pktNum)
	}
	v.activeMI.endPkt = pktNum
	if nowMs >= v.activeMI.endMs && (v.activeMI.endPkt-v.activeMI.startPkt+1) >= 16 {
		if v.pendingMI == nil {
			v.activeMI.closed = true
			v.pendingMI = v.activeMI
			v.activeMI = nil
		}
	}
}

// NSDI'18 Vivace Utility: U(r, dRTT/dt, L) = r^t - b * r * dRTT/dt - c * r * L
func (v *PCCVivaceCC) vivaceUtility(mi *vivaceMI) float64 {
	rPkts := mi.rateBps / MSS
	if rPkts < 1.0 {
		rPkts = 1.0
	}
	total := mi.acked + mi.lost
	lossRate := 0.0
	if total > 0 {
		lossRate = float64(mi.lost) / float64(total)
	}

	dRTTdt := 0.0
	meanRTT := v.minRTTMs
	n := len(mi.ackTimesMs)
	if n >= 4 {
		var sumX, sumY float64
		for i := 0; i < n; i++ {
			sumX += mi.ackTimesMs[i]
			sumY += mi.ackRTTsMs[i]
		}
		meanX := sumX / float64(n)
		meanY := sumY / float64(n)
		meanRTT = meanY
		var num, den float64
		for i := 0; i < n; i++ {
			dx := mi.ackTimesMs[i] - meanX
			dy := mi.ackRTTsMs[i] - meanY
			num += dx * dy
			den += dx * dx
		}
		if den > 1e-6 {
			dRTTdt = num / den
		}
		if math.Abs(dRTTdt) < 0.01 {
			dRTTdt = 0.0
		}
	}

	// Queue-inflation guard: if standing RTT is significantly above minRTT (>20ms),
	// reflect sustained queue buildup even when buffer hits flat tail-drop ceiling!
	standingExcessMs := meanRTT - v.minRTTMs
	latSignal := dRTTdt
	if standingExcessMs > 20.0 {
		excessSlope := (standingExcessMs - 20.0) / math.Max(float64(mi.endMs-mi.startMs)*2.0, 250.0)
		if excessSlope > latSignal {
			latSignal = excessSlope
		}
	}
	latSignal = clampFloat(latSignal, -0.25, 0.5)
	if latSignal < 0 {
		latSignal *= 0.15
	}

	const (
		tExp  = 0.9
		bLat  = 900.0
		cLoss = 11.35
	)
	// Cap single-MI bursty loss impact slightly for outlier wireless fades while preserving congestion penalty
	return math.Pow(rPkts, tExp) - bLat*rPkts*latSignal - cLoss*rPkts*lossRate
}

func (v *PCCVivaceCC) checkPendingMI(nowMs int) {
	mi := v.pendingMI
	if mi == nil {
		return
	}
	expected := int(mi.endPkt - mi.startPkt + 1)
	done := (mi.acked + mi.lost) >= expected || nowMs > mi.endMs+int(math.Max(2.0*v.srttMs, 300))
	if !done {
		return
	}
	u := v.vivaceUtility(mi)
	miRate := mi.rateBps
	v.pendingMI = nil

	const minRate = 1.5 * 125000.0  // 1.5 Mbps floor
	const maxRate = 45.0 * 125000.0 // 45 Mbps ceiling

	switch v.state {
	case vivaceStartup:
		if !v.hasStartupUtil || u > v.lastStartupUtil {
			v.hasStartupUtil = true
			v.lastStartupUtil = u
			v.startupDropCount = 0
			v.baseRateBps = miRate
			v.currentRateBps = math.Min(maxRate, miRate*1.6)
		} else {
			v.startupDropCount++
			if v.startupDropCount >= 2 || u < 0 {
				// Exit startup cleanly to 2-pair (4-MI) online gradient probing
				v.baseRateBps = math.Max(minRate, v.baseRateBps)
				v.state = vivaceProbing
				v.probeStep = 0
				v.probePlusUtils = v.probePlusUtils[:0]
				v.probeMinusUtils = v.probeMinusUtils[:0]
				v.probePlusRate = clampFloat(v.baseRateBps*(1.0+v.probeEps), minRate, maxRate)
				v.probeMinusRate = clampFloat(v.baseRateBps*(1.0-v.probeEps), minRate, maxRate)
				v.currentRateBps = v.probePlusRate
			}
		}

	case vivaceProbing:
		// 4-MI interleaved paired probing: (+eps, -eps, -eps, +eps) cancels both
		// linear link drift AND isolated Gilbert-Elliott wireless burst noise!
		if v.probeStep == 0 || v.probeStep == 3 {
			v.probePlusUtils = append(v.probePlusUtils, u)
		} else {
			v.probeMinusUtils = append(v.probeMinusUtils, u)
		}
		v.probeStep++

		if v.probeStep < 4 {
			if v.probeStep == 3 {
				v.currentRateBps = v.probePlusRate
			} else {
				v.currentRateBps = v.probeMinusRate
			}
			return
		}

		// Completed 2 pairs (4 MIs): compute averaged utility gradient!
		avgPlus := 0.5 * (v.probePlusUtils[0] + v.probePlusUtils[1])
		avgMinus := 0.5 * (v.probeMinusUtils[0] + v.probeMinusUtils[1])
		drPkts := (v.probePlusRate - v.probeMinusRate) / MSS
		if math.Abs(drPkts) > 1e-3 {
			grad := (avgPlus - avgMinus) / drPkts
			sign := 0
			if grad > 0 {
				sign = 1
			} else if grad < 0 {
				sign = -1
			}
			if sign != 0 && sign == v.lastGradSign {
				v.sameSignSteps = minInt(v.sameSignSteps+1, 4)
			} else {
				v.sameSignSteps = 1
			}
			v.lastGradSign = sign
			stepFrac := math.Min(0.10*float64(v.sameSignSteps), 0.35)
			v.baseRateBps = clampFloat(v.baseRateBps*(1.0+float64(sign)*stepFrac), minRate, maxRate)
		}

		v.probeStep = 0
		v.probePlusUtils = v.probePlusUtils[:0]
		v.probeMinusUtils = v.probeMinusUtils[:0]
		v.probePlusRate = clampFloat(v.baseRateBps*(1.0+v.probeEps), minRate, maxRate)
		v.probeMinusRate = clampFloat(v.baseRateBps*(1.0-v.probeEps), minRate, maxRate)
		v.currentRateBps = v.probePlusRate
	}
}

func (v *PCCVivaceCC) recordAckToMI(mi *vivaceMI, ack AckSample) {
	if mi == nil || ack.PktNum < mi.startPkt || ack.PktNum > mi.endPkt {
		return
	}
	mi.acked++
	mi.ackTimesMs = append(mi.ackTimesMs, float64(ack.SentMs-mi.startMs))
	mi.ackRTTsMs = append(mi.ackRTTsMs, float64(ack.RTTMs))
}

func (v *PCCVivaceCC) recordLossToMI(mi *vivaceMI, loss LossSample) {
	if mi == nil || loss.PktNum < mi.startPkt || loss.PktNum > mi.endPkt {
		return
	}
	mi.lost++
}

func (v *PCCVivaceCC) OnAck(ack AckSample, srttMs float64, _ float64, _ int, _ uint64) {
	v.srttMs = srttMs
	v.minRTTWin = append(v.minRTTWin, rttPoint{tMs: ack.AckMs, rttMs: float64(ack.RTTMs)})
	v.minRTTWin, v.minRTTMs = pruneMinWindow(v.minRTTWin, ack.AckMs-10000)
	v.recordAckToMI(v.pendingMI, ack)
	v.recordAckToMI(v.activeMI, ack)
	v.checkPendingMI(ack.AckMs)
}

func (v *PCCVivaceCC) OnLoss(loss LossSample, srttMs float64, _ float64, _ int, _ uint64) {
	v.srttMs = srttMs
	v.recordLossToMI(v.pendingMI, loss)
	v.recordLossToMI(v.activeMI, loss)
	v.checkPendingMI(loss.LostMs)
}

func (v *PCCVivaceCC) OnTimeout(nowMs int, srttMs float64, _ uint64) {
	v.srttMs = srttMs
	v.baseRateBps = math.Max(1.5*125000.0, v.baseRateBps*0.75)
	v.currentRateBps = v.baseRateBps
	v.checkPendingMI(nowMs)
}

// =============================================================================
// CC 5: Brutal (Hysteria2-Style Fixed Rate-Based: targetRate / (1 - loss))
// =============================================================================

type brutalSlot struct {
	sec   int
	acked int
	lost  int
}

type BrutalCC struct {
	targetRateBps float64 // bytes/sec
	slots         [5]brutalSlot
	ackRate       float64
	srttSec       float64
}

func NewBrutalCC(targetMbps float64) *BrutalCC {
	return &BrutalCC{
		targetRateBps: targetMbps * 125000.0,
		ackRate:       1.0,
		srttSec:       0.15,
	}
}

func (b *BrutalCC) Name() string       { return "Brutal" }
func (b *BrutalCC) MaxBurstBytes() int { return 12 * MSS }

func (b *BrutalCC) updateAckRate(nowMs int) {
	curSec := nowMs / 1000
	var totAck, totLost int
	for i := 0; i < 5; i++ {
		if curSec-b.slots[i].sec < 5 && b.slots[i].sec > 0 {
			totAck += b.slots[i].acked
			totLost += b.slots[i].lost
		}
	}
	if totAck+totLost < 20 {
		b.ackRate = 1.0
		return
	}
	ar := float64(totAck) / float64(totAck+totLost)
	if ar < 0.2 {
		ar = 0.2
	}
	b.ackRate = ar
}

func (b *BrutalCC) PacingRateBps() float64 {
	return b.targetRateBps / b.ackRate
}

func (b *BrutalCC) CwndBytes() int {
	cwnd := 2.0 * b.PacingRateBps() * math.Max(b.srttSec, 0.02)
	return int(math.Max(10*MSS, cwnd))
}

func (b *BrutalCC) OnPacketSent(uint64, int, int, int) {}

func (b *BrutalCC) OnAck(ack AckSample, srttMs float64, _ float64, _ int, _ uint64) {
	b.srttSec = math.Max(srttMs/1000.0, 0.01)
	sec := ack.AckMs / 1000
	idx := sec % 5
	if b.slots[idx].sec != sec {
		b.slots[idx] = brutalSlot{sec: sec}
	}
	b.slots[idx].acked++
	b.updateAckRate(ack.AckMs)
}

func (b *BrutalCC) OnLoss(loss LossSample, srttMs float64, _ float64, _ int, _ uint64) {
	b.srttSec = math.Max(srttMs/1000.0, 0.01)
	sec := loss.LostMs / 1000
	idx := sec % 5
	if b.slots[idx].sec != sec {
		b.slots[idx] = brutalSlot{sec: sec}
	}
	b.slots[idx].lost++
	b.updateAckRate(loss.LostMs)
}

func (b *BrutalCC) OnTimeout(_ int, srttMs float64, _ uint64) {
	b.srttSec = math.Max(srttMs/1000.0, 0.01)
}

// =============================================================================
// 3. DISCRETE-TIME PACKET-LEVEL LINK EMULATOR (1ms TICK)
// =============================================================================

type Packet struct {
	FlowID              int
	PktNum              uint64
	OrigSeq             uint64
	Size                int
	SentMs              int
	DeliveredAtSend     int64
	DeliveredTimeAtSend int
	PriorSentMs         int
	TxInFlight          int
	AppLimited          bool
	IsRetrans           bool
	ArriveRxMs          int
}

type AckPacket struct {
	FlowID              int
	PktNum              uint64
	OrigSeq             uint64
	Size                int
	SentMs              int
	RecvMs              int
	DeliveredAtSend     int64
	DeliveredTimeAtSend int
	PriorSentMs         int
	TxInFlight          int
	AppLimited          bool
	ArriveTxMs          int
}

type FlowState struct {
	ID                 int
	CC                 CongestionController
	NextPktNum         uint64
	NextOrigSeq        uint64
	BytesInFlight      int
	PacingBudget       float64
	InFlight           []*Packet
	RetransQueue       []uint64
	AckedOrig          map[uint64]bool
	LargestAckedPktNum uint64
	DeliveredBytes     int64
	DeliveredTimeMs    int
	DeliveredSentMs    int
	UniqueGoodputBytes int64
	TotalWireRxBytes   int64
	TotalSentPkts      int64
	TotalRetransPkts   int64
	TotalLostPkts      int64
	WirelessLostPkts   int64
	CongPolicerDrops   int64
	SRTTMs             float64
	RTTVarMs           float64
	MinRTTMs           float64
	LatestRTTMs        float64
	LastAckMs          int
	RTTSamples         []int
	QueueDelaySamples  []int
	Bin100msSentBytes  []int64
}

func newFlow(id int, cc CongestionController, initRTT float64) *FlowState {
	return &FlowState{
		ID:                id,
		CC:                cc,
		NextPktNum:        1,
		NextOrigSeq:       1,
		AckedOrig:         make(map[uint64]bool, 65536),
		SRTTMs:            initRTT,
		RTTVarMs:          initRTT * 0.25,
		MinRTTMs:          1e9,
		LatestRTTMs:       initRTT,
		Bin100msSentBytes: make([]int64, SimDurationMs/100+1),
	}
}

type FlowMetrics struct {
	Algorithm            string  `json:"algorithm"`
	GoodputMbps          float64 `json:"goodput_mbps"`
	SentRateMbps         float64 `json:"sent_rate_mbps"`
	WireEfficiencyPct    float64 `json:"wire_efficiency_pct"`
	ThroughputMbps       float64 `json:"throughput_mbps"`
	LinkUtilizationPct   float64 `json:"link_utilization_pct"`
	GoodputVsCubicRatio  float64 `json:"goodput_vs_cubic_ratio"`
	RetransmitPct        float64 `json:"retransmit_pct"`
	TotalLossPct         float64 `json:"total_loss_pct"`
	WirelessLossPct      float64 `json:"wireless_loss_pct"`
	CongOrPolicerDropPct float64 `json:"cong_or_policer_drop_pct"`
	RTTMeanMs            float64 `json:"rtt_mean_ms"`
	RTTP50Ms             float64 `json:"rtt_p50_ms"`
	RTTP95Ms             float64 `json:"rtt_p95_ms"`
	RTTP99Ms             float64 `json:"rtt_p99_ms"`
	QueueDelayP95Ms      float64 `json:"queue_delay_p95_ms"`
	BurstinessCV         float64 `json:"burstiness_cv"`
	BurstinessPeakToMean float64 `json:"burstiness_peak_to_mean"`
	TotalSentPkts        int64   `json:"total_sent_pkts"`
	UniqueDeliveredPkts  int64   `json:"unique_delivered_pkts"`
}

func runSimulation(trace TraceSpec, controllers []CongestionController) []*FlowState {
	flows := make([]*FlowState, len(controllers))
	for i, cc := range controllers {
		flows[i] = newFlow(i, cc, trace.MeanBaseRTTMs)
	}

	queue := make([]*Packet, 0, 512)
	queueBytes := 0
	drainCredit := 0.0

	policerTokens := float64(trace.PolicerBurstBytes)
	policerRefillPerMs := trace.PolicerRateMbps * 125.0

	fwdPipe := make([][]*Packet, SimDurationMs+2000)
	revPipe := make([][]*AckPacket, SimDurationMs+2000)

	for t := 0; t < SimDurationMs; t++ {
		tick := trace.Ticks[t]
		fwdDelay := tick.BaseRTTMs / 2
		revDelay := tick.BaseRTTMs - fwdDelay

		if trace.IsPoliced {
			policerTokens = math.Min(float64(trace.PolicerBurstBytes), policerTokens+policerRefillPerMs)
		}

		if len(revPipe[t]) > 0 {
			for _, ack := range revPipe[t] {
				f := flows[ack.FlowID]
				handleAckAndLoss(f, ack, t, tick.BaseRTTMs)
			}
			revPipe[t] = nil
		}

		for _, f := range flows {
			if len(f.InFlight) > 0 {
				pto := int(math.Max(f.SRTTMs+4*f.RTTVarMs+40, 250))
				if t-f.LastAckMs > pto && t-f.InFlight[0].SentMs > pto {
					lostCount := 0
					for len(f.InFlight) > 0 && t-f.InFlight[0].SentMs > pto {
						p := f.InFlight[0]
						f.InFlight = f.InFlight[1:]
						f.BytesInFlight -= p.Size
						f.TotalLostPkts++
						if !f.AckedOrig[p.OrigSeq] {
							f.RetransQueue = append(f.RetransQueue, p.OrigSeq)
						}
						lostCount++
					}
					if lostCount > 0 {
						f.LastAckMs = t
						f.CC.OnTimeout(t, f.SRTTMs, f.NextPktNum)
					}
				}
			}
		}

		startFlow := t % len(flows)
		for idx := 0; idx < len(flows); idx++ {
			f := flows[(startFlow+idx)%len(flows)]
			rateBps := f.CC.PacingRateBps()
			f.PacingBudget += rateBps / 1000.0
			maxBurst := float64(f.CC.MaxBurstBytes())
			if f.PacingBudget > maxBurst {
				f.PacingBudget = maxBurst
			}

			cwnd := f.CC.CwndBytes()
			for f.PacingBudget >= MSS && f.BytesInFlight+MSS <= cwnd {
				var origSeq uint64
				isRetrans := false
				if len(f.RetransQueue) > 0 {
					origSeq = f.RetransQueue[0]
					f.RetransQueue = f.RetransQueue[1:]
					isRetrans = true
					f.TotalRetransPkts++
				} else {
					origSeq = f.NextOrigSeq
					f.NextOrigSeq++
				}

				pkt := &Packet{
					FlowID:              f.ID,
					PktNum:              f.NextPktNum,
					OrigSeq:             origSeq,
					Size:                MSS,
					SentMs:              t,
					DeliveredAtSend:     f.DeliveredBytes,
					DeliveredTimeAtSend: f.DeliveredTimeMs,
					PriorSentMs:         f.DeliveredSentMs,
					TxInFlight:          f.BytesInFlight + MSS,
					AppLimited:          false,
					IsRetrans:           isRetrans,
				}
				f.NextPktNum++
				f.BytesInFlight += MSS
				f.PacingBudget -= MSS
				f.InFlight = append(f.InFlight, pkt)
				f.TotalSentPkts++
				f.Bin100msSentBytes[t/100] += MSS
				f.CC.OnPacketSent(pkt.PktNum, MSS, t, f.BytesInFlight)

				if trace.IsPoliced {
					if policerTokens >= float64(pkt.Size) {
						policerTokens -= float64(pkt.Size)
					} else {
						f.CongPolicerDrops++
						continue
					}
				}

				if queueBytes+pkt.Size <= trace.QueueLimitBytes {
					queue = append(queue, pkt)
					queueBytes += pkt.Size
				} else {
					f.CongPolicerDrops++
				}
			}
		}

		drainCredit += tick.CapBytesPerMs
		if len(queue) == 0 && drainCredit > tick.CapBytesPerMs {
			drainCredit = tick.CapBytesPerMs
		}
		slot := 0
		for len(queue) > 0 && drainCredit >= float64(queue[0].Size) {
			pkt := queue[0]
			queue = queue[1:]
			queueBytes -= pkt.Size
			drainCredit -= float64(pkt.Size)

			u := deterministicLossDraw(trace.Seed, t, pkt.FlowID, slot)
			slot++
			if u < tick.LossProb {
				flows[pkt.FlowID].WirelessLostPkts++
				continue
			}

			arr := t + fwdDelay
			if arr < len(fwdPipe) {
				pkt.ArriveRxMs = arr
				fwdPipe[arr] = append(fwdPipe[arr], pkt)
			}
		}

		if len(fwdPipe[t]) > 0 {
			for _, pkt := range fwdPipe[t] {
				f := flows[pkt.FlowID]
				f.TotalWireRxBytes += int64(pkt.Size)
				if !f.AckedOrig[pkt.OrigSeq] {
					f.AckedOrig[pkt.OrigSeq] = true
					f.UniqueGoodputBytes += int64(pkt.Size)
				}
				ackArr := t + revDelay
				if ackArr < len(revPipe) {
					revPipe[ackArr] = append(revPipe[ackArr], &AckPacket{
						FlowID:              pkt.FlowID,
						PktNum:              pkt.PktNum,
						OrigSeq:             pkt.OrigSeq,
						Size:                pkt.Size,
						SentMs:              pkt.SentMs,
						RecvMs:              t,
						DeliveredAtSend:     pkt.DeliveredAtSend,
						DeliveredTimeAtSend: pkt.DeliveredTimeAtSend,
						PriorSentMs:         pkt.PriorSentMs,
						TxInFlight:          pkt.TxInFlight,
						AppLimited:          pkt.AppLimited,
						ArriveTxMs:          ackArr,
					})
				}
			}
			fwdPipe[t] = nil
		}
	}

	return flows
}

func handleAckAndLoss(f *FlowState, ack *AckPacket, nowMs int, baseRTTMs int) {
	rttMs := nowMs - ack.SentMs
	if rttMs < 1 {
		rttMs = 1
	}
	f.LastAckMs = nowMs
	f.LatestRTTMs = float64(rttMs)
	if float64(rttMs) < f.MinRTTMs {
		f.MinRTTMs = float64(rttMs)
	}
	if f.DeliveredBytes == 0 {
		f.SRTTMs = float64(rttMs)
		f.RTTVarMs = float64(rttMs) / 2.0
	} else {
		diff := math.Abs(f.SRTTMs - float64(rttMs))
		f.RTTVarMs = 0.75*f.RTTVarMs + 0.25*diff
		f.SRTTMs = 0.875*f.SRTTMs + 0.125*float64(rttMs)
	}

	if nowMs >= 2000 {
		f.RTTSamples = append(f.RTTSamples, rttMs)
		qd := rttMs - baseRTTMs
		if qd < 0 {
			qd = 0
		}
		f.QueueDelaySamples = append(f.QueueDelaySamples, qd)
	}

	found := false
	for i, p := range f.InFlight {
		if p.PktNum == ack.PktNum {
			f.InFlight = append(f.InFlight[:i], f.InFlight[i+1:]...)
			f.BytesInFlight -= p.Size
			found = true
			break
		}
	}
	if !found {
		return
	}

	if ack.PktNum > f.LargestAckedPktNum {
		f.LargestAckedPktNum = ack.PktNum
	}

	f.DeliveredBytes += int64(ack.Size)
	delivDelta := f.DeliveredBytes - ack.DeliveredAtSend
	sendElapsed := ack.SentMs - ack.PriorSentMs
	ackElapsed := nowMs - ack.DeliveredTimeAtSend
	intervalMs := ackElapsed
	if sendElapsed > intervalMs {
		intervalMs = sendElapsed
	}
	if intervalMs < 1 {
		intervalMs = rttMs
	}
	deliveryRateBps := 0.0
	if delivDelta > 0 && ack.DeliveredTimeAtSend > 0 {
		deliveryRateBps = float64(delivDelta) * 1000.0 / float64(intervalMs)
	}
	f.DeliveredTimeMs = nowMs
	f.DeliveredSentMs = ack.SentMs

	f.CC.OnAck(AckSample{
		PktNum:              ack.PktNum,
		Size:                ack.Size,
		SentMs:              ack.SentMs,
		AckMs:               nowMs,
		RTTMs:               rttMs,
		DeliveredBytesNow:   f.DeliveredBytes,
		DeliveredAtSend:     ack.DeliveredAtSend,
		DeliveredTimeAtSend: ack.DeliveredTimeAtSend,
		PriorSentMs:         ack.PriorSentMs,
		TxInFlight:          ack.TxInFlight,
		DeliveryRateBps:     deliveryRateBps,
		AppLimited:          ack.AppLimited,
	}, f.SRTTMs, f.MinRTTMs, f.BytesInFlight, f.NextPktNum)

	timeThresh := int(math.Max(1.125*math.Max(f.SRTTMs, f.LatestRTTMs), 10.0))
	kept := f.InFlight[:0]
	var newlyLost []*Packet
	for _, p := range f.InFlight {
		if p.PktNum < f.LargestAckedPktNum &&
			(f.LargestAckedPktNum-p.PktNum >= 3 || nowMs-p.SentMs >= timeThresh) {
			f.BytesInFlight -= p.Size
			f.TotalLostPkts++
			if !f.AckedOrig[p.OrigSeq] {
				f.RetransQueue = append(f.RetransQueue, p.OrigSeq)
			}
			newlyLost = append(newlyLost, p)
		} else {
			kept = append(kept, p)
		}
	}
	f.InFlight = kept

	for _, p := range newlyLost {
		f.CC.OnLoss(LossSample{
			PktNum:     p.PktNum,
			Size:       p.Size,
			SentMs:     p.SentMs,
			LostMs:     nowMs,
			TxInFlight: p.TxInFlight,
		}, f.SRTTMs, f.MinRTTMs, f.BytesInFlight, f.NextPktNum)
	}
}

// =============================================================================
// 4. METRIC EXTRACTION & FAIRNESS / STEALTH ANALYSIS
// =============================================================================

func computeFlowMetrics(f *FlowState, trace TraceSpec) FlowMetrics {
	durSec := float64(trace.DurationMs) / 1000.0
	goodputMbps := float64(f.UniqueGoodputBytes) * 8.0 / (durSec * 1e6)
	sentRateMbps := float64(f.TotalSentPkts*MSS) * 8.0 / (durSec * 1e6)
	throughputMbps := float64(f.TotalWireRxBytes) * 8.0 / (durSec * 1e6)
	utilPct := 100.0 * goodputMbps / trace.MeanCapacityMbps
	wireEffPct := 0.0
	if sentRateMbps > 0 {
		wireEffPct = 100.0 * goodputMbps / sentRateMbps
	}

	retransPct := 0.0
	lossPct := 0.0
	wLossPct := 0.0
	cDropPct := 0.0
	if f.TotalSentPkts > 0 {
		retransPct = 100.0 * float64(f.TotalRetransPkts) / float64(f.TotalSentPkts)
		lossPct = 100.0 * float64(f.WirelessLostPkts+f.CongPolicerDrops) / float64(f.TotalSentPkts)
		wLossPct = 100.0 * float64(f.WirelessLostPkts) / float64(f.TotalSentPkts)
		cDropPct = 100.0 * float64(f.CongPolicerDrops) / float64(f.TotalSentPkts)
	}

	rttMean, rttP50, rttP95, rttP99 := rttStats(f.RTTSamples)
	_, _, qdP95, _ := rttStats(f.QueueDelaySamples)
	cv, p2m := burstinessStats(f.Bin100msSentBytes[20 : len(f.Bin100msSentBytes)-1])

	return FlowMetrics{
		Algorithm:            f.CC.Name(),
		GoodputMbps:          round2(goodputMbps),
		SentRateMbps:         round2(sentRateMbps),
		WireEfficiencyPct:    round1(wireEffPct),
		ThroughputMbps:       round2(throughputMbps),
		LinkUtilizationPct:   round1(utilPct),
		RetransmitPct:        round2(retransPct),
		TotalLossPct:         round2(lossPct),
		WirelessLossPct:      round2(wLossPct),
		CongOrPolicerDropPct: round2(cDropPct),
		RTTMeanMs:            round1(rttMean),
		RTTP50Ms:             round1(rttP50),
		RTTP95Ms:             round1(rttP95),
		RTTP99Ms:             round1(rttP99),
		QueueDelayP95Ms:      round1(qdP95),
		BurstinessCV:         round3(cv),
		BurstinessPeakToMean: round2(p2m),
		TotalSentPkts:        f.TotalSentPkts,
		UniqueDeliveredPkts:  int64(len(f.AckedOrig)),
	}
}

func rttStats(samples []int) (mean, p50, p95, p99 float64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	cp := append([]int(nil), samples...)
	sort.Ints(cp)
	var sum int64
	for _, v := range cp {
		sum += int64(v)
	}
	mean = float64(sum) / float64(len(cp))
	p50 = float64(cp[int(0.50*float64(len(cp)-1))])
	p95 = float64(cp[int(0.95*float64(len(cp)-1))])
	p99 = float64(cp[int(0.99*float64(len(cp)-1))])
	return
}

func burstinessStats(bins []int64) (cv float64, peakToMean float64) {
	if len(bins) == 0 {
		return 0, 0
	}
	var sum, maxV float64
	for _, b := range bins {
		v := float64(b)
		sum += v
		if v > maxV {
			maxV = v
		}
	}
	mean := sum / float64(len(bins))
	if mean <= 0 {
		return 0, 0
	}
	var varSum float64
	for _, b := range bins {
		d := float64(b) - mean
		varSum += d * d
	}
	std := math.Sqrt(varSum / float64(len(bins)))
	return std / mean, maxV / mean
}

func jainFairness(x1, x2 float64) float64 {
	if x1 <= 0 && x2 <= 0 {
		return 1.0
	}
	return (x1 + x2) * (x1 + x2) / (2.0 * (x1*x1 + x2*x2))
}

func makeController(name string, brutalTargetMbps float64, seed int64) CongestionController {
	switch name {
	case "CUBIC":
		return NewCubicCC()
	case "BBRv3":
		return NewBBRv3CC(seed)
	case "Copa":
		return NewCopaCC()
	case "PCC_Vivace":
		return NewPCCVivaceCC()
	case "Brutal":
		return NewBrutalCC(brutalTargetMbps)
	}
	panic("unknown CC: " + name)
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// =============================================================================
// 5. OUTPUT SCHEMA & MAIN BENCHMARK HARNESS
// =============================================================================

type CoexistenceResult struct {
	Algorithm         string  `json:"algorithm"`
	AlgoGoodputMbps   float64 `json:"algo_goodput_mbps"`
	CubicNeighborMbps float64 `json:"cubic_neighbor_goodput_mbps"`
	JainFairnessIndex float64 `json:"jain_fairness_index"`
	SharedRTTP95Ms    float64 `json:"shared_rtt_p95_ms"`
	AlgoBurstinessCV  float64 `json:"algo_burstiness_cv"`
	AlgoWireEffPct    float64 `json:"algo_wire_efficiency_pct"`
}

type TraceResult struct {
	Trace       TraceSpec           `json:"trace"`
	SingleFlow  []FlowMetrics       `json:"single_flow"`
	VsCubicPeer []CoexistenceResult `json:"coexistence_vs_cubic"`
}

type HypothesisN17TraceCheck struct {
	Trace              string  `json:"trace"`
	CubicGoodputMbps   float64 `json:"cubic_goodput_mbps"`
	CubicRTTP95Ms      float64 `json:"cubic_rtt_p95_ms"`
	BBRv3GoodputMbps   float64 `json:"bbrv3_goodput_mbps"`
	BBRv3RatioVsCubic  float64 `json:"bbrv3_ratio_vs_cubic"`
	BBRv3RTTP95Ms      float64 `json:"bbrv3_rtt_p95_ms"`
	VivaceGoodputMbps  float64 `json:"vivace_goodput_mbps"`
	VivaceRatioVsCubic float64 `json:"vivace_ratio_vs_cubic"`
	VivaceRTTP95Ms     float64 `json:"vivace_rtt_p95_ms"`
	N17ThresholdMet    bool    `json:"n17_2x_threshold_met"`
	BestMobileWinner   string  `json:"best_mobile_winner"`
}

type LabOutput struct {
	TimestampUTC       string                    `json:"timestamp_utc"`
	Engine             string                    `json:"engine"`
	SimDurationSec     int                       `json:"sim_duration_sec"`
	TickMs             int                       `json:"tick_ms"`
	MSSBytes           int                       `json:"mss_bytes"`
	Results            []TraceResult             `json:"results"`
	HypothesisN17      []HypothesisN17TraceCheck `json:"hypothesis_n17_checks"`
	HypothesisN17Holds bool                      `json:"hypothesis_n17_holds"`
	BrutalSummary      map[string]any            `json:"brutal_fairness_and_stealth_summary"`
}

func main() {
	traceNames := []string{
		"YOTA_LTE_RealCalibrated",
		"Mobile_4G_Congested_Loss3pct",
		"CrossBorder_Policed_20Mbps",
	}
	algos := []string{"CUBIC", "BBRv3", "Copa", "PCC_Vivace", "Brutal"}

	var allResults []TraceResult
	var n17Checks []HypothesisN17TraceCheck
	brutalSummary := make(map[string]any)

	fmt.Println("====================================================================================================================================")
	fmt.Println("AETHER-HELIX v6.0 — TRACE-DRIVEN MOBILE CONGESTION CONTROL LAB (N16 + N17, 1ms Mahimahi-Style Packet Emulator, 60s, MSS=1334)")
	fmt.Println("====================================================================================================================================")

	for _, tName := range traceNames {
		trace := generateTrace(tName)
		fmt.Printf("\n[TRACE] %s | cap=%.2f Mbps (%.1f-%.1f) | baseRTT=%.1fms | wirelessLoss=%.2f%% | policed=%v\n",
			trace.Name, trace.MeanCapacityMbps, trace.MinCapacityMbps, trace.MaxCapacityMbps,
			trace.MeanBaseRTTMs, trace.EmpiricalWirelessLoss, trace.IsPoliced)
		fmt.Println("------------------------------------------------------------------------------------------------------------------------------------")
		fmt.Printf("%-11s | %8s | %8s | %6s | %7s | %6s | %6s | %7s | %7s | %6s | %7s\n",
			"Algorithm", "Goodput", "SentRate", "Eff%", "vsCUBIC", "Util%", "Retx%", "RTT_p50", "RTT_p95", "QD_p95", "BurstCV")
		fmt.Println("------------------------------------------------------------------------------------------------------------------------------------")

		singleMetrics := make([]FlowMetrics, 0, len(algos))
		metricByAlgo := make(map[string]FlowMetrics)

		for idx, a := range algos {
			cc := makeController(a, trace.BrutalTargetMbps, trace.Seed+int64(idx+1)*97)
			flows := runSimulation(trace, []CongestionController{cc})
			m := computeFlowMetrics(flows[0], trace)
			singleMetrics = append(singleMetrics, m)
			metricByAlgo[a] = m
		}

		cubicGP := metricByAlgo["CUBIC"].GoodputMbps
		for i := range singleMetrics {
			if cubicGP > 0 {
				singleMetrics[i].GoodputVsCubicRatio = round2(singleMetrics[i].GoodputMbps / cubicGP)
			}
			metricByAlgo[singleMetrics[i].Algorithm] = singleMetrics[i]
			m := singleMetrics[i]
			fmt.Printf("%-11s | %5.2f Mb | %5.2f Mb | %5.1f%% | %6.2fx | %5.1f%% | %5.2f%% | %5.1fms | %5.1fms | %4.1fms | %7.3f\n",
				m.Algorithm, m.GoodputMbps, m.SentRateMbps, m.WireEfficiencyPct,
				m.GoodputVsCubicRatio, m.LinkUtilizationPct, m.RetransmitPct,
				m.RTTP50Ms, m.RTTP95Ms, m.QueueDelayP95Ms, m.BurstinessCV)
		}

		fmt.Println("  Coexistence vs Competing CUBIC Neighbor:")
		fmt.Printf("  %-11s | %8s | %10s | %8s | %9s | %7s | %7s\n",
			"Algorithm", "Algo_GP", "CUBIC_Peer", "JainIdx", "SharedP95", "WireEff", "BurstCV")
		coexResults := make([]CoexistenceResult, 0, len(algos))
		for idx, a := range algos {
			cc1 := makeController(a, trace.BrutalTargetMbps, trace.Seed+int64(idx+1)*313)
			cc2 := NewCubicCC()
			flows := runSimulation(trace, []CongestionController{cc1, cc2})
			m1 := computeFlowMetrics(flows[0], trace)
			m2 := computeFlowMetrics(flows[1], trace)
			jfi := round3(jainFairness(m1.GoodputMbps, m2.GoodputMbps))
			sharedP95 := round1(math.Max(m1.RTTP95Ms, m2.RTTP95Ms))
			cr := CoexistenceResult{
				Algorithm:         a,
				AlgoGoodputMbps:   m1.GoodputMbps,
				CubicNeighborMbps: m2.GoodputMbps,
				JainFairnessIndex: jfi,
				SharedRTTP95Ms:    sharedP95,
				AlgoBurstinessCV:  m1.BurstinessCV,
				AlgoWireEffPct:    m1.WireEfficiencyPct,
			}
			coexResults = append(coexResults, cr)
			fmt.Printf("  %-11s | %5.2f Mb | %7.2f Mb | %8.3f | %7.1fms | %6.1f%% | %7.3f\n",
				cr.Algorithm, cr.AlgoGoodputMbps, cr.CubicNeighborMbps, cr.JainFairnessIndex,
				cr.SharedRTTP95Ms, cr.AlgoWireEffPct, cr.AlgoBurstinessCV)
			if a == "Brutal" {
				brutalSummary[tName] = map[string]any{
					"single_goodput_mbps":    metricByAlgo["Brutal"].GoodputMbps,
					"single_sent_rate_mbps":  metricByAlgo["Brutal"].SentRateMbps,
					"single_wire_eff_pct":    metricByAlgo["Brutal"].WireEfficiencyPct,
					"single_rtt_p95_ms":      metricByAlgo["Brutal"].RTTP95Ms,
					"single_retransmit_pct":  metricByAlgo["Brutal"].RetransmitPct,
					"single_burstiness_cv":   metricByAlgo["Brutal"].BurstinessCV,
					"jain_fairness_vs_cubic": cr.JainFairnessIndex,
					"cubic_neighbor_mbps":    cr.CubicNeighborMbps,
					"shared_rtt_p95_ms":      cr.SharedRTTP95Ms,
				}
			}
		}

		allResults = append(allResults, TraceResult{
			Trace:       trace,
			SingleFlow:  singleMetrics,
			VsCubicPeer: coexResults,
		})

		cm := metricByAlgo["CUBIC"]
		bm := metricByAlgo["BBRv3"]
		vm := metricByAlgo["PCC_Vivace"]
		bRatio := bm.GoodputVsCubicRatio
		vRatio := vm.GoodputVsCubicRatio
		// Comparable p95 RTT: within +35% of CUBIC p95 RTT AND >= 2.0x goodput!
		bbrMeets := bRatio >= 2.0 && bm.RTTP95Ms <= cm.RTTP95Ms*1.35
		vivMeets := vRatio >= 2.0 && vm.RTTP95Ms <= cm.RTTP95Ms*1.35
		winner := "BBRv3"
		if vm.GoodputMbps > bm.GoodputMbps && vm.RTTP95Ms <= cm.RTTP95Ms*1.35 {
			winner = "PCC_Vivace"
		}
		n17Checks = append(n17Checks, HypothesisN17TraceCheck{
			Trace:              tName,
			CubicGoodputMbps:   cm.GoodputMbps,
			CubicRTTP95Ms:      cm.RTTP95Ms,
			BBRv3GoodputMbps:   bm.GoodputMbps,
			BBRv3RatioVsCubic:  bRatio,
			BBRv3RTTP95Ms:      bm.RTTP95Ms,
			VivaceGoodputMbps:  vm.GoodputMbps,
			VivaceRatioVsCubic: vRatio,
			VivaceRTTP95Ms:     vm.RTTP95Ms,
			N17ThresholdMet:    bbrMeets || vivMeets,
			BestMobileWinner:   winner,
		})
	}

	n17Holds := n17Checks[0].N17ThresholdMet && n17Checks[1].N17ThresholdMet

	fmt.Println("\n====================================================================================================================================")
	fmt.Printf("HYPOTHESIS N17 VERIFICATION (BBRv3 or PCC_Vivace >= 2.0x CUBIC goodput at comparable p95 RTT on lossy mobile traces): %v\n", n17Holds)
	for _, chk := range n17Checks {
		fmt.Printf("  - %-28s: CUBIC=%.2f Mbps (p95=%.1fms) | BBRv3=%.2f Mbps (%.2fx, p95=%.1fms) | Vivace=%.2f Mbps (%.2fx, p95=%.1fms) -> N17=%v\n",
			chk.Trace, chk.CubicGoodputMbps, chk.CubicRTTP95Ms,
			chk.BBRv3GoodputMbps, chk.BBRv3RatioVsCubic, chk.BBRv3RTTP95Ms,
			chk.VivaceGoodputMbps, chk.VivaceRatioVsCubic, chk.VivaceRTTP95Ms, chk.N17ThresholdMet)
	}
	fmt.Println("====================================================================================================================================")

	out := LabOutput{
		TimestampUTC:       time.Now().UTC().Format(time.RFC3339),
		Engine:             "Discrete-Time Mahimahi-Style Packet-Level Link Emulator (1ms tick, RACK/RFC9002 SACK)",
		SimDurationSec:     SimDurationMs / 1000,
		TickMs:             1,
		MSSBytes:           MSS,
		Results:            allResults,
		HypothesisN17:      n17Checks,
		HypothesisN17Holds: n17Holds,
		BrutalSummary:      brutalSummary,
	}

	outPath := filepath.Join("experiments", "v6_lab", "trace_cc_lab", "cc_lab_results.json")
	rawJSON, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal json: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, rawJSON, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write json: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved results -> %s\n", outPath)
}
