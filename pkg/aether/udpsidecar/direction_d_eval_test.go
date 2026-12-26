package udpsidecar

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// =============================================================================
// Direction D (D4 + D5): Real Go BulkStream WAN Emulator & TCP CUBIC Fairness
//
// Evaluates actual Go BulkStream implementations head-to-head over a real
// token-bucket + bounded FIFO drop-tail queue + propagation delay +
// Gilbert-Elliott 2-state Markov burst-loss link, plus shared-bottleneck
// coexistence alongside an RFC 9438 TCP CUBIC sender.
// =============================================================================

type wanRegime struct {
	name          string
	bwMbps        float64
	baseRTTMs     float64
	bufferMs      float64
	pGood         float64
	pBad          float64
	pGB           float64
	pBG           float64
	handoverStep  bool // mid-flow capacity drop: bw -> 0.4*bw -> 0.85*bw
	transferBytes int
}

type queuedPkt struct {
	deliverAt time.Time
	fn        func()
}

// emulatedWANLink models a realistic bottleneck FIFO queue + Gilbert-Elliott burst erasure channel.
type emulatedWANLink struct {
	mu           sync.Mutex
	bwBps        float64
	baseBwBps    float64
	bufCapBytes  float64
	queueBytes   float64
	lastDrain    time.Time
	oneWayDelay  time.Duration
	pGood, pBad  float64
	pGB, pBG     float64
	inBad        bool
	rng          *rand.Rand
	handoverStep bool
	startAt      time.Time
	handoverDur  time.Duration

	droppedQueue atomic.Int64
	droppedGE    atomic.Int64
	enqueued     atomic.Int64

	closed chan struct{}
	wg     sync.WaitGroup
}

func newEmulatedWANLink(reg wanRegime, seed uint64, handoverDur time.Duration) *emulatedWANLink {
	bwBps := reg.bwMbps * 1_000_000.0 / 8.0
	bufBytes := math.Max(4*1200, bwBps*(reg.bufferMs/1000.0))
	return &emulatedWANLink{
		bwBps:        bwBps,
		baseBwBps:    bwBps,
		bufCapBytes:  bufBytes,
		lastDrain:    time.Now(),
		oneWayDelay:  time.Duration(reg.baseRTTMs*500.0) * time.Microsecond,
		pGood:        reg.pGood,
		pBad:         reg.pBad,
		pGB:          reg.pGB,
		pBG:          reg.pBG,
		rng:          rand.New(rand.NewPCG(seed, seed^0xA5A55A5A)),
		handoverStep: reg.handoverStep,
		startAt:      time.Now(),
		handoverDur:  handoverDur,
		closed:       make(chan struct{}),
	}
}

func (w *emulatedWANLink) currentBwLocked(now time.Time) float64 {
	if !w.handoverStep || w.handoverDur <= 0 {
		return w.baseBwBps
	}
	frac := float64(now.Sub(w.startAt)) / float64(w.handoverDur)
	if frac < 0.30 {
		return w.baseBwBps
	}
	if frac < 0.65 {
		return w.baseBwBps * 0.40
	}
	return w.baseBwBps * 0.85
}

// Send submits a wire packet of size wireBytes into the bottleneck FIFO + GE erasure channel.
// Returns true if the packet will be delivered after queue + propagation delay, false if dropped.
func (w *emulatedWANLink) Send(wireBytes int, applyGE bool, deliver func()) bool {
	select {
	case <-w.closed:
		return false
	default:
	}

	now := time.Now()
	w.mu.Lock()
	bw := w.currentBwLocked(now)
	dt := now.Sub(w.lastDrain).Seconds()
	if dt > 0 {
		w.queueBytes = math.Max(0, w.queueBytes-bw*dt)
		w.lastDrain = now
	}
	w.enqueued.Add(1)

	// Drop-tail FIFO queue admission
	if w.queueBytes+float64(wireBytes) > w.bufCapBytes {
		w.mu.Unlock()
		w.droppedQueue.Add(1)
		return false
	}
	w.queueBytes += float64(wireBytes)
	qDelay := time.Duration((w.queueBytes / bw) * float64(time.Second))

	// Gilbert-Elliott 2-state Markov erasure
	if applyGE {
		if w.inBad {
			if w.rng.Float64() < w.pBG {
				w.inBad = false
			}
		} else if w.rng.Float64() < w.pGB {
			w.inBad = true
		}
		pDrop := w.pGood
		if w.inBad {
			pDrop = w.pBad
		}
		if w.rng.Float64() < pDrop {
			w.mu.Unlock()
			w.droppedGE.Add(1)
			return false
		}
	}
	delay := w.oneWayDelay + qDelay
	w.mu.Unlock()

	w.wg.Add(1)
	time.AfterFunc(delay, func() {
		defer w.wg.Done()
		select {
		case <-w.closed:
			return
		default:
		}
		deliver()
	})
	return true
}

func (w *emulatedWANLink) Close() {
	select {
	case <-w.closed:
	default:
		close(w.closed)
	}
}

// bbrv3CandidateController is a deterministic BBRv3+SW-RLNC bounded heuristic controller
// matching the V2 §7 baseline so we can benchmark MLP vs heuristic inside the exact same BulkStream.
type bbrv3CandidateController struct {
	mu         sync.Mutex
	pacingMult float64
	lastQMs    float64
	minRTTUs   int64
	steps      int64
}

func newBBRv3CandidateController() *bbrv3CandidateController {
	return &bbrv3CandidateController{pacingMult: 1.0}
}

func (b *bbrv3CandidateController) Step(st CCState) CCAction {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.steps++

	baseUs := st.MinRTTUs
	if baseUs > 0 {
		b.minRTTUs = baseUs
	} else {
		if st.SRTTUs > 0 && (b.minRTTUs == 0 || st.SRTTUs < b.minRTTUs) {
			b.minRTTUs = st.SRTTUs
		}
		baseUs = b.minRTTUs
	}
	if baseUs < 1_000 {
		baseUs = 20_000
	}
	srttUs := st.SRTTUs
	if srttUs < baseUs {
		srttUs = baseUs
	}
	queueMs := float64(srttUs-baseUs) / 1000.0
	qTrend := st.QueueTrendMs
	if qTrend == 0 && b.steps > 1 {
		qTrend = queueMs - b.lastQMs
	}
	b.lastQMs = queueMs

	loss := clampF64(st.LossRate, 0.0, 1.0)
	burst := clampF64(st.Burstiness, 0.0, 1.0)

	// BBRv3-style pacing: drain queue when SRTT > 1.30*minRTT or queue is growing;
	// back off gently on loss; probe periodically when uncongested.
	rawMult := b.pacingMult
	switch {
	case srttUs > baseUs*4 || loss >= 0.30:
		rawMult = math.Min(rawMult*0.80, 0.75)
	case float64(srttUs) > float64(baseUs)*1.35 || qTrend > 8.0:
		rawMult *= 0.88
	case loss > 0.08:
		rawMult *= 0.92
	case loss < 0.005 && queueMs < 10.0:
		rawMult = math.Max(0.95, rawMult*1.05)
	case b.steps%8 == 0:
		rawMult *= 1.08
	default:
		rawMult *= 1.02
	}

	// Deterministic Hybrid SW-RLNC redundancy tied directly to measured loss & bursts
	fecRed := 0.0
	rlncWin := 8
	if loss >= CrossoverLossThreshold || burst >= 0.5 {
		fecRed = clampF64(loss*1.35+0.06, 0.10, 0.42)
		if burst >= 0.5 {
			rlncWin = 14
		} else {
			rlncWin = 12
		}
	} else if loss >= 0.01 {
		fecRed = 1.0 / 6.0
		rlncWin = 10
	}

	// Identical Safety Shield invariants
	shield := false
	if srttUs > baseUs*4 || loss >= 0.30 {
		if rawMult > 0.75 {
			rawMult = 0.75
			shield = true
		}
		if fecRed < 0.25 {
			fecRed = 0.25
			shield = true
		}
	}
	if loss < 0.005 && queueMs < 10.0 {
		if rawMult < 0.85 {
			rawMult = 0.85
			shield = true
		}
		if burst < 0.05 && fecRed > 0.0 {
			fecRed = 0.0
			shield = true
		}
	}
	clamped := clampF64(rawMult, 0.35, 1.50)
	if clamped != rawMult {
		shield = true
	}
	b.pacingMult = clamped

	return CCAction{
		PacingMultiplier: b.pacingMult,
		FECRedundancy:    fecRed,
		RLNCWindow:       rlncWin,
		ShieldTriggered:  shield,
	}
}

type wanEvalResult struct {
	goodputMbps  float64
	avgSRTTMs    float64
	retxRatioPct float64
	queueDrops   int64
	fecRecovered int64
	elapsed      time.Duration
}

func runRealBulkWAN(t *testing.T, reg wanRegime, cfg BulkConfig, seed uint64) wanEvalResult {
	t.Helper()
	fwd := newEmulatedWANLink(reg, seed, 900*time.Millisecond)
	rev := newEmulatedWANLink(wanRegime{
		name:      reg.name + "_ack",
		bwMbps:    reg.bwMbps * 2,
		baseRTTMs: reg.baseRTTMs,
		bufferMs:  reg.bufferMs,
		pGood:     reg.pGood * 0.3,
		pBad:      reg.pBad * 0.3,
		pGB:       reg.pGB,
		pBG:       reg.pBG,
	}, seed+17, 900*time.Millisecond)
	defer fwd.Close()
	defer rev.Close()

	var cli, srv *BulkStream
	var srvPtr, cliPtr atomic.Pointer[BulkStream]

	cli = NewBulkStream(1, cfg, func(pt byte, f, sq uint32, pay []byte) error {
		cp := append([]byte(nil), pay...)
		wireBytes := len(cp) + wireHeaderLen + aeadTagLen + 28
		fwd.Send(wireBytes, true, func() {
			if s := srvPtr.Load(); s != nil {
				s.HandlePacket(Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
			}
		})
		return nil
	})
	srv = NewBulkStream(1, cfg, func(pt byte, f, sq uint32, pay []byte) error {
		cp := append([]byte(nil), pay...)
		wireBytes := len(cp) + wireHeaderLen + aeadTagLen + 28
		rev.Send(wireBytes, pt != pktBulkClose, func() {
			if c := cliPtr.Load(); c != nil {
				c.HandlePacket(Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
			}
		})
		return nil
	})
	cliPtr.Store(cli)
	srvPtr.Store(srv)
	defer func() {
		cliPtr.Store(nil)
		srvPtr.Store(nil)
		_ = cli.Close()
		_ = srv.Close()
	}()

	payload := make([]byte, reg.transferBytes)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = cli.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatalf("%s: ReadFull failed: %v", reg.name, err)
	}
	elapsed := time.Since(start)
	wg.Wait()

	if !bytes.Equal(got, payload) {
		t.Fatalf("%s: payload corruption detected", reg.name)
	}

	sent := cli.PktsSent.Load()
	retx := cli.PktsRetx.Load()
	retxPct := 0.0
	if sent > 0 {
		retxPct = float64(retx) / float64(sent) * 100.0
	}
	return wanEvalResult{
		goodputMbps:  (float64(len(payload)) * 8.0) / elapsed.Seconds() / 1_000_000.0,
		avgSRTTMs:    float64(cli.srttUs.Load()) / 1000.0,
		retxRatioPct: retxPct,
		queueDrops:   fwd.droppedQueue.Load(),
		fecRecovered: srv.FECRecovered.Load(),
		elapsed:      elapsed,
	}
}

// TestDirectionD4RealGoWANEval benchmarks actual Go BulkStream controllers head-to-head
// over a real FIFO-queued, Gilbert-Elliott burst-loss WAN emulator (IMPROVEMENT_PLAN_V2 §7.4).
func TestDirectionD4RealGoWANEval(t *testing.T) {
	regimes := []wanRegime{
		{name: "clean_broadband", bwMbps: 20, baseRTTMs: 20, bufferMs: 40, pGood: 0.0005, pBad: 0.05, pGB: 0.001, pBG: 0.70, transferBytes: 600 * 1024},
		{name: "lte_bursty_5pct", bwMbps: 15, baseRTTMs: 36, bufferMs: 80, pGood: 0.012, pBad: 0.55, pGB: 0.035, pBG: 0.35, transferBytes: 450 * 1024},
		{name: "cellular_bufferbloat", bwMbps: 10, baseRTTMs: 36, bufferMs: 180, pGood: 0.008, pBad: 0.20, pGB: 0.020, pBG: 0.45, transferBytes: 400 * 1024},
		{name: "mobile_handover", bwMbps: 16, baseRTTMs: 40, bufferMs: 80, pGood: 0.010, pBad: 0.45, pGB: 0.030, pBG: 0.35, handoverStep: true, transferBytes: 420 * 1024},
	}

	var sumBBR, sumDefault float64
	for idx, reg := range regimes {
		// Fair target speed: 1.15x bottleneck bandwidth (D3)
		targetMbps := int(math.Ceil(reg.bwMbps * 1.15))
		seed := uint64(20261226 + idx*131)

		resBrutal := runRealBulkWAN(t, reg, BulkConfig{TargetMbps: targetMbps, EnableFEC: true, DisableRLCC: true, DisableSWRLNC: true}, seed)
		resBBR := runRealBulkWAN(t, reg, BulkConfig{TargetMbps: targetMbps, EnableFEC: true, Controller: newBBRv3CandidateController()}, seed)
		resDefault := runRealBulkWAN(t, reg, BulkConfig{TargetMbps: targetMbps, EnableFEC: true}, seed)

		sumBBR += resBBR.goodputMbps
		sumDefault += resDefault.goodputMbps

		t.Logf("[D4 %-20s] Brutal(GP=%.2fMbps srtt=%.1fms retx=%.1f%% qdrop=%d) | BBRv3+RLNC(GP=%.2fMbps srtt=%.1fms retx=%.1f%% qdrop=%d fec=%d) | DefaultCC(GP=%.2fMbps srtt=%.1fms retx=%.1f%% qdrop=%d fec=%d)",
			reg.name,
			resBrutal.goodputMbps, resBrutal.avgSRTTMs, resBrutal.retxRatioPct, resBrutal.queueDrops,
			resBBR.goodputMbps, resBBR.avgSRTTMs, resBBR.retxRatioPct, resBBR.queueDrops, resBBR.fecRecovered,
			resDefault.goodputMbps, resDefault.avgSRTTMs, resDefault.retxRatioPct, resDefault.queueDrops, resDefault.fecRecovered,
		)
	}
	deltaPct := (sumDefault - sumBBR) / math.Max(1e-6, sumBBR) * 100.0
	t.Logf("[D4 SUMMARY] Mean goodput DefaultCC=%.2f Mbps vs BBRv3+SW-RLNC=%.2f Mbps (delta=%+.2f%%)",
		sumDefault/float64(len(regimes)), sumBBR/float64(len(regimes)), deltaPct)
}

// runTCPCubicCoexistence runs a real Go BulkStream contending in the SAME FIFO drop-tail
// bottleneck queue against an RFC 9438 TCP CUBIC flow (C=0.4, beta=0.7) for dur.
func runTCPCubicCoexistence(t *testing.T, label string, cfg BulkConfig, dur time.Duration, seed uint64) (udpMbps, tcpMbps, jain float64) {
	t.Helper()
	reg := wanRegime{
		name:      "shared_bottleneck_" + label,
		bwMbps:    12.0,
		baseRTTMs: 40.0,
		bufferMs:  80.0,
		pGood:     0.002,
		pBad:      0.02,
		pGB:       0.002,
		pBG:       0.70,
	}
	sharedFwd := newEmulatedWANLink(reg, seed, dur)
	sharedRev := newEmulatedWANLink(wanRegime{
		name: "ack", bwMbps: 24, baseRTTMs: 40, bufferMs: 80, pGood: 0.0, pBad: 0.0, pGB: 0.001, pBG: 0.9,
	}, seed+31, dur)
	defer sharedFwd.Close()
	defer sharedRev.Close()

	var srvPtr, cliPtr atomic.Pointer[BulkStream]
	cli := NewBulkStream(2, cfg, func(pt byte, f, sq uint32, pay []byte) error {
		cp := append([]byte(nil), pay...)
		sharedFwd.Send(len(cp)+wireHeaderLen+aeadTagLen+28, true, func() {
			if s := srvPtr.Load(); s != nil {
				s.HandlePacket(Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
			}
		})
		return nil
	})
	srv := NewBulkStream(2, cfg, func(pt byte, f, sq uint32, pay []byte) error {
		cp := append([]byte(nil), pay...)
		sharedRev.Send(len(cp)+wireHeaderLen+aeadTagLen+28, false, func() {
			if c := cliPtr.Load(); c != nil {
				c.HandlePacket(Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
			}
		})
		return nil
	})
	cliPtr.Store(cli)
	srvPtr.Store(srv)
	defer func() {
		cliPtr.Store(nil)
		srvPtr.Store(nil)
		_ = cli.Close()
		_ = srv.Close()
	}()

	stopCh := make(chan struct{})
	var udpRxBytes atomic.Int64
	var tcpRxBytes atomic.Int64
	var wg sync.WaitGroup

	// UDP BulkStream sink
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, err := srv.Read(buf)
			if n > 0 {
				udpRxBytes.Add(int64(n))
			}
			if err != nil {
				return
			}
		}
	}()

	// UDP BulkStream source
	wg.Add(1)
	go func() {
		defer wg.Done()
		chunk := make([]byte, 8*1024)
		for {
			select {
			case <-stopCh:
				return
			default:
				if _, err := cli.Write(chunk); err != nil {
					return
				}
			}
		}
	}()

	// Competing RFC 9438 TCP CUBIC flow (MSS=1200B, beta=0.7, C=0.4) sharing sharedFwd FIFO!
	wg.Add(1)
	go func() {
		defer wg.Done()
		const (
			mss   = 1200
			beta  = 0.7
			cubic = 0.4
		)
		cwnd := 10.0 // packets
		wMax := 30.0
		ssthresh := 64.0
		lastLoss := time.Now()
		var inFlight atomic.Int64
		var lossEpoch atomic.Int64
		var ackedEpoch atomic.Int64

		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-tick.C:
				if lossEpoch.Swap(0) > 0 {
					wMax = cwnd
					cwnd = math.Max(2.0, cwnd*beta)
					ssthresh = cwnd
					lastLoss = now
				} else if acked := ackedEpoch.Swap(0); acked > 0 {
					if cwnd < ssthresh {
						cwnd += float64(acked)
					} else {
						k := math.Cbrt(wMax * (1.0 - beta) / cubic)
						tSec := now.Sub(lastLoss).Seconds()
						wCubic := cubic*math.Pow(tSec-k, 3) + wMax
						if wCubic > cwnd {
							cwnd += (wCubic - cwnd) / cwnd
						} else {
							cwnd += float64(acked) / cwnd
						}
					}
					if cwnd > 160 {
						cwnd = 160
					}
				}
				for float64(inFlight.Load()) < cwnd {
					inFlight.Add(1)
					ok := sharedFwd.Send(mss+40, true, func() {
						tcpRxBytes.Add(mss)
						sharedRev.Send(52, false, func() {
							inFlight.Add(-1)
							ackedEpoch.Add(1)
						})
					})
					if !ok {
						// Packet dropped in shared FIFO -> signal CUBIC loss after ~1 RTT
						time.AfterFunc(45*time.Millisecond, func() {
							inFlight.Add(-1)
							lossEpoch.Add(1)
						})
						break
					}
				}
			}
		}
	}()

	time.Sleep(dur)
	close(stopCh)
	_ = cli.Close()
	_ = srv.Close()
	wg.Wait()

	sec := dur.Seconds()
	udpMbps = (float64(udpRxBytes.Load()) * 8.0) / sec / 1_000_000.0
	tcpMbps = (float64(tcpRxBytes.Load()) * 8.0) / sec / 1_000_000.0
	denom := 2.0 * (udpMbps*udpMbps + tcpMbps*tcpMbps)
	if denom > 0 {
		jain = math.Pow(udpMbps+tcpMbps, 2) / denom
	}
	t.Logf("[D5 TCP-CUBIC Fairness %-14s] UDP=%.2f Mbps | TCP-CUBIC=%.2f Mbps | TCP share=%.1f%% | Jain=%.3f | qDrops=%d",
		label, udpMbps, tcpMbps, 100.0*tcpMbps/math.Max(1e-6, udpMbps+tcpMbps), jain, sharedFwd.droppedQueue.Load())
	return udpMbps, tcpMbps, jain
}

// TestDirectionD5TCPCubicFairness verifies coexistence of BulkStream controllers
// alongside a competing RFC 9438 TCP CUBIC flow on a shared 12 Mbps FIFO bottleneck (V2 §7.5).
func TestDirectionD5TCPCubicFairness(t *testing.T) {
	dur := 1200 * time.Millisecond
	runTCPCubicCoexistence(t, "Brutal", BulkConfig{TargetMbps: 14, EnableFEC: true, DisableRLCC: true, DisableSWRLNC: true}, dur, 7001)
	runTCPCubicCoexistence(t, "BBRv3+RLNC", BulkConfig{TargetMbps: 14, EnableFEC: true, Controller: newBBRv3CandidateController()}, dur, 7001)
	_, tcpMbps, jain := runTCPCubicCoexistence(t, "DefaultCC", BulkConfig{TargetMbps: 14, EnableFEC: true}, dur, 7001)

	if tcpMbps < 1.5 || jain < 0.70 {
		t.Fatalf("DefaultCC starved competing TCP CUBIC flow: tcp=%.2f Mbps, jain=%.3f (want tcp>=1.5 Mbps, jain>=0.70)", tcpMbps, jain)
	}
}

var _ = fmt.Sprintf
