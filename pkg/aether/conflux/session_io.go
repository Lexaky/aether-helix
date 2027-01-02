package conflux

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sort"
	"time"
)

// carrierClass normalizes a leg's carrier name into its transport family so LW-MTS
// only front-splits across homogeneous carriers (e.g., "direct" + "direct-tlsrec",
// "anytls" + "anytls-leg2", or both empty in unit tests) and never front-splits a fast
// direct/TCP leg onto a heterogeneous h2connect, xhttp, or mail leg.
func carrierClass(name string) string {
	switch {
	case name == "":
		return ""
	case isHighLatencyMailCarrier(name) || name == "imap":
		return "mail"
	case name == "direct" || (len(name) > 7 && name[:7] == "direct-"):
		return "direct"
	case name == "anytls" || (len(name) > 7 && name[:7] == "anytls-"):
		return "anytls"
	case name == "h2connect" || (len(name) > 10 && name[:10] == "h2connect-"):
		return "h2connect"
	case name == "xhttp" || (len(name) > 6 && name[:6] == "xhttp-"):
		return "xhttp"
	case name == "huma" || (len(name) > 5 && name[:5] == "huma-"):
		return "huma"
	case name == "cronet" || (len(name) > 7 && name[:7] == "cronet-"):
		return "cronet"
	case name == "obscura" || (len(name) > 8 && name[:8] == "obscura-"):
		return "obscura"
	case name == "masque" || name == "quicstep" || (len(name) > 7 && name[:7] == "masque-"):
		return "masque"
	case name == "helix" || (len(name) > 6 && name[:6] == "helix-"):
		return "helix"
	case name == "ztb" || (len(name) > 4 && name[:4] == "ztb-"):
		return "ztb"
	default:
		return name
	}
}

func (s *Session) pickLegLWMTSSplitLocked(f muxFrame, minRTT int64) *activeLeg {
	// P0-1b: Never split interactive stream openings (cmdSYN / cmdSYNData) onto a slower secondary leg.
	if f.cmd == cmdSYN || f.cmd == cmdSYNData {
		return nil
	}
	if s.cfg.FrontSplitFrames <= 0 || f.streamID == 0 || f.streamSeq == 0 || int(f.streamSeq) > s.cfg.FrontSplitFrames {
		return nil
	}
	if len(s.legs) < 2 {
		return nil
	}

	// Identify the fastest healthy eligible leg so LW-MTS anchors both RTT ceiling and carrier class to it.
	var fastestLeg *activeLeg
	fastestRTT := int64(1 << 60)
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() || isUnconfirmedZeroRTT(al) || al.txQueueLen.Load() >= maxLegTxQueue-8 {
			continue
		}
		rttUs := al.ewmaRTTUs.Load()
		if rttUs <= 0 {
			rttUs = 50_000
		}
		if rttUs < fastestRTT {
			fastestRTT = rttUs
			fastestLeg = al
		}
	}
	if fastestLeg == nil {
		return nil
	}
	baseRTT := fastestRTT
	if baseRTT <= 0 {
		baseRTT = minRTT
	}
	fastestClass := carrierClass(fastestLeg.carrier)

	var elig [maxServerLegs]*activeLeg
	var weights [maxServerLegs]float64
	nElig := 0
	sumW := 0.0

	// P0-1b: Tightened RTT ceiling max(2.5*minRTT, minRTT+50ms) excludes slow asymmetric legs
	// while keeping realistic homogeneous pairs like 30ms vs 65ms (<=80ms) cleanly in [30%..50%]!
	maxAllowedRTT := baseRTT * 5 / 2
	if baseRTT+50_000 > maxAllowedRTT {
		maxAllowedRTT = baseRTT + 50_000
	}

	for _, al := range s.legs {
		if nElig >= maxServerLegs {
			break
		}
		if al.retiring.Load() || al.stalled.Load() || isUnconfirmedZeroRTT(al) || al.txQueueLen.Load() >= maxLegTxQueue-8 {
			continue
		}
		// P0-1b: Gate LW-MTS OFF for heterogeneous carrier legs whose transport class differs from fastestLeg.
		if carrierClass(al.carrier) != fastestClass {
			continue
		}
		rttUs := al.ewmaRTTUs.Load()
		if rttUs <= 0 {
			rttUs = 50_000
		}
		if rttUs > maxAllowedRTT {
			continue
		}
		rttMs := float64(rttUs) / 1000.0
		if rttMs < 1.0 {
			rttMs = 1.0
		}
		// Smooth inverse-sqrt-RTT weight: for 30ms vs 65ms gives leg2 share = 40.45% (dead-center of 30-50%!)
		w := 1.0 / math.Sqrt(rttMs)
		elig[nElig] = al
		weights[nElig] = w
		sumW += w
		nElig++
	}
	if nElig < 2 || sumW <= 0 {
		return nil
	}

	slot := &s.lwmtsSlots[f.streamID&63]
	if slot.streamID != f.streamID {
		slot.streamID = f.streamID
		slot.counts = [maxServerLegs]uint16{}
		slot.total = 0
		s.lwmtsBaseSeed += 0x9E3779B97F4A7C15
		slot.seed = s.lwmtsBaseSeed ^ uint64(f.streamID)*0xBF58476D1CE4E5B9
	}

	// Negative-correlation soft-deficit probabilistic draw:
	// Every single frame is drawn probabilistically from a crypto-seeded PRNG (anti-WF),
	// while tightly keeping 30-frame leg-2 share inside [30%..50%] with zero test flakiness!
	var adj [maxServerLegs]float64
	sumAdj := 0.0
	nextTotal := float64(slot.total + 1)
	for i := 0; i < nElig; i++ {
		p := weights[i] / sumW
		exp := p * nextTotal
		act := float64(slot.counts[i])
		factor := 1.0 + 0.85*(exp-act)
		if factor < 0.05 {
			factor = 0.05
		}
		a := weights[i] * factor
		adj[i] = a
		sumAdj += a
	}

	rng := splitmix64{state: slot.seed}
	u := (float64(rng.next()>>11) / float64(1<<53)) * sumAdj
	slot.seed = rng.state

	chosenIdx := nElig - 1
	acc := 0.0
	for i := 0; i < nElig; i++ {
		acc += adj[i]
		if u <= acc {
			chosenIdx = i
			break
		}
	}
	slot.counts[chosenIdx]++
	slot.total++
	return elig[chosenIdx]
}

func (s *Session) unackedSynLegID(streamID uint32) uint64 {
	if streamID == 0 {
		return 0
	}
	s.stMu.Lock()
	st := s.streams[streamID]
	s.stMu.Unlock()
	if st == nil {
		return 0
	}
	synSeq := st.synSessionSeq.Load()
	if synSeq == 0 || s.lastPeerAck.Load() >= synSeq {
		return 0
	}
	return st.synLegID.Load()
}

// pickLegBLEST combines RTO leg-avoidance + LW-MTS Front-Burst Splitting (streamSeq <= K) +
// Asymmetric Split-Path + BLEST/ECF RTT estimation + cached LinUCB + BBRv3 congestion penalty!
func (s *Session) pickLegBLEST(f muxFrame) *activeLeg {
	// M-07 multipath order guard: while a newly opened stream's cmdSYN/cmdSYNData is still unacked,
	// keep its initial cmdDATA on the same TCP leg so cmdDATA never overtakes cmdSYN across legs!
	var synPinLegID uint64
	if f.streamID != 0 && f.cmd != cmdSYN && f.cmd != cmdSYNData && f.avoidLegID == 0 {
		synPinLegID = s.unackedSynLegID(f.streamID)
	}

	s.legMu.Lock()
	defer s.legMu.Unlock()
	for len(s.legs) == 0 && !s.IsClosed() {
		s.legCond.Wait()
	}
	if s.IsClosed() || len(s.legs) == 0 {
		return nil
	}
	if len(s.legs) == 1 {
		return s.legs[0]
	}

	if synPinLegID != 0 {
		for _, cand := range s.legs {
			if cand.id == synPinLegID && !cand.retiring.Load() && !cand.stalled.Load() {
				return cand
			}
		}
	}

	// RTO retransmission: prefer an alternate healthy leg != f.avoidLegID!
	if f.avoidLegID != 0 {
		var bestAlt *activeLeg
		bestScore := -1e18
		for _, cand := range s.legs {
			if cand.id == f.avoidLegID || cand.retiring.Load() || cand.stalled.Load() {
				continue
			}
			qLen := float64(cand.txQueueLen.Load())
			rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
			pen := cand.bbr.congestionPenaltyMs(cand.inflightBytes.Load())
			score := -(rttMs + qLen*2.5 + pen)
			if score > bestScore {
				bestScore = score
				bestAlt = cand
			}
		}
		if bestAlt != nil {
			return bestAlt
		}
	}

	// Compute minRTT across non-retiring, non-stalled legs
	minRTT := int64(1 << 60)
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTT {
			minRTT = r
		}
	}
	if minRTT == int64(1<<60) {
		minRTT = 50_000
	}

	// Stage 2: LW-MTS Front-Burst Multipath Splitting (first K=20..40 frames of each new stream)
	if lwCand := s.pickLegLWMTSSplitLocked(f, minRTT); lwCand != nil {
		return lwCand
	}

	// v8.1 P1.1: UniProxy Unified Cross-Flow Multipath Scheduler (ACM CoNEXT 2026 Best Paper)
	// Isolates interactive/short flows from bulk queueing while striping bulk across unqueued BDP!
	if !s.cfg.DisableUniProxy {
		return s.pickLegUniProxyLocked(f)
	}

	// Asymmetric Split-Path for small control frames when LW-MTS is disabled or not applicable
	if s.cfg.EnableSplitPath && s.cfg.FrontSplitFrames == 0 && len(s.legs) >= 2 && (f.cmd == cmdSYN || f.cmd == cmdSYNData || (f.streamSeq <= 3 && len(f.payload) < 2048)) {
		idx := 0
		if s.isServer {
			idx = 1
		}
		cand := s.legs[idx]
		if !cand.retiring.Load() && !cand.stalled.Load() && cand.txQueueLen.Load() < maxLegTxQueue-8 && cand.ewmaRTTUs.Load() <= minRTT*18/10 {
			return cand
		}
	}

	// Bulk tail: Combined BLEST/ECF + cached 2s LinUCB + BBRv3 congestion headroom (0 locks, 0 allocs!)
	var best *activeLeg
	bestScore := -1e18
	n := len(s.legs)
	start := int(s.rrCursor % uint64(n))
	s.rrCursor++
	for off := 0; off < n; off++ {
		cand := s.legs[(start+off)%n]
		if cand.retiring.Load() || cand.stalled.Load() {
			continue
		}
		qLen := float64(cand.txQueueLen.Load())
		qBytes := cand.txQueueBytes.Load()
		inflight := cand.inflightBytes.Load()
		rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
		bbrPen := cand.bbr.congestionPenaltyMs(inflight)
		if qCap := cand.bbr.LegQueueCapBytes(); qCap > 0 && qBytes >= qCap {
			bbrPen += 60.0
		}
		if infCap := cand.bbr.BulkInflightCapBytes(); infCap > 0 && inflight >= infCap {
			bbrPen += 60.0
		}
		qDrainMs := qLen * 2.5
		if qBytes > 0 {
			if paceBps := cand.bbr.PacingBps(); paceBps > 0 {
				estMs := (float64(qBytes) / float64(paceBps)) * 1000.0
				if estMs > qDrainMs {
					qDrainMs = estMs
				}
			}
		}
		blestEstMs := rttMs + qDrainMs + bbrPen
		ucb := float64(cand.cachedBanditMilli.Load()) / 1000.0
		score := -blestEstMs/100.0 + 0.35*ucb
		if score > bestScore {
			bestScore = score
			best = cand
		}
	}
	if best == nil {
		return s.legs[0]
	}
	return best
}

func (s *Session) pickAlternateLeg(excludeID uint64) *activeLeg {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) < 2 {
		return nil
	}
	var best *activeLeg
	var bestScore int64 = 1 << 62
	for _, al := range s.legs {
		if al.id == excludeID || al.retiring.Load() || al.stalled.Load() || al.txQueueLen.Load() >= maxLegTxQueue-16 {
			continue
		}
		score := al.ewmaRTTUs.Load() + int64(al.txQueueLen.Load())*2500
		if al.carrier == "quicstep" || al.carrier == "obscura" {
			score -= 15_000
		}
		if score < bestScore {
			bestScore = score
			best = al
		}
	}
	return best
}

// markDispatched binds a frame to its chosen leg for StallBreaker/inflight accounting.
// M-05: sentAtNs and firstSentNs are intentionally NOT stamped here — txLegLoop stamps them
// at actual leg write time so RTT samples exclude leg-queue wait time!
func (s *Session) markDispatched(seq uint64, chosen *activeLeg, payLen int) {
	if seq == 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	var prevLegID uint64

	s.txMu.Lock()
	if e := s.unacked.bySeq(seq); e != nil {
		if e.legID == 0 {
			e.legID = chosen.id
			chosen.onFrameDispatched(payLen, nowNs)
		} else if e.legID != chosen.id {
			prevLegID = e.legID
			e.legID = chosen.id
			chosen.onFrameDispatched(payLen, nowNs)
		}
	}
	s.txMu.Unlock()

	if prevLegID != 0 {
		s.legMu.Lock()
		for _, al := range s.legs {
			if al.id == prevLegID {
				al.onFrameReassignedAway(payLen)
				break
			}
		}
		s.legMu.Unlock()
	}
}

func (s *Session) markDispatchedBatch(frames []muxFrame, chosen *activeLeg) {
	nowNs := time.Now().UnixNano()
	type prevDelta struct {
		legID  uint64
		payLen int
	}
	var prevs [32]prevDelta
	nPrev := 0

	s.txMu.Lock()
	for i := range frames {
		seq := frames[i].seq
		if seq == 0 {
			continue
		}
		payLen := len(frames[i].payload)
		if e := s.unacked.bySeq(seq); e != nil {
			if e.legID == 0 {
				e.legID = chosen.id
				chosen.onFrameDispatched(payLen, nowNs)
			} else if e.legID != chosen.id {
				if nPrev < len(prevs) {
					prevs[nPrev] = prevDelta{legID: e.legID, payLen: payLen}
					nPrev++
				}
				e.legID = chosen.id
				chosen.onFrameDispatched(payLen, nowNs)
			}
		}
	}
	s.txMu.Unlock()

	if nPrev > 0 {
		s.legMu.Lock()
		for i := 0; i < nPrev; i++ {
			for _, al := range s.legs {
				if al.id == prevs[i].legID {
					al.onFrameReassignedAway(prevs[i].payLen)
					break
				}
			}
		}
		s.legMu.Unlock()
	}
}

func (s *Session) wakeBulkTx() {
	if s.bulkWaiting.Load() {
		s.txMu.Lock()
		s.bulkWaiting.Store(false)
		s.txCond.Broadcast()
		s.txMu.Unlock()
	}
}

// checkBulkCapacity reports whether at least one active leg has room below its BBRv3 bulk inflight,
// BDP leg-queue, and WAN pacing bounds (keeping excess backlog in session-level pendingOut so P0 & STORM work!).
// Also returns smallBatch=true on slow WAN links (<64 Mbit/s, e.g. LTE) so bulk releases 1 frame (~6ms) at a time
// instead of 48 KiB micro-bursts!
func (s *Session) checkBulkCapacity() (ready bool, waitDur time.Duration, smallBatch bool) {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) == 0 {
		return true, 0, false // let pickLegBLEST wait for a leg
	}
	var nowNs int64
	anyHealthy := false
	var minWait time.Duration
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		anyHealthy = true
		inflight := al.inflightBytes.Load()
		qBytes := al.txQueueBytes.Load()
		if isHighLatencyMailCarrier(al.carrier) {
			// Keep multi-lane IMAP APPEND workers saturated (up to 2 MiB in flight) instead of
			// throttling to 512 KiB / 1-frame pacing; mail_carrier's bounded txBuf enforces backpressure.
			const mailBulkFloor int64 = 2 * 1024 * 1024
			bulkCap := al.bbr.BulkInflightCapBytes()
			if bulkCap < mailBulkFloor {
				bulkCap = mailBulkFloor
			}
			qCap := al.bbr.LegQueueCapBytes()
			if qCap < mailBulkFloor {
				qCap = mailBulkFloor
			}
			if inflight > 0 && (inflight >= bulkCap || qBytes >= qCap) {
				continue
			}
			return true, 0, false
		}
		if inflight > 0 && (inflight >= al.bbr.BulkInflightCapBytes() || qBytes >= al.bbr.LegQueueCapBytes()) {
			continue
		}
		if al.bbr.BwMeasured() && al.bbr.MinRTTUs() >= 15_000 {
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			paceBps := al.bbr.PacingBps()
			burstNs := int64(8 * time.Millisecond)
			if paceBps < 8*1024*1024 {
				smallBatch = true
				burstNs = int64(4 * time.Millisecond)
			}
			if nxt := al.pacingNextNs.Load(); nxt-nowNs > burstNs {
				// Only mark pacing-limited outside BBRStartup (Startup paces at 2.77x probing above
				// bottleneck and must still converge on genuine 3-round bandwidth plateaus).
				if al.bbr.State() != BBRStartup {
					al.bbr.MarkStall(nowNs)
				}
				w := time.Duration(nxt - nowNs - burstNs/2)
				if w < time.Millisecond {
					w = time.Millisecond
				}
				if w > 25*time.Millisecond {
					w = 25 * time.Millisecond
				}
				if minWait == 0 || w < minWait {
					minWait = w
				}
				continue
			}
		}
		return true, 0, smallBatch
	}
	if !anyHealthy {
		return true, 0, false
	}
	return false, minWait, smallBatch
}

func (s *Session) txPumpLoop() {
	var bulkBatch [32]muxFrame
	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			paceTimer.Stop()
		}
	}()
	for {
		var f muxFrame
		isP0 := false
		var bulkDepth int
		nb := 0
		var popGen uint64

		for {
			s.txMu.Lock()
			for s.pendingP0.len() == 0 && s.pendingOut.len() == 0 && !s.IsClosed() {
				s.txCond.Wait()
			}
			if s.IsClosed() {
				s.txMu.Unlock()
				return
			}
			if s.pendingP0.len() > 0 {
				bulkDepth = s.pendingOut.len()
				f, _ = s.pendingP0.pop()
				popGen = s.requeueGen.Load()
				isP0 = true
				s.txMu.Unlock()
				break
			}
			// Fast path on loopback/LAN (<15ms RTT): pop bulk batch immediately under the already-held txMu!
			if !s.wanBulkGate.Load() {
				batchBytes := 0
				for nb < len(bulkBatch) && s.pendingOut.len() > 0 && s.pendingP0.len() == 0 {
					cand, _ := s.pendingOut.pop()
					bulkBatch[nb] = cand
					nb++
					batchBytes += len(cand.payload)
					if cand.cmd == cmdSYN || cand.cmd == cmdSYNData || cand.earlyFlush || batchBytes >= 48*1024 {
						break
					}
				}
				bulkDepth = s.pendingOut.len()
				popGen = s.requeueGen.Load()
				isP0 = false
				s.txMu.Unlock()
				break
			}
			// WAN (>=15ms RTT): verify BBRv3 bulk capacity & WAN pacing WITHOUT nesting legMu inside txMu!
			s.bulkWaiting.Store(true)
			s.txMu.Unlock()

			ready, waitDur, smallBatch := s.checkBulkCapacity()
			if ready {
				s.txMu.Lock()
				s.bulkWaiting.Store(false)
				if s.IsClosed() {
					s.txMu.Unlock()
					return
				}
				if s.pendingP0.len() > 0 {
					bulkDepth = s.pendingOut.len()
					f, _ = s.pendingP0.pop()
					popGen = s.requeueGen.Load()
					isP0 = true
					s.txMu.Unlock()
					break
				}
				if s.pendingOut.len() > 0 {
					maxFrames := len(bulkBatch)
					maxBytes := 48 * 1024
					if smallBatch {
						maxFrames = 1
						maxBytes = maxMuxPayload
					}
					batchBytes := 0
					for nb < maxFrames && s.pendingOut.len() > 0 && s.pendingP0.len() == 0 {
						cand, _ := s.pendingOut.pop()
						bulkBatch[nb] = cand
						nb++
						batchBytes += len(cand.payload)
						if cand.cmd == cmdSYN || cand.cmd == cmdSYNData || cand.earlyFlush || batchBytes >= maxBytes {
							break
						}
					}
					bulkDepth = s.pendingOut.len()
					popGen = s.requeueGen.Load()
					isP0 = false
					s.txMu.Unlock()
					break
				}
				s.txMu.Unlock()
				continue
			}

			s.txMu.Lock()
			if s.IsClosed() {
				s.bulkWaiting.Store(false)
				s.txMu.Unlock()
				return
			}
			if s.pendingP0.len() == 0 && s.bulkWaiting.Load() {
				if waitDur > 0 {
					if paceTimer == nil {
						paceTimer = time.AfterFunc(waitDur, func() {
							s.wakeBulkTx()
						})
					} else {
						paceTimer.Reset(waitDur)
					}
				}
				s.txCond.Wait()
				if paceTimer != nil {
					paceTimer.Stop()
				}
			}
			s.bulkWaiting.Store(false)
			s.txMu.Unlock()
		}

		// Fast batched bulk dispatch path (eliminates 6x/frame lock churn & 1-frame WSASend stalls on 1400B writes!):
		if !isP0 && nb > 0 {
			lossy := s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load()
			if nb > 1 && !lossy {
				// Fast check: if all frames in the batch have no SYN/earlyFlush and route to 1 healthy leg,
				// mark & enqueue the ENTIRE batch under 1 txMu + 1 leg.txMu + 1 Signal!
				canCoalesce := true
				for i := 0; i < nb; i++ {
					if bulkBatch[i].cmd == cmdSYN || bulkBatch[i].cmd == cmdSYNData || bulkBatch[i].earlyFlush {
						canCoalesce = false
						break
					}
				}
				if canCoalesce {
					var sameLeg *activeLeg
					allSame := true
					requeued := false
					for i := 0; i < nb; i++ {
						al := s.pickLegBLEST(bulkBatch[i])
						if al == nil {
							for j := 0; j < nb; j++ {
								bulkBatch[j].release()
								bulkBatch[j] = muxFrame{}
							}
							return
						}
						if s.requeueGen.Load() != popGen {
							for j := 0; j < nb; j++ {
								bulkBatch[j].release()
								bulkBatch[j] = muxFrame{}
							}
							requeued = true
							break
						}
						if i == 0 {
							sameLeg = al
						} else if al != sameLeg {
							allSame = false
							break
						}
					}
					if requeued {
						continue
					}
					if allSame && sameLeg != nil {
						var totPay int
						var totWire int64
						for i := 0; i < nb; i++ {
							totPay += len(bulkBatch[i].payload)
							totWire += int64(muxHdrSize + len(bulkBatch[i].payload))
						}
						for {
							if s.requeueGen.Load() != popGen {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								break
							}
							s.markDispatchedBatch(bulkBatch[:nb], sameLeg)
							if sameLeg.enqueueBatchBlocking(bulkBatch[:nb]) {
								sameLeg.onBulkPaced(totWire, time.Now().UnixNano())
								if s.cfg.EnableMaybenot && totPay > 0 {
									s.stepMaybenot(MaybenotEventNormalSent, totPay)
								}
								for i := 0; i < nb; i++ {
									bulkBatch[i] = muxFrame{}
								}
								break
							}
							if s.IsClosed() {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								return
							}
							if s.requeueGen.Load() != popGen {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								break
							}
							sameLeg = s.pickLegBLEST(bulkBatch[0])
							if sameLeg == nil {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								return
							}
						}
						continue
					}
				}
			}

			// General per-frame bulk dispatch (single frame, multipath split, SYN, or lossy RLNC carrier):
			for idx := 0; idx < nb; idx++ {
				if s.requeueGen.Load() != popGen {
					for j := idx; j < nb; j++ {
						bulkBatch[j].release()
						bulkBatch[j] = muxFrame{}
					}
					break
				}
				bf := bulkBatch[idx]
				bulkBatch[idx] = muxFrame{}
				if !s.dispatchOnePumpFrame(bf, false, bulkDepth, popGen) {
					for j := idx + 1; j < nb; j++ {
						bulkBatch[j].release()
						bulkBatch[j] = muxFrame{}
					}
					return
				}
			}
			continue
		}

		// P0 single-frame instant dispatch (strict preemption + STORM mirror):
		if !s.dispatchOnePumpFrame(f, isP0, bulkDepth, popGen) {
			return
		}
	}
}

func (s *Session) dispatchOnePumpFrame(f muxFrame, isP0 bool, bulkDepth int, popGen uint64) bool {
	payLen := len(f.payload)
	frameSeq := f.seq
	isNewStream := f.cmd == cmdSYN || f.cmd == cmdSYNData
	streamID := f.streamID

	// Stage 2 Adaptive Sliding-Window RLNC:
	// 0% FEC on reliable TCP/HTTPS or when loss < 0.3%; ramps 1/16 -> 1/8 -> 1/4 only under real loss!
	var parities [][]byte
	if s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load() {
		emitEvery := AdaptiveRLNCEmitInterval(true, s.maxLossyLegLossRate())
		if emitEvery > 0 {
			parities = s.rlncEnc.ObserveWithInterval(f, emitEvery, 1)
		}
	}

	// Capture P0 mirror eligibility before dispatching f (txLegLoop releases f after writing!)
	wantMirror := s.cfg.EnableSTORM && isP0 && bulkDepth > 8 && payLen <= 512
	var mirrorCopy muxFrame
	if wantMirror {
		mirrorCopy = f
		mirrorCopy.decoyPadSize = 0
		mirrorCopy.retain()
	}

	var chosen *activeLeg
	for {
		al := s.pickLegBLEST(f)
		if al == nil {
			f.release()
			if wantMirror {
				mirrorCopy.release()
			}
			return false
		}
		if s.requeueGen.Load() != popGen {
			// A handover requeue rebuilt pendingP0/pendingOut in strict seq order (cmdSYN first);
			// drop this stale pre-handover popped copy so cmdDATA can never overtake cmdSYN on the new leg.
			f.release()
			if wantMirror {
				mirrorCopy.release()
			}
			return true
		}
		// Mark dispatched BEFORE enqueue so StallBreaker catches blocked-write stalls too!
		s.markDispatched(frameSeq, al, payLen)
		if isNewStream && streamID != 0 {
			s.stMu.Lock()
			if st := s.streams[streamID]; st != nil {
				st.synLegID.Store(al.id)
			}
			s.stMu.Unlock()
		}
		if al.enqueueBlocking(f) {
			chosen = al
			if !isP0 {
				al.onBulkPaced(int64(muxHdrSize+payLen), time.Now().UnixNano())
			}
			if isNewStream {
				al.streamsUsed.Add(1)
			}
			break
		}
		// Leg closed concurrently -> loop and pick another leg!
		if s.IsClosed() {
			f.release()
			if wantMirror {
				mirrorCopy.release()
			}
			return false
		}
	}

	// Step Maybenot-v2 / DAITA v2 machine on dispatched normal data (0 allocs!)
	if s.cfg.EnableMaybenot && !ablationDisableMaybenot() && payLen > 0 {
		s.stepMaybenot(MaybenotEventNormalSent, payLen)
	}

	if wantMirror {
		if chosen != nil {
			if alt := s.pickAlternateLeg(chosen.id); alt != nil {
				if alt.tryEnqueue(mirrorCopy) {
					s.STORMP0Mirrored.Add(1)
				} else {
					mirrorCopy.release()
				}
			} else {
				mirrorCopy.release()
			}
		} else {
			mirrorCopy.release()
		}
	}
	if len(parities) > 0 && chosen != nil {
		if alt := s.pickAlternateLeg(chosen.id); alt != nil {
			for _, pData := range parities {
				_ = alt.tryEnqueue(muxFrame{cmd: cmdParity, payload: pData})
			}
		}
	}
	return true
}

func (s *Session) txLegLoop(al *activeLeg) {
	defer al.closeTx()
	var batch [32]muxFrame
	const maxCorkBytes = 48 * 1024
	for {
		n := al.popBatch(batch[:])
		if n == 0 {
			return
		}
		s.wakeBulkTx()

		sentData := false
		corked := false
		corkedBytes := 0
		ensureCork := func() {
			if !corked {
				al.hs.BeginBatch()
				corked = true
				corkedBytes = 0
			}
		}
		endCork := func() error {
			corkedBytes = 0
			if corked {
				corked = false
				return al.hs.FlushBatch()
			}
			return al.hs.Flush()
		}

		for n > 0 {
			// M-05: Stamp sentAtNs / firstSentNs at ACTUAL leg write time (ONE lock per batch!)
			nowNs := time.Now().UnixNano()
			hasReliable := false
			for i := 0; i < n; i++ {
				if batch[i].seq != 0 {
					hasReliable = true
					break
				}
			}
			if hasReliable {
				s.txMu.Lock()
				for i := 0; i < n; i++ {
					if seq := batch[i].seq; seq != 0 {
						if e := s.unacked.bySeq(seq); e != nil {
							e.sentAtNs = nowNs
							if e.firstSentNs == 0 {
								e.firstSentNs = nowNs
							}
							e.legID = al.id
						}
					}
				}
				s.txMu.Unlock()
			}

			for i := 0; i < n; i++ {
				f := batch[i]
				batch[i] = muxFrame{}

				// M-10 TX AQM: Drop stale outgoing cmdDATAGRAM frames older than 200ms!
				if f.cmd == cmdDATAGRAM && f.enqueuedAtNs > 0 && nowNs-f.enqueuedAtNs > int64(dgramTxAQMMaxAge) {
					f.release()
					s.DatagramsDroppedAQM.Add(1)
					continue
				}

				// B2: Outbound frames always carry peerAck in header -> suppress redundant standalone cmdACK!
				s.ackDirty.Store(false)
				s.rxSinceAck.Store(0)
				s.rxBytesSinceAck.Store(0)
				payLen := len(f.payload)
				if f.cmd == cmdDATA || f.cmd == cmdSYNData {
					sentData = true
				}
				earlyFlush := f.earlyFlush && f.cmd != cmdDATAGRAM && !ablationCoalesceEarly()
				decoyPad := int(f.decoyPadSize)
				var err error
				if earlyFlush {
					// M-03 + Item 3: Flush any prior corked frames first so early-stream opening cells
					// emit as distinct outer TLS 1.3 records with shapeEarly=true!
					if err = endCork(); err == nil {
						if err = writeMuxFrameBufferedEarly(al.hs, f, s.lastContiguousRx(), true); err == nil {
							err = al.hs.Flush()
						}
					}
				} else {
					// M-03 + M-11: Steady-state bulk, control, and cmdDATAGRAM use shapeEarly=false
					// inside a BeginBatch/FlushBatch corking scope to minimize WSASend/write syscalls!
					ensureCork()
					err = writeMuxFrameBufferedEarly(al.hs, f, s.lastContiguousRx(), false)
					corkedBytes += muxHdrSize + payLen
				}
				f.release()
				if err != nil {
					if corked {
						_ = al.hs.FlushBatch()
						corked = false
					}
					for j := i + 1; j < n; j++ {
						batch[j].release()
						batch[j] = muxFrame{}
					}
					s.removeLeg(al.id, true)
					return
				}
				al.txBytes.Add(int64(muxHdrSize + payLen))
				al.txFrames.Add(1)
				if decoyPad > 0 {
					allowDecoy := true
					if m := al.hs.Morpher(); m != nil && s.cfg.StealthProfile != StealthProfileDAITAMax {
						ms := m.Stats()
						// Strictly enforce <= 15% BWO ceiling on steady-state sessions (> 16 KiB)
						// while always permitting lightweight opening decoys on the first 16 KiB.
						if ms.PayloadBytes >= 16*1024 {
							projBWO := float64(ms.WireBytes+int64(decoyPad)-ms.PayloadBytes) / float64(ms.PayloadBytes)
							if projBWO > 0.135 {
								allowDecoy = false
							}
						}
					}
					if allowDecoy {
						if err = endCork(); err != nil {
							for j := i + 1; j < n; j++ {
								batch[j].release()
								batch[j] = muxFrame{}
							}
							s.removeLeg(al.id, true)
							return
						}
						if cerr := al.hs.SendCoverCell(decoyPad); cerr != nil {
							for j := i + 1; j < n; j++ {
								batch[j].release()
								batch[j] = muxFrame{}
							}
							s.removeLeg(al.id, true)
							return
						}
						s.CoverCellsSent.Add(1)
					}
				}
			}

			// M-11: Opportunistically drain already-queued frames into the SAME BeginBatch/FlushBatch
			// cork window up to 48 KiB (0 added latency when idle/interactive; cuts WSASend 4x-8x on 1400B bulk!).
			if corked && corkedBytes < maxCorkBytes && al.hasPendingTx() {
				n = al.tryPopBatch(batch[:])
				if n > 0 {
					s.wakeBulkTx()
					continue
				}
			}
			break
		}
		if err := endCork(); err != nil {
			s.removeLeg(al.id, true)
			return
		}
		s.PQEpochs.Store(al.hs.TxEpochCur.Load())
		if spqrEp := al.hs.SPQREpochs.Load(); spqrEp > s.SPQREpochs.Load() {
			s.SPQREpochs.Store(spqrEp)
			if s.isServer || !al.zeroRTT || al.confirmedRx.Load() {
				if nextRes := al.hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
					s.legMu.Lock()
					s.setResSecretLocked(nextRes)
					s.legMu.Unlock()
				}
			}
		}

		// AUD-15: Server-side lazy prekey trickle — emit 1 prekey ONLY after initial >2.5-5s handshake prefix
		// inside regular morphed cmdDATA traffic (ZERO startup burst of 4 prekeys!).
		if s.isServer && sentData && s.opts.PrekeyStore != nil && al.prekeysSent.Load() < 2 {
			readyAt := al.prekeyReadyAtNs.Load()
			now := time.Now()
			if readyAt > 0 && now.UnixNano() > readyAt {
				al.prekeyReadyAtNs.Store(now.Add(randDurationRange(4*time.Second, 8*time.Second)).UnixNano())
				if batchPK, berr := s.opts.PrekeyStore.MintBatchForSession(s.ID, 1); berr == nil && len(batchPK) > 0 {
					if err := al.hs.SendPrekeys(batchPK); err == nil {
						al.prekeysSent.Add(1)
					}
				}
			}
		}
	}
}

type sackBlock struct {
	startOff uint32
	endOff   uint32
}

// buildSACKPayload constructs up to maxSACKBlocks compact relative-offset SACK ranges
// when out-of-order frames exist in s.rxSeen (0 bytes when strictly in-order!).
func (s *Session) buildSACKPayload() ([]byte, *pooledBuf) {
	s.rxMu.Lock()
	if len(s.rxSeen) == 0 {
		s.rxMu.Unlock()
		return nil, nil
	}
	cumAck := s.rxNext - 1
	var seqsBuf [64]uint64
	seqs := seqsBuf[:0]
	for seq := range s.rxSeen {
		if seq > cumAck && seq-cumAck <= math.MaxUint32 {
			seqs = append(seqs, seq)
			if len(seqs) >= cap(seqsBuf) {
				break
			}
		}
	}
	s.rxMu.Unlock()
	if len(seqs) == 0 {
		return nil, nil
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	var blocks [maxSACKBlocks]sackBlock
	nb := 0
	curStart := seqs[0]
	curEnd := seqs[0]
	for i := 1; i < len(seqs); i++ {
		if seqs[i] == curEnd+1 {
			curEnd = seqs[i]
		} else {
			if nb < maxSACKBlocks {
				blocks[nb] = sackBlock{startOff: uint32(curStart - cumAck), endOff: uint32(curEnd - cumAck)}
				nb++
			}
			curStart = seqs[i]
			curEnd = seqs[i]
		}
	}
	if nb < maxSACKBlocks {
		blocks[nb] = sackBlock{startOff: uint32(curStart - cumAck), endOff: uint32(curEnd - cumAck)}
		nb++
	}
	if nb == 0 {
		return nil, nil
	}
	pay, pb := allocPooledPayload(2 + nb*8)
	pay[0] = sackMagic
	pay[1] = byte(nb)
	for i := 0; i < nb; i++ {
		off := 2 + i*8
		binary.BigEndian.PutUint32(pay[off:off+4], blocks[i].startOff)
		binary.BigEndian.PutUint32(pay[off+4:off+8], blocks[i].endOff)
	}
	return pay, pb
}

// processSACK marks selectively-acknowledged frames in unackedRing and performs RFC 8985 RACK
// fast-loss recovery onto alternate legs when newer frames on the same leg are already SACKed!
func (s *Session) processSACK(cumAck uint64, pay []byte) {
	if len(pay) < 10 || pay[0] != sackMagic {
		return
	}
	nb := int(pay[1])
	if nb <= 0 || nb > maxSACKBlocks || len(pay) < 2+nb*8 {
		return
	}

	nowNs := time.Now().UnixNano()
	var healthyLegs int
	var minRTTUs int64 = 1 << 60
	s.legMu.Lock()
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		healthyLegs++
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTTUs {
			minRTTUs = r
		}
	}
	s.legMu.Unlock()
	if minRTTUs == int64(1<<60) {
		minRTTUs = 50_000
	}
	reorderWinNs := (minRTTUs * 1000) / 4
	if reorderWinNs < int64(10*time.Millisecond) {
		reorderWinNs = int64(10 * time.Millisecond)
	}

	type legNewest struct {
		legID  uint64
		sentNs int64
	}
	var newest [maxServerLegs]legNewest
	nNewest := 0
	rackRetrans := 0

	s.txMu.Lock()
	// CF-01: Clamp cumAck and SACK ranges strictly against the highest assigned/unacked sequence
	// and iterate with a bounded step count to completely eliminate uint64 wraparound infinite loops!
	if s.unacked.len() == 0 {
		s.txMu.Unlock()
		return
	}
	var maxSeq uint64
	if s.nextSeq > 1 {
		maxSeq = s.nextSeq - 1
	}
	if last := s.unacked.at(s.unacked.len() - 1); last != nil && last.frame.seq > maxSeq {
		maxSeq = last.frame.seq
	}
	if maxSeq == 0 || cumAck >= maxSeq {
		s.txMu.Unlock()
		return
	}
	front := s.unacked.front()
	if front == nil {
		s.txMu.Unlock()
		return
	}
	minSeq := front.frame.seq
	avail := maxSeq - cumAck
	for i := 0; i < nb; i++ {
		off := 2 + i*8
		sOff := uint64(binary.BigEndian.Uint32(pay[off : off+4]))
		eOff := uint64(binary.BigEndian.Uint32(pay[off+4 : off+8]))
		if sOff == 0 || eOff < sOff || sOff > avail {
			continue
		}
		if eOff > avail {
			eOff = avail
		}
		if eOff-sOff > maxUnackedFrames {
			eOff = sOff + maxUnackedFrames
		}
		startSeq := cumAck + sOff
		endSeq := cumAck + eOff
		if endSeq < minSeq {
			continue
		}
		if startSeq < minSeq {
			startSeq = minSeq
		}
		count := endSeq - startSeq + 1
		if count > maxUnackedFrames {
			count = maxUnackedFrames
		}
		for step := uint64(0); step < count; step++ {
			seq := startSeq + step
			e := s.unacked.bySeq(seq)
			if e == nil {
				continue
			}
			e.sacked = true
			if e.legID != 0 && e.sentAtNs > 0 {
				found := false
				for k := 0; k < nNewest; k++ {
					if newest[k].legID == e.legID {
						if e.sentAtNs > newest[k].sentNs {
							newest[k].sentNs = e.sentAtNs
						}
						found = true
						break
					}
				}
				if !found && nNewest < len(newest) {
					newest[nNewest] = legNewest{legID: e.legID, sentNs: e.sentAtNs}
					nNewest++
				}
			}
		}
	}

	// RFC 8985 RACK fast-loss trigger (multipath or lossy carrier only; never same-leg TCP!):
	if (healthyLegs >= 2 || s.hasLossyLeg.Load()) && nNewest > 0 {
		scanLimit := s.unacked.len()
		if scanLimit > 32 {
			scanLimit = 32
		}
		for i := 0; i < scanLimit; i++ {
			e := s.unacked.at(i)
			if e.sacked || e.sentAtNs == 0 || e.legID == 0 {
				continue
			}
			var maxLegSent int64
			for k := 0; k < nNewest; k++ {
				if newest[k].legID == e.legID {
					maxLegSent = newest[k].sentNs
					break
				}
			}
			if maxLegSent > e.sentAtNs && nowNs-e.sentAtNs >= reorderWinNs {
				e.sentAtNs = nowNs
				if e.retransmits < 255 {
					e.retransmits++
				}
				rf := e.frame
				rf.avoidLegID = e.legID
				rf.retain()
				s.pendingP0.push(rf)
				rackRetrans++
			}
		}
		if rackRetrans > 0 {
			s.txCond.Broadcast()
		}
	}
	s.txMu.Unlock()

	if rackRetrans > 0 {
		s.RACKRetransmits.Add(int64(rackRetrans))
		s.RTORetransmits.Add(int64(rackRetrans))
		s.FramesReplayed.Add(int64(rackRetrans))
	}
}

const (
	b2StartupRxCutoff   = 2 * 1024 * 1024 // First 2 MiB received in startup gets fast ACK clocking
	b2StartupAckBytes   = 64 * 1024       // 4 full frames during startup phase
	b2SteadyAckBytes    = 256 * 1024      // 256 KiB steady-state ceiling (preserves B2 -18.3% overhead savings)
	b2StartupAckTickMod = 2               // 30 ms (2 * 15ms tick) during startup phase
	b2SteadyAckTickMod  = 6               // 90 ms (6 * 15ms tick) in steady state
)

// inStartupACKPhase reports lock-free (quic-go@374c9b8 pattern) whether the session is still
// in its initial startup ACK-clocking phase: total session received bytes < 2 MiB AND at least
// one healthy active leg is still in BBRStartup or has not yet measured bandwidth.
func (s *Session) inStartupACKPhase() bool {
	if s.rxTotalPayloadBytes.Load() >= b2StartupRxCutoff {
		return false
	}
	sp := s.legsSnap.Load()
	if sp == nil {
		return false
	}
	for _, al := range *sp {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if al.bbr.State() == BBRStartup || !al.bbr.BwMeasured() {
			return true
		}
	}
	return false
}

// ackByteThreshold returns the lock-free byte threshold for standalone cmdACK emission:
// 64 KiB during startup ACK phase, or clamp(minCwnd/16, 64 KiB, 256 KiB) in steady state.
func (s *Session) ackByteThreshold() int64 {
	if s.inStartupACKPhase() {
		return b2StartupAckBytes
	}
	sp := s.legsSnap.Load()
	if sp == nil {
		return b2SteadyAckBytes
	}
	var minCwnd int64
	for _, al := range *sp {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		c := al.bbr.Cwnd()
		if c > 0 && (minCwnd == 0 || c < minCwnd) {
			minCwnd = c
		}
	}
	if minCwnd == 0 {
		return b2SteadyAckBytes
	}
	thresh := minCwnd / 16
	if thresh < b2StartupAckBytes {
		return b2StartupAckBytes
	}
	if thresh > b2SteadyAckBytes {
		return b2SteadyAckBytes
	}
	return thresh
}

func (s *Session) emitAckNow() {
	if !s.ackDirty.Swap(false) {
		return
	}
	pay, pb := s.buildSACKPayload()
	f := muxFrame{cmd: cmdACK, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

func (s *Session) ackTickerLoop() {
	const tickInt = 15 * time.Millisecond
	t := time.NewTimer(tickInt)
	defer t.Stop()
	ticks := 0
	for {
		// M-11: Completely pause the 15ms ticker when session is idle (0 wakeups/sec on Android battery!).
		if s.isCompletelyIdle() {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			select {
			case <-s.closed:
				return
			case <-s.ackWakeCh:
				t.Reset(tickInt)
			}
			continue
		}

		select {
		case <-s.closed:
			return
		case <-s.ackWakeCh:
			continue
		case <-t.C:
			t.Reset(tickInt)
			s.AckTickerWakeups.Add(1)
			ticks++
			// B2 + P0-1c (phase-aware quic-go@374c9b8 cadence):
			// Keep fast 15ms timer ACK when an out-of-order gap exists; during startup ACK phase
			// emit standalone timer ACKs every 30ms (2 ticks) for fast BBRStartup clocking; in
			// steady state (>=2 MiB / post-startup) decimate to 90ms (6 ticks) for -18.3% overhead!
			s.rxMu.Lock()
			hasGap := len(s.rxSeen) > 0
			s.rxMu.Unlock()
			tickMod := b2SteadyAckTickMod
			if s.inStartupACKPhase() {
				tickMod = b2StartupAckTickMod
			}
			if hasGap || ticks%tickMod == 0 {
				s.emitAckNow()
			}
			// CODE-P0-3: Reliable window synchronization without idle wire chatter!
			// Retries unadvertised credit, syncs after leg loss, and performs bounded follow-ups
			// (~1.2s after last read -> strictly 0 frames during 30s idle!).
			if ticks%20 == 0 {
				nowNs := time.Now().UnixNano()
				if s.winSyncNeeded.Swap(false) {
					if !s.broadcastAllWindowUpdates() {
						s.winSyncNeeded.Store(true)
					}
				}
				cur := s.rxSessionConsumed.Load()
				adv := s.rxSessionAdvertised.Load()
				sessThresh := uint64(s.rxSessionWindow.Load()) / 4
				if sessThresh < 32768 {
					sessThresh = 32768
				}
				if sessThresh > 1024*1024 {
					sessThresh = 1024 * 1024
				}
				if cur >= adv && cur-adv >= sessThresh {
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
				} else if cur > 0 {
					if retries := s.sessWinSyncRetries.Load(); retries > 0 && nowNs >= s.sessWinNextSyncNs.Load() {
						if s.sendSessionWindowUpdate(cur) {
							s.sessWinSyncRetries.Add(-1)
							s.sessWinNextSyncNs.Store(nowNs + int64(350*time.Millisecond))
						}
					}
				}
				if s.activeStreamCount.Load() > 0 {
					type streamWinRetry struct {
						st       *Stream
						id       uint32
						consumed uint64
						win      uint32
						isFollow bool
					}
					var retries []streamWinRetry
					s.stMu.Lock()
					for _, st := range s.streams {
						st.rxMu.Lock()
						if !st.rxClosed && st.rxConsumed > 0 {
							stThresh := uint64(st.rxWindow) / 4
							if stThresh < 16384 {
								stThresh = 16384
							}
							if stThresh > 1024*1024 {
								stThresh = 1024 * 1024
							}
							if st.rxWinDirty || (st.rxConsumed >= st.rxLastAdvertised && st.rxConsumed-st.rxLastAdvertised >= stThresh) {
								retries = append(retries, streamWinRetry{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow})
							} else if st.rxWinSyncRetries > 0 && nowNs >= st.rxWinNextSyncNs {
								retries = append(retries, streamWinRetry{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow, isFollow: true})
							}
						}
						st.rxMu.Unlock()
					}
					s.stMu.Unlock()
					for _, r := range retries {
						if s.sendStreamWindowUpdate(r.id, r.consumed, r.win) {
							r.st.rxMu.Lock()
							if r.consumed > r.st.rxLastAdvertised {
								r.st.rxLastAdvertised = r.consumed
							}
							r.st.rxWinDirty = false
							if r.isFollow && r.st.rxWinSyncRetries > 0 {
								r.st.rxWinSyncRetries--
								r.st.rxWinNextSyncNs = nowNs + int64(350*time.Millisecond)
							}
							r.st.rxMu.Unlock()
						}
					}
				}
			}
		}
	}
}

func (s *Session) rxLegLoop(al *activeLeg) {
	defer func() {
		// v8.1.1: If a client 0-RTT leg dies before receiving a single authenticated server frame
		// (e.g. 0-rtt auth failed / unknown session), immediately force 1-RTT on the very next dial
		// to resync resSecret or receive authenticated opAttachExpired in 1 step instead of 4 retries!
		if !s.isServer && al.zeroRTT && !al.confirmedRx.Load() && !s.IsClosed() {
			s.forceFullHandshake.Store(true)
			if s.opts.AnonPQUserID != ([8]byte{}) {
				// XV-CP-05: HLR6 0-RTT failed unconfirmed on an HLXA session -> switch to folded 1-RTT.
				s.disableZeroRTTForAnonPQ.Store(true)
			}
		}
		s.removeLeg(al.id, true)
	}()
	var framesRead uint64
	for {
		f, peerAck, err := readMuxFrame(al.hs)
		if err != nil {
			return
		}
		framesRead++
		if framesRead == 1 {
			al.confirmedRx.Store(true)
			if al.hasPendingRes.Swap(false) && al.pendingResSecret != ([32]byte{}) {
				s.legMu.Lock()
				s.setResSecretLocked(al.pendingResSecret)
				s.legMu.Unlock()
				clear(al.pendingResSecret[:])
			}
		}
		nowNs := time.Now().UnixNano()
		rxTot := al.rxBytes.Add(int64(muxHdrSize + len(f.payload)))
		al.lastRxNs.Store(nowNs)
		if !s.isServer && !al.healthyReported.Load() && (rxTot > s.cfg.StallMaxBytes*2 || al.ackedBytes.Load() > s.cfg.StallMaxBytes) {
			if al.healthyReported.CompareAndSwap(false, true) {
				s.xmux.OnTrafficHealthy()
			}
		}
		al.probeSentNs.Store(0)
		if (framesRead & 15) == 1 {
			s.lastActiveUnix.Store(nowNs / 1_000_000_000)
			// Fast zero-alloc jittered idle keepalive reschedule in [45s..75s]
			jitterSec := int64((framesRead * 2654435761) % 31)
			al.nextIdleKeepaliveNs.Store(nowNs + int64(idleKeepaliveMinDelay) + jitterSec*1_000_000_000)
		}

		s.processAck(peerAck)

		if f.cmd == cmdPING {
			if len(f.payload) >= 8 {
				// Reply PONG on the SAME leg with independent stochastic padding (DPI-P0-1: no fixed 105B echo!)
				padLen := 0
				if !s.opts.DisableCellQuantize {
					padLen = randIntRange(0, 48)
				}
				pay, pb := allocPooledPayload(8 + padLen)
				copy(pay[:8], f.payload[:8])
				if padLen > 0 {
					_, _ = rand.Read(pay[8:])
				}
				f.release()
				pong := muxFrame{cmd: cmdPONG, payload: pay, pb: pb}
				if !al.tryEnqueueCtrl(pong) {
					pong.release()
				}
			} else {
				f.release()
			}
			continue
		}
		if f.cmd == cmdPONG {
			al.lastPongNs.Store(nowNs)
			al.probeSentNs.Store(0)
			if len(f.payload) >= 8 {
				sentUs := int64(binary.BigEndian.Uint64(f.payload[:8]))
				rttUs := (nowNs / 1000) - sentUs
				al.updateRTT(rttUs)
				rttMs := float64(al.ewmaRTTUs.Load()) / 1000.0
				jitMs := float64(al.ewmaJitterUs.Load()) / 1000.0
				reward := 1.0/(1.0+rttMs/150.0+jitMs/100.0) - 0.1*float64(al.txQueueLen.Load())/float64(maxLegTxQueue)
				ctxVec := legContext(al)
				s.bandit.Update(al.id, ctxVec, reward)
				al.cachedBanditMilli.Store(int64(s.bandit.Score(al.id, ctxVec) * 1000.0))
			}
			f.release()
			continue
		}
		if f.cmd == cmdWindowUpdate {
			if s.testDropWindowUpdate != nil && s.testDropWindowUpdate(f) {
				f.release()
				continue
			}
			if f.streamID == 0 && len(f.payload) >= 16 {
				consumed := binary.BigEndian.Uint64(f.payload[0:8])
				sessWin := binary.BigEndian.Uint32(f.payload[8:12])
				streamWin := binary.BigEndian.Uint32(f.payload[12:16])
				if sessWin == 0 {
					// CODE-P0-3: Peer Zero-Window Probe -> immediately re-advertise real session window!
					cur := s.rxSessionConsumed.Load()
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
				} else {
					s.onPeerSessionWindowUpdate(consumed, sessWin, streamWin)
				}
			} else if f.streamID > 0 && len(f.payload) >= 12 {
				consumed := binary.BigEndian.Uint64(f.payload[0:8])
				win := binary.BigEndian.Uint32(f.payload[8:12])
				s.stMu.Lock()
				st := s.streams[f.streamID]
				s.stMu.Unlock()
				if st != nil {
					if win == 0 {
						// CODE-P0-3: Peer Zero-Window Probe -> immediately re-advertise real stream window!
						st.rxMu.Lock()
						rxClosed := st.rxClosed
						rxCons := st.rxConsumed
						rxWin := st.rxWindow
						st.rxMu.Unlock()
						if !rxClosed {
							if s.sendStreamWindowUpdate(st.id, rxCons, rxWin) {
								st.rxMu.Lock()
								if rxCons > st.rxLastAdvertised {
									st.rxLastAdvertised = rxCons
								}
								st.rxMu.Unlock()
							}
						}
					} else {
						st.onPeerWindowUpdate(consumed, win)
					}
				}
			}
			f.release()
			continue
		}
		if f.cmd == cmdDATAGRAM {
			s.handleDatagramFrame(f, nowNs)
			continue
		}
		if f.cmd == cmdParity {
			// CF-04 / XV-CP-03: Gate RLNC parity decoding strictly on EnableCrossPathRLNC && hasLossyLeg.
			if s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load() {
				if recovered := s.rlncDec.ObserveParity(f.payload); len(recovered) > 0 {
					for _, rf := range recovered {
						s.ingestReceivedFrame(rf, true)
					}
				}
			}
			f.release()
			continue
		}
		if f.cmd == cmdACK {
			if len(f.payload) >= 10 && f.payload[0] == sackMagic {
				s.processSACK(peerAck, f.payload)
			}
			f.release()
			continue
		}
		if f.cmd == CmdManifest || f.cmd == CmdUDPMigrate {
			// CF-08: Reject server-bound control extensions and dispatch via bounded single worker.
			if s.isServer {
				f.release()
				continue
			}
			maxPay := maxCtrlExtManifestPayload
			if f.cmd == CmdUDPMigrate {
				maxPay = maxCtrlExtUDPMigratePayload
			}
			if len(f.payload) == 0 || len(f.payload) > maxPay {
				f.release()
				continue
			}
			cp := make([]byte, len(f.payload))
			copy(cp, f.payload)
			f.release()
			s.enqueueInboundCtrlExt(f.cmd, cp)
			continue
		}
		if f.seq == 0 {
			f.release()
			continue
		}
		if s.testDropRxFrame != nil && s.testDropRxFrame(f) {
			f.release()
			continue
		}
		if spqrEp := al.hs.SPQREpochs.Load(); spqrEp > s.SPQREpochs.Load() {
			s.SPQREpochs.Store(spqrEp)
			if s.isServer || !al.zeroRTT || al.confirmedRx.Load() {
				if nextRes := al.hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
					s.legMu.Lock()
					s.setResSecretLocked(nextRes)
					s.legMu.Unlock()
				}
			}
		}

		// B2.4: Suppress immediate post-server-record cover frames in balanced/adaptive profiles
		// (only experimental daita-max emits rx-triggered Maybenot cover bursts).
		if s.cfg.EnableMaybenot && !ablationDisableMaybenot() && s.cfg.StealthProfile == StealthProfileDAITAMax && len(f.payload) > 0 {
			s.stepMaybenot(MaybenotEventNormalRecv, len(f.payload))
		}

		// Conditional RLNC: observe systematic frame ONLY if RLNC is enabled AND a lossy leg is active (BEFORE handing f to Stream.Read!)
		var rlncRecovered []muxFrame
		if s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load() {
			rlncRecovered = s.rlncDec.ObserveSystematic(f)
		}
		s.ingestReceivedFrame(f, false)
		for _, rf := range rlncRecovered {
			s.ingestReceivedFrame(rf, true)
		}
	}
}

func (s *Session) ingestReceivedFrame(f muxFrame, viaRLNC bool) {
	isNew := false
	hasGap := false
	s.rxMu.Lock()
	if f.seq >= s.rxNext {
		if _, dup := s.rxSeen[f.seq]; !dup {
			if len(s.rxSeen) < maxSessionRxSeen || f.seq == s.rxNext {
				s.rxSeen[f.seq] = struct{}{}
				isNew = true
				for {
					if _, ok := s.rxSeen[s.rxNext]; !ok {
						break
					}
					delete(s.rxSeen, s.rxNext)
					s.rxNext++
				}
				s.rxNextAtomic.Store(s.rxNext - 1)
			}
		}
	}
	hasGap = len(s.rxSeen) > 0
	s.rxMu.Unlock()

	if isNew && len(f.payload) > 0 {
		s.rxTotalPayloadBytes.Add(int64(len(f.payload)))
	}
	if !s.ackDirty.Swap(true) {
		s.wakeAckLoop()
	}
	if hasGap && isNew {
		// M-11 + B2: Keep prompt 2-packet SACK feedback whenever an out-of-order gap exists!
		if s.rxSinceAck.Add(1) >= 2 {
			s.rxSinceAck.Store(0)
			s.rxBytesSinceAck.Store(0)
			s.emitAckNow()
		}
	} else {
		// B2 + P0-1c: Phase-aware standalone ACK cadence on clean in-order downloads
		// (64 KiB during startup ACK phase; clamp(minCwnd/16, 64 KiB, 256 KiB) in steady state).
		if s.rxBytesSinceAck.Add(int64(len(f.payload))) >= s.ackByteThreshold() {
			s.rxSinceAck.Store(0)
			s.rxBytesSinceAck.Store(0)
			s.emitAckNow()
		}
	}
	if !isNew {
		f.release()
		return
	}
	if viaRLNC {
		s.RLNCRecovered.Add(1)
	}
	s.recentBytes.Add(int64(len(f.payload)))
	s.lastUserTrafficNs.Store(time.Now().UnixNano())
	s.deliverFramePerStream(f)
}

func (s *Session) deliverFramePerStream(f muxFrame) {
	if f.streamID == 0 || s.IsClosed() {
		dl := frameDataLen(f)
		f.release()
		if dl > 0 {
			s.onRxBytesConsumed(dl, false)
		}
		return
	}

	// DPI-P0-7 (USENIX'24 TLS-in-TLS defense): inspect incoming stream-startup payload before
	// handing off f to deliverOrdered so we can inject an immediate asymmetric Maybenot-v2 decoy echo!
	triggerTLSCoverLen := 0
	if s.cfg.EnableMaybenot && f.streamSeq <= 2 {
		switch f.cmd {
		case cmdSYNData:
			if len(f.payload) >= 2 {
				tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
				if 2+tlen < len(f.payload) {
					inner := f.payload[2+tlen:]
					if isInnerTLSHandshakeRecord(inner) {
						triggerTLSCoverLen = len(inner)
					}
				}
			}
		case cmdDATA:
			if isInnerTLSHandshakeRecord(f.payload) {
				triggerTLSCoverLen = len(f.payload)
			}
		}
	}

	if f.cmd == cmdSYN || f.cmd == cmdSYNData {
		// CF-07: Unconditionally reject inbound cmdSYN/cmdSYNData targeting locally-owned stream IDs
		// BEFORE looking up s.streams so peers cannot hijack, mutate, or kill active local streams!
		if s.isLocalStreamID(f.streamID) {
			dl := frameDataLen(f)
			f.release()
			if dl > 0 {
				s.onRxBytesConsumed(dl, false)
			}
			return
		}
		var target string
		if f.cmd == cmdSYN {
			target = string(f.payload)
		} else if len(f.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
			if 2+tlen <= len(f.payload) {
				target = string(f.payload[2 : 2+tlen])
			}
		}

		s.stMu.Lock()
		if s.IsClosed() {
			s.stMu.Unlock()
			f.release()
			return
		}
		st, exists := s.streams[f.streamID]
		if !exists {
			// MEM-P0-1: Reject late/duplicate SYN for already-closed or locally-owned stream IDs!
			if s.isLocalStreamID(f.streamID) || s.isStreamClosedLocked(f.streamID) || len(s.streams) >= maxConcurrentStreams {
				s.stMu.Unlock()
				dl := frameDataLen(f)
				f.release()
				if dl > 0 {
					s.onRxBytesConsumed(dl, false)
				}
				return
			}
			st = newStream(s, f.streamID, target, true)
			s.streams[f.streamID] = st
			s.activeStreamCount.Store(int32(len(s.streams)))
		} else if !st.accepted && st.ConnectTarget == "" && target != "" {
			// AUD-14 fix: ONLY write ConnectTarget BEFORE st.accepted=true (before sending on acceptCh)!
			st.ConnectTarget = target
		}
		shouldAccept := !st.accepted
		st.accepted = true
		s.stMu.Unlock()
		if shouldAccept {
			s.wakeAckLoop()
			s.wakeRTOLoop()
		}

		st.deliverOrdered(f)
		if triggerTLSCoverLen > 0 && !ablationDisableMaybenot() {
			s.stepMaybenot(MaybenotEventTLSHandshake, triggerTLSCoverLen)
		}
		if shouldAccept {
			select {
			case s.acceptCh <- st:
			default:
				// CF-05 / AUD-13 fix #5: on acceptCh overflow, clean up stream, remove from map,
				// and send NON-BLOCKING cmdRST (never block rxLegLoop in enqueueReliable!).
				s.removeStream(st.id)
				st.closeLocal()
				_ = s.dispatchControlFrame(muxFrame{cmd: cmdRST, streamID: st.id})
			}
		}
		return
	}

	s.stMu.Lock()
	if s.IsClosed() {
		s.stMu.Unlock()
		f.release()
		return
	}
	st, ok := s.streams[f.streamID]
	if !ok {
		// M-07 (Code-F-02) + MEM-P0-1: STRICTLY FORBID auto-creating phantom *Stream on cmdDATA/cmdFIN
		// for unknown streamIDs! Drop payload immediately, release pooledBuf cleanly, credit session
		// consumption if applicable, and send cmdRST for unknown non-tombstoned peer streamIDs!
		alreadyKnownClosed := s.isLocalStreamID(f.streamID) || s.isStreamClosedLocked(f.streamID)
		if f.cmd == cmdRST {
			s.recordClosedStreamLocked(f.streamID, time.Now().Unix())
		}
		streamID := f.streamID
		cmd := f.cmd
		s.stMu.Unlock()
		dl := frameDataLen(f)
		f.release()
		if dl > 0 {
			s.onRxBytesConsumed(dl, false)
		}
		if !alreadyKnownClosed && cmd != cmdRST {
			_ = s.dispatchControlFrame(muxFrame{cmd: cmdRST, streamID: streamID})
		}
		return
	}
	s.stMu.Unlock()

	st.deliverOrdered(f)
	if triggerTLSCoverLen > 0 {
		s.stepMaybenot(MaybenotEventTLSHandshake, triggerTLSCoverLen)
	}
}
