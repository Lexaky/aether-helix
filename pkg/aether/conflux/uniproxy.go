package conflux

// =============================================================================
// Helix v8.1 P1.1: UniProxy Cross-Flow Multipath Scheduler
//   (Jinhao Liu, Jiangping Han, Kaiping Xue — ACM CoNEXT 2026 Best Paper Award)
//
// Traditional multipath proxies schedule each proxied TCP flow independently
// (per-flow barrier), causing bulk downloads to saturate the lowest-RTT path's
// queue and inflate p99 latency for concurrent interactive streams (DNS, TLS
// handshakes, chat, API requests).
//
// UniProxy breaks the per-flow barrier with unified cross-flow scheduling:
//   1. O(1) label-free stream classification:
//        - FlowClassInteractive: SYN/FIN, small frames (<=2 KiB), or short flows
//          (streamSeq <= 16).
//        - FlowClassBulk: sustained large transfers (streamSeq > 16 && len > 2 KiB).
//   2. Standing-Queue Isolation:
//        - Interactive frames target the healthy leg with minimum estimated
//          standing queue + RTT (queueDelayMs + drainMs + rttMs), using reserved
//          headroom kept free from bulk congestion.
//        - Bulk frames stripe globally across legs proportional to available
//          unqueued BDP headroom (bulkCap - inflight - txQueueBytes), shedding
//          load onto secondary legs before the primary leg builds standing queue!
// =============================================================================

type uniProxyFlowClass uint8

const (
	uniProxyClassInteractive uniProxyFlowClass = 1
	uniProxyClassBulk        uniProxyFlowClass = 2

	uniProxyShortFlowSeqCap = 16
	uniProxySmallFrameBytes = 2048
	// Reserve 20% queue headroom on the primary lowest-RTT leg for interactive flows
	// whenever at least one other healthy leg has available BDP headroom.
	uniProxyInteractiveReserveFrac = 0.20
)

func classifyUniProxyFrame(f muxFrame) uniProxyFlowClass {
	if f.cmd == cmdSYN || f.cmd == cmdSYNData || f.cmd == cmdFIN || f.cmd == cmdRST || f.streamID == 0 {
		return uniProxyClassInteractive
	}
	// Classify short/interactive flows strictly by stream progress (<= 16 frames) so an
	// established bulk stream (>16 frames) sending a small trailing chunk stays on the bulk
	// scheduler instead of splitting across heterogeneous RTT legs and causing reordering!
	if f.streamSeq > 0 && f.streamSeq <= uniProxyShortFlowSeqCap && len(f.payload) <= uniProxySmallFrameBytes {
		return uniProxyClassInteractive
	}
	return uniProxyClassBulk
}

// legQueueDelayMs returns the estimated queueing + drain latency (ms) currently
// standing on `cand` above its windowed base minRTT. Zero locks, zero allocs.
func legQueueDelayMs(cand *activeLeg) float64 {
	qBytes := cand.txQueueBytes.Load()
	inflight := cand.inflightBytes.Load()
	var standingMs float64
	if inflight > 0 || qBytes > 0 {
		ewmaUs := cand.ewmaRTTUs.Load()
		minUs := cand.bbr.MinRTTUs()
		if minUs > 0 && ewmaUs > minUs {
			standingMs = float64(ewmaUs-minUs) / 1000.0
		}
	}
	drainMs := float64(cand.txQueueLen.Load()) * 1.5
	if qBytes > 0 {
		if pace := cand.bbr.PacingBps(); pace > 0 {
			est := (float64(qBytes) / float64(pace)) * 1000.0
			if est > drainMs {
				drainMs = est
			}
		}
	}
	return standingMs + drainMs
}

// legFreeHeadroomBytes returns unqueued BDP headroom available for bulk traffic on `cand`.
func legFreeHeadroomBytes(cand *activeLeg) int64 {
	capBytes := cand.bbr.BulkInflightCapBytes()
	if capBytes <= 0 {
		capBytes = bbrv3InitCwnd
	}
	used := cand.inflightBytes.Load() + cand.txQueueBytes.Load()
	rem := capBytes - used
	if rem < 0 {
		return 0
	}
	return rem
}

// isUnconfirmedZeroRTT reports whether a client-side 0-RTT leg has not yet received its first
// authenticated server frame (so we avoid steering traffic onto a potentially rejected 0-RTT leg
// while confirmed healthy legs exist).
func isUnconfirmedZeroRTT(al *activeLeg) bool {
	return al.zeroRTT && !al.confirmedRx.Load()
}

// pickLegUniProxyLocked runs unified cross-flow multipath scheduling across s.legs.
// Caller must hold s.legMu and guarantee len(s.legs) >= 2.
func (s *Session) pickLegUniProxyLocked(f muxFrame) *activeLeg {
	cls := classifyUniProxyFrame(f)

	// Identify the primary (lowest-RTT confirmed healthy) leg and check whether any alternate
	// confirmed healthy leg has non-zero bulk headroom (so we protect primary from bulk bloat!).
	var primaryLeg *activeLeg
	primaryRTT := int64(1 << 60)
	healthyCount := 0
	confirmedCount := 0
	altHasHeadroom := false

	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		healthyCount++
		if !isUnconfirmedZeroRTT(al) {
			confirmedCount++
		}
	}
	if healthyCount == 0 {
		return s.legs[0]
	}

	skipUnconfirmed := confirmedCount > 0
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if skipUnconfirmed && isUnconfirmedZeroRTT(al) {
			continue
		}
		r := al.ewmaRTTUs.Load()
		if r <= 0 {
			r = 50_000
		}
		if r < primaryRTT {
			primaryRTT = r
			primaryLeg = al
		}
	}
	if primaryLeg == nil {
		return s.legs[0]
	}
	if confirmedCount == 1 || healthyCount == 1 {
		return primaryLeg
	}

	for _, al := range s.legs {
		if al == primaryLeg || al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if skipUnconfirmed && isUnconfirmedZeroRTT(al) {
			continue
		}
		if al.txQueueLen.Load() >= maxLegTxQueue-8 {
			continue
		}
		// Secondary leg qualifies for bulk spillover if within 3.5x primary RTT and has free BDP headroom.
		alRTT := al.ewmaRTTUs.Load()
		if alRTT <= 0 {
			alRTT = primaryRTT
		}
		if alRTT <= primaryRTT*35/10 && legFreeHeadroomBytes(al) > maxMuxPayload {
			altHasHeadroom = true
			break
		}
	}

	n := len(s.legs)
	// Rotate tie-break start only every 16 frames instead of every single frame so txPumpLoop's
	// fast coalesced batch dispatch (up to 16 frames) stays on one leg when legs are tied!
	start := int((s.rrCursor >> 4) % uint64(n))
	s.rrCursor++

	var best *activeLeg
	bestScore := -1e18

	if cls == uniProxyClassInteractive {
		// Interactive / short flows: strictly minimize end-to-end delivery latency
		// (base RTT + standing queue + queue drain) with strong penalty on bulk-congested legs!
		for off := 0; off < n; off++ {
			cand := s.legs[(start+off)%n]
			if cand.retiring.Load() || cand.stalled.Load() {
				continue
			}
			if skipUnconfirmed && isUnconfirmedZeroRTT(cand) {
				continue
			}
			rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
			if rttMs <= 0 {
				rttMs = 50.0
			}
			qDelayMs := legQueueDelayMs(cand)
			// Strongly avoid legs whose TX queue is loaded with bulk frames or near capacity
			qBytes := cand.txQueueBytes.Load()
			bulkLoadPenalty := float64(qBytes) / 65536.0 * 12.0
			if qCap := cand.bbr.LegQueueCapBytes(); qCap > 0 && qBytes >= qCap {
				bulkLoadPenalty += 60.0
			}
			if cand.txQueueLen.Load() >= maxLegTxQueue-8 {
				bulkLoadPenalty += 80.0
			}
			score := -(rttMs + qDelayMs*2.2 + bulkLoadPenalty)
			if score > bestScore {
				bestScore = score
				best = cand
			}
		}
		if best != nil {
			s.UniProxyInteractiveRouted.Add(1)
			return best
		}
		return primaryLeg
	}

	// Bulk flows: globally balance across legs by unqueued BDP headroom while reserving
	// 20% headroom on the lowest-RTT primary leg once it begins building load (>40% cap or >5ms queue)
	// whenever an alternate leg can absorb bulk spillover!
	primaryLoaded := false
	{
		pCap := primaryLeg.bbr.BulkInflightCapBytes()
		if pCap <= 0 {
			pCap = bbrv3InitCwnd
		}
		pUsed := primaryLeg.inflightBytes.Load() + primaryLeg.txQueueBytes.Load()
		primaryLoaded = pUsed > 0 && (pUsed > pCap*40/100 || legQueueDelayMs(primaryLeg) > 5.0)
	}
	for off := 0; off < n; off++ {
		cand := s.legs[(start+off)%n]
		if cand.retiring.Load() || cand.stalled.Load() {
			continue
		}
		if skipUnconfirmed && isUnconfirmedZeroRTT(cand) {
			continue
		}
		capBytes := cand.bbr.BulkInflightCapBytes()
		if capBytes <= 0 {
			capBytes = bbrv3InitCwnd
		}
		freeBytes := legFreeHeadroomBytes(cand)
		if cand == primaryLeg && altHasHeadroom && primaryLoaded {
			// Reserve interactive lane headroom on the lowest-RTT leg once load builds!
			reserve := int64(float64(capBytes) * uniProxyInteractiveReserveFrac)
			if freeBytes > reserve {
				freeBytes -= reserve
			} else {
				freeBytes = 0
			}
		}
		headroomFrac := float64(freeBytes) / float64(capBytes)
		rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
		if rttMs <= 0 {
			rttMs = 50.0
		}
		qBytes := cand.txQueueBytes.Load()
		inflight := cand.inflightBytes.Load()
		qDelayMs := legQueueDelayMs(cand)
		bbrPen := cand.bbr.congestionPenaltyMs(inflight)
		if qCap := cand.bbr.LegQueueCapBytes(); qCap > 0 && qBytes >= qCap {
			bbrPen += 60.0
		}
		if cand.txQueueLen.Load() >= maxLegTxQueue-8 {
			bbrPen += 120.0
		}
		ucb := float64(cand.cachedBanditMilli.Load()) / 1000.0

		// Higher headroomFrac and lower queueing/RTT wins; zero-headroom legs get penalized cleanly.
		score := headroomFrac*2.5 - (rttMs+qDelayMs+bbrPen)/100.0 + 0.25*ucb
		if freeBytes == 0 {
			score -= 1.5
		}
		if score > bestScore {
			bestScore = score
			best = cand
		}
	}
	if best != nil {
		s.UniProxyBulkStriped.Add(1)
		return best
	}
	return primaryLeg
}
