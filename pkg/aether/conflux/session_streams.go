package conflux

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
)

func (s *Session) OpenStream() (*Stream, error) {
	return s.OpenStreamWithTarget("")
}

// OpenStreamWithTarget opens a logical stream using 0-RTT SYN_CONNECT (and 3ms SYN+FirstData coalescing when enabled!).
func (s *Session) OpenStreamWithTarget(target string) (*Stream, error) {
	if s.IsClosed() {
		return nil, io.ErrClosedPipe
	}
	if len(target) > maxConnectTargetLen {
		return nil, fmt.Errorf("conflux connect target length %d exceeds max %d", len(target), maxConnectTargetLen)
	}
	s.stMu.Lock()
	if s.IsClosed() {
		s.stMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	id := s.nextStID
	s.nextStID += 2
	st := newStream(s, id, target, false)
	s.streams[id] = st
	s.activeStreamCount.Store(int32(len(s.streams)))
	s.stMu.Unlock()
	s.wakeAckLoop()
	s.wakeRTOLoop()

	if s.cfg.EnableSYNCoalesce && target != "" {
		st.txMu.Lock()
		st.synPending = true
		st.synTarget = target
		st.synTimer = time.AfterFunc(3*time.Millisecond, st.flushPendingSYN)
		st.txMu.Unlock()
	} else {
		st.txMu.Lock()
		sseq := st.txNextSeq
		st.txNextSeq++
		st.txMu.Unlock()
		var meta []byte
		if target != "" {
			meta = []byte(target)
		}
		if err := s.enqueueReliable(cmdSYN, id, sseq, meta, nil, st); err != nil {
			s.removeStream(id)
			st.closeLocal()
			return nil, err
		}
	}
	if s.cfg.EnableMaybenot {
		s.stepMaybenot(MaybenotEventStreamOpen, len(target))
	}
	return st, nil
}

func (s *Session) stepMaybenot(ev MaybenotEvent, payloadBytes int) {
	if !s.cfg.EnableMaybenot || s.maybenot == nil || s.coverReqCh == nil {
		return
	}
	sizes, n, delayUs := s.maybenot.OnEvent(ev, payloadBytes)
	for i := 0; i < n; i++ {
		d := delayUs
		if i > 0 {
			d = delayUs/2 + uint32(i*1500)
		}
		select {
		case s.coverReqCh <- coverReq{size: sizes[i], delayUs: d}:
		default:
			return
		}
	}
}

func (s *Session) maybenotLoop() {
	var timer *time.Timer
	for {
		select {
		case <-s.closed:
			if timer != nil {
				timer.Stop()
			}
			return
		case req := <-s.coverReqCh:
			if req.delayUs > 0 {
				d := time.Duration(req.delayUs) * time.Microsecond
				if timer == nil {
					timer = time.NewTimer(d)
				} else {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(d)
				}
				select {
				case <-s.closed:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			s.legMu.Lock()
			var target *activeLeg
			if len(s.legs) > 0 {
				s.rrCursor++
				for i := 0; i < len(s.legs); i++ {
					cand := s.legs[(s.rrCursor+uint64(i))%uint64(len(s.legs))]
					if !cand.retiring.Load() && !cand.stalled.Load() {
						target = cand
						break
					}
				}
			}
			s.legMu.Unlock()
			if target == nil {
				continue
			}
			if err := target.hs.SendCoverCell(req.size); err == nil {
				s.CoverCellsSent.Add(1)
			}
		}
	}
}

func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.EOF
	}
}

func (s *Session) isLocalStreamID(id uint32) bool {
	if id == 0 {
		return false
	}
	return (id%2 == 0) == s.isServer
}

// recordClosedStreamLocked adds id to the bounded tombstone cache (cap + TTL) so late frames
// arriving after Stream.Close() are immediately released and dropped (MEM-P0-1).
// Caller MUST hold s.stMu.
func (s *Session) recordClosedStreamLocked(id uint32, nowUnix int64) {
	// Locally-initiated stream IDs missing from s.streams are already rejected unconditionally
	// by isLocalStreamID(), so tombstones only need to track peer-initiated stream IDs.
	if id == 0 || s.isLocalStreamID(id) || s.IsClosed() {
		return
	}
	if s.closedStreams == nil {
		s.closedStreams = make(map[uint32]int64, 64)
	}
	// Compact head lazily
	if s.closedRingHead > 1024 && s.closedRingHead*2 >= len(s.closedRing) {
		rem := copy(s.closedRing, s.closedRing[s.closedRingHead:])
		s.closedRing = s.closedRing[:rem]
		s.closedRingHead = 0
	}
	// Evict expired or over-cap tombstones from ring head.
	// CF-15: Only advance closedPeerFloor across contiguous closed peer IDs so out-of-order
	// eviction of a higher stream ID never permanently rejects an open or delayed lower peer ID.
	firstPeer := uint32(2)
	if s.isServer {
		firstPeer = 1
	}
	for s.closedRingHead < len(s.closedRing) {
		ent := s.closedRing[s.closedRingHead]
		overCap := len(s.closedStreams) >= maxClosedStreamTombstones
		expired := nowUnix-ent.closedUnix >= closedStreamTTLSec
		if !overCap && !expired {
			break
		}
		s.closedRingHead++
		if ts, ok := s.closedStreams[ent.id]; ok && ts == ent.closedUnix {
			delete(s.closedStreams, ent.id)
			if !s.isLocalStreamID(ent.id) {
				nextExpected := s.closedPeerFloor + 2
				if s.closedPeerFloor == 0 {
					nextExpected = firstPeer
				}
				if ent.id == nextExpected {
					s.closedPeerFloor = ent.id
					for steps := 0; steps < 64; steps++ {
						cand := s.closedPeerFloor + 2
						if cand < s.closedPeerFloor {
							break
						}
						if _, active := s.streams[cand]; active {
							break
						}
						if _, closed := s.closedStreams[cand]; !closed {
							break
						}
						delete(s.closedStreams, cand)
						s.closedPeerFloor = cand
					}
				} else if ent.id > nextExpected {
					for steps := 0; steps < 64 && nextExpected <= ent.id; steps++ {
						if _, active := s.streams[nextExpected]; active {
							break
						}
						if nextExpected == ent.id {
							s.closedPeerFloor = ent.id
							break
						}
						if _, closed := s.closedStreams[nextExpected]; !closed {
							break
						}
						delete(s.closedStreams, nextExpected)
						s.closedPeerFloor = nextExpected
						nxt := nextExpected + 2
						if nxt < nextExpected {
							break
						}
						nextExpected = nxt
					}
				}
			}
		}
	}
	if s.closedRingHead >= len(s.closedRing) {
		s.closedRing = s.closedRing[:0]
		s.closedRingHead = 0
	}
	s.closedStreams[id] = nowUnix
	s.closedRing = append(s.closedRing, closedStreamEntry{id: id, closedUnix: nowUnix})
}

// isStreamClosedLocked reports whether id has already been closed (caller MUST hold s.stMu).
func (s *Session) isStreamClosedLocked(id uint32) bool {
	if id == 0 {
		return true
	}
	if s.closedStreams != nil {
		if _, closed := s.closedStreams[id]; closed {
			return true
		}
	}
	if !s.isLocalStreamID(id) && id <= s.closedPeerFloor {
		return true
	}
	return false
}

func (s *Session) removeStream(id uint32) {
	nowUnix := time.Now().Unix()
	s.stMu.Lock()
	delete(s.streams, id)
	s.activeStreamCount.Store(int32(len(s.streams)))
	s.recordClosedStreamLocked(id, nowUnix)
	s.stMu.Unlock()
}

func (s *Session) lastContiguousRx() uint64 {
	return s.rxNextAtomic.Load()
}

func isP0PriorityFrame(f muxFrame) bool {
	return f.cmd == cmdSYN || f.cmd == cmdSYNData || f.earlyFlush || (f.cmd == cmdDATA && (f.streamSeq <= 3 || len(f.payload) <= 320))
}

func (s *Session) pushReliableLocked(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf) uint64 {
	return s.pushReliableLockedOpt(cmd, streamID, streamSeq, payload, pb, false, 0)
}

func (s *Session) pushReliableLockedOpt(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf, earlyFlush bool, decoyPadSize uint16) uint64 {
	seq := s.nextSeq
	f := muxFrame{
		cmd:          cmd,
		streamID:     streamID,
		streamSeq:    streamSeq,
		seq:          seq,
		payload:      payload,
		pb:           pb,
		earlyFlush:   earlyFlush,
		decoyPadSize: decoyPadSize,
	}
	s.nextSeq++
	// unacked owns 1 ref (without decoyPadSize so RTO replays never duplicate decoys);
	// pending queue retains a 2nd ref released after txLegLoop writes the frame!
	unackedFrame := f
	unackedFrame.decoyPadSize = 0
	s.unacked.push(unackedEntry{frame: unackedFrame})
	newUnacked := int32(s.unacked.len())
	s.unackedLen.Store(newUnacked)
	f.retain()
	if s.cfg.EnableSTORM && isP0PriorityFrame(f) {
		s.pendingP0.push(f)
	} else {
		s.pendingOut.push(f)
	}
	if cmd == cmdDATA || cmd == cmdSYNData || cmd == cmdSYN || cmd == cmdFIN {
		s.lastUserTrafficNs.Store(time.Now().UnixNano())
	}
	s.recentBytes.Add(int64(len(payload)))
	s.txCond.Broadcast()
	if newUnacked == 1 {
		s.wakeRTOLoop()
	}
	return seq
}

func (s *Session) waitReliableSlotLocked(st *Stream) error {
	for s.unacked.len() >= maxUnackedFrames && !s.IsClosed() {
		if st != nil {
			if st.txClosedAtomic.Load() {
				return io.ErrClosedPipe
			}
			if st.isWriteDeadlineExpired() {
				return os.ErrDeadlineExceeded
			}
		}
		s.txCond.Wait()
	}
	if s.IsClosed() {
		return io.ErrClosedPipe
	}
	if st != nil {
		if st.txClosedAtomic.Load() {
			return io.ErrClosedPipe
		}
		if st.isWriteDeadlineExpired() {
			return os.ErrDeadlineExceeded
		}
	}
	return nil
}

// enqueueReliableForStream atomically checks unacked capacity & WriteDeadline, allocates st.txNextSeq
// under strict lock order (s.txMu -> st.txMu), and pushes the frame so an expired deadline NEVER
// leaves a permanent txNextSeq gap (CODE-P1-02!).
func (s *Session) enqueueReliableForStream(st *Stream, cmd byte, payload []byte, pb *pooledBuf) error {
	return s.enqueueReliableForStreamOpt(st, cmd, payload, pb, false, 0)
}

func (s *Session) enqueueReliableForStreamOpt(st *Stream, cmd byte, payload []byte, pb *pooledBuf, earlyFlush bool, decoyPadSize uint16) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		pb.release()
		return err
	}
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		pb.release()
		return io.ErrClosedPipe
	}
	// P1-1c (quic-go@ce43eb1): Coalesce plain unsent partial cmdDATA frames buffered at the tail
	// of pendingOut for the same stream while keeping st.txNextSeq & s.nextSeq contiguous.
	if cmd == cmdDATA && !earlyFlush && decoyPadSize == 0 && len(payload) > 0 && st.txNextSeq > 1 {
		if tail := s.pendingOut.tailPtr(); tail != nil &&
			tail.cmd == cmdDATA &&
			!tail.earlyFlush &&
			tail.decoyPadSize == 0 &&
			tail.avoidLegID == 0 &&
			tail.streamID == st.id &&
			tail.streamSeq == st.txNextSeq-1 &&
			tail.seq != 0 &&
			len(tail.payload) > 0 &&
			len(tail.payload)+len(payload) <= maxMuxPayload {
			if e := s.unacked.bySeq(tail.seq); e != nil &&
				e.legID == 0 &&
				e.sentAtNs == 0 &&
				e.firstSentNs == 0 &&
				e.retransmits == 0 &&
				!e.sacked &&
				!e.requeued &&
				e.frame.pb == tail.pb &&
				len(e.frame.payload) == len(tail.payload) {
				oldLen := len(tail.payload)
				mergedLen := oldLen + len(payload)
				var relPB1, relPB2, relPB3 *pooledBuf
				if tail.pb != nil && tail.pb.bp != nil && tail.pb.refs.Load() == 2 &&
					muxHdrSize+mergedLen <= len(*tail.pb.bp) &&
					&tail.payload[0] == &(*tail.pb.bp)[muxHdrSize] {
					// Fast in-place extension inside existing pooled slab tier (0 alloc, 0 prefix copy).
					mergedPay := (*tail.pb.bp)[muxHdrSize : muxHdrSize+mergedLen]
					copy(mergedPay[oldLen:], payload)
					tail.payload = mergedPay
					e.frame.payload = mergedPay
					relPB1 = pb
				} else {
					mergedPay, mergedPB := allocPooledPayload(mergedLen)
					copy(mergedPay, tail.payload)
					copy(mergedPay[oldLen:], payload)
					mergedPB.retain() // 2 refs: unacked + pendingOut
					relPB1 = tail.pb
					relPB2 = e.frame.pb
					relPB3 = pb
					tail.payload = mergedPay
					tail.pb = mergedPB
					e.frame.payload = mergedPay
					e.frame.pb = mergedPB
				}
				st.txMu.Unlock()
				s.lastUserTrafficNs.Store(time.Now().UnixNano())
				s.recentBytes.Add(int64(len(payload)))
				s.txMu.Unlock()
				relPB1.release()
				relPB2.release()
				relPB3.release()
				return nil
			}
		}
	}
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	st.txMu.Unlock()

	s.pushReliableLockedOpt(cmd, st.id, sseq, payload, pb, earlyFlush, decoyPadSize)
	s.txMu.Unlock()
	return nil
}

// enqueueStreamSYNData atomically coalesces cmdSYN + first payload under (s.txMu -> st.txMu)
// so WriteDeadline expiration NEVER clears synPending or leaves a txNextSeq gap (CODE-P1-02!).
func (s *Session) enqueueStreamSYNData(st *Stream, data []byte) (sent int, usedSYN bool, err error) {
	return s.enqueueStreamSYNDataOpt(st, data, false, 0)
}

func (s *Session) enqueueStreamSYNDataOpt(st *Stream, data []byte, earlyFlush bool, decoyPadSize uint16) (sent int, usedSYN bool, err error) {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		return 0, false, err
	}
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return 0, false, io.ErrClosedPipe
	}
	if !st.synPending {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return 0, false, nil
	}
	tb := []byte(st.synTarget)
	if len(tb) > maxMuxPayload-2 {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return 0, false, fmt.Errorf("conflux syn target length %d exceeds max %d", len(tb), maxMuxPayload-2)
	}
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	n := len(data)
	maxData := maxMuxPayload - 2 - len(tb)
	if n > maxData {
		n = maxData
	}
	if n < 0 {
		n = 0
	}
	pay, pb := allocPooledPayload(2 + len(tb) + n)
	binary.BigEndian.PutUint16(pay[:2], uint16(len(tb)))
	copy(pay[2:2+len(tb)], tb)
	copy(pay[2+len(tb):], data[:n])
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	st.txMu.Unlock()

	seq := s.pushReliableLockedOpt(cmdSYNData, st.id, sseq, pay, pb, earlyFlush, decoyPadSize)
	st.synSessionSeq.Store(seq)
	s.txMu.Unlock()
	return n, true, nil
}

// enqueueStreamPendingSYN flushes a timed-out synPending under (s.txMu -> st.txMu) so cmdSYN (sseq=1)
// is strictly ordered before any concurrent cmdDATA (sseq=2).
func (s *Session) enqueueStreamPendingSYN(st *Stream) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(nil); err != nil {
		s.txMu.Unlock()
		return err
	}
	st.txMu.Lock()
	if !st.synPending || st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return nil
	}
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	target := st.synTarget
	st.txMu.Unlock()

	var meta []byte
	if target != "" {
		meta = []byte(target)
	}
	seq := s.pushReliableLocked(cmdSYN, st.id, sseq, meta, nil)
	st.synSessionSeq.Store(seq)
	s.txMu.Unlock()
	return nil
}

func (s *Session) enqueueReliable(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf, st *Stream) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		pb.release()
		return err
	}
	seq := s.pushReliableLocked(cmd, streamID, streamSeq, payload, pb)
	if st != nil && (cmd == cmdSYN || cmd == cmdSYNData) {
		st.synSessionSeq.Store(seq)
	}
	s.txMu.Unlock()
	return nil
}

// enqueueReliableBounded attempts to enqueue a reliable frame waiting at most timeout when the
// unacked ring is full, returning os.ErrDeadlineExceeded instead of blocking forever (CF-05).
func (s *Session) enqueueReliableBounded(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf, timeout time.Duration) error {
	s.txMu.Lock()
	if s.unacked.len() >= maxUnackedFrames && !s.IsClosed() {
		if timeout <= 0 {
			s.txMu.Unlock()
			pb.release()
			return os.ErrDeadlineExceeded
		}
		var expired atomic.Bool
		timer := time.AfterFunc(timeout, func() {
			expired.Store(true)
			s.txMu.Lock()
			s.txCond.Broadcast()
			s.txMu.Unlock()
		})
		for s.unacked.len() >= maxUnackedFrames && !s.IsClosed() && !expired.Load() {
			s.txCond.Wait()
		}
		timer.Stop()
		if expired.Load() && s.unacked.len() >= maxUnackedFrames && !s.IsClosed() {
			s.txMu.Unlock()
			pb.release()
			return os.ErrDeadlineExceeded
		}
	}
	if s.IsClosed() {
		s.txMu.Unlock()
		pb.release()
		return io.ErrClosedPipe
	}
	s.pushReliableLocked(cmd, streamID, streamSeq, payload, pb)
	s.txMu.Unlock()
	return nil
}

type legAckDelta struct {
	legID       uint64
	count       int32
	bytes       int64
	sampleRTTUs int64
}

// processAck pops acknowledged entries from circular unackedRing (O(1), 0 backing-array shift!)
// and feeds per-leg ACK & BBRv3 delivery stats without holding txMu across legMu!
func (s *Session) processAck(ackSeq uint64) {
	if ackSeq == 0 || ackSeq <= s.lastPeerAck.Load() {
		return
	}
	nowNs := time.Now().UnixNano()
	var deltas [maxServerLegs]legAckDelta
	var extraDeltas []legAckDelta
	nDeltas := 0
	dropped := 0

	s.txMu.Lock()
	// CF-01: Clamp peer ackSeq strictly to the highest locally assigned/unacked sequence
	// so a peer can never poison s.lastPeerAck with math.MaxUint64 or future sequence numbers.
	var maxSeq uint64
	if s.nextSeq > 1 {
		maxSeq = s.nextSeq - 1
	}
	if s.unacked.len() > 0 {
		if last := s.unacked.at(s.unacked.len() - 1); last != nil && last.frame.seq > maxSeq {
			maxSeq = last.frame.seq
		}
	}
	if maxSeq == 0 {
		s.txMu.Unlock()
		return
	}
	if ackSeq > maxSeq {
		ackSeq = maxSeq
	}
	if ackSeq <= s.lastPeerAck.Load() {
		s.txMu.Unlock()
		return
	}
	for s.unacked.len() > 0 {
		front := s.unacked.front()
		if front.frame.seq > ackSeq {
			break
		}
		e, _ := s.unacked.popFront()
		wireBytes := int64(muxHdrSize + len(e.frame.payload))
		e.frame.release()
		dropped++

		if e.legID != 0 {
			var rttUs int64
			if e.retransmits == 0 && e.firstSentNs > 0 && nowNs >= e.firstSentNs {
				rttUs = (nowNs - e.firstSentNs) / 1000
				if rttUs < 500 {
					rttUs = 500
				}
			}
			found := false
			for i := 0; i < nDeltas; i++ {
				if deltas[i].legID == e.legID {
					deltas[i].count++
					deltas[i].bytes += wireBytes
					if rttUs > 0 && (deltas[i].sampleRTTUs == 0 || rttUs < deltas[i].sampleRTTUs) {
						deltas[i].sampleRTTUs = rttUs
					}
					found = true
					break
				}
			}
			if !found {
				for i := range extraDeltas {
					if extraDeltas[i].legID == e.legID {
						extraDeltas[i].count++
						extraDeltas[i].bytes += wireBytes
						if rttUs > 0 && (extraDeltas[i].sampleRTTUs == 0 || rttUs < extraDeltas[i].sampleRTTUs) {
							extraDeltas[i].sampleRTTUs = rttUs
						}
						found = true
						break
					}
				}
			}
			if !found {
				if nDeltas < len(deltas) {
					deltas[nDeltas] = legAckDelta{legID: e.legID, count: 1, bytes: wireBytes, sampleRTTUs: rttUs}
					nDeltas++
				} else {
					extraDeltas = append(extraDeltas, legAckDelta{legID: e.legID, count: 1, bytes: wireBytes, sampleRTTUs: rttUs})
				}
			}
		}
	}
	if dropped > 0 {
		s.unackedLen.Store(int32(s.unacked.len()))
		for {
			old := s.lastPeerAck.Load()
			if ackSeq <= old || s.lastPeerAck.CompareAndSwap(old, ackSeq) {
				break
			}
		}
		s.txCond.Broadcast()
	}
	s.txMu.Unlock()

	if nDeltas > 0 || len(extraDeltas) > 0 {
		var banditLegs [maxServerLegs]*activeLeg
		nBandit := 0
		applyDelta := func(d legAckDelta) {
			for _, al := range s.legs {
				if al.id == d.legID {
					al.onFramesAcked(d.count, d.bytes, d.sampleRTTUs, nowNs)
					if !s.wanBulkGate.Load() && al.bbr.MinRTTMeasured() && al.bbr.MinRTTUs() >= 15_000 {
						s.wanBulkGate.Store(true)
					}
					if d.sampleRTTUs > 0 && nowNs-al.lastBanditUpdateNs.Load() >= 2_000_000_000 {
						al.lastBanditUpdateNs.Store(nowNs)
						if nBandit < len(banditLegs) {
							banditLegs[nBandit] = al
							nBandit++
						}
					}
					break
				}
			}
		}
		s.legMu.Lock()
		for i := 0; i < nDeltas; i++ {
			applyDelta(deltas[i])
		}
		for i := range extraDeltas {
			applyDelta(extraDeltas[i])
		}
		s.legMu.Unlock()
		// Update LinUCB bandit passively from active data/ACK RTT samples (DPI-P0-1: zero idle PINGs needed!).
		for i := 0; i < nBandit; i++ {
			al := banditLegs[i]
			rttMs := float64(al.ewmaRTTUs.Load()) / 1000.0
			jitMs := float64(al.ewmaJitterUs.Load()) / 1000.0
			reward := 1.0/(1.0+rttMs/150.0+jitMs/100.0) - 0.1*float64(al.txQueueLen.Load())/float64(maxLegTxQueue)
			ctxVec := legContext(al)
			s.bandit.Update(al.id, ctxVec, reward)
			al.cachedBanditMilli.Store(int64(s.bandit.Score(al.id, ctxVec) * 1000.0))
		}
		// M-05: Wake txPumpLoop if it was waiting for BBRv3 bulk inflight capacity to free up!
		if s.bulkWaiting.Load() {
			s.txMu.Lock()
			s.txCond.Broadcast()
			s.txMu.Unlock()
		}
	}
}

func (s *Session) requeueUnackedLocked() {
	replayed := int64(s.unacked.len())
	if replayed == 0 {
		return
	}
	s.pendingP0.clearRelease()
	s.pendingOut.clearRelease()
	for i := 0; i < s.unacked.len(); i++ {
		e := s.unacked.at(i)
		e.requeued = true
		f := e.frame
		f.avoidLegID = 0
		f.retain()
		if s.cfg.EnableSTORM && isP0PriorityFrame(f) {
			s.pendingP0.push(f)
		} else {
			s.pendingOut.push(f)
		}
	}
	s.requeueGen.Add(1)
	s.txCond.Broadcast()
	s.FramesReplayed.Add(replayed)
}

// clearUnackedLegIDLocked clears stale legID references on unacked entries after a leg is removed (CF-15).
// Caller MUST hold s.txMu.
func (s *Session) clearUnackedLegIDLocked(legID uint64) {
	if legID == 0 {
		return
	}
	for i := 0; i < s.unacked.len(); i++ {
		e := s.unacked.at(i)
		if e.legID == legID {
			e.legID = 0
		}
	}
}
