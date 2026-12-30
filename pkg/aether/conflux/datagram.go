package conflux

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// v7.5 (M-10 / Perf-F4): Unreliable Session-Level cmdDATAGRAM (0x0B)
//
// Carries UDP-over-Helix packets completely outside unacked/ARQ, stream credit,
// and per-stream reordering:
//   - Wire framing: existing 27B mux header with cmd=0x0B, streamID=flowID,
//     streamSeq=per-flow dedup seq, seq=0.
//   - Per-flow RX drop-oldest queue: 32 packets / 50ms AQM (eliminates both
//     8-second stale video queues and 86 MiB small-slab memory amplification).
//   - Outgoing TX AQM: txLegLoop drops stale cmdDATAGRAM frames >200ms old.
//   - Optional 2-leg small-packet duplication (dupSmall && len(payload) <= 300)
//     with receiver-side 64-entry per-flow dedup ring (cuts multipath HoL tail
//     loss probability from f to ~f^2 without delivering duplicates).
// =============================================================================

const (
	dgramFlowQueueCap  = 32                     // Max buffered RX packets per flow (drop-oldest)
	dgramRxAQMMaxAge   = 50 * time.Millisecond  // RX AQM stale drop age when queue builds up
	dgramTxAQMMaxAge   = 200 * time.Millisecond // TX AQM stale drop age in txLegLoop
	dgramDupSmallMax   = 300                    // Max payload size eligible for 2-leg duplication
	dgramDedupRingSize = 64                     // Receiver-side per-flow dedup ring capacity
	maxDatagramFlows   = 1024                   // DoS ceiling on concurrent registered DatagramFlows
	maxDatagramDedup   = 1024                   // DoS ceiling on tracked dedup flow rings
)

type dgramPacket struct {
	data      []byte
	pb        *pooledBuf
	slabBytes int64
	rxAtNs    int64
}

type dgramDedupSlot struct {
	key  uint64
	tsNs int64
}

type dgramDedupRing struct {
	slots      [dgramDedupRingSize]dgramDedupSlot
	nextIdx    int
	lastSeenNs int64
}

func (r *dgramDedupRing) checkAndAdd(key uint64, ttlNs int64, nowNs int64) (isDup bool) {
	r.lastSeenNs = nowNs
	for i := 0; i < dgramDedupRingSize; i++ {
		sl := r.slots[i]
		if sl.tsNs > 0 && sl.key == key && nowNs-sl.tsNs <= ttlNs {
			return true
		}
	}
	r.slots[r.nextIdx] = dgramDedupSlot{key: key, tsNs: nowNs}
	r.nextIdx = (r.nextIdx + 1) & (dgramDedupRingSize - 1)
	return false
}

func fnv64aBytes(b []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, c := range b {
		h ^= uint64(c)
		h *= prime64
	}
	return h
}

// DatagramFlow is a bounded, unreliable, non-blocking per-flow UDP datagram channel
// multiplexed over a Conflux Session via cmdDATAGRAM (0x0B).
type DatagramFlow struct {
	sess     *Session
	flowID   uint32
	dupSmall atomic.Bool

	mu        sync.Mutex
	queue     []dgramPacket
	closed    bool
	notifyCh  chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
}

// FlowID returns the Conflux datagram flow identifier.
func (df *DatagramFlow) FlowID() uint32 {
	if df == nil {
		return 0
	}
	return df.flowID
}

// Send transmits a single unreliable datagram payload on this flow.
// Bypasses ARQ, flow-control credit, and early-TLS shaping.
func (df *DatagramFlow) Send(p []byte) error {
	if df == nil || df.sess == nil {
		return io.ErrClosedPipe
	}
	df.mu.Lock()
	closed := df.closed
	df.mu.Unlock()
	if closed || df.sess.IsClosed() {
		return io.ErrClosedPipe
	}
	return df.sess.SendDatagram(df.flowID, p, df.dupSmall.Load())
}

// Recv waits for and returns the next incoming datagram payload for this flow.
// Respects ctx cancellation and returns io.EOF when the flow or session closes.
func (df *DatagramFlow) Recv(ctx context.Context) ([]byte, error) {
	if df == nil || df.sess == nil {
		return nil, io.EOF
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		nowNs := time.Now().UnixNano()
		df.mu.Lock()
		// AQM: if multiple packets queued, evict stale head packets older than 50ms.
		for len(df.queue) > 1 && nowNs-df.queue[0].rxAtNs > int64(dgramRxAQMMaxAge) {
			old := df.queue[0]
			df.queue[0] = dgramPacket{}
			df.queue = df.queue[1:]
			old.pb.release()
			df.sess.releaseRxSlab(old.slabBytes)
			df.sess.DatagramsDroppedAQM.Add(1)
		}
		if len(df.queue) > 0 {
			pkt := df.queue[0]
			df.queue[0] = dgramPacket{}
			df.queue = df.queue[1:]
			if len(df.queue) == 0 && cap(df.queue) > dgramFlowQueueCap*2 {
				df.queue = make([]dgramPacket, 0, dgramFlowQueueCap)
			}
			out := make([]byte, len(pkt.data))
			copy(out, pkt.data)
			pkt.pb.release()
			df.sess.releaseRxSlab(pkt.slabBytes)
			df.mu.Unlock()
			return out, nil
		}
		closed := df.closed
		df.mu.Unlock()
		if closed || df.sess.IsClosed() {
			return nil, io.EOF
		}

		select {
		case <-df.notifyCh:
		case <-df.closedCh:
			return nil, io.EOF
		case <-df.sess.closed:
			return nil, io.EOF
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (df *DatagramFlow) pushRx(data []byte, pb *pooledBuf, slabBytes int64, nowNs int64) {
	df.mu.Lock()
	if df.closed {
		df.mu.Unlock()
		pb.release()
		return
	}
	// 50ms RX AQM eviction on enqueue: drop stale head packets before inserting fresh packet.
	for len(df.queue) > 0 && nowNs-df.queue[0].rxAtNs > int64(dgramRxAQMMaxAge) {
		old := df.queue[0]
		df.queue[0] = dgramPacket{}
		df.queue = df.queue[1:]
		old.pb.release()
		df.sess.releaseRxSlab(old.slabBytes)
		df.sess.DatagramsDroppedAQM.Add(1)
	}
	// 32-packet drop-oldest ring ceiling.
	for len(df.queue) >= dgramFlowQueueCap {
		old := df.queue[0]
		df.queue[0] = dgramPacket{}
		df.queue = df.queue[1:]
		old.pb.release()
		df.sess.releaseRxSlab(old.slabBytes)
		df.sess.DatagramsDroppedAQM.Add(1)
	}
	if !df.sess.tryReserveRxSlab(slabBytes) {
		df.mu.Unlock()
		pb.release()
		df.sess.DatagramsDroppedAQM.Add(1)
		return
	}
	df.queue = append(df.queue, dgramPacket{
		data:      data,
		pb:        pb,
		slabBytes: slabBytes,
		rxAtNs:    nowNs,
	})
	df.mu.Unlock()

	select {
	case df.notifyCh <- struct{}{}:
	default:
	}
}

func (df *DatagramFlow) closeLocal() {
	df.closeOnce.Do(func() {
		df.mu.Lock()
		df.closed = true
		var freedSlab int64
		for i := range df.queue {
			df.queue[i].pb.release()
			freedSlab += df.queue[i].slabBytes
			df.queue[i] = dgramPacket{}
		}
		df.queue = nil
		df.mu.Unlock()
		if freedSlab > 0 && df.sess != nil {
			df.sess.releaseRxSlab(freedSlab)
		}
		close(df.closedCh)
	})
}

// Close unregisters the flow from its Session, releases all queued pooled buffers, and wakes any blocked Recv.
func (df *DatagramFlow) Close() error {
	if df == nil {
		return nil
	}
	if df.sess != nil {
		df.sess.removeDatagramFlow(df.flowID, df)
	}
	df.closeLocal()
	return nil
}

// AllocDatagramFlowID allocates a fresh non-zero session-unique datagram flowID
// (odd on client, even on server so peers never collide).
func (s *Session) AllocDatagramFlowID() uint32 {
	s.dgramMu.Lock()
	id := s.nextDgramFlowID
	if id == 0 {
		if s.isServer {
			id = 2
		} else {
			id = 1
		}
	}
	next := id + 2
	if next == 0 {
		if s.isServer {
			next = 2
		} else {
			next = 1
		}
	}
	s.nextDgramFlowID = next
	s.dgramMu.Unlock()
	return id
}

// OpenDatagramFlow registers a local *DatagramFlow for receiving and sending unreliable cmdDATAGRAM frames.
// If flowID == 0, a fresh flowID is allocated automatically.
func (s *Session) OpenDatagramFlow(flowID uint32, dupSmall bool) (*DatagramFlow, error) {
	if s.IsClosed() {
		return nil, io.ErrClosedPipe
	}
	if flowID == 0 {
		flowID = s.AllocDatagramFlowID()
	}
	s.dgramMu.Lock()
	if s.IsClosed() {
		s.dgramMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	if existing, ok := s.dgramFlows[flowID]; ok {
		existing.dupSmall.Store(dupSmall)
		s.dgramMu.Unlock()
		return existing, nil
	}
	if len(s.dgramFlows) >= maxDatagramFlows {
		s.dgramMu.Unlock()
		return nil, fmt.Errorf("conflux datagram flow limit (%d) reached", maxDatagramFlows)
	}
	df := &DatagramFlow{
		sess:     s,
		flowID:   flowID,
		queue:    make([]dgramPacket, 0, dgramFlowQueueCap),
		notifyCh: make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
	df.dupSmall.Store(dupSmall)
	s.dgramFlows[flowID] = df
	s.activeDgramFlowCount.Store(int32(len(s.dgramFlows)))
	s.dgramMu.Unlock()

	s.wakeAckLoop()
	s.wakeRTOLoop()
	return df, nil
}

func (s *Session) removeDatagramFlow(flowID uint32, expected *DatagramFlow) {
	s.dgramMu.Lock()
	if cur, ok := s.dgramFlows[flowID]; ok && (expected == nil || cur == expected) {
		delete(s.dgramFlows, flowID)
	}
	delete(s.dgramTxSeq, flowID)
	s.activeDgramFlowCount.Store(int32(len(s.dgramFlows)))
	s.dgramMu.Unlock()
}

func (s *Session) nextDatagramSeq(flowID uint32) uint32 {
	s.dgramMu.Lock()
	if s.IsClosed() || s.dgramTxSeq == nil {
		s.dgramMu.Unlock()
		return 0
	}
	if len(s.dgramTxSeq) >= maxDatagramFlows*2 {
		// Bound map for stateless SendDatagram callers without registered DatagramFlow.
		if _, exists := s.dgramTxSeq[flowID]; !exists {
			for k := range s.dgramTxSeq {
				if _, active := s.dgramFlows[k]; !active {
					delete(s.dgramTxSeq, k)
					if len(s.dgramTxSeq) < maxDatagramFlows {
						break
					}
				}
			}
		}
	}
	seq := s.dgramTxSeq[flowID] + 1
	if seq == 0 {
		seq = 1
	}
	s.dgramTxSeq[flowID] = seq
	s.dgramMu.Unlock()
	return seq
}

func (s *Session) pickDatagramLegs(wantDup bool) (leg1, leg2 *activeLeg) {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) == 0 {
		return nil, nil
	}
	var best1, best2 *activeLeg
	var score1, score2 int64 = 1 << 62, 1 << 62
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		sc := al.ewmaRTTUs.Load() + int64(al.txQueueLen.Load())*2500
		if sc < score1 {
			best2, score2 = best1, score1
			best1, score1 = al, sc
		} else if sc < score2 {
			best2, score2 = al, sc
		}
	}
	if best1 == nil {
		best1 = s.legs[0]
	}
	if !wantDup {
		return best1, nil
	}
	return best1, best2
}

// SendDatagram sends an unreliable session-level cmdDATAGRAM (0x0B) for flowID.
// Bypasses unacked/RTO, stream flow control, per-stream reorder, and early-TLS shaping.
// When dupSmall is true and len(payload) <= 300 with >=2 healthy legs, duplicates onto a second healthy leg.
func (s *Session) SendDatagram(flowID uint32, payload []byte, dupSmall bool) error {
	if s.IsClosed() {
		return io.ErrClosedPipe
	}
	if len(payload) > maxMuxPayload {
		return fmt.Errorf("conflux datagram payload %d exceeds max %d", len(payload), maxMuxPayload)
	}
	dseq := s.nextDatagramSeq(flowID)
	if dseq == 0 {
		return io.ErrClosedPipe
	}
	if fp := s.dgramFastPath.Load(); fp != nil && fp.fn != nil && fp.fn(flowID, dseq, payload) {
		s.DatagramsSent.Add(1)
		s.lastUserTrafficNs.Store(time.Now().UnixNano())
		return nil
	}

	wantDup := dupSmall && len(payload) <= dgramDupSmallMax
	leg1, leg2 := s.pickDatagramLegs(wantDup)
	if leg1 == nil {
		return nil // Unreliable drop while no physical leg is attached
	}

	nowNs := time.Now().UnixNano()
	pay, pb := allocPooledPayload(len(payload))
	if len(payload) > 0 {
		copy(pay, payload)
	}
	f := muxFrame{
		cmd:          cmdDATAGRAM,
		streamID:     flowID,
		streamSeq:    dseq,
		seq:          0, // Session-level unreliable frame: never enters unacked/rxSeen!
		payload:      pay,
		pb:           pb,
		earlyFlush:   false, // M-03: NEVER apply inner-TLS early shaping to UDP datagrams!
		enqueuedAtNs: nowNs,
	}

	// CF-02: Retain the duplicate reference BEFORE handing f to leg1 so leg1's txLegLoop
	// can never drop refs 1->0 and return *bp/pb to process-global sync.Pools before dupF.retain().
	var dupF muxFrame
	hasDupRef := false
	if leg2 != nil {
		dupF = f
		dupF.retain()
		hasDupRef = true
	}

	sentPrimary := leg1.tryEnqueueDatagram(f)
	if !sentPrimary {
		if hasDupRef {
			f.release()
			hasDupRef = false
			if leg2.tryEnqueueDatagram(dupF) {
				sentPrimary = true
				leg2 = nil
			} else {
				dupF.release()
				s.DatagramsDroppedAQM.Add(1)
				return nil
			}
		} else {
			f.release()
			s.DatagramsDroppedAQM.Add(1)
			return nil
		}
	}
	if hasDupRef {
		if leg2.tryEnqueueDatagram(dupF) {
			s.DatagramsDuplicated.Add(1)
		} else {
			dupF.release()
		}
	}

	s.DatagramsSent.Add(1)
	s.lastUserTrafficNs.Store(nowNs)
	s.recentBytes.Add(int64(len(payload)))
	return nil
}

func (s *Session) isDuplicateDatagram(flowID uint32, dseq uint32, payload []byte, nowNs int64) bool {
	var key uint64
	var ttlNs int64
	if dseq != 0 {
		key = uint64(dseq)
		ttlNs = int64(10 * time.Second)
	} else {
		key = (fnv64aBytes(payload) &^ (uint64(1) << 63)) | (uint64(1) << 63)
		ttlNs = int64(1 * time.Second)
	}

	s.dgramMu.Lock()
	if s.IsClosed() || s.dgramDedup == nil {
		s.dgramMu.Unlock()
		return true
	}
	ring, ok := s.dgramDedup[flowID]
	if !ok {
		if len(s.dgramDedup) >= maxDatagramDedup {
			var oldestID uint32
			var oldestTs int64 = 1 << 62
			for k, r := range s.dgramDedup {
				if r.lastSeenNs < oldestTs {
					oldestTs = r.lastSeenNs
					oldestID = k
				}
			}
			if oldestID != 0 || len(s.dgramDedup) >= maxDatagramDedup {
				delete(s.dgramDedup, oldestID)
			}
		}
		ring = &dgramDedupRing{}
		s.dgramDedup[flowID] = ring
	}
	dup := ring.checkAndAdd(key, ttlNs, nowNs)
	s.dgramMu.Unlock()
	return dup
}

func (s *Session) handleDatagramFrame(f muxFrame, nowNs int64) {
	if s.IsClosed() {
		f.release()
		return
	}
	if s.isDuplicateDatagram(f.streamID, f.streamSeq, f.payload, nowNs) {
		s.DatagramsDeduped.Add(1)
		f.release()
		return
	}

	s.DatagramsRecv.Add(1)
	s.recentBytes.Add(int64(len(f.payload)))
	s.lastUserTrafficNs.Store(nowNs)

	s.dgramMu.Lock()
	df := s.dgramFlows[f.streamID]
	s.dgramMu.Unlock()

	if df != nil {
		slab := frameSlabBytes(f)
		if slab < int64(len(f.payload)) {
			slab = int64(len(f.payload))
		}
		df.pushRx(f.payload, f.pb, slab, nowNs)
		return
	}

	if cb := s.cfg.OnDatagram; cb != nil {
		cp := make([]byte, len(f.payload))
		copy(cp, f.payload)
		flowID := f.streamID
		f.release()
		cb(s, flowID, cp)
		return
	}

	f.release()
}
