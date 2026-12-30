package conflux

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// PER-STREAM ORDERED LOGICAL STREAM (Flow Control + Real Deadlines + Zero-HoL!)
// =============================================================================

type rxChunk struct {
	data      []byte
	pb        *pooledBuf
	slabBytes int64 // M-07: exact backing slab cap(pb.buf) charged against maxSessionRxBytes
}

type Stream struct {
	sess          *Session
	id            uint32
	ConnectTarget string // Immutable once accepted=true (AUD-14 zero-race guarantee)

	txMu          sync.Mutex
	txNextSeq     uint32 // starts at 1
	txSeqHint     atomic.Uint32
	synPending    bool // true during 3ms coalescing window waiting for first Write(ClientHello)!
	synTarget     string
	synTimer      *time.Timer
	txClosed      bool
	synSessionSeq atomic.Uint64 // M-07 multipath order guard: session seq of cmdSYN/cmdSYNData
	synLegID      atomic.Uint64 // M-07 multipath order guard: leg carrying unacked cmdSYN/cmdSYNData

	// Item 3: Per-stream early-stream adaptive shaping state (first ~4 KiB or 5 data writes,
	// active on both client and server sides; lock-free atomics for -race safety).
	earlyDataWrites atomic.Uint32
	earlyDataBytes  atomic.Uint64
	earlyDecoysSent atomic.Uint32

	// AUD-05 & AUD-07: Per-stream TX flow control credit & real WriteDeadline!
	txWinMu             sync.Mutex
	txWinCond           *sync.Cond
	txSentBytes         uint64
	txPeerMaxOffset     uint64
	txPeerWinSeen       bool
	txWinClosed         bool
	writeDeadline       time.Time
	writeDeadlineNs     atomic.Int64 // Lock-free mirror of writeDeadline.UnixNano() (0 when cleared)
	writeDeadlineTimer  *time.Timer
	writeTimedOut       bool
	writeTimedOutAtomic atomic.Bool
	txClosedAtomic      atomic.Bool
	txWinBlocked        atomic.Int32 // CODE-P0-3: non-zero when writer is blocked waiting for stream credit (drives ZWP)

	// AUD-05 & AUD-07: Bounded RX chunks, credit tracking, auto-tuning & real ReadDeadline!
	rxMu              sync.Mutex
	rxNext            uint32 // next contiguous per-stream seq expected (starts at 1!)
	rxBufMap          map[uint32]muxFrame
	rxChunks          []rxChunk // O2 zero-copy chunk queue
	rxChunkHead       int
	rxChunkOff        int
	rxCond            *sync.Cond
	rxClosed          bool
	rxEOFSeen         bool // true on clean peer cmdFIN
	rxReset           bool // true on cmdRST or abrupt local/Session teardown (MEM-P1-3)
	accepted          bool
	rxWindow          uint32
	rxMaxWindow       uint32 // M-04: dynamic auto-tuning upper bound (16 MiB desktop / 8 MiB LowMemoryMode)
	rxWinEpochStartNs int64  // M-04: start timestamp of current consumption window epoch
	rxWinEpochBytes   uint64 // M-04: bytes consumed since rxWinEpochStartNs
	rxBufferedBytes   int64
	rxSlabBytes       int64 // M-07: actual backing slab bytes held in rxChunks + rxBufMap
	rxConsumed        uint64
	rxLastAdvertised  uint64
	rxWinDirty        bool  // CODE-P0-3: true when threshold-triggered sendStreamWindowUpdate failed to enqueue
	rxWinSyncRetries  int32 // CODE-P0-3: bounded follow-up re-advertisements after threshold window update
	rxWinNextSyncNs   int64
	readDeadline      time.Time
	readDeadlineTimer *time.Timer
	readTimedOut      bool

	closeOnce sync.Once
}

func newStream(sess *Session, id uint32, target string, fromRemote bool) *Stream {
	initPeerWin := uint64(sess.peerStreamInitWin.Load())
	if initPeerWin < minReceiveWindow {
		initPeerWin = uint64(sess.cfg.StreamReceiveWindow)
	}
	rxWin := uint32(sess.cfg.StreamReceiveWindow)
	maxWin := sess.maxAutoTuneStreamWin
	if maxWin < rxWin {
		maxWin = rxWin
	}
	st := &Stream{
		sess:            sess,
		id:              id,
		ConnectTarget:   target,
		accepted:        !fromRemote, // CF-07: locally-initiated streams are already owned locally, never eligible for acceptCh
		txNextSeq:       1,
		txPeerMaxOffset: initPeerWin,
		rxNext:          1,
		rxBufMap:        make(map[uint32]muxFrame),
		rxChunks:        make([]rxChunk, 0, 16),
		rxWindow:        rxWin,
		rxMaxWindow:     maxWin,
	}
	st.rxCond = sync.NewCond(&st.rxMu)
	st.txWinCond = sync.NewCond(&st.txWinMu)
	return st
}

// ZeroRTTTarget exposes the embedded 0-RTT CONNECT destination on server-accepted streams.
func (st *Stream) ZeroRTTTarget() string { return st.ConnectTarget }

// SessionID returns the hex-encoded Conflux session ID owning this stream,
// enabling per-session isolation in downstream UDP/TCP quota trackers (CO-04).
func (st *Stream) SessionID() string {
	if st == nil || st.sess == nil {
		return ""
	}
	return st.sess.IDHex
}

// SessionIDBytes returns the raw 16-byte Conflux session ID owning this stream.
func (st *Stream) SessionIDBytes() [16]byte {
	if st == nil || st.sess == nil {
		return [16]byte{}
	}
	return st.sess.ID
}

// UserID returns the authenticated per-user ID of the owning Conflux session, if any.
func (st *Stream) UserID() ([8]byte, bool) {
	if st == nil || st.sess == nil {
		return [8]byte{}, false
	}
	return st.sess.UserID()
}

// RxBufferedBytes returns the exact payload bytes currently buffered in this stream's RX queues.
func (st *Stream) RxBufferedBytes() int64 {
	st.rxMu.Lock()
	n := st.rxBufferedBytes
	st.rxMu.Unlock()
	return n
}

// RxWindow returns the stream's current (auto-tuned) receive window in bytes.
func (st *Stream) RxWindow() uint32 {
	st.rxMu.Lock()
	w := st.rxWindow
	st.rxMu.Unlock()
	return w
}

func frameDataLen(f muxFrame) int64 {
	switch f.cmd {
	case cmdDATA:
		return int64(len(f.payload))
	case cmdSYNData:
		if len(f.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
			if 2+tlen < len(f.payload) {
				return int64(len(f.payload) - 2 - tlen)
			}
		}
	}
	return 0
}

func (st *Stream) rxHardCapBytes() int64 {
	// Safety cap against misbehaving peers that ignore cmdWindowUpdate.
	c := int64(st.rxWindow) + 4*maxMuxPayload
	if c < int64(st.rxWindow)*2 {
		c = int64(st.rxWindow) * 2
	}
	return c
}

// releaseCountedSlabLocked releases the backing slab reserved for an out-of-order non-data frame
// when it is drained and dropped from rxBufMap (CF-12). Caller MUST hold st.rxMu.
func (st *Stream) releaseCountedSlabLocked(nf muxFrame) {
	slab := frameSlabBytes(nf)
	if slab <= 0 {
		return
	}
	st.rxSlabBytes -= slab
	if st.rxSlabBytes < 0 {
		st.rxSlabBytes = 0
	}
	st.sess.releaseRxSlab(slab)
}

func (st *Stream) appendRxFrameLocked(nf muxFrame, alreadyCounted bool) (woke bool, exceededCap bool) {
	switch nf.cmd {
	case cmdSYN:
		if alreadyCounted {
			st.releaseCountedSlabLocked(nf)
		}
		nf.release()
		return false, false
	case cmdSYNData:
		dl := frameDataLen(nf)
		slab := frameSlabBytes(nf)
		if slab < dl {
			slab = dl
		}
		if len(nf.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(nf.payload[:2]))
			if 2+tlen < len(nf.payload) && !st.rxClosed {
				data := nf.payload[2+tlen:]
				if !alreadyCounted {
					// M-07: Enforce hard session-level backing slab cap BEFORE admitting into rxChunks!
					if !st.sess.tryReserveRxSlab(slab) {
						nf.release()
						return false, true
					}
					if st.rxBufferedBytes+int64(len(data)) > st.rxHardCapBytes() {
						st.sess.releaseRxSlab(slab)
						nf.release()
						return false, false
					}
					st.rxBufferedBytes += int64(len(data))
					st.rxSlabBytes += slab
					st.sess.rxBufferedBytes.Add(int64(len(data)))
				}
				st.rxChunks = append(st.rxChunks, rxChunk{data: data, pb: nf.pb, slabBytes: slab})
				return true, false
			}
		}
		if alreadyCounted {
			st.rxBufferedBytes -= dl
			if st.rxBufferedBytes < 0 {
				st.rxBufferedBytes = 0
			}
			st.rxSlabBytes -= slab
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			st.sess.rxBufferedBytes.Add(-dl)
			st.sess.releaseRxSlab(slab)
		}
		nf.release()
		return false, false
	case cmdDATA:
		dl := int64(len(nf.payload))
		slab := frameSlabBytes(nf)
		if slab < dl {
			slab = dl
		}
		if !st.rxClosed && dl > 0 {
			if !alreadyCounted {
				// M-07: Enforce hard session-level backing slab cap BEFORE admitting into rxChunks!
				if !st.sess.tryReserveRxSlab(slab) {
					nf.release()
					return false, true
				}
				if st.rxBufferedBytes+dl > st.rxHardCapBytes() {
					st.sess.releaseRxSlab(slab)
					nf.release()
					return false, false
				}
				st.rxBufferedBytes += dl
				st.rxSlabBytes += slab
				st.sess.rxBufferedBytes.Add(dl)
			}
			st.rxChunks = append(st.rxChunks, rxChunk{data: nf.payload, pb: nf.pb, slabBytes: slab})
			return true, false
		}
		if alreadyCounted {
			st.rxBufferedBytes -= dl
			if st.rxBufferedBytes < 0 {
				st.rxBufferedBytes = 0
			}
			st.rxSlabBytes -= slab
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			st.sess.rxBufferedBytes.Add(-dl)
			st.sess.releaseRxSlab(slab)
		}
		nf.release()
		return false, false
	case cmdFIN:
		if alreadyCounted {
			st.releaseCountedSlabLocked(nf)
		}
		nf.release()
		st.rxClosed = true
		st.rxEOFSeen = true
		return true, false
	case cmdRST:
		if alreadyCounted {
			st.releaseCountedSlabLocked(nf)
		}
		nf.release()
		st.rxClosed = true
		if !st.rxEOFSeen {
			st.rxReset = true
		}
		return true, false
	default:
		if alreadyCounted {
			st.releaseCountedSlabLocked(nf)
		}
		nf.release()
		return false, false
	}
}

// deliverOrdered inserts a per-stream frame with a zero-map in-order fast path (99.9% of TCP frames!).
func (st *Stream) deliverOrdered(f muxFrame) {
	st.rxMu.Lock()
	// AUD-13 fix #3: NEVER insert into rxChunks or rxBufMap after Stream.Close()!
	if st.rxClosed {
		dl := frameDataLen(f)
		f.release()
		st.rxMu.Unlock()
		if dl > 0 {
			st.sess.onRxBytesConsumed(dl, false)
		}
		return
	}
	if f.streamSeq == 0 {
		woke, exceeded := st.appendRxFrameLocked(f, false)
		if woke {
			st.rxCond.Broadcast()
		}
		st.rxMu.Unlock()
		if exceeded {
			_ = st.sess.Close()
		}
		return
	}
	if f.streamSeq < st.rxNext {
		f.release()
		st.rxMu.Unlock()
		return
	}
	// Compact chunk queue head lazily if needed
	if st.rxChunkHead > 32 {
		rem := copy(st.rxChunks, st.rxChunks[st.rxChunkHead:])
		clear(st.rxChunks[rem:])
		st.rxChunks = st.rxChunks[:rem]
		st.rxChunkHead = 0
	}
	// O2 Fast Path: exact in-order arrival skips rxBufMap insert/lookup/delete completely!
	if f.streamSeq == st.rxNext {
		st.rxNext++
		woke, exceeded := st.appendRxFrameLocked(f, false)
		if exceeded {
			st.rxMu.Unlock()
			_ = st.sess.Close()
			return
		}
		for len(st.rxBufMap) > 0 {
			nf, ok := st.rxBufMap[st.rxNext]
			if !ok {
				break
			}
			delete(st.rxBufMap, st.rxNext)
			st.rxNext++
			w, _ := st.appendRxFrameLocked(nf, true)
			if w {
				woke = true
			}
		}
		if woke {
			st.rxCond.Broadcast()
		}
		st.rxMu.Unlock()
		return
	}
	// Out-of-order frame -> stash in bounded reorder map (bounded by BOTH maxSessionRxBytes slab cap & rxHardCapBytes!)
	if _, dup := st.rxBufMap[f.streamSeq]; !dup && len(st.rxBufMap) < maxStreamReorder {
		dl := frameDataLen(f)
		slab := frameSlabBytes(f)
		if slab < dl {
			slab = dl
		}
		if !st.sess.tryReserveRxSlab(slab) {
			f.release()
			st.rxMu.Unlock()
			_ = st.sess.Close()
			return
		}
		if st.rxBufferedBytes+dl <= st.rxHardCapBytes() {
			st.rxBufferedBytes += dl
			st.rxSlabBytes += slab
			st.sess.rxBufferedBytes.Add(dl)
			st.rxBufMap[f.streamSeq] = f
		} else {
			st.sess.releaseRxSlab(slab)
			f.release()
		}
	} else {
		f.release()
	}
	st.rxMu.Unlock()
}

func (st *Stream) markRxEOF() {
	st.rxMu.Lock()
	st.rxClosed = true
	st.rxCond.Broadcast()
	st.rxMu.Unlock()
}

func (st *Stream) onPeerWindowUpdate(consumed uint64, win uint32) {
	if win < minReceiveWindow {
		win = minReceiveWindow
	}
	newMax := consumed + uint64(win)
	if newMax < consumed {
		newMax = math.MaxUint64 // CF-13: guard uint64 wraparound
	}
	st.txWinMu.Lock()
	if !st.txPeerWinSeen {
		st.txPeerWinSeen = true
		if newMax < st.txSentBytes {
			newMax = st.txSentBytes // CF-13: never shrink initial window below already-sent bytes
		}
		st.txPeerMaxOffset = newMax
		st.txWinCond.Broadcast()
	} else if newMax > st.txPeerMaxOffset {
		st.txPeerMaxOffset = newMax
		st.txWinCond.Broadcast()
	}
	st.txWinMu.Unlock()
}

func (st *Stream) reserveTxCredit(want int) (int, error) {
	if want <= 0 {
		return 0, nil
	}
	// Step 1: Per-stream flow control credit
	st.txWinMu.Lock()
	for {
		if st.txWinClosed || st.sess.IsClosed() {
			st.txWinMu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if st.writeTimedOut || (!st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline)) {
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
			st.txWinMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if st.txSentBytes < st.txPeerMaxOffset {
			avail := st.txPeerMaxOffset - st.txSentBytes
			grant := uint64(want)
			if grant > avail {
				grant = avail
			}
			st.txSentBytes += grant
			st.txWinMu.Unlock()

			// Step 2: Session-level flow control credit (QUIC MAX_DATA style OOM ceiling!)
			sessGrant, err := st.sess.reserveSessionTxCredit(st, int(grant))
			if err != nil {
				// Return unused stream credit cleanly
				st.txWinMu.Lock()
				st.txSentBytes -= grant
				st.txWinCond.Broadcast()
				st.txWinMu.Unlock()
				return 0, err
			}
			if uint64(sessGrant) < grant {
				st.txWinMu.Lock()
				st.txSentBytes -= (grant - uint64(sessGrant))
				st.txWinMu.Unlock()
			}
			return sessGrant, nil
		}
		st.txWinBlocked.Add(1)
		if st.sess.txAnyStreamBlocked.Add(1) == 1 {
			st.sess.wakeRTOLoop()
		}
		st.txWinCond.Wait()
		st.sess.txAnyStreamBlocked.Add(-1)
		st.txWinBlocked.Add(-1)
	}
}

func (st *Stream) refundTxCredit(n int) {
	if n <= 0 {
		return
	}
	st.txWinMu.Lock()
	if uint64(n) <= st.txSentBytes {
		st.txSentBytes -= uint64(n)
	}
	st.txWinCond.Broadcast()
	st.txWinMu.Unlock()
	st.sess.refundSessionTxCredit(n)
}

func (st *Stream) flushPendingSYN() {
	_ = st.sess.enqueueStreamPendingSYN(st)
}

// sleepDAITAPacing performs a bounded, interruptible inter-fragment pacing wait strictly
// in DAITA-Max profile to break TLS-in-TLS <15ms burst coalescing (strictly 0ms in Balanced!).
func (st *Stream) sleepDAITAPacing(d time.Duration) {
	if d <= 0 || st.sess.cfg.StealthProfile != StealthProfileDAITAMax {
		return
	}
	if st.txClosedAtomic.Load() || st.sess.IsClosed() || st.isWriteDeadlineExpired() {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-st.sess.closed:
	case <-t.C:
	}
}

func (st *Stream) isWriteDeadlineExpired() bool {
	if st.writeTimedOutAtomic.Load() {
		return true
	}
	if dl := st.writeDeadlineNs.Load(); dl > 0 && time.Now().UnixNano() >= dl {
		st.writeTimedOutAtomic.Store(true)
		return true
	}
	return false
}

func (st *Stream) Read(p []byte) (int, error) {
	st.rxMu.Lock()
	for {
		// AUD-07: honor real ReadDeadline immediately!
		if st.readTimedOut || (!st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline)) {
			st.readTimedOut = true
			st.rxMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if st.rxChunkHead < len(st.rxChunks) || st.rxClosed {
			break
		}
		st.rxCond.Wait()
	}
	if st.rxChunkHead >= len(st.rxChunks) && st.rxClosed {
		reset := st.rxReset && !st.rxEOFSeen
		st.rxMu.Unlock()
		if reset {
			return 0, io.ErrClosedPipe
		}
		return 0, io.EOF
	}
	total := 0
	var freedSlab int64
	for total < len(p) && st.rxChunkHead < len(st.rxChunks) {
		ch := &st.rxChunks[st.rxChunkHead]
		n := copy(p[total:], ch.data[st.rxChunkOff:])
		total += n
		st.rxChunkOff += n
		if st.rxChunkOff >= len(ch.data) {
			freedSlab += ch.slabBytes
			st.rxSlabBytes -= ch.slabBytes
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			ch.pb.release()
			*ch = rxChunk{}
			st.rxChunkHead++
			st.rxChunkOff = 0
		}
	}
	if st.rxChunkHead >= len(st.rxChunks) {
		if cap(st.rxChunks) > 128 {
			st.rxChunks = make([]rxChunk, 0, 16)
		} else {
			st.rxChunks = st.rxChunks[:0]
		}
		st.rxChunkHead = 0
		st.rxChunkOff = 0
	}
	var sendStreamWin bool
	var advConsumed uint64
	var advWin uint32
	var grownWin uint32
	var nowNs int64
	if total > 0 {
		nowNs = time.Now().UnixNano()
		st.rxBufferedBytes -= int64(total)
		if st.rxBufferedBytes < 0 {
			st.rxBufferedBytes = 0
		}
		st.rxConsumed += uint64(total)

		// M-04 (Perf-F2): QUIC/quic-go dynamic receive-window auto-tuning (2 -> 16 MiB desktop / 8 MiB LowMemoryMode).
		// If half the current window is consumed faster than 2*sRTT (or a quarter faster than sRTT/2 for fast RTT-1 ramp)
		// and session slab usage is healthy (<50% cap), double rxWindow up to rxMaxWindow and immediately advertise via cmdWindowUpdate!
		if st.rxWinEpochStartNs == 0 {
			st.rxWinEpochStartNs = nowNs
		}
		st.rxWinEpochBytes += uint64(total)
		if !st.rxClosed && st.rxWindow < st.rxMaxWindow {
			quarter := uint64(st.rxWindow) / 4
			half := uint64(st.rxWindow) / 2
			if st.rxWinEpochBytes >= quarter {
				elapsedNs := nowNs - st.rxWinEpochStartNs
				rttNs := st.sess.currentSRTTNs()
				fastQuarter := st.rxWinEpochBytes < half && elapsedNs <= rttNs/2
				fullHalf := st.rxWinEpochBytes >= half
				if fastQuarter || fullHalf {
					st.rxWinEpochStartNs = nowNs
					st.rxWinEpochBytes = 0
					if (fastQuarter || elapsedNs <= 2*rttNs) && st.sess.rxSlabBytes.Load() < st.sess.maxSessionRxBytes/2 {
						nextWin := uint64(st.rxWindow) * 2
						if nextWin > uint64(st.rxMaxWindow) {
							nextWin = uint64(st.rxMaxWindow)
						}
						if uint32(nextWin) > st.rxWindow {
							st.rxWindow = uint32(nextWin)
							grownWin = st.rxWindow
							advConsumed = st.rxConsumed
							advWin = st.rxWindow
							sendStreamWin = true
							st.rxWinSyncRetries = 2
							st.rxWinNextSyncNs = nowNs + int64(250*time.Millisecond)
						}
					}
				}
			}
		}

		threshold := uint64(st.rxWindow) / 4
		if threshold < 16384 {
			threshold = 16384
		}
		if threshold > 1024*1024 {
			threshold = 1024 * 1024
		}
		if !st.rxClosed && !sendStreamWin && st.rxConsumed-st.rxLastAdvertised >= threshold {
			advConsumed = st.rxConsumed
			advWin = st.rxWindow
			sendStreamWin = true
			// CODE-P0-3: Arm 2 fast follow-up retries (250ms, 600ms) ONLY when threshold crossed
			// so dropped window updates recover rapidly while tiny idle exchanges emit 0 chatter!
			st.rxWinSyncRetries = 2
			st.rxWinNextSyncNs = nowNs + int64(250*time.Millisecond)
		}
	}
	st.rxMu.Unlock()

	if freedSlab > 0 {
		st.sess.releaseRxSlab(freedSlab)
	}
	if grownWin > 0 {
		st.sess.maybeGrowSessionWindow(grownWin, nowNs)
	}
	if total > 0 {
		st.sess.onRxBytesConsumed(int64(total), true)
		if sendStreamWin {
			st.sess.wakeAckLoop()
			// CODE-P0-3: Advance rxLastAdvertised ONLY when dispatchControlFrame actually succeeds!
			if st.sess.sendStreamWindowUpdate(st.id, advConsumed, advWin) {
				st.rxMu.Lock()
				if advConsumed > st.rxLastAdvertised {
					st.rxLastAdvertised = advConsumed
				}
				st.rxWinDirty = false
				st.rxMu.Unlock()
			} else {
				st.rxMu.Lock()
				st.rxWinDirty = true
				st.rxMu.Unlock()
			}
		}
	}
	return total, nil
}

func (st *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		st.txWinMu.Lock()
		closed := st.txWinClosed || st.sess.IsClosed()
		timedOut := st.writeTimedOut || (!st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline))
		if timedOut {
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
		}
		st.txWinMu.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		if timedOut {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, nil
	}

	total := 0
	// Item 3: Per-stream early-stream adaptive shaping (first ~4096 B or 5 data writes on
	// both client and server sides) breaks 1:1 inner-TLS ClientHello/ServerHello cell sizing,
	// then immediately reverts to full-MTU zero-overhead Balanced framing for bulk transfers.
	earlyShaping := st.sess.earlyShapingEnabled() &&
		st.earlyDataWrites.Load() < earlyStreamMaxWrites &&
		st.earlyDataBytes.Load() < earlyStreamMaxBytes
	isSplitOpeningWrite := earlyShaping && len(p) >= earlyStreamMinSplit
	innerTLSAtStart := isInnerTLSHandshakeRecord(p)
	countedEarlyWrite := false
	chunkIdx := 0

	// Coalesce cmdSYN(target) + first Write(ClientHello) into ONE single cmdSYNData Helix-Cell!
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	synPend := st.synPending
	synTarget := st.synTarget
	st.txMu.Unlock()

	if synPend {
		maxFirst := maxMuxPayload - 2 - len(synTarget)
		if maxFirst < 1 {
			return 0, fmt.Errorf("conflux syn target length %d exceeds max %d", len(synTarget), maxMuxPayload-3)
		}
		want := len(p)
		if want > maxFirst {
			want = maxFirst
		}
		isEarlyCell := false
		var decoyPad uint16
		tlsSmoothed := false
		if earlyShaping {
			if cEarly, ok := chooseEarlyStreamChunk(st.sess.isServer, len(p), st.earlyDataBytes.Load(), chunkIdx, maxFirst); ok {
				want = cEarly
				isEarlyCell = true
				tlsSmoothed = innerTLSAtStart || isSplitOpeningWrite
				decoyPad = st.maybeClaimEarlyDecoy(isSplitOpeningWrite, chunkIdx)
			} else {
				earlyShaping = false
			}
		} else if capTLS, sm := chooseStartupTLSChunkCap(st.sess.isServer, 1, p[:want], st.sess.cfg.EnableMaybenot); sm && capTLS > 0 && capTLS < want {
			want = capTLS
			tlsSmoothed = true
		} else if sm {
			tlsSmoothed = true
		}
		grant, err := st.reserveTxCredit(want)
		if err != nil {
			return 0, err
		}

		// CODE-P1-02: Allocate txNextSeq atomically inside enqueueStreamSYNDataOpt AFTER passing
		// capacity & WriteDeadline checks so an expired deadline NEVER leaves a txNextSeq gap!
		sent, usedSYN, err := st.sess.enqueueStreamSYNDataOpt(st, p[:grant], isEarlyCell, decoyPad)
		if err != nil {
			st.refundTxCredit(grant)
			return 0, err
		}
		if usedSYN {
			if sent < grant {
				st.refundTxCredit(grant - sent)
			}
			st.sess.SYNCoalesced.Add(1)
			st.earlyDataBytes.Add(uint64(sent))
			if earlyShaping && !countedEarlyWrite {
				st.earlyDataWrites.Add(1)
				countedEarlyWrite = true
			}
			if innerTLSAtStart && st.sess.cfg.EnableMaybenot && chunkIdx == 0 {
				st.sess.stepMaybenot(MaybenotEventTLSHandshake, sent)
			}
			chunkIdx++
			p = p[sent:]
			total += sent
			if len(p) == 0 {
				return total, nil
			}
			if tlsSmoothed && st.sess.cfg.StealthProfile == StealthProfileDAITAMax {
				st.sleepDAITAPacing(randDurationRange(16*time.Millisecond, 28*time.Millisecond))
			}
		} else {
			// Another goroutine or synTimer already flushed cmdSYN -> refund and fall through to cmdDATA loop
			st.refundTxCredit(grant)
		}
	}

	for len(p) > 0 {
		if st.txClosedAtomic.Load() {
			return total, io.ErrClosedPipe
		}
		want := len(p)
		isEarlyCell := false
		var decoyPad uint16
		tlsSmoothed := false
		if earlyShaping {
			if cEarly, ok := chooseEarlyStreamChunk(st.sess.isServer, len(p), st.earlyDataBytes.Load(), chunkIdx, maxMuxPayload); ok {
				want = cEarly
				isEarlyCell = true
				tlsSmoothed = innerTLSAtStart || isSplitOpeningWrite
				decoyPad = st.maybeClaimEarlyDecoy(isSplitOpeningWrite, chunkIdx)
			} else {
				// Opening ~4 KiB budget exhausted: immediately revert to full-MTU zero-overhead Balanced framing!
				earlyShaping = false
			}
		}
		if !isEarlyCell {
			// Full-MTU Balanced framing (15750 B payload + 27 B muxHdr = 15777 B -> exact 16384 B TLS record
			// with minimal ~3.5% top-up in StreamMorpher, keeping 1 MiB bulk overhead <= 5% and full WAN speed!).
			capN := maxMuxPayload
			if want > capN {
				if want-capN < 4096 {
					want = want / 2
					if want > capN {
						want = capN
					}
				} else {
					want = capN
				}
			}
		}

		// AUD-05 & AUD-07: reserve flow-control credit BEFORE allocating pooled buffer or assigning seq!
		n, err := st.reserveTxCredit(want)
		if err != nil {
			return total, err
		}

		chunk, pb := allocPooledPayload(n)
		copy(chunk, p[:n])

		// CODE-P1-02: Assign st.txNextSeq atomically under s.txMu -> st.txMu ONLY after
		// unacked capacity & WriteDeadline checks succeed (0 permanent txNextSeq gaps!).
		if err := st.sess.enqueueReliableForStreamOpt(st, cmdDATA, chunk, pb, isEarlyCell, decoyPad); err != nil {
			st.refundTxCredit(n)
			return total, err
		}
		st.earlyDataBytes.Add(uint64(n))
		if earlyShaping && !countedEarlyWrite {
			st.earlyDataWrites.Add(1)
			countedEarlyWrite = true
		}
		if innerTLSAtStart && st.sess.cfg.EnableMaybenot && chunkIdx == 0 {
			st.sess.stepMaybenot(MaybenotEventTLSHandshake, n)
		}
		chunkIdx++
		p = p[n:]
		total += n
		if tlsSmoothed && len(p) > 0 && st.sess.cfg.StealthProfile == StealthProfileDAITAMax {
			st.sleepDAITAPacing(randDurationRange(16*time.Millisecond, 28*time.Millisecond))
		}
	}
	return total, nil
}

func (st *Stream) CloseWrite() error {
	return st.closeWriteBounded(150 * time.Millisecond)
}

func (st *Stream) closeWriteBounded(waitTimeout time.Duration) error {
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		return nil
	}
	needSYN := st.synPending
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	target := st.synTarget
	var synSeq uint32
	if needSYN {
		synSeq = st.txNextSeq
		st.txNextSeq++
	}
	finSeq := st.txNextSeq
	st.txNextSeq++
	st.txClosed = true
	st.txClosedAtomic.Store(true)
	st.txMu.Unlock()

	st.txWinMu.Lock()
	st.txWinClosed = true
	if st.writeDeadlineTimer != nil {
		st.writeDeadlineTimer.Stop()
		st.writeDeadlineTimer = nil
	}
	st.txWinCond.Broadcast()
	st.txWinMu.Unlock()
	st.sess.wakeTxWaiters()

	if needSYN {
		if err := st.sess.enqueueReliableBounded(cmdSYN, st.id, synSeq, []byte(target), nil, waitTimeout); err != nil {
			_ = st.sess.dispatchControlFrame(muxFrame{cmd: cmdRST, streamID: st.id})
			return nil
		}
	}
	if err := st.sess.enqueueReliableBounded(cmdFIN, st.id, finSeq, nil, nil, waitTimeout); err != nil {
		// CF-05: Fall back to non-blocking cmdRST when unacked ring stays full past bounded wait.
		_ = st.sess.dispatchControlFrame(muxFrame{cmd: cmdRST, streamID: st.id})
	}
	return nil
}

// closeLocal releases all local stream resources & pooled buffers without sending cmdFIN on the wire.
// Used by Session.Close() and acceptCh overflow cleanup (AUD-13 fixes #4 and #5!).
func (st *Stream) closeLocal() {
	st.closeOnce.Do(func() {
		st.txMu.Lock()
		st.synPending = false
		if st.synTimer != nil {
			st.synTimer.Stop()
			st.synTimer = nil
		}
		st.txClosed = true
		st.txClosedAtomic.Store(true)
		st.txMu.Unlock()

		st.txWinMu.Lock()
		st.txWinClosed = true
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
			st.writeDeadlineTimer = nil
		}
		st.txWinCond.Broadcast()
		st.txWinMu.Unlock()

		discarded := st.drainRxLocked(true)
		if discarded > 0 {
			st.sess.onRxBytesConsumed(discarded, true)
		}
		st.sess.wakeTxWaiters()
	})
}

func (st *Stream) drainRxLocked(reset bool) int64 {
	st.rxMu.Lock()
	st.rxClosed = true
	if reset && !st.rxEOFSeen {
		st.rxReset = true
	}
	if st.readDeadlineTimer != nil {
		st.readDeadlineTimer.Stop()
		st.readDeadlineTimer = nil
	}
	st.rxWinSyncRetries = 0
	discarded := st.rxBufferedBytes
	st.rxBufferedBytes = 0
	freedSlab := st.rxSlabBytes
	st.rxSlabBytes = 0
	for i := st.rxChunkHead; i < len(st.rxChunks); i++ {
		st.rxChunks[i].pb.release()
		st.rxChunks[i] = rxChunk{}
	}
	st.rxChunks = nil
	st.rxChunkHead = 0
	st.rxChunkOff = 0
	for k, f := range st.rxBufMap {
		f.release()
		delete(st.rxBufMap, k)
	}
	st.rxCond.Broadcast()
	st.rxMu.Unlock()
	if freedSlab > 0 {
		st.sess.releaseRxSlab(freedSlab)
	}
	return discarded
}

func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		// CF-05: Release RX buffers and remove stream slot BEFORE attempting bounded CloseWrite
		// so a full unacked ring can never pin RX slabs or stream slots during teardown.
		discarded := st.drainRxLocked(true)
		if discarded > 0 {
			st.sess.onRxBytesConsumed(discarded, true)
		}
		st.sess.removeStream(st.id)
		_ = st.closeWriteBounded(150 * time.Millisecond)
	})
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (st *Stream) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// SetDeadline sets both read and write deadlines on the stream (AUD-07).
func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	_ = st.SetWriteDeadline(t)
	return nil
}

// SetReadDeadline sets a real read deadline that immediately wakes blocked Read calls with os.ErrDeadlineExceeded (AUD-07).
// MEM-P1-4 / CODE-P3-01: Never allocates a timer after Close(); reuses existing *time.Timer via Reset() while open.
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.rxMu.Lock()
	if st.rxClosed {
		if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Stop()
			st.readDeadlineTimer = nil
		}
		st.rxMu.Unlock()
		return nil
	}
	st.readDeadline = t
	st.readTimedOut = false
	if t.IsZero() {
		if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Stop()
		}
	} else {
		d := time.Until(t)
		if d <= 0 {
			if st.readDeadlineTimer != nil {
				st.readDeadlineTimer.Stop()
			}
			st.readTimedOut = true
			st.rxCond.Broadcast()
		} else if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Reset(d)
		} else {
			st.readDeadlineTimer = time.AfterFunc(d, func() {
				st.rxMu.Lock()
				if !st.rxClosed && !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
					st.readTimedOut = true
					st.rxCond.Broadcast()
				}
				st.rxMu.Unlock()
			})
		}
	}
	st.rxMu.Unlock()
	return nil
}

// SetWriteDeadline sets a real write deadline that immediately wakes blocked Write calls with os.ErrDeadlineExceeded (AUD-07).
// MEM-P1-4 / CODE-P3-01: Never allocates a timer after Close(); reuses existing *time.Timer via Reset() while open.
func (st *Stream) SetWriteDeadline(t time.Time) error {
	wakeNow := false
	st.txWinMu.Lock()
	if st.txWinClosed || st.sess.IsClosed() {
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
			st.writeDeadlineTimer = nil
		}
		st.txWinMu.Unlock()
		return nil
	}
	st.writeDeadline = t
	if t.IsZero() {
		st.writeDeadlineNs.Store(0)
	} else {
		st.writeDeadlineNs.Store(t.UnixNano())
	}
	st.writeTimedOut = false
	st.writeTimedOutAtomic.Store(false)
	if t.IsZero() {
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
		}
	} else {
		d := time.Until(t)
		if d <= 0 {
			if st.writeDeadlineTimer != nil {
				st.writeDeadlineTimer.Stop()
			}
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
			st.txWinCond.Broadcast()
			wakeNow = true
		} else if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Reset(d)
		} else {
			st.writeDeadlineTimer = time.AfterFunc(d, func() {
				fired := false
				st.txWinMu.Lock()
				if !st.txWinClosed && !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
					st.writeTimedOut = true
					st.writeTimedOutAtomic.Store(true)
					st.txWinCond.Broadcast()
					fired = true
				}
				st.txWinMu.Unlock()
				if fired {
					st.sess.wakeTxWaiters()
				}
			})
		}
	}
	st.txWinMu.Unlock()
	if wakeNow {
		st.sess.wakeTxWaiters()
	}
	return nil
}
