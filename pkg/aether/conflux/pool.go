package conflux

import (
	"sync"
	"sync/atomic"
)

// Ref-counted pooled payload buffers eliminate 91.3% of Conflux heap allocations (Stream.Write + readMuxFrame).
// v7.5 (M-07 + M-11): 3-tier slab pooling (512B tiny / 4096B small / 15814B large) with 27B mux-header
// headroom so small frames avoid 40x-4000x RAM amplification and steady-state TX avoids 1 memcpy per frame.
const (
	tinyPayCap  = 512
	smallPayCap = 4096
	largePayCap = maxMuxPayload + 64

	poolTierTiny  uint8 = 1
	poolTierSmall uint8 = 2
	poolTierLarge uint8 = 3
)

var (
	tinyPayPool = sync.Pool{
		New: func() any {
			b := make([]byte, muxHdrSize+tinyPayCap)
			return &b
		},
	}
	smallPayPool = sync.Pool{
		New: func() any {
			b := make([]byte, muxHdrSize+smallPayCap)
			return &b
		},
	}
	largePayPool = sync.Pool{
		New: func() any {
			b := make([]byte, muxHdrSize+largePayCap)
			return &b
		},
	}
	pooledBufMetaPool = sync.Pool{
		New: func() any {
			return &pooledBuf{}
		},
	}
	pooledBufInUse atomic.Int64
)

// PooledBufInUse returns the number of currently live ref-counted pooled payload buffers.
// Used by diagnostics and leak-detection tests (AUD-13).
func PooledBufInUse() int64 {
	return pooledBufInUse.Load()
}

type pooledBuf struct {
	bp      *[]byte
	tier    uint8
	refs    atomic.Int32
	hdrBusy atomic.Bool // M-11: -race-safe zero-copy 27B headroom header serialization guard
}

func (pb *pooledBuf) slabCap() int64 {
	if pb != nil && pb.bp != nil {
		return int64(cap(*pb.bp))
	}
	return 0
}

func frameSlabBytes(f muxFrame) int64 {
	if f.pb != nil {
		if c := f.pb.slabCap(); c > 0 {
			return c
		}
	}
	return int64(cap(f.payload))
}

func allocPooledPayload(n int) ([]byte, *pooledBuf) {
	if n <= 0 {
		return nil, nil
	}
	if n <= tinyPayCap {
		bp := tinyPayPool.Get().(*[]byte)
		pb := pooledBufMetaPool.Get().(*pooledBuf)
		pb.bp = bp
		pb.tier = poolTierTiny
		pb.hdrBusy.Store(false)
		pb.refs.Store(1)
		pooledBufInUse.Add(1)
		return (*bp)[muxHdrSize : muxHdrSize+n], pb
	}
	if n <= smallPayCap {
		bp := smallPayPool.Get().(*[]byte)
		pb := pooledBufMetaPool.Get().(*pooledBuf)
		pb.bp = bp
		pb.tier = poolTierSmall
		pb.hdrBusy.Store(false)
		pb.refs.Store(1)
		pooledBufInUse.Add(1)
		return (*bp)[muxHdrSize : muxHdrSize+n], pb
	}
	if n <= largePayCap {
		bp := largePayPool.Get().(*[]byte)
		pb := pooledBufMetaPool.Get().(*pooledBuf)
		pb.bp = bp
		pb.tier = poolTierLarge
		pb.hdrBusy.Store(false)
		pb.refs.Store(1)
		pooledBufInUse.Add(1)
		return (*bp)[muxHdrSize : muxHdrSize+n], pb
	}
	b := make([]byte, muxHdrSize+n)
	return b[muxHdrSize : muxHdrSize+n], nil
}

func (pb *pooledBuf) retain() {
	if pb != nil {
		pb.refs.Add(1)
	}
}

func (pb *pooledBuf) release() {
	if pb == nil {
		return
	}
	if pb.refs.Add(-1) == 0 {
		pooledBufInUse.Add(-1)
		bp := pb.bp
		tier := pb.tier
		pb.bp = nil
		pb.tier = 0
		pb.hdrBusy.Store(false)
		if bp != nil {
			switch tier {
			case poolTierTiny:
				tinyPayPool.Put(bp)
			case poolTierSmall:
				smallPayPool.Put(bp)
			case poolTierLarge:
				largePayPool.Put(bp)
			}
		}
		pooledBufMetaPool.Put(pb)
	}
}

func (f *muxFrame) retain() {
	if f.pb != nil {
		f.pb.retain()
	}
}

func (f *muxFrame) release() {
	if f.pb != nil {
		f.pb.release()
		f.pb = nil
	}
	f.payload = nil
}

// frameRing is a zero-allocation-steady-state circular FIFO queue of muxFrames
// with idle capacity shrinking (AUD-26: frees peak burst memory on Android!).
type frameRing struct {
	buf   []muxFrame
	head  int
	tail  int
	count int
}

func (r *frameRing) len() int { return r.count }
func (r *frameRing) cap() int { return len(r.buf) }

// tailPtr returns a pointer to the most recently pushed frame in the ring, or nil if empty.
// Caller MUST hold the lock guarding this ring and MUST NOT retain the pointer across push/pop.
func (r *frameRing) tailPtr() *muxFrame {
	if r.count == 0 {
		return nil
	}
	idx := r.tail - 1
	if idx < 0 {
		idx = len(r.buf) - 1
	}
	return &r.buf[idx]
}

func (r *frameRing) push(f muxFrame) {
	if r.count == len(r.buf) {
		newCap := len(r.buf) * 2
		if newCap < 64 {
			newCap = 64
		}
		nb := make([]muxFrame, newCap)
		if r.count > 0 {
			n1 := copy(nb, r.buf[r.head:])
			if n1 < r.count {
				copy(nb[n1:], r.buf[:r.tail])
			}
		}
		r.buf = nb
		r.head = 0
		r.tail = r.count
	}
	r.buf[r.tail] = f
	r.tail++
	if r.tail == len(r.buf) {
		r.tail = 0
	}
	r.count++
}

func (r *frameRing) pop() (muxFrame, bool) {
	if r.count == 0 {
		return muxFrame{}, false
	}
	f := r.buf[r.head]
	r.buf[r.head] = muxFrame{}
	r.head++
	if r.head == len(r.buf) {
		r.head = 0
	}
	r.count--
	// AUD-26: shrink back when an oversized burst queue empties completely.
	if r.count == 0 && len(r.buf) > 256 {
		r.buf = make([]muxFrame, 64)
		r.head = 0
		r.tail = 0
	}
	return f, true
}

// shrinkIdle releases unused ring capacity when the session is idle (AUD-26 Android RAM savings).
func (r *frameRing) shrinkIdle() {
	if r.count == 0 && len(r.buf) > 64 {
		r.buf = nil
		r.head = 0
		r.tail = 0
	}
}

func (r *frameRing) clearRelease() {
	for r.count > 0 {
		f, _ := r.pop()
		f.release()
	}
	r.buf = nil
	r.head = 0
	r.tail = 0
}

// replaceACK replaces an already-queued standalone cmdACK in ctrlQueue with the freshest one
// (including updated SACK blocks), releasing the superseded frame cleanly.
func (r *frameRing) replaceACK(f muxFrame) bool {
	if r.count == 0 {
		return false
	}
	n := len(r.buf)
	for i := 0; i < r.count; i++ {
		idx := (r.head + i) % n
		if r.buf[idx].cmd == cmdACK {
			r.buf[idx].release()
			r.buf[idx] = f
			return true
		}
	}
	return false
}

// replaceWindowUpdate coalesces duplicate cmdWindowUpdate frames for the same streamID in ctrlQueue
// (matching zero-window-probe vs credit update kind), keeping the freshest credit without overflowing ctrlQueue.
func (r *frameRing) replaceWindowUpdate(f muxFrame, isZWP bool) bool {
	if r.count == 0 {
		return false
	}
	n := len(r.buf)
	for i := 0; i < r.count; i++ {
		idx := (r.head + i) % n
		cur := &r.buf[idx]
		if cur.cmd == cmdWindowUpdate && cur.streamID == f.streamID {
			curZWP := len(cur.payload) >= 12 &&
				cur.payload[8] == 0 && cur.payload[9] == 0 && cur.payload[10] == 0 && cur.payload[11] == 0
			if curZWP == isZWP {
				cur.release()
				*cur = f
				return true
			}
		}
	}
	return false
}

// unackedEntry stores a reliable in-flight muxFrame along with per-frame RTO, SACK/RACK & leg metadata.
type unackedEntry struct {
	frame       muxFrame
	sentAtNs    int64  // UnixNano of last actual socket write (0 before write in txLegLoop)
	firstSentNs int64  // UnixNano of first actual socket write
	legID       uint64 // activeLeg.id that currently owns this frame in flight
	retransmits uint8  // RTO/RACK retransmission count
	sacked      bool   // M-11: selectively acknowledged via SACK block (skip during RTO/RACK!)
	tlpSent     bool   // M-11: Tail Loss Probe already sent once for this entry
	requeued    bool   // P1-1c: true once requeueUnackedLocked touched this entry (never coalesce!)
}

// unackedRing is a circular FIFO buffer of contiguous-seq unackedEntry items (AUD-26: zero backing-array shift!).
// Supports O(1) lookup by seq for RTO & per-leg ACK tracking without heap allocations.
type unackedRing struct {
	buf   []unackedEntry
	head  int
	tail  int
	count int
}

func (r *unackedRing) len() int { return r.count }
func (r *unackedRing) cap() int { return len(r.buf) }

func (r *unackedRing) push(e unackedEntry) {
	if r.count == len(r.buf) {
		newCap := len(r.buf) * 2
		if newCap < 64 {
			newCap = 64
		}
		nb := make([]unackedEntry, newCap)
		if r.count > 0 {
			n1 := copy(nb, r.buf[r.head:])
			if n1 < r.count {
				copy(nb[n1:], r.buf[:r.tail])
			}
		}
		r.buf = nb
		r.head = 0
		r.tail = r.count
	}
	r.buf[r.tail] = e
	r.tail++
	if r.tail == len(r.buf) {
		r.tail = 0
	}
	r.count++
}

func (r *unackedRing) front() *unackedEntry {
	if r.count == 0 {
		return nil
	}
	return &r.buf[r.head]
}

func (r *unackedRing) at(i int) *unackedEntry {
	if i < 0 || i >= r.count {
		return nil
	}
	return &r.buf[(r.head+i)%len(r.buf)]
}

// bySeq returns the unackedEntry with the given monotonic session seq in O(1) time.
func (r *unackedRing) bySeq(seq uint64) *unackedEntry {
	if r.count == 0 {
		return nil
	}
	base := r.buf[r.head].frame.seq
	if seq < base {
		return nil
	}
	off := seq - base
	if off >= uint64(r.count) {
		return nil
	}
	e := &r.buf[(r.head+int(off))%len(r.buf)]
	if e.frame.seq == seq {
		return e
	}
	return nil
}

func (r *unackedRing) popFront() (unackedEntry, bool) {
	if r.count == 0 {
		return unackedEntry{}, false
	}
	e := r.buf[r.head]
	r.buf[r.head] = unackedEntry{}
	r.head++
	if r.head == len(r.buf) {
		r.head = 0
	}
	r.count--
	if r.count == 0 && len(r.buf) > 256 {
		r.buf = make([]unackedEntry, 64)
		r.head = 0
		r.tail = 0
	}
	return e, true
}

func (r *unackedRing) shrinkIdle() {
	if r.count == 0 && len(r.buf) > 64 {
		r.buf = nil
		r.head = 0
		r.tail = 0
	}
}

func (r *unackedRing) clearRelease() {
	for r.count > 0 {
		e, _ := r.popFront()
		e.frame.release()
	}
	r.buf = nil
	r.head = 0
	r.tail = 0
}
