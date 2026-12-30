package mail_carrier

import (
	"errors"
	"io"
	"sync"
	"time"
)

var (
	errDeadlineExceeded = &timeoutError{}
	errQueueFull        = errors.New("mail_carrier: rx queue full")
)

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// byteQueue implements a race-free, deadline-aware, memory-bounded FIFO stream buffer
// that adapts discrete IMAP draft envelopes into a standard io.ReadWriteCloser.
type byteQueue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	readOff  int
	maxBytes int
	closed   bool
	closeErr error
	deadline time.Time
}

func newByteQueue(maxBytes int) *byteQueue {
	if maxBytes <= 0 {
		maxBytes = defaultMaxRxBufBytes
	}
	q := &byteQueue{
		buf:      make([]byte, 0, 32*1024),
		maxBytes: maxBytes,
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Push appends data to the FIFO buffer, blocking briefly if full until space opens or queue closes.
func (q *byteQueue) Push(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && (len(q.buf)-q.readOff)+len(data) > q.maxBytes && (len(q.buf)-q.readOff) > 0 {
		q.cond.Wait()
	}
	if q.closed {
		if q.closeErr != nil {
			return q.closeErr
		}
		return io.ErrClosedPipe
	}
	if q.readOff > 65536 {
		rem := copy(q.buf, q.buf[q.readOff:])
		q.buf = q.buf[:rem]
		q.readOff = 0
	}
	q.buf = append(q.buf, data...)
	q.cond.Broadcast()
	return nil
}

// TryPush appends data without blocking. If the queue is at or over maxBytes, returns errQueueFull
// immediately so a single stalled serverConn can never head-of-line block Server.rxLoop (TR-05).
func (q *byteQueue) TryPush(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		if q.closeErr != nil {
			return q.closeErr
		}
		return io.ErrClosedPipe
	}
	used := len(q.buf) - q.readOff
	if used > 0 && used+len(data) > q.maxBytes {
		return errQueueFull
	}
	if len(data) > q.maxBytes {
		return errQueueFull
	}
	if q.readOff > 65536 {
		rem := copy(q.buf, q.buf[q.readOff:])
		q.buf = q.buf[:rem]
		q.readOff = 0
	}
	q.buf = append(q.buf, data...)
	q.cond.Broadcast()
	return nil
}

func (q *byteQueue) Read(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		avail := len(q.buf) - q.readOff
		if avail > 0 {
			n := copy(p, q.buf[q.readOff:])
			q.readOff += n
			if q.readOff == len(q.buf) {
				q.buf = q.buf[:0]
				q.readOff = 0
			}
			q.cond.Broadcast()
			return n, nil
		}
		if q.closed {
			if q.closeErr != nil {
				return 0, q.closeErr
			}
			return 0, io.EOF
		}
		if !q.deadline.IsZero() {
			rem := time.Until(q.deadline)
			if rem <= 0 {
				return 0, errDeadlineExceeded
			}
			timer := time.AfterFunc(rem, func() {
				q.mu.Lock()
				q.cond.Broadcast()
				q.mu.Unlock()
			})
			q.cond.Wait()
			timer.Stop()
			continue
		}
		q.cond.Wait()
	}
}

func (q *byteQueue) SetReadDeadline(t time.Time) {
	q.mu.Lock()
	q.deadline = t
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *byteQueue) Close(err error) {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		if err == nil {
			err = io.EOF
		}
		q.closeErr = err
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

// txByteBuffer is a coalescing TX FIFO buffer for batching rapid Conflux writes into
// larger IMAP APPEND drafts while preserving Write backpressure, strict atomic sequence
// assignment across parallel TX workers, and clean Close().
type txByteBuffer struct {
	mu         sync.Mutex
	cond       *sync.Cond
	buf        []byte
	maxBytes   int
	fullThresh int
	bulkThresh int
	nextSeq    uint64
	closed     bool
	wakeCh     chan struct{}
	bulkCh     chan struct{}
	fullCh     chan struct{}
}

func newTxByteBuffer(maxBytes int) *txByteBuffer {
	return newTxByteBufferWithChunk(maxBytes, defaultMaxChunkBytes)
}

func newTxByteBufferWithChunk(maxBytes, chunkThresh int) *txByteBuffer {
	if maxBytes <= 0 {
		maxBytes = defaultMaxTxBufBytes
	}
	if chunkThresh <= 0 {
		chunkThresh = defaultMaxChunkBytes
	}
	bulkThresh := bulkLaneThreshold
	if chunkThresh < bulkThresh {
		bulkThresh = chunkThresh
	}
	b := &txByteBuffer{
		buf:        make([]byte, 0, 64*1024),
		maxBytes:   maxBytes,
		fullThresh: chunkThresh,
		bulkThresh: bulkThresh,
		wakeCh:     make(chan struct{}, 1),
		bulkCh:     make(chan struct{}, maxTxWorkers),
		fullCh:     make(chan struct{}, 1),
	}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *txByteBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for !b.closed && len(b.buf) >= b.maxBytes {
		b.cond.Wait()
	}
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	b.buf = append(b.buf, p...)
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
	if len(b.buf) >= b.bulkThresh {
		select {
		case b.bulkCh <- struct{}{}:
		default:
		}
	}
	if len(b.buf) >= b.fullThresh {
		select {
		case b.fullCh <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func (b *txByteBuffer) Len() int {
	b.mu.Lock()
	n := len(b.buf)
	b.mu.Unlock()
	return n
}

func (b *txByteBuffer) DrainUpTo(limit int) []byte {
	out, _ := b.DrainUpToWithSeq(limit)
	return out
}

// DrainUpToWithSeq atomically drains up to limit bytes and assigns the next strictly monotonic
// sequence number under b.mu so parallel TX workers can never invert byte-stream ordering.
func (b *txByteBuffer) DrainUpToWithSeq(limit int) ([]byte, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) == 0 {
		return nil, 0
	}
	n := len(b.buf)
	if limit > 0 && n > limit {
		n = limit
	}
	out := make([]byte, n)
	copy(out, b.buf[:n])
	rem := copy(b.buf, b.buf[n:])
	b.buf = b.buf[:rem]
	b.nextSeq++
	seq := b.nextSeq
	b.cond.Broadcast()
	if rem > 0 {
		select {
		case b.wakeCh <- struct{}{}:
		default:
		}
		if rem >= b.bulkThresh {
			select {
			case b.bulkCh <- struct{}{}:
			default:
			}
		}
		if rem >= b.fullThresh {
			select {
			case b.fullCh <- struct{}{}:
			default:
			}
		}
	}
	return out, seq
}

func (b *txByteBuffer) Close() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		b.cond.Broadcast()
	}
	b.mu.Unlock()
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
	select {
	case b.bulkCh <- struct{}{}:
	default:
	}
	select {
	case b.fullCh <- struct{}{}:
	default:
	}
}

var errReorderOverflow = errors.New("mail_carrier: reorder window overflow")

// seqReorder guarantees strict in-order byte delivery even if IMAP UIDs arrive out of sequence,
// with both a sequence-span limit and a hard buffered-byte ceiling (TR-06).
type seqReorder struct {
	mu           sync.Mutex
	nextSeq      uint64
	pending      map[uint64][]byte
	pendingBytes int
	maxSpan      uint64
	maxBytes     int
}

func newSeqReorder() *seqReorder {
	return newSeqReorderWithLimit(defaultMaxRxBufBytes)
}

func newSeqReorderWithLimit(maxBytes int) *seqReorder {
	if maxBytes <= 0 {
		maxBytes = defaultMaxRxBufBytes
	}
	return &seqReorder{
		nextSeq:  1,
		pending:  make(map[uint64][]byte, 32),
		maxSpan:  2048,
		maxBytes: maxBytes,
	}
}

// HasGap reports whether out-of-order future sequences are buffered waiting for an earlier Seq.
func (r *seqReorder) HasGap() bool {
	r.mu.Lock()
	has := len(r.pending) > 0
	r.mu.Unlock()
	return has
}

// GapSeq returns the missing nextSeq and true when future sequences are buffered behind a gap.
func (r *seqReorder) GapSeq() (uint64, bool) {
	r.mu.Lock()
	has := len(r.pending) > 0
	nxt := r.nextSeq
	r.mu.Unlock()
	return nxt, has
}

// Insert places seq -> payload and returns all newly contiguous payloads ready to deliver.
func (r *seqReorder) Insert(seq uint64, payload []byte) ([][]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if seq == 0 || seq < r.nextSeq {
		return nil, nil // duplicate or already delivered
	}
	if seq-r.nextSeq >= r.maxSpan {
		return nil, errReorderOverflow
	}
	if seq == r.nextSeq {
		out := make([][]byte, 0, 4)
		if len(payload) > 0 {
			out = append(out, payload)
		}
		r.nextSeq++
		for {
			nxt, ok := r.pending[r.nextSeq]
			if !ok {
				break
			}
			delete(r.pending, r.nextSeq)
			r.pendingBytes -= len(nxt)
			if r.pendingBytes < 0 {
				r.pendingBytes = 0
			}
			if len(nxt) > 0 {
				out = append(out, nxt)
			}
			r.nextSeq++
		}
		return out, nil
	}
	if _, dup := r.pending[seq]; !dup {
		if r.pendingBytes+len(payload) > r.maxBytes {
			return nil, errReorderOverflow
		}
		r.pending[seq] = payload
		r.pendingBytes += len(payload)
	}
	return nil, nil
}
