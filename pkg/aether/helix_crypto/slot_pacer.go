package helix_crypto

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/morph"
)

// =============================================================================
// Schedule-Driven StreamSlotPacer (heuristic inspired by obfsgen, arXiv:2611.15019):
//
// Decouples outer wire emission slots from application Write() calls using
// configurable slot intervals/sizes (exiting into 0-delay bulk pass-through in
// Balanced mode after the early window; heuristic only, not a generative model).
// =============================================================================

const maxPacerQueueBytes = 256 * 1024

var errPacerBypass = errors.New("helix_crypto: slot pacer exited into bulk bypass")

type streamSlotPacer struct {
	s         *Stream
	cfg       morph.ScheduleConfig
	startedAt time.Time

	active atomic.Bool

	mu         sync.Mutex
	buf        []byte
	inFlight   bool
	closed     bool
	err        error
	notFull    *sync.Cond
	notEmpty   *sync.Cond
	drained    *sync.Cond
	bypassDone chan struct{}
	bypassOnce sync.Once
	doneCh     chan struct{}
}

func newStreamSlotPacer(s *Stream, cfg morph.ScheduleConfig) *streamSlotPacer {
	p := &streamSlotPacer{
		s:          s,
		cfg:        cfg,
		startedAt:  time.Now(),
		bypassDone: make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	p.notFull = sync.NewCond(&p.mu)
	p.notEmpty = sync.NewCond(&p.mu)
	p.drained = sync.NewCond(&p.mu)
	p.active.Store(true)
	go p.loop()
	return p
}

func (p *streamSlotPacer) markBypassDone() {
	p.bypassOnce.Do(func() {
		close(p.bypassDone)
	})
}

func (p *streamSlotPacer) Err() error {
	p.mu.Lock()
	err := p.err
	p.mu.Unlock()
	return err
}

func (p *streamSlotPacer) IsActive() bool {
	return p != nil && p.active.Load()
}

// Enqueue appends application bytes into the bounded pacer buffer, returning
// (0, errPacerBypass) once Balanced exits its early schedule-driven window.
func (p *streamSlotPacer) Enqueue(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if !p.active.Load() {
		return 0, errPacerBypass
	}
	written := 0
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(data) > 0 {
		if p.closed {
			if p.err != nil {
				return written, p.err
			}
			return written, io.ErrClosedPipe
		}
		if !p.active.Load() {
			// CR-04: Return immediately so p.mu is released; caller waits on <-p.bypassDone
			// BEFORE acquiring s.wMu, guaranteeing strict FIFO wire order with zero deadlock!
			return written, errPacerBypass
		}
		avail := maxPacerQueueBytes - len(p.buf)
		if avail <= 0 {
			p.notFull.Wait()
			continue
		}
		take := len(data)
		if take > avail {
			take = avail
		}
		p.buf = append(p.buf, data[:take]...)
		data = data[take:]
		written += take
		p.notEmpty.Signal()
	}
	return written, nil
}

// Flush blocks until all currently queued application bytes have been emitted on the wire.
func (p *streamSlotPacer) Flush() error {
	p.mu.Lock()
	for (len(p.buf) > 0 || p.inFlight) && !p.closed && p.active.Load() {
		p.drained.Wait()
	}
	err := p.err
	closed := p.closed
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if closed {
		return io.ErrClosedPipe
	}
	return nil
}

// Close terminates the pacer goroutine cleanly and waits for exit so Stream.Close()
// never races with txKey zeroization (0 goroutine leaks, 0 data races).
func (p *streamSlotPacer) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	p.active.Store(false)
	p.notFull.Broadcast()
	p.notEmpty.Broadcast()
	p.drained.Broadcast()
	p.mu.Unlock()
	<-p.doneCh
}

func (p *streamSlotPacer) failLocked(err error) {
	if p.err == nil {
		p.err = err
	}
	p.inFlight = false
	p.closed = true
	p.active.Store(false)
	p.notFull.Broadcast()
	p.notEmpty.Broadcast()
	p.drained.Broadcast()
}

func (p *streamSlotPacer) loop() {
	defer close(p.doneCh)
	defer p.markBypassDone()
	slotsEmitted := 0
	idleStreak := 0

	for {
		p.mu.Lock()
		if p.closed || p.s.closed.Load() {
			p.active.Store(false)
			p.drained.Broadcast()
			p.mu.Unlock()
			return
		}
		pending := len(p.buf)
		p.mu.Unlock()

		if p.s.morpher == nil {
			p.drainBypass()
			return
		}
		ev, keep := p.s.morpher.NextScheduledSlot(pending, time.Since(p.startedAt), slotsEmitted, idleStreak, p.cfg)
		if !keep {
			// ProfileBalanced exited its early classification window -> drain residual queue and switch to zero-delay bulk!
			p.drainBypass()
			return
		}

		if pending == 0 && !ev.EmitCover {
			// Quiet idle past MaxIdleCoverSlots: sleep at 0% CPU until new data arrives or Stream closes!
			p.mu.Lock()
			for len(p.buf) == 0 && !p.closed && !p.s.closed.Load() {
				p.notEmpty.Wait()
			}
			closedNow := p.closed || p.s.closed.Load()
			p.mu.Unlock()
			if closedNow {
				return
			}
			idleStreak = 0
			continue
		}

		if ev.Delay > 0 {
			if err := p.s.sleepCancellable(ev.Delay); err != nil {
				return
			}
		}

		// Re-check queue after slot timer fires (new data may have arrived during Delay!)
		p.s.wMu.Lock()
		if p.s.closed.Load() {
			p.s.wMu.Unlock()
			return
		}
		ov := p.s.activeOverhead()
		maxPay := maxCellSize - ov
		targetWire := ev.TargetWireLen
		if targetWire < ov {
			targetWire = ov
		}
		if targetWire > maxCellSize {
			targetWire = maxCellSize
		}
		targetPay := targetWire - ov
		if targetPay < 1 {
			targetPay = 1
		}
		if targetPay > maxPay {
			targetPay = maxPay
		}

		var chunk []byte
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			p.s.wMu.Unlock()
			return
		}
		if len(p.buf) > 0 {
			take := len(p.buf)
			if take > targetPay {
				take = targetPay
			}
			chunk = make([]byte, take)
			copy(chunk, p.buf[:take])
			rem := len(p.buf) - take
			if rem == 0 {
				p.buf = p.buf[:0]
			} else {
				copy(p.buf, p.buf[take:])
				p.buf = p.buf[:rem]
			}
			p.inFlight = true
			p.notFull.Broadcast()
		}
		p.mu.Unlock()

		var emitErr error
		if len(chunk) > 0 {
			if err := p.s.maybeRatchetLocked(); err != nil {
				emitErr = err
			} else {
				padLen := targetWire - ov - len(chunk)
				if padLen < 0 {
					padLen = 0
				}
				if avail := maxPay - len(chunk); padLen > avail {
					padLen = avail
				}
				emitErr = p.s.writeFrameLockedMode(flagData, chunk, padLen, true)
				if emitErr == nil {
					if p.s.morpher != nil {
						p.s.morpher.RecordScheduledDataCell(len(chunk), ov+len(chunk)+padLen)
					}
					p.s.txFrames++
					p.s.txEpochBytes += int64(len(chunk))
					p.s.TotalTxBytes.Add(int64(len(chunk)))
					p.s.ScheduledDataSlots.Add(1)
					slotsEmitted++
					idleStreak = 0
					if p.s.spqr != nil {
						emitErr = p.s.maybeEmitSPQRPCSCoverLocked(ov, true)
					}
				}
			}
		} else if ev.EmitCover {
			if err := p.s.maybeRatchetLocked(); err != nil {
				emitErr = err
			} else {
				covPad := targetWire - ov
				if covPad < 0 {
					covPad = 0
				}
				emitErr = p.s.writeFrameLockedMode(flagCover, nil, covPad, true)
				if emitErr == nil {
					p.s.morpher.RecordCoverCell(ov + covPad)
					p.s.txFrames++
					p.s.CoverCellsSent.Add(1)
					p.s.ScheduledCoverSlots.Add(1)
					slotsEmitted++
					idleStreak++
				}
			}
		}
		if len(chunk) > 0 {
			p.mu.Lock()
			p.inFlight = false
			if len(p.buf) == 0 {
				p.drained.Broadcast()
			}
			p.mu.Unlock()
		}
		p.s.wMu.Unlock()

		if emitErr != nil {
			p.mu.Lock()
			p.failLocked(emitErr)
			p.mu.Unlock()
			return
		}
	}
}

func (p *streamSlotPacer) drainBypass() {
	// CR-04 CRITICAL LOCK ORDER:
	//   1. Defer p.markBypassDone() FIRST so it closes AFTER p.s.wMu.Unlock() (LIFO).
	//   2. Acquire p.s.wMu BEFORE p.mu (matching loop() lock hierarchy s.wMu -> p.mu).
	//   3. Set p.active=false and pop residual bytes while holding BOTH s.wMu and p.mu.
	//   4. Release p.mu, flush rem under s.wMu, release s.wMu, then close p.bypassDone.
	// Callers in stream_io.go wait <-p.bypassDone BEFORE acquiring s.wMu -> zero reordering & zero deadlock!
	defer p.markBypassDone()

	p.s.wMu.Lock()
	defer p.s.wMu.Unlock()

	p.mu.Lock()
	p.active.Store(false)
	if p.closed || p.s.closed.Load() {
		p.inFlight = false
		p.drained.Broadcast()
		p.notFull.Broadcast()
		p.mu.Unlock()
		return
	}
	var rem []byte
	if len(p.buf) > 0 {
		rem = make([]byte, len(p.buf))
		copy(rem, p.buf)
		p.buf = p.buf[:0]
		p.inFlight = true
	}
	p.notFull.Broadcast()
	p.mu.Unlock()

	if len(rem) > 0 {
		if _, err := p.s.writeModeLocked(rem, true, false); err != nil {
			p.mu.Lock()
			p.failLocked(err)
			p.mu.Unlock()
			return
		}
	}

	p.mu.Lock()
	p.inFlight = false
	p.drained.Broadcast()
	p.mu.Unlock()
}
