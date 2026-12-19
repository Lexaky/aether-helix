package whitelist

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/fec"
)

// =============================================================================
// SHARED NET.CONN PRIMITIVES, GF(2^8) RLNC FEC, AND RELIABLE SACK-ARQ ENGINE
// =============================================================================

var (
	ErrTransportClosed = errors.New("whitelist transport closed")
	ErrDeadlineExceed  = &timeoutError{}
)

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

type wlAddr struct {
	network string
	addr    string
}

func (a wlAddr) Network() string { return a.network }
func (a wlAddr) String() string  { return a.addr }

// byteQueue implements a race-free, deadline-aware, bounded-compact FIFO stream
// buffer used to adapt message/packet/chunk transports into standard net.Conn.
type byteQueue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	readOff  int
	closed   bool
	closeErr error
	deadline time.Time
}

func newByteQueue() *byteQueue {
	q := &byteQueue{buf: make([]byte, 0, 32*1024)}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *byteQueue) Push(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	// Compact unread bytes when consumed prefix exceeds 64KB to prevent unbounded backing-array growth.
	if q.readOff > 65536 {
		rem := copy(q.buf, q.buf[q.readOff:])
		q.buf = q.buf[:rem]
		q.readOff = 0
	}
	q.buf = append(q.buf, data...)
	q.cond.Broadcast()
	q.mu.Unlock()
	return true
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

func (q *byteQueue) SetReadDeadline(t time.Time) {
	q.mu.Lock()
	q.deadline = t
	q.cond.Broadcast()
	q.mu.Unlock()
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
			return n, nil
		}
		if q.closed {
			return 0, q.closeErr
		}
		if !q.deadline.IsZero() {
			rem := time.Until(q.deadline)
			if rem <= 0 {
				return 0, ErrDeadlineExceed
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

// =============================================================================
// GF(2^8) ARITHMETIC — shares unified 4x-unrolled table from proto-lab/pkg/aether/fec!
// =============================================================================

func gfMul(a, b byte) byte                    { return fec.Mul(a, b) }
func gfInv(a byte) byte                       { return fec.Inv(a) }
func gfAddMul(dst []byte, c byte, src []byte) { fec.AddMul(dst, c, src) }
func gfScale(dst []byte, c byte)              { fec.Scale(dst, c) }

// rlncParityBlock builds a systematic GF(2^8) linear combination over up to 8 packets.
// Wire format: [1B count][count * (4B seq + 1B coeff)][2B combLen][combined bytes...]
func buildRLNCParity(seqs []uint32, payloads [][]byte, maxBytes int) []byte {
	n := len(seqs)
	if n == 0 || n != len(payloads) {
		return nil
	}
	if n > 8 {
		n = 8
		seqs = seqs[:n]
		payloads = payloads[:n]
	}
	hdrLen := 1 + n*5 + 2
	maxComb := maxBytes - hdrLen
	if maxComb < 8 {
		return nil
	}
	combLen := 0
	var usedSeqs []uint32
	var usedPay [][]byte
	for i := 0; i < n; i++ {
		// Store length-prefixed payload [2B len][data] so variable-length packets recover cleanly
		if len(payloads[i])+2 > maxComb {
			continue
		}
		usedSeqs = append(usedSeqs, seqs[i])
		usedPay = append(usedPay, payloads[i])
		if len(payloads[i])+2 > combLen {
			combLen = len(payloads[i]) + 2
		}
	}
	if len(usedSeqs) == 0 {
		return nil
	}
	hdrLen = 1 + len(usedSeqs)*5 + 2
	out := make([]byte, hdrLen+combLen)
	out[0] = byte(len(usedSeqs))
	comb := out[hdrLen:]
	var coeffs [8]byte
	_, _ = rand.Read(coeffs[:len(usedSeqs)])
	tmp := make([]byte, combLen)
	for i, pay := range usedPay {
		c := coeffs[i]
		if c == 0 {
			c = byte(i + 1)
		}
		off := 1 + i*5
		binary.BigEndian.PutUint32(out[off:off+4], usedSeqs[i])
		out[off+4] = c
		clear(tmp)
		binary.BigEndian.PutUint16(tmp[0:2], uint16(len(pay)))
		copy(tmp[2:], pay)
		gfAddMul(comb, c, tmp[:2+len(pay)])
	}
	binary.BigEndian.PutUint16(out[hdrLen-2:hdrLen], uint16(combLen))
	return out
}

type rlncEquation struct {
	coeffs map[uint32]byte
	rhs    []byte
}

// rlncDecoder performs GF(2^8) substitution and pivot elimination to recover lost packets at 0ms RTT.
type rlncDecoder struct {
	known   map[uint32][]byte // seq -> [2B len][payload]
	knownQ  []uint32
	eqs     []*rlncEquation
	maxKeep int
}

func newRLNCDecoder(maxKeep int) *rlncDecoder {
	if maxKeep <= 0 {
		maxKeep = 128
	}
	return &rlncDecoder{
		known:   make(map[uint32][]byte, maxKeep),
		maxKeep: maxKeep,
	}
}

func (d *rlncDecoder) AddSource(seq uint32, payload []byte) map[uint32][]byte {
	if _, ok := d.known[seq]; ok {
		return nil
	}
	vec := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(vec[0:2], uint16(len(payload)))
	copy(vec[2:], payload)
	d.storeKnown(seq, vec)
	return d.solve()
}

func (d *rlncDecoder) AddParity(wire []byte) map[uint32][]byte {
	if len(wire) < 4 {
		return nil
	}
	k := int(wire[0])
	if k == 0 || k > 8 {
		return nil
	}
	hdrLen := 1 + k*5 + 2
	if len(wire) < hdrLen {
		return nil
	}
	combLen := int(binary.BigEndian.Uint16(wire[hdrLen-2 : hdrLen]))
	if combLen < 2 || hdrLen+combLen > len(wire) {
		return nil
	}
	eq := &rlncEquation{
		coeffs: make(map[uint32]byte, k),
		rhs:    append([]byte(nil), wire[hdrLen:hdrLen+combLen]...),
	}
	for i := 0; i < k; i++ {
		off := 1 + i*5
		seq := binary.BigEndian.Uint32(wire[off : off+4])
		c := wire[off+4]
		if c != 0 {
			eq.coeffs[seq] ^= c
			if eq.coeffs[seq] == 0 {
				delete(eq.coeffs, seq)
			}
		}
	}
	d.substitute(eq)
	if len(eq.coeffs) == 0 {
		return nil
	}
	d.eqs = append(d.eqs, eq)
	if len(d.eqs) > 32 {
		d.eqs = d.eqs[len(d.eqs)-32:]
	}
	return d.solve()
}

func (d *rlncDecoder) storeKnown(seq uint32, vec []byte) {
	d.known[seq] = vec
	d.knownQ = append(d.knownQ, seq)
	for len(d.knownQ) > d.maxKeep {
		old := d.knownQ[0]
		d.knownQ = d.knownQ[1:]
		delete(d.known, old)
	}
}

func (d *rlncDecoder) substitute(eq *rlncEquation) {
	for seq, c := range eq.coeffs {
		if kv, ok := d.known[seq]; ok {
			if len(kv) > len(eq.rhs) {
				grown := make([]byte, len(kv))
				copy(grown, eq.rhs)
				eq.rhs = grown
			}
			gfAddMul(eq.rhs, c, kv)
			delete(eq.coeffs, seq)
		}
	}
}

func (d *rlncDecoder) solve() map[uint32][]byte {
	var recovered map[uint32][]byte
	for progress := true; progress; {
		progress = false
		kept := d.eqs[:0]
		for _, eq := range d.eqs {
			d.substitute(eq)
			if len(eq.coeffs) == 0 {
				continue
			}
			if len(eq.coeffs) == 1 {
				var seq uint32
				var c byte
				for s, v := range eq.coeffs {
					seq, c = s, v
				}
				inv := gfInv(c)
				gfScale(eq.rhs, inv)
				if len(eq.rhs) >= 2 {
					plen := int(binary.BigEndian.Uint16(eq.rhs[0:2]))
					if 2+plen <= len(eq.rhs) {
						d.storeKnown(seq, eq.rhs[:2+plen])
						if recovered == nil {
							recovered = make(map[uint32][]byte)
						}
						recovered[seq] = append([]byte(nil), eq.rhs[2:2+plen]...)
						progress = true
					}
				}
				continue
			}
			kept = append(kept, eq)
		}
		d.eqs = kept

		// 2-unknown Gaussian elimination fallback when rank == 2
		if !progress && len(d.eqs) >= 2 {
			for i := 0; i < len(d.eqs) && !progress; i++ {
				if len(d.eqs[i].coeffs) != 2 {
					continue
				}
				for j := i + 1; j < len(d.eqs) && !progress; j++ {
					if len(d.eqs[j].coeffs) != 2 {
						continue
					}
					// Check if both equations share the exact same 2 unknowns
					var s1, s2 uint32
					k := 0
					for s := range d.eqs[i].coeffs {
						if k == 0 {
							s1 = s
						} else {
							s2 = s
						}
						k++
					}
					c11, c12 := d.eqs[i].coeffs[s1], d.eqs[i].coeffs[s2]
					c21, ok1 := d.eqs[j].coeffs[s1]
					c22, ok2 := d.eqs[j].coeffs[s2]
					if !ok1 || !ok2 {
						continue
					}
					det := gfMul(c11, c22) ^ gfMul(c12, c21)
					if det == 0 {
						continue
					}
					// Eliminate s1 from eq[j]
					factor := gfMul(c21, gfInv(c11))
					if len(d.eqs[i].rhs) > len(d.eqs[j].rhs) {
						g := make([]byte, len(d.eqs[i].rhs))
						copy(g, d.eqs[j].rhs)
						d.eqs[j].rhs = g
					}
					gfAddMul(d.eqs[j].rhs, factor, d.eqs[i].rhs)
					delete(d.eqs[j].coeffs, s1)
					d.eqs[j].coeffs[s2] = c22 ^ gfMul(factor, c12)
					progress = true
				}
			}
		}
	}
	return recovered
}

// =============================================================================
// RELIABLE SACK-ARQ + GF(2^8) FEC STREAM ENGINE OVER LOSSY DATAGRAMS
// Powers Helix-TURN (DTLS), Helix-SFU (VP8-RTP), and Helix-Slipstream (DNS).
// =============================================================================

const (
	rdTypeData   byte = 0x01
	rdTypeACK    byte = 0x02
	rdTypeParity byte = 0x03
	rdTypeFIN    byte = 0x04

	// Wire header: [1B type][4B seq][4B ackBase][8B sackMask][2B payLen] = 19 bytes
	rdHdrSize = 19
)

type rdPacket struct {
	seq     uint32
	payload []byte
	sentAt  time.Time
	retries int
}

// ReliableDgramConfig tunes the SACK-ARQ + optional GF(2^8) FEC engine.
type ReliableDgramConfig struct {
	MaxPayload   int           // Max payload per datagram excluding 19B header (default 1100)
	WindowSize   int           // Max unacked in-flight packets (default 64)
	InitialRTO   time.Duration // Retransmission timeout (default 120ms)
	ParityEvery  int           // Emit 1 GF(2^8) RLNC parity packet every N data packets (0=off, e.g. 4)
	LocalAddr    net.Addr
	RemoteAddr   net.Addr
	SendDatagram func([]byte) error
	OnClose      func() error
}

// ReliableDgramConn turns an unreliable, potentially reordering datagram transport
// into a high-speed, race-free, ordered net.Conn with 64-bit SACK + GF(2^8) FEC.
type ReliableDgramConn struct {
	cfg ReliableDgramConfig

	txMu      sync.Mutex
	txCond    *sync.Cond
	nextSeq   uint32
	sendBase  uint32
	inflight  map[uint32]*rdPacket
	fecBatchS []uint32
	fecBatchP [][]byte
	txClosed  bool

	rxMu        sync.Mutex
	rxNext      uint32
	rxFinSeq    uint32 // 0 = no FIN received yet; close rxQueue ONLY when rxNext >= rxFinSeq!
	rxReorder   map[uint32][]byte
	rxFEC       *rlncDecoder
	rxQueue     *byteQueue
	ackDirty    bool
	rxUnacked   int
	writeDeadln time.Time

	closed    atomic.Bool
	stopCh    chan struct{}
	closeOnce sync.Once

	// Telemetry
	PktsSent       atomic.Int64
	PktsRetransmit atomic.Int64
	PktsFECSent    atomic.Int64
	PktsFECRecov   atomic.Int64
}

func NewReliableDgramConn(cfg ReliableDgramConfig) *ReliableDgramConn {
	if cfg.MaxPayload <= 0 {
		cfg.MaxPayload = 1100
	}
	if cfg.WindowSize <= 0 || cfg.WindowSize > 64 {
		cfg.WindowSize = 64
	}
	if cfg.InitialRTO <= 0 {
		cfg.InitialRTO = 120 * time.Millisecond
	}
	if cfg.LocalAddr == nil {
		cfg.LocalAddr = wlAddr{"wl-dgram", "local"}
	}
	if cfg.RemoteAddr == nil {
		cfg.RemoteAddr = wlAddr{"wl-dgram", "remote"}
	}
	c := &ReliableDgramConn{
		cfg:       cfg,
		nextSeq:   1,
		sendBase:  1,
		inflight:  make(map[uint32]*rdPacket, cfg.WindowSize),
		rxNext:    1,
		rxReorder: make(map[uint32][]byte, cfg.WindowSize),
		rxFEC:     newRLNCDecoder(128),
		rxQueue:   newByteQueue(),
		stopCh:    make(chan struct{}),
	}
	c.txCond = sync.NewCond(&c.txMu)
	go c.retxAndAckLoop()
	return c
}

func (c *ReliableDgramConn) encodeFrame(typ byte, seq uint32, ackBase uint32, sackMask uint64, payload []byte) []byte {
	pkt := make([]byte, rdHdrSize+len(payload))
	pkt[0] = typ
	binary.BigEndian.PutUint32(pkt[1:5], seq)
	binary.BigEndian.PutUint32(pkt[5:9], ackBase)
	binary.BigEndian.PutUint64(pkt[9:17], sackMask)
	binary.BigEndian.PutUint16(pkt[17:19], uint16(len(payload)))
	copy(pkt[rdHdrSize:], payload)
	return pkt
}

func (c *ReliableDgramConn) currentAckStateLocked() (uint32, uint64) {
	ackBase := c.rxNext
	var mask uint64
	for seq := range c.rxReorder {
		if seq > ackBase {
			delta := seq - ackBase - 1
			if delta < 64 {
				mask |= 1 << delta
			}
		}
	}
	return ackBase, mask
}

// FeedDatagram delivers one raw incoming datagram from the underlying carrier into the ARQ+FEC state machine.
func (c *ReliableDgramConn) FeedDatagram(raw []byte) {
	if len(raw) < rdHdrSize || c.closed.Load() {
		return
	}
	typ := raw[0]
	seq := binary.BigEndian.Uint32(raw[1:5])
	ackBase := binary.BigEndian.Uint32(raw[5:9])
	sackMask := binary.BigEndian.Uint64(raw[9:17])
	plen := int(binary.BigEndian.Uint16(raw[17:19]))
	if rdHdrSize+plen > len(raw) {
		return
	}
	payload := raw[rdHdrSize : rdHdrSize+plen]

	// 1. Process piggybacked ACK + 64-bit SACK bitmap
	c.processAck(ackBase, sackMask)

	// 2. Process payload by type
	switch typ {
	case rdTypeACK:
		return
	case rdTypeFIN:
		c.rxMu.Lock()
		if seq == 0 {
			c.rxQueue.Close(io.EOF)
		} else {
			c.rxFinSeq = seq
			c.drainOrderedLocked()
		}
		c.rxMu.Unlock()
		return
	case rdTypeData:
		if seq == 0 {
			return
		}
		var sendAckNow bool
		var ackB uint32
		var ackM uint64
		c.rxMu.Lock()
		if seq >= c.rxNext && seq-c.rxNext < 512 { // S1 DoS cap: reject far-future sequence jump!
			if _, dup := c.rxReorder[seq]; !dup && len(c.rxReorder) < 512 {
				cp := append([]byte(nil), payload...)
				c.rxReorder[seq] = cp
				if c.cfg.ParityEvery > 0 {
					if rec := c.rxFEC.AddSource(seq, cp); len(rec) > 0 {
						c.ingestRecoveredLocked(rec)
					}
				}
			}
			c.drainOrderedLocked()
		}
		c.ackDirty = true
		c.rxUnacked++
		if c.rxUnacked >= 4 || len(c.rxReorder) > 0 {
			ackB, ackM = c.currentAckStateLocked()
			c.ackDirty = false
			c.rxUnacked = 0
			sendAckNow = true
		}
		c.rxMu.Unlock()
		if sendAckNow && c.cfg.SendDatagram != nil {
			_ = c.cfg.SendDatagram(c.encodeFrame(rdTypeACK, 0, ackB, ackM, nil))
		}

	case rdTypeParity:
		c.rxMu.Lock()
		if rec := c.rxFEC.AddParity(payload); len(rec) > 0 {
			c.ingestRecoveredLocked(rec)
			c.drainOrderedLocked()
			c.ackDirty = true
		}
		c.rxMu.Unlock()
	}
}

func (c *ReliableDgramConn) ingestRecoveredLocked(rec map[uint32][]byte) {
	for rseq, rpay := range rec {
		if rseq >= c.rxNext {
			if _, dup := c.rxReorder[rseq]; !dup {
				c.rxReorder[rseq] = rpay
				c.PktsFECRecov.Add(1)
			}
		}
	}
}

func (c *ReliableDgramConn) drainOrderedLocked() {
	for {
		pay, ok := c.rxReorder[c.rxNext]
		if !ok {
			break
		}
		delete(c.rxReorder, c.rxNext)
		c.rxNext++
		c.rxQueue.Push(pay)
	}
	if c.rxFinSeq > 0 && c.rxNext >= c.rxFinSeq {
		c.rxQueue.Close(io.EOF)
	}
}

func (c *ReliableDgramConn) processAck(ackBase uint32, sackMask uint64) {
	c.txMu.Lock()
	changed := false
	if ackBase > c.sendBase {
		for s := c.sendBase; s < ackBase; s++ {
			if _, ok := c.inflight[s]; ok {
				delete(c.inflight, s)
				changed = true
			}
		}
		c.sendBase = ackBase
	}
	if sackMask != 0 {
		for bit := uint32(0); bit < 64; bit++ {
			if (sackMask & (1 << bit)) != 0 {
				s := ackBase + 1 + bit
				if _, ok := c.inflight[s]; ok {
					delete(c.inflight, s)
					changed = true
				}
			}
		}
	}
	if changed {
		c.txCond.Broadcast()
	}
	c.txMu.Unlock()
}

func (c *ReliableDgramConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, ErrTransportClosed
	}
	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > c.cfg.MaxPayload {
			chunkLen = c.cfg.MaxPayload
		}
		chunk := append([]byte(nil), p[:chunkLen]...)

		c.txMu.Lock()
		for !c.txClosed && len(c.inflight) >= c.cfg.WindowSize {
			if !c.writeDeadln.IsZero() {
				rem := time.Until(c.writeDeadln)
				if rem <= 0 {
					c.txMu.Unlock()
					return written, ErrDeadlineExceed
				}
				t := time.AfterFunc(rem, func() {
					c.txMu.Lock()
					c.txCond.Broadcast()
					c.txMu.Unlock()
				})
				c.txCond.Wait()
				t.Stop()
				continue
			}
			c.txCond.Wait()
		}
		if c.txClosed {
			c.txMu.Unlock()
			return written, ErrTransportClosed
		}
		seq := c.nextSeq
		c.nextSeq++
		pkt := &rdPacket{seq: seq, payload: chunk, sentAt: time.Now()}
		c.inflight[seq] = pkt

		var parityWire []byte
		if c.cfg.ParityEvery > 0 {
			c.fecBatchS = append(c.fecBatchS, seq)
			c.fecBatchP = append(c.fecBatchP, chunk)
			if len(c.fecBatchS) >= c.cfg.ParityEvery {
				// C3 Audit Fix: allow 48B extra for RLNC header so full-MTU data chunks are protected at 0ms RTT!
				parityWire = buildRLNCParity(c.fecBatchS, c.fecBatchP, c.cfg.MaxPayload+48)
				c.fecBatchS = c.fecBatchS[:0]
				c.fecBatchP = c.fecBatchP[:0]
			}
		}
		c.txMu.Unlock()

		c.rxMu.Lock()
		ackB, ackM := c.currentAckStateLocked()
		c.ackDirty = false
		c.rxUnacked = 0
		c.rxMu.Unlock()

		if err := c.cfg.SendDatagram(c.encodeFrame(rdTypeData, seq, ackB, ackM, chunk)); err != nil {
			return written, err
		}
		c.PktsSent.Add(1)
		if len(parityWire) > 0 {
			if err := c.cfg.SendDatagram(c.encodeFrame(rdTypeParity, 0, ackB, ackM, parityWire)); err == nil {
				c.PktsFECSent.Add(1)
			}
		}
		p = p[chunkLen:]
		written += chunkLen
	}
	return written, nil
}

func (c *ReliableDgramConn) retxAndAckLoop() {
	tickInterval := c.cfg.InitialRTO / 4
	if tickInterval < 8*time.Millisecond {
		tickInterval = 8 * time.Millisecond
	}
	if tickInterval > 40*time.Millisecond {
		tickInterval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			// Flush delayed ACK if dirty
			var ackNeeded bool
			var ackB uint32
			var ackM uint64
			c.rxMu.Lock()
			if c.ackDirty {
				ackB, ackM = c.currentAckStateLocked()
				c.ackDirty = false
				c.rxUnacked = 0
				ackNeeded = true
			}
			c.rxMu.Unlock()
			if ackNeeded && c.cfg.SendDatagram != nil {
				_ = c.cfg.SendDatagram(c.encodeFrame(rdTypeACK, 0, ackB, ackM, nil))
			}

			// Retransmit expired in-flight packets with capped exponential backoff
			var toRetx []*rdPacket
			c.txMu.Lock()
			for _, pkt := range c.inflight {
				rto := c.cfg.InitialRTO << min(pkt.retries, 3)
				if now.Sub(pkt.sentAt) >= rto {
					pkt.sentAt = now
					pkt.retries++
					toRetx = append(toRetx, pkt)
				}
			}
			c.txMu.Unlock()

			if len(toRetx) > 0 && c.cfg.SendDatagram != nil {
				c.rxMu.Lock()
				ab, am := c.currentAckStateLocked()
				c.rxMu.Unlock()
				for _, pkt := range toRetx {
					_ = c.cfg.SendDatagram(c.encodeFrame(rdTypeData, pkt.seq, ab, am, pkt.payload))
					c.PktsRetransmit.Add(1)
				}
			}
		}
	}
}

func (c *ReliableDgramConn) Read(p []byte) (int, error) { return c.rxQueue.Read(p) }

func (c *ReliableDgramConn) Close() error {
	var retErr error
	c.closeOnce.Do(func() {
		// Gracefully wait up to 1.5s for in-flight reliable packets to be ACKed before tearing down carrier!
		drainDeadline := time.Now().Add(1500 * time.Millisecond)
		c.txMu.Lock()
		c.txClosed = true
		finSeq := c.nextSeq
		c.nextSeq++
		for len(c.inflight) > 0 && time.Now().Before(drainDeadline) {
			t := time.AfterFunc(25*time.Millisecond, func() {
				c.txMu.Lock()
				c.txCond.Broadcast()
				c.txMu.Unlock()
			})
			c.txCond.Wait()
			t.Stop()
		}
		c.txCond.Broadcast()
		c.txMu.Unlock()

		if c.cfg.SendDatagram != nil {
			c.rxMu.Lock()
			ab, am := c.currentAckStateLocked()
			c.rxMu.Unlock()
			_ = c.cfg.SendDatagram(c.encodeFrame(rdTypeFIN, finSeq, ab, am, nil))
		}
		c.closed.Store(true)
		close(c.stopCh)
		c.rxQueue.Close(io.EOF)
		if c.cfg.OnClose != nil {
			retErr = c.cfg.OnClose()
		}
	})
	return retErr
}

func (c *ReliableDgramConn) LocalAddr() net.Addr  { return c.cfg.LocalAddr }
func (c *ReliableDgramConn) RemoteAddr() net.Addr { return c.cfg.RemoteAddr }
func (c *ReliableDgramConn) SetReadDeadline(t time.Time) error {
	c.rxQueue.SetReadDeadline(t)
	return nil
}
func (c *ReliableDgramConn) SetWriteDeadline(t time.Time) error {
	c.txMu.Lock()
	c.writeDeadln = t
	c.txCond.Broadcast()
	c.txMu.Unlock()
	return nil
}
func (c *ReliableDgramConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
