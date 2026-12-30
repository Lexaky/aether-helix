package udpsidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// Phase C (Mode 2): Brutal-Like Paced Reliable UDP Bulk Stream
//
// Designed for lossy mobile LTE channels (3-15% packet loss where TCP collapses):
//   - Hysteria 2 Brutal CC formula: effectiveRate = targetBps / (1 - min(loss, 0.35))
//     with smooth token-bucket pacing (capped at 1.5x targetBps to avoid ISP self-DoS).
//   - Selective Repeat ARQ: cumulative ACK + 64-bit SACK bitmap + fast retransmit.
//   - Adaptive GF(2^8) proactive FEC (recovers single losses at 0 RTT when loss >= 2%).
//   - Implements io.ReadWriteCloser cleanly with bounded RX/TX windows.
// =============================================================================

const (
	bulkMaxChunkBytes      = 1120 // Keeps total UDP datagram comfortably <= 1220B (no IP fragmentation)
	bulkMaxWindowPkts      = 256  // Max in-flight packets (~280 KB window)
	bulkDefaultTargetMB    = 50   // Default 50 Mbps target when enabled with <=0
	bulkMinRTO             = 40 * time.Millisecond
	bulkMaxRTO             = 1200 * time.Millisecond
	bulkAckInterval        = 12 * time.Millisecond
	bulkMaxRxReadyBytes    = 2 << 20 // 2 MiB RX buffer backpressure cap (TR-04)
	bulkMaxRxOOOBytes      = 2 << 20 // 2 MiB out-of-order RX cap (TR-04)
	bulkDefaultMaxRetx     = 15      // Max RTO retransmissions before closing dead stream (TR-04)
	bulkDefaultIdleTO      = 60 * time.Second
	bulkMaxFastRetxPerTick = 8             // R2-NC-09: cap fast-retransmit bursts per ACK/wake
	ackFlagZeroWindow      = uint16(0x8000) // R2-NC-09: explicit RX zero-window backpressure flag in ACK
)

type bulkTxSlot struct {
	seq             uint32
	data            []byte
	sentAt          time.Time
	retries         int
	oooHints        int
	fastRetxPending bool
}

// RateController maps per-ACK CCState telemetry into safety-shielded pacing and FEC controls.
type RateController interface {
	Step(CCState) CCAction
}

// BulkConfig tunes the paced reliable UDP bulk stream.
type BulkConfig struct {
	TargetMbps    int            // Target send throughput in Mbps (e.g. 50 or 100)
	EnableFEC     bool           // Enable adaptive Hybrid GF(2^8) Block + SW-RLNC proactive parity
	DisableRLCC   bool           // Optional: force legacy fixed Brutal formula instead of adaptive CC
	DisableSWRLNC bool           // Optional: force legacy block-only FEC instead of Hybrid SW-RLNC
	Controller    RateController // Optional custom RateController (defaults to NewOlympusController)
	MaxRetries    int            // Optional max RTO retries before closing dead stream (default 15)
	IdleTimeout   time.Duration  // Optional idle timeout before closing stream (default 60s)
	MaxRxBytes    int            // Optional rxReady backpressure byte cap (default 2 MiB)
	OnClose       func()         // Optional callback invoked once upon stream Close()
}

// BulkStream implements a lossless, ordered io.ReadWriteCloser over an unreliable UDP packet transport
// using Olympus RL-CC (or Brutal) pacing, Selective Repeat SACK, and Hybrid Block + SW-RLNC FEC.
type BulkStream struct {
	flowID        uint32
	sendRaw       func(pktType byte, flowID, subSeq uint32, payload []byte) error
	targetBps     float64
	enableFEC     bool
	disableSWRLNC bool
	fecEnc        *fecEncoder
	fecDec        *fecDecoder
	hybridFEC     *HybridFECController
	rlncDec       *SWRLNCDecoder
	rlcc          RateController
	maxRetries    int
	idleTimeout   time.Duration
	maxRxBytes    int
	onClose       func()
	lastActNs     atomic.Int64

	// TX state
	txMu           sync.Mutex
	txCond         *sync.Cond
	writeDeadline  atomic.Int64 // unix nanos, 0 = none
	writeTimer     *time.Timer
	nextTxSeq      uint32 // starts at 1
	txBase         uint32 // oldest unacked seq
	unacked        map[uint32]*bulkTxSlot
	lossPermille   atomic.Int32 // 0..350 (0%..35% clamped loss telemetry)
	peerZeroWin    atomic.Bool  // R2-NC-09: peer signaled RX buffer saturation
	peerZeroWinNs  atomic.Int64 // unix nanos of last zero-window ACK
	srttUs         atomic.Int64 // smoothed RTT in microseconds
	minRTTUs       atomic.Int64 // windowed minimum RTT in microseconds (10s BBR-style handover window)
	minRTTAtUnix   atomic.Int64 // unix seconds when minRTTUs was last refreshed
	rlPacingMilli  atomic.Int64 // Olympus RL-CC pacing multiplier * 1000 (default 1000)
	rlccActive     atomic.Bool  // true once Olympus RL-CC has stepped on live ACK telemetry
	paceNextNs     int64
	retxWakeCh     chan struct{} // R2-NC-09: wakes maintenanceLoop for capped fast-retransmits off readLoop

	// RX state
	rxMu         sync.Mutex
	rxCond       *sync.Cond
	readDeadline atomic.Int64 // unix nanos, 0 = none
	readTimer    *time.Timer
	rxNext       uint32 // next contiguous seq expected (starts at 1)
	rxOOO        map[uint32][]byte
	rxOOOBytes   int
	rxReady      bytes.Buffer
	rxTotal      atomic.Uint64
	rxLostEst    atomic.Uint64
	rxMaxSeen    uint32
	ackDirty     atomic.Bool

	// Telemetry
	PktsSent      atomic.Int64
	PktsRetx      atomic.Int64
	PktsRecv      atomic.Int64
	FECRecovered  atomic.Int64

	closed    chan struct{}
	closeOnce sync.Once
	peerEOF   atomic.Bool
}

// NewBulkStream creates a Brutal-paced reliable UDP stream bound to flowID and a raw UDP packet emitter.
func NewBulkStream(flowID uint32, cfg BulkConfig, sendRaw func(pktType byte, flowID, subSeq uint32, payload []byte) error) *BulkStream {
	mbps := cfg.TargetMbps
	if mbps <= 0 {
		mbps = bulkDefaultTargetMB
	}
	if mbps > 500 {
		mbps = 500
	}
	maxRetx := cfg.MaxRetries
	if maxRetx <= 0 {
		maxRetx = bulkDefaultMaxRetx
	}
	idleTO := cfg.IdleTimeout
	if idleTO <= 0 {
		idleTO = bulkDefaultIdleTO
	}
	maxRx := cfg.MaxRxBytes
	if maxRx <= 0 {
		maxRx = bulkMaxRxReadyBytes
	}
	bs := &BulkStream{
		flowID:        flowID,
		sendRaw:       sendRaw,
		targetBps:     float64(mbps) * 1_000_000.0 / 8.0,
		enableFEC:     cfg.EnableFEC,
		disableSWRLNC: cfg.DisableSWRLNC,
		fecEnc:        newFECEncoder(6),
		fecDec:        newFECDecoderWithMax(256, bulkMaxChunkBytes),
		hybridFEC:     NewHybridFECController(),
		rlncDec:       NewSWRLNCDecoderWithMax(256, bulkMaxChunkBytes),
		maxRetries:    maxRetx,
		idleTimeout:   idleTO,
		maxRxBytes:    maxRx,
		onClose:       cfg.OnClose,
		nextTxSeq:     1,
		txBase:        1,
		unacked:       make(map[uint32]*bulkTxSlot, 128),
		retxWakeCh:    make(chan struct{}, 1),
		rxNext:        1,
		rxOOO:         make(map[uint32][]byte, 128),
		closed:        make(chan struct{}),
	}
	bs.lastActNs.Store(time.Now().UnixNano())
	if !cfg.DisableRLCC {
		if cfg.Controller != nil {
			bs.rlcc = cfg.Controller
		} else {
			bs.rlcc = NewOlympusController()
		}
	}
	bs.srttUs.Store(60_000) // initial 60ms SRTT estimate
	bs.rlPacingMilli.Store(1000)
	bs.txCond = sync.NewCond(&bs.txMu)
	bs.rxCond = sync.NewCond(&bs.rxMu)
	go bs.maintenanceLoop()
	return bs
}

// EffectiveRateBps returns the current Olympus RL-CC (or cold-start Brutal) pacing rate in bytes/sec.
func (b *BulkStream) EffectiveRateBps() float64 {
	if b.rlcc != nil && b.rlccActive.Load() {
		mult := float64(b.rlPacingMilli.Load()) / 1000.0
		if mult < 0.35 {
			mult = 0.35
		}
		if mult > 1.50 {
			mult = 1.50
		}
		return b.targetBps * mult
	}
	loss := float64(b.lossPermille.Load()) / 1000.0
	if loss < 0 {
		loss = 0
	}
	if loss > 0.35 {
		loss = 0.35
	}
	mult := 1.0 / (1.0 - loss)
	if mult > 1.5 {
		mult = 1.5
	}
	return b.targetBps * mult
}

// FECMode returns the currently active Hybrid Block / SW-RLNC FEC regime.
func (b *BulkStream) FECMode() HybridFECMode {
	if b == nil || b.hybridFEC == nil {
		return HybridFECModeOff
	}
	return b.hybridFEC.Mode()
}

// SetDeadline sets both read and write deadlines associated with the stream.
func (b *BulkStream) SetDeadline(t time.Time) error {
	if err := b.SetReadDeadline(t); err != nil {
		return err
	}
	return b.SetWriteDeadline(t)
}

// SetReadDeadline sets the deadline for future Read calls and any currently-blocked Read call.
func (b *BulkStream) SetReadDeadline(t time.Time) error {
	b.rxMu.Lock()
	if b.readTimer != nil {
		b.readTimer.Stop()
		b.readTimer = nil
	}
	if t.IsZero() {
		b.readDeadline.Store(0)
	} else {
		b.readDeadline.Store(t.UnixNano())
		d := time.Until(t)
		if d <= 0 {
			b.rxCond.Broadcast()
		} else {
			b.readTimer = time.AfterFunc(d, func() {
				b.rxMu.Lock()
				b.rxCond.Broadcast()
				b.rxMu.Unlock()
			})
		}
	}
	b.rxMu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future Write calls and any currently-blocked Write call.
func (b *BulkStream) SetWriteDeadline(t time.Time) error {
	b.txMu.Lock()
	if b.writeTimer != nil {
		b.writeTimer.Stop()
		b.writeTimer = nil
	}
	if t.IsZero() {
		b.writeDeadline.Store(0)
	} else {
		b.writeDeadline.Store(t.UnixNano())
		d := time.Until(t)
		if d <= 0 {
			b.txCond.Broadcast()
		} else {
			b.writeTimer = time.AfterFunc(d, func() {
				b.txMu.Lock()
				b.txCond.Broadcast()
				b.txMu.Unlock()
			})
		}
	}
	b.txMu.Unlock()
	return nil
}

func (b *BulkStream) paceWait(pktBytes int) error {
	rate := b.EffectiveRateBps()
	if rate <= 0 {
		return nil
	}
	intervalNs := int64(float64(pktBytes) / rate * 1e9)
	if intervalNs <= 0 {
		return nil
	}
	now := time.Now().UnixNano()
	if dl := b.writeDeadline.Load(); dl > 0 && now >= dl {
		return os.ErrDeadlineExceeded
	}
	b.txMu.Lock()
	if b.paceNextNs < now-int64(4*time.Millisecond) {
		b.paceNextNs = now
	}
	waitNs := b.paceNextNs - now
	b.paceNextNs += intervalNs
	b.txMu.Unlock()

	if waitNs > 150_000 { // only sleep when >= 0.15ms to avoid timer jitter overhead
		if dl := b.writeDeadline.Load(); dl > 0 {
			rem := dl - now
			if rem <= 0 {
				return os.ErrDeadlineExceeded
			}
			if waitNs > rem {
				waitNs = rem
			}
		}
		t := time.NewTimer(time.Duration(waitNs))
		select {
		case <-t.C:
			if dl := b.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				return os.ErrDeadlineExceeded
			}
		case <-b.closed:
			t.Stop()
			return io.ErrClosedPipe
		}
	}
	return nil
}

func (b *BulkStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		select {
		case <-b.closed:
			return written, io.ErrClosedPipe
		default:
		}
		if dl := b.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
			return written, os.ErrDeadlineExceeded
		}
		end := written + bulkMaxChunkBytes
		if end > len(p) {
			end = len(p)
		}
		chunk := make([]byte, end-written)
		copy(chunk, p[written:end])

		// Wait if TX window is full before pacing.
		b.txMu.Lock()
		for len(b.unacked) >= bulkMaxWindowPkts {
			select {
			case <-b.closed:
				b.txMu.Unlock()
				return written, io.ErrClosedPipe
			default:
			}
			if dl := b.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				b.txMu.Unlock()
				return written, os.ErrDeadlineExceeded
			}
			b.txCond.Wait()
		}
		b.txMu.Unlock()

		// R2-NC-09: Enforce paceWait and write deadline BEFORE allocating seq & inserting into b.unacked,
		// so a timed-out/canceled Write NEVER leaves unwritten bytes for maintenanceLoop to transmit!
		if err := b.paceWait(len(chunk) + wireHeaderLen + aeadTagLen); err != nil {
			return written, err
		}

		b.txMu.Lock()
		for len(b.unacked) >= bulkMaxWindowPkts {
			select {
			case <-b.closed:
				b.txMu.Unlock()
				return written, io.ErrClosedPipe
			default:
			}
			if dl := b.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				b.txMu.Unlock()
				return written, os.ErrDeadlineExceeded
			}
			b.txCond.Wait()
		}
		select {
		case <-b.closed:
			b.txMu.Unlock()
			return written, io.ErrClosedPipe
		default:
		}
		if dl := b.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
			b.txMu.Unlock()
			return written, os.ErrDeadlineExceeded
		}
		seq := b.nextTxSeq
		b.nextTxSeq++
		slot := &bulkTxSlot{
			seq:    seq,
			data:   chunk,
			sentAt: time.Now(),
		}
		b.unacked[seq] = slot
		b.txMu.Unlock()
		b.lastActNs.Store(time.Now().UnixNano())

		if err := b.sendRaw(pktBulkData, b.flowID, seq, chunk); err != nil {
			return written, err
		}
		b.PktsSent.Add(1)

		// Proactive Hybrid GF(2^8) Block / SW-RLNC FEC (arXiv:2610.28097 + 2610.35649).
		if b.enableFEC {
			if !b.disableSWRLNC && b.hybridFEC != nil {
				if isRLNC, gid, repair, ready := b.hybridFEC.OnSourceSent(seq, chunk); ready {
					_ = b.paceWait(len(repair) + wireHeaderLen + aeadTagLen)
					if isRLNC {
						_ = b.sendRaw(pktBulkRLNC, b.flowID, gid, repair)
					} else {
						_ = b.sendRaw(pktBulkFEC, b.flowID, gid, repair)
					}
				}
			} else {
				lp := b.lossPermille.Load()
				if lp >= 20 {
					if lp >= 100 {
						b.fecEnc.SetGroupSize(4)
					} else {
						b.fecEnc.SetGroupSize(6)
					}
					if gid, parity, ready := b.fecEnc.AddData(seq, chunk); ready {
						_ = b.paceWait(len(parity) + wireHeaderLen + aeadTagLen)
						_ = b.sendRaw(pktBulkFEC, b.flowID, gid, parity)
					}
				}
			}
		}
		written = end
	}
	return written, nil
}

func (b *BulkStream) drainRxOOOLocked() (advanced bool, rxFloor uint32) {
	for {
		nextChunk, ok := b.rxOOO[b.rxNext]
		if !ok {
			break
		}
		if b.rxReady.Len() > 0 && b.rxReady.Len()+len(nextChunk) > b.maxRxBytes {
			break
		}
		delete(b.rxOOO, b.rxNext)
		b.rxOOOBytes -= len(nextChunk)
		if b.rxOOOBytes < 0 {
			b.rxOOOBytes = 0
		}
		_, _ = b.rxReady.Write(nextChunk)
		b.rxNext++
		advanced = true
	}
	return advanced, b.rxNext
}

func (b *BulkStream) Read(p []byte) (int, error) {
	b.rxMu.Lock()
	adv0, floor0 := b.drainRxOOOLocked()
	for b.rxReady.Len() == 0 {
		if dl := b.readDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
			b.rxMu.Unlock()
			if adv0 && b.rlncDec != nil {
				b.rlncDec.AdvanceDeliveryFloor(floor0)
			}
			return 0, os.ErrDeadlineExceeded
		}
		if b.peerEOF.Load() {
			b.rxMu.Unlock()
			if adv0 && b.rlncDec != nil {
				b.rlncDec.AdvanceDeliveryFloor(floor0)
			}
			return 0, io.EOF
		}
		select {
		case <-b.closed:
			b.rxMu.Unlock()
			if adv0 && b.rlncDec != nil {
				b.rlncDec.AdvanceDeliveryFloor(floor0)
			}
			return 0, io.EOF
		default:
		}
		b.rxCond.Wait()
		if a, f := b.drainRxOOOLocked(); a {
			adv0 = true
			floor0 = f
		}
	}
	wasHigh := b.rxReady.Len() >= b.maxRxBytes*3/4
	n, err := b.rxReady.Read(p)
	adv1, floor1 := b.drainRxOOOLocked()
	nowLow := b.rxReady.Len() <= b.maxRxBytes/2
	b.rxMu.Unlock()

	if n > 0 {
		b.lastActNs.Store(time.Now().UnixNano())
	}
	if adv1 {
		b.ackDirty.Store(true)
		if b.rlncDec != nil {
			b.rlncDec.AdvanceDeliveryFloor(floor1)
		}
	} else if adv0 {
		b.ackDirty.Store(true)
		if b.rlncDec != nil {
			b.rlncDec.AdvanceDeliveryFloor(floor0)
		}
	} else if wasHigh && nowLow {
		b.ackDirty.Store(true)
	}
	return n, err
}

// HandlePacket ingests an incoming decrypted bulk UDP packet (Data, FEC, ACK, or Close).
func (b *BulkStream) HandlePacket(pkt Packet) {
	switch pkt.Type {
	case pktBulkData:
		b.onDataPacket(pkt.SubSeq, pkt.Payload)
	case pktBulkFEC:
		if b.fecDec != nil {
			if seq, rec, ok := b.fecDec.Recover(pkt.Payload); ok {
				b.FECRecovered.Add(1)
				b.onDataPacket(seq, rec)
			}
		}
	case pktBulkRLNC:
		if b.rlncDec != nil {
			for _, rp := range b.rlncDec.AddCoded(pkt.Payload) {
				b.FECRecovered.Add(1)
				b.onDataPacket(rp.Seq, rp.Data)
			}
		}
	case pktBulkACK:
		b.onAckPacket(pkt.Payload)
	case pktBulkClose:
		b.peerEOF.Store(true)
		b.rxMu.Lock()
		b.rxCond.Broadcast()
		b.rxMu.Unlock()
	}
}

func (b *BulkStream) onDataPacket(seq uint32, data []byte) {
	if seq == 0 || len(data) > maxUDPPayload {
		return
	}
	b.lastActNs.Store(time.Now().UnixNano())
	if b.fecDec != nil {
		b.fecDec.RecordData(seq, data)
	}
	var cascaded []RecoveredPacket
	if b.rlncDec != nil {
		cascaded = b.rlncDec.AddSource(seq, data)
	}
	b.PktsRecv.Add(1)
	b.ackDirty.Store(true)

	b.rxMu.Lock()
	if seq > b.rxMaxSeen {
		if b.rxMaxSeen > 0 && seq > b.rxMaxSeen+1 {
			b.rxLostEst.Add(uint64(seq - b.rxMaxSeen - 1))
		}
		b.rxMaxSeen = seq
	}
	b.rxTotal.Add(1)

	if seq < b.rxNext {
		b.rxMu.Unlock()
		for _, rp := range cascaded {
			b.FECRecovered.Add(1)
			b.onDataPacket(rp.Seq, rp.Data)
		}
		return
	}
	if seq == b.rxNext {
		// TR-04: Enforce rxReady byte backpressure cap. If rxReady is full, defer advancing
		// rxNext so buildAckPayload freezes cumAck and naturally throttles the sender!
		if b.rxReady.Len() > 0 && b.rxReady.Len()+len(data) > b.maxRxBytes {
			if _, dup := b.rxOOO[seq]; !dup && len(b.rxOOO) < bulkMaxWindowPkts*2 && b.rxOOOBytes+len(data) <= bulkMaxRxOOOBytes {
				cp := make([]byte, len(data))
				copy(cp, data)
				b.rxOOO[seq] = cp
				b.rxOOOBytes += len(cp)
			}
			b.rxMu.Unlock()
			for _, rp := range cascaded {
				b.FECRecovered.Add(1)
				b.onDataPacket(rp.Seq, rp.Data)
			}
			return
		}
		_, _ = b.rxReady.Write(data)
		b.rxNext++
		_, rxFloor := b.drainRxOOOLocked()
		b.rxCond.Broadcast()
		b.rxMu.Unlock()
		if b.rlncDec != nil {
			b.rlncDec.AdvanceDeliveryFloor(rxFloor)
		}
		for _, rp := range cascaded {
			b.FECRecovered.Add(1)
			b.onDataPacket(rp.Seq, rp.Data)
		}
		return
	} else if !b.rxBackpressuredLocked() && len(b.rxOOO) < bulkMaxWindowPkts*2 && b.rxOOOBytes+len(data) <= bulkMaxRxOOOBytes {
		if _, dup := b.rxOOO[seq]; !dup {
			cp := make([]byte, len(data))
			copy(cp, data)
			b.rxOOO[seq] = cp
			b.rxOOOBytes += len(cp)
		}
	}
	b.rxMu.Unlock()
	for _, rp := range cascaded {
		b.FECRecovered.Add(1)
		b.onDataPacket(rp.Seq, rp.Data)
	}
}

func (b *BulkStream) rxBackpressuredLocked() bool {
	if _, nextHeld := b.rxOOO[b.rxNext]; nextHeld {
		return true
	}
	if b.maxRxBytes >= bulkMaxChunkBytes {
		return b.rxReady.Len()+bulkMaxChunkBytes > b.maxRxBytes
	}
	return b.rxReady.Len() >= b.maxRxBytes
}

func (b *BulkStream) buildAckPayload() []byte {
	b.rxMu.Lock()
	cumAck := b.rxNext - 1
	var sack uint64
	stalled := b.rxBackpressuredLocked()
	// TR-04 + R2-NC-09: Only advertise SACK headroom when rxReady can accept another full chunk
	// (rxReady.Len()+bulkMaxChunkBytes <= maxRxBytes) and rxNext is not stalled on backpressure.
	if !stalled {
		for bit := uint32(0); bit < 64; bit++ {
			if _, ok := b.rxOOO[b.rxNext+1+bit]; ok {
				sack |= uint64(1) << bit
			}
		}
	}
	tot := b.rxTotal.Load()
	lost := b.rxLostEst.Load()
	b.rxMu.Unlock()

	var lossPM uint16
	if tot+lost >= 10 {
		pm := (lost * 1000) / (tot + lost)
		if pm > 350 {
			pm = 350
		}
		lossPM = uint16(pm)
	}
	if stalled {
		lossPM |= ackFlagZeroWindow
	}

	var buf [14]byte
	binary.BigEndian.PutUint32(buf[0:4], cumAck)
	binary.BigEndian.PutUint64(buf[4:12], sack)
	binary.BigEndian.PutUint16(buf[12:14], lossPM)
	return buf[:]
}

func (b *BulkStream) onAckPacket(payload []byte) {
	if len(payload) < 14 {
		return
	}
	now := time.Now()
	b.lastActNs.Store(now.UnixNano())
	cumAck := binary.BigEndian.Uint32(payload[0:4])
	sack := binary.BigEndian.Uint64(payload[4:12])
	rawLoss := binary.BigEndian.Uint16(payload[12:14])
	zeroWin := (rawLoss & ackFlagZeroWindow) != 0
	lossPM := int32(rawLoss &^ ackFlagZeroWindow)
	if lossPM > 350 {
		lossPM = 350
	}
	b.lossPermille.Store(lossPM)
	if zeroWin {
		b.peerZeroWin.Store(true)
		b.peerZeroWinNs.Store(now.UnixNano())
	} else {
		b.peerZeroWin.Store(false)
	}

	fastRetxQueued := 0

	b.txMu.Lock()
	for seq, slot := range b.unacked {
		if seq <= cumAck {
			if slot.retries == 0 {
				rttUs := now.Sub(slot.sentAt).Microseconds()
				if rttUs > 0 {
					cur := b.srttUs.Load()
					b.srttUs.Store((cur*7 + rttUs) / 8)
					nowSec := now.Unix()
					for {
						m := b.minRTTUs.Load()
						lastAt := b.minRTTAtUnix.Load()
						expired := lastAt > 0 && nowSec-lastAt >= 10
						if m > 0 && rttUs >= m && !expired {
							break
						}
						if b.minRTTUs.CompareAndSwap(m, rttUs) {
							b.minRTTAtUnix.Store(nowSec)
							break
						}
					}
				}
			}
			delete(b.unacked, seq)
			continue
		}
		if seq > cumAck+1 && seq <= cumAck+65 {
			bit := seq - (cumAck + 2)
			if (sack & (uint64(1) << bit)) != 0 {
				delete(b.unacked, seq)
				continue
			}
		}
	}
	if cumAck+1 > b.txBase {
		b.txBase = cumAck + 1
	}
	// R2-NC-09: Queue capped fast-retransmits (<= bulkMaxFastRetxPerTick) for maintenanceLoop
	// instead of synchronously blasting up to 64 unpaced packets inside shared Server.readLoop()!
	if sack != 0 && !zeroWin {
		highestBit := uint32(0)
		for bit := uint32(0); bit < 64; bit++ {
			if (sack & (uint64(1) << bit)) != 0 {
				highestBit = bit
			}
		}
		highestSack := cumAck + 2 + highestBit
		for seq, slot := range b.unacked {
			if seq < highestSack && !slot.fastRetxPending {
				slot.oooHints++
				if slot.oooHints >= 2 && now.Sub(slot.sentAt) >= 15*time.Millisecond {
					slot.oooHints = 0
					if fastRetxQueued < bulkMaxFastRetxPerTick {
						slot.fastRetxPending = true
						fastRetxQueued++
					}
				}
			}
		}
	}
	b.txCond.Broadcast()
	b.txMu.Unlock()

	if fastRetxQueued > 0 {
		select {
		case b.retxWakeCh <- struct{}{}:
		default:
		}
	}

	// Update Olympus RL-CC & Hybrid Block/SW-RLNC controller from ACK telemetry.
	lossRate := float64(lossPM) / 1000.0
	bursty := fastRetxQueued >= 2
	var rlFec float64
	var rlWin int
	if b.rlcc != nil {
		burstScore := 0.0
		if bursty {
			burstScore = 1.0
		} else if fastRetxQueued == 1 {
			burstScore = 0.5
		}
		var fecOH float64
		if b.hybridFEC != nil {
			fecOH = b.hybridFEC.CurrentRedundancy()
		}
		// Direction D1: Canonical DeliveryRatio aligned identically with tools/rlcc_train/train_olympus.py
		// (useful source delivery fraction relative to total wire send rate including FEC overhead).
		delivRatio := (1.0 - lossRate) / (1.0 + fecOH)
		act := b.rlcc.Step(CCState{
			SRTTUs:        b.srttUs.Load(),
			MinRTTUs:      b.minRTTUs.Load(),
			LossRate:      lossRate,
			Burstiness:    burstScore,
			DeliveryRatio: delivRatio,
			FECOverhead:   fecOH,
		})
		b.rlPacingMilli.Store(int64(act.PacingMultiplier * 1000.0))
		b.rlccActive.Store(true)
		rlFec = act.FECRedundancy
		rlWin = act.RLNCWindow
	}
	if b.hybridFEC != nil {
		b.hybridFEC.AdvanceAck(cumAck)
		b.hybridFEC.UpdateChannel(lossRate, bursty, rlFec, rlWin)
	}
}

func (b *BulkStream) drainFastRetx(now time.Time) {
	var fastDue []*bulkTxSlot
	b.txMu.Lock()
	for _, slot := range b.unacked {
		if slot.fastRetxPending {
			slot.fastRetxPending = false
			if slot.retries < b.maxRetries {
				slot.sentAt = now
				slot.retries++
				fastDue = append(fastDue, slot)
				if len(fastDue) >= bulkMaxFastRetxPerTick {
					break
				}
			}
		}
	}
	b.txMu.Unlock()
	for _, slot := range fastDue {
		if err := b.paceWait(len(slot.data) + wireHeaderLen + aeadTagLen); err != nil {
			return
		}
		_ = b.sendRaw(pktBulkData, b.flowID, slot.seq, slot.data)
		b.PktsRetx.Add(1)
	}
}

func (b *BulkStream) maintenanceLoop() {
	t := time.NewTicker(bulkAckInterval)
	defer t.Stop()
	for {
		select {
		case <-b.closed:
			return
		case <-b.retxWakeCh:
			b.drainFastRetx(time.Now())
		case <-t.C:
			now := time.Now()
			// TR-04: Close idle streams so zombie BulkStreams cannot pin slots forever.
			if b.idleTimeout > 0 && now.UnixNano()-b.lastActNs.Load() > int64(b.idleTimeout) {
				_ = b.Close()
				return
			}
			if b.ackDirty.Swap(false) {
				_ = b.sendRaw(pktBulkACK, b.flowID, 0, b.buildAckPayload())
			}
			b.drainFastRetx(now)

			// Expire stale peerZeroWin if peer stops acknowledging past 3*bulkMaxRTO.
			zeroWinActive := b.peerZeroWin.Load()
			if zeroWinActive && now.UnixNano()-b.peerZeroWinNs.Load() > int64(3*bulkMaxRTO) {
				b.peerZeroWin.Store(false)
				zeroWinActive = false
			}

			baseRTO := time.Duration(b.srttUs.Load()*3/2) * time.Microsecond
			if baseRTO < bulkMinRTO {
				baseRTO = bulkMinRTO
			}
			if baseRTO > bulkMaxRTO {
				baseRTO = bulkMaxRTO
			}
			var due []*bulkTxSlot
			maxRetxExceeded := false
			b.txMu.Lock()
			for _, slot := range b.unacked {
				// R2-NC-09: Exponential RTO backoff capped at bulkMaxRTO.
				shift := slot.retries
				if shift > 4 {
					shift = 4
				}
				slotRTO := baseRTO << shift
				if slotRTO > bulkMaxRTO {
					slotRTO = bulkMaxRTO
				}
				if now.Sub(slot.sentAt) >= slotRTO {
					if !zeroWinActive && slot.retries >= b.maxRetries {
						maxRetxExceeded = true
						break
					}
					slot.sentAt = now
					if !zeroWinActive {
						slot.retries++
					}
					due = append(due, slot)
					if len(due) >= bulkMaxFastRetxPerTick || (zeroWinActive && len(due) >= 1) {
						break
					}
				}
			}
			b.txMu.Unlock()
			if maxRetxExceeded {
				_ = b.Close()
				return
			}
			for _, slot := range due {
				_ = b.sendRaw(pktBulkData, b.flowID, slot.seq, slot.data)
				b.PktsRetx.Add(1)
			}
		}
	}
}

// Close tears down the bulk stream and notifies the peer.
func (b *BulkStream) Close() error {
	b.closeOnce.Do(func() {
		_ = b.sendRaw(pktBulkClose, b.flowID, 0, nil)
		close(b.closed)
		b.txMu.Lock()
		if b.writeTimer != nil {
			b.writeTimer.Stop()
			b.writeTimer = nil
		}
		b.txCond.Broadcast()
		b.txMu.Unlock()
		b.rxMu.Lock()
		if b.readTimer != nil {
			b.readTimer.Stop()
			b.readTimer = nil
		}
		b.rxCond.Broadcast()
		b.rxMu.Unlock()
		if b.onClose != nil {
			b.onClose()
		}
	})
	return nil
}

// ErrUDPBlocked indicates the server UDP-Sidecar did not answer probes (TSPU UDP block).
var ErrUDPBlocked = errors.New("udpsidecar: udp path blocked or unreachable")
