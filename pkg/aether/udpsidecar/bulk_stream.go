package udpsidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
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
	bulkMaxChunkBytes   = 1120 // Keeps total UDP datagram comfortably <= 1220B (no IP fragmentation)
	bulkMaxWindowPkts   = 256  // Max in-flight packets (~280 KB window)
	bulkDefaultTargetMB = 50   // Default 50 Mbps target when enabled with <=0
	bulkMinRTO          = 40 * time.Millisecond
	bulkMaxRTO          = 1200 * time.Millisecond
	bulkAckInterval     = 12 * time.Millisecond
)

type bulkTxSlot struct {
	seq      uint32
	data     []byte
	sentAt   time.Time
	retries  int
	oooHints int
}

// BulkConfig tunes the Brutal-like reliable UDP bulk stream.
type BulkConfig struct {
	TargetMbps int  // Target send throughput in Mbps (e.g. 50 or 100)
	EnableFEC  bool // Enable adaptive GF(2^8) proactive parity shards
}

// BulkStream implements a lossless, ordered io.ReadWriteCloser over an unreliable UDP packet transport
// using Brutal CC pacing, Selective Repeat SACK, and adaptive GF(2^8) FEC.
type BulkStream struct {
	flowID     uint32
	sendRaw    func(pktType byte, flowID, subSeq uint32, payload []byte) error
	targetBps  float64
	enableFEC  bool
	fecEnc     *fecEncoder
	fecDec     *fecDecoder

	// TX state
	txMu          sync.Mutex
	txCond        *sync.Cond
	nextTxSeq     uint32 // starts at 1
	txBase        uint32 // oldest unacked seq
	unacked       map[uint32]*bulkTxSlot
	lossPermille  atomic.Int32 // 0..350 (0%..35% clamped Brutal loss compensation)
	srttUs        atomic.Int64 // smoothed RTT in microseconds
	paceNextNs    int64

	// RX state
	rxMu       sync.Mutex
	rxCond     *sync.Cond
	rxNext     uint32 // next contiguous seq expected (starts at 1)
	rxOOO      map[uint32][]byte
	rxReady    bytes.Buffer
	rxTotal    atomic.Uint64
	rxLostEst  atomic.Uint64
	rxMaxSeen  uint32
	ackDirty   atomic.Bool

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
	bs := &BulkStream{
		flowID:    flowID,
		sendRaw:   sendRaw,
		targetBps: float64(mbps) * 1_000_000.0 / 8.0,
		enableFEC: cfg.EnableFEC,
		fecEnc:    newFECEncoder(6),
		fecDec:    newFECDecoder(256),
		nextTxSeq: 1,
		txBase:    1,
		unacked:   make(map[uint32]*bulkTxSlot, 128),
		rxNext:    1,
		rxOOO:     make(map[uint32][]byte, 128),
		closed:    make(chan struct{}),
	}
	bs.srttUs.Store(60_000) // initial 60ms SRTT estimate
	bs.txCond = sync.NewCond(&bs.txMu)
	bs.rxCond = sync.NewCond(&bs.rxMu)
	go bs.maintenanceLoop()
	return bs
}

// EffectiveRateBps returns the current Brutal-compensated pacing rate in bytes/sec.
func (b *BulkStream) EffectiveRateBps() float64 {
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
	b.txMu.Lock()
	if b.paceNextNs < now-int64(4*time.Millisecond) {
		b.paceNextNs = now
	}
	waitNs := b.paceNextNs - now
	b.paceNextNs += intervalNs
	b.txMu.Unlock()

	if waitNs > 150_000 { // only sleep when >= 0.15ms to avoid timer jitter overhead
		t := time.NewTimer(time.Duration(waitNs))
		select {
		case <-t.C:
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
		end := written + bulkMaxChunkBytes
		if end > len(p) {
			end = len(p)
		}
		chunk := make([]byte, end-written)
		copy(chunk, p[written:end])

		// Wait if TX window is full.
		b.txMu.Lock()
		for len(b.unacked) >= bulkMaxWindowPkts {
			select {
			case <-b.closed:
				b.txMu.Unlock()
				return written, io.ErrClosedPipe
			default:
			}
			b.txCond.Wait()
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

		if err := b.paceWait(len(chunk) + wireHeaderLen + aeadTagLen); err != nil {
			return written, err
		}
		if err := b.sendRaw(pktBulkData, b.flowID, seq, chunk); err != nil {
			return written, err
		}
		b.PktsSent.Add(1)

		// Proactive adaptive GF(2^8) FEC when enabled and peer reports loss >= 2% (or initial warm block).
		if b.enableFEC {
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
		written = end
	}
	return written, nil
}

func (b *BulkStream) Read(p []byte) (int, error) {
	b.rxMu.Lock()
	defer b.rxMu.Unlock()
	for b.rxReady.Len() == 0 {
		if b.peerEOF.Load() {
			return 0, io.EOF
		}
		select {
		case <-b.closed:
			return 0, io.EOF
		default:
		}
		b.rxCond.Wait()
	}
	return b.rxReady.Read(p)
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
	if seq == 0 {
		return
	}
	if b.fecDec != nil {
		b.fecDec.RecordData(seq, data)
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
		return
	}
	if seq == b.rxNext {
		_, _ = b.rxReady.Write(data)
		b.rxNext++
		for {
			nextChunk, ok := b.rxOOO[b.rxNext]
			if !ok {
				break
			}
			delete(b.rxOOO, b.rxNext)
			_, _ = b.rxReady.Write(nextChunk)
			b.rxNext++
		}
		b.rxCond.Broadcast()
	} else if len(b.rxOOO) < bulkMaxWindowPkts*2 {
		if _, dup := b.rxOOO[seq]; !dup {
			cp := make([]byte, len(data))
			copy(cp, data)
			b.rxOOO[seq] = cp
		}
	}
	b.rxMu.Unlock()
}

func (b *BulkStream) buildAckPayload() []byte {
	b.rxMu.Lock()
	cumAck := b.rxNext - 1
	var sack uint64
	for bit := uint32(0); bit < 64; bit++ {
		if _, ok := b.rxOOO[b.rxNext+1+bit]; ok {
			sack |= uint64(1) << bit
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
	cumAck := binary.BigEndian.Uint32(payload[0:4])
	sack := binary.BigEndian.Uint64(payload[4:12])
	lossPM := int32(binary.BigEndian.Uint16(payload[12:14]))
	b.lossPermille.Store(lossPM)

	now := time.Now()
	var fastRetx []*bulkTxSlot

	b.txMu.Lock()
	for seq, slot := range b.unacked {
		if seq <= cumAck {
			if slot.retries == 0 {
				rttUs := now.Sub(slot.sentAt).Microseconds()
				if rttUs > 0 {
					cur := b.srttUs.Load()
					b.srttUs.Store((cur*7 + rttUs) / 8)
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
	// Fast retransmit any hole strictly below highest SACKed packet after 2 OOO hints.
	if sack != 0 {
		highestBit := uint32(0)
		for bit := uint32(0); bit < 64; bit++ {
			if (sack & (uint64(1) << bit)) != 0 {
				highestBit = bit
			}
		}
		highestSack := cumAck + 2 + highestBit
		for seq, slot := range b.unacked {
			if seq < highestSack {
				slot.oooHints++
				if slot.oooHints >= 2 && now.Sub(slot.sentAt) >= 15*time.Millisecond {
					slot.sentAt = now
					slot.retries++
					slot.oooHints = 0
					fastRetx = append(fastRetx, slot)
				}
			}
		}
	}
	b.txCond.Broadcast()
	b.txMu.Unlock()

	for _, slot := range fastRetx {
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
		case <-t.C:
			if b.ackDirty.Swap(false) {
				_ = b.sendRaw(pktBulkACK, b.flowID, 0, b.buildAckPayload())
			}
			rto := time.Duration(b.srttUs.Load()*3/2) * time.Microsecond
			if rto < bulkMinRTO {
				rto = bulkMinRTO
			}
			if rto > bulkMaxRTO {
				rto = bulkMaxRTO
			}
			now := time.Now()
			var due []*bulkTxSlot
			b.txMu.Lock()
			for _, slot := range b.unacked {
				if now.Sub(slot.sentAt) >= rto {
					slot.sentAt = now
					slot.retries++
					due = append(due, slot)
					if len(due) >= 16 {
						break
					}
				}
			}
			b.txMu.Unlock()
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
		b.txCond.Broadcast()
		b.txMu.Unlock()
		b.rxMu.Lock()
		b.rxCond.Broadcast()
		b.rxMu.Unlock()
	})
	return nil
}

// ErrUDPBlocked indicates the server UDP-Sidecar did not answer probes (TSPU UDP block).
var ErrUDPBlocked = errors.New("udpsidecar: udp path blocked or unreachable")
