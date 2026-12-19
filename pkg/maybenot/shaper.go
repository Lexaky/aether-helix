package maybenot

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"sync"
	"time"
)

// Profile defines a Maybenot-inspired Probabilistic Finite-State Machine (PFSM) traffic shaping policy.
// Reference: Pulls & Dahlberg (WPES 2023) / Mullvad DAITA / Front & RegulaTor.
type Profile string

const (
	ProfileOff      Profile = "off"
	ProfileLow      Profile = "low"      // Early-window padding + quantization (targets USENIX'24 Encapsulated TLS)
	ProfileDAITA    Profile = "daita"    // Full PFSM: adaptive cover padding + micro-blocking + burst morphing
	ProfileConstant Profile = "constant" // Constant-rate / fixed-cell pacing (upper-bound privacy vs overhead)
)

const (
	cellData byte = 0x01
	cellPad  byte = 0x02
)

// PFSMState represents states of the probabilistic shaping machine.
type PFSMState int

const (
	StateStart PFSMState = iota
	StateBurstMask
	StateSteadyPad
	StateMicroBlock
)

// ShapedConn wraps any net.Conn (e.g., TLS/FEP/HTTP2 stream) with a bidirectional
// Maybenot-style PFSM traffic shaper:
//   - Injects cover/padding cells probabilistically according to state transitions
//   - Performs micro-blocking / pacing to distort burst lengths and smear Cross-layer RTT
//   - Quantizes cell sizes to eliminate inner TLS ClientHello/ServerHello length signatures
type ShapedConn struct {
	net.Conn
	profile Profile

	wmu       sync.Mutex
	rmu       sync.Mutex
	readBuf   []byte
	closed    chan struct{}
	closeOnce sync.Once

	// Telemetry for exact overhead measurement
	mu           sync.Mutex
	RealBytesTx  int64
	PadBytesTx   int64
	RealCellsTx  int64
	PadCellsTx   int64
	BlockedCount int64

	// Constant-rate outgoing queue (used in ProfileConstant)
	txQueue chan []byte
	rng     *mrand.Rand

	// PFSM internal state
	state        PFSMState
	startedAt    time.Time
	normalSent   int
	blockUntil   time.Time
}

func NewShapedConn(inner net.Conn, profile Profile) *ShapedConn {
	sc := &ShapedConn{
		Conn:      inner,
		profile:   profile,
		closed:    make(chan struct{}),
		rng:       mrand.New(mrand.NewSource(time.Now().UnixNano())),
		state:     StateStart,
		startedAt: time.Now(),
	}
	if profile == ProfileDAITA {
		go sc.daitaBackgroundLoop()
	} else if profile == ProfileConstant {
		sc.txQueue = make(chan []byte, 256)
		go sc.constantRateLoop()
	}
	return sc
}

func (sc *ShapedConn) Stats() (realB, padB, realC, padC, blocked int64) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.RealBytesTx, sc.PadBytesTx, sc.RealCellsTx, sc.PadCellsTx, sc.BlockedCount
}

func (sc *ShapedConn) Close() error {
	if sc.profile == ProfileConstant && sc.txQueue != nil {
		deadline := time.Now().Add(4 * time.Second)
		for len(sc.txQueue) > 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(40 * time.Millisecond)
	}
	sc.closeOnce.Do(func() {
		close(sc.closed)
	})
	return sc.Conn.Close()
}

// writeCell writes a framed cell: [1B type][2B realLen][2B padLen][real][pad]
func (sc *ShapedConn) writeCell(ctype byte, data []byte, padLen int) error {
	sc.wmu.Lock()
	defer sc.wmu.Unlock()

	buf := make([]byte, 5+len(data)+padLen)
	buf[0] = ctype
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(data)))
	binary.BigEndian.PutUint16(buf[3:5], uint16(padLen))
	copy(buf[5:5+len(data)], data)
	if padLen > 0 {
		_, _ = rand.Read(buf[5+len(data):])
	}

	if _, err := sc.Conn.Write(buf); err != nil {
		return err
	}

	sc.mu.Lock()
	if ctype == cellData {
		sc.RealBytesTx += int64(len(data))
		sc.PadBytesTx += int64(padLen + 5)
		sc.RealCellsTx++
	} else {
		sc.PadBytesTx += int64(len(buf))
		sc.PadCellsTx++
	}
	sc.mu.Unlock()
	return nil
}

func (sc *ShapedConn) Write(p []byte) (int, error) {
	if sc.profile == ProfileOff {
		if err := sc.writeCell(cellData, p, 0); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if sc.profile == ProfileConstant {
		// Split into fixed 1024B chunks and feed constant-rate pacer
		const cellPayload = 1024
		total := 0
		for len(p) > 0 {
			chunk := p
			if len(chunk) > cellPayload {
				chunk = p[:cellPayload]
			}
			cp := append([]byte(nil), chunk...)
			select {
			case sc.txQueue <- cp:
				total += len(cp)
				p = p[len(cp):]
			case <-sc.closed:
				return total, io.ErrClosedPipe
			}
		}
		return total, nil
	}

	// ProfileLow or ProfileDAITA: PFSM-driven shaping on NormalSent event
	total := 0
	for len(p) > 0 {
		// In early window (first 25 writes / 3s), fragment inner TLS bursts into quantized cells
		// so inner ClientHello (~517B) / ServerHello+Cert (~2.5-4KB) NEVER map 1-to-1 to outer records!
		maxChunk := 1300
		if sc.profile == ProfileDAITA && sc.normalSent < 30 {
			maxChunk = 320 + sc.rng.Intn(480) // randomized fragmentation
		} else if sc.profile == ProfileLow && sc.normalSent < 15 {
			maxChunk = 450 + sc.rng.Intn(400)
		}
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}

		// PFSM Micro-blocking (DAITA): intentionally insert 12..45ms randomized pacing
		// to break Cross-layer RTT & IAT burst alignment
		if sc.profile == ProfileDAITA {
			sc.mu.Lock()
			inBlock := time.Now().Before(sc.blockUntil)
			waitDur := time.Until(sc.blockUntil)
			sc.mu.Unlock()
			if inBlock && waitDur > 0 && waitDur < 80*time.Millisecond {
				time.Sleep(waitDur)
			}
		}

		padLen := sc.computePadLen(len(chunk))
		if err := sc.writeCell(cellData, chunk, padLen); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]

		sc.onNormalSent()
	}
	return total, nil
}

func (sc *ShapedConn) computePadLen(dataLen int) int {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	switch sc.profile {
	case ProfileLow:
		// Quantize to 512B buckets during early window, light 64-192B jitter later
		if sc.normalSent < 20 {
			target := ((dataLen + 511) / 512) * 512
			if target < 512 {
				target = 512
			}
			return target - dataLen + sc.rng.Intn(128)
		}
		return sc.rng.Intn(96)
	case ProfileDAITA:
		// Uniform target cell size ~1280B (like WireGuard/DAITA MTU-padded packets!)
		// Completely flattens packet-length distribution!
		const target = 1280
		if dataLen < target {
			return target - dataLen
		}
		return 0
	default:
		return 0
	}
}

func (sc *ShapedConn) onNormalSent() {
	sc.mu.Lock()
	sc.normalSent++
	ns := sc.normalSent
	st := sc.state
	r := sc.rng.Float64()

	var emitExtraPad bool
	var padSize int

	if sc.profile == ProfileLow {
		// Emit decoy cover packet with 35% probability during early TLS-in-TLS window
		if ns <= 16 && r < 0.35 {
			emitExtraPad = true
			padSize = 384 + sc.rng.Intn(768)
		}
	} else if sc.profile == ProfileDAITA {
		// Probabilistic state machine transitions (START -> BURST_MASK -> MICRO_BLOCK -> STEADY_PAD)
		switch st {
		case StateStart:
			emitExtraPad = true
			padSize = 1280
			if ns >= 6 {
				sc.state = StateBurstMask
			}
		case StateBurstMask:
			if r < 0.45 {
				emitExtraPad = true
				padSize = 1280
			}
			if r > 0.70 {
				sc.state = StateMicroBlock
				sc.blockUntil = time.Now().Add(time.Duration(15+sc.rng.Intn(35)) * time.Millisecond)
				sc.BlockedCount++
			} else if ns > 25 && r < 0.25 {
				sc.state = StateSteadyPad
			}
		case StateMicroBlock:
			// Emit cover packet while real traffic is micro-blocked!
			emitExtraPad = true
			padSize = 1280
			if r < 0.65 {
				sc.state = StateBurstMask
			} else {
				sc.state = StateSteadyPad
			}
		case StateSteadyPad:
			if r < 0.20 {
				emitExtraPad = true
				padSize = 1280
			}
			if r > 0.80 {
				sc.state = StateBurstMask
			}
		}
	}
	sc.mu.Unlock()

	if emitExtraPad {
		// Brief randomized IAT (exponential) before decoy frame
		delay := time.Duration(math.Min(25, -math.Log(1.0-sc.rng.Float64()+1e-6)*6.0)) * time.Millisecond
		time.Sleep(delay)
		_ = sc.writeCell(cellPad, nil, padSize)
	}
}

// daitaBackgroundLoop injects periodic/Poisson cover packets during idle gaps
// to smear Cross-layer RTT and request-response turnaround boundaries.
func (sc *ShapedConn) daitaBackgroundLoop() {
	for {
		// Exponential inter-padding interval (mean ~110ms)
		sc.mu.Lock()
		u := sc.rng.Float64()
		sc.mu.Unlock()
		ms := int(math.Min(350, math.Max(25, -math.Log(1.0-u+1e-6)*110.0)))
		timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
		select {
		case <-sc.closed:
			timer.Stop()
			return
		case <-timer.C:
			if err := sc.writeCell(cellPad, nil, 1280); err != nil {
				return
			}
		}
	}
}

// constantRateLoop emits an exact 1024B cell every 15ms (~68 KB/s steady CBR stream),
// whether real payload is queued or dummy cover padding.
func (sc *ShapedConn) constantRateLoop() {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-sc.closed:
			return
		case <-ticker.C:
			select {
			case data := <-sc.txQueue:
				padLen := 1024 - len(data)
				if padLen < 0 {
					padLen = 0
				}
				if err := sc.writeCell(cellData, data, padLen); err != nil {
					return
				}
			default:
				if err := sc.writeCell(cellPad, nil, 1024); err != nil {
					return
				}
			}
		}
	}
}

func (sc *ShapedConn) Read(p []byte) (int, error) {
	sc.rmu.Lock()
	defer sc.rmu.Unlock()
	if len(sc.readBuf) > 0 {
		n := copy(p, sc.readBuf)
		sc.readBuf = sc.readBuf[n:]
		return n, nil
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(sc.Conn, hdr[:]); err != nil {
			return 0, err
		}
		ctype := hdr[0]
		realLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		padLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if realLen > 32768 || padLen > 32768 {
			return 0, io.ErrUnexpectedEOF
		}
		body := make([]byte, realLen+padLen)
		if _, err := io.ReadFull(sc.Conn, body); err != nil {
			return 0, err
		}
		if ctype == cellPad || realLen == 0 {
			continue
		}
		data := body[:realLen]
		n := copy(p, data)
		if n < len(data) {
			sc.readBuf = append(sc.readBuf[:0], data[n:]...)
		}
		return n, nil
	}
}
