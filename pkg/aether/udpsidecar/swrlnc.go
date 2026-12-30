package udpsidecar

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"sync"

	"proto-lab/pkg/aether/fec"
)

// =============================================================================
// Helix v8.1 P0.1: Sliding-Window RLNC with Early Eviction + Hybrid Crossover p*
//
// Grounded in two October 2026 papers:
//   1. "Evict Early, Decode Efficiently: Lightweight Decoding Strategies for
//      Low-Delay Sliding Window RLNC" (Karetsi & Papapetrou, arXiv:2610.28097):
//      - Maintains a bounded active sliding coding window [winStart..winEnd]
//        and proactively evicts aged / below-window pivot rows so Gaussian
//        elimination stays O(W^2 + W*L) with flat low in-order delay.
//   2. "RLNC vs Reed-Solomon in Satellite Channels: Crossover Analysis and the
//      Bridging Property" (Szczepanski & Vasudevan, arXiv:2610.35649):
//      - Below crossover loss p* (default 3.5% with no burst loss), systematic
//        single-parity block FEC runs at minimal CPU.
//      - At/above p* or upon burst erasures (>=2 consecutive drops), smoothly
//        bridges into SW-RLNC without the sharp block-code cliff collapse!
//
// Wire format for SW-RLNC coded repair packet (pktDatagramRLNC / pktBulkRLNC):
//   [winStart(4B)][winLen(1B)][seed(4B)][maxLen(2B)][origLens(winLen*2B)][codedData(maxLen)]
//   Non-zero GF(2^8) coefficients are regenerated deterministically from `seed`
//   via xorshift32 (zero coefficient matrix overhead on the wire!).
// =============================================================================

const (
	// CrossoverLossThreshold (p* = 0.030, i.e. 3.0% i.i.d. loss) is the empirically derived
	// switching point between single-parity systematic Block(K=6) FEC and Sliding-Window RLNC(W=12)
	// at matched 1/6 (16.7%) repair overhead for our UDP-Sidecar 1120B bulk frames.
	// Derivation (tools/rlcc_train/r6_eval_report.json & r6_eval_test.go):
	//   - Under i.i.d. loss p, Block(K=6) residual loss follows p*(1 - (1-p)^6):
	//     <=0.18% at p=2% (>91% recovery at O(L) CPU), rising sharply past 0.47% at p=3.0%
	//     while SW-RLNC(W=12) holds 0.12% residual loss (95.7% 0-RTT recovery).
	//   - Under Gilbert-Elliott burst erasures (>=2 consecutive drops), HybridFECController
	//     switches directly to SW-RLNC regardless of p because single-parity Block(K=6) cliffs.
	//   - Note: arXiv:2610.35649 analytically studies a different regime (satellite channels at
	//     matched rate 0.800 where p* ≈ 0.21); 0.030 is derived for our Block(K=6)/SW-RLNC(W=12)
	//     terrestrial/LTE geometry.
	CrossoverLossThreshold = 0.030

	swrlncMinWindow     = 4
	swrlncDefaultWindow = 12
	swrlncMaxWindow     = 24
	swrlncMaxEquations  = 32
	swrlncKnownCap      = 256
)

// RecoveredPacket represents one source packet reconstructed in 0 RTT by SW-RLNC.
type RecoveredPacket struct {
	Seq  uint32
	Data []byte
}

// rlncCoeff generates a deterministic non-zero GF(2^8) coefficient in [1..255]
// for position idx using xorshift32 seeded with (seed ^ idx).
func rlncCoeff(seed uint32, idx int) byte {
	x := seed ^ (uint32(idx+1) * 0x9E3779B1)
	if x == 0 {
		x = 0xA5A55A5A
	}
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	c := byte(x & 0xFF)
	if c == 0 {
		c = byte(((x >> 8) % 255) + 1)
	}
	return c
}

type rlncSourceEntry struct {
	seq  uint32
	data []byte
}

// SWRLNCEncoder maintains a sliding window of recent source packets and emits
// GF(2^8) random linear combinations spanning the active window.
type SWRLNCEncoder struct {
	mu      sync.Mutex
	maxWin  int
	window  []rlncSourceEntry
	seedSeq uint32
}

// NewSWRLNCEncoder creates a sliding-window RLNC encoder with window size W in [4..24].
func NewSWRLNCEncoder(maxWin int) *SWRLNCEncoder {
	if maxWin < swrlncMinWindow {
		maxWin = swrlncMinWindow
	}
	if maxWin > swrlncMaxWindow {
		maxWin = swrlncMaxWindow
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	seed := binary.BigEndian.Uint32(rb[:])
	if seed == 0 {
		seed = 0x13572468
	}
	return &SWRLNCEncoder{
		maxWin:  maxWin,
		window:  make([]rlncSourceEntry, 0, maxWin),
		seedSeq: seed,
	}
}

// SetWindow adjusts the sliding window size dynamically (e.g. from Olympus RL-CC).
func (e *SWRLNCEncoder) SetWindow(w int) {
	if w < swrlncMinWindow {
		w = swrlncMinWindow
	}
	if w > swrlncMaxWindow {
		w = swrlncMaxWindow
	}
	e.mu.Lock()
	e.maxWin = w
	if len(e.window) > e.maxWin {
		e.window = append(e.window[:0], e.window[len(e.window)-e.maxWin:]...)
	}
	e.mu.Unlock()
}

// WindowSize returns the current configured max sliding window size.
func (e *SWRLNCEncoder) WindowSize() int {
	e.mu.Lock()
	w := e.maxWin
	e.mu.Unlock()
	return w
}

// AddSource appends a source packet to the sliding coding window, evicting the
// oldest entry when window capacity is exceeded. Non-contiguous seq resets window cleanly.
func (e *SWRLNCEncoder) AddSource(seq uint32, data []byte) {
	if len(data) == 0 || len(data) > maxUDPPayload {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.window) > 0 {
		lastSeq := e.window[len(e.window)-1].seq
		if seq != lastSeq+1 {
			// Gap or wraparound: keep strictly contiguous window for compact 4B winStart header!
			e.window = e.window[:0]
		}
	}
	e.window = append(e.window, rlncSourceEntry{seq: seq, data: cp})
	if len(e.window) > e.maxWin {
		e.window = append(e.window[:0], e.window[len(e.window)-e.maxWin:]...)
	}
}

// AdvanceAck proactively evicts source packets already acknowledged (seq <= cumAck),
// keeping the coding window focused strictly on in-flight packets!
func (e *SWRLNCEncoder) AdvanceAck(cumAck uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	drop := 0
	for drop < len(e.window) && e.window[drop].seq <= cumAck {
		drop++
	}
	if drop > 0 {
		e.window = append(e.window[:0], e.window[drop:]...)
	}
}

// EmitCoded produces one GF(2^8) linear combination over the active sliding window.
// Returns (wireBytes, true) when at least 2 packets are in the active window.
func (e *SWRLNCEncoder) EmitCoded() ([]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	wlen := len(e.window)
	if wlen < 2 {
		return nil, false
	}
	if wlen > swrlncMaxWindow {
		wlen = swrlncMaxWindow
	}
	slice := e.window[len(e.window)-wlen:]
	winStart := slice[0].seq
	maxLen := 0
	for i := 0; i < wlen; i++ {
		if len(slice[i].data) > maxLen {
			maxLen = len(slice[i].data)
		}
	}
	hdrSz := 11 + wlen*2
	if hdrSz+maxLen > maxUDPPayload {
		// Trim oldest packets if combined header + maxLen would exceed safe UDP MTU.
		for wlen > 2 && 11+wlen*2+maxLen > maxUDPPayload {
			slice = slice[1:]
			wlen--
		}
		winStart = slice[0].seq
		hdrSz = 11 + wlen*2
		if hdrSz+maxLen > maxUDPPayload {
			return nil, false
		}
	}

	e.seedSeq = e.seedSeq*1664525 + 1013904223
	seed := e.seedSeq
	if seed == 0 {
		seed = 1
	}

	out := make([]byte, hdrSz+maxLen)
	binary.BigEndian.PutUint32(out[0:4], winStart)
	out[4] = byte(wlen)
	binary.BigEndian.PutUint32(out[5:9], seed)
	binary.BigEndian.PutUint16(out[9:11], uint16(maxLen))
	off := 11
	for i := 0; i < wlen; i++ {
		binary.BigEndian.PutUint16(out[off:off+2], uint16(len(slice[i].data)))
		off += 2
	}
	coded := out[off:]
	for i := 0; i < wlen; i++ {
		c := rlncCoeff(seed, i)
		fec.AddMul(coded[:len(slice[i].data)], c, slice[i].data)
	}
	return out, true
}

// rlncEquation is one row in the incremental RREF GF(2^8) decoder matrix.
type rlncEquation struct {
	pivot    uint32          // smallest unresolved sequence number in coeffs
	coeffs   map[uint32]byte // non-zero coefficients for unresolved seqs
	origLens map[uint32]int  // original byte length of each unresolved seq
	data     []byte          // linear combination RHS buffer
}

func (eq *rlncEquation) recomputePivot() bool {
	if len(eq.coeffs) == 0 {
		eq.pivot = 0
		return false
	}
	first := true
	var minSeq uint32
	for s := range eq.coeffs {
		if first || s < minSeq {
			minSeq = s
			first = false
		}
	}
	eq.pivot = minSeq
	return true
}

func (eq *rlncEquation) ensureLen(n int) {
	if n <= len(eq.data) || n > maxUDPPayload {
		return
	}
	nb := make([]byte, n)
	copy(nb, eq.data)
	eq.data = nb
}

// SWRLNCDecoder implements incremental RREF Gaussian elimination over GF(2^8)
// with Early Eviction (arXiv:2610.28097) for bounded CPU and ultra-low delay.
type SWRLNCDecoder struct {
	mu           sync.Mutex
	known        map[uint32][]byte
	knownOrder   []uint32
	knownCap     int
	maxPayload   int
	eqs          map[uint32]*rlncEquation // keyed by leading pivot seq
	evictFloor   uint32                   // sequences < evictFloor are proactively evicted
	EvictedCount int64
	DecodedCount int64
}

// NewSWRLNCDecoder creates a lightweight SW-RLNC decoder with Early Eviction.
func NewSWRLNCDecoder(knownCap int) *SWRLNCDecoder {
	return NewSWRLNCDecoderWithMax(knownCap, maxUDPPayload)
}

// NewSWRLNCDecoderWithMax creates an SW-RLNC decoder enforcing a strict maxPayload byte bound (R2-NC-08).
func NewSWRLNCDecoderWithMax(knownCap, maxPayload int) *SWRLNCDecoder {
	if knownCap < 64 {
		knownCap = swrlncKnownCap
	}
	if maxPayload <= 0 || maxPayload > maxUDPPayload {
		maxPayload = maxUDPPayload
	}
	return &SWRLNCDecoder{
		known:      make(map[uint32][]byte, knownCap),
		knownOrder: make([]uint32, 0, knownCap),
		knownCap:   knownCap,
		maxPayload: maxPayload,
		eqs:        make(map[uint32]*rlncEquation, swrlncMaxEquations),
	}
}

func (d *SWRLNCDecoder) storeKnownLocked(seq uint32, data []byte) bool {
	if _, exists := d.known[seq]; exists {
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	d.known[seq] = cp
	d.knownOrder = append(d.knownOrder, seq)
	if len(d.knownOrder) > d.knownCap {
		old := d.knownOrder[0]
		d.knownOrder = d.knownOrder[1:]
		delete(d.known, old)
	}
	return true
}

// evictEarlyLocked implements the Early Eviction policy from arXiv:2610.28097:
// drops equations anchored strictly below floorSeq (already past the active coding
// window or in-order delivery frontier) and enforces the max equation bound.
func (d *SWRLNCDecoder) evictEarlyLocked(floorSeq uint32) {
	if floorSeq > d.evictFloor {
		d.evictFloor = floorSeq
	}
	for piv := range d.eqs {
		if piv < d.evictFloor {
			delete(d.eqs, piv)
			d.EvictedCount++
		}
	}
	// Hard complexity guard: if equation count still exceeds bound, evict oldest pivots.
	for len(d.eqs) > swrlncMaxEquations {
		var oldest uint32
		first := true
		for piv := range d.eqs {
			if first || piv < oldest {
				oldest = piv
				first = false
			}
		}
		delete(d.eqs, oldest)
		d.EvictedCount++
	}
}

// AdvanceDeliveryFloor informs the decoder that the receiver's in-order frontier has
// passed below floorSeq, enabling immediate Early Eviction of stale equations.
func (d *SWRLNCDecoder) AdvanceDeliveryFloor(floorSeq uint32) {
	d.mu.Lock()
	d.evictEarlyLocked(floorSeq)
	d.mu.Unlock()
}

// AddSource records an incoming systematic source packet and cascades substitution
// into active SW-RLNC equations, returning any newly unlocked lost packets!
func (d *SWRLNCDecoder) AddSource(seq uint32, data []byte) []RecoveredPacket {
	if seq == 0 || len(data) == 0 || len(data) > d.maxPayload {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.storeKnownLocked(seq, data) {
		return nil
	}
	var out []RecoveredPacket
	d.substituteKnownCascadeLocked(seq, data, &out)
	return out
}

// AddCoded ingests a wire-encoded SW-RLNC repair packet, executes Early Eviction,
// reduces against the RREF matrix, and returns all source packets decoded in 0 RTT!
func (d *SWRLNCDecoder) AddCoded(wire []byte) []RecoveredPacket {
	if len(wire) < 11 {
		return nil
	}
	winStart := binary.BigEndian.Uint32(wire[0:4])
	wlen := int(wire[4])
	seed := binary.BigEndian.Uint32(wire[5:9])
	maxLen := int(binary.BigEndian.Uint16(wire[9:11]))
	if wlen < 2 || wlen > swrlncMaxWindow || maxLen <= 0 || maxLen > d.maxPayload {
		return nil
	}
	if winStart == 0 || uint64(winStart)+uint64(wlen)-1 > math.MaxUint32 {
		return nil
	}
	hdrSz := 11 + wlen*2
	if len(wire) < hdrSz+maxLen {
		return nil
	}

	var origLens [swrlncMaxWindow]int
	off := 11
	for i := 0; i < wlen; i++ {
		l := int(binary.BigEndian.Uint16(wire[off : off+2]))
		if l <= 0 || l > maxLen || l > d.maxPayload {
			return nil
		}
		origLens[i] = l
		off += 2
	}
	coded := wire[off : off+maxLen]

	d.mu.Lock()
	defer d.mu.Unlock()

	// Early Eviction (arXiv:2610.28097): evict equations whose pivot fell behind the new coding window!
	if winStart > swrlncMaxWindow {
		d.evictEarlyLocked(winStart - swrlncMaxWindow)
	}

	eq := &rlncEquation{
		coeffs:   make(map[uint32]byte, wlen),
		origLens: make(map[uint32]int, wlen),
		data:     make([]byte, maxLen),
	}
	copy(eq.data, coded)

	for i := 0; i < wlen; i++ {
		s := winStart + uint32(i)
		c := rlncCoeff(seed, i)
		if knownData, ok := d.known[s]; ok {
			if len(knownData) != origLens[i] || len(knownData) > len(eq.data) {
				return nil
			}
			fec.AddMul(eq.data[:len(knownData)], c, knownData)
		} else {
			eq.coeffs[s] = c
			eq.origLens[s] = origLens[i]
		}
	}

	var out []RecoveredPacket
	d.insertEquationLocked(eq, &out)
	return out
}

// insertEquationLocked reduces `eq` against existing pivot rows in `d.eqs`, normalizes its
// pivot to 1, back-substitutes into existing rows (maintaining RREF!), and cascades any
// degree-1 equations into immediate recovered packets.
func (d *SWRLNCDecoder) insertEquationLocked(eq *rlncEquation, out *[]RecoveredPacket) {
	if !eq.recomputePivot() {
		return
	}

	// Forward elimination against existing pivot rows (bounded loop).
	for {
		pivRow, exists := d.eqs[eq.pivot]
		if !exists {
			break
		}
		factor := eq.coeffs[eq.pivot]
		if factor != 0 {
			if len(pivRow.data) > d.maxPayload {
				return
			}
			eq.ensureLen(len(pivRow.data))
			if len(pivRow.data) > len(eq.data) {
				return
			}
			fec.AddMul(eq.data[:len(pivRow.data)], factor, pivRow.data)
			for col, pc := range pivRow.coeffs {
				nc := eq.coeffs[col] ^ fec.Mul(factor, pc)
				if nc == 0 {
					delete(eq.coeffs, col)
					delete(eq.origLens, col)
				} else {
					eq.coeffs[col] = nc
					if curLen, hasLen := eq.origLens[col]; !hasLen {
						eq.origLens[col] = pivRow.origLens[col]
					} else if pivLen, pHas := pivRow.origLens[col]; pHas && pivLen != curLen {
						return
					}
				}
			}
		}
		if !eq.recomputePivot() {
			return // linearly dependent -> drop cleanly
		}
	}

	// Normalize pivot coefficient to 1 in GF(2^8).
	pivCoeff := eq.coeffs[eq.pivot]
	if pivCoeff != 1 {
		inv := fec.Inv(pivCoeff)
		fec.Scale(eq.data, inv)
		for col, c := range eq.coeffs {
			eq.coeffs[col] = fec.Mul(c, inv)
		}
	}

	// If degree == 1, we just solved this packet in 0 RTT!
	if len(eq.coeffs) == 1 {
		solvedSeq := eq.pivot
		wantLen := eq.origLens[solvedSeq]
		if wantLen <= 0 || wantLen > len(eq.data) {
			return
		}
		rec := make([]byte, wantLen)
		copy(rec, eq.data[:wantLen])
		if d.storeKnownLocked(solvedSeq, rec) {
			d.DecodedCount++
			*out = append(*out, RecoveredPacket{Seq: solvedSeq, Data: rec})
			d.substituteKnownCascadeLocked(solvedSeq, rec, out)
		}
		return
	}

	// Insert into RREF matrix and back-substitute this new pivot out of existing rows
	// so any newly formed degree-1 rows pop out immediately!
	d.eqs[eq.pivot] = eq
	d.evictEarlyLocked(d.evictFloor)

	var newlySolved []RecoveredPacket
	for piv, row := range d.eqs {
		if piv == eq.pivot {
			continue
		}
		factor, has := row.coeffs[eq.pivot]
		if !has || factor == 0 {
			continue
		}
		if len(eq.data) > maxUDPPayload {
			continue
		}
		row.ensureLen(len(eq.data))
		if len(eq.data) > len(row.data) {
			delete(d.eqs, piv)
			continue
		}
		fec.AddMul(row.data[:len(eq.data)], factor, eq.data)
		conflict := false
		for col, ec := range eq.coeffs {
			nc := row.coeffs[col] ^ fec.Mul(factor, ec)
			if nc == 0 {
				delete(row.coeffs, col)
				delete(row.origLens, col)
			} else {
				row.coeffs[col] = nc
				if curLen, hasLen := row.origLens[col]; !hasLen {
					row.origLens[col] = eq.origLens[col]
				} else if eqLen, eHas := eq.origLens[col]; eHas && eqLen != curLen {
					conflict = true
					break
				}
			}
		}
		if conflict {
			delete(d.eqs, piv)
			continue
		}
		if len(row.coeffs) == 1 {
			row.recomputePivot()
			s := row.pivot
			c := row.coeffs[s]
			if c != 1 {
				fec.Scale(row.data, fec.Inv(c))
			}
			wantLen := row.origLens[s]
			delete(d.eqs, piv)
			if wantLen > 0 && wantLen <= len(row.data) {
				rec := make([]byte, wantLen)
				copy(rec, row.data[:wantLen])
				newlySolved = append(newlySolved, RecoveredPacket{Seq: s, Data: rec})
			}
		}
	}

	for _, ns := range newlySolved {
		if d.storeKnownLocked(ns.Seq, ns.Data) {
			d.DecodedCount++
			*out = append(*out, ns)
			d.substituteKnownCascadeLocked(ns.Seq, ns.Data, out)
		}
	}
}

func (d *SWRLNCDecoder) substituteKnownCascadeLocked(seedSeq uint32, seedData []byte, out *[]RecoveredPacket) {
	queue := []RecoveredPacket{{Seq: seedSeq, Data: seedData}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		var reinsert []*rlncEquation
		for piv, row := range d.eqs {
			coeff, has := row.coeffs[cur.Seq]
			if !has {
				continue
			}
			expectedLen, hasLen := row.origLens[cur.Seq]
			if !hasLen || len(cur.Data) != expectedLen || len(cur.Data) > maxUDPPayload {
				delete(d.eqs, piv)
				continue
			}
			row.ensureLen(len(cur.Data))
			if len(cur.Data) > len(row.data) {
				delete(d.eqs, piv)
				continue
			}
			fec.AddMul(row.data[:len(cur.Data)], coeff, cur.Data)
			delete(row.coeffs, cur.Seq)
			delete(row.origLens, cur.Seq)
			if len(row.coeffs) == 0 {
				delete(d.eqs, piv)
				continue
			}
			if len(row.coeffs) == 1 {
				row.recomputePivot()
				s := row.pivot
				c := row.coeffs[s]
				if c != 1 {
					fec.Scale(row.data, fec.Inv(c))
				}
				wantLen := row.origLens[s]
				delete(d.eqs, piv)
				if wantLen > 0 && wantLen <= len(row.data) {
					rec := make([]byte, wantLen)
					copy(rec, row.data[:wantLen])
					if d.storeKnownLocked(s, rec) {
						d.DecodedCount++
						rp := RecoveredPacket{Seq: s, Data: rec}
						*out = append(*out, rp)
						queue = append(queue, rp)
					}
				}
				continue
			}
			if cur.Seq == piv {
				// Leading pivot disappeared -> reinsert row at its new pivot.
				delete(d.eqs, piv)
				reinsert = append(reinsert, row)
			}
		}
		for _, r := range reinsert {
			d.insertEquationLocked(r, out)
		}
	}
}

// HybridFECMode reports the active FEC regime selected by crossover analysis (arXiv:2610.35649).
type HybridFECMode uint8

const (
	HybridFECModeOff   HybridFECMode = 0 // Clean link (< 1% loss, no burst): zero overhead
	HybridFECModeBlock HybridFECMode = 1 // Low loss (1%..p*): ultra-cheap systematic GF(2^8) block parity
	HybridFECModeRLNC  HybridFECMode = 2 // Above p* (>= 3.5%) or burst loss: SW-RLNC Bridging Property!
)

// HybridFECController switches smoothly between Block GF(2^8) parity and SW-RLNC
// across the analytical crossover threshold p* (arXiv:2610.35649).
type HybridFECController struct {
	mu           sync.Mutex
	blockEnc     *fecEncoder
	rlncEnc      *SWRLNCEncoder
	mode         HybridFECMode
	rlncBudget   float64 // fractional repair accumulator (emits coded repair whenever >= 1.0)
	redundancy   float64 // target repair packets per source packet [0.0..0.45]
	crossoverP   float64 // analytical crossover threshold p* (default 0.035)
}

// NewHybridFECController creates a hybrid RS/Block + SW-RLNC FEC controller.
func NewHybridFECController() *HybridFECController {
	return &HybridFECController{
		blockEnc:   newFECEncoder(6),
		rlncEnc:    NewSWRLNCEncoder(swrlncDefaultWindow),
		mode:       HybridFECModeOff,
		crossoverP: CrossoverLossThreshold,
	}
}

// UpdateChannel adapts FEC mode, coding window, and redundancy from live loss, burstiness,
// and optional Olympus RL-CC recommendations (fecDelta, winDelta).
func (h *HybridFECController) UpdateChannel(lossRate float64, bursty bool, rlFecRedundancy float64, rlWindow int) HybridFECMode {
	h.mu.Lock()
	defer h.mu.Unlock()

	if rlWindow >= swrlncMinWindow && rlWindow <= swrlncMaxWindow {
		h.rlncEnc.SetWindow(rlWindow)
	}

	switch {
	case lossRate >= h.crossoverP || bursty || rlFecRedundancy >= 0.16:
		h.mode = HybridFECModeRLNC
		// Bridging Property: continuous redundancy scaling r = clamp(1.35 * loss + 0.06, 0.10, 0.45)
		red := lossRate*1.35 + 0.06
		if bursty && red < 0.18 {
			red = 0.18
		}
		if rlFecRedundancy > 0 {
			red = 0.5*red + 0.5*rlFecRedundancy
		}
		if red < 0.10 {
			red = 0.10
		}
		if red > 0.45 {
			red = 0.45
		}
		h.redundancy = red
	case lossRate >= 0.01 || rlFecRedundancy >= 0.05:
		h.mode = HybridFECModeBlock
		h.blockEnc.SetGroupSize(6)
		h.redundancy = 1.0 / 6.0
	default:
		h.mode = HybridFECModeOff
		h.redundancy = 0
	}
	return h.mode
}

// Mode returns the currently active HybridFECMode.
func (h *HybridFECController) Mode() HybridFECMode {
	h.mu.Lock()
	m := h.mode
	h.mu.Unlock()
	return m
}

// CurrentRedundancy returns the active target FEC repair ratio [0.0..0.45] for RL-CC state telemetry.
func (h *HybridFECController) CurrentRedundancy() float64 {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	r := h.redundancy
	h.mu.Unlock()
	return r
}

// AdvanceAck evicts ACKed source packets from the SW-RLNC sliding window.
func (h *HybridFECController) AdvanceAck(cumAck uint32) {
	h.rlncEnc.AdvanceAck(cumAck)
}

// OnSourceSent feeds a transmitted source packet and returns (isRLNC, groupID, repairWire, ready).
func (h *HybridFECController) OnSourceSent(seq uint32, data []byte) (isRLNC bool, groupID uint32, repairWire []byte, ready bool) {
	h.mu.Lock()
	mode := h.mode
	red := h.redundancy
	h.mu.Unlock()

	// Always keep the SW-RLNC window warm (O(1) slice append) so switching past p* is 0-latency!
	h.rlncEnc.AddSource(seq, data)

	switch mode {
	case HybridFECModeRLNC:
		h.mu.Lock()
		h.rlncBudget += red
		emit := false
		if h.rlncBudget >= 1.0 {
			h.rlncBudget -= 1.0
			emit = true
		}
		h.mu.Unlock()
		if emit {
			if wire, ok := h.rlncEnc.EmitCoded(); ok {
				return true, seq, wire, true
			}
		}
	case HybridFECModeBlock:
		if gid, parity, ok := h.blockEnc.AddData(seq, data); ok {
			return false, gid, parity, true
		}
	}
	return false, 0, nil, false
}
