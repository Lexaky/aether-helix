package rlnc

import (
	"encoding/binary"
	"fmt"
	"sync"
)

const (
	// GenSize is the systematic RLNC generation size G = 8 fixed cells.
	GenSize = 8
	// CellPayloadSize is the fixed payload capacity per cell (1200 B).
	CellPayloadSize = 1200
	// CodedMetaSize holds [2B ActualLen][8B SentAtNs] inside the coded GF(2^8) vector
	// so algebraically reconstructed cells recover exact length and original send timestamp.
	CodedMetaSize = 10
	// CodedWidth is the exact GF(2^8) vector width: 10 + 1200 = 1210 bytes.
	CodedWidth = CodedMetaSize + CellPayloadSize
	// MaxParity is the maximum adaptive parity count R per generation.
	MaxParity = 3
)

type CellKind uint8

const (
	CellSystematic CellKind = 0x01
	CellParity     CellKind = 0x02
)

const (
	LegTCP1 uint8 = 0
	LegTCP2 uint8 = 1
	LegUDP  uint8 = 2
	LegHuma uint8 = 3
)

// Cell is a systematic or coded RLNC cell belonging to generation GenID.
type Cell struct {
	GenID     uint32
	Kind      CellKind
	CellIdx   uint8              // 0..7 for systematic; 0..2 for parity index
	ActualLen uint16             // valid payload length (0..1200) for systematic cells
	SentAtNs  int64              // sender timestamp (ns)
	LegID     uint8              // physical leg that carried this cell
	Coeffs    [GenSize]byte      // unit vector e_i for systematic; GF(2^8) vector for parity
	Coded     [CodedWidth]byte   // canonical GF(2^8) vector: [2B ActualLen][8B SentAtNs][1200B Payload]
}

// NewSystematicCell builds a fixed-width systematic cell from up to 1200 bytes of payload.
func NewSystematicCell(genID uint32, idx uint8, payload []byte, sentAtNs int64) (*Cell, error) {
	if idx >= GenSize {
		return nil, fmt.Errorf("invalid systematic cell index %d (G=%d)", idx, GenSize)
	}
	if len(payload) > CellPayloadSize {
		return nil, fmt.Errorf("payload %d exceeds CellPayloadSize %d", len(payload), CellPayloadSize)
	}
	c := &Cell{
		GenID:     genID,
		Kind:      CellSystematic,
		CellIdx:   idx,
		ActualLen: uint16(len(payload)),
		SentAtNs:  sentAtNs,
	}
	c.Coeffs[idx] = 1
	binary.BigEndian.PutUint16(c.Coded[0:2], c.ActualLen)
	binary.BigEndian.PutUint64(c.Coded[2:10], uint64(sentAtNs))
	copy(c.Coded[CodedMetaSize:], payload)
	return c, nil
}

// PayloadBytes returns a copy of the exact logical payload carried by a systematic cell.
func (c *Cell) PayloadBytes() []byte {
	n := int(c.ActualLen)
	if n > CellPayloadSize {
		n = CellPayloadSize
	}
	out := make([]byte, n)
	copy(out, c.Coded[CodedMetaSize:CodedMetaSize+n])
	return out
}

// GlobalSeq returns the unique monotonic cell sequence number GenID*G + CellIdx.
func (c *Cell) GlobalSeq() uint64 {
	return uint64(c.GenID)*GenSize + uint64(c.CellIdx)
}

// CauchyCoeff returns the (parityIdx, cellIdx) entry of an MDS Cauchy matrix over GF(2^8):
//   c_{r,j} = 1 / (x_r ^ y_j) where x_r = r (0..15), y_j = 0x80 | j (128..135).
// Because all x_r and y_j are pairwise distinct in GF(2^8), EVERY G x G submatrix of
// [I_G ; C_{R x G}] is mathematically guaranteed invertible (zero rank-deficiency risk).
func CauchyCoeff(parityIdx, cellIdx int) byte {
	x := byte(parityIdx & 0x0F)
	y := byte(0x80 | (cellIdx & 0x0F))
	return GFInv(x ^ y)
}

// Encoder generates systematic RLNC parity cells over GF(2^8).
type Encoder struct{}

// EncodeParity produces numParity (0..MaxParity) linear parity cells from a full
// generation of G=8 systematic cells.
func (e *Encoder) EncodeParity(genID uint32, systematic [GenSize]*Cell, numParity int, sentAtNs int64) []*Cell {
	if numParity <= 0 {
		return nil
	}
	if numParity > MaxParity {
		numParity = MaxParity
	}
	out := make([]*Cell, numParity)
	for r := 0; r < numParity; r++ {
		p := &Cell{
			GenID:    genID,
			Kind:     CellParity,
			CellIdx:  uint8(r),
			SentAtNs: sentAtNs,
			LegID:    LegUDP,
		}
		for j := 0; j < GenSize; j++ {
			if systematic[j] == nil {
				continue
			}
			coeff := CauchyCoeff(r, j)
			p.Coeffs[j] = coeff
			GFAddMul(p.Coded[:], coeff, systematic[j].Coded[:])
		}
		out[r] = p
	}
	return out
}

// AdaptiveFEC implements a Scheduler-Agnostic Adaptive-FEC controller
// (inspired by Adaptive-FEC for MPQUIC) that drives R in [1..3] from smoothed loss rate.
type AdaptiveFEC struct {
	mu          sync.Mutex
	lossEWMA    float64
	alpha       float64
	fixedParity int // >= 0 forces a fixed R; < 0 enables adaptive R in [1..3]
	enabled     bool
}

// NewAdaptiveFEC creates an adaptive FEC controller (R in 1..3).
func NewAdaptiveFEC(alpha float64) *AdaptiveFEC {
	if alpha <= 0 || alpha > 1 {
		alpha = 0.15
	}
	return &AdaptiveFEC{
		alpha:       alpha,
		fixedParity: -1,
		enabled:     true,
	}
}

// NewFixedFEC creates a fixed-parity controller (R=0 disables FEC, R=1 gives 1-in-8, etc.).
func NewFixedFEC(r int) *AdaptiveFEC {
	if r < 0 {
		r = 0
	}
	if r > MaxParity {
		r = MaxParity
	}
	return &AdaptiveFEC{
		alpha:       0.15,
		fixedParity: r,
		enabled:     r > 0,
	}
}

// ObserveOutcome updates the smoothed per-path loss EWMA with a single packet event.
func (af *AdaptiveFEC) ObserveOutcome(lost bool) {
	v := 0.0
	if lost {
		v = 1.0
	}
	af.mu.Lock()
	af.lossEWMA = (1.0-af.alpha)*af.lossEWMA + af.alpha*v
	af.mu.Unlock()
}

// UpdateLossRate blends a measured loss rate sample into the EWMA.
func (af *AdaptiveFEC) UpdateLossRate(sample float64) {
	if sample < 0 {
		sample = 0
	}
	if sample > 1 {
		sample = 1
	}
	af.mu.Lock()
	af.lossEWMA = (1.0-af.alpha)*af.lossEWMA + af.alpha*sample
	af.mu.Unlock()
}

// SetInitialLoss seeds the loss EWMA (e.g., from initial probe telemetry).
func (af *AdaptiveFEC) SetInitialLoss(loss float64) {
	af.mu.Lock()
	af.lossEWMA = loss
	af.mu.Unlock()
}

// LossEWMA returns the current smoothed loss rate.
func (af *AdaptiveFEC) LossEWMA() float64 {
	af.mu.Lock()
	defer af.mu.Unlock()
	return af.lossEWMA
}

// ParityCount returns the number of UDP parity cells R to emit for the next generation.
func (af *AdaptiveFEC) ParityCount() int {
	af.mu.Lock()
	defer af.mu.Unlock()
	if !af.enabled {
		return 0
	}
	if af.fixedParity >= 0 {
		return af.fixedParity
	}
	// Scheduler-agnostic adaptive ladder tuned for G=8:
	//   loss < 2.5%:  R = 1 (12.5% parity; P(<=1 drop) >= 99% at 2% loss)
	//   2.5%..6.8%:   R = 2 (25.0% parity; P(<=2 drops) >= 99% at 5% loss)
	//   >= 6.8%:      R = 3 (37.5% parity; P(<=3 drops) >= 98% at 10% loss)
	switch {
	case af.lossEWMA >= 0.068:
		return 3
	case af.lossEWMA >= 0.025:
		return 2
	default:
		return 1
	}
}

// DecodedCell represents a systematic cell ready for immediate delivery to the stream layer.
type DecodedCell struct {
	GenID           uint32
	CellIdx         uint8
	GlobalSeq       uint64
	Payload         []byte
	SentAtNs        int64
	RecoveredByRLNC bool
}

// DecoderStats holds exact receiver-side algebraic recovery counters.
type DecoderStats struct {
	SystematicReceived    int64
	ParityReceived        int64
	RLNCInstantRecoveries int64
	DuplicatesIgnored     int64
	RedundantParity       int64
	GenerationsCompleted  int64
}

type genState struct {
	genID uint32
	// Reduced echelon basis indexed by pivot column (0..GenSize-1).
	// hasPivot[col] == true means basisCoeff[col][col] == 1 and basisCoeff[col][0..col-1] == 0.
	hasPivot   [GenSize]bool
	basisCoeff [GenSize][GenSize]byte
	basisData  [GenSize][CodedWidth]byte
	rank       int

	delivered [GenSize]bool
	delivCnt  int
	completed bool
}

// Decoder maintains a generation buffer and performs incremental GF(2^8) Gaussian elimination.
// The exact instant ANY G linearly independent cells arrive across {TCP#1, TCP#2, UDP},
// all missing systematic cells in that generation are algebraically reconstructed in 0 ms extra RTT.
type Decoder struct {
	mu           sync.Mutex
	gens         map[uint32]*genState
	completed    map[uint32]struct{}
	completedQ   []uint32
	maxCompleted int
	stats        DecoderStats
}

func NewDecoder() *Decoder {
	return &Decoder{
		gens:         make(map[uint32]*genState, 64),
		completed:    make(map[uint32]struct{}, 1024),
		maxCompleted: 4096,
	}
}

// Stats returns a snapshot of decoder telemetry.
func (d *Decoder) Stats() DecoderStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stats
}

// AddCell ingests a systematic or parity cell and returns all newly available systematic
// cells (including any missing TCP cells instantaneously reconstructed via GF(2^8) elimination).
func (d *Decoder) AddCell(cell *Cell) []DecodedCell {
	if cell == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if cell.Kind == CellSystematic {
		if cell.CellIdx >= GenSize {
			return nil
		}
		if _, done := d.completed[cell.GenID]; done {
			// Late duplicate TCP cell arriving after generation already decoded via RLNC!
			d.stats.DuplicatesIgnored++
			return nil
		}
		g := d.getOrCreateGenLocked(cell.GenID)
		if g.delivered[cell.CellIdx] {
			d.stats.DuplicatesIgnored++
			return nil
		}
		d.stats.SystematicReceived++

		// Deliver this systematic cell immediately.
		var out []DecodedCell
		g.delivered[cell.CellIdx] = true
		g.delivCnt++
		out = append(out, decodeFromCodedVector(cell.GenID, cell.CellIdx, &cell.Coded, false))

		// Insert unit equation into the generation's GF(2^8) echelon basis.
		var coeffs [GenSize]byte
		coeffs[cell.CellIdx] = 1
		var rhs [CodedWidth]byte
		rhs = cell.Coded
		d.insertRowLocked(g, &coeffs, &rhs)

		// If rank just hit GenSize (e.g., earlier UDP parity + this 8th cell), solve remaining!
		if g.rank == GenSize && g.delivCnt < GenSize {
			recs := d.solveFullRankLocked(g)
			out = append(out, recs...)
		}
		if g.delivCnt == GenSize {
			d.markCompletedLocked(g)
		}
		return out
	}

	if cell.Kind == CellParity {
		if _, done := d.completed[cell.GenID]; done {
			d.stats.RedundantParity++
			return nil
		}
		g := d.getOrCreateGenLocked(cell.GenID)
		if g.completed {
			d.stats.RedundantParity++
			return nil
		}
		d.stats.ParityReceived++

		coeffs := cell.Coeffs
		rhs := cell.Coded
		if !d.insertRowLocked(g, &coeffs, &rhs) {
			d.stats.RedundantParity++
			return nil
		}
		if g.rank == GenSize {
			recs := d.solveFullRankLocked(g)
			if g.delivCnt == GenSize {
				d.markCompletedLocked(g)
			}
			return recs
		}
	}

	return nil
}

func (d *Decoder) getOrCreateGenLocked(genID uint32) *genState {
	g, ok := d.gens[genID]
	if !ok {
		g = &genState{genID: genID}
		d.gens[genID] = g
	}
	return g
}

// insertRowLocked reduces (coeffs, rhs) against the current upper-triangular GF(2^8) basis.
// Returns true if the row was linearly independent and increased rank.
func (d *Decoder) insertRowLocked(g *genState, coeffs *[GenSize]byte, rhs *[CodedWidth]byte) bool {
	for col := 0; col < GenSize; col++ {
		c := coeffs[col]
		if c == 0 {
			continue
		}
		if g.hasPivot[col] {
			// Eliminate col using existing pivot row
			for k := col; k < GenSize; k++ {
				coeffs[k] ^= GFMul(c, g.basisCoeff[col][k])
			}
			GFAddMul(rhs[:], c, g.basisData[col][:])
		} else {
			// Normalize pivot to 1 and store new basis row
			inv := GFInv(c)
			for k := col; k < GenSize; k++ {
				coeffs[k] = GFMul(coeffs[k], inv)
			}
			GFScale(rhs[:], inv)
			g.basisCoeff[col] = *coeffs
			g.basisData[col] = *rhs
			g.hasPivot[col] = true
			g.rank++
			return true
		}
	}
	return false
}

// solveFullRankLocked performs GF(2^8) Gauss-Jordan back-substitution once rank == GenSize
// and extracts every previously missing systematic cell in 0 ms extra RTT.
func (d *Decoder) solveFullRankLocked(g *genState) []DecodedCell {
	// Upper-triangular matrix with 1s on diagonal -> back-substitute from col = GenSize-1 down to 0
	for col := GenSize - 1; col >= 0; col-- {
		for row := 0; row < col; row++ {
			f := g.basisCoeff[row][col]
			if f == 0 {
				continue
			}
			g.basisCoeff[row][col] = 0
			GFAddMul(g.basisData[row][:], f, g.basisData[col][:])
		}
	}

	var recovered []DecodedCell
	for idx := 0; idx < GenSize; idx++ {
		if g.delivered[idx] {
			continue
		}
		g.delivered[idx] = true
		g.delivCnt++
		d.stats.RLNCInstantRecoveries++
		recovered = append(recovered, decodeFromCodedVector(g.genID, uint8(idx), &g.basisData[idx], true))
	}
	return recovered
}

func (d *Decoder) markCompletedLocked(g *genState) {
	if g.completed {
		return
	}
	g.completed = true
	d.stats.GenerationsCompleted++
	delete(d.gens, g.genID)
	d.completed[g.genID] = struct{}{}
	d.completedQ = append(d.completedQ, g.genID)
	for len(d.completedQ) > d.maxCompleted {
		old := d.completedQ[0]
		d.completedQ = d.completedQ[1:]
		delete(d.completed, old)
	}
}

func decodeFromCodedVector(genID uint32, idx uint8, vec *[CodedWidth]byte, recovered bool) DecodedCell {
	actualLen := int(binary.BigEndian.Uint16(vec[0:2]))
	if actualLen > CellPayloadSize {
		actualLen = CellPayloadSize
	}
	sentAtNs := int64(binary.BigEndian.Uint64(vec[2:10]))
	pay := make([]byte, actualLen)
	copy(pay, vec[CodedMetaSize:CodedMetaSize+actualLen])
	return DecodedCell{
		GenID:           genID,
		CellIdx:         idx,
		GlobalSeq:       uint64(genID)*GenSize + uint64(idx),
		Payload:         pay,
		SentAtNs:        sentAtNs,
		RecoveredByRLNC: recovered,
	}
}

// InOrderReassembler orders DecodedCells by GlobalSeq so the application sees a lossless
// contiguous byte stream — exposing exact head-of-line delay when cells are stalled.
type InOrderReassembler struct {
	mu      sync.Mutex
	nextSeq uint64
	buf     map[uint64]DecodedCell
}

func NewInOrderReassembler() *InOrderReassembler {
	return &InOrderReassembler{
		buf: make(map[uint64]DecodedCell, 128),
	}
}

// Push inserts a decoded cell and returns all newly contiguous in-order cells.
func (r *InOrderReassembler) Push(c DecodedCell) []DecodedCell {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.GlobalSeq < r.nextSeq {
		return nil
	}
	if _, exists := r.buf[c.GlobalSeq]; !exists {
		r.buf[c.GlobalSeq] = c
	}
	var ready []DecodedCell
	for {
		next, ok := r.buf[r.nextSeq]
		if !ok {
			break
		}
		delete(r.buf, r.nextSeq)
		r.nextSeq++
		ready = append(ready, next)
	}
	return ready
}

// NextSeq returns the next expected contiguous cell sequence number.
func (r *InOrderReassembler) NextSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nextSeq
}
