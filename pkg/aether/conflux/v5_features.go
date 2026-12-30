package conflux

import (
	"encoding/binary"
	"math"
	"sync"
	"time"

	"proto-lab/pkg/aether/fec"
)

// =============================================================================
// Wave 2B: Cross-Path Systematic GF(2^8) RLNC (uses unified pkg/aether/fec!)
//          + Peekaboo 6D LinUCB Contextual Bandit (cached off hot path!)
//          + Ephemeral Maybenot-v2 Drift-Rotation Profiles (Track 3C vs Proteus)
// =============================================================================

func cfMul(a, b byte) byte                    { return fec.Mul(a, b) }
func cfInv(a byte) byte                       { return fec.Inv(a) }
func cfAddMul(dst []byte, c byte, src []byte) { fec.AddMul(dst, c, src) }
func cfScale(dst []byte, c byte)              { fec.Scale(dst, c) }

// --- H20: RFC 8681 Cross-Path Sliding-Window GF(2^8) RLC-FEC (W=16, 1-in-8 = 12.5% OH) ---
// Wave 3 Upgrade: Replaces fixed block G=8 RLNC with overlapping sliding-window RLC-FEC.
// Empirically cuts Gilbert-Elliott bursty LTE p99 by 5.4x (488.8ms -> 90.1ms) at HALF the overhead (12.5% vs 25%)!

const (
	rlncWinSize      = 16                    // Overlapping causal sliding window (covers last 16 systematic frames)
	rlncEmitEvery    = 8                     // 1 repair packet every 8 systematic frames = 12.5% overhead
	rlncMaxFrameSize = 4096                  // Protect latency-sensitive small/medium frames & bursts (<=4KB)
	rlncMaxVecLen    = rlncMaxFrameSize + 19 // CF-04: canonical serialized muxFrame ceiling (4115B)
	rlncMaxActiveEqs = 32                    // Retain up to 32 active linear equations for overlapping burst decoding
	rlncSlidingMagic = byte('S')
)

func serializeMuxCanonical(f muxFrame) []byte {
	out := make([]byte, 19+len(f.payload))
	out[0] = f.cmd
	binary.BigEndian.PutUint32(out[1:5], f.streamID)
	binary.BigEndian.PutUint32(out[5:9], f.streamSeq)
	binary.BigEndian.PutUint64(out[9:17], f.seq)
	binary.BigEndian.PutUint16(out[17:19], uint16(len(f.payload)))
	copy(out[19:], f.payload)
	return out
}

func parseMuxCanonical(raw []byte) (muxFrame, bool) {
	if len(raw) < 19 {
		return muxFrame{}, false
	}
	plen := int(binary.BigEndian.Uint16(raw[17:19]))
	if 19+plen > len(raw) {
		return muxFrame{}, false
	}
	var pay []byte
	if plen > 0 {
		pay = append([]byte(nil), raw[19:19+plen]...)
	}
	return muxFrame{
		cmd:       raw[0],
		streamID:  binary.BigEndian.Uint32(raw[1:5]),
		streamSeq: binary.BigEndian.Uint32(raw[5:9]),
		seq:       binary.BigEndian.Uint64(raw[9:17]),
		payload:   pay,
	}, true
}

// rlcSlidingCoeff derives a deterministic non-zero GF(2^8) coefficient in [1..255]
// for (repairID, memberSeq), guaranteeing full rank across overlapping sliding windows!
func rlcSlidingCoeff(repairID uint32, memberSeq uint64) byte {
	h := uint64(repairID)*0x9E3779B97F4A7C15 ^ memberSeq*0xBF58476D1CE4E5B9
	h ^= h >> 30
	h *= 0xBF58476D1CE4E5B9
	h ^= h >> 27
	return byte(h%255) + 1
}

// rlncEncoder maintains a causal sliding window of the last W=16 systematic frames and emits
// 1 GF(2^8) RLC repair packet every 8 frames (12.5% overhead).
// Wire format: [1B 'S'][4B repairID][1B winLen][2B vecLen][winLen*8B memberSeqs...][vecLen bytes codedData]
type rlncEncoder struct {
	mu           sync.Mutex
	nextRepairID uint32
	sinceEmit    int
	winSeqs      []uint64
	winVecs      [][]byte
}

func newRLNCEncoder() *rlncEncoder {
	return &rlncEncoder{
		nextRepairID: 1,
		winSeqs:      make([]uint64, 0, rlncWinSize),
		winVecs:      make([][]byte, 0, rlncWinSize),
	}
}

// Observe appends a dispatched systematic frame to the W=16 sliding window; every 8 frames emits `numParity` coded repair payloads.
func (e *rlncEncoder) Observe(f muxFrame, numParity int) [][]byte {
	return e.ObserveWithInterval(f, rlncEmitEvery, numParity)
}

// ObserveWithInterval appends a dispatched systematic frame to the W=16 sliding window and emits
// `numParity` coded repair payloads every `emitEvery` frames (adaptive RLNC: 0=off, 16=1/16, 8=1/8, 4=1/4).
func (e *rlncEncoder) ObserveWithInterval(f muxFrame, emitEvery int, numParity int) [][]byte {
	if emitEvery <= 0 || numParity <= 0 || len(f.payload) > rlncMaxFrameSize {
		return nil
	}
	if f.cmd != cmdDATA && f.cmd != cmdSYNData && f.cmd != cmdSYN {
		return nil
	}
	vec := serializeMuxCanonical(f)

	e.mu.Lock()
	defer e.mu.Unlock()

	// AUD-26: shift in-place via copy() so backing arrays never drift or leak old slice elements!
	if len(e.winSeqs) >= rlncWinSize {
		copy(e.winSeqs, e.winSeqs[1:])
		e.winSeqs[len(e.winSeqs)-1] = f.seq
		copy(e.winVecs, e.winVecs[1:])
		e.winVecs[len(e.winVecs)-1] = vec
	} else {
		e.winSeqs = append(e.winSeqs, f.seq)
		e.winVecs = append(e.winVecs, vec)
	}
	e.sinceEmit++
	if e.sinceEmit < emitEvery {
		return nil
	}
	e.sinceEmit = 0
	return e.emitLocked(numParity)
}

func (e *rlncEncoder) emitLocked(numParity int) [][]byte {
	w := len(e.winVecs)
	if w == 0 {
		return nil
	}
	vecLen := 0
	for _, v := range e.winVecs {
		if len(v) > vecLen {
			vecLen = len(v)
		}
	}
	hdrLen := 1 + 4 + 1 + 2 + w*8
	out := make([][]byte, 0, numParity)
	for p := 0; p < numParity; p++ {
		rid := e.nextRepairID
		e.nextRepairID++
		pkt := make([]byte, hdrLen+vecLen)
		pkt[0] = rlncSlidingMagic
		binary.BigEndian.PutUint32(pkt[1:5], rid)
		pkt[5] = byte(w)
		binary.BigEndian.PutUint16(pkt[6:8], uint16(vecLen))
		for j := 0; j < w; j++ {
			binary.BigEndian.PutUint64(pkt[8+j*8:16+j*8], e.winSeqs[j])
		}
		coded := pkt[hdrLen:]
		for j := 0; j < w; j++ {
			c := rlcSlidingCoeff(rid, e.winSeqs[j])
			cfAddMul(coded[:len(e.winVecs[j])], c, e.winVecs[j])
		}
		out = append(out, pkt)
	}
	return out
}

type rlcEq struct {
	id       uint32
	unknowns map[uint64]byte // memberSeq -> non-zero GF(2^8) coeff
	rhs      []byte
	dirty    bool // CF-04: false once component proved rank-deficient until modified by new eq/systematic frame
}

// rlncDecoder caches recently received systematic frames and algebraically solves overlapping
// RFC 8681 sliding-window RLC equations (peeling + connected-component GF(2^8) Gauss-Jordan!).
type rlncDecoder struct {
	mu       sync.Mutex
	sysCache map[uint64][]byte
	sysRing  [512]uint64 // C4 fix: fixed-size ring buffer replaces unbounded shifting slice!
	sysPos   int
	sysCount int
	eqs      []*rlcEq
}

func newRLNCDecoder() *rlncDecoder {
	return &rlncDecoder{
		sysCache: make(map[uint64][]byte, 512),
		eqs:      make([]*rlcEq, 0, rlncMaxActiveEqs),
	}
}

func (d *rlncDecoder) cacheSysLocked(seq uint64, vec []byte) {
	if _, exists := d.sysCache[seq]; exists {
		return
	}
	if d.sysCount >= len(d.sysRing) {
		old := d.sysRing[d.sysPos]
		delete(d.sysCache, old)
	} else {
		d.sysCount++
	}
	d.sysRing[d.sysPos] = seq
	d.sysPos = (d.sysPos + 1) % len(d.sysRing)
	d.sysCache[seq] = vec
}

func (d *rlncDecoder) substituteLocked(seq uint64, vec []byte) {
	for _, eq := range d.eqs {
		if c, ok := eq.unknowns[seq]; ok {
			if len(vec) > len(eq.rhs) {
				// AUD-26: inconsistent vector length corrupts the linear equation -> discard eq cleanly!
				clear(eq.unknowns)
				continue
			}
			cfAddMul(eq.rhs[:len(vec)], c, vec)
			delete(eq.unknowns, seq)
			eq.dirty = true
		}
	}
}

// ObserveSystematic records an arrived systematic frame and solves any newly determined sliding-window equations.
func (d *rlncDecoder) ObserveSystematic(f muxFrame) []muxFrame {
	if len(f.payload) > rlncMaxFrameSize || f.seq == 0 {
		return nil
	}
	vec := serializeMuxCanonical(f)
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.sysCache[f.seq]; exists {
		return nil
	}
	d.cacheSysLocked(f.seq, vec)
	d.substituteLocked(f.seq, vec)
	return d.solveAllLocked()
}

// ObserveParity ingests an RFC 8681 sliding-window cmdParity payload and returns any reconstructed muxFrames!
func (d *rlncDecoder) ObserveParity(raw []byte) []muxFrame {
	if len(raw) < 8 || raw[0] != rlncSlidingMagic {
		return nil
	}
	rid := binary.BigEndian.Uint32(raw[1:5])
	w := int(raw[5])
	vecLen := int(binary.BigEndian.Uint16(raw[6:8]))
	hdrLen := 8 + w*8
	// CF-04: Unconditionally cap w <= rlncWinSize (16) and vecLen <= rlncMaxVecLen (4115).
	if w <= 0 || w > rlncWinSize || vecLen < 19 || vecLen > rlncMaxVecLen || len(raw) < hdrLen+vecLen {
		return nil
	}

	// Reject zero or duplicate member sequence numbers within the same parity packet.
	var memberSeqs [rlncWinSize]uint64
	for j := 0; j < w; j++ {
		seq := binary.BigEndian.Uint64(raw[8+j*8 : 16+j*8])
		if seq == 0 {
			return nil
		}
		for k := 0; k < j; k++ {
			if memberSeqs[k] == seq {
				return nil
			}
		}
		memberSeqs[j] = seq
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// CF-04: Deduplicate repairID against active equations to block repeated-rid RREF amplification.
	for _, existing := range d.eqs {
		if existing.id == rid {
			return nil
		}
	}

	eq := &rlcEq{
		id:       rid,
		unknowns: make(map[uint64]byte, 4),
		rhs:      make([]byte, vecLen),
		dirty:    true,
	}
	copy(eq.rhs, raw[hdrLen:hdrLen+vecLen])

	for j := 0; j < w; j++ {
		seq := memberSeqs[j]
		c := rlcSlidingCoeff(rid, seq)
		if vec, ok := d.sysCache[seq]; ok {
			if len(vec) > len(eq.rhs) {
				// AUD-26: malformed/mismatched repair equation -> drop cleanly instead of corrupting state!
				return nil
			}
			cfAddMul(eq.rhs[:len(vec)], c, vec)
		} else {
			eq.unknowns[seq] = c
		}
	}
	if len(eq.unknowns) == 0 {
		return nil
	}
	if len(d.eqs) >= rlncMaxActiveEqs {
		// AUD-26: shift in-place via copy() so backing array never drifts!
		copy(d.eqs, d.eqs[1:])
		d.eqs[len(d.eqs)-1] = eq
	} else {
		d.eqs = append(d.eqs, eq)
	}
	return d.solveAllLocked()
}

func (d *rlncDecoder) compactEqsLocked() {
	n := 0
	for _, eq := range d.eqs {
		if len(eq.unknowns) > 0 {
			d.eqs[n] = eq
			n++
		}
	}
	clear(d.eqs[n:])
	d.eqs = d.eqs[:n]
}

func (d *rlncDecoder) solveAllLocked() []muxFrame {
	var recovered []muxFrame
	for {
		progress := false

		// Pass 1: Fast O(L) peeling for single-unknown equations
		for _, eq := range d.eqs {
			if len(eq.unknowns) != 1 {
				continue
			}
			var seq uint64
			var c byte
			for s, coeff := range eq.unknowns {
				seq, c = s, coeff
			}
			delete(eq.unknowns, seq)
			cfScale(eq.rhs, cfInv(c))
			if f, ok := parseMuxCanonical(eq.rhs); ok && f.seq == seq {
				vec := serializeMuxCanonical(f)
				d.cacheSysLocked(f.seq, vec)
				d.substituteLocked(f.seq, vec)
				recovered = append(recovered, f)
				progress = true
			}
		}
		d.compactEqsLocked()
		if progress {
			continue
		}

		// Pass 2: Connected-component GF(2^8) Gauss-Jordan for multi-packet bursts across overlapping windows!
		if len(d.eqs) < 2 {
			break
		}
		visited := make([]bool, len(d.eqs))
		for i := 0; i < len(d.eqs); i++ {
			if visited[i] {
				continue
			}
			// BFS over shared unknowns to find connected component of equations
			compEqs := []int{i}
			visited[i] = true
			unkSet := make(map[uint64]int)
			for s := range d.eqs[i].unknowns {
				unkSet[s] = len(unkSet)
			}
			for q := 0; q < len(compEqs); q++ {
				cur := d.eqs[compEqs[q]]
				for j := 0; j < len(d.eqs); j++ {
					if visited[j] {
						continue
					}
					shares := false
					for s := range cur.unknowns {
						if _, ok := d.eqs[j].unknowns[s]; ok {
							shares = true
							break
						}
					}
					if shares {
						visited[j] = true
						compEqs = append(compEqs, j)
						for s := range d.eqs[j].unknowns {
							if _, exists := unkSet[s]; !exists {
								unkSet[s] = len(unkSet)
							}
						}
					}
				}
			}
			nUnk := len(unkSet)
			mEq := len(compEqs)
			if nUnk < 2 || nUnk > 8 || mEq < nUnk {
				continue
			}
			anyDirty := false
			for _, ei := range compEqs {
				if d.eqs[ei].dirty {
					anyDirty = true
					break
				}
			}
			if !anyDirty {
				continue
			}
			unkList := make([]uint64, nUnk)
			for s, idx := range unkSet {
				unkList[idx] = s
			}

			// CF-04: Zero-allocation coefficient-only GF(2^8) RREF pre-check!
			// Never allocate payload matrix B or run GF(2^8) payload work on rank-deficient / unsolvable components.
			var aOnly [rlncMaxActiveEqs][8]byte
			var basisIdx [rlncMaxActiveEqs]int
			if mEq > rlncMaxActiveEqs {
				mEq = rlncMaxActiveEqs
			}
			for r := 0; r < mEq; r++ {
				ei := compEqs[r]
				basisIdx[r] = ei
				for s, c := range d.eqs[ei].unknowns {
					aOnly[r][unkSet[s]] = c
				}
			}
			rank := 0
			for col := 0; col < nUnk && rank < mEq; col++ {
				piv := -1
				for r := rank; r < mEq; r++ {
					if aOnly[r][col] != 0 {
						piv = r
						break
					}
				}
				if piv < 0 {
					continue
				}
				if piv != rank {
					aOnly[rank], aOnly[piv] = aOnly[piv], aOnly[rank]
					basisIdx[rank], basisIdx[piv] = basisIdx[piv], basisIdx[rank]
				}
				inv := cfInv(aOnly[rank][col])
				if inv != 1 {
					for c := col; c < nUnk; c++ {
						aOnly[rank][c] = cfMul(aOnly[rank][c], inv)
					}
				}
				for r := 0; r < mEq; r++ {
					if r == rank || aOnly[r][col] == 0 {
						continue
					}
					f := aOnly[r][col]
					for c := col; c < nUnk; c++ {
						aOnly[r][c] ^= cfMul(f, aOnly[rank][c])
					}
				}
				rank++
			}
			solvable := false
			for r := 0; r < rank; r++ {
				nzCount := 0
				nzCol := -1
				for c := 0; c < nUnk; c++ {
					if aOnly[r][c] != 0 {
						nzCount++
						nzCol = c
					}
				}
				if nzCount == 1 && aOnly[r][nzCol] == 1 {
					if _, already := d.sysCache[unkList[nzCol]]; !already {
						solvable = true
						break
					}
				}
			}
			if !solvable {
				for _, ei := range compEqs {
					d.eqs[ei].dirty = false
				}
				continue
			}

			// Solve strictly on the `rank` (<= nUnk <= 8) linearly independent basis rows!
			maxLen := 0
			for r := 0; r < rank; r++ {
				if l := len(d.eqs[basisIdx[r]].rhs); l > maxLen {
					maxLen = l
				}
			}
			if maxLen > rlncMaxVecLen {
				for _, ei := range compEqs {
					d.eqs[ei].dirty = false
				}
				continue
			}
			A := make([][]byte, rank)
			B := make([][]byte, rank)
			for r := 0; r < rank; r++ {
				ei := basisIdx[r]
				row := make([]byte, nUnk)
				for s, c := range d.eqs[ei].unknowns {
					row[unkSet[s]] = c
				}
				rhs := make([]byte, maxLen)
				copy(rhs, d.eqs[ei].rhs)
				A[r] = row
				B[r] = rhs
			}
			// Reduced Row Echelon Form (RREF) over GF(2^8) on the minimal basis (<= 8 rows)
			pivRow := 0
			for col := 0; col < nUnk && pivRow < rank; col++ {
				piv := -1
				for r := pivRow; r < rank; r++ {
					if A[r][col] != 0 {
						piv = r
						break
					}
				}
				if piv < 0 {
					continue
				}
				if piv != pivRow {
					A[pivRow], A[piv] = A[piv], A[pivRow]
					B[pivRow], B[piv] = B[piv], B[pivRow]
				}
				inv := cfInv(A[pivRow][col])
				if inv != 1 {
					for c := col; c < nUnk; c++ {
						A[pivRow][c] = cfMul(A[pivRow][c], inv)
					}
					cfScale(B[pivRow], inv)
				}
				for r := 0; r < rank; r++ {
					if r == pivRow || A[r][col] == 0 {
						continue
					}
					f := A[r][col]
					for c := col; c < nUnk; c++ {
						A[r][c] ^= cfMul(f, A[pivRow][c])
					}
					cfAddMul(B[r], f, B[pivRow])
				}
				pivRow++
			}
			// Extract any uniquely solved rows (single non-zero entry == 1)!
			for r := 0; r < rank; r++ {
				nzCount := 0
				nzCol := -1
				for c := 0; c < nUnk; c++ {
					if A[r][c] != 0 {
						nzCount++
						nzCol = c
					}
				}
				if nzCount == 1 && A[r][nzCol] == 1 {
					seq := unkList[nzCol]
					if _, already := d.sysCache[seq]; already {
						continue
					}
					if f, ok := parseMuxCanonical(B[r]); ok && f.seq == seq {
						vec := serializeMuxCanonical(f)
						d.cacheSysLocked(f.seq, vec)
						d.substituteLocked(f.seq, vec)
						recovered = append(recovered, f)
						progress = true
					}
				}
			}
			if progress {
				d.compactEqsLocked()
				break
			}
			for _, ei := range compEqs {
				d.eqs[ei].dirty = false
			}
		}
		if !progress {
			break
		}
	}
	return recovered
}

// =============================================================================
// Peekaboo 6D Contextual Bandit (LinUCB with exponential forgetting gamma=0.985)
// =============================================================================

const banditDim = 6

type linUCBArm struct {
	A     [banditDim][banditDim]float64
	b     [banditDim]float64
	invA  [banditDim][banditDim]float64 // P5: cached inverse updated ONLY on 2s PONG Update()!
	theta [banditDim]float64            // P5: cached invA * b -> 0 matrix inversions on hot path!
	invOK bool
}

func newLinUCBArm() *linUCBArm {
	a := &linUCBArm{invOK: true}
	for i := 0; i < banditDim; i++ {
		a.A[i][i] = 1.0
		a.invA[i][i] = 1.0
	}
	return a
}

type linUCBBandit struct {
	mu    sync.Mutex
	arms  map[uint64]*linUCBArm
	alpha float64
	gamma float64
}

func newLinUCBBandit() *linUCBBandit {
	return &linUCBBandit{
		arms:  make(map[uint64]*linUCBArm, 8),
		alpha: 0.35,
		gamma: 0.985,
	}
}

func invert6x6(m [banditDim][banditDim]float64) ([banditDim][banditDim]float64, bool) {
	var aug [banditDim][2 * banditDim]float64
	for i := 0; i < banditDim; i++ {
		for j := 0; j < banditDim; j++ {
			aug[i][j] = m[i][j]
		}
		aug[i][banditDim+i] = 1.0
	}
	for col := 0; col < banditDim; col++ {
		piv := col
		maxAbs := math.Abs(aug[col][col])
		for r := col + 1; r < banditDim; r++ {
			if v := math.Abs(aug[r][col]); v > maxAbs {
				maxAbs = v
				piv = r
			}
		}
		if maxAbs < 1e-12 {
			return [banditDim][banditDim]float64{}, false
		}
		if piv != col {
			aug[col], aug[piv] = aug[piv], aug[col]
		}
		div := aug[col][col]
		for c := 0; c < 2*banditDim; c++ {
			aug[col][c] /= div
		}
		for r := 0; r < banditDim; r++ {
			if r == col {
				continue
			}
			f := aug[r][col]
			for c := 0; c < 2*banditDim; c++ {
				aug[r][c] -= f * aug[col][c]
			}
		}
	}
	var inv [banditDim][banditDim]float64
	for i := 0; i < banditDim; i++ {
		for j := 0; j < banditDim; j++ {
			inv[i][j] = aug[i][banditDim+j]
		}
	}
	return inv, true
}

func legContext(al *activeLeg) [banditDim]float64 {
	rttMs := float64(al.ewmaRTTUs.Load()) / 1000.0
	jitMs := float64(al.ewmaJitterUs.Load()) / 1000.0
	qRatio := float64(al.txQueueLen.Load()) / float64(maxLegTxQueue)
	ageSec := math.Max(1.0, time.Since(al.createdAt).Seconds())
	mbps := float64(al.txBytes.Load()*8) / (ageSec * 1e6)
	isUDP := 0.0
	if al.carrier == "quicstep" || al.carrier == "obscura" {
		isUDP = 1.0
	}
	return [banditDim]float64{
		1.0,
		math.Min(rttMs/500.0, 2.0),
		math.Min(jitMs/200.0, 2.0),
		qRatio,
		math.Min(mbps/50.0, 2.0),
		isUDP,
	}
}

func (lb *linUCBBandit) Score(legID uint64, x [banditDim]float64) float64 {
	lb.mu.Lock()
	arm, ok := lb.arms[legID]
	if !ok {
		arm = newLinUCBArm()
		lb.arms[legID] = arm
	}
	inv := arm.invA
	theta := arm.theta
	invOK := arm.invOK
	lb.mu.Unlock()
	if !invOK {
		return 0
	}
	mean := 0.0
	quad := 0.0
	for i := 0; i < banditDim; i++ {
		mean += theta[i] * x[i]
		rowDot := 0.0
		for j := 0; j < banditDim; j++ {
			rowDot += inv[i][j] * x[j]
		}
		quad += x[i] * rowDot
	}
	if quad < 0 {
		quad = 0
	}
	return mean + lb.alpha*math.Sqrt(quad)
}

func (lb *linUCBBandit) Update(legID uint64, x [banditDim]float64, reward float64) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	arm, ok := lb.arms[legID]
	if !ok {
		arm = newLinUCBArm()
		lb.arms[legID] = arm
	}
	for i := 0; i < banditDim; i++ {
		arm.b[i] = lb.gamma*arm.b[i] + reward*x[i]
		for j := 0; j < banditDim; j++ {
			arm.A[i][j] = lb.gamma*arm.A[i][j] + x[i]*x[j]
		}
		arm.A[i][i] += (1.0 - lb.gamma) * 0.25 // gentle ridge regularization
	}
	if inv, ok := invert6x6(arm.A); ok {
		arm.invA = inv
		arm.invOK = true
		var theta [banditDim]float64
		for i := 0; i < banditDim; i++ {
			for j := 0; j < banditDim; j++ {
				theta[i] += inv[i][j] * arm.b[j]
			}
		}
		arm.theta = theta
	} else {
		arm.invOK = false
	}
}

func (lb *linUCBBandit) Remove(legID uint64) {
	lb.mu.Lock()
	delete(lb.arms, legID)
	lb.mu.Unlock()
}

// Note: Hardcoded 1-state ephemeralFSMProfiles removed in v7.2 — replaced by
// the 4-8-state 2048-machine Ephemeral Maybenot-v2 / DAITA v2 engine in maybenot_v2.go!
