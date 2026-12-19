package obscura_rtp

import (
	"encoding/binary"
	mrand "math/rand"
	"sort"
	"sync"

	"proto-lab/pkg/aether/fec"
)

// Module 2: Obscura-FEC — Zero-Overhead Sliding-Window RLNC over GF(2^8)
// Shares unified 4x-unrolled GF(2^8) table from proto-lab/pkg/aether/fec!

func gfMul(a, b byte) byte                    { return fec.Mul(a, b) }
func gfInv(a byte) byte                       { return fec.Inv(a) }
func gfAddMul(dst []byte, c byte, src []byte) { fec.AddMul(dst, c, src) }
func gfScale(dst []byte, c byte)              { fec.Scale(dst, c) }

// encodeCanonicalCell serializes a logical txPacket into a fixed self-describing byte vector for RLNC:
// [1B flags][4B streamID][2B payLen][payload...]
func encodeCanonicalCell(p *txPacket) []byte {
	out := make([]byte, 7+len(p.payload))
	out[0] = p.flags
	binary.BigEndian.PutUint32(out[1:5], p.streamID)
	binary.BigEndian.PutUint16(out[5:7], uint16(len(p.payload)))
	copy(out[7:], p.payload)
	return out
}

func decodeCanonicalCell(seq uint32, raw []byte) (*txPacket, bool) {
	if len(raw) < 7 {
		return nil, false
	}
	flags := raw[0]
	streamID := binary.BigEndian.Uint32(raw[1:5])
	payLen := int(binary.BigEndian.Uint16(raw[5:7]))
	if 7+payLen > len(raw) {
		return nil, false
	}
	var pay []byte
	if payLen > 0 {
		pay = append([]byte(nil), raw[7:7+payLen]...)
	}
	return &txPacket{
		seq:      seq,
		streamID: streamID,
		flags:    flags,
		payload:  pay,
	}, true
}

// buildFECRepair constructs an RLNC repair payload over GF(2^8) from up to 6 active packets.
// Wire format: [1B numTerms][numTerms * (4B seq + 1B coeff)][2B combLen][combined bytes...]
// Returns nil if no combination fits within maxBytes.
func buildFECRepair(pkts []*txPacket, rng *mrand.Rand, maxBytes int) []byte {
	if len(pkts) == 0 {
		return nil
	}
	if len(pkts) > 6 {
		pkts = pkts[:6]
	}
	// Filter packets that fit comfortably inside maxBytes with room for RLNC header
	hdrLen := 1 + len(pkts)*5 + 2
	maxComb := maxBytes - hdrLen
	if maxComb < 16 {
		return nil
	}

	var cells [][]byte
	var seqs []uint32
	combLen := 0
	for _, p := range pkts {
		c := encodeCanonicalCell(p)
		if len(c) > maxComb {
			continue
		}
		cells = append(cells, c)
		seqs = append(seqs, p.seq)
		if len(c) > combLen {
			combLen = len(c)
		}
	}
	if len(cells) == 0 {
		return nil
	}

	hdrLen = 1 + len(cells)*5 + 2
	out := make([]byte, hdrLen+combLen)
	out[0] = byte(len(cells))
	comb := out[hdrLen:]
	for i, c := range cells {
		coeff := byte(1 + rng.Intn(255)) // uniform non-zero in GF(2^8)
		off := 1 + i*5
		binary.BigEndian.PutUint32(out[off:off+4], seqs[i])
		out[off+4] = coeff
		gfAddMul(comb, coeff, c)
	}
	binary.BigEndian.PutUint16(out[hdrLen-2:hdrLen], uint16(combLen))
	return out
}

type fecEq struct {
	coeffs map[uint32]byte // unknown seq -> non-zero GF(2^8) coeff
	data   []byte          // right-hand side vector
}

// fecDecoder performs sliding-window GF(2^8) substitution and Gaussian elimination (up to 6 unknowns)
// to recover lost Obscura-RTP packets at 0 ms delay.
type fecDecoder struct {
	mu      sync.Mutex
	known   map[uint32][]byte // seq -> canonical cell bytes
	knownQ  []uint32
	eqs     []*fecEq
	maxKeep int
}

func newFECDecoder() *fecDecoder {
	return &fecDecoder{
		known:   make(map[uint32][]byte, 128),
		maxKeep: 96,
	}
}

func (d *fecDecoder) AddSource(seq uint32, raw []byte) []*txPacket {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.known[seq]; ok {
		return nil
	}
	d.storeKnownLocked(seq, raw)
	return d.solveLocked()
}

func (d *fecDecoder) AddRepair(wire []byte) []*txPacket {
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
	if hdrLen+combLen > len(wire) || combLen < 7 {
		return nil
	}

	eq := &fecEq{
		coeffs: make(map[uint32]byte, k),
		data:   append([]byte(nil), wire[hdrLen:hdrLen+combLen]...),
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

	d.mu.Lock()
	defer d.mu.Unlock()
	d.substituteLocked(eq)
	if len(eq.coeffs) == 0 {
		return nil
	}
	d.eqs = append(d.eqs, eq)
	if len(d.eqs) > 24 {
		d.eqs = d.eqs[len(d.eqs)-24:]
	}
	return d.solveLocked()
}

func (d *fecDecoder) storeKnownLocked(seq uint32, raw []byte) {
	cp := append([]byte(nil), raw...)
	d.known[seq] = cp
	d.knownQ = append(d.knownQ, seq)
	for len(d.knownQ) > d.maxKeep {
		old := d.knownQ[0]
		d.knownQ = d.knownQ[1:]
		delete(d.known, old)
	}
}

func (d *fecDecoder) substituteLocked(eq *fecEq) {
	for seq, coeff := range eq.coeffs {
		if raw, ok := d.known[seq]; ok {
			if len(raw) > len(eq.data) {
				grow := make([]byte, len(raw))
				copy(grow, eq.data)
				eq.data = grow
			}
			gfAddMul(eq.data, coeff, raw)
			delete(eq.coeffs, seq)
		}
	}
}

func (d *fecDecoder) solveLocked() []*txPacket {
	var recovered []*txPacket

	for {
		progressed := false
		// Step 1: Substitute all known cells & solve any 1-unknown equations immediately (O(1))
		kept := d.eqs[:0]
		for _, eq := range d.eqs {
			d.substituteLocked(eq)
			if len(eq.coeffs) == 0 {
				continue
			}
			if len(eq.coeffs) == 1 {
				for seq, coeff := range eq.coeffs {
					raw := append([]byte(nil), eq.data...)
					gfScale(raw, gfInv(coeff))
					if pkt, ok := decodeCanonicalCell(seq, raw); ok {
						d.storeKnownLocked(seq, encodeCanonicalCell(pkt))
						recovered = append(recovered, pkt)
						progressed = true
					}
				}
				continue
			}
			kept = append(kept, eq)
		}
		d.eqs = kept

		if progressed {
			continue
		}

		// Step 2: If >= 2 pending equations exist, run compact GF(2^8) Gaussian elimination over unknowns (<= 8)
		if len(d.eqs) >= 2 {
			if recs := d.gaussianSolveLocked(); len(recs) > 0 {
				recovered = append(recovered, recs...)
				continue
			}
		}
		break
	}
	return recovered
}

func (d *fecDecoder) gaussianSolveLocked() []*txPacket {
	// Collect unique unknown sequence numbers
	unkSet := make(map[uint32]struct{})
	maxDataLen := 0
	for _, eq := range d.eqs {
		for s := range eq.coeffs {
			unkSet[s] = struct{}{}
		}
		if len(eq.data) > maxDataLen {
			maxDataLen = len(eq.data)
		}
	}
	m := len(unkSet)
	if m < 2 || m > 8 || len(d.eqs) < m {
		return nil
	}
	unks := make([]uint32, 0, m)
	for s := range unkSet {
		unks = append(unks, s)
	}
	sort.Slice(unks, func(i, j int) bool { return unks[i] < unks[j] })
	colIdx := make(map[uint32]int, m)
	for i, s := range unks {
		colIdx[s] = i
	}

	rows := len(d.eqs)
	mat := make([][]byte, rows)
	rhs := make([][]byte, rows)
	for r, eq := range d.eqs {
		mat[r] = make([]byte, m)
		for s, c := range eq.coeffs {
			mat[r][colIdx[s]] = c
		}
		rhs[r] = make([]byte, maxDataLen)
		copy(rhs[r], eq.data)
	}

	// Gauss-Jordan elimination over GF(2^8)
	pivRow := 0
	pivCols := make([]int, 0, m)
	for col := 0; col < m && pivRow < rows; col++ {
		found := -1
		for r := pivRow; r < rows; r++ {
			if mat[r][col] != 0 {
				found = r
				break
			}
		}
		if found == -1 {
			continue
		}
		mat[pivRow], mat[found] = mat[found], mat[pivRow]
		rhs[pivRow], rhs[found] = rhs[found], rhs[pivRow]

		inv := gfInv(mat[pivRow][col])
		for c := col; c < m; c++ {
			mat[pivRow][c] = gfMul(mat[pivRow][c], inv)
		}
		gfScale(rhs[pivRow], inv)

		for r := 0; r < rows; r++ {
			if r == pivRow || mat[r][col] == 0 {
				continue
			}
			f := mat[r][col]
			for c := col; c < m; c++ {
				mat[r][c] ^= gfMul(f, mat[pivRow][c])
			}
			gfAddMul(rhs[r], f, rhs[pivRow])
		}
		pivCols = append(pivCols, col)
		pivRow++
	}

	// Extract any fully solved row (exactly one non-zero entry == 1)
	var recovered []*txPacket
	for r := 0; r < pivRow; r++ {
		nzCount := 0
		nzCol := -1
		for c := 0; c < m; c++ {
			if mat[r][c] != 0 {
				nzCount++
				nzCol = c
			}
		}
		if nzCount == 1 && mat[r][nzCol] == 1 {
			seq := unks[nzCol]
			if _, already := d.known[seq]; !already {
				if pkt, ok := decodeCanonicalCell(seq, rhs[r]); ok {
					d.storeKnownLocked(seq, encodeCanonicalCell(pkt))
					recovered = append(recovered, pkt)
				}
			}
		}
	}
	return recovered
}
