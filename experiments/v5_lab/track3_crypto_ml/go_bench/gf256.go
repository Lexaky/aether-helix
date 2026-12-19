package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// GF(2^8) arithmetic over primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1),
// identical to standard RLNC / Reed-Solomon / Aether-Helix FEC.

const gf256Poly uint16 = 0x11D

var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfInv      [256]byte
	gfMulTable [256][256]byte
)

func init() {
	x := uint16(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[byte(x)] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= gf256Poly
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	gfInv[0] = 0
	for a := 1; a < 256; a++ {
		gfInv[a] = gfExp[255-int(gfLog[a])]
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if a == 0 || b == 0 {
				gfMulTable[a][b] = 0
			} else {
				gfMulTable[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
			}
		}
	}
}

func gfMul(a, b byte) byte {
	return gfMulTable[a][b]
}

// gfMulAddSlice computes dst[i] ^= coeff * src[i] in GF(2^8).
func gfMulAddSlice(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	if coeff == 1 {
		for i := range dst {
			dst[i] ^= src[i]
		}
		return
	}
	row := &gfMulTable[coeff]
	for i := range dst {
		dst[i] ^= row[src[i]]
	}
}

func gfScaleSlice(dst []byte, coeff byte) {
	if coeff == 1 {
		return
	}
	row := &gfMulTable[coeff]
	for i := range dst {
		dst[i] = row[dst[i]]
	}
}

// shardCoeffs returns the deterministic GF(2^8) linear combination vector of length k
// for a given (epoch, phase, shardID):
//   - shardID < k: systematic unit vector e_{shardID}
//   - k <= shardID < 256: Cauchy matrix row c[j] = 1 / (shardID ^ j) in GF(2^8)
//     (mathematically guaranteed MDS full-rank for ANY k received shards out of 256!)
//   - shardID >= 256: deterministic SHA-256 PRNG RLNC vector in GF(2^8)^k (unlimited rateless fountain!)
func shardCoeffs(epoch uint32, phase byte, k int, shardID uint16) []byte {
	coeffs := make([]byte, k)
	if int(shardID) < k {
		coeffs[shardID] = 1
		return coeffs
	}
	if int(shardID) < 256 {
		x := byte(shardID)
		for j := 0; j < k; j++ {
			coeffs[j] = gfInv[x^byte(j)]
		}
		return coeffs
	}
	// Unlimited rateless RLNC parity shards for shardID >= 256.
	var seed [16]byte
	binary.BigEndian.PutUint32(seed[0:4], epoch)
	seed[4] = phase
	binary.BigEndian.PutUint16(seed[5:7], shardID)
	copy(seed[7:], "SPQRRLNC")
	h := sha256.Sum256(seed[:])
	for j := 0; j < k; j++ {
		if j < len(h) {
			coeffs[j] = h[j]
		} else {
			seed[15] = byte(j / 32)
			h2 := sha256.Sum256(seed[:])
			coeffs[j] = h2[j%32]
		}
		if coeffs[j] == 0 {
			coeffs[j] = 1
		}
	}
	return coeffs
}

// SystematicEncoder splits an arbitrary payload into k systematic shards of shardSize bytes
// and can emit unlimited GF(2^8) linear parity shards on demand.
type SystematicEncoder struct {
	epoch     uint32
	phase     byte
	k         int
	shardSize int
	origLen   int
	shards    [][]byte
}

func NewSystematicEncoder(epoch uint32, phase byte, payload []byte, shardSize int) *SystematicEncoder {
	k := (len(payload) + shardSize - 1) / shardSize
	if k == 0 {
		k = 1
	}
	shards := make([][]byte, k)
	for i := 0; i < k; i++ {
		buf := make([]byte, shardSize)
		start := i * shardSize
		end := start + shardSize
		if end > len(payload) {
			end = len(payload)
		}
		if start < len(payload) {
			copy(buf, payload[start:end])
		}
		shards[i] = buf
	}
	return &SystematicEncoder{
		epoch:     epoch,
		phase:     phase,
		k:         k,
		shardSize: shardSize,
		origLen:   len(payload),
		shards:    shards,
	}
}

func (e *SystematicEncoder) K() int { return e.k }

// EmitShard produces the shardSize-byte payload for shardID (systematic if < k, GF(2^8) linear parity if >= k).
func (e *SystematicEncoder) EmitShard(shardID uint16) []byte {
	out := make([]byte, e.shardSize)
	if int(shardID) < e.k {
		copy(out, e.shards[shardID])
		return out
	}
	coeffs := shardCoeffs(e.epoch, e.phase, e.k, shardID)
	for j := 0; j < e.k; j++ {
		gfMulAddSlice(out, e.shards[j], coeffs[j])
	}
	return out
}

// RLNCDecoder performs incremental GF(2^8) Gaussian elimination as shards arrive in any order.
type RLNCDecoder struct {
	epoch     uint32
	phase     byte
	k         int
	shardSize int
	origLen   int

	hasPivot    []bool
	pivotCoeffs [][]byte
	pivotData   [][]byte
	rank        int
	decoded     []byte
}

func NewRLNCDecoder(epoch uint32, phase byte, k, shardSize, origLen int) *RLNCDecoder {
	return &RLNCDecoder{
		epoch:       epoch,
		phase:       phase,
		k:           k,
		shardSize:   shardSize,
		origLen:     origLen,
		hasPivot:    make([]bool, k),
		pivotCoeffs: make([][]byte, k),
		pivotData:   make([][]byte, k),
	}
}

func (d *RLNCDecoder) Rank() int  { return d.rank }
func (d *RLNCDecoder) Done() bool { return d.decoded != nil }

// AddShard incorporates one received shard. Returns (innovative, done).
func (d *RLNCDecoder) AddShard(shardID uint16, shard []byte) (bool, bool, error) {
	if len(shard) != d.shardSize {
		return false, d.Done(), errors.New("spqr: invalid shard size")
	}
	if d.Done() {
		return false, true, nil
	}

	coeffs := shardCoeffs(d.epoch, d.phase, d.k, shardID)
	data := make([]byte, d.shardSize)
	copy(data, shard)

	for col := 0; col < d.k; col++ {
		c := coeffs[col]
		if c == 0 {
			continue
		}
		if d.hasPivot[col] {
			gfMulAddSlice(coeffs[col:], d.pivotCoeffs[col][col:], c)
			gfMulAddSlice(data, d.pivotData[col], c)
		} else {
			inv := gfInv[c]
			gfScaleSlice(coeffs[col:], inv)
			gfScaleSlice(data, inv)
			d.hasPivot[col] = true
			d.pivotCoeffs[col] = coeffs
			d.pivotData[col] = data
			d.rank++
			if d.rank == d.k {
				d.backSubstitute()
				return true, true, nil
			}
			return true, false, nil
		}
	}
	// Linearly dependent (duplicate or redundant) shard.
	return false, false, nil
}

func (d *RLNCDecoder) backSubstitute() {
	for col := d.k - 1; col >= 0; col-- {
		for row := 0; row < col; row++ {
			c := d.pivotCoeffs[row][col]
			if c != 0 {
				d.pivotCoeffs[row][col] = 0
				gfMulAddSlice(d.pivotData[row], d.pivotData[col], c)
			}
		}
	}
	out := make([]byte, 0, d.k*d.shardSize)
	for i := 0; i < d.k; i++ {
		out = append(out, d.pivotData[i]...)
	}
	d.decoded = out[:d.origLen]
}

func (d *RLNCDecoder) Bytes() []byte {
	return d.decoded
}
