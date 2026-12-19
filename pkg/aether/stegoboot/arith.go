// Package stegoboot implements Approach N24: Provably Secure Meteor/Discop-Style
// Finite-Precision Arithmetic-Coding Steganographic Bootstrap for Aether-Helix v6.0.
//
// Following Meteor (Kaptchuk et al., CCS 2021) and Discop (Ding et al., IEEE S&P 2023),
// arbitrary binary bootstrap payloads (64..256B, e.g. compressed Aether server address,
// port, PSK, and N2 Classic McEliece 32-byte public key hash) are authenticated,
// encrypted into computationally uniform bits, and mapped through an exact 32-bit
// finite-precision arithmetic coder onto a realistic non-uniform Russian or English
// natural-language cover grammar with KL-divergence ≈ 0 and 100% bit-exact decoding.
package stegoboot

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	arithPrecBits = 32
	arithFull     = uint64(1) << arithPrecBits // 0x100000000
	arithHalf     = arithFull >> 1             // 0x80000000
	arithQuarter  = arithHalf >> 1             // 0x40000000
	arithThreeQtr = arithHalf + arithQuarter   // 0xC0000000
	arithMask     = arithFull - 1              // 0xFFFFFFFF
	maxDistWeight = uint64(1) << 16            // Ensures every weight>=1 has width >= 2^14
)

var (
	ErrInvalidDistribution = errors.New("stegoboot: invalid token probability distribution")
	ErrSymbolOutOfRange    = errors.New("stegoboot: symbol index out of range")
)

// Distribution holds a finite discrete probability distribution with exact integer
// cumulative weights for lossless finite-precision arithmetic coding.
type Distribution struct {
	Weights []uint32
	Cum     []uint64 // length len(Weights)+1; Cum[0]=0, Cum[K]=Total
	Total   uint64
}

// NewDistribution validates positive integer weights and builds cumulative sums.
func NewDistribution(weights []uint32) (*Distribution, error) {
	if len(weights) < 2 {
		return nil, fmt.Errorf("%w: need at least 2 symbols", ErrInvalidDistribution)
	}
	cum := make([]uint64, len(weights)+1)
	var total uint64
	for i, w := range weights {
		if w == 0 {
			return nil, fmt.Errorf("%w: zero weight at index %d", ErrInvalidDistribution, i)
		}
		total += uint64(w)
		cum[i+1] = total
	}
	if total > maxDistWeight {
		return nil, fmt.Errorf("%w: total weight %d exceeds max %d", ErrInvalidDistribution, total, maxDistWeight)
	}
	cp := append([]uint32(nil), weights...)
	return &Distribution{
		Weights: cp,
		Cum:     cum,
		Total:   total,
	}, nil
}

// Prob returns the exact model probability P(sym) in (0, 1).
func (d *Distribution) Prob(sym int) float64 {
	return float64(d.Weights[sym]) / float64(d.Total)
}

// Entropy returns the exact Shannon entropy H(P) in bits.
func (d *Distribution) Entropy() float64 {
	var h float64
	for i := range d.Weights {
		p := d.Prob(i)
		h -= p * math.Log2(p)
	}
	return h
}

// bitReader feeds payload bits MSB-first and then cryptographically uniform
// SHA-256-CTR padding bits so the arithmetic coder's input stays strictly uniform.
type bitReader struct {
	data    []byte
	bitPos  int
	padSeed [32]byte
	padCtr  uint32
	padBuf  [32]byte
	padBit  int
}

func newBitReader(data []byte, padSeed [32]byte) *bitReader {
	return &bitReader{
		data:    data,
		padSeed: padSeed,
		padBit:  256, // trigger first block refill on demand
	}
}

func (br *bitReader) nextBit() uint64 {
	totalDataBits := len(br.data) * 8
	if br.bitPos < totalDataBits {
		byteIdx := br.bitPos >> 3
		shift := 7 - uint(br.bitPos&7)
		bit := uint64((br.data[byteIdx] >> shift) & 1)
		br.bitPos++
		return bit
	}
	// Uniform random padding bits beyond the framed payload.
	if br.padBit >= 256 {
		h := sha256.New()
		h.Write([]byte("stegoboot:pad:v1"))
		h.Write(br.padSeed[:])
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], br.padCtr)
		h.Write(cbuf[:])
		copy(br.padBuf[:], h.Sum(nil))
		br.padCtr++
		br.padBit = 0
	}
	byteIdx := br.padBit >> 3
	shift := 7 - uint(br.padBit&7)
	bit := uint64((br.padBuf[byteIdx] >> shift) & 1)
	br.padBit++
	return bit
}

// ArithStegoEncoder maps a uniform encrypted bitstream onto cover tokens drawn
// from exact conditional distributions (arithmetic decoder used as stego encoder).
type ArithStegoEncoder struct {
	low         uint64
	high        uint64
	code        uint64
	emittedBits int
	pendingBits int
	reader      *bitReader

	// Cumulative analytical KL divergence between finite-precision intervals and P.
	totalExactKL float64
	totalEntropy float64
	steps        int
}

// NewArithStegoEncoder initializes a 32-bit finite-precision arithmetic stego encoder.
func NewArithStegoEncoder(framedCiphertext []byte, padSeed [32]byte) *ArithStegoEncoder {
	br := newBitReader(framedCiphertext, padSeed)
	var code uint64
	for i := 0; i < arithPrecBits; i++ {
		code = (code << 1) | br.nextBit()
	}
	return &ArithStegoEncoder{
		low:    0,
		high:   arithFull,
		code:   code,
		reader: br,
	}
}

// Sample selects the unique cover symbol index corresponding to the current arithmetic
// code window under dist, updates the interval, and renormalizes.
func (e *ArithStegoEncoder) Sample(dist *Distribution) int {
	rng := e.high - e.low
	k := len(dist.Weights)

	// Accumulate analytical finite-precision KL(Q_codec || P) for this step.
	var stepKL float64
	prevBound := e.low
	chosen := k - 1
	var chosenLow, chosenHigh uint64
	found := false

	for j := 0; j < k; j++ {
		subLow := prevBound
		subHigh := e.low + (rng*dist.Cum[j+1])/dist.Total
		prevBound = subHigh

		q := float64(subHigh-subLow) / float64(rng)
		p := dist.Prob(j)
		if q > 0 && p > 0 {
			stepKL += q * math.Log2(q/p)
		}
		if !found && e.code >= subLow && e.code < subHigh {
			chosen = j
			chosenLow = subLow
			chosenHigh = subHigh
			found = true
		}
	}
	if stepKL < 0 {
		stepKL = 0 // guard floating-point rounding near 0
	}
	e.totalExactKL += stepKL
	e.totalEntropy += dist.Entropy()
	e.steps++

	e.low = chosenLow
	e.high = chosenHigh

	// Witten-Neal-Cleary E1/E2/E3 renormalization, tracking exact bits recoverable by decoder.
	for {
		if e.high <= arithHalf {
			e.emittedBits += 1 + e.pendingBits
			e.pendingBits = 0
			e.low <<= 1
			e.high <<= 1
			e.code = ((e.code << 1) & arithMask) | e.reader.nextBit()
		} else if e.low >= arithHalf {
			e.emittedBits += 1 + e.pendingBits
			e.pendingBits = 0
			e.low = (e.low - arithHalf) << 1
			e.high = (e.high - arithHalf) << 1
			e.code = (((e.code - arithHalf) << 1) & arithMask) | e.reader.nextBit()
		} else if e.low >= arithQuarter && e.high <= arithThreeQtr {
			e.pendingBits++
			e.low = (e.low - arithQuarter) << 1
			e.high = (e.high - arithQuarter) << 1
			e.code = (((e.code - arithQuarter) << 1) & arithMask) | e.reader.nextBit()
		} else {
			break
		}
	}
	return chosen
}

// EmittedBits returns the exact number of input bits guaranteed to be recovered
// by ArithStegoDecoder from the symbols emitted so far.
func (e *ArithStegoEncoder) EmittedBits() int {
	return e.emittedBits
}

// MeanExactKL returns the mean analytical per-token KL divergence D_KL(Q_codec || P) in bits.
func (e *ArithStegoEncoder) MeanExactKL() float64 {
	if e.steps == 0 {
		return 0
	}
	return e.totalExactKL / float64(e.steps)
}

// MeanModelEntropy returns the average conditional Shannon entropy H(T|S) across emitted tokens.
func (e *ArithStegoEncoder) MeanModelEntropy() float64 {
	if e.steps == 0 {
		return 0
	}
	return e.totalEntropy / float64(e.steps)
}

// Steps returns the number of cover tokens sampled so far.
func (e *ArithStegoEncoder) Steps() int {
	return e.steps
}

// ArithStegoDecoder recovers the exact original bitstream from a sequence of cover
// token indices and their conditional distributions (arithmetic encoder used as stego decoder).
type ArithStegoDecoder struct {
	low         uint64
	high        uint64
	pendingBits int

	buf     []byte
	curByte byte
	curBits uint
	bitLen  int
}

// NewArithStegoDecoder initializes a 32-bit finite-precision arithmetic stego decoder.
func NewArithStegoDecoder() *ArithStegoDecoder {
	return &ArithStegoDecoder{
		low:  0,
		high: arithFull,
	}
}

func (d *ArithStegoDecoder) emitBit(b byte) {
	d.curByte = (d.curByte << 1) | (b & 1)
	d.curBits++
	d.bitLen++
	if d.curBits == 8 {
		d.buf = append(d.buf, d.curByte)
		d.curByte = 0
		d.curBits = 0
	}
}

// Feed consumes one parsed cover token index under dist and emits any resolved bits.
func (d *ArithStegoDecoder) Feed(dist *Distribution, sym int) error {
	if sym < 0 || sym >= len(dist.Weights) {
		return fmt.Errorf("%w: %d not in [0, %d)", ErrSymbolOutOfRange, sym, len(dist.Weights))
	}
	rng := d.high - d.low
	subLow := d.low + (rng*dist.Cum[sym])/dist.Total
	subHigh := d.low + (rng*dist.Cum[sym+1])/dist.Total
	d.low = subLow
	d.high = subHigh

	for {
		if d.high <= arithHalf {
			d.emitBit(0)
			for ; d.pendingBits > 0; d.pendingBits-- {
				d.emitBit(1)
			}
			d.low <<= 1
			d.high <<= 1
		} else if d.low >= arithHalf {
			d.emitBit(1)
			for ; d.pendingBits > 0; d.pendingBits-- {
				d.emitBit(0)
			}
			d.low = (d.low - arithHalf) << 1
			d.high = (d.high - arithHalf) << 1
		} else if d.low >= arithQuarter && d.high <= arithThreeQtr {
			d.pendingBits++
			d.low = (d.low - arithQuarter) << 1
			d.high = (d.high - arithQuarter) << 1
		} else {
			break
		}
	}
	return nil
}

// BitLen returns the number of bits decoded so far.
func (d *ArithStegoDecoder) BitLen() int {
	return d.bitLen
}

// Bytes returns all complete decoded bytes accumulated so far.
func (d *ArithStegoDecoder) Bytes() []byte {
	return append([]byte(nil), d.buf...)
}
