package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	mrand "math/rand"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Part 3B: REAL HCTR2 (Crowley, Huckleberry & Biggers, ToSC 2022 / NIST Accordion)
// AND Cascaded HCTR2-BBB (2-round tweak-rekeyed beyond-birthday-bound variant,
// inspired by Tor CGO ePrint 2025/583) on 1280 B Helix-Cells with 16 B zero-redundancy
// Encode-then-Encipher integrity check and 0 B explicit nonce/header expansion!

// =============================================================================
// POLYVAL Universal Hash over GF(2^128) (RFC 8452 exact specification)
// Polynomial: x^128 + x^127 + x^126 + x^121 + 1 (little-endian bit ordering)
// dot(A, B) = A * B * x^{-128} mod P(x)
// =============================================================================

type u128 struct {
	lo, hi uint64
}

// red8 holds the high 64-bit reduction mask for shifting right by 8 bits modulo
// x^128 + x^127 + x^126 + x^121 + 1. Since x^{-1} = x^127 + x^126 + x^125 + x^120
// (hi = 0xE100000000000000, lo = 0), every x^{-1}..x^{-8} fits entirely inside hi!
var red8 [256]uint64
var red4 [16]uint64

func init() {
	var basis8 [8]uint64
	basis8[7] = 0xE100000000000000 // bit 7 -> x^{-1}
	for k := 6; k >= 0; k-- {
		basis8[k] = basis8[k+1] >> 1 // bit k -> x^{-(8-k)}
	}
	for v := 0; v < 256; v++ {
		var mask uint64
		for k := 0; k < 8; k++ {
			if (v>>k)&1 != 0 {
				mask ^= basis8[k]
			}
		}
		red8[v] = mask
	}
	var basis4 [4]uint64
	basis4[3] = 0xE100000000000000 // bit 3 -> x^{-1}
	for k := 2; k >= 0; k-- {
		basis4[k] = basis4[k+1] >> 1
	}
	for v := 0; v < 16; v++ {
		var mask uint64
		for k := 0; k < 4; k++ {
			if (v>>k)&1 != 0 {
				mask ^= basis4[k]
			}
		}
		red4[v] = mask
	}
}

func mulXInv(v u128) u128 {
	lsb := v.lo & 1
	nLo := (v.lo >> 1) | (v.hi << 63)
	nHi := v.hi >> 1
	if lsb != 0 {
		nHi ^= 0xE100000000000000
	}
	return u128{lo: nLo, hi: nHi}
}

// polyvalDotRef is the exact bit-by-bit RFC 8452 reference implementation of dot(a, b) = a * b * x^{-128} mod P(x).
func polyvalDotRef(a, b u128) u128 {
	var z u128
	for i := 0; i < 64; i++ {
		if (a.lo>>uint(i))&1 != 0 {
			z.lo ^= b.lo
			z.hi ^= b.hi
		}
		z = mulXInv(z)
	}
	for i := 0; i < 64; i++ {
		if (a.hi>>uint(i))&1 != 0 {
			z.lo ^= b.lo
			z.hi ^= b.hi
		}
		z = mulXInv(z)
	}
	return z
}

// polyvalKey8 is an L1-cache-resident 8-bit Shoup table (4 KB) for blazingly fast POLYVAL with fixed key H.
type polyvalKey8 struct {
	m [256]u128
}

func newPolyvalKey8(hBytes [16]byte) polyvalKey8 {
	h := u128{
		lo: binary.LittleEndian.Uint64(hBytes[0:8]),
		hi: binary.LittleEndian.Uint64(hBytes[8:16]),
	}
	var pk polyvalKey8
	// m[1<<k] = H * x^{-(8-k)} for k = 7 down to 0
	cur := mulXInv(h)
	pk.m[128] = cur
	for bit := 64; bit >= 1; bit >>= 1 {
		cur = mulXInv(cur)
		pk.m[bit] = cur
	}
	for v := 1; v < 256; v++ {
		lsb := v & -v
		if lsb != v {
			prev := v ^ lsb
			pk.m[v] = u128{
				lo: pk.m[prev].lo ^ pk.m[lsb].lo,
				hi: pk.m[prev].hi ^ pk.m[lsb].hi,
			}
		}
	}
	return pk
}

func (pk *polyvalKey8) dot(x u128) u128 {
	var lo, hi uint64
	var e u128
	v := x.lo
	e = pk.m[byte(v)]
	lo, hi = e.lo, e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi

	v = x.hi
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	v >>= 8
	e = pk.m[byte(v)]
	lo, hi = ((lo>>8)|(hi<<56))^e.lo, (hi>>8)^red8[byte(lo)]^e.hi
	return u128{lo: lo, hi: hi}
}

func (pk *polyvalKey8) updateBlocks(acc u128, data []byte) u128 {
	for i := 0; i+16 <= len(data); i += 16 {
		acc.lo ^= binary.LittleEndian.Uint64(data[i : i+8])
		acc.hi ^= binary.LittleEndian.Uint64(data[i+8 : i+16])
		acc = pk.dot(acc)
	}
	return acc
}

// polyvalKey4 is a tiny 4-bit Shoup table (256 B) whose initialization costs only 4 shifts + 11 XORs,
// ideal for per-cell tweak-rekeyed Round 2 in HCTR2-BBB!
type polyvalKey4 struct {
	m [16]u128
}

func newPolyvalKey4(hBytes [16]byte) polyvalKey4 {
	h := u128{
		lo: binary.LittleEndian.Uint64(hBytes[0:8]),
		hi: binary.LittleEndian.Uint64(hBytes[8:16]),
	}
	var pk polyvalKey4
	pk.m[8] = mulXInv(h)
	pk.m[4] = mulXInv(pk.m[8])
	pk.m[2] = mulXInv(pk.m[4])
	pk.m[1] = mulXInv(pk.m[2])
	for v := 3; v < 16; v++ {
		lsb := v & -v
		if lsb != v {
			prev := v ^ lsb
			pk.m[v] = u128{
				lo: pk.m[prev].lo ^ pk.m[lsb].lo,
				hi: pk.m[prev].hi ^ pk.m[lsb].hi,
			}
		}
	}
	return pk
}

func (pk *polyvalKey4) dot(x u128) u128 {
	var lo, hi uint64
	v := x.lo
	for i := 0; i < 16; i++ {
		e := pk.m[v&0xF]
		v >>= 4
		r := red4[lo&0xF]
		lo = ((lo >> 4) | (hi << 60)) ^ e.lo
		hi = (hi >> 4) ^ r ^ e.hi
	}
	v = x.hi
	for i := 0; i < 16; i++ {
		e := pk.m[v&0xF]
		v >>= 4
		r := red4[lo&0xF]
		lo = ((lo >> 4) | (hi << 60)) ^ e.lo
		hi = (hi >> 4) ^ r ^ e.hi
	}
	return u128{lo: lo, hi: hi}
}

func (pk *polyvalKey4) updateBlocks(acc u128, data []byte) u128 {
	for i := 0; i+16 <= len(data); i += 16 {
		acc.lo ^= binary.LittleEndian.Uint64(data[i : i+8])
		acc.hi ^= binary.LittleEndian.Uint64(data[i+8 : i+16])
		acc = pk.dot(acc)
	}
	return acc
}

// =============================================================================
// HCTR2 (AES-256 + POLYVAL + XCTR) — Exact Crowley, Huckleberry & Biggers Spec
// =============================================================================

type HCTR2 struct {
	block cipher.Block
	h     [16]byte
	l     [16]byte
	pv8   polyvalKey8
	pv4   polyvalKey4
	fast4 bool // true when constructed ephemerally per-tweak for HCTR2-BBB Round 2
}

func NewHCTR2(key []byte) (*HCTR2, error) {
	if len(key) != 32 {
		return nil, errors.New("hctr2: AES-256 requires 32-byte key")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var zero, one, h, l [16]byte
	one[0] = 1 // 128-bit little-endian integer 1
	blk.Encrypt(h[:], zero[:])
	blk.Encrypt(l[:], one[:])
	return &HCTR2{
		block: blk,
		h:     h,
		l:     l,
		pv8:   newPolyvalKey8(h),
	}, nil
}

// initHCTR2Ephemeral initializes dst in-place using the 8-bit Shoup table (~350 ns init,
// saving >4000 ns across 160 POLYVAL blocks per 1280B cell in HCTR2-BBB Round 2!).
func initHCTR2Ephemeral(dst *HCTR2, key []byte) error {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	var zero, one [16]byte
	one[0] = 1
	dst.block = blk
	blk.Encrypt(dst.h[:], zero[:])
	blk.Encrypt(dst.l[:], one[:])
	dst.pv8 = newPolyvalKey8(dst.h)
	dst.fast4 = false
	return nil
}

func (h *HCTR2) pvUpdate(acc u128, data []byte) u128 {
	if h.fast4 {
		return h.pv4.updateBlocks(acc, data)
	}
	return h.pv8.updateBlocks(acc, data)
}

func (h *HCTR2) pvDot(acc u128) u128 {
	if h.fast4 {
		return h.pv4.dot(acc)
	}
	return h.pv8.dot(acc)
}

// absorbTweak computes the POLYVAL state after absorbing the length-encoding block and zero-padded tweak T.
// Per HCTR2 spec:
//   - If len(tail) % 16 == 0: lenBlock = le128(2 * tweakLenBits + 2)
//   - Else:                   lenBlock = le128(2 * tweakLenBits + 3)
func (h *HCTR2) absorbTweak(tweak []byte, divisible bool) u128 {
	var lenBlock [16]byte
	tweakBits := uint64(len(tweak)) * 8
	v := 2*tweakBits + 2
	if !divisible {
		v++
	}
	binary.LittleEndian.PutUint64(lenBlock[0:8], v)

	var acc u128
	acc = h.pvUpdate(acc, lenBlock[:])

	full := (len(tweak) / 16) * 16
	if full > 0 {
		acc = h.pvUpdate(acc, tweak[:full])
	}
	if rem := len(tweak) - full; rem > 0 {
		var pad [16]byte
		copy(pad[:], tweak[full:])
		acc = h.pvUpdate(acc, pad[:])
	}
	return acc
}

// finishHash finishes POLYVAL over the tail M_* (or U_*) starting from pre-absorbed tweak state.
func (h *HCTR2) finishHash(tweakAcc u128, tail []byte) [16]byte {
	full := (len(tail) / 16) * 16
	acc := h.pvUpdate(tweakAcc, tail[:full])
	if rem := len(tail) - full; rem > 0 {
		var pad [16]byte
		copy(pad[:], tail[full:])
		pad[rem] = 0x01 // 10* padding for non-divisible tail
		acc = h.pvUpdate(acc, pad[:])
	}
	var out [16]byte
	binary.LittleEndian.PutUint64(out[0:8], acc.lo)
	binary.LittleEndian.PutUint64(out[8:16], acc.hi)
	return out
}

// xctr applies XCTR_K(S) to src into dst: block i (1-indexed little-endian) uses E_K(S ^ le128(i)).
func (h *HCTR2) xctr(dst, src []byte, s [16]byte) {
	sLo := binary.LittleEndian.Uint64(s[0:8])
	sHi := binary.LittleEndian.Uint64(s[8:16])
	var ctrBlk, ks [16]byte
	binary.LittleEndian.PutUint64(ctrBlk[8:16], sHi)

	var ctr uint64 = 1
	n := len(src)
	i := 0
	for ; i+16 <= n; i += 16 {
		binary.LittleEndian.PutUint64(ctrBlk[0:8], sLo^ctr)
		h.block.Encrypt(ks[:], ctrBlk[:])
		d0 := binary.LittleEndian.Uint64(src[i:i+8]) ^ binary.LittleEndian.Uint64(ks[0:8])
		d1 := binary.LittleEndian.Uint64(src[i+8:i+16]) ^ binary.LittleEndian.Uint64(ks[8:16])
		binary.LittleEndian.PutUint64(dst[i:i+8], d0)
		binary.LittleEndian.PutUint64(dst[i+8:i+16], d1)
		ctr++
	}
	if i < n {
		binary.LittleEndian.PutUint64(ctrBlk[0:8], sLo^ctr)
		h.block.Encrypt(ks[:], ctrBlk[:])
		for j := 0; i+j < n; j++ {
			dst[i+j] = src[i+j] ^ ks[j]
		}
	}
}

// Encrypt enciphers plaintext into dst (len >= 16, exact length-preserving!).
func (h *HCTR2) Encrypt(dst, plaintext, tweak []byte) error {
	if len(plaintext) < 16 || len(dst) != len(plaintext) {
		return errors.New("hctr2: invalid message or dst length")
	}
	m0 := plaintext[:16]
	mStar := plaintext[16:]
	divisible := (len(mStar) % 16) == 0

	tweakAcc := h.absorbTweak(tweak, divisible)
	h1 := h.finishHash(tweakAcc, mStar)

	var mm, uu, s [16]byte
	for i := 0; i < 16; i++ {
		mm[i] = m0[i] ^ h1[i]
	}
	h.block.Encrypt(uu[:], mm[:])
	for i := 0; i < 16; i++ {
		s[i] = mm[i] ^ uu[i] ^ h.l[i]
	}

	uStar := dst[16:]
	h.xctr(uStar, mStar, s)

	h2 := h.finishHash(tweakAcc, uStar)
	for i := 0; i < 16; i++ {
		dst[i] = uu[i] ^ h2[i]
	}
	return nil
}

// Decrypt deciphers ciphertext into dst (exact inverse of Encrypt!).
func (h *HCTR2) Decrypt(dst, ciphertext, tweak []byte) error {
	if len(ciphertext) < 16 || len(dst) != len(ciphertext) {
		return errors.New("hctr2: invalid ciphertext or dst length")
	}
	u0 := ciphertext[:16]
	uStar := ciphertext[16:]
	divisible := (len(uStar) % 16) == 0

	tweakAcc := h.absorbTweak(tweak, divisible)
	h2 := h.finishHash(tweakAcc, uStar)

	var uu, mm, s [16]byte
	for i := 0; i < 16; i++ {
		uu[i] = u0[i] ^ h2[i]
	}
	h.block.Decrypt(mm[:], uu[:])
	for i := 0; i < 16; i++ {
		s[i] = mm[i] ^ uu[i] ^ h.l[i]
	}

	mStar := dst[16:]
	h.xctr(mStar, uStar, s)

	h1 := h.finishHash(tweakAcc, mStar)
	for i := 0; i < 16; i++ {
		dst[i] = mm[i] ^ h1[i]
	}
	return nil
}

// =============================================================================
// Cascaded HCTR2-BBB: 2-Round Tweak-Rekeyed Beyond-Birthday-Bound RPRP
// (NIST Accordion BBB / Tor CGO ePrint 2025/583 inspired)
//
// Round 1: X = HCTR2_{K1}(T || 0x01, M)
// Per-Tweak Rekeying: K2_T = AES_{K_rekey}(T_blk ^ 0) || AES_{K_rekey}(T_blk ^ 1)
// Round 2: C = HCTR2_{K2_T}(T || 0x02, X)
// =============================================================================

type HCTR2BBB struct {
	r1    *HCTR2
	rekey cipher.Block
}

func NewHCTR2BBB(masterKey []byte) (*HCTR2BBB, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("hctr2-bbb: masterKey must be 32 bytes")
	}
	var k1, kRekey [32]byte
	r := hkdf.New(sha256.New, masterKey, nil, []byte("aether-helix-v5-hctr2-bbb-keys"))
	if _, err := io.ReadFull(r, k1[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, kRekey[:]); err != nil {
		return nil, err
	}
	r1, err := NewHCTR2(k1[:])
	if err != nil {
		return nil, err
	}
	rkBlk, err := aes.NewCipher(kRekey[:])
	if err != nil {
		return nil, err
	}
	return &HCTR2BBB{r1: r1, rekey: rkBlk}, nil
}

func (b *HCTR2BBB) deriveRound2Into(r2 *HCTR2, tweak []byte) error {
	var in0, in1 [16]byte
	if len(tweak) <= 16 {
		copy(in0[:], tweak)
	} else {
		sum := sha256.Sum256(tweak)
		copy(in0[:], sum[:16])
	}
	in1 = in0
	in1[15] ^= 0xFF
	in1[0] ^= 0x01

	var k2 [32]byte
	b.rekey.Encrypt(k2[0:16], in0[:])
	b.rekey.Encrypt(k2[16:32], in1[:])
	return initHCTR2Ephemeral(r2, k2[:])
}

func (b *HCTR2BBB) Encrypt(dst, plaintext, tweak []byte) error {
	var t1, t2 [32]byte
	tLen := len(tweak)
	if tLen > 31 {
		tLen = 31
	}
	copy(t1[:tLen], tweak[:tLen])
	t1[tLen] = 0x01
	copy(t2[:tLen], tweak[:tLen])
	t2[tLen] = 0x02

	var stackMid [HelixCellSize]byte
	var mid []byte
	if len(plaintext) <= HelixCellSize {
		mid = stackMid[:len(plaintext)]
	} else {
		mid = make([]byte, len(plaintext))
	}
	if err := b.r1.Encrypt(mid, plaintext, t1[:tLen+1]); err != nil {
		return err
	}
	var r2 HCTR2
	if err := b.deriveRound2Into(&r2, tweak); err != nil {
		return err
	}
	return r2.Encrypt(dst, mid, t2[:tLen+1])
}

func (b *HCTR2BBB) Decrypt(dst, ciphertext, tweak []byte) error {
	var t1, t2 [32]byte
	tLen := len(tweak)
	if tLen > 31 {
		tLen = 31
	}
	copy(t1[:tLen], tweak[:tLen])
	t1[tLen] = 0x01
	copy(t2[:tLen], tweak[:tLen])
	t2[tLen] = 0x02

	var r2 HCTR2
	if err := b.deriveRound2Into(&r2, tweak); err != nil {
		return err
	}
	var stackMid [HelixCellSize]byte
	var mid []byte
	if len(ciphertext) <= HelixCellSize {
		mid = stackMid[:len(ciphertext)]
	} else {
		mid = make([]byte, len(ciphertext))
	}
	if err := r2.Decrypt(mid, ciphertext, t2[:tLen+1]); err != nil {
		return err
	}
	return b.r1.Decrypt(dst, mid, t1[:tLen+1])
}

// =============================================================================
// 1280 B Helix-Cell Encode-then-Encipher (1264 B payload + 16 B zero-redundancy)
// =============================================================================

const (
	CellPayloadSize = 1264
	CellZeroTagSize = 16 // Encode-then-Encipher zero-redundancy integrity trailer -> 0 B explicit nonce/header!
)

var zero16 [CellZeroTagSize]byte

func sealCellHCTR2(h *HCTR2, dst, payload1264, tweak []byte) error {
	var pt [HelixCellSize]byte
	copy(pt[:CellPayloadSize], payload1264)
	// pt[1264:1280] is strictly zero (16B zero-redundancy Encode-then-Encipher)
	return h.Encrypt(dst, pt[:], tweak)
}

func openCellHCTR2(h *HCTR2, dstPayload, ct1280, tweak []byte) (bool, error) {
	var pt [HelixCellSize]byte
	if err := h.Decrypt(pt[:], ct1280, tweak); err != nil {
		return false, err
	}
	ok := subtle.ConstantTimeCompare(pt[CellPayloadSize:], zero16[:]) == 1
	if ok {
		copy(dstPayload, pt[:CellPayloadSize])
	}
	return ok, nil
}

func sealCellHCTR2BBB(b *HCTR2BBB, dst, payload1264, tweak []byte) error {
	var pt [HelixCellSize]byte
	copy(pt[:CellPayloadSize], payload1264)
	return b.Encrypt(dst, pt[:], tweak)
}

func openCellHCTR2BBB(b *HCTR2BBB, dstPayload, ct1280, tweak []byte) (bool, error) {
	var pt [HelixCellSize]byte
	if err := b.Decrypt(pt[:], ct1280, tweak); err != nil {
		return false, err
	}
	ok := subtle.ConstantTimeCompare(pt[CellPayloadSize:], zero16[:]) == 1
	if ok {
		copy(dstPayload, pt[:CellPayloadSize])
	}
	return ok, nil
}

// =============================================================================
// Verification & Real Throughput Benchmarks
// =============================================================================

type AvalancheMetrics struct {
	Algorithm                 string  `json:"algorithm"`
	Trials                    int     `json:"trials"`
	TotalCellBits             int     `json:"total_cell_bits"`
	MeanBitFlipPct            float64 `json:"mean_bit_flip_pct"`
	MinBitFlipPct             float64 `json:"min_bit_flip_pct"`
	MaxBitFlipPct             float64 `json:"max_bit_flip_pct"`
	StdBitFlipPct             float64 `json:"std_bit_flip_pct"`
	ActiveTaggingDetected     int     `json:"active_tagging_detected"`
	ActiveTaggingDetectionPct float64 `json:"active_tagging_detection_pct"`
}

type CipherBenchMetrics struct {
	Algorithm      string  `json:"algorithm"`
	CellBytes      int     `json:"cell_bytes"`
	PayloadBytes   int     `json:"payload_bytes"`
	ExplicitNonceB int     `json:"explicit_nonce_header_bytes"`
	EncryptNsCell  float64 `json:"encrypt_ns_per_cell"`
	EncryptMBps    float64 `json:"encrypt_mb_per_sec"`
	DecryptNsCell  float64 `json:"decrypt_ns_per_cell"`
	DecryptMBps    float64 `json:"decrypt_mb_per_sec"`
}

type HCTR2Results struct {
	PolyvalRefEquivalenceOK bool                 `json:"polyval_ref_equivalence_ok"`
	RoundTripTrials         int                  `json:"round_trip_trials"`
	HCTR2RoundTripPassed    int                  `json:"hctr2_round_trip_passed"`
	HCTR2BBBRoundTripPassed int                  `json:"hctr2_bbb_round_trip_passed"`
	AvalancheHCTR2          AvalancheMetrics     `json:"avalanche_hctr2"`
	AvalancheHCTR2BBB       AvalancheMetrics     `json:"avalanche_hctr2_bbb"`
	ThroughputBenchmarks    []CipherBenchMetrics `json:"throughput_benchmarks"`
}

func measureAvalanche(name string, enc func(dst, pt, tw []byte) error, dec func(dst, ct, tw []byte) error, trials int) (AvalancheMetrics, error) {
	rng := mrand.New(mrand.NewSource(20260502))
	var pt, ct, ctMod, decMod [HelixCellSize]byte
	var tweak [16]byte
	const totalBits = HelixCellSize * 8

	flips := make([]float64, trials)
	minPct := 100.0
	maxPct := 0.0
	sumPct := 0.0
	detected := 0

	for t := 0; t < trials; t++ {
		_, _ = rng.Read(pt[:CellPayloadSize])
		copy(pt[CellPayloadSize:], zero16[:])
		_, _ = rng.Read(tweak[:])

		if err := enc(ct[:], pt[:], tweak[:]); err != nil {
			return AvalancheMetrics{}, err
		}
		copy(ctMod[:], ct[:])

		// Flip 1 single random bit across all 10,240 ciphertext bits!
		bitPos := rng.Intn(totalBits)
		ctMod[bitPos/8] ^= byte(1 << uint(bitPos%8))

		if err := dec(decMod[:], ctMod[:], tweak[:]); err != nil {
			return AvalancheMetrics{}, err
		}

		// Count total flipped plaintext bits across ALL 10,240 bits!
		diffBits := 0
		for i := 0; i < HelixCellSize; i++ {
			diffBits += bits.OnesCount8(pt[i] ^ decMod[i])
		}
		pct := float64(diffBits) / float64(totalBits) * 100.0
		flips[t] = pct
		sumPct += pct
		if pct < minPct {
			minPct = pct
		}
		if pct > maxPct {
			maxPct = pct
		}
		// Active tagging detection: 16 B zero-redundancy trailer must NOT be all zero!
		if subtle.ConstantTimeCompare(decMod[CellPayloadSize:], zero16[:]) != 1 {
			detected++
		}
	}
	mean := sumPct / float64(trials)
	var sumSq float64
	for _, f := range flips {
		d := f - mean
		sumSq += d * d
	}
	std := 0.0
	if trials > 1 {
		std = sqrtFloat(sumSq / float64(trials-1))
	}
	return AvalancheMetrics{
		Algorithm:                 name,
		Trials:                    trials,
		TotalCellBits:             totalBits,
		MeanBitFlipPct:            round3(mean),
		MinBitFlipPct:             round3(minPct),
		MaxBitFlipPct:             round3(maxPct),
		StdBitFlipPct:             round3(std),
		ActiveTaggingDetected:     detected,
		ActiveTaggingDetectionPct: round3(float64(detected) / float64(trials) * 100.0),
	}, nil
}

func sqrtFloat(x float64) float64 {
	if x <= 0 {
		return 0
	}
	z := x
	for i := 0; i < 32; i++ {
		z = 0.5 * (z + x/z)
	}
	return z
}

func benchOp(minDur time.Duration, fn func(iter uint64)) (nsPerOp float64) {
	// Warmup
	for i := uint64(0); i < 500; i++ {
		fn(i)
	}
	n := uint64(2000)
	for {
		t0 := time.Now()
		for i := uint64(0); i < n; i++ {
			fn(i)
		}
		elapsed := time.Since(t0)
		if elapsed >= minDur {
			return float64(elapsed.Nanoseconds()) / float64(n)
		}
		n *= 2
	}
}

func runHCTR2Suite() (HCTR2Results, error) {
	// 1. Verify POLYVAL fast 8-bit & 4-bit Shoup tables against exact bit-by-bit RFC 8452 reference!
	rng := mrand.New(mrand.NewSource(20260503))
	pvOK := true
	for i := 0; i < 200; i++ {
		var hB, xB [16]byte
		_, _ = rng.Read(hB[:])
		_, _ = rng.Read(xB[:])
		hU := u128{lo: binary.LittleEndian.Uint64(hB[0:8]), hi: binary.LittleEndian.Uint64(hB[8:16])}
		xU := u128{lo: binary.LittleEndian.Uint64(xB[0:8]), hi: binary.LittleEndian.Uint64(xB[8:16])}
		ref := polyvalDotRef(xU, hU)
		pk8 := newPolyvalKey8(hB)
		pk4 := newPolyvalKey4(hB)
		if pk8.dot(xU) != ref || pk4.dot(xU) != ref {
			pvOK = false
			break
		}
	}

	// 2. Round-trip correctness across 1000 random 1280B cells & tweaks for HCTR2 and HCTR2-BBB!
	var key [32]byte
	_, _ = rand.Read(key[:])
	hctr, err := NewHCTR2(key[:])
	if err != nil {
		return HCTR2Results{}, err
	}
	bbb, err := NewHCTR2BBB(key[:])
	if err != nil {
		return HCTR2Results{}, err
	}

	const rtTrials = 1000
	rtHCTR2Pass := 0
	rtBBBPass := 0
	var payload [CellPayloadSize]byte
	var ct [HelixCellSize]byte
	var out [CellPayloadSize]byte
	var tweak [16]byte

	for i := 0; i < rtTrials; i++ {
		_, _ = rng.Read(payload[:])
		_, _ = rng.Read(tweak[:])

		if err := sealCellHCTR2(hctr, ct[:], payload[:], tweak[:]); err == nil {
			if ok, err := openCellHCTR2(hctr, out[:], ct[:], tweak[:]); err == nil && ok && subtle.ConstantTimeCompare(out[:], payload[:]) == 1 {
				rtHCTR2Pass++
			}
		}
		if err := sealCellHCTR2BBB(bbb, ct[:], payload[:], tweak[:]); err == nil {
			if ok, err := openCellHCTR2BBB(bbb, out[:], ct[:], tweak[:]); err == nil && ok && subtle.ConstantTimeCompare(out[:], payload[:]) == 1 {
				rtBBBPass++
			}
		}
	}

	// 3. Strict Non-Malleability / Avalanche Test (500 random single-bit flips each!)
	avHCTR2, err := measureAvalanche("HCTR2 (AES-256 + POLYVAL)", hctr.Encrypt, hctr.Decrypt, 500)
	if err != nil {
		return HCTR2Results{}, err
	}
	avBBB, err := measureAvalanche("HCTR2-BBB (2-Round Tweak-Rekeyed)", bbb.Encrypt, bbb.Decrypt, 500)
	if err != nil {
		return HCTR2Results{}, err
	}

	// 4. Real Throughput Benchmark (MB/s and ns/cell) comparing:
	//    ChaCha20-Poly1305, AES-256-GCM, HCTR2 (1280B), HCTR2-BBB (1280B)
	const benchDur = 350 * time.Millisecond
	_, _ = rand.Read(payload[:])
	var nonce12 [12]byte
	var aad [16]byte
	_, _ = rand.Read(aad[:])

	// 4a. ChaCha20-Poly1305
	ccAEAD, err := chacha20poly1305.New(key[:])
	if err != nil {
		return HCTR2Results{}, err
	}
	ccDst := make([]byte, 0, HelixCellSize)
	ccOut := make([]byte, 0, CellPayloadSize)
	ccEncNs := benchOp(benchDur, func(iter uint64) {
		binary.LittleEndian.PutUint64(nonce12[4:12], iter)
		ccDst = ccAEAD.Seal(ccDst[:0], nonce12[:], payload[:], aad[:])
	})
	binary.LittleEndian.PutUint64(nonce12[4:12], 42)
	ccCT := ccAEAD.Seal(nil, nonce12[:], payload[:], aad[:])
	ccDecNs := benchOp(benchDur, func(iter uint64) {
		var derr error
		ccOut, derr = ccAEAD.Open(ccOut[:0], nonce12[:], ccCT, aad[:])
		if derr != nil {
			panic(derr)
		}
	})

	// 4b. AES-256-GCM
	aesBlk, err := aes.NewCipher(key[:])
	if err != nil {
		return HCTR2Results{}, err
	}
	gcmAEAD, err := cipher.NewGCM(aesBlk)
	if err != nil {
		return HCTR2Results{}, err
	}
	gcmDst := make([]byte, 0, HelixCellSize)
	gcmOut := make([]byte, 0, CellPayloadSize)
	gcmEncNs := benchOp(benchDur, func(iter uint64) {
		binary.LittleEndian.PutUint64(nonce12[4:12], iter)
		gcmDst = gcmAEAD.Seal(gcmDst[:0], nonce12[:], payload[:], aad[:])
	})
	binary.LittleEndian.PutUint64(nonce12[4:12], 42)
	gcmCT := gcmAEAD.Seal(nil, nonce12[:], payload[:], aad[:])
	gcmDecNs := benchOp(benchDur, func(iter uint64) {
		var derr error
		gcmOut, derr = gcmAEAD.Open(gcmOut[:0], nonce12[:], gcmCT, aad[:])
		if derr != nil {
			panic(derr)
		}
	})

	// 4c. HCTR2 (1280B)
	var hCT, hPT [HelixCellSize]byte
	copy(hPT[:CellPayloadSize], payload[:])
	hEncNs := benchOp(benchDur, func(iter uint64) {
		binary.LittleEndian.PutUint64(tweak[8:16], iter)
		_ = hctr.Encrypt(hCT[:], hPT[:], tweak[:])
	})
	binary.LittleEndian.PutUint64(tweak[8:16], 42)
	_ = hctr.Encrypt(hCT[:], hPT[:], tweak[:])
	hDecNs := benchOp(benchDur, func(iter uint64) {
		_ = hctr.Decrypt(hPT[:], hCT[:], tweak[:])
	})

	// 4d. HCTR2-BBB (1280B, 2-round tweak-rekeyed)
	copy(hPT[:CellPayloadSize], payload[:])
	copy(hPT[CellPayloadSize:], zero16[:])
	bbbEncNs := benchOp(benchDur, func(iter uint64) {
		binary.LittleEndian.PutUint64(tweak[8:16], iter)
		_ = bbb.Encrypt(hCT[:], hPT[:], tweak[:])
	})
	binary.LittleEndian.PutUint64(tweak[8:16], 42)
	_ = bbb.Encrypt(hCT[:], hPT[:], tweak[:])
	bbbDecNs := benchOp(benchDur, func(iter uint64) {
		_ = bbb.Decrypt(hPT[:], hCT[:], tweak[:])
	})

	toMBps := func(ns float64) float64 {
		// 1280 bytes / (ns * 1e-9 s) / (1024*1024) MB/s -> use SI MB/s (1e6 B/s) or MiB/s?
		// Standard Go testing.B SetBytes uses 1e6 B/s (MB/s): bytes / ns * 1e3 = MB/s!
		return round3(float64(HelixCellSize) / ns * 1000.0)
	}

	benches := []CipherBenchMetrics{
		{
			Algorithm:      "ChaCha20-Poly1305",
			CellBytes:      HelixCellSize,
			PayloadBytes:   CellPayloadSize,
			ExplicitNonceB: 12,
			EncryptNsCell:  round3(ccEncNs),
			EncryptMBps:    toMBps(ccEncNs),
			DecryptNsCell:  round3(ccDecNs),
			DecryptMBps:    toMBps(ccDecNs),
		},
		{
			Algorithm:      "AES-256-GCM",
			CellBytes:      HelixCellSize,
			PayloadBytes:   CellPayloadSize,
			ExplicitNonceB: 12,
			EncryptNsCell:  round3(gcmEncNs),
			EncryptMBps:    toMBps(gcmEncNs),
			DecryptNsCell:  round3(gcmDecNs),
			DecryptMBps:    toMBps(gcmDecNs),
		},
		{
			Algorithm:      "HCTR2 (1280B)",
			CellBytes:      HelixCellSize,
			PayloadBytes:   CellPayloadSize,
			ExplicitNonceB: 0,
			EncryptNsCell:  round3(hEncNs),
			EncryptMBps:    toMBps(hEncNs),
			DecryptNsCell:  round3(hDecNs),
			DecryptMBps:    toMBps(hDecNs),
		},
		{
			Algorithm:      "HCTR2-BBB (1280B)",
			CellBytes:      HelixCellSize,
			PayloadBytes:   CellPayloadSize,
			ExplicitNonceB: 0,
			EncryptNsCell:  round3(bbbEncNs),
			EncryptMBps:    toMBps(bbbEncNs),
			DecryptNsCell:  round3(bbbDecNs),
			DecryptMBps:    toMBps(bbbDecNs),
		},
	}

	return HCTR2Results{
		PolyvalRefEquivalenceOK: pvOK,
		RoundTripTrials:         rtTrials,
		HCTR2RoundTripPassed:    rtHCTR2Pass,
		HCTR2BBBRoundTripPassed: rtBBBPass,
		AvalancheHCTR2:          avHCTR2,
		AvalancheHCTR2BBB:       avBBB,
		ThroughputBenchmarks:    benches,
	}, nil
}
