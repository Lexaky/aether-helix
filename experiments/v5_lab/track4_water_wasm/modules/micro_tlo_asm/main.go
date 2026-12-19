package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// Pure-Go WebAssembly 1.0 MVP binary assembler for Module 3: watm_micro_tlo.wasm (< 1 KB!).
//
// Produces a valid WebAssembly 1.0 binary (\x00asm\x01\x00\x00\x00) with ZERO Go runtime
// and ZERO WASI imports, exporting:
//   - memory                                   (linear memory, 4..16 pages = 256 KB..1 MB)
//   - alloc(size: i32) -> i32                  (8-byte aligned bump allocator starting at 1024)
//   - frame_len(hdrPtr: i32, hdrLen: i32) -> i32
//   - encode(inPtr, inLen, outPtr, seq: i32) -> i32
//   - decode(inPtr, inLen, outPtr, seq: i32) -> i32
//
// Wire framing implemented in raw WASM bytecode:
//   - seq == 0 (when inLen >= 2): splits payload across TWO consecutive RFC-compliant
//     TLS 1.3 Handshake records (0x16 0x03 0x01 <2B big-endian recLen>), splitting at <= 48B
//     (IEEE S&P 2025 TLO split) with rotating XOR/rotl keystream + 24-bit per-frame salt
//     + 8-byte masked metadata.
//   - seq > 0 (or inLen < 2): emits RFC-compliant TLS 1.3 Application Data record
//     (0x17 0x03 0x03 <2B big-endian recLen>) with rotating XOR/rotl keystream + masked metadata.

const (
	valI32   = 0x7F
	blkVoid  = 0x40
	metaSeed = int32(0x55aa33cc)
	tlsHSHdr = int32(0x00010316) // little-endian bytes: 0x16, 0x03, 0x01
	tlsApHdr = int32(0x00030317) // little-endian bytes: 0x17, 0x03, 0x03
)

// WebAssembly 1.0 MVP opcodes
const (
	opBlock    = 0x02
	opLoop     = 0x03
	opIf       = 0x04
	opElse     = 0x05
	opEnd      = 0x0B
	opBr       = 0x0C
	opBrIf     = 0x0D
	opReturn   = 0x0F
	opCall     = 0x10
	opSelect   = 0x1B
	opLocalGet = 0x20
	opLocalSet = 0x21
	opLocalTee = 0x22
	opGlobGet  = 0x23
	opGlobSet  = 0x24
	opLoad32   = 0x28
	opLoad8U   = 0x2D
	opLoad16U  = 0x2F
	opStore32  = 0x36
	opStore8   = 0x3A
	opStore16  = 0x3B
	opI32Const = 0x41
	opI32Eqz   = 0x45
	opI32Ne    = 0x47
	opI32LtU   = 0x49
	opI32GtU   = 0x4B
	opI32GeU   = 0x4F
	opI32Add   = 0x6A
	opI32Sub   = 0x6B
	opI32Mul   = 0x6C
	opI32And   = 0x71
	opI32Or    = 0x72
	opI32Xor   = 0x73
	opI32Shl   = 0x74
	opI32ShrU  = 0x76
	opI32Rotl  = 0x77
)

type asm struct {
	b []byte
}

func (a *asm) op(c byte)          { a.b = append(a.b, c) }
func (a *asm) uleb(v uint32)      { a.b = appendULEB32(a.b, v) }
func (a *asm) sleb(v int32)       { a.b = appendSLEB32(a.b, v) }
func (a *asm) i32(v int32)        { a.op(opI32Const); a.sleb(v) }
func (a *asm) i32u(v uint32)      { a.i32(int32(v)) }
func (a *asm) lget(idx uint32)    { a.op(opLocalGet); a.uleb(idx) }
func (a *asm) lset(idx uint32)    { a.op(opLocalSet); a.uleb(idx) }
func (a *asm) ltee(idx uint32)    { a.op(opLocalTee); a.uleb(idx) }
func (a *asm) gget(idx uint32)    { a.op(opGlobGet); a.uleb(idx) }
func (a *asm) gset(idx uint32)    { a.op(opGlobSet); a.uleb(idx) }
func (a *asm) call(fn uint32)     { a.op(opCall); a.uleb(fn) }
func (a *asm) load32(off uint32)  { a.op(opLoad32); a.uleb(0); a.uleb(off) }
func (a *asm) load16u(off uint32) { a.op(opLoad16U); a.uleb(0); a.uleb(off) }
func (a *asm) load8u(off uint32)  { a.op(opLoad8U); a.uleb(0); a.uleb(off) }
func (a *asm) store32(off uint32) { a.op(opStore32); a.uleb(0); a.uleb(off) }
func (a *asm) store16(off uint32) { a.op(opStore16); a.uleb(0); a.uleb(off) }
func (a *asm) store8(off uint32)  { a.op(opStore8); a.uleb(0); a.uleb(off) }
func (a *asm) block()             { a.op(opBlock); a.op(blkVoid) }
func (a *asm) loop()              { a.op(opLoop); a.op(blkVoid) }
func (a *asm) ifVoid()            { a.op(opIf); a.op(blkVoid) }
func (a *asm) elseOp()            { a.op(opElse) }
func (a *asm) end()               { a.op(opEnd) }
func (a *asm) br(depth uint32)    { a.op(opBr); a.uleb(depth) }
func (a *asm) brIf(depth uint32)  { a.op(opBrIf); a.uleb(depth) }
func (a *asm) ret()               { a.op(opReturn) }
func (a *asm) retVal(v int32)     { a.i32(v); a.ret() }
func (a *asm) retIfTrue(v int32)  { a.ifVoid(); a.retVal(v); a.end() }

func appendULEB32(dst []byte, v uint32) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if v == 0 {
			break
		}
	}
	return dst
}

func appendSLEB32(dst []byte, v int32) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && (b&0x40) == 0) || (v == -1 && (b&0x40) != 0)
		if !done {
			b |= 0x80
		}
		dst = append(dst, b)
		if done {
			break
		}
	}
	return dst
}

func appendSection(mod []byte, id byte, payload []byte) []byte {
	mod = append(mod, id)
	mod = appendULEB32(mod, uint32(len(payload)))
	return append(mod, payload...)
}

func encodeFuncBody(extraI32Locals uint32, body []byte) []byte {
	var f []byte
	if extraI32Locals > 0 {
		f = appendULEB32(f, 1)
		f = appendULEB32(f, extraI32Locals)
		f = append(f, valI32)
	} else {
		f = appendULEB32(f, 0)
	}
	f = append(f, body...)
	f = append(f, opEnd)
	var out []byte
	out = appendULEB32(out, uint32(len(f)))
	return append(out, f...)
}

// Function indices (3 tiny helpers + 4 exported WATM ABI functions)
const (
	fnXorLoop  = 0 // (src, dst, n, seq, salt, baseIdx) -> ()
	fnRdSalt   = 1 // (ptr) -> salt24 from ptr[13..15]
	fnWrRecHdr = 2 // (ptr, tls3B, recLen) -> () writes [3B TLS hdr][2B big-endian recLen]
	fnAlloc    = 3 // export "alloc": (size) -> ptr
	fnFrameLen = 4 // export "frame_len": (hdrPtr, hdrLen) -> totalLen
	fnEncode   = 5 // export "encode": (inPtr, inLen, outPtr, seq) -> wireLen
	fnDecode   = 6 // export "decode": (inPtr, inLen, outPtr, seq) -> plainLen
)

// func 0: xor_loop(src:0, dst:1, n:2, seq:3, salt:4, baseIdx:5) -> ()
// Inlined rotating-XOR / Murmur-mix stream cipher loop (zero per-byte call overhead!).
// Extra locals: 6=i, 7=idx, 8=base, 9=saltShr, 10=x
func buildXorLoop() []byte {
	var a asm
	const (
		lSrc     = 0
		lDst     = 1
		lN       = 2
		lSeq     = 3
		lSalt    = 4
		lBaseIdx = 5
		lI       = 6
		lIdx     = 7
		lBase    = 8
		lSaltShr = 9
		lX       = 10
	)
	// Hoist loop-invariant terms
	a.lget(lSeq)
	a.i32u(0x9e3779b1)
	a.op(opI32Mul)
	a.lget(lSalt)
	a.i32u(0x85ebca6b)
	a.op(opI32Mul)
	a.op(opI32Xor)
	a.lset(lBase)

	a.lget(lSalt)
	a.i32(8)
	a.op(opI32ShrU)
	a.lset(lSaltShr)

	a.block()
	a.loop()
	{
		a.lget(lI)
		a.lget(lN)
		a.op(opI32GeU)
		a.brIf(1)

		// idx = baseIdx + i
		a.lget(lBaseIdx)
		a.lget(lI)
		a.op(opI32Add)
		a.ltee(lIdx)

		// x = base ^ ((idx + 1) * 0xc2b2ae35)
		a.i32(1)
		a.op(opI32Add)
		a.i32u(0xc2b2ae35)
		a.op(opI32Mul)
		a.lget(lBase)
		a.op(opI32Xor)
		a.ltee(lX)

		// x = rotl((x ^ (x >>> 16)) * 0x7feb352d, (idx & 7) + 1) ^ saltShr
		a.lget(lX)
		a.i32(16)
		a.op(opI32ShrU)
		a.op(opI32Xor)
		a.i32u(0x7feb352d)
		a.op(opI32Mul)
		a.lget(lIdx)
		a.i32(7)
		a.op(opI32And)
		a.i32(1)
		a.op(opI32Add)
		a.op(opI32Rotl)
		a.lget(lSaltShr)
		a.op(opI32Xor)
		a.lset(lX)

		// mem[dst + i] = mem[src + i] ^ x
		a.lget(lDst)
		a.lget(lI)
		a.op(opI32Add)
		a.lget(lSrc)
		a.lget(lI)
		a.op(opI32Add)
		a.load8u(0)
		a.lget(lX)
		a.op(opI32Xor)
		a.store8(0)

		a.lget(lI)
		a.i32(1)
		a.op(opI32Add)
		a.lset(lI)
		a.br(0)
	}
	a.end()
	a.end()
	return encodeFuncBody(5, a.b)
}

// func 1: rd_salt(ptr:0) -> salt24 from ptr[13..15]
func buildRdSalt() []byte {
	var a asm
	a.lget(0)
	a.load16u(13)
	a.lget(0)
	a.load8u(15)
	a.i32(16)
	a.op(opI32Shl)
	a.op(opI32Or)
	return encodeFuncBody(0, a.b)
}

// func 2: wr_rec_hdr(ptr:0, tls3B:1, recLen:2) -> ()
// Writes RFC TLS record header: 3-byte type/version + 2-byte big-endian record length.
func buildWrRecHdr() []byte {
	var a asm
	a.lget(0)
	a.lget(1)
	a.store32(0) // writes bytes [0..2] (and 0 to [3], overwritten next)
	a.lget(0)
	a.lget(2)
	a.i32(8)
	a.op(opI32ShrU)
	a.store8(3)
	a.lget(0)
	a.lget(2)
	a.store8(4)
	return encodeFuncBody(0, a.b)
}

// func 3 (export "alloc"): alloc(size:0) -> ptr (8-byte aligned bump allocator)
func buildAlloc() []byte {
	var a asm
	a.gget(0)
	a.ltee(1)
	a.lget(0)
	a.op(opI32Add)
	a.i32(7)
	a.op(opI32Add)
	a.i32(-8)
	a.op(opI32And)
	a.gset(0)
	a.lget(1)
	return encodeFuncBody(1, a.b)
}

// func 4 (export "frame_len"): frame_len(hdrPtr:0, hdrLen:1) -> totalLen
// Extra local 2 = hdr3B. Uses scratchpad mem[0..1] for unmasking totalLen.
func buildFrameLen() []byte {
	var a asm
	// if hdrLen < 16 { return 0 }
	a.lget(1)
	a.i32(16)
	a.op(opI32LtU)
	a.retIfTrue(0)

	// Require hdr[0..2] == 0x16 0x03 0x01 OR 0x17 0x03 0x03
	a.lget(0)
	a.load32(0)
	a.i32(0x00FFFFFF)
	a.op(opI32And)
	a.ltee(2)
	a.i32(tlsHSHdr)
	a.op(opI32Ne)
	a.lget(2)
	a.i32(tlsApHdr)
	a.op(opI32Ne)
	a.op(opI32And)
	a.retIfTrue(0)

	// Unmask hdr[5..6] into scratch[0..1]
	a.lget(0)
	a.i32(5)
	a.op(opI32Add)
	a.i32(0)
	a.i32(2)
	a.i32(metaSeed)
	a.lget(0)
	a.call(fnRdSalt)
	a.i32(0)
	a.call(fnXorLoop)

	a.i32(0)
	a.load16u(0)
	return encodeFuncBody(1, a.b)
}

// func 5 (export "encode"): encode(inPtr:0, inLen:1, outPtr:2, seq:3) -> wireLen
// Extra locals: 4=salt24, 5=totalLen, 6=split, 7=part2, 8=rec1Ptr
func buildEncode() []byte {
	var a asm
	const (
		lIn    = 0
		lInLen = 1
		lOut   = 2
		lSeq   = 3
		lSalt  = 4
		lTotal = 5
		lSplit = 6
		lPart2 = 7
		lRec1  = 8
	)

	// if inLen > 24576 { return -1 }
	a.lget(lInLen)
	a.i32(24576)
	a.op(opI32GtU)
	a.retIfTrue(-1)

	// salt24 = ((seq * 0x9e3779b1) ^ (inLen * 0x85ebca6b) ^ 0x5a17c3) & 0x00FFFFFF
	a.lget(lSeq)
	a.i32u(0x9e3779b1)
	a.op(opI32Mul)
	a.lget(lInLen)
	a.i32u(0x85ebca6b)
	a.op(opI32Mul)
	a.op(opI32Xor)
	a.i32(0x5a17c3)
	a.op(opI32Xor)
	a.i32(0x00FFFFFF)
	a.op(opI32And)
	a.lset(lSalt)

	// If seq == 0 && inLen >= 2: split across 2 RFC TLS Handshake records (0x16 0x03 0x01)
	a.lget(lSeq)
	a.op(opI32Eqz)
	a.lget(lInLen)
	a.i32(2)
	a.op(opI32GeU)
	a.op(opI32And)
	a.ifVoid()
	{
		// split = min(inLen >> 1, 48)
		a.lget(lInLen)
		a.i32(1)
		a.op(opI32ShrU)
		a.ltee(lSplit)
		a.i32(48)
		a.op(opI32GtU)
		a.ifVoid()
		a.i32(48)
		a.lset(lSplit)
		a.end()
		a.lget(lInLen)
		a.lget(lSplit)
		a.op(opI32Sub)
		a.lset(lPart2)
		a.lget(lInLen)
		a.i32(21)
		a.op(opI32Add)
		a.lset(lTotal)
	}
	a.elseOp()
	{
		a.lget(lInLen)
		a.lset(lSplit)
		a.lget(lInLen)
		a.i32(16)
		a.op(opI32Add)
		a.lset(lTotal)
	}
	a.end()

	// Write Record 0 RFC TLS header [0..4] (select 0x16 0x03 0x01 if seq==0 else 0x17 0x03 0x03)
	a.lget(lOut)
	a.i32(tlsHSHdr)
	a.i32(tlsApHdr)
	a.lget(lSeq)
	a.op(opI32Eqz)
	a.op(opSelect)
	a.lget(lSplit)
	a.i32(11)
	a.op(opI32Add)
	a.call(fnWrRecHdr)

	// Store 8B metadata [totalLen(u16), inLen(u16), seq(u32)] at out[5..12]
	a.lget(lOut)
	a.lget(lTotal)
	a.store16(5)
	a.lget(lOut)
	a.lget(lInLen)
	a.store16(7)
	a.lget(lOut)
	a.lget(lSeq)
	a.store32(9)

	// Mask out[5..12] in-place via xor_loop
	a.lget(lOut)
	a.i32(5)
	a.op(opI32Add)
	a.lget(lOut)
	a.i32(5)
	a.op(opI32Add)
	a.i32(8)
	a.i32(metaSeed)
	a.lget(lSalt)
	a.i32(0)
	a.call(fnXorLoop)

	// Store salt24 at out[13..15]
	a.lget(lOut)
	a.lget(lSalt)
	a.store16(13)
	a.lget(lOut)
	a.lget(lSalt)
	a.i32(16)
	a.op(opI32ShrU)
	a.store8(15)

	// Mask part 1 payload: xor_loop(in, out+16, split, seq, salt, 0)
	a.lget(lIn)
	a.lget(lOut)
	a.i32(16)
	a.op(opI32Add)
	a.lget(lSplit)
	a.lget(lSeq)
	a.lget(lSalt)
	a.i32(0)
	a.call(fnXorLoop)

	// If part2 > 0: emit 2nd TLS Handshake record (0x16 0x03 0x01 <2B part2>) + masked part 2
	a.lget(lPart2)
	a.ifVoid()
	{
		a.lget(lOut)
		a.i32(16)
		a.op(opI32Add)
		a.lget(lSplit)
		a.op(opI32Add)
		a.ltee(lRec1)
		a.i32(tlsHSHdr)
		a.lget(lPart2)
		a.call(fnWrRecHdr)

		a.lget(lIn)
		a.lget(lSplit)
		a.op(opI32Add)
		a.lget(lRec1)
		a.i32(5)
		a.op(opI32Add)
		a.lget(lPart2)
		a.lget(lSeq)
		a.lget(lSalt)
		a.lget(lSplit)
		a.call(fnXorLoop)
	}
	a.end()

	a.lget(lTotal)
	return encodeFuncBody(5, a.b)
}

// func 6 (export "decode"): decode(inPtr:0, inLen:1, outPtr:2, seq:3) -> plainLen
// Extra locals: 4=salt24, 5=plainLen, 6=part1, 7=part2, 8=rec1Ptr
func buildDecode() []byte {
	var a asm
	const (
		lIn    = 0
		lInLen = 1
		lOut   = 2
		lSeq   = 3
		lSalt  = 4
		lPlain = 5
		lPart1 = 6
		lPart2 = 7
		lRec1  = 8
	)

	// if inLen < 16 || inLen > 32768 { return -1 }
	a.lget(lInLen)
	a.i32(16)
	a.op(opI32LtU)
	a.lget(lInLen)
	a.i32(32768)
	a.op(opI32GtU)
	a.op(opI32Or)
	a.retIfTrue(-1)

	// Validate Record 0 3-byte TLS header against seq
	a.lget(lIn)
	a.load32(0)
	a.i32(0x00FFFFFF)
	a.op(opI32And)
	a.i32(tlsHSHdr)
	a.i32(tlsApHdr)
	a.lget(lSeq)
	a.op(opI32Eqz)
	a.op(opSelect)
	a.op(opI32Ne)
	a.retIfTrue(-1)

	// Unmask in[5..12] into scratch mem[0..7]
	a.lget(lIn)
	a.call(fnRdSalt)
	a.lset(lSalt)

	a.lget(lIn)
	a.i32(5)
	a.op(opI32Add)
	a.i32(0)
	a.i32(8)
	a.i32(metaSeed)
	a.lget(lSalt)
	a.i32(0)
	a.call(fnXorLoop)

	// Validate totalLen == inLen && origSeq == seq && plainLen <= 24576
	a.i32(0)
	a.load16u(0)
	a.lget(lInLen)
	a.op(opI32Ne)
	a.i32(0)
	a.load32(4)
	a.lget(lSeq)
	a.op(opI32Ne)
	a.op(opI32Or)
	a.i32(0)
	a.load16u(2)
	a.ltee(lPlain)
	a.i32(24576)
	a.op(opI32GtU)
	a.op(opI32Or)
	a.retIfTrue(-1)

	// rec0Len = (in[3]<<8)|in[4]; require rec0Len >= 11
	a.lget(lIn)
	a.load8u(3)
	a.i32(8)
	a.op(opI32Shl)
	a.lget(lIn)
	a.load8u(4)
	a.op(opI32Or)
	a.ltee(lPart1)
	a.i32(11)
	a.op(opI32LtU)
	a.retIfTrue(-1)

	// part1 = rec0Len - 11; require 16 + part1 <= inLen && part1 <= plainLen
	a.lget(lPart1)
	a.i32(11)
	a.op(opI32Sub)
	a.ltee(lPart1)
	a.i32(16)
	a.op(opI32Add)
	a.lget(lInLen)
	a.op(opI32GtU)
	a.lget(lPart1)
	a.lget(lPlain)
	a.op(opI32GtU)
	a.op(opI32Or)
	a.retIfTrue(-1)

	// Unmask part 1: xor_loop(in+16, out, part1, seq, salt, 0)
	a.lget(lIn)
	a.i32(16)
	a.op(opI32Add)
	a.lget(lOut)
	a.lget(lPart1)
	a.lget(lSeq)
	a.lget(lSalt)
	a.i32(0)
	a.call(fnXorLoop)

	// Check for 2nd split TLS Handshake record (16 + part1 < inLen)
	a.lget(lPart1)
	a.i32(16)
	a.op(opI32Add)
	a.lget(lInLen)
	a.op(opI32LtU)
	a.ifVoid()
	{
		// Require 21 + part1 <= inLen
		a.lget(lPart1)
		a.i32(21)
		a.op(opI32Add)
		a.lget(lInLen)
		a.op(opI32GtU)
		a.retIfTrue(-1)

		// rec1Ptr = inPtr + 16 + part1; require 0x16 0x03 0x01
		a.lget(lIn)
		a.i32(16)
		a.op(opI32Add)
		a.lget(lPart1)
		a.op(opI32Add)
		a.ltee(lRec1)
		a.load32(0)
		a.i32(0x00FFFFFF)
		a.op(opI32And)
		a.i32(tlsHSHdr)
		a.op(opI32Ne)
		a.retIfTrue(-1)

		// part2 = (rec1[3]<<8)|rec1[4]; require part1+part2 == plainLen && 21+plainLen == inLen
		a.lget(lRec1)
		a.load8u(3)
		a.i32(8)
		a.op(opI32Shl)
		a.lget(lRec1)
		a.load8u(4)
		a.op(opI32Or)
		a.ltee(lPart2)
		a.lget(lPart1)
		a.op(opI32Add)
		a.lget(lPlain)
		a.op(opI32Ne)
		a.lget(lPlain)
		a.i32(21)
		a.op(opI32Add)
		a.lget(lInLen)
		a.op(opI32Ne)
		a.op(opI32Or)
		a.retIfTrue(-1)

		// Unmask part 2: xor_loop(rec1+5, out+part1, part2, seq, salt, part1)
		a.lget(lRec1)
		a.i32(5)
		a.op(opI32Add)
		a.lget(lOut)
		a.lget(lPart1)
		a.op(opI32Add)
		a.lget(lPart2)
		a.lget(lSeq)
		a.lget(lSalt)
		a.lget(lPart1)
		a.call(fnXorLoop)
	}
	a.elseOp()
	{
		a.lget(lPart1)
		a.lget(lPlain)
		a.op(opI32Ne)
		a.retIfTrue(-1)
	}
	a.end()

	a.lget(lPlain)
	return encodeFuncBody(5, a.b)
}

func assembleMicroTLOWasm() []byte {
	// Magic + WebAssembly 1.0 version
	mod := []byte{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00}

	// Section 1: Type section (5 signatures)
	//   type 0: (i32) -> (i32)                         [rd_salt, alloc]
	//   type 1: (i32, i32) -> (i32)                    [frame_len]
	//   type 2: (i32, i32, i32, i32) -> (i32)          [encode, decode]
	//   type 3: (i32, i32, i32) -> ()                  [wr_rec_hdr]
	//   type 4: (i32, i32, i32, i32, i32, i32) -> ()   [xor_loop]
	typeSec := []byte{
		5,
		0x60, 1, valI32, 1, valI32,
		0x60, 2, valI32, valI32, 1, valI32,
		0x60, 4, valI32, valI32, valI32, valI32, 1, valI32,
		0x60, 3, valI32, valI32, valI32, 0,
		0x60, 6, valI32, valI32, valI32, valI32, valI32, valI32, 0,
	}
	mod = appendSection(mod, 1, typeSec)

	// Section 3: Function section (7 functions)
	//   0:xor_loop(t4), 1:rd_salt(t0), 2:wr_rec_hdr(t3),
	//   3:alloc(t0), 4:frame_len(t1), 5:encode(t2), 6:decode(t2)
	funcSec := []byte{7, 4, 0, 3, 0, 1, 2, 2}
	mod = appendSection(mod, 3, funcSec)

	// Section 5: Memory section (min=4 pages = 256 KB, max=16 pages = 1 MB)
	memSec := []byte{1, 0x01, 4, 16}
	mod = appendSection(mod, 5, memSec)

	// Section 6: Global section (global 0: mutable i32 bump_ptr = 1024)
	var globSec []byte
	globSec = append(globSec, 1, valI32, 0x01, opI32Const)
	globSec = appendSLEB32(globSec, 1024)
	globSec = append(globSec, opEnd)
	mod = appendSection(mod, 6, globSec)

	// Section 7: Export section
	type exp struct {
		name string
		kind byte
		idx  uint32
	}
	exports := []exp{
		{"memory", 0x02, 0},
		{"alloc", 0x00, fnAlloc},
		{"frame_len", 0x00, fnFrameLen},
		{"encode", 0x00, fnEncode},
		{"decode", 0x00, fnDecode},
	}
	var expSec []byte
	expSec = appendULEB32(expSec, uint32(len(exports)))
	for _, e := range exports {
		expSec = appendULEB32(expSec, uint32(len(e.name)))
		expSec = append(expSec, e.name...)
		expSec = append(expSec, e.kind)
		expSec = appendULEB32(expSec, e.idx)
	}
	mod = appendSection(mod, 7, expSec)

	// Section 10: Code section
	var codeSec []byte
	codeSec = appendULEB32(codeSec, 7)
	codeSec = append(codeSec, buildXorLoop()...)
	codeSec = append(codeSec, buildRdSalt()...)
	codeSec = append(codeSec, buildWrRecHdr()...)
	codeSec = append(codeSec, buildAlloc()...)
	codeSec = append(codeSec, buildFrameLen()...)
	codeSec = append(codeSec, buildEncode()...)
	codeSec = append(codeSec, buildDecode()...)
	mod = appendSection(mod, 10, codeSec)

	return mod
}

func main() {
	outPath := flag.String("out", "experiments/v5_lab/track4_water_wasm/wasm/watm_micro_tlo.wasm", "output .wasm path")
	flag.Parse()

	wasm := assembleMicroTLOWasm()
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, wasm, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Assembled %s: %d bytes (%.3f KB)\n", *outPath, len(wasm), float64(len(wasm))/1024.0)
}
