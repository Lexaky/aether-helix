package main

import (
	"encoding/binary"
	"unsafe"
)

// WATM #1: Proteus/WATER TLS-Record Polymorphic Transport Module
// Compiled to WebAssembly (GOOS=wasip1 GOARCH=wasm -buildmode=c-shared).
// Wire format (16-byte header + body):
//   [0..2]: TLS Record header (0x16 0x03 0x01 for seq==0, 0x17 0x03 0x03 for seq>0)
//   [3..4]: TLS Record length = totalLen - 5
//   [5..15]: Obfuscated metadata (11B): [2B plainLen XOR mask][2B padLen XOR mask][4B seq XOR mask][3B salt]
//   [16..]: Keystream-obfuscated payload + randomized padding

var arena = make([]byte, 0, 128*1024)

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	arena = append(arena, 0) // keep alive reference via slice below
	keepAlive = append(keepAlive, buf)
	return ptr
}

var keepAlive [][]byte

func keystreamByte(seq uint32, salt uint32, idx uint32) byte {
	x := seq*0x9e3779b1 ^ salt*0x85ebca6b ^ (idx+1)*0xc2b2ae35
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	return byte(x & 0xff)
}

//go:wasmexport frame_len
func frame_len(hdrPtr uint32, hdrLen uint32) uint32 {
	if hdrLen < 16 {
		return 0
	}
	hdr := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(hdrPtr))), hdrLen)
	recLen := uint32(binary.BigEndian.Uint16(hdr[3:5]))
	return recLen + 5
}

//go:wasmexport encode
func encode(inPtr, inLen, outPtr, seq uint32) uint32 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), 32768)

	// Variable padding to quantize early packets
	padLen := uint32((seq*73+inLen*19)%192) + 32
	if seq == 0 && inLen < 240 {
		padLen = 280 - inLen
	}
	totalLen := 16 + inLen + padLen
	recLen := totalLen - 5

	if seq == 0 {
		out[0], out[1], out[2] = 0x16, 0x03, 0x01
	} else {
		out[0], out[1], out[2] = 0x17, 0x03, 0x03
	}
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))

	salt := uint32(0x5a170000) ^ (seq * 2654435761) ^ (inLen << 5)
	out[13] = byte(salt >> 16)
	out[14] = byte(salt >> 8)
	out[15] = byte(salt)
	salt24 := uint32(out[13])<<16 | uint32(out[14])<<8 | uint32(out[15])

	var meta [8]byte
	binary.BigEndian.PutUint16(meta[0:2], uint16(inLen))
	binary.BigEndian.PutUint16(meta[2:4], uint16(padLen))
	binary.BigEndian.PutUint32(meta[4:8], seq)
	for i := uint32(0); i < 8; i++ {
		out[5+i] = meta[i] ^ keystreamByte(0xdeadbeef, salt24, i)
	}

	for i := uint32(0); i < inLen; i++ {
		out[16+i] = in[i] ^ keystreamByte(seq, salt24, i+16)
	}
	// Printable-biased padding on seq==0 so first packet also has benign popcount/ASCII profile
	for i := uint32(0); i < padLen; i++ {
		if seq == 0 {
			out[16+inLen+i] = byte('a' + ((seq + i*7) % 26))
		} else {
			out[16+inLen+i] = keystreamByte(seq^0x3333, salt24, i+1000)
		}
	}
	return totalLen
}

//go:wasmexport decode
func decode(inPtr, inLen, outPtr, seq uint32) uint32 {
	if inLen < 16 {
		return 0xFFFFFFFF
	}
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), 32768)

	salt24 := uint32(in[13])<<16 | uint32(in[14])<<8 | uint32(in[15])
	var meta [8]byte
	for i := uint32(0); i < 8; i++ {
		meta[i] = in[5+i] ^ keystreamByte(0xdeadbeef, salt24, i)
	}
	plainLen := uint32(binary.BigEndian.Uint16(meta[0:2]))
	origSeq := binary.BigEndian.Uint32(meta[4:8])
	if origSeq != seq || 16+plainLen > inLen {
		return 0xFFFFFFFF
	}
	for i := uint32(0); i < plainLen; i++ {
		out[i] = in[16+i] ^ keystreamByte(seq, salt24, i+16)
	}
	return plainLen
}

func main() {}
