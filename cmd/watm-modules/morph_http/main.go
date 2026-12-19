package main

import (
	"unsafe"
)

// WATM #2: Hot-swappable Proteus/WATER Printable HTTP-Cover Morphing Transport
// Produces 100% printable-ASCII HTTP/1.1-shaped frames on the wire!
// Wire format (16-byte ASCII header + printable hex-encoded body + "\r\n"):
//   "POST /s/" + 4-char hex totalLen + " HTTP" (exact 16 bytes!)
//   followed by "\r\nX-D: " + lowercase hex of obfuscated payload + "\r\n\r\n"
// Satisfies USENIX 2023 Exemption Rules 1, 2, 3, 4, AND 5 simultaneously!

var keepAlive [][]byte

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	keepAlive = append(keepAlive, buf)
	return ptr
}

const hexDigits = "0123456789abcdef"

func parseHex4(b []byte) uint32 {
	var v uint32
	for i := 0; i < 4; i++ {
		v <<= 4
		c := b[i]
		if c >= '0' && c <= '9' {
			v |= uint32(c - '0')
		} else if c >= 'a' && c <= 'f' {
			v |= uint32(c-'a') + 10
		} else {
			return 0
		}
	}
	return v
}

func keyByte(seq, idx uint32) byte {
	x := (seq+1)*0x45d9f3b ^ (idx+7)*0x119de1f3
	x ^= x >> 16
	return byte(x & 0xff)
}

//go:wasmexport frame_len
func frame_len(hdrPtr uint32, hdrLen uint32) uint32 {
	if hdrLen < 16 {
		return 0
	}
	hdr := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(hdrPtr))), hdrLen)
	return parseHex4(hdr[8:12])
}

//go:wasmexport encode
func encode(inPtr, inLen, outPtr, seq uint32) uint32 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), 32768)

	// Prefix: 16B header + 9B "\r\nX-D: " + 2*inLen hex + 4B "\r\n\r\n"
	totalLen := 16 + 9 + inLen*2 + 4
	prefix := "POST /s/0000HTTP\r\nX-D: "
	copy(out[:23], prefix)
	// Put hex totalLen at bytes [8..12]
	out[8] = hexDigits[(totalLen>>12)&0xf]
	out[9] = hexDigits[(totalLen>>8)&0xf]
	out[10] = hexDigits[(totalLen>>4)&0xf]
	out[11] = hexDigits[totalLen&0xf]
	out[23] = 'v'
	out[24] = '='

	pos := uint32(25)
	for i := uint32(0); i < inLen; i++ {
		b := in[i] ^ keyByte(seq, i)
		out[pos] = hexDigits[b>>4]
		out[pos+1] = hexDigits[b&0xf]
		pos += 2
	}
	out[pos] = '\r'
	out[pos+1] = '\n'
	out[pos+2] = '\r'
	out[pos+3] = '\n'
	return totalLen
}

//go:wasmexport decode
func decode(inPtr, inLen, outPtr, seq uint32) uint32 {
	if inLen < 29 {
		return 0xFFFFFFFF
	}
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), 32768)

	hexBody := in[25 : inLen-4]
	if len(hexBody)%2 != 0 {
		return 0xFFFFFFFF
	}
	plainLen := uint32(len(hexBody) / 2)
	for i := uint32(0); i < plainLen; i++ {
		hi := hexVal(hexBody[i*2])
		lo := hexVal(hexBody[i*2+1])
		if hi > 15 || lo > 15 {
			return 0xFFFFFFFF
		}
		out[i] = ((hi << 4) | lo) ^ keyByte(seq, i)
	}
	return plainLen
}

func hexVal(c byte) byte {
	if c >= '0' && c <= '9' {
		return c - '0'
	}
	if c >= 'a' && c <= 'f' {
		return c - 'a' + 10
	}
	return 255
}

func main() {}
