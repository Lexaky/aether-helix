//go:build wasm

package main

import (
	"encoding/binary"
	"unsafe"
)

// Module 2: Helix-QUICstep 1-RTT Short-Header UDP Framing WATM
// Compiled with Go 1.26: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o ../../wasm/watm_quicstep_go.wasm .
//
// Wire format (RFC 9000 §17.3 1-RTT Short Header + RFC 9001 Header Protection + 16B MAC):
//   [0]                : Short Header byte: 0x40 | (spin << 5) | (kp << 2) | pn_len_code
//                        - Bit 7 (Header Form)  = 0 (Short Header)
//                        - Bit 6 (Fixed Bit)    = 1
//                        - Bit 5 (Spin Bit)     = (seq >> 4) & 1
//                        - Bits 4..3 (Reserved) = 0
//                        - Bit 2 (Key Phase)    = (seq >> 8) & 1
//                        - Bits 1..0 (PN Len)   = 1 (2-byte PN) on even seq, 3 (4-byte PN) on odd seq
//   [1..8]             : Rotating 8-byte DCID (5B CID epoch rotates every 16 pkts + 3B opaque per-pkt tail)
//   [9..9+pnLen-1]     : Encrypted 2B or 4B Packet Number (XOR'd with RFC 9001-style HP mask from DCID)
//   [9+pnLen..+1]      : HP-masked 2B plaintext length
//   [9+pnLen+2]        : HP-masked 1B QUIC padding length
//   [hdrSize..+inLen]  : Keyed stream-masked payload (keyed by key_phase, DCID, seq)
//   [..+padLen]        : Masked QUIC padding bytes
//   [..+16]            : 16-byte keyed MAC tag over header + seq + ciphertext + padding
//
// Exported WATM ABI:
//   alloc(size uint32) uint32
//   frame_len(hdrPtr, hdrLen uint32) uint32
//   encode(inPtr, inLen, outPtr, seq uint32) uint32
//   decode(inPtr, inLen, outPtr, seq uint32) uint32

const (
	maxWATMFrame = 32768
	maxPlaintext = 24576
	quicTagLen   = 16
	sessionSeed  = uint32(0x48454c58) // "HELX"
)

var keepAlive [][]byte

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	if size == 0 {
		size = 1
	}
	buf := make([]byte, size)
	keepAlive = append(keepAlive, buf)
	return uint32(uintptr(unsafe.Pointer(&buf[0])))
}

func mix32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

func dcidDigest(firstByte byte, dcid []byte) uint32 {
	lo := binary.BigEndian.Uint32(dcid[0:4])
	hi := binary.BigEndian.Uint32(dcid[4:8])
	return mix32(lo ^ (hi * 0x9e3779b1) ^ (uint32(firstByte) * 0x85ebca6b) ^ sessionSeed)
}

func hpMask(firstByte byte, dcid []byte) [8]byte {
	d := dcidDigest(firstByte, dcid)
	w0 := mix32(d ^ 0x517cc1b7)
	w1 := mix32(d ^ 0xa24baed4)
	var out [8]byte
	binary.BigEndian.PutUint32(out[0:4], w0)
	binary.BigEndian.PutUint32(out[4:8], w1)
	return out
}

func streamByte(kp uint32, dHash uint32, seq uint32, idx uint32) byte {
	x := (seq * 0x9e3779b1) ^ (dHash * 0x85ebca6b) ^ ((idx + 1) * 0xc2b2ae35) ^ (kp * 0x27d4eb2d)
	x = mix32(x)
	return byte(x & 0xff)
}

func computeTag(hdr []byte, body []byte, seq uint32, dHash uint32, kp uint32) [16]byte {
	s0 := mix32(sessionSeed ^ dHash ^ (seq * 0x9e3779b1) ^ (kp * 0x165667b1))
	s1 := mix32(s0 ^ uint32(len(hdr))*0x85ebca6b ^ 0x243f6a88)
	s2 := mix32(s1 ^ uint32(len(body))*0xc2b2ae35 ^ 0x85a308d3)
	s3 := mix32(s2 ^ seq ^ 0x13198a2e)

	for i := 0; i < len(hdr); i++ {
		v := uint32(hdr[i])
		s0 = mix32(s0 ^ ((v + uint32(i)*17) * 0x9e3779b1))
		s1 = (s1<<7 | s1>>25) ^ s0
	}
	// Process body in 4-byte words for speed
	i := 0
	for ; i+4 <= len(body); i += 4 {
		w := binary.LittleEndian.Uint32(body[i : i+4])
		s0 ^= w
		s0 = (s0<<13 | s0>>19) * 0x5bd1e995
		s1 ^= w * 0x85ebca6b
		s1 = (s1<<11 | s1>>21) + s0
		s2 ^= s1
		s2 = (s2<<7 | s2>>25) ^ (w + uint32(i))
		s3 += s2 ^ (w * 0xc2b2ae35)
		s3 = s3<<15 | s3>>17
	}
	for ; i < len(body); i++ {
		v := uint32(body[i])
		s0 = mix32(s0 ^ (v + uint32(i)))
		s2 ^= s0
	}
	s0 = mix32(s0 ^ s3 ^ 0x9e3779b1)
	s1 = mix32(s1 ^ s0 ^ 0x85ebca6b)
	s2 = mix32(s2 ^ s1 ^ 0xc2b2ae35)
	s3 = mix32(s3 ^ s2 ^ 0x27d4eb2d)

	var tag [16]byte
	binary.BigEndian.PutUint32(tag[0:4], s0)
	binary.BigEndian.PutUint32(tag[4:8], s1)
	binary.BigEndian.PutUint32(tag[8:12], s2)
	binary.BigEndian.PutUint32(tag[12:16], s3)
	return tag
}

//go:wasmexport frame_len
func frame_len(hdrPtr uint32, hdrLen uint32) uint32 {
	if hdrLen < 16 {
		return 0
	}
	hdr := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(hdrPtr))), hdrLen)
	first := hdr[0]
	// RFC 9000 §17.3: Header Form bit (0x80) = 0, Fixed bit (0x40) = 1, Reserved bits (0x18) = 0
	if (first&0xC0) != 0x40 || (first&0x18) != 0 {
		return 0
	}
	pnLen := uint32(first&0x03) + 1
	if pnLen != 2 && pnLen != 4 {
		return 0
	}
	mask := hpMask(first, hdr[1:9])
	lenOff := 9 + pnLen
	pHi := hdr[lenOff] ^ mask[4]
	pLo := hdr[lenOff+1] ^ mask[5]
	plainLen := uint32(pHi)<<8 | uint32(pLo)
	padLen := uint32(hdr[lenOff+2] ^ mask[6])

	total := (12 + pnLen) + plainLen + padLen + quicTagLen
	if total < 30 || total > maxWATMFrame {
		return 0
	}
	return total
}

//go:wasmexport encode
func encode(inPtr, inLen, outPtr, seq uint32) uint32 {
	if inLen > maxPlaintext {
		return 0xFFFFFFFF
	}
	var in []byte
	if inLen > 0 {
		in = unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), maxWATMFrame)

	spin := (seq >> 4) & 1
	kp := (seq >> 8) & 1
	pnLen := uint32(2)
	pnCode := uint32(1)
	if (seq & 1) == 1 {
		pnLen = 4
		pnCode = 3
	}

	first := byte(0x40 | (spin << 5) | (kp << 2) | pnCode)
	hdrSize := 12 + pnLen
	padLen := uint32(8 + ((seq*29 + inLen*11) % 32))
	totalWireLen := hdrSize + inLen + padLen + quicTagLen
	if totalWireLen > maxWATMFrame {
		return 0xFFFFFFFF
	}

	out[0] = first

	// Rotating 8-byte DCID: bytes [1..5] rotate every 16 packets (active CID rotation);
	// bytes [6..8] carry per-packet 24-bit opaque nonce.
	cidEpoch := seq >> 4
	c0 := mix32(cidEpoch*0x9e3779b1 ^ 0x51a2b3c4)
	c1 := mix32(cidEpoch*0x85ebca6b ^ 0x19283746)
	out[1] = byte(c0 >> 24)
	out[2] = byte(c0 >> 16)
	out[3] = byte(c0 >> 8)
	out[4] = byte(c0)
	out[5] = byte(c1)

	var hint uint32
	if inLen > 0 {
		hint = uint32(in[0])<<8 | uint32(in[inLen-1])
	}
	pktTail := mix32((seq * 0xc2b2ae35) ^ (inLen * 0x7feb352d) ^ (hint * 0x846ca68b) ^ 0x31415926)
	out[6] = byte(pktTail >> 16)
	out[7] = byte(pktTail >> 8)
	out[8] = byte(pktTail)

	mask := hpMask(first, out[1:9])
	dHash := dcidDigest(first, out[1:9])

	// Encrypted 2B or 4B Packet Number
	if pnLen == 2 {
		out[9] = byte(seq>>8) ^ mask[0]
		out[10] = byte(seq) ^ mask[1]
	} else {
		out[9] = byte(seq>>24) ^ mask[0]
		out[10] = byte(seq>>16) ^ mask[1]
		out[11] = byte(seq>>8) ^ mask[2]
		out[12] = byte(seq) ^ mask[3]
	}

	// HP-masked plainLen (2B) + padLen (1B)
	lenOff := 9 + pnLen
	out[lenOff] = byte(inLen>>8) ^ mask[4]
	out[lenOff+1] = byte(inLen) ^ mask[5]
	out[lenOff+2] = byte(padLen) ^ mask[6]

	// Keyed stream-masked payload
	for i := uint32(0); i < inLen; i++ {
		out[hdrSize+i] = in[i] ^ streamByte(kp, dHash, seq, i)
	}
	// Masked QUIC padding
	padOff := hdrSize + inLen
	for i := uint32(0); i < padLen; i++ {
		out[padOff+i] = streamByte(kp^1, dHash, seq^0x5151, i)
	}

	// 16-byte keyed MAC tag
	tag := computeTag(out[:hdrSize], out[hdrSize:padOff+padLen], seq, dHash, kp)
	copy(out[padOff+padLen:totalWireLen], tag[:])
	return totalWireLen
}

//go:wasmexport decode
func decode(inPtr, inLen, outPtr, seq uint32) uint32 {
	if inLen < 30 || inLen > maxWATMFrame {
		return 0xFFFFFFFF
	}
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), maxWATMFrame)

	first := in[0]
	if (first&0xC0) != 0x40 || (first&0x18) != 0 {
		return 0xFFFFFFFF
	}
	pnLen := uint32(first&0x03) + 1
	if pnLen != 2 && pnLen != 4 {
		return 0xFFFFFFFF
	}
	kp := uint32((first >> 2) & 1)
	hdrSize := 12 + pnLen
	if inLen < hdrSize+quicTagLen {
		return 0xFFFFFFFF
	}

	mask := hpMask(first, in[1:9])
	dHash := dcidDigest(first, in[1:9])

	// Decrypt PN and validate against expected seq
	if pnLen == 2 {
		pn := uint32(in[9]^mask[0])<<8 | uint32(in[10]^mask[1])
		if pn != (seq & 0xFFFF) {
			return 0xFFFFFFFF
		}
	} else {
		pn := uint32(in[9]^mask[0])<<24 | uint32(in[10]^mask[1])<<16 | uint32(in[11]^mask[2])<<8 | uint32(in[12]^mask[3])
		if pn != seq {
			return 0xFFFFFFFF
		}
	}

	lenOff := 9 + pnLen
	plainLen := uint32(in[lenOff]^mask[4])<<8 | uint32(in[lenOff+1]^mask[5])
	padLen := uint32(in[lenOff+2] ^ mask[6])
	if plainLen > maxPlaintext || hdrSize+plainLen+padLen+quicTagLen != inLen {
		return 0xFFFFFFFF
	}

	// Verify 16-byte MAC tag in constant time
	bodyEnd := hdrSize + plainLen + padLen
	expectedTag := computeTag(in[:hdrSize], in[hdrSize:bodyEnd], seq, dHash, kp)
	var diff byte
	for i := 0; i < quicTagLen; i++ {
		diff |= expectedTag[i] ^ in[bodyEnd+uint32(i)]
	}
	if diff != 0 {
		return 0xFFFFFFFF
	}

	// Unmask payload
	for i := uint32(0); i < plainLen; i++ {
		out[i] = in[hdrSize+i] ^ streamByte(kp, dHash, seq, i)
	}
	return plainLen
}

func main() {}
