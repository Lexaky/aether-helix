//go:build wasm

package main

import (
	"encoding/binary"
	"unsafe"
)

// Module 1: IEEE S&P 2025 TLO TLS-Record-Splitting + Padding Extension WATM
// Compiled with Go 1.26: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o ../../wasm/watm_tlo_split_go.wasm .
//
// Wire format:
//   - seq == 0 (ClientHello / Handshake phase):
//       Splits payload across 2-3 consecutive RFC 8446/5246 TLS Handshake records (0x16 0x03 0x01 <2B recLen>).
//       Record 0 begins with [5B TLS rec hdr][8B masked meta][3B salt24][part0 masked payload].
//       Subsequent records carry remaining masked fragments, and the final record appends an
//       RFC 7685 TLS Padding Extension TLV (0x00 0x15 <2B padLen> <padLen zero bytes>).
//   - seq > 0 (Application Data phase):
//       Emits an RFC 8446 TLS 1.3 Application Data record (0x17 0x03 0x03 <2B recLen>)
//       carrying [8B masked meta][3B salt24][masked payload][masked TLO Padding Extension TLV].
//
// Exported WATM ABI:
//   alloc(size uint32) uint32
//   frame_len(hdrPtr, hdrLen uint32) uint32
//   encode(inPtr, inLen, outPtr, seq uint32) uint32
//   decode(inPtr, inLen, outPtr, seq uint32) uint32

const (
	maxWATMFrame = 32768
	maxPlaintext = 24576
	metaKey      = uint32(0x544c4f31) // "TLO1"
	padKeyXOR    = uint32(0x00007107)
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

func keystreamByte(seq uint32, salt uint32, idx uint32) byte {
	x := (seq * 0x9e3779b1) ^ (salt * 0x85ebca6b) ^ ((idx + 1) * 0xc2b2ae35)
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return byte(x & 0xff)
}

//go:wasmexport frame_len
func frame_len(hdrPtr uint32, hdrLen uint32) uint32 {
	if hdrLen < 16 {
		return 0
	}
	hdr := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(hdrPtr))), hdrLen)
	validHS := hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[2] == 0x01
	validApp := hdr[0] == 0x17 && hdr[1] == 0x03 && hdr[2] == 0x03
	if !validHS && !validApp {
		return 0
	}
	salt24 := uint32(hdr[13])<<16 | uint32(hdr[14])<<8 | uint32(hdr[15])
	b0 := hdr[5] ^ keystreamByte(metaKey, salt24, 0)
	b1 := hdr[6] ^ keystreamByte(metaKey, salt24, 1)
	totalLen := uint32(b0)<<8 | uint32(b1)
	if totalLen < 20 || totalLen > maxWATMFrame {
		return 0
	}
	return totalLen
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

	// Derive per-frame 24-bit salt mixed with seq, length, and edge payload bytes
	var hint uint32
	if inLen > 0 {
		hint = uint32(in[0])<<8 | uint32(in[inLen-1])
	}
	saltMix := (seq * 0x9e3779b1) ^ (inLen * 0x85ebca6b) ^ (hint * 0xc2b2ae35) ^ 0x5a170031
	saltMix ^= saltMix >> 13
	salt24 := saltMix & 0x00FFFFFF

	var padLen uint32
	if seq == 0 {
		padLen = 32 + ((seq*37 + inLen*13) % 64)
	} else {
		padLen = 16 + ((seq*53 + inLen*17) % 48)
	}

	var totalWireLen uint32
	if seq == 0 {
		// IEEE S&P 2025 TLO: Split handshake payload across multiple RFC-compliant 0x16 0x03 0x01 records
		var split1, split2, split3 uint32
		threeRecords := inLen >= 96
		if threeRecords {
			split1 = 29 // splits before typical ClientHello SNI offset
			split2 = 43 // splits directly across SNI region
			split3 = inLen - split1 - split2
			totalWireLen = (5 + 11 + split1) + (5 + split2) + (5 + split3 + 4 + padLen)
		} else {
			split1 = inLen / 2
			split2 = inLen - split1
			totalWireLen = (5 + 11 + split1) + (5 + split2 + 4 + padLen)
		}
		if totalWireLen > maxWATMFrame {
			return 0xFFFFFFFF
		}

		// Record 0: 0x16 0x03 0x01 <2B rec0Len> [8B masked meta][3B salt24][split1 masked bytes]
		out[0], out[1], out[2] = 0x16, 0x03, 0x01
		binary.BigEndian.PutUint16(out[3:5], uint16(11+split1))
		writeMaskedMeta(out, totalWireLen, inLen, seq, salt24)
		for i := uint32(0); i < split1; i++ {
			out[16+i] = in[i] ^ keystreamByte(seq, salt24, i)
		}
		pos := 16 + split1

		if threeRecords {
			// Record 1: 0x16 0x03 0x01 <2B split2> [split2 masked bytes]
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split2))
			pos += 5
			for i := uint32(0); i < split2; i++ {
				out[pos+i] = in[split1+i] ^ keystreamByte(seq, salt24, split1+i)
			}
			pos += split2

			// Record 2: 0x16 0x03 0x01 <2B (split3 + 4 + padLen)> [split3 masked bytes][RFC 7685 Padding Ext]
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split3+4+padLen))
			pos += 5
			baseIdx := split1 + split2
			for i := uint32(0); i < split3; i++ {
				out[pos+i] = in[baseIdx+i] ^ keystreamByte(seq, salt24, baseIdx+i)
			}
			pos += split3
		} else {
			// Record 1: 0x16 0x03 0x01 <2B (split2 + 4 + padLen)> [split2 masked bytes][RFC 7685 Padding Ext]
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split2+4+padLen))
			pos += 5
			for i := uint32(0); i < split2; i++ {
				out[pos+i] = in[split1+i] ^ keystreamByte(seq, salt24, split1+i)
			}
			pos += split2
		}

		// RFC 7685 TLS Padding Extension (type 0x0015, length padLen, zero-filled)
		out[pos] = 0x00
		out[pos+1] = 0x15
		binary.BigEndian.PutUint16(out[pos+2:pos+4], uint16(padLen))
		pos += 4
		for i := uint32(0); i < padLen; i++ {
			out[pos+i] = 0x00
		}
		return totalWireLen
	}

	// seq > 0: TLS 1.3 Application Data record (0x17 0x03 0x03) with masked TLO Padding Extension
	totalWireLen = 5 + 11 + inLen + 4 + padLen
	if totalWireLen > maxWATMFrame {
		return 0xFFFFFFFF
	}
	out[0], out[1], out[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(11+inLen+4+padLen))
	writeMaskedMeta(out, totalWireLen, inLen, seq, salt24)

	for i := uint32(0); i < inLen; i++ {
		out[16+i] = in[i] ^ keystreamByte(seq, salt24, i)
	}
	pos := 16 + inLen
	var extHdr [4]byte
	extHdr[0] = 0x00
	extHdr[1] = 0x15
	binary.BigEndian.PutUint16(extHdr[2:4], uint16(padLen))
	for i := uint32(0); i < 4; i++ {
		out[pos+i] = extHdr[i] ^ keystreamByte(seq^padKeyXOR, salt24, i)
	}
	pos += 4
	for i := uint32(0); i < padLen; i++ {
		out[pos+i] = keystreamByte(seq^padKeyXOR, salt24, 4+i)
	}
	return totalWireLen
}

func writeMaskedMeta(out []byte, totalWireLen, plainLen, seq, salt24 uint32) {
	out[13] = byte(salt24 >> 16)
	out[14] = byte(salt24 >> 8)
	out[15] = byte(salt24)
	var meta [8]byte
	binary.BigEndian.PutUint16(meta[0:2], uint16(totalWireLen))
	binary.BigEndian.PutUint16(meta[2:4], uint16(plainLen))
	binary.BigEndian.PutUint32(meta[4:8], seq)
	for i := uint32(0); i < 8; i++ {
		out[5+i] = meta[i] ^ keystreamByte(metaKey, salt24, i)
	}
}

//go:wasmexport decode
func decode(inPtr, inLen, outPtr, seq uint32) uint32 {
	if inLen < 20 || inLen > maxWATMFrame {
		return 0xFFFFFFFF
	}
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(inPtr))), inLen)
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(outPtr))), maxWATMFrame)

	salt24 := uint32(in[13])<<16 | uint32(in[14])<<8 | uint32(in[15])
	var meta [8]byte
	for i := uint32(0); i < 8; i++ {
		meta[i] = in[5+i] ^ keystreamByte(metaKey, salt24, i)
	}
	totalWireLen := uint32(binary.BigEndian.Uint16(meta[0:2]))
	plainLen := uint32(binary.BigEndian.Uint16(meta[2:4]))
	origSeq := binary.BigEndian.Uint32(meta[4:8])

	if totalWireLen != inLen || origSeq != seq || plainLen > maxPlaintext {
		return 0xFFFFFFFF
	}

	expType := byte(0x17)
	expMinor := byte(0x03)
	if seq == 0 {
		expType = 0x16
		expMinor = 0x01
	}

	pos := uint32(0)
	recIdx := uint32(0)
	outIdx := uint32(0)
	padChecked := false

	for pos < inLen {
		if pos+5 > inLen {
			return 0xFFFFFFFF
		}
		if in[pos] != expType || in[pos+1] != 0x03 || in[pos+2] != expMinor {
			return 0xFFFFFFFF
		}
		recLen := uint32(binary.BigEndian.Uint16(in[pos+3 : pos+5]))
		bodyEnd := pos + 5 + recLen
		if bodyEnd > inLen {
			return 0xFFFFFFFF
		}
		bodyStart := pos + 5
		if recIdx == 0 {
			if recLen < 11 {
				return 0xFFFFFFFF
			}
			bodyStart = pos + 16
		}

		avail := bodyEnd - bodyStart
		need := plainLen - outIdx
		take := avail
		if take > need {
			take = need
		}
		for i := uint32(0); i < take; i++ {
			out[outIdx+i] = in[bodyStart+i] ^ keystreamByte(seq, salt24, outIdx+i)
		}
		outIdx += take
		bodyStart += take

		if bodyStart < bodyEnd {
			// Trailing bytes in final record must be a valid RFC 7685 Padding Extension (0x0015)
			if bodyEnd != inLen || bodyEnd-bodyStart < 4 {
				return 0xFFFFFFFF
			}
			var extHdr [4]byte
			if seq == 0 {
				copy(extHdr[:], in[bodyStart:bodyStart+4])
			} else {
				for i := uint32(0); i < 4; i++ {
					extHdr[i] = in[bodyStart+i] ^ keystreamByte(seq^padKeyXOR, salt24, i)
				}
			}
			extType := binary.BigEndian.Uint16(extHdr[0:2])
			extLen := uint32(binary.BigEndian.Uint16(extHdr[2:4]))
			if extType != 0x0015 || 4+extLen != bodyEnd-bodyStart {
				return 0xFFFFFFFF
			}
			padChecked = true
		}

		pos = bodyEnd
		recIdx++
	}

	if pos != inLen || outIdx != plainLen || !padChecked {
		return 0xFFFFFFFF
	}
	if seq == 0 && recIdx < 2 {
		return 0xFFFFFFFF
	}
	return plainLen
}

func main() {}
