package rlnc

// GF(2^8) finite-field arithmetic with primitive polynomial:
//   x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
// Standard Reed-Solomon / RLNC field matching Aether-Helix Obscura-FEC.

var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfMulTable [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if (x & 0x100) != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}

	// Precompute full 256x256 multiplication table (64 KB, fits in L1/L2 cache)
	// for branchless inner-loop vector operations over 1200B cells.
	for a := 1; a < 256; a++ {
		la := int(gfLog[a])
		row := &gfMulTable[a]
		for b := 1; b < 256; b++ {
			row[b] = gfExp[la+int(gfLog[b])]
		}
	}
}

// GFMul returns a * b in GF(2^8).
func GFMul(a, b byte) byte {
	return gfMulTable[a][b]
}

// GFInv returns a^(-1) in GF(2^8), or 0 if a == 0.
func GFInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[255-int(gfLog[a])]
}

// GFAddMul performs dst[i] ^= coeff * src[i] in GF(2^8) for all i in src.
func GFAddMul(dst []byte, coeff byte, src []byte) {
	if coeff == 0 {
		return
	}
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	if coeff == 1 {
		for i := 0; i < n; i++ {
			dst[i] ^= src[i]
		}
		return
	}
	tbl := &gfMulTable[coeff]
	for i := 0; i < n; i++ {
		dst[i] ^= tbl[src[i]]
	}
}

// GFScale multiplies dst[i] *= coeff in GF(2^8) in-place.
func GFScale(dst []byte, coeff byte) {
	if coeff == 1 {
		return
	}
	if coeff == 0 {
		for i := range dst {
			dst[i] = 0
		}
		return
	}
	tbl := &gfMulTable[coeff]
	for i, v := range dst {
		dst[i] = tbl[v]
	}
}
