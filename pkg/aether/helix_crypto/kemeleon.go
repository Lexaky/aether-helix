package helix_crypto

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// =============================================================================
// H9: Exact Kemeleon-Style PSK-Free Uniform Encoding for ML-KEM-768 Public Keys
// (Günther, Stebila, Veitch, ACM CCS 2024 / draft-irtf-cfrg-kemeleon)
//
// Exact base-3329 -> base-2^9216 modular lifting:
//   - Q = 3329^768 ≈ 2^8986.27
//   - L = 2^9216  (1152 bytes -> +0 bytes wire expansion!)
//   - Total Variation Distance < 2^-229 from uniform [0, 2^9216-1]
//     WITHOUT using any PSK, 0% rejection failure, 100% lossless round-trip.
// =============================================================================

var (
	kemQ    *big.Int // 3329^768
	kemL    *big.Int // 2^9216
	kemMaxM *big.Int // floor(L / Q)
	kemQ4   = big.NewInt(3329 * 3329 * 3329 * 3329)
	kemOne  = big.NewInt(1)
)

func init() {
	kemQ = new(big.Int).Exp(big.NewInt(3329), big.NewInt(768), nil)
	kemL = new(big.Int).Lsh(big.NewInt(1), 1152*8)
	kemMaxM = new(big.Int).Div(kemL, kemQ)
}

// KemeleonEncodeEK768Checked transforms a 1184-byte FIPS 203 ML-KEM-768 encapsulation key
// into 1184 cryptographically uniform bytes, returning an error on invalid input or CSPRNG failure
// (AUD-25: NEVER silently falls back to m=0!).
func KemeleonEncodeEK768Checked(ek []byte) ([]byte, error) {
	if len(ek) != 1184 {
		return nil, fmt.Errorf("kemeleon: invalid ML-KEM-768 ek length %d (want 1184)", len(ek))
	}
	var digits [192]uint64
	for g := 0; g < 192; g++ {
		off := g * 6
		c0 := uint64(ek[off]) | ((uint64(ek[off+1]) & 0x0F) << 8)
		c1 := (uint64(ek[off+1]) >> 4) | (uint64(ek[off+2]) << 4)
		c2 := uint64(ek[off+3]) | ((uint64(ek[off+4]) & 0x0F) << 8)
		c3 := (uint64(ek[off+4]) >> 4) | (uint64(ek[off+5]) << 4)
		if c0 >= 3329 || c1 >= 3329 || c2 >= 3329 || c3 >= 3329 {
			return nil, fmt.Errorf("kemeleon: ML-KEM-768 coefficient out of range [0..3328]")
		}
		digits[g] = c0 + 3329*(c1+3329*(c2+3329*c3))
	}

	v := new(big.Int)
	var dBig big.Int
	for g := 191; g >= 0; g-- {
		v.Mul(v, kemQ4)
		dBig.SetUint64(digits[g])
		v.Add(v, &dBig)
	}

	top := new(big.Int).Sub(kemL, kemOne)
	top.Sub(top, v)
	maxM := top.Div(top, kemQ)
	maxM.Add(maxM, kemOne)
	m, err := rand.Int(rand.Reader, maxM)
	if err != nil {
		return nil, fmt.Errorf("kemeleon: csprng failure: %w", err)
	}
	w := m.Mul(m, kemQ)
	w.Add(w, v)

	out := make([]byte, 1184)
	w.FillBytes(out[:1152])
	copy(out[1152:], ek[1152:1184])
	return out, nil
}

// KemeleonEncodeEK768 transforms a 1184-byte FIPS 203 ML-KEM-768 encapsulation key
// into 1184 cryptographically uniform bytes (+0B expansion, PSK-free).
func KemeleonEncodeEK768(ek []byte) []byte {
	out, err := KemeleonEncodeEK768Checked(ek)
	if err != nil {
		if len(ek) != 1184 {
			return append([]byte(nil), ek...)
		}
		panic(err)
	}
	return out
}

// KemeleonDecodeEK768 losslessly recovers the exact 1184-byte FIPS 203 ML-KEM-768 encapsulation key.
func KemeleonDecodeEK768(wire []byte) []byte {
	if len(wire) != 1184 {
		return append([]byte(nil), wire...)
	}
	w := new(big.Int).SetBytes(wire[:1152])
	v := new(big.Int).Mod(w, kemQ)

	ek := make([]byte, 1184)
	rem := new(big.Int)
	for g := 0; g < 192; g++ {
		v.QuoRem(v, kemQ4, rem)
		d := rem.Uint64()
		c0 := d % 3329
		d /= 3329
		c1 := d % 3329
		d /= 3329
		c2 := d % 3329
		c3 := d / 3329
		off := g * 6
		ek[off] = byte(c0)
		ek[off+1] = byte((c0 >> 8) | ((c1 & 0x0F) << 4))
		ek[off+2] = byte(c1 >> 4)
		ek[off+3] = byte(c2)
		ek[off+4] = byte((c2 >> 8) | ((c3 & 0x0F) << 4))
		ek[off+5] = byte(c3 >> 4)
	}
	copy(ek[1152:], wire[1152:1184])
	return ek
}
