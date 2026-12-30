package fec

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGF256FieldAxioms(t *testing.T) {
	if Inv(0) != 0 {
		t.Fatalf("Inv(0) = %d, want 0", Inv(0))
	}
	if Inv(1) != 1 {
		t.Fatalf("Inv(1) = %d, want 1", Inv(1))
	}
	for a := 0; a < 256; a++ {
		ba := byte(a)
		if Mul(ba, 0) != 0 || Mul(0, ba) != 0 {
			t.Fatalf("zero multiplication failed for %d", a)
		}
		if Mul(ba, 1) != ba || Mul(1, ba) != ba {
			t.Fatalf("identity multiplication failed for %d", a)
		}
		if a != 0 {
			inv := Inv(ba)
			if inv == 0 || Mul(ba, inv) != 1 || Mul(inv, ba) != 1 {
				t.Fatalf("inverse failed for %d: inv=%d prod=%d", a, inv, Mul(ba, inv))
			}
		}
		for b := 0; b < 256; b++ {
			bb := byte(b)
			if Mul(ba, bb) != Mul(bb, ba) {
				t.Fatalf("commutativity failed for %d, %d", a, b)
			}
		}
	}
	// Spot-check distributivity and associativity across representative non-trivial elements.
	elems := []byte{0, 1, 2, 3, 7, 13, 42, 127, 128, 200, 255}
	for _, a := range elems {
		for _, b := range elems {
			for _, c := range elems {
				if Mul(Mul(a, b), c) != Mul(a, Mul(b, c)) {
					t.Fatalf("associativity failed: %d, %d, %d", a, b, c)
				}
				if Mul(a, b^c) != (Mul(a, b) ^ Mul(a, c)) {
					t.Fatalf("distributivity failed: %d, %d, %d", a, b, c)
				}
			}
		}
	}
}

func TestAddMulAndScaleBoundsAndCorrectness(t *testing.T) {
	lengths := []int{0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 63, 257, 1350}
	coeffs := []byte{0, 1, 2, 3, 17, 128, 255}

	for _, n := range lengths {
		src := make([]byte, n)
		origDst := make([]byte, n)
		_, _ = rand.Read(src)
		_, _ = rand.Read(origDst)

		for _, coeff := range coeffs {
			dst := append([]byte(nil), origDst...)
			AddMul(dst, coeff, src)
			for i := 0; i < n; i++ {
				want := origDst[i] ^ Mul(coeff, src[i])
				if dst[i] != want {
					t.Fatalf("AddMul mismatch n=%d coeff=%d idx=%d got=%d want=%d", n, coeff, i, dst[i], want)
				}
			}

			scaled := append([]byte(nil), src...)
			Scale(scaled, coeff)
			if coeff == 0 {
				for i := 0; i < n; i++ {
					if scaled[i] != 0 {
						t.Fatalf("Scale(0) did not clear idx=%d", i)
					}
				}
			} else {
				for i := 0; i < n; i++ {
					if scaled[i] != Mul(coeff, src[i]) {
						t.Fatalf("Scale mismatch n=%d coeff=%d idx=%d", n, coeff, i)
					}
				}
				Scale(scaled, Inv(coeff))
				if !bytes.Equal(scaled, src) {
					t.Fatalf("Scale inverse roundtrip failed n=%d coeff=%d", n, coeff)
				}
			}
		}
	}

	// Verify mismatched lengths clamp cleanly to min(len(dst), len(src)) without panic.
	dstShort := []byte{1, 2, 3}
	srcLong := []byte{10, 20, 30, 40, 50, 60}
	AddMul(dstShort, 7, srcLong)
	for i := range dstShort {
		want := byte(i+1) ^ Mul(7, srcLong[i])
		if dstShort[i] != want {
			t.Fatalf("short dst clamp mismatch at %d: got=%d want=%d", i, dstShort[i], want)
		}
	}

	dstLong := []byte{1, 2, 3, 4, 5, 6}
	srcShort := []byte{10, 20}
	AddMul(dstLong, 1, srcShort)
	if dstLong[0] != (1^10) || dstLong[1] != (2^20) || dstLong[2] != 3 || dstLong[5] != 6 {
		t.Fatalf("short src clamp modified tail bytes: %v", dstLong)
	}
}
