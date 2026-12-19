package rlnc

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGF256FieldAxioms(t *testing.T) {
	for a := 1; a < 256; a++ {
		inv := GFInv(byte(a))
		if GFMul(byte(a), inv) != 1 {
			t.Fatalf("GFInv failed for %d: inv=%d prod=%d", a, inv, GFMul(byte(a), inv))
		}
	}
	// Verify commutativity & distributivity on sample values
	for a := 0; a < 256; a += 17 {
		for b := 0; b < 256; b += 19 {
			if GFMul(byte(a), byte(b)) != GFMul(byte(b), byte(a)) {
				t.Fatalf("commutativity failed for %d, %d", a, b)
			}
			for c := 0; c < 256; c += 53 {
				lhs := GFMul(byte(a), byte(b)^byte(c))
				rhs := GFMul(byte(a), byte(b)) ^ GFMul(byte(a), byte(c))
				if lhs != rhs {
					t.Fatalf("distributivity failed for %d, %d, %d", a, b, c)
				}
			}
		}
	}
}

// TestAll165CombinationsDecodeExact proves our G=8, R=3 Cauchy RLNC code over GF(2^8)
// recovers ALL 8 systematic cells (payload + exact length + exact timestamp) from EVERY
// C(11, 8) = 165 subset of {C_0..C_7, P_0, P_1, P_2}.
func TestAll165CombinationsDecodeExact(t *testing.T) {
	var orig [GenSize]*Cell
	var origPayloads [GenSize][]byte
	for i := 0; i < GenSize; i++ {
		plen := CellPayloadSize - i*37 // test mixed lengths too
		pay := make([]byte, plen)
		if _, err := rand.Read(pay); err != nil {
			t.Fatal(err)
		}
		c, err := NewSystematicCell(42, uint8(i), pay, int64(1_000_000+i*1234))
		if err != nil {
			t.Fatal(err)
		}
		orig[i] = c
		origPayloads[i] = pay
	}

	enc := &Encoder{}
	parities := enc.EncodeParity(42, orig, 3, 2_000_000)
	all11 := make([]*Cell, 0, GenSize+3)
	for i := 0; i < GenSize; i++ {
		all11 = append(all11, orig[i])
	}
	all11 = append(all11, parities...)

	combos := 0
	var chosen [GenSize]int
	var walk func(start, depth int)
	walk = func(start, depth int) {
		if depth == GenSize {
			combos++
			dec := NewDecoder()
			got := make(map[uint8]DecodedCell, GenSize)
			for _, idx := range chosen {
				recs := dec.AddCell(all11[idx])
				for _, r := range recs {
					if _, dup := got[r.CellIdx]; dup {
						t.Fatalf("duplicate delivery for cell %d", r.CellIdx)
					}
					got[r.CellIdx] = r
				}
			}
			if len(got) != GenSize {
				t.Fatalf("combo %v: got %d cells, want %d", chosen, len(got), GenSize)
			}
			for i := 0; i < GenSize; i++ {
				dc := got[uint8(i)]
				if !bytes.Equal(dc.Payload, origPayloads[i]) {
					t.Fatalf("combo %v: cell %d payload mismatch", chosen, i)
				}
				if dc.SentAtNs != orig[i].SentAtNs {
					t.Fatalf("combo %v: cell %d timestamp mismatch: got %d want %d", chosen, i, dc.SentAtNs, orig[i].SentAtNs)
				}
			}
			// Now feed late duplicate TCP cells (the ones NOT chosen) and verify silent dedup!
			selectedSet := make(map[int]bool, GenSize)
			for _, idx := range chosen {
				selectedSet[idx] = true
			}
			expectedDups := 0
			for i := 0; i < GenSize; i++ {
				if !selectedSet[i] {
					expectedDups++
					if late := dec.AddCell(orig[i]); len(late) != 0 {
						t.Fatalf("late duplicate cell %d should be silently deduplicated", i)
					}
				}
			}
			st := dec.Stats()
			if int(st.DuplicatesIgnored) != expectedDups {
				t.Fatalf("DuplicatesIgnored=%d want %d", st.DuplicatesIgnored, expectedDups)
			}
			if int(st.RLNCInstantRecoveries) != expectedDups {
				t.Fatalf("RLNCInstantRecoveries=%d want %d", st.RLNCInstantRecoveries, expectedDups)
			}
			return
		}
		for i := start; i <= len(all11)-(GenSize-depth); i++ {
			chosen[depth] = i
			walk(i+1, depth+1)
		}
	}
	walk(0, 0)
	if combos != 165 {
		t.Fatalf("expected 165 combinations, tested %d", combos)
	}
}

func TestAdaptiveFECLadder(t *testing.T) {
	af := NewAdaptiveFEC(0.2)
	af.SetInitialLoss(0.01)
	if r := af.ParityCount(); r != 1 {
		t.Fatalf("1%% loss -> R=%d want 1", r)
	}
	af.SetInitialLoss(0.05)
	if r := af.ParityCount(); r != 2 {
		t.Fatalf("5%% loss -> R=%d want 2", r)
	}
	af.SetInitialLoss(0.10)
	if r := af.ParityCount(); r != 3 {
		t.Fatalf("10%% loss -> R=%d want 3", r)
	}
}

func TestObscuraUDPZeroQUICHeaderAndRoundTrip(t *testing.T) {
	codec := NewObscuraUDPCodec("test-psk-v5")
	payload := []byte("hello cross-path rlnc parity")
	dg, err := codec.Pack(0x1122334455667788, UDPPacketParity, payload, UDPParityPadTarget)
	if err != nil {
		t.Fatal(err)
	}
	if len(dg) != UDPParityPadTarget {
		t.Fatalf("len=%d want %d", len(dg), UDPParityPadTarget)
	}
	if (dg[0] & 0xC0) != 0 {
		t.Fatalf("first byte 0x%02x must not set QUIC long/fixed header bits", dg[0])
	}
	sid, pt, out, err := codec.Unpack(dg)
	if err != nil {
		t.Fatal(err)
	}
	if sid != 0x1122334455667788 || pt != UDPPacketParity || !bytes.Equal(out, payload) {
		t.Fatalf("round-trip mismatch: sid=%x pt=%x out=%q", sid, pt, out)
	}
}
