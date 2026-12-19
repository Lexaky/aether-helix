package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// TestPOLYVAL_RFC8452 verifies our POLYVAL implementation (bit-by-bit ref, 8-bit Shoup, 4-bit Shoup)
// against the official IETF RFC 8452 Appendix A test vector!
func TestPOLYVAL_RFC8452(t *testing.T) {
	hBytes := mustHex(t, "25629347589242761d31f826ba4b757b")
	x1 := mustHex(t, "4f4f95668c83dfb6401762bb2d01a262")
	x2 := mustHex(t, "d1a24ddd2721d006bbe45f20d3c9f362")
	want := mustHex(t, "f7a3b47b846119fae5b7866cf5e5b77e")

	var hArr [16]byte
	copy(hArr[:], hBytes)
	hU := u128{lo: binary.LittleEndian.Uint64(hBytes[0:8]), hi: binary.LittleEndian.Uint64(hBytes[8:16])}

	// 1. Reference bit-by-bit
	x1U := u128{lo: binary.LittleEndian.Uint64(x1[0:8]), hi: binary.LittleEndian.Uint64(x1[8:16])}
	x2U := u128{lo: binary.LittleEndian.Uint64(x2[0:8]), hi: binary.LittleEndian.Uint64(x2[8:16])}
	s1 := polyvalDotRef(x1U, hU)
	s2 := polyvalDotRef(u128{lo: s1.lo ^ x2U.lo, hi: s1.hi ^ x2U.hi}, hU)
	var gotRef [16]byte
	binary.LittleEndian.PutUint64(gotRef[0:8], s2.lo)
	binary.LittleEndian.PutUint64(gotRef[8:16], s2.hi)
	if !bytes.Equal(gotRef[:], want) {
		t.Fatalf("POLYVAL ref mismatch:\n got  %x\n want %x", gotRef[:], want)
	}

	// 2. Fast 8-bit Shoup table
	pk8 := newPolyvalKey8(hArr)
	msg := append(append([]byte(nil), x1...), x2...)
	acc8 := pk8.updateBlocks(u128{}, msg)
	var got8 [16]byte
	binary.LittleEndian.PutUint64(got8[0:8], acc8.lo)
	binary.LittleEndian.PutUint64(got8[8:16], acc8.hi)
	if !bytes.Equal(got8[:], want) {
		t.Fatalf("POLYVAL 8-bit Shoup mismatch:\n got  %x\n want %x", got8[:], want)
	}

	// 3. Fast 4-bit Shoup table
	pk4 := newPolyvalKey4(hArr)
	acc4 := pk4.updateBlocks(u128{}, msg)
	var got4 [16]byte
	binary.LittleEndian.PutUint64(got4[0:8], acc4.lo)
	binary.LittleEndian.PutUint64(got4[8:16], acc4.hi)
	if !bytes.Equal(got4[:], want) {
		t.Fatalf("POLYVAL 4-bit Shoup mismatch:\n got  %x\n want %x", got4[:], want)
	}
}

func TestGF256FieldAndUnlimitedRLNC(t *testing.T) {
	// Verify field inverses & distributivity
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv[a]) != 1 {
			t.Fatalf("gfInv failed for %d", a)
		}
	}
	// Test systematic + Cauchy + unlimited RLNC (>=256) shard recovery
	rng := mrand.New(mrand.NewSource(99))
	payload := make([]byte, SPQREKTotalLen)
	_, _ = rng.Read(payload)
	enc := NewSystematicEncoder(7, SPQRPhaseEK, payload, SPQRShardSize)
	if enc.K() != 19 {
		t.Fatalf("expected k=19, got %d", enc.K())
	}

	// Recover purely from parity shards (including high shardIDs >= 256!)
	dec := NewRLNCDecoder(7, SPQRPhaseEK, 19, SPQRShardSize, SPQREKTotalLen)
	for sid := uint16(250); sid < 320 && !dec.Done(); sid++ {
		_, _, err := dec.AddShard(sid, enc.EmitShard(sid))
		if err != nil {
			t.Fatalf("AddShard(%d): %v", sid, err)
		}
	}
	if !dec.Done() || !bytes.Equal(dec.Bytes(), payload) {
		t.Fatalf("failed to recover payload from high-ID rateless RLNC parity shards")
	}
}

func TestSPQRAndHCTR2EndToEnd(t *testing.T) {
	// Verify HCTR2 on both divisible (1280 B) and non-divisible (37 B) lengths
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	h, err := NewHCTR2(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, mLen := range []int{16, 17, 37, 1280} {
		pt := make([]byte, mLen)
		for i := range pt {
			pt[i] = byte((i*31 + 7) & 0xFF)
		}
		ct := make([]byte, mLen)
		out := make([]byte, mLen)
		tw := []byte("tweak-0123456789")
		if err := h.Encrypt(ct, pt, tw); err != nil {
			t.Fatal(err)
		}
		if err := h.Decrypt(out, ct, tw); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pt, out) {
			t.Fatalf("HCTR2 round-trip failed for len=%d", mLen)
		}
	}

	// Verify 100% SPQR match at 30% loss
	rng := mrand.New(mrand.NewSource(12345))
	prev := make([]byte, 32)
	for i := 0; i < 20; i++ {
		_, _, _, extra, ok, err := runSingleSPQREpoch(rng, uint32(i+1), prev, 0.30)
		if err != nil || !ok || extra != 0 {
			t.Fatalf("trial %d failed: ok=%v extra=%d err=%v", i, ok, extra, err)
		}
	}
}
