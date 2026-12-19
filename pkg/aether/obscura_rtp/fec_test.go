package obscura_rtp

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand"
	"testing"
)

func TestObscuraFECMultiLossRecovery(t *testing.T) {
	rng := mrand.New(mrand.NewSource(42))

	// Create 6 source cells of varying sizes
	srcs := make([]*txPacket, 6)
	for i := range srcs {
		pay := make([]byte, 120+i*45)
		_, _ = rand.Read(pay)
		srcs[i] = &txPacket{
			seq:      uint32(i + 1),
			streamID: 1,
			flags:    flagData,
			payload:  pay,
		}
	}

	// Simulate 2 simultaneous packet drops (seq 2 and seq 5 lost!) — 33% burst loss!
	dec := newFECDecoder()
	for _, p := range srcs {
		if p.seq == 2 || p.seq == 5 {
			continue // dropped in transit!
		}
		dec.AddSource(p.seq, encodeCanonicalCell(p))
	}

	// Emit 2 independent RLNC repair packets over GF(2^8)
	rep1 := buildFECRepair(srcs, rng, 900)
	rep2 := buildFECRepair(srcs, rng, 900)
	if rep1 == nil || rep2 == nil {
		t.Fatal("failed to build FEC repair packets")
	}

	rec := dec.AddRepair(rep1)
	rec = append(rec, dec.AddRepair(rep2)...)

	gotMap := make(map[uint32]*txPacket)
	for _, r := range rec {
		gotMap[r.seq] = r
	}
	for _, lostSeq := range []uint32{2, 5} {
		orig := srcs[lostSeq-1]
		got, ok := gotMap[lostSeq]
		if !ok {
			t.Fatalf("failed to recover lost seq %d via GF(2^8) Gaussian elimination", lostSeq)
		}
		if got.streamID != orig.streamID || got.flags != orig.flags || !bytes.Equal(got.payload, orig.payload) {
			t.Fatalf("recovered seq %d bytes mismatch!", lostSeq)
		}
	}
	t.Log("PASS: Obscura-FEC recovered 2 simultaneous lost packets (33% burst loss) at 0 ms RTT via GF(2^8) RLNC!")
}
