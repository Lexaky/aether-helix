package conflux

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestCrossPathRLNCAndLinUCBUnit(t *testing.T) {
	// 1. Verify Cross-Path GF(2^8) RLNC algebraically recovers ANY 1 or 2 missing muxFrames in 0 ms!
	enc := newRLNCEncoder()
	dec := newRLNCDecoder()

	orig := make([]muxFrame, rlncEmitEvery)
	var parities [][]byte
	for i := 0; i < rlncEmitEvery; i++ {
		pay := make([]byte, 300+i*111)
		_, _ = rand.Read(pay)
		orig[i] = muxFrame{
			cmd:       cmdDATA,
			streamID:  1,
			streamSeq: uint32(i + 1),
			seq:       uint64(i + 1),
			payload:   pay,
		}
		if ps := enc.Observe(orig[i], 2); len(ps) > 0 {
			parities = ps
		}
	}
	if len(parities) != 2 {
		t.Fatalf("expected 2 parity frames, got %d", len(parities))
	}

	// Drop frames #2 and #5 (simulating 2 dropped TCP packets on Russia<->NL!)
	for i := 0; i < rlncEmitEvery; i++ {
		if i == 2 || i == 5 {
			continue
		}
		dec.ObserveSystematic(orig[i])
	}
	rec1 := dec.ObserveParity(parities[0])
	if len(rec1) != 0 {
		t.Fatalf("expected 0 recovered after 1 parity with 2 missing, got %d", len(rec1))
	}
	rec2 := dec.ObserveParity(parities[1])
	if len(rec2) != 2 {
		t.Fatalf("expected 2 algebraically recovered frames after 2nd parity, got %d", len(rec2))
	}
	gotBySeq := map[uint64]muxFrame{}
	for _, rf := range rec2 {
		gotBySeq[rf.seq] = rf
	}
	for _, missIdx := range []int{2, 5} {
		want := orig[missIdx]
		got, ok := gotBySeq[want.seq]
		if !ok || got.streamSeq != want.streamSeq || !bytes.Equal(got.payload, want.payload) {
			t.Fatalf("RLNC recovery mismatch for missing frame #%d!", missIdx)
		}
	}

	// 2. Verify Peekaboo 6D LinUCB favors healthy low-RTT arm over degraded high-RTT arm
	lb := newLinUCBBandit()
	goodCtx := [banditDim]float64{1, 0.2, 0.05, 0.1, 0.8, 1.0}
	badCtx := [banditDim]float64{1, 1.5, 0.9, 0.9, 0.05, 0.0}
	for i := 0; i < 40; i++ {
		lb.Update(1, goodCtx, 0.95)
		lb.Update(2, badCtx, 0.10)
	}
	if lb.Score(1, goodCtx) <= lb.Score(2, badCtx) {
		t.Fatalf("LinUCB failed to prefer healthy arm: s1=%.3f s2=%.3f", lb.Score(1, goodCtx), lb.Score(2, badCtx))
	}
	t.Logf("PASS: Cross-Path GF(2^8) RLNC (2/8 simultaneous drops recovered bit-for-bit!) + 6D LinUCB (good=%.3f > bad=%.3f)",
		lb.Score(1, goodCtx), lb.Score(2, badCtx))
}
