package morph

import (
	"math"
	"testing"
	"time"
)

func TestRL11ProfileAdaptiveChunkLenNeverExceedsMaxPayload(t *testing.T) {
	m := NewStreamMorpherWithProfile(true, ProfileAdaptive)

	// Drive causal controller into high leakage (prevLeakageScore >= 0.70, plenty of tokens)
	// so ca.SplitChunk triggers frequently when availPayload is in [520..2200].
	now := time.Now().UnixNano()
	for win := 0; win < 6; win++ {
		base := now + int64(win)*300_000_000
		for i := 0; i < 8; i++ {
			m.causal.Observe(600, true, base+int64(i)*10_000_000)
		}
	}
	m.causal.rollWindowLocked(now + 2_000_000_000)
	if m.causal.LeakageScore() < 0.62 {
		m.causal.prevLeakageScore = 0.85
	}

	// Sweep maxPayload across the previously vulnerable (420..479) range!
	for _, maxPay := range []int{421, 425, 440, 460, 478} {
		for iter := 0; iter < 80; iter++ {
			m.causal.tokens = causalMaxTokens
			m.causal.prevLeakageScore = 0.90
			avail := 900
			overhead := 53
			chunkLen, padLen, _, _, _ := m.NextFramePlanWithEarly(avail, overhead, maxPay, false)
			if chunkLen < 1 || chunkLen > maxPay {
				t.Fatalf("RL-11 FAILURE: ProfileAdaptive returned chunkLen=%d > maxPayload=%d (avail=%d)", chunkLen, maxPay, avail)
			}
			if chunkLen > avail {
				t.Fatalf("RL-11 FAILURE: chunkLen=%d > availPayload=%d", chunkLen, avail)
			}
			if padLen < 0 || chunkLen+padLen > maxPay {
				t.Fatalf("RL-11 FAILURE: chunkLen(%d)+padLen(%d) > maxPayload(%d)", chunkLen, padLen, maxPay)
			}
			if overhead+chunkLen+padLen > maxWireSlot {
				t.Fatalf("RL-11 FAILURE: wire(%d) > maxWireSlot(%d)", overhead+chunkLen+padLen, maxWireSlot)
			}
		}
	}
}

func TestRL11LargeCumBytesNo32BitTruncation(t *testing.T) {
	// Verify clampBudgetInt never wraps large int64 surpluses (would wrap negative on GOARCH=arm 32-bit int).
	huge := int64(math.MaxInt32) + 500_000
	if got := clampBudgetInt(huge, maxWireSlot); got != maxWireSlot {
		t.Fatalf("clampBudgetInt(MaxInt32+500k, maxWireSlot) = %d, want %d", got, maxWireSlot)
	}
	if got := clampBudgetInt(-10, maxWireSlot); got != 0 {
		t.Fatalf("clampBudgetInt(-10) = %d, want 0", got)
	}

	// Simulate >100 GiB transferred with generous BWO headroom on both Balanced and DAITA-Max.
	for _, prof := range []StealthProfile{ProfileBalanced, ProfileDAITAMax} {
		m := NewStreamMorpherWithProfile(true, prof)
		m.cumPayloadBytes = 100 << 30 // 100 GiB
		m.cumWireBytes = 102 << 30    // 2% BWO -> >12 GiB (Balanced) / >130 GiB (DAITA-Max) surplus!
		var pad int
		if prof == ProfileBalanced {
			pad = m.clampBalancedPadLocked(128, 53, 200)
		} else {
			pad = m.clampDAITAMaxPadLocked(128, 53, 200)
		}
		if pad != 200 {
			t.Fatalf("RL-11 FAILURE (%s): pad collapsed to %d instead of 200 at 100 GiB cumPayloadBytes", prof, pad)
		}
	}
}

func TestRL11RecordScheduledDataCellAndCausalClockBackward(t *testing.T) {
	m := NewStreamMorpherWithProfile(true, ProfileDAITAMax)

	// Emit 20 KB of cover without data -> exhausts initial 4096*2.40 (~9.8 KB) budget.
	for i := 0; i < 30; i++ {
		m.RecordCoverCell(500)
	}
	evBefore, ok := m.NextScheduledSlot(0, time.Second, 10, 0, ScheduleConfig{})
	if !ok || evBefore.EmitCover {
		t.Fatalf("expected cover budget exhausted before scheduled data accounting, got ev=%+v ok=%v", evBefore, ok)
	}

	// Account 30 KB of scheduled data frames -> closed-loop BWO budget recovers cleanly!
	for i := 0; i < 30; i++ {
		m.RecordScheduledDataCell(1024, 1080)
	}
	st := m.Stats()
	if st.PayloadBytes != 30*1024 || st.FramesShaped != 30 {
		t.Fatalf("RecordScheduledDataCell stats mismatch: %+v", st)
	}
	evAfter, ok := m.NextScheduledSlot(0, 2*time.Second, 40, 0, ScheduleConfig{})
	if !ok || !evAfter.EmitCover {
		t.Fatalf("RL-11 FAILURE: NextScheduledSlot did not resume idle cover after RecordScheduledDataCell: ev=%+v ok=%v", evAfter, ok)
	}

	// Verify inverted ScheduleConfig and negative counters never panic.
	evEdge, ok := m.NextScheduledSlot(-5, 3*time.Second, -1, -2, ScheduleConfig{
		MinSlotInterval: 20 * time.Millisecond,
		MaxSlotInterval: 5 * time.Millisecond,
	})
	if !ok || evEdge.Delay != 20*time.Millisecond || evEdge.TargetWireLen < minWireSlot {
		t.Fatalf("unexpected edge slot output: ev=%+v ok=%v", evEdge, ok)
	}

	// Backward NTP clock jump in CausalCamouflageController must realign without wedging.
	cc := newCausalCamouflageController()
	t0 := int64(10_000_000_000)
	cc.Observe(500, true, t0)
	cc.Observe(500, true, t0-5_000_000_000) // jump backward 5s
	cc.Observe(500, true, t0-4_900_000_000)
	cc.Observe(500, true, t0-4_800_000_000)
	cc.Observe(500, true, t0-4_500_000_000) // >250ms after realigned start -> rolls window!
	if cc.LeakageScore() <= 0 {
		t.Fatalf("RL-11 FAILURE: causal controller wedged after backward clock jump (leakage=%.3f)", cc.LeakageScore())
	}
}

func TestRL09DonorProfileHelpers(t *testing.T) {
	ClearActiveDonorProfile()
	defer ClearActiveDonorProfile()

	dp1 := &DonorTrafficProfile{
		DonorSNI:   "donor1.example",
		DonorAddr:  "donor1.example:443",
		C2SRecords: []int{90, 220},
		S2CRecords: []int{64, 1400},
	}
	if SetActiveDonorProfileIfAddr("donor2.example:443", dp1) {
		t.Fatal("SetActiveDonorProfileIfAddr must reject mismatched donor addr")
	}
	if ActiveDonorProfile() != nil {
		t.Fatal("global active donor profile should remain nil on mismatch")
	}
	if !SetActiveDonorProfileIfAddr("donor1.example:443", dp1) {
		t.Fatal("SetActiveDonorProfileIfAddr must accept matching donor addr")
	}

	// Explicit per-morpher donor binding overrides global profile cleanly.
	dp2 := &DonorTrafficProfile{
		DonorSNI:   "donor2.example",
		DonorAddr:  "donor2.example:443",
		C2SRecords: []int{100, 300},
		S2CRecords: []int{80, 2000},
	}
	m := NewStreamMorpherWithDonorProfile(true, ProfileBalanced, dp2)
	if got := m.Stats().DonorSNI; got != "donor2.example" {
		t.Fatalf("expected explicit donor2.example binding, got %q", got)
	}
}
