package morph

import (
	"testing"
	"time"
)

func TestV76ScheduleDrivenSlotModeDAITAMaxAndBalancedEarlyWindow(t *testing.T) {
	ClearActiveDonorProfile()
	defer ClearActiveDonorProfile()

	SetActiveDonorProfile(&DonorTrafficProfile{
		DonorSNI:     "en.wikipedia.org",
		DonorAddr:    "en.wikipedia.org:443",
		C2SRecords:   []int{87, 240, 128, 320},
		C2SIATMs:     []uint16{6, 12, 8, 18},
		S2CRecords:   []int{62, 512, 1420, 4096},
		S2CIATMs:     []uint16{4, 10, 14, 22},
		DirRatio50ms: 0.18,
		MeanIATMs:    12,
		ProbedAt:     time.Now(),
	})

	// 1. Balanced: active ONLY during early window (<=1.5s & <=12 slots), then yields false for full-speed bulk!
	mBal := NewStreamMorpherWithProfile(true, ProfileBalanced)
	for i := 0; i < DefaultBalancedScheduleMaxSlots; i++ {
		ev, ok := mBal.NextScheduledSlot(512, 200*time.Millisecond, i, 0, ScheduleConfig{})
		if !ok {
			t.Fatalf("Balanced slot %d should be active inside early window", i)
		}
		if ev.TargetWireLen < minWireSlot || ev.TargetWireLen > maxWireSlot {
			t.Fatalf("Balanced slot %d out of bounds: %d", i, ev.TargetWireLen)
		}
		if ev.Delay < time.Millisecond || ev.Delay > 12*time.Millisecond {
			t.Fatalf("Balanced slot %d unexpected delay: %v", i, ev.Delay)
		}
	}
	if _, ok := mBal.NextScheduledSlot(16384, 2*time.Second, 2, 0, ScheduleConfig{}); ok {
		t.Fatalf("Balanced MUST exit schedule-driven mode after early window for bulk speed")
	}
	if _, ok := mBal.NextScheduledSlot(16384, 100*time.Millisecond, DefaultBalancedScheduleMaxSlots, 0, ScheduleConfig{}); ok {
		t.Fatalf("Balanced MUST exit schedule-driven mode after max early slots")
	}

	// 2. DAITA-Max: stays active indefinitely, emits cover slots during short idle gaps,
	//    and stops idle cover after MaxIdleCoverSlots to preserve battery!
	mMax := NewStreamMorpherWithProfile(true, ProfileDAITAMax)
	evData, ok := mMax.NextScheduledSlot(32, 30*time.Second, 500, 0, ScheduleConfig{})
	if !ok {
		t.Fatalf("DAITA-Max must keep schedule-driven mode active past 30s")
	}
	if evData.EmitCover {
		t.Fatalf("slot with pending application bytes must not mark EmitCover=true")
	}
	if evData.Delay < 4*time.Millisecond || evData.Delay > 32*time.Millisecond {
		t.Fatalf("DAITA-Max delay out of expected range: %v", evData.Delay)
	}

	evIdle, ok := mMax.NextScheduledSlot(0, 30*time.Second, 501, 0, ScheduleConfig{})
	if !ok || !evIdle.EmitCover {
		t.Fatalf("DAITA-Max idle slot (streak 0) should recommend EmitCover=true, got %+v ok=%v", evIdle, ok)
	}
	evBattery, ok := mMax.NextScheduledSlot(0, 30*time.Second, 502, DefaultMaxIdleCoverSlots, ScheduleConfig{})
	if !ok || evBattery.EmitCover {
		t.Fatalf("DAITA-Max must stop cover emission after MaxIdleCoverSlots for battery conservation, got %+v", evBattery)
	}
}
