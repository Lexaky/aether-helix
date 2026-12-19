package morph

import (
	"testing"
	"time"
)

func TestV76CenShaperPerDonorProfileBindingAndFallback(t *testing.T) {
	ClearActiveDonorProfile()
	defer ClearActiveDonorProfile()

	// Without active donor profile, StreamMorpher falls back to static Palette clusters.
	mStatic := NewStreamMorpher(true)
	if st := mStatic.Stats(); st.UsingDonorProfile || st.DonorSNI != "" {
		t.Fatalf("expected static Palette fallback, got %+v", st)
	}

	// Publish a distinct CenShaper Per-Donor Traffic Profile (e.g. en.wikipedia.org H2 footprint)
	dp := &DonorTrafficProfile{
		DonorSNI:     "en.wikipedia.org",
		DonorAddr:    "en.wikipedia.org:443",
		C2SRecords:   []int{87, 245, 26, 312, 198},
		C2SIATMs:     []uint16{0, 4, 12, 8, 25},
		S2CRecords:   []int{62, 26, 845, 2340, 4120, 1420},
		S2CIATMs:     []uint16{0, 1, 3, 6, 9, 14},
		BurstLengths: []int{2, 4, 1, 3},
		DirRatio50ms: 0.14,
		MeanIATMs:    11,
		ProbedAt:     time.Now(),
	}
	SetActiveDonorProfile(dp)
	if got := ActiveDonorProfile(); got == nil || got.DonorSNI != "en.wikipedia.org" {
		t.Fatalf("expected active donor profile en.wikipedia.org, got %+v", got)
	}

	// Newly created StreamMorpher MUST automatically inherit the active donor profile!
	mDonor := NewStreamMorpherWithProfile(false, ProfileBalanced)
	st := mDonor.Stats()
	if !st.UsingDonorProfile || st.DonorSNI != "en.wikipedia.org" {
		t.Fatalf("expected StreamMorpher to inherit active donor profile, got %+v", st)
	}

	// Verify shaping across 20 frames stays within donor bounds and exercises donor resampling
	for i := 0; i < 20; i++ {
		n, pad, delayMs, _, _ := mDonor.NextFramePlanWithEarly(1200, 48, 16300, i < 2)
		if n <= 0 || pad < 0 {
			t.Fatalf("frame %d invalid plan n=%d pad=%d", i, n, pad)
		}
		if delayMs != 0 {
			t.Fatalf("ProfileBalanced must strictly preserve 0ms delay with donor profile, got %d", delayMs)
		}
	}

	// Clearing donor profile on morpher restores static Palette cleanly
	mDonor.SetDonorProfile(nil)
	if st2 := mDonor.Stats(); st2.UsingDonorProfile || st2.DonorSNI != "" {
		t.Fatalf("expected SetDonorProfile(nil) to clear donor binding, got %+v", st2)
	}
}
