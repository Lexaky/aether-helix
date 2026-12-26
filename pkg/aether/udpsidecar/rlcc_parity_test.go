package udpsidecar

import (
	"testing"
)

// TestBoundedBBRv3HeuristicRegimes verifies deterministic state->action behavior of the
// Direction D bounded BBRv3+SW-RLNC heuristic across the 8 canonical network regimes
// that replaced the opaque 652-byte MLP weight table (docs/research/experiments/D-2026-12-26.md).
func TestBoundedBBRv3HeuristicRegimes(t *testing.T) {
	if OlympusWeightBytes() != 0 {
		t.Fatalf("expected zero opaque weights after Direction D replacement, got %d", OlympusWeightBytes())
	}

	cases := []struct {
		name           string
		st             CCState
		minMult        float64
		maxMult        float64
		minFEC         float64
		maxFEC         float64
		minWin, maxWin int
	}{
		{
			name:    "clean_broadband",
			st:      CCState{SRTTUs: 22_000, MinRTTUs: 22_000, LossRate: 0.001, Burstiness: 0.0, DeliveryRatio: 0.999},
			minMult: 0.95, maxMult: 1.15, minFEC: 0.0, maxFEC: 0.0, minWin: 6, maxWin: 10,
		},
		{
			name:    "wifi_light_loss",
			st:      CCState{SRTTUs: 34_000, MinRTTUs: 28_000, LossRate: 0.015, Burstiness: 0.5, QueueTrendMs: 2.5},
			minMult: 0.95, maxMult: 1.10, minFEC: 0.08, maxFEC: 0.25, minWin: 12, maxWin: 16,
		},
		{
			name:    "cellular_bufferbloat_drain",
			st:      CCState{SRTTUs: 140_000, MinRTTUs: 40_000, LossRate: 0.025, Burstiness: 0.5, QueueTrendMs: 18.0},
			minMult: 0.80, maxMult: 0.92, minFEC: 0.08, maxFEC: 0.25, minWin: 12, maxWin: 16,
		},
		{
			name:    "lte_bursty_5pct",
			st:      CCState{SRTTUs: 72_000, MinRTTUs: 50_000, LossRate: 0.055, Burstiness: 1.0, QueueTrendMs: 6.0},
			minMult: 0.80, maxMult: 0.95, minFEC: 0.12, maxFEC: 0.25, minWin: 12, maxWin: 16,
		},
		{
			name:    "extreme_loss_shield",
			st:      CCState{SRTTUs: 90_000, MinRTTUs: 30_000, LossRate: 0.35, Burstiness: 1.0, QueueTrendMs: 12.0},
			minMult: 0.35, maxMult: 0.75, minFEC: 0.25, maxFEC: 0.42, minWin: 14, maxWin: 20,
		},
		{
			name:    "extreme_rtt_shield",
			st:      CCState{SRTTUs: 180_000, MinRTTUs: 30_000, LossRate: 0.08, Burstiness: 0.5, QueueTrendMs: 30.0},
			minMult: 0.35, maxMult: 0.75, minFEC: 0.25, maxFEC: 0.42, minWin: 12, maxWin: 16,
		},
		{
			name:    "draining_queue",
			st:      CCState{SRTTUs: 48_000, MinRTTUs: 40_000, LossRate: 0.002, Burstiness: 0.0, QueueTrendMs: -12.0},
			minMult: 0.95, maxMult: 1.15, minFEC: 0.0, maxFEC: 0.0, minWin: 6, maxWin: 10,
		},
		{
			name:    "heavy_wan_burst",
			st:      CCState{SRTTUs: 110_000, MinRTTUs: 75_000, LossRate: 0.14, Burstiness: 1.0, QueueTrendMs: 4.0},
			minMult: 0.80, maxMult: 0.95, minFEC: 0.20, maxFEC: 0.35, minWin: 12, maxWin: 18,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := NewOlympusController()
			act := ctrl.Step(tc.st)
			if act.PacingMultiplier < tc.minMult || act.PacingMultiplier > tc.maxMult {
				t.Fatalf("pacing=%.4f outside [%.2f..%.2f]", act.PacingMultiplier, tc.minMult, tc.maxMult)
			}
			if act.FECRedundancy < tc.minFEC || act.FECRedundancy > tc.maxFEC {
				t.Fatalf("fec=%.4f outside [%.2f..%.2f]", act.FECRedundancy, tc.minFEC, tc.maxFEC)
			}
			if act.RLNCWindow < tc.minWin || act.RLNCWindow > tc.maxWin {
				t.Fatalf("rlncWin=%d outside [%d..%d]", act.RLNCWindow, tc.minWin, tc.maxWin)
			}
		})
	}
}
