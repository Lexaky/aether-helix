package udpsidecar

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

type olympusGoldenVector struct {
	Name                    string  `json:"name"`
	SRTTUs                  int64   `json:"srtt_us"`
	MinRTTUs                int64   `json:"min_rtt_us"`
	LossRate                float64 `json:"loss_rate"`
	Burstiness              float64 `json:"burstiness"`
	FECOverhead             float64 `json:"fec_overhead"`
	QueueTrendMs            float64 `json:"queue_trend_ms"`
	DeliveryRatio           float64 `json:"delivery_ratio"`
	ExpectedPacingMult      float64 `json:"expected_pacing_multiplier"`
	ExpectedFECRedundancy   float64 `json:"expected_fec_redundancy"`
	ExpectedRLNCWindow      int     `json:"expected_rlnc_window"`
	ExpectedShieldTriggered bool    `json:"expected_shield_triggered"`
}

// TestOlympusSharedGoldenVectors verifies exact state->action parity between
// tools/rlcc_train/train_olympus.py and Go OlympusController.Step (IMPROVEMENT_PLAN_V2 §7.1).
func TestOlympusSharedGoldenVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "tools", "rlcc_train", "golden_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read shared golden vectors %s: %v", path, err)
	}
	var doc struct {
		Vectors []olympusGoldenVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(doc.Vectors) < 6 {
		t.Fatalf("expected >= 6 shared golden vectors, got %d", len(doc.Vectors))
	}

	for _, v := range doc.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			// Verify canonical DeliveryRatio formula matches between Go & Python!
			gotDeliv := (1.0 - v.LossRate) / (1.0 + v.FECOverhead)
			if math.Abs(gotDeliv-v.DeliveryRatio) > 1e-5 {
				t.Fatalf("DeliveryRatio formula drift: got=%.6f want=%.6f", gotDeliv, v.DeliveryRatio)
			}
			ctrl := NewOlympusController()
			act := ctrl.Step(CCState{
				SRTTUs:        v.SRTTUs,
				MinRTTUs:      v.MinRTTUs,
				LossRate:      v.LossRate,
				Burstiness:    v.Burstiness,
				DeliveryRatio: gotDeliv,
				QueueTrendMs:  v.QueueTrendMs,
				FECOverhead:   v.FECOverhead,
			})
			if math.Abs(act.PacingMultiplier-v.ExpectedPacingMult) > 1e-4 {
				t.Fatalf("PacingMultiplier mismatch: got=%.6f want=%.6f", act.PacingMultiplier, v.ExpectedPacingMult)
			}
			if math.Abs(act.FECRedundancy-v.ExpectedFECRedundancy) > 1e-4 {
				t.Fatalf("FECRedundancy mismatch: got=%.6f want=%.6f", act.FECRedundancy, v.ExpectedFECRedundancy)
			}
			if act.RLNCWindow != v.ExpectedRLNCWindow {
				t.Fatalf("RLNCWindow mismatch: got=%d want=%d", act.RLNCWindow, v.ExpectedRLNCWindow)
			}
			if act.ShieldTriggered != v.ExpectedShieldTriggered {
				t.Fatalf("ShieldTriggered mismatch: got=%v want=%v", act.ShieldTriggered, v.ExpectedShieldTriggered)
			}
		})
	}
}
