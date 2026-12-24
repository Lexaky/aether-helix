"""Unit tests for A1/A2 mandatory negative controls & honest statistics gate."""

import json
import unittest

import numpy as np

from analyze_dpi import get_post_hs_app_records
from controls import (
    base_rate_adjusted_precision,
    honest_tpr_at_fpr,
    min_negatives_for_fpr,
    run_negative_controls_suite,
)


def _make_synthetic_flow(flow_id: str, label: str, rng: np.random.Generator, bias: float = 0.0) -> dict:
    recs = [
        {"dir": "s2c", "tls_len": 1200, "ts_us": 100, "tls_type": 0x17},
        {"dir": "c2s", "tls_len": 52, "ts_us": 200, "tls_type": 0x17},
    ]
    t = 500
    for i in range(24):
        d = "c2s" if (i % 2 == 0) else "s2c"
        sz = int(max(120, rng.normal(600 + bias * 400, 80)))
        t += int(max(100, rng.normal(2000, 300)))
        recs.append({"dir": d, "tls_len": sz, "ts_us": t, "tls_type": 0x17})
    return {
        "flow_id": flow_id,
        "meta": {"label": label, "workload": "web_html"},
        "post_hs_record_idx": 2,
        "c2s_bytes": sum(r["tls_len"] for r in recs if r["dir"] == "c2s"),
        "s2c_bytes": sum(r["tls_len"] for r in recs if r["dir"] == "s2c"),
        "tls_records": recs,
    }


class TestControlsAndHonestStats(unittest.TestCase):
    def test_rule_of_three_insufficient_negatives(self):
        self.assertEqual(min_negatives_for_fpr(0.01), 300)
        self.assertEqual(min_negatives_for_fpr(0.001), 3000)

        # 58 negatives (like old cross-day report) -> MUST return insufficient_negatives!
        y_small = np.array([1] * 50 + [0] * 58)
        s_small = np.linspace(0.9, 0.1, len(y_small))
        self.assertEqual(honest_tpr_at_fpr(y_small, s_small, 0.01), "insufficient_negatives")
        self.assertEqual(honest_tpr_at_fpr(y_small, s_small, 0.001), "insufficient_negatives")
        br_small = base_rate_adjusted_precision(y_small, s_small, target_fpr=0.01)
        self.assertEqual(br_small["pi_0.01"], "insufficient_negatives")

        # 320 negatives -> 1% FPR allowed, 0.1% FPR still insufficient_negatives!
        y_med = np.array([1] * 100 + [0] * 320)
        s_med = np.concatenate([np.full(100, 0.9), np.full(320, 0.1)])
        tpr1 = honest_tpr_at_fpr(y_med, s_med, 0.01)
        self.assertIsInstance(tpr1, float)
        self.assertEqual(tpr1, 100.0)
        self.assertEqual(honest_tpr_at_fpr(y_med, s_med, 0.001), "insufficient_negatives")
        br_med = base_rate_adjusted_precision(y_med, s_med, target_fpr=0.01)
        self.assertGreater(br_med["pi_0.01"], br_med["pi_0.001"])
        self.assertGreater(br_med["pi_0.001"], br_med["pi_0.0001"])

    def test_negative_controls_valid_and_deterministic(self):
        rng = np.random.default_rng(12345)
        pos = [_make_synthetic_flow(f"p{i}", "helix_balanced", rng, bias=1.5) for i in range(60)]
        b1 = [_make_synthetic_flow(f"b1_{i}", "benign_a", rng, bias=0.0) for i in range(60)]
        b2 = [_make_synthetic_flow(f"b2_{i}", "benign_b", rng, bias=0.0) for i in range(60)]

        res1 = run_negative_controls_suite(pos, {"benign_a": b1, "benign_b": b2}, seed=2026)
        res2 = run_negative_controls_suite(pos, {"benign_a": b1, "benign_b": b2}, seed=2026)
        # Deterministic across runs!
        self.assertEqual(json.dumps(res1, sort_keys=True), json.dumps(res2, sort_keys=True))
        self.assertEqual(res1["gate_status"], "valid")
        self.assertTrue(res1["verdict_allowed"])
        self.assertFalse(res1["bb_benign_controls"]["confounded"])

    def test_negative_controls_flags_confounded_bb(self):
        rng = np.random.default_rng(54321)
        pos = [_make_synthetic_flow(f"p{i}", "helix_balanced", rng, bias=1.5) for i in range(160)]
        b1 = [_make_synthetic_flow(f"b1_{i}", "benign_direct", rng, bias=0.0) for i in range(160)]
        b2 = [_make_synthetic_flow(f"b2_{i}", "benign_open_world", rng, bias=2.5) for i in range(160)]

        res = run_negative_controls_suite(pos, {"benign_direct": b1, "benign_open_world": b2}, seed=2026)
        self.assertEqual(res["gate_status"], "confounded", msg=str(res))
        self.assertFalse(res["verdict_allowed"])
        self.assertTrue(res["bb_benign_controls"]["confounded"])

    def test_explicit_tls_state_handshake_boundary(self):
        # Even if a post-hs c2s record is <= 96B, explicit post_hs_record_idx MUST be honored!
        flow = {
            "post_hs_record_idx": 2,
            "tls_records": [
                {"dir": "s2c", "tls_len": 900, "ts_us": 100, "tls_type": 0x17},
                {"dir": "c2s", "tls_len": 140, "ts_us": 200, "tls_type": 0x17},  # CF > 96B (e.g. padded)
                {"dir": "c2s", "tls_len": 64, "ts_us": 300, "tls_type": 0x17},   # first real app record!
                {"dir": "s2c", "tls_len": 1200, "ts_us": 400, "tls_type": 0x17},
            ],
        }
        post = get_post_hs_app_records(flow)
        self.assertEqual(len(post), 2)
        self.assertEqual(post[0]["tls_len"], 64)


if __name__ == "__main__":
    unittest.main()
