import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e1_compare


class TestE1CompareHarness(unittest.TestCase):
    def test_wilson_ci_bounds(self):
        lo, hi = e1_compare.wilson_ci_95(0, 0)
        self.assertEqual((lo, hi), (0.0, 0.0))

        lo1, hi1 = e1_compare.wilson_ci_95(30, 30)
        self.assertGreater(lo1, 0.85)
        self.assertAlmostEqual(hi1, 1.0, places=4)

        lo2, hi2 = e1_compare.wilson_ci_95(15, 30)
        self.assertLess(lo2, 0.5)
        self.assertGreater(hi2, 0.5)

    def test_percentile_and_summarize(self):
        self.assertAlmostEqual(e1_compare.percentile([10, 20, 30, 40, 50], 0.50), 30.0)
        self.assertAlmostEqual(e1_compare.percentile([10, 20, 30, 40, 50], 0.95), 48.0)

        ttfb = [
            {"ok": True, "ttfb_ms": 100.0},
            {"ok": True, "ttfb_ms": 200.0},
            {"ok": False, "err": "timeout"},
        ]
        dl = [
            {"ok": True, "mbps": 12.0},
            {"ok": True, "mbps": 18.0},
        ]
        s = e1_compare.summarize_arm(ttfb, dl)
        self.assertEqual(s["ttfb_trials"], 3)
        self.assertEqual(s["ttfb_success"], 2)
        self.assertAlmostEqual(s["ttfb_p50_ms"], 150.0)
        self.assertAlmostEqual(s["dl_mean_mbps"], 15.0)


if __name__ == "__main__":
    unittest.main()
