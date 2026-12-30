import shutil
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import circumvolve


class TestCircumvolveRealCensorEmuOracle(unittest.TestCase):
    def test_mock_oracle_explicitly_labeled(self):
        g = circumvolve.EvasionGenome(name="mock-check", desync_mode="tlsrec_soft", outer_pq=False)
        res = circumvolve.evaluate_genome(g, seed=2026, oracle="mock")
        self.assertEqual(res["oracle"], "mock")
        self.assertIsNone(res["censoremu"])

    @unittest.skipUnless(shutil.which("go") is not None, "go toolchain required for real censoremu oracle")
    def test_real_censoremu_oracle_differentiates_strategies(self):
        # Classic single-segment passes clean, drop_multi_seg_ch, drop_second_ch_seg, yota_aws_freeze_urg (4/6)
        # while failing rst_single_seg_ch & yota_lte_drop_no_urg.
        g_plain = circumvolve.EvasionGenome(name="plain-classic", desync_mode="", outer_pq=False)
        res_plain = circumvolve.evaluate_genome(g_plain, seed=2026, oracle="censoremu")
        self.assertEqual(res_plain["oracle"], "censoremu-v1")
        self.assertIsNotNone(res_plain["censoremu"])
        sc_plain = {s["name"]: s["passed"] for s in res_plain["censoremu"]["scenarios"]}
        self.assertTrue(sc_plain["clean_pass"])
        self.assertTrue(sc_plain["drop_multi_seg_ch"])
        self.assertFalse(sc_plain["yota_lte_drop_no_urg"])

        # OuterPQ=true (2-segment ClientHello > 1440B) fails drop_multi_seg_ch!
        g_pq = circumvolve.EvasionGenome(name="plain-pq", desync_mode="", outer_pq=True)
        res_pq = circumvolve.evaluate_genome(g_pq, seed=2026, oracle="censoremu")
        sc_pq = {s["name"]: s["passed"] for s in res_pq["censoremu"]["scenarios"]}
        self.assertFalse(sc_pq["drop_multi_seg_ch"])

        # tcp_oob passes yota_lte_drop_no_urg and rst_single_seg_ch, while honestly failing yota_aws_freeze_urg!
        g_oob = circumvolve.EvasionGenome(name="oob-classic", desync_mode="tcp_oob", outer_pq=False)
        res_oob = circumvolve.evaluate_genome(g_oob, seed=2026, oracle="censoremu")
        sc_oob = {s["name"]: s["passed"] for s in res_oob["censoremu"]["scenarios"]}
        self.assertTrue(sc_oob["yota_lte_drop_no_urg"])
        self.assertTrue(sc_oob["rst_single_seg_ch"])
        self.assertFalse(sc_oob["yota_aws_freeze_urg"])

        # OP-10: verify binary lives in a private TemporaryDirectory and cleans up cleanly
        self.assertIsNotNone(circumvolve._CENSOREMU_TMPDIR)
        tmp_dir = Path(circumvolve._CENSOREMU_TMPDIR.name)
        self.assertTrue(tmp_dir.name.startswith("aether_censoremu_"))
        self.assertEqual(circumvolve._CENSOREMU_BIN.parent, tmp_dir)
        circumvolve._cleanup_censoremu_tmpdir()
        self.assertFalse(tmp_dir.exists())


if __name__ == "__main__":
    unittest.main()
