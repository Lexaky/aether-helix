"""
Aether-Helix Release Gate: Reality Handshake Parity & Honest ML Audit.

Replaces the legacy v6/v7.2 gate (which referenced removed experiments/v72_lab/ paths).
Operates on real live wire-capture artifacts produced by:
  1. `go run ./tools/dpi_adversary/capture -mode v811_matched -out tools/dpi_adversary/data_v811`
     (or `-mode parity` for fast Tier-1 Reality parity verification)
  2. `python tools/dpi_adversary/eval_v811_matched.py`

Gates:
  - Tier 1 (REQUIRED): Reality TLS 1.3 handshake parity (Chrome 133+, ALPS 17613,
    X25519MLKEM768 key share, JA4S parity, 0B ServerHello length diff, zero-parse
    fallback splice with 0 local TLS alerts, and static check ensuring no Windows
    JA4T 1 MiB socket buffer override in pkg/aether/reality/).
  - Tier 2 (ADVISORY by default; STRICT with --require-anti-ml):
    Reads held-out 70/30 + LOWO ML classification metrics and WeFDE MI from
    v811_honest_dpi_report.json and prints them verbatim. Never masks AUC=1.0;
    fails CI whenever --require-anti-ml is asserted and held-out AUC >= 0.75.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = ROOT / "tools" / "dpi_adversary" / "data_v811"
DEFAULT_PARITY = DEFAULT_DATA_DIR / "reality_parity_v811.json"
DEFAULT_REPORT = DEFAULT_DATA_DIR / "v811_honest_dpi_report.json"


def check_windows_ja4t_static() -> tuple[bool, list[str]]:
    reality_dir = ROOT / "pkg" / "aether" / "reality"
    violations: list[str] = []
    if not reality_dir.exists():
        return False, ["pkg/aether/reality directory not found"]
    for go_file in sorted(reality_dir.glob("*.go")):
        if go_file.name.endswith("_test.go"):
            continue
        src = go_file.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(src.splitlines(), 1):
            code = line.split("//", 1)[0]
            if re.search(r"Set(Read|Write)Buffer\s*\(\s*(1\s*<<\s*20|1048576)", code):
                violations.append(f"{go_file.name}:{idx}: {line.strip()}")
    return len(violations) == 0, violations


def evaluate_tier1(parity: dict) -> tuple[bool, dict]:
    ja4t_clean, ja4t_violations = check_windows_ja4t_static()
    checks = {
        "chrome_133_plus": int(parity.get("chrome_version", 0)) >= 133,
        "alps_17613": int(parity.get("alps_codepoint", 0)) == 17613,
        "pq_x25519_mlkem768": bool(parity.get("has_x25519_mlkem768", False)),
        "ja4s_match": bool(parity.get("ja4s_match", False)),
        "server_hello_len_diff_0b": parity.get("server_hello_len_diff") == 0,
        "zero_parse_splice_passed": bool(parity.get("zero_parse_splice_passed", False)),
        "zero_local_tls_alerts": int(parity.get("local_tls_alerts", -1)) == 0,
        "windows_ja4t_no_1mb_override": ja4t_clean and bool(parity.get("windows_ja4t_clean", True)),
    }
    return all(checks.values()), {
        "passed": all(checks.values()),
        "checks": checks,
        "donor": parity.get("donor", ""),
        "auth_ja4s": parity.get("auth_ja4s", ""),
        "fallback_ja4s": parity.get("fallback_ja4s", ""),
        "server_hello_len_diff": parity.get("server_hello_len_diff"),
        "ja4t_static_violations": ja4t_violations,
    }


def evaluate_tier2(report: dict) -> tuple[bool, dict]:
    profiles = report.get("tier2_post_handshake_ml", {})
    summary = {}
    any_passed = False
    for prof, data in profiles.items():
        reg_a = data.get("vs_matched_h2_regime_A", {}).get("heldout_70_30", {})
        reg_b = data.get("vs_matched_h2_regime_B", {}).get("heldout_70_30", {})
        wefde = data.get("wefde_vs_matched_h2", {})
        bwo = data.get("bwo_vs_matched_h2", {}).get("overall_bwo_pct")
        rf_a = reg_a.get("RandomForest", {}).get("roc_auc")
        cnn_a = reg_a.get("1D-CNN", {}).get("roc_auc")
        rf_b = reg_b.get("RandomForest", {}).get("roc_auc")
        s2c0 = wefde.get("s2c0_mi_bits")
        passed = bool(data.get("tier2_anti_ml_gate_passed", False))
        if passed:
            any_passed = True
        summary[prof] = {
            "bwo_pct": bwo,
            "heldout_rf_auc_regime_A": rf_a,
            "heldout_cnn_auc_regime_A": cnn_a,
            "heldout_rf_auc_regime_B": rf_b,
            "wefde_s2c0_mi_bits": s2c0,
            "anti_ml_gate_passed": passed,
        }
    return any_passed, {
        "anti_ml_claim_supported": any_passed,
        "profiles": summary,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Aether-Helix Tier-1 Reality Parity & Tier-2 Honest ML Gate")
    ap.add_argument("--parity", type=Path, default=DEFAULT_PARITY, help="Path to reality_parity_v811.json")
    ap.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="Path to v811_honest_dpi_report.json")
    ap.add_argument(
        "--require-anti-ml",
        action="store_true",
        help="Fail with exit code 1 if post-handshake anti-ML indistinguishability is not empirically proven",
    )
    ap.add_argument("--static-only", action="store_true", help="Run only static JA4T check (for offline CI without live donor)")
    args = ap.parse_args()

    if args.static_only:
        clean, viols = check_windows_ja4t_static()
        print(f"[Static Gate] windows_ja4t_no_1mb_override: {'PASS' if clean else 'FAIL'}")
        if viols:
            for v in viols:
                print(f"  VIOLATION: {v}")
        sys.exit(0 if clean else 1)

    if not args.parity.exists():
        print(f"ERROR: Missing parity file: {args.parity}", file=sys.stderr)
        print("Run: go run ./tools/dpi_adversary/capture -mode parity -out tools/dpi_adversary/data_v811", file=sys.stderr)
        sys.exit(2)

    parity = json.loads(args.parity.read_text(encoding="utf-8"))
    tier1_ok, tier1_res = evaluate_tier1(parity)

    print("=== [Tier 1] Reality TLS 1.3 Handshake Parity & Active-Probe Gate ===")
    print(f"  Donor: {tier1_res['donor']} | auth_ja4s={tier1_res['auth_ja4s']} | fallback_ja4s={tier1_res['fallback_ja4s']} | SH diff={tier1_res['server_hello_len_diff']}B")
    for k, v in tier1_res["checks"].items():
        print(f"  {k:<32}: {'PASS' if v else 'FAIL'}")
    if tier1_res["ja4t_static_violations"]:
        print(f"  JA4T static violations: {tier1_res['ja4t_static_violations']}")

    tier2_ok = False
    if args.report.exists():
        report = json.loads(args.report.read_text(encoding="utf-8"))
        tier2_ok, tier2_res = evaluate_tier2(report)
        print("\n=== [Tier 2] Post-Handshake ML Indistinguishability Audit (Honest) ===")
        for prof, p in tier2_res["profiles"].items():
            print(
                f"  {prof:<22} | BWO={p['bwo_pct']:+6.1f}% | "
                f"Held-out RF(A)={p['heldout_rf_auc_regime_A']} CNN(A)={p['heldout_cnn_auc_regime_A']} "
                f"RF(B)={p['heldout_rf_auc_regime_B']} | WeFDE s2c0={p['wefde_s2c0_mi_bits']}b | "
                f"Gate={'PASS' if p['anti_ml_gate_passed'] else 'FAIL'}"
            )
        print(f"  anti_ml_claim_supported: {tier2_res['anti_ml_claim_supported']}")
    else:
        print(f"\n[Tier 2] No ML report found at {args.report} (skipped unless --require-anti-ml)")

    overall_ok = tier1_ok and (tier2_ok if args.require_anti_ml else True)
    print(f"\n=== CI GATE RESULT: {'PASS' if overall_ok else 'FAIL'} (tier1={tier1_ok}, tier2_anti_ml={tier2_ok}, require_anti_ml={args.require_anti_ml}) ===")
    sys.exit(0 if overall_ok else 1)


if __name__ == "__main__":
    main()
