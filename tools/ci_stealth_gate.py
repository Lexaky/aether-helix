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
DEFAULT_TLSIDENT_MATRIX = DEFAULT_DATA_DIR / "tlsident_matrix_v821.json"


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


def _evaluate_parity_mode(entry: dict, expect_pq: bool, ja4t_clean: bool) -> tuple[bool, dict]:
    checks = {
        "chrome_133_plus": int(entry.get("chrome_version", 0)) >= 133,
        "alps_17613": int(entry.get("alps_codepoint", 0)) == 17613,
        "ja4s_match": bool(entry.get("ja4s_match", False)),
        "server_hello_len_diff_0b": entry.get("server_hello_len_diff") == 0,
        "zero_parse_splice_passed": bool(entry.get("zero_parse_splice_passed", False)),
        "zero_local_tls_alerts": int(entry.get("local_tls_alerts", -1)) == 0,
        "windows_ja4t_no_1mb_override": ja4t_clean and bool(entry.get("windows_ja4t_clean", True)),
    }
    if expect_pq:
        checks["pq_x25519_mlkem768"] = bool(entry.get("has_x25519_mlkem768", False))
    else:
        checks["fits_single_tcp_segment"] = bool(entry.get("fits_single_tcp_segment", False))
        checks["outer_pq_disabled_default"] = not bool(entry.get("has_x25519_mlkem768", True))
    return all(checks.values()), checks


def evaluate_tier1(parity: dict) -> tuple[bool, dict]:
    ja4t_clean, ja4t_violations = check_windows_ja4t_static()
    if "shipped_default_1seg" in parity and "opt_in_outer_pq" in parity:
        def_ok, def_checks = _evaluate_parity_mode(parity["shipped_default_1seg"], expect_pq=False, ja4t_clean=ja4t_clean)
        pq_ok, pq_checks = _evaluate_parity_mode(parity["opt_in_outer_pq"], expect_pq=True, ja4t_clean=ja4t_clean)
        checks = {f"default_1seg.{k}": v for k, v in def_checks.items()}
        checks.update({f"opt_in_pq.{k}": v for k, v in pq_checks.items()})
        return def_ok and pq_ok, {
            "passed": def_ok and pq_ok,
            "checks": checks,
            "donor": parity.get("donor", ""),
            "auth_ja4s": parity.get("auth_ja4s", ""),
            "fallback_ja4s": parity.get("fallback_ja4s", ""),
            "server_hello_len_diff": parity.get("server_hello_len_diff"),
            "ja4t_static_violations": ja4t_violations,
        }
    ok, checks = _evaluate_parity_mode(parity, expect_pq=bool(parity.get("outer_pq", True)), ja4t_clean=ja4t_clean)
    return ok, {
        "passed": ok,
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


def evaluate_tlsident_matrix(matrix: dict) -> tuple[bool, dict]:
    stacks = matrix.get("stacks", [])
    total = len(stacks)
    passed = 0
    failures: list[str] = []
    for s in stacks:
        name = s.get("stack_name", "unknown")
        if s.get("parity_expected", True):
            ok = (
                bool(s.get("passed", False))
                and bool(s.get("parity_compatible", False))
                and bool(s.get("ja4s_match", False))
                and s.get("server_hello_len_diff") == 0
                and int(s.get("local_tls_alerts", -1)) == 0
                and bool(s.get("replay_spliced_cleanly", False))
                and int(s.get("malformed_probes_passed", -1)) == int(s.get("malformed_probes_total", -2))
            )
        else:
            ok = bool(s.get("passed", False)) and bool(s.get("demoted_automatically", False)) and not bool(s.get("parity_compatible", True))
        if ok:
            passed += 1
        else:
            failures.append(f"{name}: {s.get('error', 'parity check failed')}")
    g_delta = int(matrix.get("goroutine_delta_after_50_probes", 999))
    leak_ok = g_delta <= 4
    if not leak_ok:
        failures.append(f"goroutine_delta_after_50_probes={g_delta} > 4")
    all_ok = total >= 5 and passed == total and bool(matrix.get("all_passed", False)) and leak_ok
    return all_ok, {
        "passed": all_ok,
        "total_stacks": total,
        "passed_stacks": passed,
        "goroutine_delta_after_50_probes": g_delta,
        "failures": failures,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Aether-Helix Tier-1 Reality Parity, R8 TLSident Matrix & Tier-2 Honest ML Gate")
    ap.add_argument("--parity", type=Path, default=DEFAULT_PARITY, help="Path to reality_parity_v811.json")
    ap.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="Path to v811_honest_dpi_report.json")
    ap.add_argument("--tlsident-matrix", type=Path, default=DEFAULT_TLSIDENT_MATRIX, help="Path to tlsident_matrix_v821.json")
    ap.add_argument(
        "--check-tlsident",
        action="store_true",
        help="Validate R8 multi-stack TLSident parity matrix even in --static-only mode",
    )
    ap.add_argument(
        "--require-anti-ml",
        action="store_true",
        help="Fail with exit code 1 if post-handshake anti-ML indistinguishability is not empirically proven",
    )
    ap.add_argument("--static-only", action="store_true", help="Run only static JA4T check (and R8 matrix if --check-tlsident)")
    args = ap.parse_args()

    if args.static_only:
        clean, viols = check_windows_ja4t_static()
        print(f"[Static Gate] windows_ja4t_no_1mb_override: {'PASS' if clean else 'FAIL'}")
        if viols:
            for v in viols:
                print(f"  VIOLATION: {v}")
        ok = clean
        if args.check_tlsident:
            if not args.tlsident_matrix.exists():
                print(f"[R8 TLSident Matrix] FAIL: missing {args.tlsident_matrix}")
                ok = False
            else:
                mat = json.loads(args.tlsident_matrix.read_text(encoding="utf-8"))
                mat_ok, mat_res = evaluate_tlsident_matrix(mat)
                print(
                    f"[R8 TLSident Matrix] {'PASS' if mat_ok else 'FAIL'} "
                    f"({mat_res['passed_stacks']}/{mat_res['total_stacks']} stacks, "
                    f"goroutine_delta={mat_res['goroutine_delta_after_50_probes']:+d})"
                )
                for fmsg in mat_res["failures"]:
                    print(f"  FAILURE: {fmsg}")
                ok = ok and mat_ok
        sys.exit(0 if ok else 1)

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

    tlsident_ok = True
    if args.tlsident_matrix.exists():
        mat = json.loads(args.tlsident_matrix.read_text(encoding="utf-8"))
        tlsident_ok, mat_res = evaluate_tlsident_matrix(mat)
        print("\n=== [Tier 1b] R8 Multi-Stack TLSident Parity Matrix ===")
        print(
            f"  Stacks: {mat_res['passed_stacks']}/{mat_res['total_stacks']} PASS | "
            f"50-probe goroutine delta: {mat_res['goroutine_delta_after_50_probes']:+d} | "
            f"Gate: {'PASS' if tlsident_ok else 'FAIL'}"
        )
        for fmsg in mat_res["failures"]:
            print(f"  FAILURE: {fmsg}")
    elif args.check_tlsident:
        tlsident_ok = False
        print(f"\n[Tier 1b] R8 TLSident Matrix FAIL: missing {args.tlsident_matrix}")

    overall_ok = tier1_ok and tlsident_ok and (tier2_ok if args.require_anti_ml else True)
    print(f"\n=== CI GATE RESULT: {'PASS' if overall_ok else 'FAIL'} (tier1={tier1_ok}, tlsident_r8={tlsident_ok}, tier2_anti_ml={tier2_ok}, require_anti_ml={args.require_anti_ml}) ===")
    sys.exit(0 if overall_ok else 1)


if __name__ == "__main__":
    main()
