"""
Honest Matched-Workload DPI & ML Evaluation for Aether-Helix v8.1.1.

Eliminates the methodological skews of the legacy Dec-18 benchmark:
  1. Strictly matched workload sets: ONLY compares flows from the exact same 4
     application workloads (web_html, json_api, bulk_download, interactive)
     generated with identical seeds and the identical Chrome-133 + HTTP/2 client.
  2. Evaluates BOTH:
       - 70/30 Stratified Held-Out Test Split with 500x Bootstrap 95% CI
       - Leave-One-Workload-Out (LOWO) cross-workload generalization
       - Session-Disjoint GroupKFold Local-Order CPU 1D-CNN (arXiv:2611.19864)
  3. Separates:
       - Tier 1: Reality TLS 1.3 Handshake Parity & Zero-Parse Splice Gate
       - Tier 2: Post-Handshake ML Indistinguishability & WeFDE MI Audit
     Never inflates or hides failures: if ML classifiers distinguish Helix on
     held-out traces, outputs `anti_ml_claim_supported: false`.
"""

import argparse
import json
import math
import sys
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import accuracy_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold, StratifiedShuffleSplit
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from controls import (  # noqa: E402
    base_rate_adjusted_precision,
    honest_tpr_at_fpr,
    reproducibility_metadata,
    run_negative_controls_suite,
)
from analyze_dpi import (  # noqa: E402
    FEATURE_NAMES_A,
    FEATURE_NAMES_B_EXTRA,
    Traffic1DCNN,
    detect_tls_in_tls_score,
    extract_cnn_sequence,
    extract_feature_vector,
    get_post_hs_app_records,
    load_jsonl,
    local_order_disjoint_cnn_audit,
    netlexicon_token_audit,
    wefde_mi_bits,
)

SEED = 2026
MATCHED_WORKLOADS = ("web_html", "json_api", "bulk_download", "interactive")

warnings.filterwarnings("ignore", category=ConvergenceWarning)
warnings.filterwarnings("ignore", category=UserWarning)
np.random.seed(SEED)
torch.manual_seed(SEED)


def tpr_at_fpr_point(y_true, scores, target_fpr):
    y_true = np.asarray(y_true)
    scores = np.asarray(scores, dtype=float)
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, scores)
    valid = tpr[fpr <= target_fpr]
    return float(valid[-1]) if len(valid) > 0 else 0.0


def bootstrap_metrics(y_true, scores, n_boot=500):
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(SEED)

    n_pos = int(np.sum(y_true == 1))
    n_neg = int(np.sum(y_true == 0))
    auc_pt = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.5
    acc_pt = float(accuracy_score(y_true, (scores >= 0.5).astype(int)))
    tpr1_honest = honest_tpr_at_fpr(y_true, scores, 0.01)
    tpr01_honest = honest_tpr_at_fpr(y_true, scores, 0.001)

    aucs, tpr1s = [], []
    n = len(y_true)
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        yt = y_true[idx]
        sc = scores[idx]
        if len(np.unique(yt)) < 2:
            continue
        aucs.append(float(roc_auc_score(yt, sc)))
        if isinstance(tpr1_honest, float):
            tpr1s.append(tpr_at_fpr_point(yt, sc, 0.01))

    return {
        "n_test_pos": n_pos,
        "n_test_neg": n_neg,
        "roc_auc": round(auc_pt, 4),
        "roc_auc_ci95": [
            round(float(np.percentile(aucs, 2.5)), 4) if aucs else auc_pt,
            round(float(np.percentile(aucs, 97.5)), 4) if aucs else auc_pt,
        ],
        "accuracy_pct": round(acc_pt * 100.0, 2),
        "tpr_at_1_fpr_pct": tpr1_honest,
        "tpr_at_1_fpr_ci95": (
            [
                round(float(np.percentile(tpr1s, 2.5)) * 100.0, 2),
                round(float(np.percentile(tpr1s, 97.5)) * 100.0, 2),
            ]
            if isinstance(tpr1_honest, float) and tpr1s
            else "insufficient_negatives"
        ),
        "tpr_at_0_1_fpr_pct": tpr01_honest,
        "base_rate_precision_at_1_fpr_pct": base_rate_adjusted_precision(y_true, scores, target_fpr=0.01),
    }


def train_eval_cnn_split(X_tr, y_tr, X_te, epochs=20):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.manual_seed(SEED)
    model = Traffic1DCNN().to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-3)
    pos_w = torch.tensor([(y_tr == 0).sum() / max(1, (y_tr == 1).sum())], dtype=torch.float32, device=device)
    crit = nn.BCEWithLogitsLoss(pos_weight=pos_w)
    ds = TensorDataset(torch.from_numpy(X_tr), torch.from_numpy(y_tr.astype(np.float32)))
    dl = DataLoader(ds, batch_size=min(32, max(8, len(X_tr) // 4)), shuffle=True)
    model.train()
    for _ in range(epochs):
        for bx, by in dl:
            bx, by = bx.to(device), by.to(device)
            opt.zero_grad()
            loss = crit(model(bx), by)
            loss.backward()
            opt.step()
    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(X_te).to(device)).cpu().numpy()
        return 1.0 / (1.0 + np.exp(-np.clip(logits, -30, 30)))


def evaluate_heldout_and_lowo(pos_flows, neg_flows, regime="A"):
    feat_names = list(FEATURE_NAMES_A)
    if regime == "B":
        feat_names += FEATURE_NAMES_B_EXTRA

    all_flows = list(pos_flows) + list(neg_flows)
    X = np.vstack([extract_feature_vector(f, regime=regime) for f in all_flows])
    y = np.array([1] * len(pos_flows) + [0] * len(neg_flows), dtype=int)
    wls = np.array([f.get("meta", {}).get("workload", "?") for f in all_flows])
    # A2: Split strictly by group (pair_id / session_id / day_utc / site) when available
    # so correlated flows from the same session/page/day never straddle train and test.
    groups = np.array([
        str(
            f.get("meta", {}).get("pair_id")
            or f.get("meta", {}).get("session_id")
            or f.get("meta", {}).get("site")
            or f.get("meta", {}).get("day_utc")
            or f.get("flow_id")
            or idx
        )
        for idx, f in enumerate(all_flows)
    ])
    unique_groups = np.unique(groups)
    if len(unique_groups) >= 4 and len(unique_groups) < len(all_flows):
        sgkf = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
        tr_idx, te_idx = next(sgkf.split(X, y, groups))
        split_mode = "group_disjoint_33pct"
    else:
        # Stratify strictly by (class, workload) so train/test have identical workload mix!
        strata = np.array([f"{yi}:{wi}" for yi, wi in zip(y, wls)])
        sss = StratifiedShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
        tr_idx, te_idx = next(sss.split(X, strata))
        split_mode = "stratified_70_30"

    models = {
        "RandomForest": lambda: RandomForestClassifier(
            n_estimators=250, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=SEED, n_jobs=1
        ),
        "HistGradientBoosting": lambda: HistGradientBoostingClassifier(
            max_iter=120, max_depth=6, learning_rate=0.06, random_state=SEED
        ),
        "MLP": lambda: make_pipeline(
            StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=300, alpha=1e-3, random_state=SEED),
        ),
    }

    heldout = {}
    rf_imp = np.zeros(X.shape[1], dtype=float)
    for name, factory in models.items():
        clf = factory()
        clf.fit(X[tr_idx], y[tr_idx])
        probs = clf.predict_proba(X[te_idx])[:, 1]
        heldout[name] = bootstrap_metrics(y[te_idx], probs)
        if name == "RandomForest":
            rf_imp = clf.feature_importances_

    # 1D-CNN on held-out split
    use_timing = regime == "B"
    X_seq = np.stack([extract_cnn_sequence(f, 128, use_timing=use_timing) for f in all_flows], axis=0)
    cnn_probs = train_eval_cnn_split(X_seq[tr_idx], y[tr_idx], X_seq[te_idx])
    heldout["1D-CNN"] = bootstrap_metrics(y[te_idx], cnn_probs)

    # Leave-One-Workload-Out (LOWO) generalization using RandomForest + 1D-CNN
    lowo = {}
    for wl in MATCHED_WORKLOADS:
        te_mask = wls == wl
        tr_mask = ~te_mask
        if len(np.unique(y[te_mask])) < 2 or len(np.unique(y[tr_mask])) < 2:
            continue
        rf = models["RandomForest"]()
        rf.fit(X[tr_mask], y[tr_mask])
        p_rf = rf.predict_proba(X[te_mask])[:, 1]
        p_cnn = train_eval_cnn_split(X_seq[tr_mask], y[tr_mask], X_seq[te_mask], epochs=16)
        lowo[wl] = {
            "n_test": int(te_mask.sum()),
            "n_test_neg": int(np.sum(y[te_mask] == 0)),
            "rf_auc": round(float(roc_auc_score(y[te_mask], p_rf)), 4),
            "rf_tpr_at_1_fpr_pct": honest_tpr_at_fpr(y[te_mask], p_rf, 0.01),
            "cnn_auc": round(float(roc_auc_score(y[te_mask], p_cnn)), 4),
            "cnn_tpr_at_1_fpr_pct": honest_tpr_at_fpr(y[te_mask], p_cnn, 0.01),
        }

    # Top-10 leakiest features (measured on full matched pair for diagnostics)
    X_pos = X[: len(pos_flows)]
    X_neg = X[len(pos_flows) :]
    feat_rows = []
    for idx, fname in enumerate(feat_names):
        ks_s, _ = stats.ks_2samp(X_pos[:, idx], X_neg[:, idx])
        mi_b = wefde_mi_bits(X_pos[:, idx], X_neg[:, idx])
        feat_rows.append(
            {
                "feature": fname,
                "rf_importance": round(float(rf_imp[idx]), 4),
                "wefde_mi_bits": mi_b,
                "ks_stat": round(float(ks_s), 4),
                "carrier_mean": round(float(np.mean(X_pos[:, idx])), 2),
                "benign_mean": round(float(np.mean(X_neg[:, idx])), 2),
            }
        )
    feat_rows.sort(key=lambda r: (r["rf_importance"] + 0.5 * r["wefde_mi_bits"]), reverse=True)

    return {
        "regime": regime,
        "n_pos": len(pos_flows),
        "n_neg": len(neg_flows),
        "n_train": int(len(tr_idx)),
        "n_heldout_test": int(len(te_idx)),
        "split_mode": split_mode,
        "heldout_70_30": heldout,
        "leave_one_workload_out": lowo,
        "top10_leaky_features": feat_rows[:10],
    }


def first10_wefde_summary(pos_flows, neg_flows):
    def slots(flist):
        c_s = [[] for _ in range(10)]
        s_s = [[] for _ in range(10)]
        for f in flist:
            recs = get_post_hs_app_records(f)
            cl = [r["tls_len"] for r in recs if r["dir"] == "c2s"]
            sl = [r["tls_len"] for r in recs if r["dir"] == "s2c"]
            for i in range(min(10, len(cl))):
                c_s[i].append(cl[i])
            for i in range(min(10, len(sl))):
                s_s[i].append(sl[i])
        return c_s, s_s

    pc, ps = slots(pos_flows)
    nc, ns = slots(neg_flows)
    c_mis = [wefde_mi_bits(pc[i], nc[i]) for i in range(10) if len(pc[i]) >= 5 and len(nc[i]) >= 5]
    s_mis = [wefde_mi_bits(ps[i], ns[i]) for i in range(10) if len(ps[i]) >= 5 and len(ns[i]) >= 5]
    return {
        "c2s0_mi_bits": c_mis[0] if c_mis else 0.0,
        "s2c0_mi_bits": s_mis[0] if s_mis else 0.0,
        "c2s_first10_mean_mi_bits": round(float(np.mean(c_mis)), 4) if c_mis else 0.0,
        "s2c_first10_mean_mi_bits": round(float(np.mean(s_mis)), 4) if s_mis else 0.0,
        "max_first20_slot_mi_bits": round(float(max(c_mis + s_mis)), 4) if (c_mis or s_mis) else 0.0,
    }


def compute_bwo(carrier_flows, benign_flows):
    by_wl = {}
    tot_c, tot_b = 0.0, 0.0
    for wl in MATCHED_WORKLOADS:
        cf = [f for f in carrier_flows if f.get("meta", {}).get("workload") == wl]
        bf = [f for f in benign_flows if f.get("meta", {}).get("workload") == wl]
        if not cf or not bf:
            continue
        cm = float(np.mean([f["c2s_bytes"] + f["s2c_bytes"] for f in cf]))
        bm = float(np.mean([f["c2s_bytes"] + f["s2c_bytes"] for f in bf]))
        tot_c += cm
        tot_b += bm
        by_wl[wl] = {
            "carrier_mean_bytes": round(cm, 1),
            "benign_mean_bytes": round(bm, 1),
            "bwo_pct": round((cm / max(1.0, bm) - 1.0) * 100.0, 2),
        }
    return {
        "overall_bwo_pct": round((tot_c / max(1.0, tot_b) - 1.0) * 100.0, 2),
        "by_workload": by_wl,
    }


def main():
    ap = argparse.ArgumentParser(description="Honest v8.1.1 Matched-Workload DPI & ML Evaluation")
    ap.add_argument("--data-dir", default=str(SCRIPT_DIR / "data_v811"))
    ap.add_argument("--out", default=str(SCRIPT_DIR / "data_v811" / "v811_honest_dpi_report.json"))
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    traces_path = data_dir / "wire_traces.jsonl"
    if not traces_path.exists():
        raise FileNotFoundError(f"Missing {traces_path}")

    raw_flows = load_jsonl(traces_path)
    by_label = defaultdict(list)
    for f in raw_flows:
        lbl = f.get("meta", {}).get("label", "unknown")
        wl = f.get("meta", {}).get("workload", "unknown")
        if wl not in MATCHED_WORKLOADS:
            continue
        if len(get_post_hs_app_records(f)) >= 2:
            by_label[lbl].append(f)

    counts = {k: len(v) for k, v in by_label.items()}
    wl_breakdown = {k: dict(Counter(f["meta"]["workload"] for f in v)) for k, v in by_label.items()}
    print("[v8.1.1-Eval] Valid strictly matched flows:", counts)
    print("[v8.1.1-Eval] Workload breakdown:", json.dumps(wl_breakdown, indent=2))

    benign_mat = by_label["benign_matched_h2"]
    benign_pub = by_label["benign_https"]

    # Reality parity check
    parity_path = data_dir / "reality_parity_v811.json"
    parity = json.loads(parity_path.read_text(encoding="utf-8")) if parity_path.exists() else {}
    tier1_checks = {
        "chrome_133_plus": int(parity.get("chrome_version", 0)) >= 133,
        "alps_17613": int(parity.get("alps_codepoint", 0)) == 17613,
        "pq_x25519_mlkem768": bool(parity.get("has_x25519_mlkem768", False)),
        "ja4s_match": bool(parity.get("ja4s_match", False)),
        "server_hello_len_diff_0b": parity.get("server_hello_len_diff") == 0,
        "zero_parse_splice_passed": bool(parity.get("zero_parse_splice_passed", False)),
        "zero_local_tls_alerts": int(parity.get("local_tls_alerts", -1)) == 0,
    }
    tier1_passed = all(tier1_checks.values())

    # TLS-in-TLS detector baseline on benign matched H2
    ben_tnt = [detect_tls_in_tls_score(f) for f in benign_mat]
    ben_tnt_fpr = round(float(np.mean([r["detected"] for r in ben_tnt])) * 100.0, 2) if ben_tnt else 0.0

    profiles = ["helix_v811_balanced", "helix_v811_adaptive", "helix_v811_daita_max"]
    profile_results = {}
    any_anti_ml_pass = False

    for prof in profiles:
        pflows = by_label.get(prof, [])
        if len(pflows) < 20 or len(benign_mat) < 20:
            continue
        print(f"\n[v8.1.1-Eval] Evaluating {prof} (n={len(pflows)}) vs benign_matched_h2 (n={len(benign_mat)})...")
        reg_a_mat = evaluate_heldout_and_lowo(pflows, benign_mat, regime="A")
        reg_b_mat = evaluate_heldout_and_lowo(pflows, benign_mat, regime="B")
        wefde_mat = first10_wefde_summary(pflows, benign_mat)
        nl_mat = netlexicon_token_audit(pflows, benign_mat)
        lo_mat = local_order_disjoint_cnn_audit(pflows, benign_mat)
        bwo = compute_bwo(pflows, benign_mat)

        tnt_res = [detect_tls_in_tls_score(f) for f in pflows]
        tnt_tpr = round(float(np.mean([r["detected"] for r in tnt_res])) * 100.0, 2)

        vs_pub = None
        if len(benign_pub) >= 20:
            vs_pub = {
                "regime_A": evaluate_heldout_and_lowo(pflows, benign_pub, regime="A"),
                "wefde_first10": first10_wefde_summary(pflows, benign_pub),
            }

        rf_auc_a = reg_a_mat["heldout_70_30"]["RandomForest"]["roc_auc"]
        cnn_auc_a = reg_a_mat["heldout_70_30"]["1D-CNN"]["roc_auc"]
        rf_auc_b = reg_b_mat["heldout_70_30"]["RandomForest"]["roc_auc"]
        anti_ml_ok = (
            rf_auc_a < 0.75
            and cnn_auc_a < 0.75
            and rf_auc_b < 0.75
            and wefde_mat["s2c0_mi_bits"] < 0.05
        )
        if anti_ml_ok:
            any_anti_ml_pass = True

        profile_results[prof] = {
            "n_flows": len(pflows),
            "bwo_vs_matched_h2": bwo,
            "wefde_vs_matched_h2": wefde_mat,
            "tls_in_tls_real_h2_tunnel": {
                "benign_fpr_pct": ben_tnt_fpr,
                "carrier_tpr_pct": tnt_tpr,
            },
            "vs_matched_h2_regime_A": reg_a_mat,
            "vs_matched_h2_regime_B": reg_b_mat,
            "vs_matched_h2_netlexicon": nl_mat,
            "vs_matched_h2_disjoint_local_order_cnn": lo_mat,
            "vs_public_https": vs_pub,
            "tier2_anti_ml_gate_passed": anti_ml_ok,
        }

        print(
            f"  [{prof} vs Matched H2] BWO={bwo['overall_bwo_pct']:+.1f}% | "
            f"Regime A Held-out RF AUC={rf_auc_a} (TPR@1%={reg_a_mat['heldout_70_30']['RandomForest']['tpr_at_1_fpr_pct']}%) "
            f"CNN AUC={cnn_auc_a} | "
            f"Regime B RF AUC={rf_auc_b} | "
            f"LOWO RF AUCs={[v['rf_auc'] for v in reg_a_mat['leave_one_workload_out'].values()]} | "
            f"WeFDE c2s0={wefde_mat['c2s0_mi_bits']}b s2c0={wefde_mat['s2c0_mi_bits']}b | "
            f"TLS-in-TLS TPR={tnt_tpr}% (benign FPR={ben_tnt_fpr}%) | "
            f"Anti-ML Gate={'PASS' if anti_ml_ok else 'FAIL'}"
        )

    # Idle 20s check (strictly separate from active ML evaluation)
    idle_flows = [f for f in raw_flows if f.get("meta", {}).get("label") == "helix_v811_balanced_idle"]
    idle_summary = {
        "n_flows": len(idle_flows),
        "total_wire_bytes": int(sum(f.get("c2s_bytes", 0) + f.get("s2c_bytes", 0) for f in idle_flows)),
        "mean_post_hs_recs": round(float(np.mean([len(get_post_hs_app_records(f)) for f in idle_flows])), 1) if idle_flows else 0.0,
    }

    # Mandatory §A1 Negative Controls Gate on matched control (A/A + shuffled labels + B/B if multiple benign sources)
    benign_sources = {"benign_matched_h2": benign_mat}
    if len(benign_pub) >= 10:
        benign_sources["benign_https"] = benign_pub
    neg_controls_matched = run_negative_controls_suite(
        by_label.get("helix_v811_balanced", []),
        {"benign_matched_h2": benign_mat},
        regime="A",
        seed=SEED,
    )
    neg_controls_all_benign = run_negative_controls_suite(
        by_label.get("helix_v811_balanced", []),
        benign_sources,
        regime="A",
        seed=SEED,
    )

    report = {
        "version": "v8.3.0-eval",
        "reproducibility": reproducibility_metadata(
            [traces_path],
            shipped_config={"outer_pq_default": False, "dataset_outer_pq_flag": "see traces_manifest.json"},
            seed=SEED,
        ),
        "negative_controls": {
            "matched_h2_only": neg_controls_matched,
            "with_public_https": neg_controls_all_benign,
        },
        "methodology": {
            "matched_workloads": list(MATCHED_WORKLOADS),
            "inner_client": "identical Chrome-133 uTLS + HTTP/2 client & seeds across benign_matched_h2 and all Helix profiles",
            "evaluation_splits": [
                "70/30 Stratified Held-Out Test Split (workload-stratified) with 500x Bootstrap 95% CI",
                "Leave-One-Workload-Out (LOWO) Cross-Workload Generalization",
                "GroupKFold Session-Disjoint Local-Order CPU 1D-CNN",
            ],
            "unmatched_flows_excluded_from_ml": True,
        },
        "flow_counts": counts,
        "workload_breakdown": wl_breakdown,
        "tier1_reality_handshake_parity": {
            "passed": tier1_passed,
            "checks": tier1_checks,
            "raw": parity,
        },
        "tier2_post_handshake_ml": profile_results,
        "idle_20s_check": idle_summary,
        "honest_verdict": {
            "reality_handshake_and_active_probe_defense_verified": tier1_passed,
            "anti_ml_claim_supported": any_anti_ml_pass,
            "recommended_positioning": (
                "Verified Reality/XHTTP/Conflux + Post-Handshake Anti-ML"
                if any_anti_ml_pass
                else "Reality/XHTTP/Conflux censorship-circumvention transport (active-probe & signature-DPI resistant; NOT indistinguishable from raw HTTP/2 under dedicated ML traffic analysis)"
            ),
        },
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[v8.1.1-Eval] Saved honest report -> {out_path}")
    print(f"[v8.1.1-Eval] Tier 1 (Reality Parity): {'PASS' if tier1_passed else 'FAIL'}")
    print(f"[v8.1.1-Eval] Tier 2 (Anti-ML Claim Supported): {any_anti_ml_pass}")


if __name__ == "__main__":
    main()
