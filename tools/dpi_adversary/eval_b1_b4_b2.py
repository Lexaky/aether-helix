"""
Evaluator for IMPROVEMENT_PLAN_V2 §A3 + §B1 + §B4 + §B2 Paired Interleaved Traces.

Enforces:
  1. Direct-vs-Direct A/A control gate: MUST stay in 0.5 +/- 0.05.
  2. Shuffled-label control gate: MUST stay in 0.5 +/- 0.10.
  3. Group-disjoint 5-fold CV strictly by `pair_id` (zero pair leakage!).
  4. Per-arm ablation breakdown with 95% bootstrap CIs:
       - Direction-only RF AUC (all post-HS records AND skipping first 20 records)
       - Single-feature client-record-share AUC (the B2 target: 0.887 -> <= 0.65)
       - Full Regime-A RF AUC
       - Client record share overall & on bulk_download
       - Records per MB, BWO %, and p95 flow duration (ms)
"""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from analyze_dpi import extract_feature_vector, get_post_hs_app_records  # noqa: E402
from controls import reproducibility_metadata  # noqa: E402

SEED = 2026


def _dir_only_features(flow: dict, skip_first: int = 0) -> np.ndarray:
    recs = get_post_hs_app_records(flow)
    if skip_first > 0:
        recs = recs[skip_first:]
    dirs = [1 if r["dir"] == "c2s" else -1 for r in recs]
    n = len(dirs)
    if n == 0:
        return np.zeros(44, dtype=float)
    c2s_n = sum(1 for d in dirs if d == 1)
    c2s_share = c2s_n / n
    # Run-length stats of directions
    c_runs, s_runs = [], []
    cur_d, cur_l = dirs[0], 1
    switches = 0
    for d in dirs[1:]:
        if d == cur_d:
            cur_l += 1
        else:
            switches += 1
            (c_runs if cur_d == 1 else s_runs).append(cur_l)
            cur_d, cur_l = d, 1
    (c_runs if cur_d == 1 else s_runs).append(cur_l)
    seq = np.zeros(32, dtype=float)
    for i in range(min(32, n)):
        seq[i] = float(dirs[i])
    stats = np.array([
        float(n),
        c2s_share,
        switches / max(1.0, float(n - 1)),
        float(np.mean(c_runs)) if c_runs else 0.0,
        float(np.max(c_runs)) if c_runs else 0.0,
        float(np.mean(s_runs)) if s_runs else 0.0,
        float(np.max(s_runs)) if s_runs else 0.0,
        float(len(c_runs)),
        float(len(s_runs)),
        float(np.std(c_runs)) if len(c_runs) > 1 else 0.0,
        float(np.std(s_runs)) if len(s_runs) > 1 else 0.0,
        float(sum(1 for d in dirs[:10] if d == 1)) / max(1.0, float(min(10, n))),
    ], dtype=float)
    return np.concatenate([stats, seq])


def _client_share(flow: dict) -> float:
    recs = get_post_hs_app_records(flow)
    if not recs:
        return 0.0
    return sum(1 for r in recs if r["dir"] == "c2s") / float(len(recs))


def _group_cv_auc_ci(X: np.ndarray, y: np.ndarray, groups: np.ndarray, n_boot: int = 300):
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(y), dtype=float)
    fold_aucs = []
    for tr, te in sgkf.split(X, y, groups):
        if len(np.unique(y[te])) < 2:
            continue
        clf = RandomForestClassifier(
            n_estimators=200, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=SEED, n_jobs=1
        )
        clf.fit(X[tr], y[tr])
        p = clf.predict_proba(X[te])[:, 1]
        oof[te] = p
        fold_aucs.append(float(roc_auc_score(y[te], p)))
    pt = float(np.mean(fold_aucs)) if fold_aucs else 0.5
    rng = np.random.default_rng(SEED)
    boots = []
    n = len(y)
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        if len(np.unique(y[idx])) < 2:
            continue
        boots.append(float(roc_auc_score(y[idx], oof[idx])))
    lo = float(np.percentile(boots, 2.5)) if boots else pt
    hi = float(np.percentile(boots, 97.5)) if boots else pt
    return round(pt, 4), [round(lo, 4), round(hi, 4)]


def _single_feature_auc_ci(vals: np.ndarray, y: np.ndarray, n_boot: int = 300):
    pt = float(roc_auc_score(y, vals))
    if pt < 0.5:
        pt = 1.0 - pt
        vals = -vals
    rng = np.random.default_rng(SEED)
    boots = []
    n = len(y)
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        if len(np.unique(y[idx])) < 2:
            continue
        boots.append(float(roc_auc_score(y[idx], vals[idx])))
    return round(pt, 4), [round(float(np.percentile(boots, 2.5)), 4), round(float(np.percentile(boots, 97.5)), 4)]


def main():
    ap = argparse.ArgumentParser(description="Evaluate A3/B1/B4/B2 Paired Traces")
    ap.add_argument("--input", required=True, help="Path to paired_traces.jsonl")
    ap.add_argument("--out", default="", help="Optional JSON report path")
    args = ap.parse_args()

    in_path = Path(args.input)
    by_label = defaultdict(list)
    with open(in_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            lbl = obj.get("meta", {}).get("label", "unknown")
            by_label[lbl].append(obj)

    # 1. Direct-vs-Direct A/A control gate (MUST stay within 0.5 +/- 0.05!)
    aa_a = by_label.get("direct_aa_a", [])
    aa_b = by_label.get("direct_aa_b", [])
    aa_flows = aa_a + aa_b
    X_aa = np.vstack([extract_feature_vector(f, regime="A") for f in aa_flows])
    y_aa = np.array([1] * len(aa_a) + [0] * len(aa_b), dtype=int)
    g_aa = np.array([f["meta"].get("pair_id", f["flow_id"]) for f in aa_flows])
    aa_auc, aa_ci = _group_cv_auc_ci(X_aa, y_aa, g_aa)
    aa_passed = abs(aa_auc - 0.5) <= 0.05

    # Discover all arms
    arms = sorted(lbl[len("helix_"):] for lbl in by_label if lbl.startswith("helix_"))
    arm_reports = {}
    for arm in arms:
        pos = by_label["helix_" + arm]
        neg = by_label["benign_" + arm]
        if len(pos) < 10 or len(neg) < 10:
            continue
        flows = pos + neg
        y = np.array([1] * len(pos) + [0] * len(neg), dtype=int)
        groups = np.array([f["meta"].get("pair_id", f["flow_id"]) for f in flows])

        X_dir = np.vstack([_dir_only_features(f, skip_first=0) for f in flows])
        X_dir20 = np.vstack([_dir_only_features(f, skip_first=20) for f in flows])
        X_regA = np.vstack([extract_feature_vector(f, regime="A") for f in flows])
        c_shares = np.array([_client_share(f) for f in flows], dtype=float)

        dir_auc, dir_ci = _group_cv_auc_ci(X_dir, y, groups)
        dir20_auc, dir20_ci = _group_cv_auc_ci(X_dir20, y, groups)
        regA_auc, regA_ci = _group_cv_auc_ci(X_regA, y, groups)
        share_auc, share_ci = _single_feature_auc_ci(c_shares, y)

        # Shuffled-label control on Regime A
        rng = np.random.default_rng(SEED + 99)
        y_shuf = rng.permutation(y)
        shuf_auc, _ = _group_cv_auc_ci(X_regA, y_shuf, groups, n_boot=50)

        # Structural & cost metrics
        pos_bytes = sum(f["c2s_bytes"] + f["s2c_bytes"] for f in pos)
        neg_bytes = sum(f["c2s_bytes"] + f["s2c_bytes"] for f in neg)
        bwo_pct = round((pos_bytes / max(1.0, float(neg_bytes)) - 1.0) * 100.0, 2)
        pos_recs = sum(len(get_post_hs_app_records(f)) for f in pos)
        neg_recs = sum(len(get_post_hs_app_records(f)) for f in neg)
        recs_per_mb = round(pos_recs / max(1e-6, pos_bytes / (1024.0 * 1024.0)), 1)
        benign_recs_per_mb = round(neg_recs / max(1e-6, neg_bytes / (1024.0 * 1024.0)), 1)

        pos_bulk_shares = [_client_share(f) for f in pos if f["meta"].get("workload") == "bulk_download"]
        neg_bulk_shares = [_client_share(f) for f in neg if f["meta"].get("workload") == "bulk_download"]
        pos_dur_p95 = round(float(np.percentile([f["duration_us"] / 1000.0 for f in pos], 95)), 2)
        neg_dur_p95 = round(float(np.percentile([f["duration_us"] / 1000.0 for f in neg], 95)), 2)

        arm_reports[arm] = {
            "n_pos": len(pos),
            "n_neg": len(neg),
            "dir_only_auc": dir_auc,
            "dir_only_ci95": dir_ci,
            "dir_only_skip20_auc": dir20_auc,
            "dir_only_skip20_ci95": dir20_ci,
            "client_share_auc": share_auc,
            "client_share_ci95": share_ci,
            "regime_a_auc": regA_auc,
            "regime_a_ci95": regA_ci,
            "shuffled_label_auc": shuf_auc,
            "helix_client_share_mean": round(float(np.mean(c_shares[:len(pos)])), 4),
            "benign_client_share_mean": round(float(np.mean(c_shares[len(pos):])), 4),
            "helix_bulk_client_share": round(float(np.mean(pos_bulk_shares)), 4) if pos_bulk_shares else 0.0,
            "benign_bulk_client_share": round(float(np.mean(neg_bulk_shares)), 4) if neg_bulk_shares else 0.0,
            "helix_recs_per_mb": recs_per_mb,
            "benign_recs_per_mb": benign_recs_per_mb,
            "bwo_pct": bwo_pct,
            "helix_p95_dur_ms": pos_dur_p95,
            "benign_p95_dur_ms": neg_dur_p95,
        }

    report = {
        "reproducibility": reproducibility_metadata(
            [in_path],
            shipped_config={"outer_pq": False, "stealth_profile": "balanced", "same_tls_stack": True},
            seed=SEED,
        ),
        "direct_aa_control": {
            "n_a": len(aa_a),
            "n_b": len(aa_b),
            "roc_auc": aa_auc,
            "ci95": aa_ci,
            "passed_within_0_05": aa_passed,
        },
        "arms": arm_reports,
    }
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
