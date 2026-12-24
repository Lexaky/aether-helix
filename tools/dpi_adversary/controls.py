"""
Mandatory Negative Controls & Honest Statistics Gate (IMPROVEMENT_PLAN_V2 §A1, §A2).

Prevents false ML verdicts caused by collection-origin confounding, pipeline bugs, or
underpowered low-FPR thresholds:
  1. A/A control: random 50/50 split of a single class (must stay within 0.5 +/- 0.1).
  2. Shuffled-label control: randomly permuted labels (must stay within 0.5 +/- 0.1).
  3. B/B control: every pair of distinct benign sources (AUC > 0.65 => `confounded`,
     verdict on Helix suppressed!).
  4. Honest TPR@FPR: returns `"insufficient_negatives"` whenever n_neg < ceil(3 / target_fpr)
     (300 for 1% FPR, 3000 for 0.1% FPR — Rule of Three 95% upper confidence bound).
  5. Base-rate-adjusted precision at realistic tunnel prevalences (1%, 0.1%, 0.01%).
  6. Reproducibility metadata (git commit, library versions, input SHA-256, seed, shipped config).
"""

import argparse
import hashlib
import itertools
import json
import math
import platform
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import scipy
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedKFold

try:
    import torch
except ImportError:  # pragma: no cover
    torch = None

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from analyze_dpi import extract_feature_vector, get_post_hs_app_records  # noqa: E402

DEFAULT_SEED = 2026
AA_TOLERANCE = 0.10
BB_CONFOUND_THRESHOLD = 0.65


def min_negatives_for_fpr(target_fpr: float) -> int:
    """Rule of Three: for 0 observed FPs, 95% upper bound <= target_fpr requires >= 3/target_fpr negatives."""
    if target_fpr <= 0:
        return 10**9
    return int(math.ceil(3.0 / target_fpr))


def honest_tpr_at_fpr(y_true, scores, target_fpr: float):
    """Return TPR (%) at FPR <= target_fpr, or 'insufficient_negatives' when n_neg < ceil(3/target_fpr)."""
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    n_neg = int(np.sum(y_true == 0))
    need = min_negatives_for_fpr(target_fpr)
    if n_neg < need:
        return "insufficient_negatives"
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, scores)
    valid = tpr[fpr <= target_fpr]
    val = float(valid[-1]) if len(valid) > 0 else 0.0
    return round(val * 100.0, 2)


def base_rate_adjusted_precision(y_true, scores, prevalences=(0.01, 0.001, 0.0001), target_fpr=0.01):
    """Compute Bayes-adjusted precision P(tunnel | alert) at realistic tunnel prevalence pi."""
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    n_neg = int(np.sum(y_true == 0))
    need = min_negatives_for_fpr(target_fpr)
    if n_neg < need or len(np.unique(y_true)) < 2:
        return {
            f"pi_{pi:g}": "insufficient_negatives" for pi in prevalences
        }
    fpr, tpr, _ = roc_curve(y_true, scores)
    valid_idx = np.where(fpr <= target_fpr)[0]
    if len(valid_idx) == 0:
        return {f"pi_{pi:g}": 0.0 for pi in prevalences}
    idx = valid_idx[-1]
    eff_tpr = float(tpr[idx])
    # Use conservative Rule-of-Three floor 1/(n_neg+1) when observed empirical FPR is 0
    eff_fpr = max(float(fpr[idx]), 1.0 / (n_neg + 1))
    out = {}
    for pi in prevalences:
        num = pi * eff_tpr
        den = num + (1.0 - pi) * eff_fpr
        out[f"pi_{pi:g}"] = round(100.0 * num / den, 2) if den > 0 else 0.0
    return out


def _cv_rf_auc(X: np.ndarray, y: np.ndarray, seed: int = DEFAULT_SEED, n_splits: int = 5) -> float:
    n_pos = int(np.sum(y == 1))
    n_neg = int(np.sum(y == 0))
    splits = min(n_splits, n_pos, n_neg)
    if splits < 2:
        return 0.5
    skf = StratifiedKFold(n_splits=splits, shuffle=True, random_state=seed)
    fold_aucs = []
    for tr, te in skf.split(X, y):
        if len(np.unique(y[te])) < 2:
            continue
        clf = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=seed,
            n_jobs=1,
        )
        clf.fit(X[tr], y[tr])
        probs = clf.predict_proba(X[te])[:, 1]
        fold_aucs.append(float(roc_auc_score(y[te], probs)))
    return round(float(np.mean(fold_aucs)), 4) if fold_aucs else 0.5


def _featurize(flows, regime: str = "A") -> np.ndarray:
    return np.vstack([extract_feature_vector(f, regime=regime) for f in flows])


def run_aa_control(flows, regime: str = "A", seed: int = DEFAULT_SEED) -> dict:
    """Split a single class into two random halves and check that RF 5-fold CV AUC stays within 0.5 +/- 0.1."""
    n = len(flows)
    if n < 20:
        return {"status": "insufficient_data", "n": n, "roc_auc": None, "passed": True}
    X = _featurize(flows, regime=regime)
    rng = np.random.default_rng(seed)
    perm = rng.permutation(n)
    half = n // 2
    y = np.zeros(n, dtype=int)
    y[perm[:half]] = 1
    auc = _cv_rf_auc(X, y, seed=seed)
    passed = abs(auc - 0.5) <= AA_TOLERANCE
    return {
        "status": "pass" if passed else "invalid_pipeline",
        "n_half_a": half,
        "n_half_b": n - half,
        "roc_auc": auc,
        "passed": passed,
    }


def run_shuffled_label_control(pos_flows, neg_flows, regime: str = "A", seed: int = DEFAULT_SEED) -> dict:
    """Permute labels randomly across pos+neg flows; AUC outside 0.5 +/- 0.1 flags pipeline leakage."""
    if len(pos_flows) < 10 or len(neg_flows) < 10:
        return {
            "status": "insufficient_data",
            "n_pos": len(pos_flows),
            "n_neg": len(neg_flows),
            "roc_auc": None,
            "passed": True,
        }
    X = _featurize(list(pos_flows) + list(neg_flows), regime=regime)
    y = np.array([1] * len(pos_flows) + [0] * len(neg_flows), dtype=int)
    rng = np.random.default_rng(seed + 17)
    y_shuf = rng.permutation(y)
    auc = _cv_rf_auc(X, y_shuf, seed=seed)
    passed = abs(auc - 0.5) <= AA_TOLERANCE
    return {
        "status": "pass" if passed else "invalid_pipeline",
        "n_pos": len(pos_flows),
        "n_neg": len(neg_flows),
        "roc_auc": auc,
        "passed": passed,
    }


def run_bb_benign_controls(benign_by_source: dict, regime: str = "A", seed: int = DEFAULT_SEED) -> dict:
    """Evaluate every pair of distinct benign sources. AUC > 0.65 flags collection-origin confounding."""
    pairs = {}
    confounded_pairs = []
    sources = sorted(k for k, v in benign_by_source.items() if len(v) >= 10)
    for s1, s2 in itertools.combinations(sources, 2):
        f1, f2 = benign_by_source[s1], benign_by_source[s2]
        X = _featurize(list(f1) + list(f2), regime=regime)
        y = np.array([1] * len(f1) + [0] * len(f2), dtype=int)
        auc = _cv_rf_auc(X, y, seed=seed)
        is_conf = auc > BB_CONFOUND_THRESHOLD
        key = f"{s1}__vs__{s2}"
        pairs[key] = {
            "n_a": len(f1),
            "n_b": len(f2),
            "roc_auc": auc,
            "confounded": is_conf,
        }
        if is_conf:
            confounded_pairs.append(key)
    return {
        "pairs_tested": len(pairs),
        "threshold": BB_CONFOUND_THRESHOLD,
        "confounded": len(confounded_pairs) > 0,
        "confounded_pairs": confounded_pairs,
        "pairs": pairs,
    }


def run_negative_controls_suite(
    pos_flows,
    benign_by_source: dict,
    regime: str = "A",
    seed: int = DEFAULT_SEED,
) -> dict:
    """Execute A/A, shuffled-label, and B/B negative controls and emit a mandatory gate status."""
    aa = {}
    invalid_reasons = []
    if len(pos_flows) >= 20:
        res_pos = run_aa_control(pos_flows, regime=regime, seed=seed)
        aa["positive_class"] = res_pos
        if not res_pos["passed"]:
            invalid_reasons.append(f"A/A positive_class AUC={res_pos['roc_auc']}")
    all_benign = []
    for src, flist in sorted(benign_by_source.items()):
        all_benign.extend(flist)
        if len(flist) >= 20:
            res_b = run_aa_control(flist, regime=regime, seed=seed)
            aa[src] = res_b
            if not res_b["passed"]:
                invalid_reasons.append(f"A/A {src} AUC={res_b['roc_auc']}")

    shuf = run_shuffled_label_control(pos_flows, all_benign, regime=regime, seed=seed)
    if not shuf["passed"]:
        invalid_reasons.append(f"shuffled_labels AUC={shuf['roc_auc']}")

    bb = run_bb_benign_controls(benign_by_source, regime=regime, seed=seed)

    if invalid_reasons:
        gate_status = "invalid_pipeline"
    elif bb["confounded"]:
        gate_status = "confounded"
    else:
        gate_status = "valid"

    return {
        "gate_status": gate_status,
        "verdict_allowed": gate_status == "valid",
        "invalid_reasons": invalid_reasons,
        "aa_controls": aa,
        "shuffled_labels": shuf,
        "bb_benign_controls": bb,
    }


def _git_head_short() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(SCRIPT_DIR.parent.parent),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out
    except Exception:
        return "unknown"


def _sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def reproducibility_metadata(input_paths, shipped_config: dict, seed: int = DEFAULT_SEED) -> dict:
    hashes = {}
    for p in input_paths:
        pp = Path(p)
        if pp.is_file():
            hashes[str(pp)] = _sha256_path(pp)
    return {
        "git_commit": _git_head_short(),
        "seed": seed,
        "python_version": platform.python_version(),
        "libraries": {
            "numpy": np.__version__,
            "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__,
            "torch": torch.__version__ if torch is not None else None,
        },
        "shipped_config": shipped_config,
        "input_sha256": hashes,
    }


def _load_traces_for_cli(paths):
    traces = []
    seen = set()
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            continue
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
        for fp in files:
            if not (fp.name.startswith("traces_") or fp.name == "wire_traces.jsonl"):
                continue
            if not (fp.name.endswith(".jsonl") or fp.name.endswith(".rot")):
                continue
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    fid = obj.get("flow_id")
                    if fid:
                        if fid in seen:
                            continue
                        seen.add(fid)
                    if len(get_post_hs_app_records(obj)) >= 4:
                        traces.append(obj)
    return traces


def main():
    ap = argparse.ArgumentParser(description="Run A1/A2 Negative Controls Gate on telemetry or lab JSONL traces")
    ap.add_argument("--inputs", nargs="+", required=True, help="Directories or JSONL files")
    ap.add_argument("--regime", choices=("A", "B"), default="A")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--out", default="", help="Optional JSON output path")
    args = ap.parse_args()

    traces = _load_traces_for_cli(args.inputs)
    pos = [f for f in traces if f.get("meta", {}).get("label", "").startswith("helix")]
    benign_by_src = defaultdict(list)
    for f in traces:
        lbl = f.get("meta", {}).get("label", "")
        if lbl.startswith("benign"):
            benign_by_src[lbl].append(f)

    suite = run_negative_controls_suite(pos, benign_by_src, regime=args.regime, seed=args.seed)
    suite["counts"] = {"helix": len(pos), **{k: len(v) for k, v in sorted(benign_by_src.items())}}
    if args.out:
        Path(args.out).write_text(json.dumps(suite, indent=2), encoding="utf-8")
    print(json.dumps(suite, indent=2))


if __name__ == "__main__":
    main()
