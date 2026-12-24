"""
Stage-3 R0 Multi-Host, Multi-Day, Multi-Network Open-World DPI & ML Field Analyzer.

Ingests daily rotated JSONL files emitted by Aether-Helix v8.2.2+ collectors across:
  - VPS      (/var/log/aether/telemetry)
  - PC       (<aether-pc-dir>/telemetry)
  - Android  (/sdcard/Android/data/com.aether.vpn/files/telemetry)

Produces a single reproducible JSON report covering:
  1. Dataset Integrity & Hygiene Audit (SHA-256 per file, 0 secret/PII leak check)
  2. Real-World DPI & Network Forensics (SNI survival/block rates, PQ-vs-classical fallback,
     torst/16KB stall histogram, Wi-Fi <-> LTE handovers, VPS active-probe classification,
     donor rotations, multi-day goroutine/heap stability)
  3. Strict Stage-3 ML Splits (no train/test day or session overlap):
       - Cross-Day Split: train on earliest day(s) -> test on later day(s)
       - Cross-Network Split: train on wifi -> test on cellular (and vice versa)
       - Open-World Precision/Recall & TPR at FPR <= 0.1% and 1% with 500x Bootstrap 95% CI
       - WeFDE First-10 MI, NetLexicon JS Divergence, Session-Disjoint Local-Order 1D-CNN,
         and Top-10 Shortcut / Leaky Feature Diagnostics
"""

import argparse
import hashlib
import json
import re
import sys
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import precision_recall_curve, roc_auc_score, roc_curve
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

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
    detect_tls_in_tls_score,
    extract_cnn_sequence,
    extract_feature_vector,
    get_post_hs_app_records,
    local_order_disjoint_cnn_audit,
    netlexicon_token_audit,
    wefde_mi_bits,
)
from eval_v811_matched import (  # noqa: E402
    SEED,
    bootstrap_metrics,
    first10_wefde_summary,
    tpr_at_fpr_point,
    train_eval_cnn_split,
)

warnings.filterwarnings("ignore", category=ConvergenceWarning)
warnings.filterwarnings("ignore", category=UserWarning)

SECRET_RE = re.compile(r"(?i)(psk=[0-9a-f]{16,}|aether://[A-Za-z0-9_-]{24,})")
MIN_FLOWS_PER_CLASS = 15


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_field_inputs(input_dirs):
    traces = []
    events = []
    manifest = []
    seen_flow_ids = set()
    secret_hits = 0

    for raw in input_dirs:
        p = Path(raw)
        if not p.exists():
            continue
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
        for fp in files:
            name = fp.name
            is_trace = name.startswith("traces_") and (name.endswith(".jsonl") or name.endswith(".rot"))
            is_event = name.startswith("dpi_events_") and (name.endswith(".jsonl") or name.endswith(".rot"))
            if not is_trace and not is_event:
                continue
            line_cnt = 0
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    if SECRET_RE.search(line):
                        secret_hits += 1
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    line_cnt += 1
                    if is_trace:
                        fid = obj.get("flow_id")
                        if fid and fid in seen_flow_ids:
                            continue
                        if fid:
                            seen_flow_ids.add(fid)
                        traces.append(obj)
                    else:
                        events.append(obj)
            manifest.append({
                "file": str(fp),
                "kind": "traces" if is_trace else "dpi_events",
                "bytes": fp.stat().st_size,
                "lines": line_cnt,
                "sha256": sha256_file(fp),
            })

    return traces, events, manifest, secret_hits


def summarize_dpi_forensics(traces, events):
    by_host = Counter()
    by_day = Counter()
    by_net = Counter()
    by_label = Counter()
    sni_stats = defaultdict(lambda: {"ok": 0, "err": 0, "err_classes": Counter(), "sh_rtt_ms": []})
    pq_stats = {"outer_pq_ok": 0, "outer_pq_err": 0, "classic_ok": 0, "classic_err": 0}
    vps_probes = Counter()
    vps_probe_peers = set()
    bytes_before_err_buckets = Counter()
    event_kinds = Counter()
    donor_rotations = []
    heap_by_host = defaultdict(list)
    goroutines_by_host = defaultdict(list)

    for tr in traces:
        meta = tr.get("meta", {})
        by_host[meta.get("host_role", "unknown")] += 1
        by_day[meta.get("day_utc", "unknown")] += 1
        by_net[meta.get("net_type", "unknown")] += 1
        lbl = meta.get("label", "unknown")
        by_label[lbl] += 1

        ci = tr.get("close_info") or {}
        err_cls = ci.get("err_class") or ""
        sni = meta.get("sni") or ""
        if lbl.startswith("helix") and sni:
            st = sni_stats[sni]
            if err_cls and err_cls not in ("eof", "closed_pipe"):
                st["err"] += 1
                st["err_classes"][err_cls] += 1
            else:
                st["ok"] += 1
            sh_rtt = (tr.get("handshake_timing") or {}).get("sh_rtt_us", 0)
            if sh_rtt > 0:
                st["sh_rtt_ms"].append(sh_rtt / 1000.0)

            is_pq = bool(meta.get("outer_pq"))
            if err_cls and err_cls not in ("eof", "closed_pipe"):
                pq_stats["outer_pq_err" if is_pq else "classic_err"] += 1
            else:
                pq_stats["outer_pq_ok" if is_pq else "classic_ok"] += 1

        if err_cls and err_cls not in ("eof", "closed_pipe"):
            bbe = int(ci.get("bytes_before_err") or (tr.get("c2s_bytes", 0) + tr.get("s2c_bytes", 0)))
            if bbe < 2048:
                bytes_before_err_buckets["<2KB(handshake)"] += 1
            elif bbe < 20480:
                bytes_before_err_buckets["2KB-20KB(16KB_TSPU_zone)"] += 1
            elif bbe < 131072:
                bytes_before_err_buckets["20KB-128KB"] += 1
            else:
                bytes_before_err_buckets[">=128KB(long_flow)"] += 1

        if lbl == "vps_probe_fallback":
            vps_probes[meta.get("auth_mode", "fallback")] += 1
            if meta.get("peer_hash"):
                vps_probe_peers.add(meta["peer_hash"])

    for ev in events:
        kind = ev.get("kind", "unknown")
        event_kinds[kind] += 1
        host = ev.get("host_role", "unknown")
        det = ev.get("detail") or {}
        if kind == "vps_donor_rotate":
            donor_rotations.append({"ts": ev.get("ts"), "sni": ev.get("sni"), "detail": det.get("detail")})
        elif kind in ("health_heartbeat", "vps_started", "client_started"):
            if isinstance(det.get("heap_mb"), (int, float)):
                heap_by_host[host].append(float(det["heap_mb"]))
            if isinstance(det.get("goroutines"), (int, float)):
                goroutines_by_host[host].append(int(det["goroutines"]))

    sni_report = {}
    for sni, st in sorted(sni_stats.items(), key=lambda kv: kv[1]["ok"] + kv[1]["err"], reverse=True):
        tot = st["ok"] + st["err"]
        sni_report[sni] = {
            "total": tot,
            "ok": st["ok"],
            "err": st["err"],
            "success_pct": round(100.0 * st["ok"] / max(1, tot), 2),
            "sh_rtt_p50_ms": round(float(np.median(st["sh_rtt_ms"])), 2) if st["sh_rtt_ms"] else None,
            "err_classes": dict(st["err_classes"]),
        }

    stability = {}
    for host in sorted(set(heap_by_host.keys()) | set(goroutines_by_host.keys())):
        hs = heap_by_host[host]
        gs = goroutines_by_host[host]
        stability[host] = {
            "samples": max(len(hs), len(gs)),
            "heap_mb_min": round(min(hs), 2) if hs else None,
            "heap_mb_max": round(max(hs), 2) if hs else None,
            "goroutines_min": min(gs) if gs else None,
            "goroutines_max": max(gs) if gs else None,
        }

    return {
        "counts_by_host": dict(by_host),
        "counts_by_day_utc": dict(sorted(by_day.items())),
        "counts_by_net_type": dict(by_net),
        "counts_by_label": dict(by_label),
        "event_kinds": dict(event_kinds),
        "sni_health": sni_report,
        "outer_pq_vs_classic": pq_stats,
        "bytes_before_err_histogram": dict(bytes_before_err_buckets),
        "vps_active_probes": {
            "by_reason": dict(vps_probes),
            "unique_salted_peers": len(vps_probe_peers),
        },
        "vps_donor_rotations": donor_rotations[:50],
        "host_memory_goroutine_stability": stability,
    }


def precision_at_fpr(y_true, scores, target_fpr):
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, thresholds = roc_curve(y_true, scores)
    valid_idx = np.where(fpr <= target_fpr)[0]
    if len(valid_idx) == 0:
        return 0.0
    thr = thresholds[valid_idx[-1]]
    preds = scores >= thr
    tp = int(np.sum((preds == 1) & (y_true == 1)))
    fp = int(np.sum((preds == 1) & (y_true == 0)))
    return round(100.0 * tp / max(1, tp + fp), 2)


def eval_explicit_split(train_pos, train_neg, test_pos, test_neg, regime="A", split_name=""):
    if (
        len(train_pos) < MIN_FLOWS_PER_CLASS
        or len(train_neg) < MIN_FLOWS_PER_CLASS
        or len(test_pos) < MIN_FLOWS_PER_CLASS
        or len(test_neg) < MIN_FLOWS_PER_CLASS
    ):
        return {
            "split": split_name,
            "regime": regime,
            "status": "insufficient_data",
            "counts": {
                "train_pos": len(train_pos),
                "train_neg": len(train_neg),
                "test_pos": len(test_pos),
                "test_neg": len(test_neg),
                "min_required_per_class": MIN_FLOWS_PER_CLASS,
            },
        }

    feat_names = list(FEATURE_NAMES_A) + (list(FEATURE_NAMES_B_EXTRA) if regime == "B" else [])
    tr_flows = list(train_pos) + list(train_neg)
    te_flows = list(test_pos) + list(test_neg)
    X_tr = np.vstack([extract_feature_vector(f, regime=regime) for f in tr_flows])
    y_tr = np.array([1] * len(train_pos) + [0] * len(train_neg), dtype=int)
    X_te = np.vstack([extract_feature_vector(f, regime=regime) for f in te_flows])
    y_te = np.array([1] * len(test_pos) + [0] * len(test_neg), dtype=int)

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

    out_models = {}
    rf_imp = np.zeros(X_tr.shape[1], dtype=float)
    for name, factory in models.items():
        clf = factory()
        clf.fit(X_tr, y_tr)
        probs = clf.predict_proba(X_te)[:, 1]
        m = bootstrap_metrics(y_te, probs)
        m["precision_at_1_fpr_pct"] = (
            precision_at_fpr(y_te, probs, 0.01) if isinstance(honest_tpr_at_fpr(y_te, probs, 0.01), float) else "insufficient_negatives"
        )
        m["precision_at_0_1_fpr_pct"] = (
            precision_at_fpr(y_te, probs, 0.001) if isinstance(honest_tpr_at_fpr(y_te, probs, 0.001), float) else "insufficient_negatives"
        )
        out_models[name] = m
        if name == "RandomForest":
            rf_imp = clf.feature_importances_

    use_timing = regime == "B"
    X_seq_tr = np.stack([extract_cnn_sequence(f, 128, use_timing=use_timing) for f in tr_flows], axis=0)
    X_seq_te = np.stack([extract_cnn_sequence(f, 128, use_timing=use_timing) for f in te_flows], axis=0)
    cnn_probs = train_eval_cnn_split(X_seq_tr, y_tr, X_seq_te, epochs=18)
    m_cnn = bootstrap_metrics(y_te, cnn_probs)
    m_cnn["precision_at_1_fpr_pct"] = (
        precision_at_fpr(y_te, cnn_probs, 0.01) if isinstance(honest_tpr_at_fpr(y_te, cnn_probs, 0.01), float) else "insufficient_negatives"
    )
    m_cnn["precision_at_0_1_fpr_pct"] = (
        precision_at_fpr(y_te, cnn_probs, 0.001) if isinstance(honest_tpr_at_fpr(y_te, cnn_probs, 0.001), float) else "insufficient_negatives"
    )
    out_models["1D-CNN"] = m_cnn

    # Shortcut / leaky feature ranking strictly on held-out test set
    X_pos = X_te[: len(test_pos)]
    X_neg = X_te[len(test_pos) :]
    feat_rows = []
    for idx, fname in enumerate(feat_names):
        ks_s, _ = stats.ks_2samp(X_pos[:, idx], X_neg[:, idx])
        mi_b = wefde_mi_bits(X_pos[:, idx], X_neg[:, idx])
        feat_rows.append({
            "feature": fname,
            "rf_importance": round(float(rf_imp[idx]), 4),
            "wefde_mi_bits": mi_b,
            "ks_stat": round(float(ks_s), 4),
            "helix_mean": round(float(np.mean(X_pos[:, idx])), 2),
            "benign_mean": round(float(np.mean(X_neg[:, idx])), 2),
        })
    feat_rows.sort(key=lambda r: (r["rf_importance"] + 0.5 * r["wefde_mi_bits"]), reverse=True)

    return {
        "split": split_name,
        "regime": regime,
        "status": "evaluated",
        "counts": {
            "train_pos": len(train_pos),
            "train_neg": len(train_neg),
            "test_pos": len(test_pos),
            "test_neg": len(test_neg),
        },
        "models": out_models,
        "top10_shortcut_features": feat_rows[:10],
    }


def evaluate_stage3_splits(traces):
    # Filter flows with >= 4 post-handshake 0x17 records so handshake-only drops don't pollute post-HS ML
    valid = [f for f in traces if len(get_post_hs_app_records(f)) >= 4]
    helix = [f for f in valid if f.get("meta", {}).get("label", "").startswith("helix")]
    helix_client = [f for f in valid if f.get("meta", {}).get("label") == "helix_client"]
    benign = [f for f in valid if f.get("meta", {}).get("label", "").startswith("benign")]

    days = sorted({f.get("meta", {}).get("day_utc", "") for f in valid if f.get("meta", {}).get("day_utc")})
    nets = sorted({f.get("meta", {}).get("net_type", "") for f in valid if f.get("meta", {}).get("net_type")})

    def qualifying_days_for(pos_list, neg_list):
        pos_by_day = Counter(f.get("meta", {}).get("day_utc", "") for f in pos_list)
        neg_by_day = Counter(f.get("meta", {}).get("day_utc", "") for f in neg_list)
        return [d for d in days if pos_by_day[d] >= MIN_FLOWS_PER_CLASS and neg_by_day[d] >= MIN_FLOWS_PER_CLASS]

    def run_cross_day(pos_list, neg_list, tag):
        qdays = qualifying_days_for(pos_list, neg_list)
        if len(qdays) < 2:
            return {"status": f"need_>=2_qualifying_days (observed={days}, qualifying={qdays})"}
        tr_days = set(qdays[:-1])
        te_day = qdays[-1]
        tr_pos = [f for f in pos_list if f.get("meta", {}).get("day_utc") in tr_days]
        tr_neg = [f for f in neg_list if f.get("meta", {}).get("day_utc") in tr_days]
        te_pos = [f for f in pos_list if f.get("meta", {}).get("day_utc") == te_day]
        te_neg = [f for f in neg_list if f.get("meta", {}).get("day_utc") == te_day]
        split_label = f"{tag}:train:{','.join(sorted(tr_days))}->test:{te_day}"
        return {
            f"regime_{reg}": eval_explicit_split(tr_pos, tr_neg, te_pos, te_neg, regime=reg, split_name=split_label)
            for reg in ("A", "B")
        }

    report = {
        "valid_post_hs_flows": {"helix_all": len(helix), "helix_client": len(helix_client), "benign": len(benign)},
        "days_observed": days,
        "qualifying_days_client": qualifying_days_for(helix_client, benign),
        "networks_observed": nets,
        "cross_day": run_cross_day(helix, benign, "all"),
        "cross_day_client_only": run_cross_day(helix_client, benign, "client_only"),
        "cross_network": {},
        "wefde_first10": first10_wefde_summary(helix_client, benign) if (len(helix_client) >= 5 and len(benign) >= 5) else None,
        "netlexicon": netlexicon_token_audit(helix_client, benign) if (len(helix_client) >= 5 and len(benign) >= 5) else None,
        "local_order_disjoint_cnn": local_order_disjoint_cnn_audit(helix_client, benign) if (len(helix_client) >= 6 and len(benign) >= 6) else None,
    }

    # 2. Cross-network splits: wifi <-> cellular (strict physical-network transfer!)
    for tr_net, te_net in (("wifi", "cellular"), ("cellular", "wifi"), ("ethernet", "cellular")):
        tr_pos = [f for f in helix_client if f.get("meta", {}).get("net_type") == tr_net]
        tr_neg = [f for f in benign if f.get("meta", {}).get("net_type") == tr_net]
        te_pos = [f for f in helix_client if f.get("meta", {}).get("net_type") == te_net]
        te_neg = [f for f in benign if f.get("meta", {}).get("net_type") == te_net]
        if len(tr_pos) + len(te_pos) == 0:
            continue
        key = f"{tr_net}_to_{te_net}"
        report["cross_network"][key] = {
            f"regime_{reg}": eval_explicit_split(tr_pos, tr_neg, te_pos, te_neg, regime=reg, split_name=key)
            for reg in ("A", "B")
        }

    # §A1 Mandatory Negative Controls Gate: A/A + shuffled labels + B/B benign-source separation!
    benign_by_src = defaultdict(list)
    for f in benign:
        benign_by_src[f.get("meta", {}).get("label", "benign")].append(f)
    neg_controls = run_negative_controls_suite(helix_client if helix_client else helix, benign_by_src, regime="A", seed=SEED)
    report["negative_controls"] = neg_controls

    # Honest Tier-2 verdict across all evaluated splits (suppressed if controls flag confounded / invalid_pipeline!)
    worst_auc = 0.0
    any_eval = False
    for group in (report["cross_day"], report["cross_day_client_only"]):
        for v in group.values():
            if isinstance(v, dict) and v.get("status") == "evaluated":
                any_eval = True
                for m in v["models"].values():
                    worst_auc = max(worst_auc, float(m.get("roc_auc", 0.0)))
    for sub in report["cross_network"].values():
        if isinstance(sub, dict):
            for v in sub.values():
                if isinstance(v, dict) and v.get("status") == "evaluated":
                    any_eval = True
                    for m in v["models"].values():
                        worst_auc = max(worst_auc, float(m.get("roc_auc", 0.0)))

    gate_status = neg_controls["gate_status"]
    if gate_status != "valid":
        report["tier2_open_world_verdict"] = {
            "status": gate_status,
            "verdict_suppressed": True,
            "reason": "Negative control failed (collection-origin confounding or pipeline bias); do not interpret field AUC as an estimate of Helix distinguishability.",
            "evaluated": any_eval,
            "worst_heldout_auc_unadjusted": round(worst_auc, 4) if any_eval else None,
            "anti_ml_claim_supported": False,
        }
    else:
        report["tier2_open_world_verdict"] = {
            "status": "valid",
            "verdict_suppressed": False,
            "evaluated": any_eval,
            "worst_heldout_auc": round(worst_auc, 4) if any_eval else None,
            "anti_ml_claim_supported": bool(any_eval and worst_auc < 0.65),
        }
    return report


def main():
    ap = argparse.ArgumentParser(description="Analyze Stage-3 R0 field telemetry from VPS, PC, and Android")
    ap.add_argument("--inputs", nargs="+", required=True, help="Telemetry directories or JSONL files")
    ap.add_argument("--out", default="", help="Optional output JSON report path")
    args = ap.parse_args()

    traces, events, manifest, secret_hits = load_field_inputs(args.inputs)
    forensics = summarize_dpi_forensics(traces, events)
    ml_eval = evaluate_stage3_splits(traces)

    report = {
        "schema_version": "r0-field-v8.3.0",
        "reproducibility": reproducibility_metadata(
            [m["file"] for m in manifest],
            shipped_config={"outer_pq_default": False, "telemetry_default_off": True},
            seed=SEED,
        ),
        "hygiene": {
            "files_loaded": len(manifest),
            "traces_deduped": len(traces),
            "dpi_events": len(events),
            "secret_pattern_hits": secret_hits,
            "hygiene_pass": secret_hits == 0,
        },
        "dataset_manifest": manifest,
        "dpi_forensics": forensics,
        "stage3_ml_evaluation": ml_eval,
    }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[R0-Field] Wrote report -> {out_path}")

    print(
        f"[R0-Field] files={len(manifest)} traces={len(traces)} events={len(events)} "
        f"secret_hits={secret_hits} days={ml_eval['days_observed']} nets={ml_eval['networks_observed']}"
    )
    print(f"[R0-Field] counts_by_label={forensics['counts_by_label']}")
    print(f"[R0-Field] tier2_verdict={ml_eval['tier2_open_world_verdict']}")


if __name__ == "__main__":
    main()
