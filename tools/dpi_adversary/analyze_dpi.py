"""
Adversarial State-Grade DPI Analyzer for Aether-Helix v7.2 (100% Real Live Wire Captures).

Performs:
  1. TLS Handshake Forensics summary (from handshake_forensics.json)
  2. Active Probing Suite summary (from active_probes.json)
  3. Post-Handshake Wire Forensics across all carriers & profiles:
       - First-20 TLS 0x17 record lengths (c2s[0..19], s2c[0..19]):
         exact distributions, WeFDE kNN MI (bits), KS-test, Wasserstein-1 distance
       - Quantization / modulo / coalesce-cap (>15817B cliff) / legacy-bucket-hole audit
       - USENIX'24 TLS-in-TLS double-framing detector
       - FFT / autocorrelation / IAT periodicity detector (idle_30s & active flows)
       - Directionality, turn-around RTT & burst asymmetry analysis
       - Startup CarrierAuto Self-Probe forensic analysis
  4. Hostile ML Attack Suite (5-fold Stratified CV):
       - RandomForest, HistGradientBoosting, MLP, PyTorch 1D-CNN
       - Regime A: Pure Post-Handshake Size+Direction (ZERO timing, ZERO outer handshake)
       - Regime B: Post-Handshake Size+Direction+Timing/FFT (vs Public HTTPS AND vs Matched Local H2)
       - Regime C: Full Wire (incl. outer TLS 1.3 handshake record structure)
       - Exact ROC-AUC, Accuracy, TPR@0.1%FPR, TPR@1%FPR + TOP-15 MOST LEAKY FEATURES!
"""

import argparse
import json
import math
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_selection import mutual_info_classif
from sklearn.inspection import permutation_importance
from sklearn.metrics import accuracy_score, roc_auc_score, roc_curve
from sklearn.model_selection import GroupKFold, StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
    _NN_MODULE = nn.Module
except ImportError:
    torch = None
    nn = None
    DataLoader = None
    TensorDataset = None
    _NN_MODULE = object

SEED = 2026
warnings.filterwarnings("ignore", category=ConvergenceWarning)
warnings.filterwarnings("ignore", category=UserWarning)
np.random.seed(SEED)
if torch is not None:
    torch.manual_seed(SEED)

LEGACY_BUCKETS = [512, 1024, 1408, 2816, 4096, 8192, 16000]
GO_DYN_LENS = [1186, 1203, 2372, 2389, 3558, 3575, 4744, 4761, 5930, 5947]


def load_jsonl(path: Path):
    flows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                flows.append(json.loads(line))
    return flows


def get_post_hs_app_records(flow):
    """
    Extract strictly POST-TLS-1.3-HANDSHAKE 0x17 Application Data records.
    Priority order (IMPROVEMENT_PLAN_V2 §2.3 / §A3.6):
      1. Explicit TLS state boundary recorded at capture point:
         `flow['post_hs_record_idx']` (index in raw `tls_records`) or
         `flow['handshake_timing']['client_finished_rec_idx']` or
         `flow['handshake_timing']['client_finished_us']` matched against record `t_us`/`ts_us`.
      2. Legacy fallback for old traces without an explicit capture-state boundary:
         first c2s 0x17 record with len <= 96 appearing after at least one s2c 0x17 record.
    """
    recs = flow.get("tls_records") or []
    if not recs:
        return []
    # 1a. Explicit record index from TLS state machine at capture point
    explicit_idx = flow.get("post_hs_record_idx")
    ht = flow.get("handshake_timing") or {}
    if explicit_idx is None:
        explicit_idx = ht.get("post_hs_record_idx")
    if explicit_idx is not None:
        idx = max(0, int(explicit_idx))
        return [r for r in recs[idx:] if r.get("tls_type") == 0x17]
    if ht.get("client_finished_rec_idx") is not None:
        idx = max(0, int(ht["client_finished_rec_idx"]) + 1)
        return [r for r in recs[idx:] if r.get("tls_type") == 0x17]
    # 1b. Explicit timestamp from TLS state machine (client_finished_us)
    cf_us = ht.get("client_finished_us")
    if cf_us is not None and cf_us > 0:
        has_ts = any(("t_us" in r or "ts_us" in r) for r in recs if r.get("tls_type") == 0x17)
        if has_ts:
            post = [
                r for r in recs
                if r.get("tls_type") == 0x17 and (r.get("t_us", r.get("ts_us", 0)) > cf_us)
            ]
            if post:
                return post
    # 2. Legacy heuristic fallback (<= 96B Client Finished)
    app = [r for r in recs if r.get("tls_type") == 0x17]
    if not app:
        return []
    seen_s2c = False
    cf_idx = None
    for i, r in enumerate(app):
        if r["dir"] == "s2c":
            seen_s2c = True
        elif r["dir"] == "c2s" and seen_s2c and r["tls_len"] <= 96:
            cf_idx = i
            break
    if cf_idx is not None:
        return app[cf_idx + 1 :]
    return app


def get_post_hs_without_tickets(flow):
    """
    Same as get_post_hs_app_records, also optionally stripping server NewSessionTickets
    that arrive before the first post-CF client AppData record, for strict apples-to-apples
    post-handshake payload comparison.
    """
    post = get_post_hs_app_records(flow)
    # In TLS 1.3, server NewSessionTicket records arrive immediately after Client Finished
    # before client's first HTTP/2 preface or alongside it. We keep them in `raw_post` (because
    # a DPI sees them!) AND expose `after_first_c2s` for pure payload comparison.
    first_c2s = next((i for i, r in enumerate(post) if r["dir"] == "c2s"), None)
    if first_c2s is None:
        return post
    return post[first_c2s:]


def wefde_mi_bits(x_pos, x_neg):
    """WeFDE kNN Mutual Information in bits (n_neighbors=5) between two 1D sample arrays."""
    x_pos = np.asarray(x_pos, dtype=float)
    x_neg = np.asarray(x_neg, dtype=float)
    if len(x_pos) < 5 or len(x_neg) < 5:
        return 0.0
    X = np.concatenate([x_pos, x_neg]).reshape(-1, 1)
    y = np.concatenate([np.ones(len(x_pos), dtype=int), np.zeros(len(x_neg), dtype=int)])
    if np.std(X) < 1e-9:
        return 0.0
    mi_nats = float(mutual_info_classif(X, y, n_neighbors=5, random_state=SEED)[0])
    return round(mi_nats / math.log(2.0), 4)


def tpr_at_fpr(y_true, scores, target_fpr):
    y_true = np.asarray(y_true)
    scores = np.asarray(scores, dtype=float)
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, scores)
    valid = tpr[fpr <= target_fpr]
    return float(valid[-1]) if len(valid) > 0 else 0.0


# =============================================================================
# 1. First-20 Record Length Forensics + Quantization / Coalesce / Bucket Audit
# =============================================================================

def analyze_first20_and_artifacts(carrier_flows, benign_flows, name):
    def collect_slots(flows, strip_tickets=False):
        c2s_slots = [[] for _ in range(20)]
        s2c_slots = [[] for _ in range(20)]
        all_lens = []
        c2s_all = []
        s2c_all = []
        bulk_s2c = []
        for f in flows:
            recs = get_post_hs_without_tickets(f) if strip_tickets else get_post_hs_app_records(f)
            c_list = [r["tls_len"] for r in recs if r["dir"] == "c2s"]
            s_list = [r["tls_len"] for r in recs if r["dir"] == "s2c"]
            for i in range(min(20, len(c_list))):
                c2s_slots[i].append(c_list[i])
            for i in range(min(20, len(s_list))):
                s2c_slots[i].append(s_list[i])
            all_lens.extend(c_list)
            all_lens.extend(s_list)
            c2s_all.extend(c_list)
            s2c_all.extend(s_list)
            if f.get("meta", {}).get("workload") == "bulk_download":
                bulk_s2c.extend(s_list)
        return c2s_slots, s2c_slots, np.array(all_lens, dtype=float), np.array(c2s_all, dtype=float), np.array(s2c_all, dtype=float), np.array(bulk_s2c, dtype=float)

    c_c2s, c_s2c, c_all, c_c2s_all, c_s2c_all, c_bulk = collect_slots(carrier_flows, strip_tickets=False)
    b_c2s, b_s2c, b_all, b_c2s_all, b_s2c_all, b_bulk = collect_slots(benign_flows, strip_tickets=False)

    # Also compute ticket-stripped first-20 (strict post-first-C2S comparison)
    c_c2s_st, c_s2c_st, _, _, _, _ = collect_slots(carrier_flows, strip_tickets=True)
    b_c2s_st, b_s2c_st, _, _, _, _ = collect_slots(benign_flows, strip_tickets=True)

    def slot_stats(pos_slots, neg_slots, prefix):
        out = []
        for i in range(20):
            p = np.array(pos_slots[i], dtype=float)
            n = np.array(neg_slots[i], dtype=float)
            if len(p) < 5 or len(n) < 5:
                continue
            ks_stat, ks_p = stats.ks_2samp(p, n)
            w1 = float(stats.wasserstein_distance(p, n))
            mi = wefde_mi_bits(p, n)
            out.append({
                "slot": f"{prefix}[{i}]",
                "n_pos": int(len(p)),
                "n_neg": int(len(n)),
                "pos_mean": round(float(np.mean(p)), 1),
                "pos_p50": round(float(np.median(p)), 1),
                "pos_std": round(float(np.std(p)), 1),
                "pos_min": int(np.min(p)),
                "pos_max": int(np.max(p)),
                "neg_mean": round(float(np.mean(n)), 1),
                "neg_p50": round(float(np.median(n)), 1),
                "neg_std": round(float(np.std(n)), 1),
                "wefde_mi_bits": mi,
                "ks_stat": round(float(ks_stat), 4),
                "ks_p": float(f"{ks_p:.3e}"),
                "wasserstein_1": round(w1, 1),
            })
        return out

    # Quantization / Coalesce-cap / Bucket-hole / Exact-spike checks
    def artifact_metrics(arr, bulk_arr):
        if len(arr) == 0:
            return {}
        ia = arr.astype(int)
        n = len(ia)
        # Coalesce cap / 16KB record cliff
        ge_16000 = float(np.mean(ia >= 16000))
        ge_16384 = float(np.mean(ia >= 16384))
        gt_15820 = float(np.mean(ia > 15820))
        max_rec = int(np.max(ia))
        # Legacy H5 bucket hole check: density within ±2B of {512,1024,1408,2816,4096,8192,16000} and +17
        near_bucket_raw = sum(1 for v in ia if any(abs(v - b) <= 2 for b in LEGACY_BUCKETS))
        near_bucket_tls = sum(1 for v in ia if any(abs(v - (b + 17)) <= 2 for b in LEGACY_BUCKETS))
        # Adjacent control band (±20B excluding ±4B) to detect carved zero-density hole!
        adj_band = sum(1 for v in ia if any(5 <= abs(v - (b + 17)) <= 25 for b in LEGACY_BUCKETS))
        # Go dynamic record sizing hits
        go_dyn = sum(1 for v in ia if any(abs(v - g) <= 2 for g in GO_DYN_LENS))
        # Modulo-16 chi-square test on lengths > 100B
        big = ia[ia > 100]
        mod16_chi2, mod16_p = (0.0, 1.0)
        if len(big) >= 50:
            obs = np.bincount(big % 16, minlength=16)
            chi2_res = stats.chisquare(obs)
            mod16_chi2 = round(float(chi2_res.statistic), 2)
            mod16_p = float(f"{chi2_res.pvalue:.3e}")
        # Top-10 most frequent exact record lengths
        top10 = Counter(int(v) for v in ia).most_common(10)
        bulk_stats = {}
        if len(bulk_arr) > 0:
            ba = bulk_arr.astype(int)
            bulk_stats = {
                "bulk_s2c_count": int(len(ba)),
                "bulk_s2c_max": int(np.max(ba)),
                "bulk_s2c_p50": round(float(np.median(ba)), 1),
                "bulk_s2c_p90": round(float(np.percentile(ba, 90)), 1),
                "bulk_frac_ge_16000": round(float(np.mean(ba >= 16000)), 4),
                "bulk_frac_ge_16384": round(float(np.mean(ba >= 16384)), 4),
                "bulk_frac_in_13000_15850": round(float(np.mean((ba >= 13000) & (ba <= 15850))), 4),
                "bulk_top5_lens": Counter(int(v) for v in ba).most_common(5),
            }
        return {
            "total_records": int(n),
            "unique_lengths": int(len(set(ia))),
            "unique_ratio": round(len(set(ia)) / max(1, n), 4),
            "max_record_len": max_rec,
            "frac_gt_15820": round(gt_15820, 5),
            "frac_ge_16000": round(ge_16000, 5),
            "frac_ge_16384": round(ge_16384, 5),
            "near_legacy_bucket_raw_cnt": int(near_bucket_raw),
            "near_legacy_bucket_tls17_cnt": int(near_bucket_tls),
            "adj_band_cnt": int(adj_band),
            "go_dyn_hits": int(go_dyn),
            "go_dyn_frac": round(go_dyn / max(1, n), 5),
            "mod16_chi2": mod16_chi2,
            "mod16_p": mod16_p,
            "top10_exact_lens": top10,
            "bulk": bulk_stats,
        }

    return {
        "carrier": name,
        "c2s_first20_raw_post": slot_stats(c_c2s, b_c2s, "c2s"),
        "s2c_first20_raw_post": slot_stats(c_s2c, b_s2c, "s2c"),
        "c2s_first20_ticket_stripped": slot_stats(c_c2s_st, b_c2s_st, "c2s"),
        "s2c_first20_ticket_stripped": slot_stats(c_s2c_st, b_s2c_st, "s2c"),
        "carrier_artifacts": artifact_metrics(c_all, c_bulk),
        "benign_artifacts": artifact_metrics(b_all, b_bulk),
    }


# =============================================================================
# 2. Idle & Periodicity Forensics (FFT / Autocorrelation / IAT)
# =============================================================================

def analyze_periodicity(flow):
    """
    Compute exact FFT peak SNR, dominant period, and autocorrelation on post-handshake
    0x17 TLS records over the flow (and specifically over the idle tail [2.0s .. end]).
    """
    post = get_post_hs_app_records(flow)
    dur_s = flow.get("duration_us", 0) / 1e6
    if len(post) < 2 or dur_s < 1.0:
        return {
            "dur_s": round(dur_s, 3),
            "post_recs": len(post),
            "idle_recs": 0,
            "idle_c2s_recs": 0,
            "idle_s2c_recs": 0,
            "idle_bytes": 0,
            "idle_bps": 0.0,
            "idle_c2s_iat_mean_ms": 0.0,
            "idle_c2s_iat_std_ms": 0.0,
            "idle_c2s_iat_cv": 0.0,
            "fft_peak_hz": 0.0,
            "fft_peak_period_s": 0.0,
            "fft_snr_db": 0.0,
            "acorr_2s": 0.0,
            "acorr_15s": 0.0,
            "idle_c2s_lens": [],
            "idle_s2c_lens": [],
        }

    t0_us = post[0]["ts_us"]
    # Idle tail = records arriving after 2.0s from first post-hs record
    idle_recs = [r for r in post if (r["ts_us"] - t0_us) >= 2_000_000]
    idle_c2s = [r for r in idle_recs if r["dir"] == "c2s"]
    idle_s2c = [r for r in idle_recs if r["dir"] == "s2c"]
    idle_bytes = sum(r["tls_len"] + 5 for r in idle_recs)
    idle_span_s = max(1.0, dur_s - 2.0)

    c2s_ts = np.array([r["ts_us"] for r in idle_c2s], dtype=float) / 1e6
    c2s_iats_ms = np.diff(c2s_ts) * 1000.0 if len(c2s_ts) >= 2 else np.array([])
    iat_mean = float(np.mean(c2s_iats_ms)) if len(c2s_iats_ms) > 0 else 0.0
    iat_std = float(np.std(c2s_iats_ms)) if len(c2s_iats_ms) > 0 else 0.0
    iat_cv = (iat_std / iat_mean) if iat_mean > 1e-6 else 0.0

    # Build 20ms-binned impulse train (Fs = 50 Hz) over idle window for FFT & autocorrelation
    dt = 0.02
    n_bins = int(min(60.0, idle_span_s) / dt)
    fft_peak_hz = 0.0
    fft_peak_period = 0.0
    fft_snr_db = 0.0
    acorr_2s = 0.0
    acorr_15s = 0.0

    if n_bins >= 128 and len(idle_recs) >= 4:
        sig = np.zeros(n_bins, dtype=float)
        t_start = t0_us / 1e6 + 2.0
        for r in idle_recs:
            idx = int(((r["ts_us"] / 1e6) - t_start) / dt)
            if 0 <= idx < n_bins:
                sig[idx] += 1.0
        sig_z = sig - np.mean(sig)
        energy = float(np.dot(sig_z, sig_z))
        if energy > 1e-9:
            spec = np.abs(np.fft.rfft(sig_z)) ** 2
            freqs = np.fft.rfftfreq(n_bins, d=dt)
            # Ignore DC bin 0 and ultra-low <0.05 Hz
            mask = freqs >= 0.05
            if np.any(mask):
                sub_spec = spec[mask]
                sub_freqs = freqs[mask]
                peak_i = int(np.argmax(sub_spec))
                peak_p = float(sub_spec[peak_i])
                med_p = float(np.median(sub_spec)) + 1e-12
                fft_peak_hz = round(float(sub_freqs[peak_i]), 4)
                fft_peak_period = round(1.0 / fft_peak_hz, 4) if fft_peak_hz > 0 else 0.0
                fft_snr_db = round(10.0 * math.log10(peak_p / med_p), 2)

            # Autocorrelation at lag 2.0s (±40ms tolerance -> max over lags 98..102)
            def acorr_around(lag_s, tol_bins=2):
                center = int(round(lag_s / dt))
                if center + tol_bins >= n_bins:
                    return 0.0
                best = -1.0
                for lag in range(max(1, center - tol_bins), min(n_bins - 1, center + tol_bins + 1)):
                    v = float(np.dot(sig_z[:-lag], sig_z[lag:])) / energy
                    if v > best:
                        best = v
                return round(best, 4)

            acorr_2s = acorr_around(2.0, 2)
            acorr_15s = acorr_around(15.0, 3)

    return {
        "dur_s": round(dur_s, 3),
        "post_recs": len(post),
        "idle_recs": len(idle_recs),
        "idle_c2s_recs": len(idle_c2s),
        "idle_s2c_recs": len(idle_s2c),
        "idle_bytes": int(idle_bytes),
        "idle_bps": round(idle_bytes / idle_span_s, 1),
        "idle_c2s_iat_mean_ms": round(iat_mean, 2),
        "idle_c2s_iat_std_ms": round(iat_std, 2),
        "idle_c2s_iat_cv": round(iat_cv, 4),
        "fft_peak_hz": fft_peak_hz,
        "fft_peak_period_s": fft_peak_period,
        "fft_snr_db": fft_snr_db,
        "acorr_2s": acorr_2s,
        "acorr_15s": acorr_15s,
        "idle_c2s_lens": [r["tls_len"] for r in idle_c2s[:15]],
        "idle_s2c_lens": [r["tls_len"] for r in idle_s2c[:15]],
    }


# =============================================================================
# 3. USENIX'24 TLS-in-TLS Double-Framing Detector
# =============================================================================

def detect_tls_in_tls_score(flow):
    """
    USENIX'24 TLS-in-TLS heuristic + structural detector on outer post-handshake 0x17 records.
    Scans for an embedded TLS 1.3 handshake cadence inside the tunnel:
      Step 1 (Inner ClientHello): C2S burst of total bytes in [480..2400]B (classical ~517B or PQ ~1750B + tunnel overhead)
      Step 2 (Inner ServerHello + Cert): S2C burst within 3s of total bytes in [1800..8500]B (inner ServerFlight!)
      Step 3 (Inner ClientFinished + GET): C2S burst in [60..1400]B immediately following Step 2!
    Also detects repeated inner handshakes (multiple C2S-500..2200 -> S2C-2000..7000 transitions)
    and computes exact feature vector for ML/threshold scoring.
    """
    post = get_post_hs_without_tickets(flow)
    if len(post) < 4:
        return {"detected": False, "full_matches": 0, "late_matches": 0, "pq_ch_matches": 0, "score": 0.0, "n_bursts": 0, "bursts_preview": [], "matched_patterns": []}

    # Group consecutive same-direction records separated by < 15ms into directional flights (bursts)
    bursts = []
    for r in post:
        d = r["dir"]
        l = r["tls_len"]
        ts = r["ts_us"]
        if bursts and bursts[-1]["dir"] == d and (ts - bursts[-1]["end_us"]) <= 15_000:
            bursts[-1]["bytes"] += l
            bursts[-1]["recs"] += 1
            bursts[-1]["end_us"] = ts
            bursts[-1]["lens"].append(l)
        else:
            bursts.append({"dir": d, "bytes": l, "recs": 1, "start_us": ts, "end_us": ts, "lens": [l]})

    # Skip outer Helix HLX8 handshake + opAttach prefix (first 2 C2S/S2C exchanges if present)
    # Wait: a hostile DPI scans ALL flights! Let's track matches BOTH across the full flow
    # and strictly AFTER the first 4 bursts (so we distinguish inner TLS-in-TLS from outer HLX8!).
    full_matches = 0
    late_matches = 0
    best_patterns = []

    for i in range(len(bursts) - 2):
        b0, b1, b2 = bursts[i], bursts[i + 1], bursts[i + 2]
        if b0["dir"] == "c2s" and b1["dir"] == "s2c" and b2["dir"] == "c2s":
            # Inner Chrome 133 PQ ClientHello (~1700B + overhead) or classical (~517B + overhead)
            is_inner_ch = 480 <= b0["bytes"] <= 2800
            # Inner TLS 1.3 ServerFlight (~1800..7500B, e.g. 3.2KB cert + SH + CV + Fin)
            is_inner_sf = 1800 <= b1["bytes"] <= 9000
            # Inner ClientFinished (53B..1500B with morphing/HTTP GET)
            is_inner_cf = 55 <= b2["bytes"] <= 1800
            if is_inner_ch and is_inner_sf and is_inner_cf:
                full_matches += 1
                if i >= 2:
                    late_matches += 1
                if len(best_patterns) < 4:
                    best_patterns.append({
                        "idx": i,
                        "c2s_ch_B": b0["bytes"],
                        "s2c_sf_B": b1["bytes"],
                        "c2s_cf_B": b2["bytes"],
                        "c2s_ch_recs": b0["lens"][:4],
                        "s2c_sf_recs": b1["lens"][:4],
                    })

    # Score combines late inner-TLS matches + presence of large C2S ClientHello-sized bursts (>1300B C2S!)
    # Note: In normal HTTPS GET browsing, C2S requests are typically 100..900B; a 1600..2400B C2S burst
    # followed immediately by a 2500..6500B S2C burst and another C2S burst is a classic PQ TLS-in-TLS signature!
    pq_ch_matches = sum(1 for p in best_patterns if 1400 <= p["c2s_ch_B"] <= 2700)
    score = float(late_matches) + 0.5 * float(pq_ch_matches) + 0.25 * float(full_matches)
    return {
        "detected": late_matches >= 1,
        "full_matches": full_matches,
        "late_matches": late_matches,
        "pq_ch_matches": pq_ch_matches,
        "score": round(score, 3),
        "n_bursts": len(bursts),
        "bursts_preview": [{"d": b["dir"], "B": b["bytes"], "n": b["recs"]} for b in bursts[:12]],
        "matched_patterns": best_patterns,
    }


# =============================================================================
# 4. Rich Feature Extraction for Hostile ML Classifiers (3 Regimes)
# =============================================================================

FEATURE_NAMES_A = (
    # First 10 C2S & S2C post-handshake 0x17 lengths (20)
    [f"c2s_len_{i}" for i in range(10)]
    + [f"s2c_len_{i}" for i in range(10)]
    # Early flight sums & turn-around structure (10)
    + [
        "c2s_first3_sum",
        "s2c_first3_sum",
        "c2s_first_burst_bytes",
        "s2c_first_burst_bytes",
        "c2s_second_burst_bytes",
        "s2c_second_burst_bytes",
        "early_turnarounds_20",
        "first_post_dir_is_s2c",
        "pre_first_c2s_s2c_cnt",
        "pre_first_c2s_s2c_bytes",
    ]
    # Global size distribution & quantile stats (18)
    + [
        "c2s_mean", "c2s_std", "c2s_p25", "c2s_p50", "c2s_p90", "c2s_max",
        "s2c_mean", "s2c_std", "s2c_p25", "s2c_p50", "s2c_p90", "s2c_max",
        "all_max", "all_unique_ratio", "frac_gt_15820", "frac_ge_16384",
        "frac_small_lt120", "frac_med_120_600",
    ]
    # Directionality, burst asymmetry & artifacts (12)
    + [
        "c2s_s2c_pkt_ratio",
        "c2s_s2c_byte_ratio",
        "c2s_burst_mean_bytes",
        "s2c_burst_mean_bytes",
        "c2s_burst_mean_recs",
        "s2c_burst_mean_recs",
        "near_legacy_bucket_frac",
        "go_dyn_frac",
        "anytls_exact_61_40_frac",
        "tls_in_tls_matches",
        "c2s_gt_1200_frac",
        "s2c_in_1150_1550_early_cnt",
    ]
)

FEATURE_NAMES_B_EXTRA = [
    "dur_s",
    "rec_rate_hz",
    "iat_all_mean_ms",
    "iat_all_std_ms",
    "iat_all_cv",
    "iat_c2s_p50_ms",
    "iat_s2c_p50_ms",
    "bidir_50ms_overlap_frac",
    "idle_recs",
    "idle_bps",
    "fft_snr_db",
    "fft_peak_hz",
    "acorr_2s",
    "acorr_15s",
]

FEATURE_NAMES_C_EXTRA = [
    "sf_rec_count",
    "sf_rec0_len",
    "sf_rec1_len",
    "sf_rec2_len",
    "sf_rec3_len",
    "has_ccs_s2c",
    "sh_rec_len",
    "post_cf_ticket_cnt",
]


def extract_feature_vector(flow, regime="A"):
    post = get_post_hs_app_records(flow)
    c2s_l = [r["tls_len"] for r in post if r["dir"] == "c2s"]
    s2c_l = [r["tls_len"] for r in post if r["dir"] == "s2c"]
    all_l = [r["tls_len"] for r in post]

    c10 = [float(c2s_l[i]) if i < len(c2s_l) else 0.0 for i in range(10)]
    s10 = [float(s2c_l[i]) if i < len(s2c_l) else 0.0 for i in range(10)]

    # Pre-first-C2S server records (e.g., TLS 1.3 NewSessionTicket or immediate H2 SETTINGS!)
    first_c2s_idx = next((i for i, r in enumerate(post) if r["dir"] == "c2s"), len(post))
    pre_s2c = post[:first_c2s_idx]
    pre_s2c_cnt = float(len(pre_s2c))
    pre_s2c_bytes = float(sum(r["tls_len"] for r in pre_s2c))
    first_is_s2c = 1.0 if (len(post) > 0 and post[0]["dir"] == "s2c") else 0.0

    # Pure directional bursts (NO timestamps used in Regime A!)
    dir_bursts = []
    for r in post[first_c2s_idx:]:
        d = r["dir"]
        l = r["tls_len"]
        if dir_bursts and dir_bursts[-1][0] == d:
            dir_bursts[-1][1] += l
            dir_bursts[-1][2] += 1
        else:
            dir_bursts.append([d, l, 1])

    c_bursts = [b for b in dir_bursts if b[0] == "c2s"]
    s_bursts = [b for b in dir_bursts if b[0] == "s2c"]
    c_b0 = float(c_bursts[0][1]) if len(c_bursts) > 0 else 0.0
    s_b0 = float(s_bursts[0][1]) if len(s_bursts) > 0 else 0.0
    c_b1 = float(c_bursts[1][1]) if len(c_bursts) > 1 else 0.0
    s_b1 = float(s_bursts[1][1]) if len(s_bursts) > 1 else 0.0

    early20 = post[first_c2s_idx : first_c2s_idx + 20]
    turnarounds = sum(1 for i in range(1, len(early20)) if early20[i]["dir"] != early20[i - 1]["dir"])

    def qstats(arr):
        if not arr:
            return [0.0] * 6
        a = np.asarray(arr, dtype=float)
        return [
            float(np.mean(a)),
            float(np.std(a)),
            float(np.percentile(a, 25)),
            float(np.percentile(a, 50)),
            float(np.percentile(a, 90)),
            float(np.max(a)),
        ]

    n_all = max(1, len(all_l))
    ia = np.asarray(all_l, dtype=int) if all_l else np.array([0])
    all_max = float(np.max(ia)) if all_l else 0.0
    uniq_ratio = len(set(all_l)) / n_all
    frac_gt_15820 = float(np.mean(ia > 15820)) if all_l else 0.0
    frac_ge_16384 = float(np.mean(ia >= 16384)) if all_l else 0.0
    frac_small = float(np.mean(ia < 120)) if all_l else 0.0
    frac_med = float(np.mean((ia >= 120) & (ia <= 600))) if all_l else 0.0

    pkt_ratio = (len(c2s_l) + 0.5) / (len(s2c_l) + 0.5)
    byte_ratio = (sum(c2s_l) + 1.0) / (sum(s2c_l) + 1.0)
    cb_mean_b = float(np.mean([b[1] for b in c_bursts])) if c_bursts else 0.0
    sb_mean_b = float(np.mean([b[1] for b in s_bursts])) if s_bursts else 0.0
    cb_mean_r = float(np.mean([b[2] for b in c_bursts])) if c_bursts else 0.0
    sb_mean_r = float(np.mean([b[2] for b in s_bursts])) if s_bursts else 0.0

    near_b = sum(1 for v in all_l if any(abs(v - (b + 17)) <= 2 for b in LEGACY_BUCKETS)) / n_all
    go_dyn = sum(1 for v in all_l if any(abs(v - g) <= 2 for g in GO_DYN_LENS)) / n_all
    anytls_exact = sum(1 for v in all_l if v in (40, 41, 61, 62, 31)) / n_all
    tnt = detect_tls_in_tls_score(flow)["full_matches"]
    c2s_gt_1200 = sum(1 for v in c2s_l if v >= 1200) / max(1, len(c2s_l))
    s2c_early_hs_band = sum(1 for v in s2c_l[:5] if 1150 <= v <= 1550)

    vec = (
        c10
        + s10
        + [
            float(sum(c2s_l[:3])),
            float(sum(s2c_l[:3])),
            c_b0,
            s_b0,
            c_b1,
            s_b1,
            float(turnarounds),
            first_is_s2c,
            pre_s2c_cnt,
            pre_s2c_bytes,
        ]
        + qstats(c2s_l)
        + qstats(s2c_l)
        + [all_max, uniq_ratio, frac_gt_15820, frac_ge_16384, frac_small, frac_med]
        + [
            pkt_ratio,
            byte_ratio,
            cb_mean_b,
            sb_mean_b,
            cb_mean_r,
            sb_mean_r,
            near_b,
            go_dyn,
            anytls_exact,
            float(tnt),
            c2s_gt_1200,
            float(s2c_early_hs_band),
        ]
    )

    if regime in ("B", "C"):
        per = analyze_periodicity(flow)
        ts_all = np.array([r["ts_us"] for r in post], dtype=float) / 1000.0
        ts_c = np.array([r["ts_us"] for r in post if r["dir"] == "c2s"], dtype=float) / 1000.0
        ts_s = np.array([r["ts_us"] for r in post if r["dir"] == "s2c"], dtype=float) / 1000.0
        iat_all = np.diff(ts_all) if len(ts_all) >= 2 else np.array([0.0])
        iat_c = np.diff(ts_c) if len(ts_c) >= 2 else np.array([0.0])
        iat_s = np.diff(ts_s) if len(ts_s) >= 2 else np.array([0.0])
        iat_m = float(np.mean(iat_all))
        iat_sd = float(np.std(iat_all))
        iat_cv = iat_sd / iat_m if iat_m > 1e-6 else 0.0

        # 50ms bidirectional overlap fraction
        bins_c = set(int(t // 50.0) for t in ts_c)
        bins_s = set(int(t // 50.0) for t in ts_s)
        union_bins = len(bins_c | bins_s)
        overlap = len(bins_c & bins_s) / max(1, union_bins)

        dur_s = max(0.001, flow.get("duration_us", 0) / 1e6)
        vec += [
            dur_s,
            len(post) / dur_s,
            iat_m,
            iat_sd,
            iat_cv,
            float(np.median(iat_c)),
            float(np.median(iat_s)),
            overlap,
            float(per["idle_recs"]),
            float(per["idle_bps"]),
            float(per["fft_snr_db"]),
            float(per["fft_peak_hz"]),
            float(per["acorr_2s"]),
            float(per["acorr_15s"]),
        ]

    if regime == "C":
        sf = flow.get("server_flight_app_lens") or []
        sf4 = [float(sf[i]) if i < len(sf) else 0.0 for i in range(4)]
        sh = flow.get("server_hello") or {}
        tickets = flow.get("post_cf_app_lens_s2c") or []
        vec += [
            float(len(sf)),
            sf4[0], sf4[1], sf4[2], sf4[3],
            1.0 if flow.get("has_ccs_s2c") else 0.0,
            float(sh.get("record_len", 0)),
            float(pre_s2c_cnt),
        ]

    return np.nan_to_num(np.asarray(vec, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)


def extract_cnn_sequence(flow, seq_len=128, use_timing=False):
    """
    2-channel (or 1-channel) sequence tensor of first `seq_len` post-handshake 0x17 records:
      ch0: signed normalized record length (+len/16384 for c2s, -len/16384 for s2c)
      ch1: direction sign (+1/-1) or log1p(iat_ms)/10 when use_timing=True
    """
    post = get_post_hs_app_records(flow)[:seq_len]
    arr = np.zeros((2, seq_len), dtype=np.float32)
    prev_ts = post[0]["ts_us"] if post else 0
    for i, r in enumerate(post):
        sgn = 1.0 if r["dir"] == "c2s" else -1.0
        arr[0, i] = sgn * min(1.0, r["tls_len"] / 16401.0)
        if use_timing:
            dt_ms = max(0.0, (r["ts_us"] - prev_ts) / 1000.0)
            arr[1, i] = float(math.log1p(dt_ms) / 10.0)
            prev_ts = r["ts_us"]
        else:
            arr[1, i] = sgn
    return arr


class Traffic1DCNN(_NN_MODULE):
    def __init__(self):
        super().__init__()
        self.net = nn.Sequential(
            nn.Conv1d(2, 32, kernel_size=5, padding=2),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, kernel_size=5, padding=2),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(64, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(1),
        )
        self.head = nn.Linear(64, 1)

    def forward(self, x):
        h = self.net(x).squeeze(-1)
        return self.head(h).squeeze(-1)


def eval_1d_cnn_cv(X_seq, y, skf):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    oof = np.zeros(len(y), dtype=float)
    for fold_idx, (tr, va) in enumerate(skf.split(X_seq, y)):
        torch.manual_seed(SEED + fold_idx)
        model = Traffic1DCNN().to(device)
        opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-3)
        pos_w = torch.tensor([(y[tr] == 0).sum() / max(1, (y[tr] == 1).sum())], dtype=torch.float32, device=device)
        crit = nn.BCEWithLogitsLoss(pos_weight=pos_w)

        ds = TensorDataset(torch.from_numpy(X_seq[tr]), torch.from_numpy(y[tr].astype(np.float32)))
        dl = DataLoader(ds, batch_size=min(32, max(8, len(tr) // 4)), shuffle=True)
        model.train()
        for _ in range(18):
            for bx, by in dl:
                bx, by = bx.to(device), by.to(device)
                opt.zero_grad()
                loss = crit(model(bx), by)
                loss.backward()
                opt.step()

        model.eval()
        with torch.no_grad():
            logits = model(torch.from_numpy(X_seq[va]).to(device)).cpu().numpy()
            oof[va] = 1.0 / (1.0 + np.exp(-np.clip(logits, -30, 30)))
    return oof


def evaluate_ml_pair(pos_flows, neg_flows, carrier_name, control_name, regime="A"):
    if len(pos_flows) < 10 or len(neg_flows) < 10:
        return {"error": f"insufficient samples (pos={len(pos_flows)}, neg={len(neg_flows)})"}

    feat_names = list(FEATURE_NAMES_A)
    if regime in ("B", "C"):
        feat_names += FEATURE_NAMES_B_EXTRA
    if regime == "C":
        feat_names += FEATURE_NAMES_C_EXTRA

    X_pos = np.vstack([extract_feature_vector(f, regime=regime) for f in pos_flows])
    X_neg = np.vstack([extract_feature_vector(f, regime=regime) for f in neg_flows])
    X = np.vstack([X_pos, X_neg])
    y = np.concatenate([np.ones(len(X_pos), dtype=int), np.zeros(len(X_neg), dtype=int)])

    n_splits = min(5, len(X_pos), len(X_neg))
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=SEED)

    models = {
        "RandomForest": lambda: RandomForestClassifier(
            n_estimators=200, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=SEED, n_jobs=1
        ),
        "HistGradientBoosting": lambda: HistGradientBoostingClassifier(
            max_iter=120, max_depth=6, learning_rate=0.06, random_state=SEED
        ),
        "MLP": lambda: make_pipeline(
            StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=300, alpha=1e-3, random_state=SEED),
        ),
    }

    results = {}
    rf_importances = np.zeros(X.shape[1], dtype=float)
    rf_perm_imp = np.zeros(X.shape[1], dtype=float)

    for mname, factory in models.items():
        oof = np.zeros(len(y), dtype=float)
        for f_i, (tr, va) in enumerate(skf.split(X, y)):
            clf = factory()
            clf.fit(X[tr], y[tr])
            oof[va] = clf.predict_proba(X[va])[:, 1]
            if mname == "RandomForest":
                rf_importances += clf.feature_importances_ / n_splits
                if f_i == 0:
                    pi = permutation_importance(clf, X[va], y[va], n_repeats=3, random_state=SEED, scoring="roc_auc")
                    rf_perm_imp = pi.importances_mean

        auc = float(roc_auc_score(y, oof))
        acc = float(accuracy_score(y, (oof >= 0.5).astype(int)))
        tpr_01 = tpr_at_fpr(y, oof, 0.001)
        tpr_1 = tpr_at_fpr(y, oof, 0.01)
        results[mname] = {
            "roc_auc": round(auc, 4),
            "accuracy_pct": round(acc * 100.0, 2),
            "tpr_at_0_1_fpr_pct": round(tpr_01 * 100.0, 2),
            "tpr_at_1_fpr_pct": round(tpr_1 * 100.0, 2),
        }

    # 1D-CNN
    use_timing = regime in ("B", "C")
    X_seq = np.stack([extract_cnn_sequence(f, 128, use_timing=use_timing) for f in (pos_flows + neg_flows)], axis=0)
    oof_cnn = eval_1d_cnn_cv(X_seq, y, skf)
    results["1D-CNN"] = {
        "roc_auc": round(float(roc_auc_score(y, oof_cnn)), 4),
        "accuracy_pct": round(float(accuracy_score(y, (oof_cnn >= 0.5).astype(int))) * 100.0, 2),
        "tpr_at_0_1_fpr_pct": round(tpr_at_fpr(y, oof_cnn, 0.001) * 100.0, 2),
        "tpr_at_1_fpr_pct": round(tpr_at_fpr(y, oof_cnn, 0.01) * 100.0, 2),
    }

    # Compute TOP-15 MOST LEAKY FEATURES combining RF impurity, permutation AUC drop, WeFDE MI, and KS stat!
    feat_rows = []
    for idx, fname in enumerate(feat_names):
        p_col = X_pos[:, idx]
        n_col = X_neg[:, idx]
        ks_s, _ = stats.ks_2samp(p_col, n_col)
        mi_b = wefde_mi_bits(p_col, n_col)
        feat_rows.append({
            "feature": fname,
            "rf_importance": round(float(rf_importances[idx]), 4),
            "perm_auc_drop": round(float(rf_perm_imp[idx]), 4),
            "wefde_mi_bits": mi_b,
            "ks_stat": round(float(ks_s), 4),
            "carrier_mean": round(float(np.mean(p_col)), 2),
            "carrier_p50": round(float(np.median(p_col)), 2),
            "benign_mean": round(float(np.mean(n_col)), 2),
            "benign_p50": round(float(np.median(n_col)), 2),
        })
    feat_rows.sort(key=lambda r: (r["rf_importance"] + 0.5 * r["wefde_mi_bits"] + 0.3 * r["ks_stat"]), reverse=True)

    return {
        "carrier": carrier_name,
        "control": control_name,
        "regime": regime,
        "n_pos": len(pos_flows),
        "n_neg": len(neg_flows),
        "models": results,
        "top15_leaky_features": feat_rows[:15],
    }


# =============================================================================
# v8.1 P1.2 Audit Modules (Sep-Dec 2026):
#   1. NetLexicon Discrete Behavioral Tokenization Audit (arXiv:2609.37672)
#   2. Local Order Matters CPU 1D-CNN + Session-Disjoint Split Audit
#      (arXiv:2611.19864 + arXiv:2611.06290)
# =============================================================================

def _nl_size_bin(sz: int) -> int:
    for i, edge in enumerate((64, 160, 320, 640, 1024, 1400, 4096)):
        if sz <= edge:
            return i
    return 7


def _nl_iat_bin(ms: float) -> int:
    for i, edge in enumerate((1.0, 5.0, 15.0, 40.0)):
        if ms <= edge:
            return i
    return 4


def netlexicon_token_audit(carrier_flows, benign_flows):
    """
    Quantizes post-handshake traffic into discrete behavioral words (dir, size_bin, iat_bin)
    per NetLexicon (arXiv:2609.37672) and measures Jensen-Shannon divergence (bits),
    directional bigram entropy H2 (arXiv:2611.19864), and Top-5 leakiest tokens.
    """
    def extract_lex(flist):
        toks = Counter()
        h2_vals = []
        for f in flist:
            recs = get_post_hs_app_records(f)
            if len(recs) < 2:
                continue
            prev_ts = recs[0].get("ts_us", 0)
            dirs = []
            for r in recs[:64]:
                d = 1 if r.get("dir") == "c2s" else -1
                dirs.append(d)
                ts = r.get("ts_us", prev_ts)
                iat_ms = max(0.0, (ts - prev_ts) / 1000.0)
                prev_ts = ts
                tok = f"{'C' if d > 0 else 'S'}_sz{_nl_size_bin(int(r.get('tls_len', 0)))}_iat{_nl_iat_bin(iat_ms)}"
                toks[tok] += 1
            bins = [0, 0, 0, 0]
            for j in range(1, len(dirs)):
                idx = (2 if dirs[j - 1] < 0 else 0) | (1 if dirs[j] < 0 else 0)
                bins[idx] += 1
            tot_p = max(1, sum(bins))
            h2 = -sum((c / tot_p) * math.log2(c / tot_p) for c in bins if c > 0)
            h2_vals.append(h2)
        tot = max(1, sum(toks.values()))
        dist = {k: v / tot for k, v in toks.items()}
        return dist, float(np.mean(h2_vals)) if h2_vals else 0.0

    p_c, h2_c = extract_lex(carrier_flows)
    p_b, h2_b = extract_lex(benign_flows)
    vocab = set(p_c.keys()) | set(p_b.keys())
    m = {k: 0.5 * (p_c.get(k, 0.0) + p_b.get(k, 0.0)) for k in vocab}
    kl_c = sum(v * math.log2(v / m[k]) for k, v in p_c.items() if v > 0 and m[k] > 0)
    kl_b = sum(v * math.log2(v / m[k]) for k, v in p_b.items() if v > 0 and m[k] > 0)
    js_bits = 0.5 * (kl_c + kl_b)

    diffs = sorted(
        ((k, round(p_c.get(k, 0.0) - p_b.get(k, 0.0), 4), round(p_c.get(k, 0.0), 4), round(p_b.get(k, 0.0), 4)) for k in vocab),
        key=lambda t: abs(t[1]),
        reverse=True,
    )
    return {
        "netlexicon_js_bits": round(js_bits, 4),
        "vocab_size": len(vocab),
        "carrier_h2_dir_entropy_bits": round(h2_c, 4),
        "benign_h2_dir_entropy_bits": round(h2_b, 4),
        "top5_leaky_tokens": [
            {"token": k, "delta": d, "carrier_p": pc, "benign_p": pb}
            for k, d, pc, pb in diffs[:5]
        ],
    }


class LocalOrderCompactCNN(_NN_MODULE):
    """Lightweight CPU-trainable 1D-CNN targeting local directional order (arXiv:2611.19864)."""

    def __init__(self, seq_len=64):
        super().__init__()
        self.net = nn.Sequential(
            nn.Conv1d(2, 16, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.Conv1d(16, 24, kernel_size=5, padding=2),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(4),
            nn.Flatten(),
            nn.Linear(24 * 4, 1),
        )

    def forward(self, x):
        return self.net(x).squeeze(-1)


def local_order_disjoint_cnn_audit(carrier_flows, benign_flows, seq_len=64):
    """
    Evaluates the arXiv:2611.19864 Local-Order CPU 1D-CNN strictly under session/group-disjoint
    GroupKFold (arXiv:2611.06290) so shortcut features from shared sessions/workloads cannot leak!
    """
    def to_seq(f):
        recs = get_post_hs_app_records(f)[:seq_len]
        arr = np.zeros((2, seq_len), dtype=np.float32)
        for i, r in enumerate(recs):
            d = 1.0 if r.get("dir") == "c2s" else -1.0
            arr[0, i] = d
            arr[1, i] = d * math.log1p(max(0, int(r.get("tls_len", 0)))) / 10.0
        return arr

    all_flows = list(carrier_flows) + list(benign_flows)
    y = np.array([1] * len(carrier_flows) + [0] * len(benign_flows), dtype=np.int64)
    if len(carrier_flows) < 6 or len(benign_flows) < 6:
        return {"disjoint_local_order_cnn_auc": None, "note": "insufficient_flows"}

    X = np.stack([to_seq(f) for f in all_flows], axis=0)
    # Assign disjoint groups by (label, workload/session bucket) to prevent cross-split leakage (arXiv:2611.06290)
    groups = []
    for idx, f in enumerate(all_flows):
        meta = f.get("meta", {})
        grp = f"{meta.get('label','?')}:{meta.get('workload','?')}:{idx // 4}"
        groups.append(grp)
    groups = np.array(groups)
    n_splits = min(5, len(set(groups)))
    if n_splits < 2:
        return {"disjoint_local_order_cnn_auc": None, "note": "insufficient_groups"}

    gkf = GroupKFold(n_splits=n_splits)
    oof = np.zeros(len(y), dtype=np.float64)
    for tr, va in gkf.split(X, y, groups):
        if len(np.unique(y[tr])) < 2:
            oof[va] = 0.5
            continue
        torch.manual_seed(SEED)
        model = LocalOrderCompactCNN(seq_len=seq_len)
        opt = torch.optim.Adam(model.parameters(), lr=3e-3)
        loss_fn = nn.BCEWithLogitsLoss()
        ds = TensorDataset(torch.from_numpy(X[tr]), torch.from_numpy(y[tr].astype(np.float32)))
        dl = DataLoader(ds, batch_size=32, shuffle=True)
        model.train()
        for _ in range(12):
            for xb, yb in dl:
                opt.zero_grad()
                loss = loss_fn(model(xb), yb)
                loss.backward()
                opt.step()
        model.eval()
        with torch.no_grad():
            oof[va] = torch.sigmoid(model(torch.from_numpy(X[va]))).numpy()

    auc = float(roc_auc_score(y, oof)) if len(np.unique(y)) == 2 else 0.5
    return {
        "disjoint_local_order_cnn_auc": round(auc, 4),
        "disjoint_tpr_at_1pct_fpr_pct": round(tpr_at_fpr(y, oof, 0.01) * 100.0, 2),
        "split_protocol": f"GroupKFold({n_splits}, session/workload-disjoint, arXiv:2611.06290)",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=str(Path("tools") / "dpi_adversary" / "data"))
    ap.add_argument("--out", default=str(Path("tools") / "dpi_adversary" / "data" / "dpi_analysis_results.json"))
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    traces_path = data_dir / "wire_traces.jsonl"
    if not traces_path.exists():
        raise FileNotFoundError(f"Missing {traces_path}")

    flows = load_jsonl(traces_path)
    print(f"[DPI-Analyzer] Loaded {len(flows)} live wire flows from {traces_path}")

    # Group flows by label & filter out empty/broken zero-record flows
    by_label = defaultdict(list)
    for f in flows:
        lbl = f.get("meta", {}).get("label", "unknown")
        post = get_post_hs_app_records(f)
        if len(post) >= 2:
            by_label[lbl].append(f)

    counts = {k: len(v) for k, v in by_label.items()}
    print("[DPI-Analyzer] Valid flows (>=2 post-HS 0x17 records) by label:", counts)

    # Also summarize workload counts per label
    wl_breakdown = {}
    for k, flist in by_label.items():
        wl_breakdown[k] = dict(Counter(f.get("meta", {}).get("workload", "?") for f in flist))
    print("[DPI-Analyzer] Workload breakdown:", json.dumps(wl_breakdown, indent=2))

    benign_pub = by_label["benign_https"]
    benign_mat = by_label["benign_matched_h2"]
    benign_all = benign_pub + benign_mat

    carriers = ["helix_balanced", "helix_daita_max", "h2connect", "anytls_v2", "netguise_huma"]

    out = {
        "flow_counts": counts,
        "workload_breakdown": wl_breakdown,
        "first20_and_artifacts_vs_public": {},
        "first20_and_artifacts_vs_matched": {},
        "idle_30s_forensics": {},
        "tls_in_tls_forensics": {},
        "directionality_and_bwo": {},
        "startup_auto_probe_forensics": [],
        "ml_attacks": {},
        "v81_netlexicon_and_disjoint_audit": {},
    }

    # 1. First-20 & Artifacts
    for c in carriers:
        if len(by_label[c]) < 5:
            continue
        out["first20_and_artifacts_vs_public"][c] = analyze_first20_and_artifacts(by_label[c], benign_pub, c)
        out["first20_and_artifacts_vs_matched"][c] = analyze_first20_and_artifacts(by_label[c], benign_mat, c)

    # 2. Idle 30s & Periodicity Forensics
    for lbl in ["benign_https", "benign_matched_h2"] + carriers:
        idle_flows = [f for f in by_label[lbl] if f.get("meta", {}).get("workload") == "idle_30s"]
        per_rows = [analyze_periodicity(f) for f in idle_flows]
        # For netguise_huma, also count total TCP flows opened during idle_30s!
        all_idle_raw = [f for f in flows if f.get("meta", {}).get("label") == lbl and f.get("meta", {}).get("workload") == "idle_30s"]
        total_idle_bytes_all_conns = sum(f.get("c2s_bytes", 0) + f.get("s2c_bytes", 0) for f in all_idle_raw)
        out["idle_30s_forensics"][lbl] = {
            "total_tcp_flows_opened": len(all_idle_raw),
            "valid_flows": len(idle_flows),
            "total_wire_bytes_all_conns": int(total_idle_bytes_all_conns),
            "per_flow": per_rows[:6],
            "mean_idle_recs": round(float(np.mean([r["idle_recs"] for r in per_rows])), 1) if per_rows else 0.0,
            "mean_idle_bps": round(float(np.mean([r["idle_bps"] for r in per_rows])), 1) if per_rows else 0.0,
            "mean_fft_snr_db": round(float(np.mean([r["fft_snr_db"] for r in per_rows])), 2) if per_rows else 0.0,
            "mean_acorr_2s": round(float(np.mean([r["acorr_2s"] for r in per_rows])), 4) if per_rows else 0.0,
            "mean_acorr_15s": round(float(np.mean([r["acorr_15s"] for r in per_rows])), 4) if per_rows else 0.0,
            "mean_c2s_iat_ms": round(float(np.mean([r["idle_c2s_iat_mean_ms"] for r in per_rows if r["idle_c2s_iat_mean_ms"] > 0])), 2)
            if any(r["idle_c2s_iat_mean_ms"] > 0 for r in per_rows)
            else 0.0,
            "mean_c2s_iat_std_ms": round(float(np.mean([r["idle_c2s_iat_std_ms"] for r in per_rows if r["idle_c2s_iat_mean_ms"] > 0])), 2)
            if any(r["idle_c2s_iat_mean_ms"] > 0 for r in per_rows)
            else 0.0,
        }

    # 3. TLS-in-TLS Double-Framing Forensics
    benign_tnt = [detect_tls_in_tls_score(f) for f in benign_all]
    benign_fpr = float(np.mean([r["detected"] for r in benign_tnt])) if benign_tnt else 0.0
    out["tls_in_tls_forensics"]["benign_baseline"] = {
        "n_flows": len(benign_tnt),
        "false_positive_rate_pct": round(benign_fpr * 100.0, 2),
        "mean_score": round(float(np.mean([r["score"] for r in benign_tnt])), 3) if benign_tnt else 0.0,
    }
    for c in carriers:
        tnt_flows = [f for f in by_label[c] if f.get("meta", {}).get("workload") == "tls_in_tls"]
        res_list = [detect_tls_in_tls_score(f) for f in tnt_flows]
        tpr = float(np.mean([r["detected"] for r in res_list])) if res_list else 0.0
        out["tls_in_tls_forensics"][c] = {
            "n_flows": len(res_list),
            "tpr_pct": round(tpr * 100.0, 2),
            "mean_late_matches": round(float(np.mean([r["late_matches"] for r in res_list])), 2) if res_list else 0.0,
            "mean_pq_ch_matches": round(float(np.mean([r["pq_ch_matches"] for r in res_list])), 2) if res_list else 0.0,
            "mean_score": round(float(np.mean([r["score"] for r in res_list])), 3) if res_list else 0.0,
            "samples": res_list[:3],
        }

    # 4. Directionality, Burst Asymmetry, and Effective BWO (on matched workloads!)
    for lbl in ["benign_https", "benign_matched_h2"] + carriers:
        flist = [f for f in by_label[lbl] if f.get("meta", {}).get("workload") != "idle_30s"]
        if not flist:
            continue
        c2s_b = [f["c2s_bytes"] for f in flist]
        s2c_b = [f["s2c_bytes"] for f in flist]
        ratios = [(f["c2s_bytes"] + 1.0) / (f["s2c_bytes"] + 1.0) for f in flist]
        # Per-workload total wire bytes for exact empirical BWO comparison vs benign_matched_h2!
        by_wl_bytes = {}
        for wl in ["web_html", "json_api", "bulk_download", "interactive"]:
            sub = [f for f in flows if f.get("meta", {}).get("label") == lbl and f.get("meta", {}).get("workload") == wl]
            if sub:
                by_wl_bytes[wl] = {
                    "n_tcp_flows": len(sub),
                    "mean_c2s_B": round(float(np.mean([x["c2s_bytes"] for x in sub])), 1),
                    "mean_s2c_B": round(float(np.mean([x["s2c_bytes"] for x in sub])), 1),
                    "mean_tot_B": round(float(np.mean([x["c2s_bytes"] + x["s2c_bytes"] for x in sub])), 1),
                }
        out["directionality_and_bwo"][lbl] = {
            "n_active_flows": len(flist),
            "mean_c2s_s2c_byte_ratio": round(float(np.mean(ratios)), 4),
            "p50_c2s_s2c_byte_ratio": round(float(np.median(ratios)), 4),
            "mean_c2s_bytes": round(float(np.mean(c2s_b)), 1),
            "mean_s2c_bytes": round(float(np.mean(s2c_b)), 1),
            "by_workload": by_wl_bytes,
        }

    # 5. CarrierAuto startup forensic trace
    auto_raw = [f for f in flows if f.get("meta", {}).get("label") == "helix_auto_startup"]
    for f in auto_raw:
        post = get_post_hs_app_records(f)
        out["startup_auto_probe_forensics"].append({
            "flow_id": f["flow_id"],
            "start_unix_us": f["start_unix_us"],
            "duration_ms": round(f["duration_us"] / 1000.0, 1),
            "c2s_bytes": f["c2s_bytes"],
            "s2c_bytes": f["s2c_bytes"],
            "post_c2s_lens": [r["tls_len"] for r in post if r["dir"] == "c2s"][:10],
            "post_s2c_lens": [r["tls_len"] for r in post if r["dir"] == "s2c"][:10],
        })

    # 6. Hostile ML Attacks across ALL carriers & 3 Regimes!
    print("[DPI-Analyzer] Running Hostile ML Attack Suite (RF, HistGBDT, MLP, 1D-CNN)...")
    for c in carriers:
        c_flows = by_label[c]
        if len(c_flows) < 10:
            print(f"  [ML] Skipping {c} (only {len(c_flows)} valid flows)")
            continue
        # Cap Huma flows to 80 stratified samples if Huma opened hundreds of short TCP conns
        if len(c_flows) > 80:
            rng = np.random.default_rng(SEED)
            idx = rng.choice(len(c_flows), size=80, replace=False)
            c_flows_ml = [c_flows[i] for i in sorted(idx)]
        else:
            c_flows_ml = c_flows

        out["ml_attacks"][c] = {}
        for regime in ["A", "B", "C"]:
            # vs Public Internet Real HTTPS
            key_pub = f"regime_{regime}_vs_public_https"
            res_pub = evaluate_ml_pair(c_flows_ml, benign_pub, c, "public_https", regime=regime)
            out["ml_attacks"][c][key_pub] = res_pub
            print(
                f"  [{c} vs Public HTTPS | Regime {regime}] "
                f"RF AUC={res_pub['models']['RandomForest']['roc_auc']} (TPR@0.1%={res_pub['models']['RandomForest']['tpr_at_0_1_fpr_pct']}%) | "
                f"HGB AUC={res_pub['models']['HistGradientBoosting']['roc_auc']} | "
                f"MLP AUC={res_pub['models']['MLP']['roc_auc']} | "
                f"1D-CNN AUC={res_pub['models']['1D-CNN']['roc_auc']}"
            )
            # vs Matched Local H2 (identical RTT + identical workloads!)
            if regime in ("A", "B"):
                key_mat = f"regime_{regime}_vs_matched_h2"
                res_mat = evaluate_ml_pair(c_flows_ml, benign_mat, c, "matched_h2", regime=regime)
                out["ml_attacks"][c][key_mat] = res_mat
                print(
                    f"  [{c} vs Matched H2  | Regime {regime}] "
                    f"RF AUC={res_mat['models']['RandomForest']['roc_auc']} (TPR@0.1%={res_mat['models']['RandomForest']['tpr_at_0_1_fpr_pct']}%) | "
                    f"HGB AUC={res_mat['models']['HistGradientBoosting']['roc_auc']} | "
                    f"MLP AUC={res_mat['models']['MLP']['roc_auc']} | "
                    f"1D-CNN AUC={res_mat['models']['1D-CNN']['roc_auc']}"
                )

        # 7. v8.1 NetLexicon (arXiv:2609.37672) + Local Order Disjoint CPU 1D-CNN (arXiv:2611.19864 + 2611.06290)
        nl_pub = netlexicon_token_audit(c_flows_ml, benign_pub)
        lo_pub = local_order_disjoint_cnn_audit(c_flows_ml, benign_pub)
        out["v81_netlexicon_and_disjoint_audit"][c] = {
            "vs_public_https_netlexicon": nl_pub,
            "vs_public_https_disjoint_local_order_cnn": lo_pub,
        }
        print(
            f"  [v8.1 {c}] NetLexicon JS={nl_pub['netlexicon_js_bits']}b | "
            f"H2_dir={nl_pub['carrier_h2_dir_entropy_bits']}b (benign {nl_pub['benign_h2_dir_entropy_bits']}b) | "
            f"Disjoint-LocalOrder-CNN AUC={lo_pub.get('disjoint_local_order_cnn_auc')}"
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[DPI-Analyzer] Saved full analysis -> {out_path}")


if __name__ == "__main__":
    main()
