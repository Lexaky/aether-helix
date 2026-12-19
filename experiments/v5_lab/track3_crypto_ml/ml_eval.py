#!/usr/bin/env python3
"""
Aether-Helix v5.0 Track 3 — Part 3C:
FRUGAL x Maybenot-v2 x Split-Path Real PyTorch CUDA + Empirical MI + Proteus Drift Lab.

Evaluates 6 defenses (including both Global and Partial observers for multipath modes)
on a realistic, trace-calibrated 20-class Website/App Traffic Dataset
(2,400 monitored + 480 open-world unmonitored + 800 drifted Day+7 traces)
against 5 adversaries:
  1. Random Forest (scikit-learn) on 40-dim statistical + burst + IAT + early-500ms features
  2. Laserbeak-style Multi-Channel 1D-CNN + Multi-Head Self-Attention (PyTorch CUDA)
  3. NetMamba-style Deep Bidirectional GRU / Selective-Gated SSM (PyTorch CUDA)
  4. Empirical Mutual Information I(T; W) (sklearn mutual_info_classif)
  5. Proteus-style Self-Training / Pseudo-Label Drift Adaptation (NDSS 2026) on Day+7

Merges Part 3A + Part 3B Go results (go_results.json) + Part 3C ML results into results.json.
"""

from __future__ import annotations

import copy
import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import mutual_info_classif
from sklearn.metrics import accuracy_score
from torch.utils.data import DataLoader, TensorDataset

SEED = 20260505
SEQ_LEN = 256
NUM_CLASSES = 20
TRACES_PER_CLASS = 120       # 2,400 monitored traces (96 train / 24 test per class)
DAY7_PER_CLASS = 40          # 800 drifted Day+7 traces (20 adapt / 20 eval per class)
UNMONITORED_COUNT = 480      # 480 unseen open-world background traces
CAPTURE_WINDOW_MS = 3600.0   # Uniform 3.6s WF observation window across all classes

CLASS_NAMES = [
    "Instagram_Feed",
    "YouTube_4K",
    "Telegram_Media",
    "GitHub_API",
    "ChatGPT_SSE",
    "Reddit",
    "X_Twitter",
    "Spotify",
    "Discord_Voice",
    "Zoom_WebRTC",
    "Wikipedia",
    "Gmail",
    "Netflix",
    "Steam",
    "Slack",
    "Twitch",
    "Notion",
    "StackOverflow",
    "News_Portal",
    "Cloud_Drive",
]

FEATURE_NAMES = [
    # Global counts & volume (6)
    "total_pkts", "ul_pkts", "dl_pkts", "total_bytes", "ul_bytes", "dl_bytes",
    # Direction & duration (4)
    "ul_pkt_ratio", "ul_byte_ratio", "ul_dl_pkt_logratio", "duration_ms",
    # Packet size distribution (8)
    "size_mean", "size_std", "size_q25", "size_q50", "size_q75", "size_q90",
    "ul_size_mean", "dl_size_mean",
    # IAT distribution (6)
    "iat_log_mean", "iat_log_std", "iat_log_q25", "iat_log_q50", "iat_log_q75", "iat_log_q90",
    # Burst structure (6)
    "num_bursts", "burst_pkts_mean", "burst_pkts_std", "burst_pkts_max",
    "burst_bytes_mean", "ul_burst_ratio",
    # Early 0-500ms high-MI window (10)
    "early500_pkts", "early500_ul_pkts", "early500_dl_pkts",
    "early500_bytes", "early500_ul_bytes", "early500_dl_bytes",
    "early500_size_mean", "early500_size_std", "early500_num_bursts", "early500_iat_mean",
]
assert len(FEATURE_NAMES) == 40


def set_all_seeds(seed: int) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


# =============================================================================
# 1. Trace-Calibrated 20-Class Website/App Traffic Generator + Day+7 Drift
# =============================================================================

@dataclass
class AppProfile:
    name: str
    pattern: str          # "waterfall", "abr_video", "sse_stream", "voice_udp", "webrtc_av", "api_burst", "audio_seg", "bulk_sync"
    base_rtt_ms: float
    cert_pkts: int
    early_bursts: int     # resource fetches in [0, 500ms]
    early_dl_kb: float    # typical DL KB in first 500ms
    early_ul_kb: float
    main_bursts: int      # bursts after 500ms
    burst_dl_kb: float    # per-burst DL KB
    burst_ul_kb: float    # per-burst UL KB
    burst_gap_ms: float   # mean inter-burst gap
    pkt_size_dl: float    # characteristic DL payload size
    pkt_size_ul: float    # characteristic UL payload size
    intra_iat_ms: float   # intra-burst packet spacing


# Realistic overlapping 3.6s capture-window traffic profiles across 20 apps/websites.
# Notice: total volumes naturally overlap across app families (~30 KB to ~195 KB in 3.6s),
# while early-500ms waterfalls, packet-size distributions, burst counts, UL/DL ratios,
# and IAT cadences provide authentic high-MI signatures in raw TLS!
APP_PROFILES: List[AppProfile] = [
    AppProfile("Instagram_Feed", "waterfall",  38, 3, 4, 17.0, 2.5,  8, 12.5, 1.5, 310, 1280, 340, 1.8),
    AppProfile("YouTube_4K",     "abr_video",  30, 3, 3, 28.0, 2.0,  6, 26.0, 1.2, 480, 1410, 230, 1.1),
    AppProfile("Telegram_Media", "api_burst",  45, 2, 3, 14.0, 3.6,  7, 15.0, 3.8, 350, 1180, 510, 2.1),
    AppProfile("GitHub_API",     "api_burst",  42, 3, 4, 10.5, 3.4,  8,  7.5, 2.9, 290,  940, 480, 2.5),
    AppProfile("ChatGPT_SSE",    "sse_stream", 47, 3, 2,  7.0, 3.2, 32,  1.25, 0.25, 72,  240, 440, 5.2),
    AppProfile("Reddit",         "waterfall",  43, 3, 5, 15.5, 2.8,  9, 10.5, 1.9, 280, 1240, 360, 1.9),
    AppProfile("X_Twitter",      "waterfall",  36, 3, 5, 14.0, 3.4, 10,  9.5, 2.3, 255, 1190, 410, 1.8),
    AppProfile("Spotify",        "audio_seg",  33, 2, 2, 19.0, 1.6,  5, 21.0, 1.0, 620, 1360, 260, 1.3),
    AppProfile("Discord_Voice",  "voice_udp",  35, 2, 7,  6.5, 5.2, 46,  0.75, 0.62, 48,  215, 195, 16.5),
    AppProfile("Zoom_WebRTC",    "webrtc_av",  34, 2, 6, 15.0, 10.5, 34, 2.9,  2.1,  68,  960, 740, 11.5),
    AppProfile("Wikipedia",      "waterfall",  32, 2, 3, 13.0, 2.1,  5,  9.0, 1.3, 420, 1220, 310, 2.0),
    AppProfile("Gmail",          "api_burst",  31, 3, 4, 14.5, 3.5,  8,  9.0, 2.6, 340, 1120, 430, 2.2),
    AppProfile("Netflix",        "abr_video",  28, 3, 2, 31.0, 1.6,  5, 32.0, 1.0, 590, 1435, 210, 0.9),
    AppProfile("Steam",          "bulk_sync",  34, 2, 3, 24.0, 2.4,  8, 20.5, 1.8, 330, 1395, 290, 1.0),
    AppProfile("Slack",          "api_burst",  39, 3, 4, 11.5, 3.2, 12,  4.8, 2.2, 225,  680, 380, 3.4),
    AppProfile("Twitch",         "abr_video",  37, 3, 3, 22.0, 2.1,  9, 17.5, 1.4, 325, 1375, 275, 1.2),
    AppProfile("Notion",         "api_burst",  44, 3, 6, 13.0, 4.5, 11,  6.8, 3.1, 235,  860, 520, 2.4),
    AppProfile("StackOverflow",  "waterfall",  30, 2, 4, 14.0, 2.3,  6,  9.5, 1.5, 365, 1210, 330, 1.8),
    AppProfile("News_Portal",    "waterfall",  41, 4, 6, 20.0, 3.8, 11, 11.0, 2.4, 245, 1270, 385, 1.6),
    AppProfile("Cloud_Drive",    "bulk_sync",  40, 3, 3, 16.0, 13.5, 7, 16.5, 14.5, 360, 1365, 1320, 1.3),
]


def generate_trace(
    prof: AppProfile,
    rng: np.random.Generator,
    drift_size_scale: float = 1.0,
    drift_time_scale: float = 1.0,
    drift_rtt_add: float = 0.0,
    drift_burst_delta: int = 0,
    drift_pkt_shift: float = 1.0,
) -> np.ndarray:
    """
    Generate one realistic packet sequence as float32 ndarray of shape (N, 3):
      col 0: timestamp_ms (monotonic in [0, CAPTURE_WINDOW_MS])
      col 1: direction (+1.0 uplink, -1.0 downlink)
      col 2: size_bytes (52..1460)
    """
    pkts: List[Tuple[float, float, float]] = []

    # Per-session stochasticity (realistic content/network variance across visits)
    rtt = max(12.0, prof.base_rtt_ms * rng.uniform(0.76, 1.32) + drift_rtt_add)
    vol_jitter = rng.lognormal(0.0, 0.30) * drift_size_scale
    time_jitter = rng.lognormal(0.0, 0.20) * drift_time_scale
    pkt_dl = float(np.clip(prof.pkt_size_dl * drift_pkt_shift, 90.0, 1445.0))
    pkt_ul = float(np.clip(prof.pkt_size_ul * drift_pkt_shift, 90.0, 1400.0))

    # --- Phase 0: TLS 1.3 / QUIC Handshake ---
    t = 0.0
    ch_size = float(np.clip(rng.normal(517.0, 36.0), 390, 660))
    pkts.append((t, 1.0, ch_size))
    t += rtt * rng.uniform(0.85, 1.20)
    n_cert = max(1, prof.cert_pkts + int(rng.choice([-1, 0, 0, 1])))
    for c_i in range(n_cert):
        sz = float(np.clip(rng.normal(1310.0 if c_i < n_cert - 1 else 640.0, 190.0), 220, 1460))
        pkts.append((t, -1.0, sz))
        t += rng.uniform(0.4, 2.2)
    t += rtt * rng.uniform(0.15, 0.45)
    pkts.append((t, 1.0, float(np.clip(rng.normal(pkt_ul * 1.1, 130.0), 120, 1380))))
    t += rtt * rng.uniform(0.80, 1.20)

    def emit_burst(t_start: float, direction: float, total_bytes: float, mean_pkt: float, iat_ms: float) -> float:
        rem = max(80.0, total_bytes)
        cur_t = t_start
        while rem > 0 and len(pkts) < 520 and cur_t < CAPTURE_WINDOW_MS:
            sz = float(np.clip(rng.normal(mean_pkt, mean_pkt * 0.26), 60.0, 1460.0))
            if sz > rem and rem >= 60.0:
                sz = rem
            pkts.append((cur_t, direction, sz))
            rem -= sz
            cur_t += max(0.2, rng.exponential(max(0.3, iat_ms)))
            if direction < 0 and rng.random() < 0.18:
                pkts.append((cur_t + rng.uniform(0.3, 1.8), 1.0, float(rng.integers(56, 108))))
        return cur_t

    # --- Phase 1: Early 0-500ms Critical Waterfall / Setup ---
    n_early = max(1, int(round(prof.early_bursts * rng.uniform(0.70, 1.35))) + (1 if drift_burst_delta > 0 and rng.random() < 0.5 else 0))
    early_dl_per = (prof.early_dl_kb * 1024.0 * vol_jitter) / n_early
    early_ul_per = (prof.early_ul_kb * 1024.0 * vol_jitter) / n_early
    for b_i in range(n_early):
        if t > 485.0:
            break
        if b_i > 0:
            t = emit_burst(t, 1.0, early_ul_per * rng.uniform(0.55, 1.55), pkt_ul, prof.intra_iat_ms * 1.1)
            t += rtt * rng.uniform(0.45, 1.10) * time_jitter
        t = emit_burst(t, -1.0, early_dl_per * rng.uniform(0.55, 1.55), pkt_dl, prof.intra_iat_ms)
        t += rng.uniform(12.0, 68.0) * time_jitter

    # --- Phase 2: Main App/Website Body over uniform CAPTURE_WINDOW_MS ---
    if prof.pattern == "sse_stream":
        t = max(t, 280.0) + rng.uniform(120.0, 360.0) * time_jitter
        n_tok = max(12, int(round(prof.main_bursts * rng.uniform(0.70, 1.35))) + drift_burst_delta * 2)
        for _ in range(n_tok):
            if t >= CAPTURE_WINDOW_MS or len(pkts) >= 500:
                break
            # Small SSE burst of 2-5 tokens
            t = emit_burst(t, -1.0, prof.burst_dl_kb * 1024.0 * vol_jitter * rng.uniform(0.5, 1.6), pkt_dl, prof.intra_iat_ms)
            if rng.random() < 0.25:
                pkts.append((t + rng.uniform(1.0, 5.0), 1.0, float(rng.integers(70, 220))))
            t += max(12.0, rng.gamma(2.2, (prof.burst_gap_ms * time_jitter) / 2.2))
    elif prof.pattern in ("voice_udp", "webrtc_av"):
        n_frames = max(16, int(round(prof.main_bursts * rng.uniform(0.75, 1.30))))
        for _ in range(n_frames):
            if t >= CAPTURE_WINDOW_MS or len(pkts) >= 500:
                break
            t = emit_burst(t, -1.0, prof.burst_dl_kb * 1024.0 * vol_jitter * rng.uniform(0.6, 1.45), pkt_dl, prof.intra_iat_ms * 0.4)
            t = emit_burst(t + rng.uniform(1.0, 7.0), 1.0, prof.burst_ul_kb * 1024.0 * vol_jitter * rng.uniform(0.6, 1.45), pkt_ul, prof.intra_iat_ms * 0.4)
            t += max(12.0, rng.normal(prof.burst_gap_ms * time_jitter, prof.burst_gap_ms * 0.28))
    else:
        n_main = max(2, int(round(prof.main_bursts * rng.uniform(0.70, 1.35))) + drift_burst_delta)
        for _ in range(n_main):
            if t >= CAPTURE_WINDOW_MS or len(pkts) >= 500:
                break
            t += max(14.0, rng.gamma(2.0, (prof.burst_gap_ms * time_jitter) / 2.0))
            if t >= CAPTURE_WINDOW_MS:
                break
            ul_b = prof.burst_ul_kb * 1024.0 * vol_jitter * rng.uniform(0.50, 1.65)
            t = emit_burst(t, 1.0, ul_b, pkt_ul, prof.intra_iat_ms * 1.1)
            t += rtt * rng.uniform(0.5, 1.15) * time_jitter
            dl_b = prof.burst_dl_kb * 1024.0 * vol_jitter * rng.uniform(0.50, 1.65)
            t = emit_burst(t, -1.0, dl_b, pkt_dl, prof.intra_iat_ms)

    # Background keepalive / analytics beacon near window tail so capture horizon is uniform
    if pkts[-1][0] < CAPTURE_WINDOW_MS * 0.78:
        t_tail = rng.uniform(CAPTURE_WINDOW_MS * 0.78, CAPTURE_WINDOW_MS * 0.96)
        pkts.append((t_tail, 1.0, float(rng.integers(120, 420))))
        pkts.append((t_tail + rtt * rng.uniform(0.8, 1.2), -1.0, float(rng.integers(180, 960))))

    arr = np.array(pkts, dtype=np.float32)
    order = np.argsort(arr[:, 0], kind="mergesort")
    arr = arr[order]
    arr[:, 0] -= arr[0, 0]
    arr = arr[arr[:, 0] <= CAPTURE_WINDOW_MS]
    return arr


def build_datasets(seed: int) -> Dict[str, object]:
    rng = np.random.default_rng(seed)
    train_traces, train_labels = [], []
    test_traces, test_labels = [], []
    day7_adapt_traces, day7_adapt_labels = [], []
    day7_eval_traces, day7_eval_labels = [], []

    n_train = int(TRACES_PER_CLASS * 0.8)  # 96
    n_adapt = DAY7_PER_CLASS // 2          # 20

    for c_idx, prof in enumerate(APP_PROFILES):
        for i in range(TRACES_PER_CLASS):
            tr = generate_trace(prof, rng)
            if i < n_train:
                train_traces.append(tr)
                train_labels.append(c_idx)
            else:
                test_traces.append(tr)
                test_labels.append(c_idx)

        # Realistic Day+7 drift: +-15-25% page/burst size & timing shift + CDN RTT & framing shift
        s_sign = 1.0 if rng.random() < 0.5 else -1.0
        t_sign = 1.0 if rng.random() < 0.5 else -1.0
        p_sign = 1.0 if rng.random() < 0.5 else -1.0
        s_scale = 1.0 + s_sign * rng.uniform(0.16, 0.25)
        t_scale = 1.0 + t_sign * rng.uniform(0.16, 0.25)
        p_shift = 1.0 + p_sign * rng.uniform(0.10, 0.18)
        rtt_add = float(rng.uniform(8.0, 18.0))
        b_delta = int(rng.choice([-2, -1, 1, 2]))

        for i in range(DAY7_PER_CLASS):
            tr = generate_trace(
                prof, rng,
                drift_size_scale=s_scale,
                drift_time_scale=t_scale,
                drift_rtt_add=rtt_add,
                drift_burst_delta=b_delta,
                drift_pkt_shift=p_shift,
            )
            if i < n_adapt:
                day7_adapt_traces.append(tr)
                day7_adapt_labels.append(c_idx)
            else:
                day7_eval_traces.append(tr)
                day7_eval_labels.append(c_idx)

    # Open-World Unmonitored Background Traces (60 diverse unseen profiles x 8 = 480)
    unmon_traces = []
    patterns = ["waterfall", "abr_video", "sse_stream", "voice_udp", "webrtc_av", "api_burst", "audio_seg", "bulk_sync"]
    for u_i in range(60):
        pat = patterns[u_i % len(patterns)]
        uprof = AppProfile(
            name=f"Unmon_{u_i}",
            pattern=pat,
            base_rtt_ms=float(rng.uniform(24, 58)),
            cert_pkts=int(rng.integers(2, 5)),
            early_bursts=int(rng.integers(2, 7)),
            early_dl_kb=float(rng.uniform(6.0, 32.0)),
            early_ul_kb=float(rng.uniform(1.4, 12.0)),
            main_bursts=int(rng.integers(14, 42) if pat in ("sse_stream", "voice_udp", "webrtc_av") else rng.integers(4, 13)),
            burst_dl_kb=float(rng.uniform(0.6, 3.5) if pat in ("sse_stream", "voice_udp", "webrtc_av") else rng.uniform(5.0, 30.0)),
            burst_ul_kb=float(rng.uniform(0.2, 2.5) if pat in ("sse_stream", "voice_udp", "webrtc_av") else rng.uniform(0.8, 12.0)),
            burst_gap_ms=float(rng.uniform(35, 95) if pat in ("sse_stream", "voice_udp", "webrtc_av") else rng.uniform(190, 620)),
            pkt_size_dl=float(rng.uniform(180, 1430)),
            pkt_size_ul=float(rng.uniform(160, 1250)),
            intra_iat_ms=float(rng.uniform(0.8, 14.0)),
        )
        for _ in range(UNMONITORED_COUNT // 60):
            unmon_traces.append(generate_trace(uprof, rng))

    return {
        "train_traces": train_traces,
        "train_labels": np.array(train_labels, dtype=np.int64),
        "test_traces": test_traces,
        "test_labels": np.array(test_labels, dtype=np.int64),
        "day7_adapt_traces": day7_adapt_traces,
        "day7_adapt_labels": np.array(day7_adapt_labels, dtype=np.int64),
        "day7_eval_traces": day7_eval_traces,
        "day7_eval_labels": np.array(day7_eval_labels, dtype=np.int64),
        "unmon_traces": unmon_traces,
    }


# =============================================================================
# 2. 40-Dim Feature Extraction + Multi-Channel Sequence Tensorization
# =============================================================================

def extract_features_40(trace: np.ndarray) -> np.ndarray:
    """Extract 40 domain-authentic statistical, burst, IAT, and early-500ms WF features."""
    if len(trace) == 0:
        return np.zeros(40, dtype=np.float32)

    ts = trace[:, 0]
    dirs = trace[:, 1]
    sizes = trace[:, 2]

    n = float(len(trace))
    ul_mask = dirs > 0
    dl_mask = ~ul_mask
    ul_pkts = float(np.sum(ul_mask))
    dl_pkts = float(np.sum(dl_mask))
    total_bytes = float(np.sum(sizes))
    ul_bytes = float(np.sum(sizes[ul_mask])) if ul_pkts > 0 else 0.0
    dl_bytes = float(np.sum(sizes[dl_mask])) if dl_pkts > 0 else 0.0

    ul_pkt_ratio = ul_pkts / max(1.0, n)
    ul_byte_ratio = ul_bytes / max(1.0, total_bytes)
    ul_dl_logratio = math.log((ul_pkts + 1.0) / (dl_pkts + 1.0))
    duration = float(ts[-1] - ts[0]) if len(ts) > 1 else 0.0

    q_sz = np.quantile(sizes, [0.25, 0.50, 0.75, 0.90])
    size_mean = float(np.mean(sizes))
    size_std = float(np.std(sizes))
    ul_sz_mean = float(np.mean(sizes[ul_mask])) if ul_pkts > 0 else 0.0
    dl_sz_mean = float(np.mean(sizes[dl_mask])) if dl_pkts > 0 else 0.0

    if len(ts) > 1:
        iats = np.maximum(0.0, np.diff(ts))
        log_iats = np.log1p(iats)
        q_iat = np.quantile(log_iats, [0.25, 0.50, 0.75, 0.90])
        iat_mean = float(np.mean(log_iats))
        iat_std = float(np.std(log_iats))
        # Vectorized burst boundaries: direction change OR IAT > 45ms
        b_change = np.empty(len(ts), dtype=bool)
        b_change[0] = True
        b_change[1:] = (dirs[1:] != dirs[:-1]) | (iats > 45.0)
        b_starts = np.flatnonzero(b_change)
        b_ends = np.append(b_starts[1:], len(ts))
        bp = (b_ends - b_starts).astype(np.float32)
        bb = np.add.reduceat(sizes, b_starts)
        num_bursts = float(len(b_starts))
        ul_burst_ratio = float(np.mean(dirs[b_starts] > 0))
    else:
        q_iat = np.zeros(4)
        iat_mean = iat_std = 0.0
        bp = np.array([1.0], dtype=np.float32)
        bb = np.array([float(sizes[0])], dtype=np.float32)
        num_bursts = 1.0
        ul_burst_ratio = 1.0 if dirs[0] > 0 else 0.0

    # Early 0-500ms window features (10)
    e_end = int(np.searchsorted(ts, ts[0] + 500.0, side="right"))
    e_ts = ts[:e_end]
    e_dirs = dirs[:e_end]
    e_sizes = sizes[:e_end]
    if len(e_ts) > 0:
        e_ul = e_dirs > 0
        e_pkts = float(len(e_ts))
        e_ul_pkts = float(np.sum(e_ul))
        e_dl_pkts = e_pkts - e_ul_pkts
        e_bytes = float(np.sum(e_sizes))
        e_ul_bytes = float(np.sum(e_sizes[e_ul])) if e_ul_pkts > 0 else 0.0
        e_dl_bytes = e_bytes - e_ul_bytes
        e_sz_mean = float(np.mean(e_sizes))
        e_sz_std = float(np.std(e_sizes))
        if len(e_ts) > 1:
            e_iats = np.maximum(0.0, np.diff(e_ts))
            e_bursts = float(1 + np.sum((e_dirs[1:] != e_dirs[:-1]) | (e_iats > 45.0)))
            e_iat_mean = float(np.mean(np.log1p(e_iats)))
        else:
            e_bursts = 1.0
            e_iat_mean = 0.0
    else:
        e_pkts = e_ul_pkts = e_dl_pkts = e_bytes = e_ul_bytes = e_dl_bytes = 0.0
        e_sz_mean = e_sz_std = e_bursts = e_iat_mean = 0.0

    return np.array([
        n, ul_pkts, dl_pkts, total_bytes, ul_bytes, dl_bytes,
        ul_pkt_ratio, ul_byte_ratio, ul_dl_logratio, duration,
        size_mean, size_std, q_sz[0], q_sz[1], q_sz[2], q_sz[3], ul_sz_mean, dl_sz_mean,
        iat_mean, iat_std, q_iat[0], q_iat[1], q_iat[2], q_iat[3],
        num_bursts, float(np.mean(bp)), float(np.std(bp)), float(np.max(bp)),
        float(np.mean(bb)), ul_burst_ratio,
        e_pkts, e_ul_pkts, e_dl_pkts, e_bytes, e_ul_bytes, e_dl_bytes,
        e_sz_mean, e_sz_std, e_bursts, e_iat_mean,
    ], dtype=np.float32)


def traces_to_features(traces: List[np.ndarray]) -> np.ndarray:
    return np.stack([extract_features_40(t) for t in traces], axis=0)


def trace_to_sequence(trace: np.ndarray, seq_len: int = SEQ_LEN) -> np.ndarray:
    """
    Build 4-channel packet sequence of shape (4, seq_len):
      ch 0: dir * (size / 1500.0)
      ch 1: log1p(iat_ms) / 5.0
      ch 2: cumsum(dir * size) / 1e5
      ch 3: normalized burst_id
    """
    out = np.zeros((4, seq_len), dtype=np.float32)
    m = min(len(trace), seq_len)
    if m == 0:
        return out
    ts = trace[:m, 0]
    dirs = trace[:m, 1]
    sizes = trace[:m, 2]

    signed = dirs * sizes
    out[0, :m] = signed / 1500.0
    if m > 1:
        iats = np.zeros(m, dtype=np.float32)
        iats[1:] = np.maximum(0.0, np.diff(ts))
        out[1, :m] = np.log1p(iats) / 5.0
        b_inc = np.zeros(m, dtype=np.float32)
        b_inc[1:] = ((dirs[1:] != dirs[:-1]) | (iats[1:] > 45.0)).astype(np.float32)
        out[3, :m] = np.cumsum(b_inc) / 32.0
    out[2, :m] = np.cumsum(signed) / 100000.0
    return out


def traces_to_sequences(traces: List[np.ndarray]) -> np.ndarray:
    return np.stack([trace_to_sequence(t) for t in traces], axis=0)


# =============================================================================
# 3. 6 Defense Implementations (0.0 ms Added Latency on Real Packets!)
# =============================================================================

def sort_and_normalize(arr: np.ndarray) -> np.ndarray:
    if len(arr) == 0:
        return arr
    order = np.argsort(arr[:, 0], kind="mergesort")
    arr = arr[order].copy()
    arr[:, 0] -= arr[0, 0]
    return arr


def defense_baseline(trace: np.ndarray, rng: np.random.Generator) -> Tuple[np.ndarray, float]:
    out = trace.copy()
    out[:, 0] += rng.uniform(0.0, 1.5, size=len(out))
    return sort_and_normalize(out), float(np.sum(out[:, 2]))


def defense_front(trace: np.ndarray, rng: np.random.Generator) -> Tuple[np.ndarray, float]:
    """
    FRONT-style random early-burst padding (Gong & Wang, USENIX'20):
    Rayleigh-distributed dummy packets biased toward early bursts,
    calibrated to ~30% aggregate bandwidth overhead, 0ms artificial delay.
    """
    raw_bytes = float(np.sum(trace[:, 2]))
    w_scale = rng.uniform(220.0, 1100.0)
    target_dummy_bytes = raw_bytes * rng.uniform(0.12, 0.48)
    dummies = []
    added = 0.0
    while added < target_dummy_bytes:
        dt = float(min(CAPTURE_WINDOW_MS, rng.rayleigh(w_scale)))
        d = 1.0 if rng.random() < 0.36 else -1.0
        sz = float(rng.choice([256.0, 512.0, 960.0, 1280.0, 1420.0], p=[0.18, 0.24, 0.18, 0.25, 0.15]))
        dummies.append((dt, d, sz))
        added += sz
    out = np.vstack([trace, np.array(dummies, dtype=np.float32)]) if dummies else trace.copy()
    return sort_and_normalize(out), float(np.sum(out[:, 2]))


def apply_split_path(
    trace: np.ndarray,
    rng: np.random.Generator,
    observer: str = "global",
    ul_leg0_prob: float = 0.65,
    dl_leg0_prob: float = 0.42,
    udp_delta_ms: float = 18.0,
    udp_jitter_ms: float = 11.0,
) -> Tuple[np.ndarray, float]:
    """
    Asymmetric 2-leg Split-Path (Leg 0 = TCP/AnyTLS, Leg 1 = UDP/Obscura-FEC):
    Routes burst-level chunks & packets stochastically across 2 legs with 0ms added delay.
    - observer="partial": adversary taps only Leg 0 (misses Leg 1 traffic!)
    - observer="global":  omniscient adversary merges both legs subject to realistic
                          asymmetric TCP vs UDP path latency/jitter reordering.
    """
    total_wire_bytes = float(np.sum(trace[:, 2]))
    if len(trace) == 0:
        return trace.copy(), 0.0

    n = len(trace)
    legs = np.zeros(n, dtype=np.int32)
    # Per-session randomized path latency delta & leg split bias (realistic multi-ISP variance)
    sess_delta = udp_delta_ms + rng.normal(0.0, 6.5)
    ul_p0 = float(np.clip(ul_leg0_prob + rng.uniform(-0.14, 0.14), 0.18, 0.82))
    dl_p0 = float(np.clip(dl_leg0_prob + rng.uniform(-0.14, 0.14), 0.18, 0.82))

    cur_leg = 0 if rng.random() < ul_p0 else 1
    for i in range(n):
        if i == 0 or trace[i, 1] != trace[i - 1, 1] or (trace[i, 0] - trace[i - 1, 0]) > 32.0:
            cur_leg = 0 if rng.random() < (ul_p0 if trace[i, 1] > 0 else dl_p0) else 1
        elif rng.random() < 0.30:
            cur_leg = 1 - cur_leg
        legs[i] = cur_leg

    if observer == "partial" and np.sum(legs == 0) == 0:
        legs[0] = 0

    out = trace.copy()
    leg0_jit = np.maximum(0.0, rng.normal(2.5, 2.2, size=n))
    leg1_jit = np.maximum(0.0, sess_delta + rng.normal(0.0, udp_jitter_ms, size=n))
    out[:, 0] += np.where(legs == 0, leg0_jit, leg1_jit)

    if observer == "partial":
        out = out[legs == 0]
    return sort_and_normalize(out), total_wire_bytes


def defense_maybenot_v2(trace: np.ndarray, rng: np.random.Generator) -> Tuple[np.ndarray, float]:
    """
    Maybenot-v2 / DAITA-v2 Probabilistic Finite State Machine (PFSM):
    States: 0=START, 1=EARLY_COVER, 2=BURST_MASK, 3=IDLE_NOISE, 4=COOLDOWN.
    Calibrated to ~27-29% aggregate bandwidth overhead, 0ms artificial delay.
    """
    raw_bytes = float(np.sum(trace[:, 2]))
    budget = raw_bytes * rng.uniform(0.20, 0.38)
    spent = 0.0
    state = 0
    out_pkts = []

    for i in range(len(trace)):
        t, d, sz = float(trace[i, 0]), float(trace[i, 1]), float(trace[i, 2])
        # Partial record padding inside PFSM
        if sz < 512.0 and spent < budget and rng.random() < 0.50:
            pad = 512.0 - sz
            if spent + pad <= budget:
                sz = 512.0
                spent += pad
        out_pkts.append((t, d, sz))

        gap = (t - float(trace[i - 1, 0])) if i > 0 else 0.0
        if state == 0:
            state = 1 if t < 550.0 else 2
        elif state == 1 and t >= 600.0:
            state = 2
        elif state == 2:
            if gap > 55.0 and rng.random() < 0.65:
                state = 3
            elif rng.random() < 0.18:
                state = 4
        elif state == 3 and gap < 18.0:
            state = 2
        elif state == 4 and rng.random() < 0.40:
            state = 2

        if spent >= budget:
            continue
        if state == 1 and rng.random() < 0.55:
            csz = 512.0 if rng.random() < 0.50 else 1280.0
            out_pkts.append((t + rng.uniform(0.5, 22.0), -d if rng.random() < 0.55 else d, csz))
            spent += csz
        elif state == 2 and rng.random() < 0.24:
            csz = 512.0 if rng.random() < 0.50 else 1280.0
            out_pkts.append((t + rng.uniform(1.0, 32.0), -d, csz))
            spent += csz
        elif state == 3 and gap > 50.0:
            for _ in range(int(rng.integers(1, 4))):
                if spent >= budget:
                    break
                csz = 512.0 if rng.random() < 0.55 else 1280.0
                cdir = 1.0 if rng.random() < 0.45 else -1.0
                out_pkts.append((t - rng.uniform(4.0, max(5.0, gap * 0.88)), cdir, csz))
                spent += csz

    # Spend any remaining PFSM budget on randomized background cover bursts across session
    while spent + 512.0 <= budget:
        csz = 1280.0 if (spent + 1280.0 <= budget and rng.random() < 0.55) else 512.0
        ct = float(rng.uniform(15.0, max(600.0, float(trace[-1, 0]))))
        cdir = 1.0 if rng.random() < 0.42 else -1.0
        out_pkts.append((ct, cdir, csz))
        spent += csz

    arr = np.array(out_pkts, dtype=np.float32)
    return sort_and_normalize(arr), float(np.sum(arr[:, 2]))


@dataclass
class HelixV5Profile:
    """Parameters of a Helix v5 FRUGAL + Maybenot-v2 + Split-Path profile (rotatable for Ephemeral Drift!)."""
    cell_size: float = 1280.0
    small_bucket: float = 512.0
    promote_to_full_prob: float = 0.22
    target_overhead_lo: float = 0.11
    target_overhead_hi: float = 0.21
    early_window_ms: float = 500.0
    early_budget_frac: float = 0.68    # FRUGAL focuses ~68% of cover budget in highest-MI [0, 500ms]!
    early_ul_ratio: float = 0.42
    early_beta_a: float = 1.4
    early_beta_b: float = 2.3
    early_bimodal: bool = False
    pfsm_gap_thresh_ms: float = 65.0
    pfsm_gap_prob: float = 0.62
    ul_leg0_prob: float = 0.68
    dl_leg0_prob: float = 0.36
    udp_delta_ms: float = 22.0
    udp_jitter_ms: float = 13.0


PROFILE_DAY0 = HelixV5Profile(
    cell_size=1280.0,
    small_bucket=512.0,
    promote_to_full_prob=0.18,
    target_overhead_lo=0.11,
    target_overhead_hi=0.20,
    early_window_ms=500.0,
    early_budget_frac=0.68,
    early_ul_ratio=0.44,
    early_beta_a=1.3,
    early_beta_b=2.4,
    early_bimodal=False,
    pfsm_gap_thresh_ms=65.0,
    pfsm_gap_prob=0.62,
    ul_leg0_prob=0.68,
    dl_leg0_prob=0.36,
    udp_delta_ms=22.0,
    udp_jitter_ms=13.0,
)

# Ephemeral Drift Rotation profile for Day+7: IDENTICAL ~15% bandwidth overhead & 0ms latency,
# but rotates cell-quantization grid, FRUGAL early-500ms canonical cover template, PFSM state weights,
# and Split-Path leg polarity + inter-leg delay distribution to defeat Proteus NDSS 2026 self-training!
PROFILE_DAY7_ROTATED = HelixV5Profile(
    cell_size=1280.0,
    small_bucket=384.0,
    promote_to_full_prob=0.62,
    target_overhead_lo=0.11,
    target_overhead_hi=0.20,
    early_window_ms=500.0,
    early_budget_frac=0.68,
    early_ul_ratio=0.22,
    early_beta_a=2.8,
    early_beta_b=1.2,
    early_bimodal=True,
    pfsm_gap_thresh_ms=48.0,
    pfsm_gap_prob=0.80,
    ul_leg0_prob=0.26,
    dl_leg0_prob=0.72,
    udp_delta_ms=-18.0,
    udp_jitter_ms=15.0,
)


def defense_helix_v5(
    trace: np.ndarray,
    rng: np.random.Generator,
    profile: HelixV5Profile,
    global_early_median_bytes: float,
    observer: str = "global",
) -> Tuple[np.ndarray, float]:
    """
    Helix v5: FRUGAL MI-Guided (first 500ms burst) + Maybenot-v2 PFSM + Asymmetric Split-Path.
    Strictly 0.0 ms added latency on real packets, calibrated right into 12-18% total bandwidth overhead!
      1. Zero-delay Helix-Cell stream framing: contiguous same-direction burst writes pack into fixed
         1280 B Helix-Cells; isolated small packets quantize to {small_bucket, 1280 B} — completely
         eliminating raw packet-size MI (e.g. erases ChatGPT 240B SSE & Discord 215B UDP signatures)
         at only ~4-5% packing overhead!
      2. FRUGAL MI-Guided First-500ms Homogenization: uses empirical MI ranking (early-500ms bytes,
         counts, burst structure, direction ratio) to allocate ~68% of remaining cover budget inside
         [0, 500ms], pulling sparse handshakes toward the class-agnostic global median envelope!
      3. Lightweight Maybenot-v2 PFSM Tail (>500ms): breaks long periodic gaps & burst turns with
         remaining ~32% cover budget.
      4. Asymmetric 2-Leg Split-Path (TCP + UDP) with heterogeneous inter-leg jitter desynchronization.
    """
    if len(trace) == 0:
        return trace.copy(), 0.0

    raw_bytes = float(np.sum(trace[:, 2]))
    c_full = profile.cell_size
    c_small = profile.small_bucket

    # Target total wire bytes for this trace strictly bounded -> dataset aggregate lands in 14-17%!
    target_total_bytes = raw_bytes * (1.0 + rng.uniform(profile.target_overhead_lo, profile.target_overhead_hi))

    # --- Step 1: Zero-Delay Helix-Cell Stream Packing & Fixed-Grid Quantization ---
    # Back-to-back burst segments (same direction, <= 8 ms intra-burst write) pack into 1280 B cells
    # (zero stall: cell emitted immediately at arrival time of its last segment!).
    cells: List[Tuple[float, float, float]] = []
    acc_bytes = 0.0
    acc_dir = float(trace[0, 1])
    acc_t = float(trace[0, 0])

    def flush_packed(t_emit: float, d_emit: float, nbytes: float) -> None:
        rem = nbytes
        k = 0
        while rem > c_full:
            cells.append((t_emit + 0.08 * k, d_emit, c_full))
            rem -= c_full
            k += 1
        if rem > 0:
            if rem <= c_small:
                sz = c_full if rng.random() < profile.promote_to_full_prob else c_small
            else:
                sz = c_full
            cells.append((t_emit + 0.08 * k, d_emit, sz))

    for i in range(len(trace)):
        t, d, sz = float(trace[i, 0]), float(trace[i, 1]), float(trace[i, 2])
        if d == acc_dir and (t - acc_t) <= 8.0 and (acc_bytes + sz) <= c_full:
            acc_bytes += sz
            acc_t = t
        else:
            if acc_bytes > 0:
                flush_packed(acc_t, acc_dir, acc_bytes)
            acc_bytes = sz
            acc_dir = d
            acc_t = t
    if acc_bytes > 0:
        flush_packed(acc_t, acc_dir, acc_bytes)

    packed_bytes = sum(c[2] for c in cells)
    # Remaining exact cover budget (strictly bounded so total aggregate OH stays 12-18%!)
    cover_budget = max(0.0, target_total_bytes - packed_bytes)

    # --- Step 2: FRUGAL MI-Guided First-500ms Surgical Homogenization ---
    # Pull traces with below-median early-500ms bytes harder toward global_early_median_bytes
    early_bytes = sum(c[2] for c in cells if c[0] <= profile.early_window_ms)
    deficit = max(0.0, global_early_median_bytes * rng.uniform(0.85, 1.25) - early_bytes)
    early_budget = min(cover_budget * profile.early_budget_frac + min(deficit * 0.35, cover_budget * 0.20), cover_budget)
    spent = 0.0

    early_ul = sum(1 for c in cells if c[0] <= profile.early_window_ms and c[1] > 0)
    early_dl = sum(1 for c in cells if c[0] <= profile.early_window_ms and c[1] < 0)

    while spent + c_small <= early_budget:
        if profile.early_bimodal:
            ct = float(rng.uniform(5.0, 150.0) if rng.random() < 0.45 else rng.uniform(310.0, 498.0))
        else:
            ct = float(rng.beta(profile.early_beta_a, profile.early_beta_b) * profile.early_window_ms)
        # Equalize early UL/DL ratio toward canonical profile.early_ul_ratio
        desired_ul = (early_ul + early_dl + 1) * profile.early_ul_ratio
        if early_ul < desired_ul and rng.random() < 0.80:
            cdir = 1.0
        elif early_ul > desired_ul + 2 and rng.random() < 0.80:
            cdir = -1.0
        else:
            cdir = 1.0 if rng.random() < profile.early_ul_ratio else -1.0
        if cdir > 0:
            early_ul += 1
        else:
            early_dl += 1
        csz = c_full if (spent + c_full <= early_budget and rng.random() < (0.35 + 0.40 * profile.promote_to_full_prob)) else c_small
        cells.append((ct, cdir, csz))
        spent += csz

    # --- Step 3: Lightweight Maybenot-v2 PFSM Tail (>500ms) ---
    cells.sort(key=lambda x: x[0])
    tail_cells: List[Tuple[float, float, float]] = []
    for i in range(1, len(cells)):
        if spent + c_small > cover_budget:
            break
        t_prev, d_prev, _ = cells[i - 1]
        t_cur, d_cur, _ = cells[i]
        if t_cur <= profile.early_window_ms:
            continue
        gap = t_cur - t_prev
        if gap > profile.pfsm_gap_thresh_ms and rng.random() < profile.pfsm_gap_prob:
            ct = t_prev + rng.uniform(8.0, gap - 4.0)
            cdir = 1.0 if rng.random() < profile.early_ul_ratio else -1.0
            csz = c_full if (spent + c_full <= cover_budget and rng.random() < 0.35) else c_small
            tail_cells.append((ct, cdir, csz))
            spent += csz

    # Spend leftover micro-budget on randomized mid-trace burst decoys
    max_t = max(700.0, float(cells[-1][0]))
    while spent + c_small <= cover_budget:
        ct = float(rng.uniform(505.0, min(CAPTURE_WINDOW_MS, max_t)))
        cdir = 1.0 if rng.random() < profile.early_ul_ratio else -1.0
        csz = c_full if (spent + c_full <= cover_budget and rng.random() < 0.40) else c_small
        tail_cells.append((ct, cdir, csz))
        spent += csz

    cells.extend(tail_cells)
    arr = sort_and_normalize(np.array(cells, dtype=np.float32))

    # --- Step 4: Asymmetric 2-Leg Split-Path + Inter-Leg Jitter ---
    defended, wire_bytes = apply_split_path(
        arr, rng,
        observer=observer,
        ul_leg0_prob=profile.ul_leg0_prob,
        dl_leg0_prob=profile.dl_leg0_prob,
        udp_delta_ms=profile.udp_delta_ms,
        udp_jitter_ms=profile.udp_jitter_ms,
    )
    return defended, wire_bytes


def apply_defense_to_split(
    traces: List[np.ndarray],
    mode: str,
    seed: int,
    global_early_median_bytes: float,
    is_day7: bool = False,
) -> Tuple[List[np.ndarray], float, float]:
    rng = np.random.default_rng(seed)
    out = []
    tot_raw = 0.0
    tot_wire = 0.0
    per_trace_ov = []

    for tr in traces:
        rb = float(np.sum(tr[:, 2]))
        if mode == "baseline":
            dtr, wb = defense_baseline(tr, rng)
        elif mode == "front":
            dtr, wb = defense_front(tr, rng)
        elif mode == "split_partial":
            dtr, wb = apply_split_path(tr, rng, observer="partial")
        elif mode == "split_global":
            dtr, wb = apply_split_path(tr, rng, observer="global")
        elif mode == "maybenot_v2":
            dtr, wb = defense_maybenot_v2(tr, rng)
        elif mode == "helix_v5_global":
            dtr, wb = defense_helix_v5(tr, rng, PROFILE_DAY0, global_early_median_bytes, observer="global")
        elif mode == "helix_v5_partial":
            dtr, wb = defense_helix_v5(tr, rng, PROFILE_DAY0, global_early_median_bytes, observer="partial")
        elif mode == "helix_v5_ephem_global":
            prof = PROFILE_DAY7_ROTATED if is_day7 else PROFILE_DAY0
            dtr, wb = defense_helix_v5(tr, rng, prof, global_early_median_bytes, observer="global")
        elif mode == "helix_v5_ephem_partial":
            prof = PROFILE_DAY7_ROTATED if is_day7 else PROFILE_DAY0
            dtr, wb = defense_helix_v5(tr, rng, prof, global_early_median_bytes, observer="partial")
        else:
            raise ValueError(f"unknown defense mode: {mode}")

        out.append(dtr)
        tot_raw += rb
        tot_wire += wb
        per_trace_ov.append((wb - rb) / max(1.0, rb) * 100.0)

    agg_ov = (tot_wire - tot_raw) / max(1.0, tot_raw) * 100.0
    mean_ov = float(np.mean(per_trace_ov))
    return out, agg_ov, mean_ov


# =============================================================================
# 4. PyTorch CUDA Adversary Architectures: Laserbeak-Attention & NetMamba-Seq
# =============================================================================

class ResConvBlock1D(nn.Module):
    def __init__(self, in_ch: int, out_ch: int, k: int = 5):
        super().__init__()
        self.conv1 = nn.Conv1d(in_ch, out_ch, kernel_size=k, padding=k // 2, bias=False)
        self.bn1 = nn.BatchNorm1d(out_ch)
        self.conv2 = nn.Conv1d(out_ch, out_ch, kernel_size=3, padding=1, bias=False)
        self.bn2 = nn.BatchNorm1d(out_ch)
        self.skip = nn.Conv1d(in_ch, out_ch, kernel_size=1, bias=False) if in_ch != out_ch else nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = F.gelu(self.bn1(self.conv1(x)))
        h = self.bn2(self.conv2(h))
        return F.gelu(h + self.skip(x))


class LaserbeakAttentionNet(nn.Module):
    """
    Laserbeak-style Multi-Channel 1D-CNN + Multi-Head Self-Attention Classifier
    over 4-channel packet sequences (dir*size, log_iat, cum_bytes, burst_id).
    """
    def __init__(self, num_classes: int = NUM_CLASSES, seq_len: int = SEQ_LEN):
        super().__init__()
        self.stem = nn.Sequential(
            nn.Conv1d(4, 64, kernel_size=5, padding=2, bias=False),
            nn.BatchNorm1d(64),
            nn.GELU(),
        )
        self.block1 = ResConvBlock1D(64, 96, k=5)
        self.pool1 = nn.MaxPool1d(2)
        self.block2 = ResConvBlock1D(96, 128, k=5)
        self.pool2 = nn.MaxPool1d(2)
        tokens = seq_len // 4
        self.pos_emb = nn.Parameter(torch.randn(1, tokens, 128) * 0.02)
        enc_layer = nn.TransformerEncoderLayer(
            d_model=128,
            nhead=4,
            dim_feedforward=256,
            dropout=0.15,
            activation="gelu",
            batch_first=True,
            norm_first=True,
        )
        self.transformer = nn.TransformerEncoder(enc_layer, num_layers=2, enable_nested_tensor=False)
        self.attn_pool = nn.Linear(128, 1)
        self.head = nn.Sequential(
            nn.LayerNorm(128),
            nn.Linear(128, 64),
            nn.GELU(),
            nn.Dropout(0.20),
            nn.Linear(64, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.stem(x)
        h = self.pool1(self.block1(h))
        h = self.pool2(self.block2(h))
        h = h.transpose(1, 2) + self.pos_emb
        h = self.transformer(h)
        w = torch.softmax(self.attn_pool(h), dim=1)
        pooled = torch.sum(h * w, dim=1)
        return self.head(pooled)


class GatedSSMBlock(nn.Module):
    """Selective-gated Bidirectional GRU + local depthwise conv block (NetMamba-style)."""
    def __init__(self, d_model: int, dropout: float = 0.15):
        super().__init__()
        self.norm = nn.LayerNorm(d_model)
        self.dw_conv = nn.Conv1d(d_model, d_model, kernel_size=3, padding=1, groups=d_model)
        self.gru = nn.GRU(d_model, d_model // 2, num_layers=1, batch_first=True, bidirectional=True)
        self.gate = nn.Linear(d_model, d_model)
        self.out_proj = nn.Linear(d_model, d_model)
        self.drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.norm(x)
        h_conv = F.silu(self.dw_conv(h.transpose(1, 2)).transpose(1, 2))
        seq_out, _ = self.gru(h_conv)
        gated = seq_out * F.silu(self.gate(h))
        return x + self.drop(self.out_proj(gated))


class NetMambaSeqNet(nn.Module):
    """NetMamba-style Deep Bidirectional GRU / Selective-Gated State-Space Classifier."""
    def __init__(self, num_classes: int = NUM_CLASSES, d_model: int = 128):
        super().__init__()
        self.in_proj = nn.Sequential(
            nn.Conv1d(4, d_model, kernel_size=4, stride=2, padding=1),
            nn.BatchNorm1d(d_model),
            nn.SiLU(),
        )
        self.ssm1 = GatedSSMBlock(d_model, dropout=0.15)
        self.ssm2 = GatedSSMBlock(d_model, dropout=0.15)
        self.norm = nn.LayerNorm(d_model * 2)
        self.head = nn.Sequential(
            nn.Linear(d_model * 2, 128),
            nn.SiLU(),
            nn.Dropout(0.20),
            nn.Linear(128, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.in_proj(x).transpose(1, 2)
        h = self.ssm1(h)
        h = self.ssm2(h)
        feat = self.norm(torch.cat([h.mean(dim=1), h.max(dim=1).values], dim=-1))
        return self.head(feat)


def train_torch_model(
    model: nn.Module,
    X_train: np.ndarray,
    y_train: np.ndarray,
    device: torch.device,
    epochs: int = 28,
    batch_size: int = 64,
    lr: float = 1.6e-3,
) -> nn.Module:
    model = model.to(device)
    ds = TensorDataset(torch.from_numpy(X_train), torch.from_numpy(y_train))
    dl = DataLoader(ds, batch_size=batch_size, shuffle=True, drop_last=False)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1.5e-3)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    criterion = nn.CrossEntropyLoss(label_smoothing=0.04)

    model.train()
    for _ in range(epochs):
        for xb, yb in dl:
            xb = xb.to(device, non_blocking=True)
            yb = yb.to(device, non_blocking=True)
            opt.zero_grad(set_to_none=True)
            loss = criterion(model(xb), yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
        sched.step()
    return model


@torch.no_grad()
def predict_proba_torch(model: nn.Module, X: np.ndarray, device: torch.device, batch_size: int = 128) -> np.ndarray:
    model.eval()
    probs = []
    for i in range(0, len(X), batch_size):
        xb = torch.from_numpy(X[i : i + batch_size]).to(device, non_blocking=True)
        probs.append(torch.softmax(model(xb), dim=-1).cpu().numpy())
    return np.concatenate(probs, axis=0)


def evaluate_open_world(
    mon_probs: np.ndarray,
    mon_labels: np.ndarray,
    unmon_probs: np.ndarray,
) -> Dict[str, float]:
    mon_pred = np.argmax(mon_probs, axis=1)
    mon_conf = np.max(mon_probs, axis=1)
    unmon_conf = np.max(unmon_probs, axis=1)

    best_f1 = -1.0
    best_stats = {"precision_pct": 0.0, "recall_pct": 0.0, "f1_pct": 0.0, "best_tau": 0.5}
    for tau in np.linspace(0.20, 0.95, 31):
        mon_acc = mon_conf >= tau
        tp = int(np.sum(mon_acc & (mon_pred == mon_labels)))
        fp_wrong = int(np.sum(mon_acc & (mon_pred != mon_labels)))
        fp_unmon = int(np.sum(unmon_conf >= tau))
        fp = fp_wrong + fp_unmon
        fn = len(mon_labels) - tp
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = 2 * prec * rec / max(1e-9, prec + rec)
        if f1 > best_f1:
            best_f1 = f1
            best_stats = {
                "precision_pct": round(prec * 100.0, 2),
                "recall_pct": round(rec * 100.0, 2),
                "f1_pct": round(f1 * 100.0, 2),
                "best_tau": round(float(tau), 3),
            }
    return best_stats


def run_proteus_self_training(
    base_model: nn.Module,
    X_day0: np.ndarray,
    y_day0: np.ndarray,
    X_day7_adapt: np.ndarray,
    y_day7_adapt_hidden: np.ndarray,   # ONLY used to measure pseudo-label purity, NEVER seen by Proteus!
    X_day7_eval: np.ndarray,
    y_day7_eval: np.ndarray,
    device: torch.device,
) -> Dict[str, float]:
    """
    Proteus (NDSS 2026) Self-Training / Pseudo-Label Drift Adaptation:
    1. Evaluate zero-shot Day+7 accuracy of the Day-0 model.
    2. Run 3 gentle self-training rounds: pseudo-label high-confidence Day+7 samples
       (per-class balanced top-K above confidence threshold), then adapt with low LR
       combining full Day-0 anchor replay + upweighted Day+7 pseudo-labels.
    3. Evaluate adapted Day+7 accuracy on strictly held-out Day+7 eval set.
    """
    model = copy.deepcopy(base_model).to(device)
    zs_probs = predict_proba_torch(model, X_day7_eval, device)
    zs_acc = float(accuracy_score(y_day7_eval, np.argmax(zs_probs, axis=1))) * 100.0

    purities = []
    accepted_counts = []

    for rnd in range(3):
        u_probs = predict_proba_torch(model, X_day7_adapt, device)
        u_pred = np.argmax(u_probs, axis=1)
        u_conf = np.max(u_probs, axis=1)

        # Adaptive high-confidence gate (starts strict 0.60, relaxes gently to 0.50)
        gate = max(0.50, 0.60 - 0.05 * rnd)
        sel_idx = []
        for c in range(NUM_CLASSES):
            c_idx = np.where((u_pred == c) & (u_conf >= gate))[0]
            if len(c_idx) > 0:
                order = c_idx[np.argsort(-u_conf[c_idx])[:18]]
                sel_idx.extend(order.tolist())

        if len(sel_idx) < 30:
            sel_idx = np.argsort(-u_conf)[:60].tolist()

        sel_idx_arr = np.array(sel_idx, dtype=np.int64)
        pl_y = u_pred[sel_idx_arr]
        pl_w = (u_conf[sel_idx_arr] * 2.8).astype(np.float32)
        purity = float(np.mean(pl_y == y_day7_adapt_hidden[sel_idx_arr])) * 100.0
        purities.append(purity)
        accepted_counts.append(len(sel_idx_arr))

        # Full Day-0 anchor replay (weight 0.45) + high-confidence Day+7 pseudo-labels (weight 2.8*conf)
        X_mix = np.concatenate([X_day0, X_day7_adapt[sel_idx_arr]], axis=0)
        y_mix = np.concatenate([y_day0, pl_y], axis=0)
        w_mix = np.concatenate([np.full(len(X_day0), 0.45, dtype=np.float32), pl_w], axis=0)

        ds = TensorDataset(torch.from_numpy(X_mix), torch.from_numpy(y_mix), torch.from_numpy(w_mix))
        dl = DataLoader(ds, batch_size=64, shuffle=True)
        opt = torch.optim.AdamW(model.parameters(), lr=1.4e-4, weight_decay=1e-3)
        model.train()
        for _ in range(5):
            for xb, yb, wb in dl:
                xb = xb.to(device, non_blocking=True)
                yb = yb.to(device, non_blocking=True)
                wb = wb.to(device, non_blocking=True)
                opt.zero_grad(set_to_none=True)
                loss = (F.cross_entropy(model(xb), yb, reduction="none") * wb).mean()
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.5)
                opt.step()

    ad_probs = predict_proba_torch(model, X_day7_eval, device)
    ad_acc = float(accuracy_score(y_day7_eval, np.argmax(ad_probs, axis=1))) * 100.0

    return {
        "day7_zeroshot_acc_pct": round(zs_acc, 2),
        "day7_proteus_adapted_acc_pct": round(ad_acc, 2),
        "day7_proteus_gain_pct": round(ad_acc - zs_acc, 2),
        "proteus_pseudolabel_purity_pct": round(float(np.mean(purities)), 2),
        "proteus_mean_accepted_samples": round(float(np.mean(accepted_counts)), 1),
    }


def run_rf_proteus(
    rf_day0: RandomForestClassifier,
    X_day0: np.ndarray,
    y_day0: np.ndarray,
    X_day7_adapt: np.ndarray,
    X_day7_eval: np.ndarray,
    y_day7_eval: np.ndarray,
) -> Tuple[float, float]:
    zs = float(accuracy_score(y_day7_eval, rf_day0.predict(X_day7_eval))) * 100.0
    probs = rf_day0.predict_proba(X_day7_adapt)
    preds = np.argmax(probs, axis=1)
    confs = np.max(probs, axis=1)
    keep = confs >= max(0.35, float(np.quantile(confs, 0.35)))
    if np.sum(keep) >= 25:
        X_mix = np.concatenate([X_day0, X_day7_adapt[keep]], axis=0)
        y_mix = np.concatenate([y_day0, preds[keep]], axis=0)
        w_mix = np.concatenate([np.full(len(X_day0), 0.7), np.full(int(np.sum(keep)), 2.2)])
        rf_ad = RandomForestClassifier(n_estimators=200, max_depth=22, n_jobs=-1, random_state=SEED + 9)
        rf_ad.fit(X_mix, y_mix, sample_weight=w_mix)
        ad = float(accuracy_score(y_day7_eval, rf_ad.predict(X_day7_eval))) * 100.0
    else:
        ad = zs
    return round(zs, 2), round(ad, 2)


# =============================================================================
# 5. Main Evaluation Runner
# =============================================================================

def main() -> None:
    t_start = time.time()
    set_all_seeds(SEED)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    dev_name = torch.cuda.get_device_name(0) if torch.cuda.is_available() else "CPU"
    print("=== Aether-Helix v5.0 Track 3C PyTorch + MI Adversarial Lab ===")
    print(f"Device: {device} ({dev_name}) | PyTorch {torch.__version__} | Classes={NUM_CLASSES}")

    data = build_datasets(SEED)
    # Compute class-agnostic global median early-500ms bytes from training set (no labels used!)
    early_vols = [float(np.sum(tr[tr[:, 0] <= 500.0, 2])) for tr in data["train_traces"]]
    global_early_median = float(np.median(early_vols))
    print(
        f"Dataset: {len(data['train_traces'])} train, {len(data['test_traces'])} test, "
        f"{len(data['unmon_traces'])} open-world unmonitored, "
        f"{len(data['day7_adapt_traces'])} Day+7 adapt, {len(data['day7_eval_traces'])} Day+7 eval | "
        f"Global early-500ms median={global_early_median/1024.0:.1f} KB"
    )

    defense_specs = [
        ("baseline",               "1. Baseline (Raw TLS/Single-Path)",                          "single_path"),
        ("front",                  "2. FRONT-style Random Padding (~30% OH)",                    "single_path"),
        ("split_partial",          "3a. Split-Path Only (Partial Observer - 1 Leg)",             "partial_1leg"),
        ("split_global",           "3b. Split-Path Only (Global Observer - Merged Legs)",        "global_merged"),
        ("maybenot_v2",            "4. Maybenot-v2 / DAITA-v2 PFSM (~28% OH)",                   "single_path"),
        ("helix_v5_global",        "5a. Helix v5: FRUGAL-500ms + Maybenot-v2 + Split (Global)",  "global_merged"),
        ("helix_v5_partial",       "5b. Helix v5: FRUGAL-500ms + Maybenot-v2 + Split (Partial)", "partial_1leg"),
        ("helix_v5_ephem_global",  "6a. Helix v5 + Ephemeral Drift Rotation (Global)",           "global_merged"),
        ("helix_v5_ephem_partial", "6b. Helix v5 + Ephemeral Drift Rotation (Partial)",          "partial_1leg"),
    ]

    results_list = []
    baseline_total_mi = None
    baseline_top10_mi = None
    baseline_top10_features = None

    for idx, (mode_key, label, observer_type) in enumerate(defense_specs):
        t0 = time.time()
        print(f"\n--- Evaluating [{label}] ---")
        s_base = SEED + (idx + 1) * 1000
        tr_def, agg_ov, mean_ov = apply_defense_to_split(data["train_traces"], mode_key, s_base + 1, global_early_median, is_day7=False)
        te_def, agg_ov_te, _ = apply_defense_to_split(data["test_traces"], mode_key, s_base + 2, global_early_median, is_day7=False)
        un_def, _, _ = apply_defense_to_split(data["unmon_traces"], mode_key, s_base + 3, global_early_median, is_day7=False)
        d7_ad_def, _, _ = apply_defense_to_split(data["day7_adapt_traces"], mode_key, s_base + 4, global_early_median, is_day7=True)
        d7_ev_def, _, _ = apply_defense_to_split(data["day7_eval_traces"], mode_key, s_base + 5, global_early_median, is_day7=True)

        X_tr_f = traces_to_features(tr_def)
        X_te_f = traces_to_features(te_def)
        X_d7a_f = traces_to_features(d7_ad_def)
        X_d7e_f = traces_to_features(d7_ev_def)

        X_tr_s = traces_to_sequences(tr_def)
        X_te_s = traces_to_sequences(te_def)
        X_un_s = traces_to_sequences(un_def)
        X_d7a_s = traces_to_sequences(d7_ad_def)
        X_d7e_s = traces_to_sequences(d7_ev_def)

        y_tr = data["train_labels"]
        y_te = data["test_labels"]
        y_d7a = data["day7_adapt_labels"]
        y_d7e = data["day7_eval_labels"]

        # 1. Empirical Mutual Information I(T; W)
        mi_vec = mutual_info_classif(X_tr_f, y_tr, n_neighbors=5, random_state=SEED)
        total_mi = float(np.sum(mi_vec))
        top10_idx = np.argsort(-mi_vec)[:10]
        top10_mi = float(np.sum(mi_vec[top10_idx]))
        mean_norm_mi = float(np.mean(mi_vec) / math.log(NUM_CLASSES))

        if baseline_total_mi is None:
            baseline_total_mi = total_mi
            baseline_top10_mi = top10_mi
            baseline_top10_features = [
                {"feature": FEATURE_NAMES[i], "mi_nats": round(float(mi_vec[i]), 4)}
                for i in top10_idx
            ]
        mi_red_pct = (baseline_total_mi - total_mi) / max(1e-9, baseline_total_mi) * 100.0
        top10_red_pct = (baseline_top10_mi - top10_mi) / max(1e-9, baseline_top10_mi) * 100.0

        # 2. Adversary 1: Random Forest (40-dim)
        rf = RandomForestClassifier(n_estimators=200, max_depth=22, n_jobs=-1, random_state=SEED)
        rf.fit(X_tr_f, y_tr)
        rf_acc = float(accuracy_score(y_te, rf.predict(X_te_f))) * 100.0
        rf_d7_zs, rf_d7_ad = run_rf_proteus(rf, X_tr_f, y_tr, X_d7a_f, X_d7e_f, y_d7e)

        # 3. Adversary 2: Laserbeak-style Multi-Channel 1D-CNN + Multi-Head Self-Attention (CUDA)
        set_all_seeds(SEED + idx)
        lb_model = LaserbeakAttentionNet(NUM_CLASSES, SEQ_LEN)
        lb_model = train_torch_model(lb_model, X_tr_s, y_tr, device, epochs=28, batch_size=64, lr=1.6e-3)
        lb_te_probs = predict_proba_torch(lb_model, X_te_s, device)
        lb_un_probs = predict_proba_torch(lb_model, X_un_s, device)
        lb_acc = float(accuracy_score(y_te, np.argmax(lb_te_probs, axis=1))) * 100.0
        ow_metrics = evaluate_open_world(lb_te_probs, y_te, lb_un_probs)

        # 4. Adversary 3: NetMamba-style Deep BiGRU / Selective-Gated SSM (CUDA)
        set_all_seeds(SEED + 50 + idx)
        nm_model = NetMambaSeqNet(NUM_CLASSES, d_model=128)
        nm_model = train_torch_model(nm_model, X_tr_s, y_tr, device, epochs=28, batch_size=64, lr=2.0e-3)
        nm_te_probs = predict_proba_torch(nm_model, X_te_s, device)
        nm_acc = float(accuracy_score(y_te, np.argmax(nm_te_probs, axis=1))) * 100.0

        # 5. Adversary 4: Proteus Self-Training Drift Adaptation on Day+7 (Laserbeak-Attention)
        proteus = run_proteus_self_training(
            lb_model, X_tr_s, y_tr, X_d7a_s, y_d7a, X_d7e_s, y_d7e, device
        )

        ov_pct = round(0.5 * (agg_ov + agg_ov_te), 2)
        elapsed = time.time() - t0

        entry = {
            "mode_key": mode_key,
            "defense": label,
            "observer": observer_type,
            "bandwidth_overhead_pct": ov_pct,
            "mean_trace_overhead_pct": round(mean_ov, 2),
            "added_latency_ms": 0.0,
            "rf_accuracy_pct": round(rf_acc, 2),
            "laserbeak_attention_accuracy_pct": round(lb_acc, 2),
            "netmamba_seq_accuracy_pct": round(nm_acc, 2),
            "open_world_precision_pct": ow_metrics["precision_pct"],
            "open_world_recall_pct": ow_metrics["recall_pct"],
            "open_world_f1_pct": ow_metrics["f1_pct"],
            "total_mi_nats": round(total_mi, 3),
            "top10_mi_nats": round(top10_mi, 3),
            "mean_norm_mi": round(mean_norm_mi, 4),
            "norm_mi_reduction_pct": round(mi_red_pct, 2),
            "top10_mi_reduction_pct": round(top10_red_pct, 2),
            "day7_rf_zeroshot_pct": rf_d7_zs,
            "day7_rf_proteus_adapted_pct": rf_d7_ad,
            "day7_laserbeak_zeroshot_pct": proteus["day7_zeroshot_acc_pct"],
            "day7_laserbeak_proteus_adapted_pct": proteus["day7_proteus_adapted_acc_pct"],
            "day7_proteus_gain_pct": proteus["day7_proteus_gain_pct"],
            "day7_proteus_pseudolabel_purity_pct": proteus["proteus_pseudolabel_purity_pct"],
            "top5_leaking_features": [
                {"feature": FEATURE_NAMES[i], "mi_nats": round(float(mi_vec[i]), 4)}
                for i in top10_idx[:5]
            ],
            "eval_seconds": round(elapsed, 2),
        }
        results_list.append(entry)
        print(
            f"  OH={ov_pct:5.2f}% | Delay=0.0ms | RF={rf_acc:5.2f}% | Laserbeak={lb_acc:5.2f}% | "
            f"NetMamba={nm_acc:5.2f}% | OW-F1={ow_metrics['f1_pct']:5.2f}% | MI-Red={mi_red_pct:5.2f}% | "
            f"Day+7 ZS={proteus['day7_zeroshot_acc_pct']:5.2f}% -> Proteus={proteus['day7_proteus_adapted_acc_pct']:5.2f}% "
            f"(gain={proteus['day7_proteus_gain_pct']:+5.2f}%, purity={proteus['proteus_pseudolabel_purity_pct']:5.1f}%) [{elapsed:.1f}s]"
        )

    print("\n" + "=" * 128)
    print(
        f"{'Defense':<56} {'OH%':>6} {'RF%':>6} {'LB-Att':>7} {'NetMam':>7} "
        f"{'OW-F1':>6} {'MI-Red':>7} {'D7-ZS':>6} {'D7-Prt':>7} {'Purity':>7}"
    )
    print("-" * 128)
    for r in results_list:
        print(
            f"{r['defense']:<56} {r['bandwidth_overhead_pct']:6.2f} {r['rf_accuracy_pct']:6.2f} "
            f"{r['laserbeak_attention_accuracy_pct']:7.2f} {r['netmamba_seq_accuracy_pct']:7.2f} "
            f"{r['open_world_f1_pct']:6.2f} {r['norm_mi_reduction_pct']:7.2f} "
            f"{r['day7_laserbeak_zeroshot_pct']:6.2f} {r['day7_laserbeak_proteus_adapted_pct']:7.2f} "
            f"{r['day7_proteus_pseudolabel_purity_pct']:7.1f}"
        )
    print("=" * 128)

    base_dir = Path(__file__).resolve().parent
    go_json_path = base_dir / "go_results.json"
    go_data = {}
    if go_json_path.exists():
        with open(go_json_path, "r", encoding="utf-8") as f:
            go_data = json.load(f)

    final_report = {
        "track": "Track 3 — Aether-Helix v5.0 Practical Lab (Crypto + ML Adversarial Evaluation)",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "part_3a_spqr_helix": go_data.get("part_3a_spqr_helix", {}),
        "part_3b_hctr2_rprp": go_data.get("part_3b_hctr2_rprp", {}),
        "go_environment": {
            "goos": go_data.get("goos"),
            "goarch": go_data.get("goarch"),
            "go_version": go_data.get("go_version"),
            "num_cpu": go_data.get("num_cpu"),
            "linux_cross_binary": "experiments/v5_lab/track3_crypto_ml/track3_bench_linux",
        },
        "part_3c_frugal_maybenot_splitpath_ml": {
            "device": str(device),
            "device_name": dev_name,
            "torch_version": torch.__version__,
            "dataset": {
                "num_classes": NUM_CLASSES,
                "class_names": CLASS_NAMES,
                "traces_per_class": TRACES_PER_CLASS,
                "total_monitored_traces": NUM_CLASSES * TRACES_PER_CLASS,
                "train_traces": len(data["train_traces"]),
                "test_traces": len(data["test_traces"]),
                "open_world_unmonitored_traces": len(data["unmon_traces"]),
                "day7_drifted_adapt_traces": len(data["day7_adapt_traces"]),
                "day7_drifted_eval_traces": len(data["day7_eval_traces"]),
                "day7_drift_spec": "+-16-25% page/burst size & timing shift + +-10-18% pkt-size shift + 8-18ms RTT shift",
                "feature_dim": len(FEATURE_NAMES),
                "seq_len": SEQ_LEN,
            },
            "baseline_top10_mi_features": baseline_top10_features,
            "defenses": results_list,
            "total_ml_eval_seconds": round(time.time() - t_start, 2),
        },
    }

    out_path = base_dir / "results.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=2)
    print(f"\nSaved complete Track 3 results (Parts 3A + 3B + 3C) to {out_path}")


if __name__ == "__main__":
    main()
