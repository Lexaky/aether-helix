"""
Production CI Stealth & Anti-ML Release Gate (Aether-Helix v4.0 -> v6.0 -> v7.1 -> v7.2):

Legacy v6 mode (--legacy-v6):
  - N14: Cheap linear-speed DPI rules (H3, H4, H5, H24) + ML Ensemble (RF, HistGBDT, PyTorch 1D-CNN)
  - N15: Holdout-Architecture Transfer (ExtraTrees & MLP) + WeFDE kNN Mutual Information
  - N12: Classifier Two-Sample Test (C2ST)
  - N3/N4: Start-of-Connection vs Mid-Connection distinguishability AUC

v7.1 + v7.2 Release Gate mode (--v72-input <json>, or default when v72_gate_data.json exists):
  1. FRUGAL / WeFDE Post-Handshake Gate (v7.1 + v7.2):
     - Post-handshake TLS 1.3 Application Data WeFDE kNN MI:
       s2c[0] MI < 0.05 bit (v7.1 gate; < 0.03 bit v7.2 target, down from 0.993 bit in v7.0)
     - Early 20-slot FRUGAL MI audit + H3/H4/H5/H24 cheap rules @ 0.1% FPR (H24 <= 1.0%)
     - Handshake prefix byte savings vs v7.0 + Binary Proxy-vs-Benign ML ensemble
  2. Anti-ML Website Fingerprinting & Proteus Drift Gate (v7.2):
     - Classifiers: Deep Fingerprinting (DF, Sirinam CCS'18), 1D-CNN, RandomForest (RF), MLP
     - Balanced profile (<= 15% BWO, 0 ms added delay): cuts macro-F1 / TPR@1%FPR by >= 60% vs v7.0
     - DAITA-Max profile (<= 2.4x BWO): drives DF & 1D-CNN ASR < 10%
     - Proteus (NDSS'26) drift & cluster recovery emulation across leg rotation (T0 -> T1):
       verifies Ephemeral Maybenot-v2 1024+ machine rotation breaks cluster alignment (ARI < 0.15)
  3. Reality TLS / JA4 / JA4S / Zero-Parse Splice / Windows JA4T Parity Gate (v7.1 + v7.2):
     - Chrome 133+ uTLS with ALPS extension 17613 (0x44cd) & PQ X25519MLKEM768 (0x11ec)
     - JA4S & ServerHello length parity (+/- 0 B) between authenticated and fallback flows
     - Zero-Parse Fallback Splice (0 local TLS alerts, bounded concurrency & deadlines)
     - Static + runtime audit confirming no Windows JA4T 1 MiB socket buffer distortion
"""

import argparse
import json
import math
import re
import sys
import time
import warnings
from pathlib import Path

import numpy as np
from scipy.optimize import linear_sum_assignment
from sklearn.cluster import KMeans
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_selection import mutual_info_classif
from sklearn.metrics import (
    adjusted_rand_score,
    f1_score,
    normalized_mutual_info_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

SEED = 2026
warnings.filterwarnings("ignore", category=ConvergenceWarning)
np.random.seed(SEED)
torch.manual_seed(SEED)
if torch.cuda.is_available():
    torch.cuda.manual_seed_all(SEED)

ROOT = Path(__file__).resolve().parent.parent
FLOWS_V6 = ROOT / "experiments" / "v6_lab" / "real_flows_v6.json"
N12_PATH = ROOT / "experiments" / "v6_lab" / "n12_perturbed_templates.json"
OUT_V6_PATH = ROOT / "experiments" / "v6_lab" / "ci_stealth_gate_v6_results.json"

DEFAULT_V72_INPUT = ROOT / "experiments" / "v72_lab" / "v72_gate_data.json"
DEFAULT_V72_OUT = ROOT / "experiments" / "v72_lab" / "ci_stealth_gate_v72_results.json"

V4_BUCKETS = {512, 1024, 1408, 2816, 4096, 8192, 16000}
GO_DYN_LENS = {1186, 1203, 2372, 2389, 3558, 3575, 4744, 4761, 5930, 5947}


# =============================================================================
# Common Metrics & Feature Extractors
# =============================================================================

def tpr_at_fpr_boot(y_true, scores, target_fpr=0.001, n_boot=300):
    y_true = np.asarray(y_true)
    scores = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(SEED)

    def calc(yt, sc):
        if len(np.unique(yt)) < 2:
            return 0.0, 0.5
        auc = float(roc_auc_score(yt, sc))
        fpr, tpr, _ = roc_curve(yt, sc)
        valid = tpr[fpr <= target_fpr]
        return (float(valid[-1]) if len(valid) > 0 else 0.0), auc

    pt_tpr, pt_auc = calc(y_true, scores)
    tprs, aucs = [], []
    n = len(y_true)
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        t_b, a_b = calc(y_true[idx], scores[idx])
        tprs.append(t_b)
        aucs.append(a_b)
    return {
        "auc": round(pt_auc, 4),
        "auc_ci95": [round(float(np.percentile(aucs, 2.5)), 4), round(float(np.percentile(aucs, 97.5)), 4)],
        "tpr_pct": round(pt_tpr * 100.0, 2),
        "tpr_ci95": [round(float(np.percentile(tprs, 2.5)) * 100.0, 2), round(float(np.percentile(tprs, 97.5)) * 100.0, 2)],
    }


def multiclass_tpr_at_fpr(y_true, proba, target_fpr=0.01):
    """Macro-averaged One-vs-Rest TPR at given FPR across all classes."""
    y_true = np.asarray(y_true)
    classes = np.unique(y_true)
    tprs = []
    for ci, c in enumerate(classes):
        yt = (y_true == c).astype(int)
        if yt.sum() == 0 or yt.sum() == len(yt):
            continue
        col = ci if proba.shape[1] == len(classes) else int(c)
        fpr, tpr, _ = roc_curve(yt, proba[:, col])
        valid = tpr[fpr <= target_fpr]
        tprs.append(float(valid[-1]) if len(valid) > 0 else 0.0)
    return round(float(np.mean(tprs)) * 100.0, 2) if tprs else 0.0


def strip_tls13_handshake(records):
    """
    Strip outer TLS 1.3 handshake records wrapped in 0x17 (ServerFlight + Client Finished)
    so post-handshake Application Data is compared apples-to-apples (Reality matches outer cert +/-0B).
    """
    if not records:
        return []
    cf_idx = next((i for i, r in enumerate(records) if r["d"] > 0), None)
    if cf_idx is None:
        return records
    # Client Finished in TLS 1.3 is ~53 bytes (36B Finished + 1B content type + 16B AEAD tag)
    if records[cf_idx]["l"] <= 64 and cf_idx > 0:
        return records[cf_idx + 1 :]
    return records


def get_post_hs_records(flow):
    recs = flow["records"]
    if flow.get("pre_stripped", False):
        return recs
    return strip_tls13_handshake(recs)


def cheap_rules(flow, post_hs=False):
    recs = get_post_hs_records(flow) if post_hs else flow["records"]
    min_l = 24 if post_hs else 60
    c2s_app = [r["l"] for r in recs if r["d"] > 0 and r["l"] >= min_l]
    s2c_app = [r["l"] for r in recs if r["d"] < 0 and r["l"] >= min_l]
    all_app = [r["l"] for r in recs if r["l"] >= min_l]

    dyn_hits = sum(1 for l in all_app if any(abs(l - g) <= 2 for g in GO_DYN_LENS))
    h3 = dyn_hits / max(1, len(all_app))

    has_c2s_v4 = (any(1198 <= l <= 1208 for l in c2s_app[:3]) and any(110 <= l <= 120 for l in c2s_app[:4])) or any(
        1296 <= l <= 1306 for l in c2s_app[:3]
    )
    has_s2c_v4 = any(1196 <= l <= 1206 for l in s2c_app[:4])
    h4 = 1.0 if (has_c2s_v4 and has_s2c_v4) else (0.5 if (has_c2s_v4 or has_s2c_v4) else 0.0)

    data_app = all_app[2:] if len(all_app) > 2 else all_app
    b_hits = sum(1 for l in data_app if any(abs(l - (b + 17)) <= 2 for b in V4_BUCKETS))
    h5 = b_hits / max(1, len(data_app))
    h24 = 0.40 * h4 + 0.35 * h5 + 0.25 * h3
    return {"h3": h3, "h4": h4, "h5": h5, "h24": h24}


def extract_features(flow, post_hs=False):
    recs = get_post_hs_records(flow) if post_hs else flow["records"]
    min_l = 24 if post_hs else 60
    all_l = np.array([r["l"] for r in recs if r["l"] >= min_l], dtype=float)
    c2s_l = np.array([r["l"] for r in recs if r["d"] > 0 and r["l"] >= min_l], dtype=float)
    s2c_l = np.array([r["l"] for r in recs if r["d"] < 0 and r["l"] >= min_l], dtype=float)

    def st(a):
        if len(a) == 0:
            return [0.0, 0.0, 0.0, 0.0, 0.0]
        return [
            float(np.mean(a)),
            float(np.std(a)),
            float(np.percentile(a, 50)),
            float(np.percentile(a, 90)),
            float(np.max(a)),
        ]

    first_c2s = [float(c2s_l[i]) if i < len(c2s_l) else 0.0 for i in range(4)]
    first_s2c = [float(s2c_l[i]) if i < len(s2c_l) else 0.0 for i in range(4)]
    uniq_ratio = len(set(int(x) for x in all_l)) / max(1, len(all_l))
    r = cheap_rules(flow, post_hs=post_hs)
    c2s_ratio = (len(c2s_l) + 0.5) / (len(s2c_l) + 0.5)
    return np.array(
        [float(len(all_l)), float(len(c2s_l)), float(len(s2c_l)), c2s_ratio, uniq_ratio, r["h3"], r["h4"], r["h5"]]
        + st(all_l)
        + st(c2s_l)
        + st(s2c_l)
        + first_c2s
        + first_s2c,
        dtype=np.float32,
    )


def extract_early_20_slots(flow):
    """Signed record lengths for first 20 post-handshake slots (FRUGAL MI audit)."""
    recs = [r for r in get_post_hs_records(flow) if r["l"] >= 24]
    out = np.zeros(20, dtype=np.float32)
    for i, r in enumerate(recs[:20]):
        out[i] = float(r["d"] * r["l"])
    return out


def extract_seq(flow, max_len=48, post_hs=False):
    arr = np.zeros((2, max_len), dtype=np.float32)
    recs = get_post_hs_records(flow) if post_hs else flow["records"]
    min_l = 24 if post_hs else 60
    recs = [r for r in recs if r["l"] >= min_l]
    for i, r in enumerate(recs[:max_len]):
        arr[0, i] = float(r["d"])
        arr[1, i] = min(float(r["l"]) / 16384.0, 1.0)
    return arr


def extract_wf_tabular(trace):
    """36-feature tabular representation for Website Fingerprinting (RF/MLP)."""
    recs = trace["records"]
    if not recs:
        return np.zeros(36, dtype=np.float32)
    dirs = np.array([r["d"] for r in recs], dtype=float)
    lens = np.array([r["l"] for r in recs], dtype=float)
    ts = np.array([r.get("t", 0.0) for r in recs], dtype=float)
    iats = np.maximum(0.0, np.diff(ts)) if len(ts) > 1 else np.array([0.0])

    c2s_l = lens[dirs > 0]
    s2c_l = lens[dirs < 0]

    def stats4(a):
        if len(a) == 0:
            return [0.0, 0.0, 0.0, 0.0]
        return [float(np.mean(a)), float(np.std(a)), float(np.percentile(a, 50)), float(np.percentile(a, 90))]

    # Burst statistics
    bursts_c2s, bursts_s2c = [], []
    cur_d, cur_b = dirs[0], lens[0]
    for d, l in zip(dirs[1:], lens[1:]):
        if d == cur_d:
            cur_b += l
        else:
            (bursts_c2s if cur_d > 0 else bursts_s2c).append(cur_b)
            cur_d, cur_b = d, l
    (bursts_c2s if cur_d > 0 else bursts_s2c).append(cur_b)

    # First 10 signed lengths (prefix fingerprint / Holmes)
    prefix10 = [float(dirs[i] * lens[i]) if i < len(recs) else 0.0 for i in range(10)]

    # Cumulative direction concentration (4 quartiles)
    q = max(1, len(dirs) // 4)
    q_dir = [float(np.mean(dirs[i * q : (i + 1) * q])) if i * q < len(dirs) else 0.0 for i in range(4)]

    tot_bytes = float(np.sum(lens))
    c2s_bytes = float(np.sum(c2s_l))
    s2c_bytes = float(np.sum(s2c_l))
    feat = (
        [
            float(len(recs)),
            float(len(c2s_l)),
            float(len(s2c_l)),
            tot_bytes,
            c2s_bytes / (s2c_bytes + 1.0),
            float(len(bursts_c2s) + len(bursts_s2c)),
            float(np.mean(bursts_c2s)) if bursts_c2s else 0.0,
            float(np.mean(bursts_s2c)) if bursts_s2c else 0.0,
            float(np.max(bursts_s2c)) if bursts_s2c else 0.0,
            float(ts[-1] - ts[0]) if len(ts) > 1 else 0.0,
        ]
        + stats4(c2s_l)
        + stats4(s2c_l)
        + stats4(iats)
        + q_dir
        + prefix10
    )
    return np.array(feat, dtype=np.float32)


def extract_wf_seq(trace, max_len=256):
    """3-channel sequence tensor for DF & 1D-CNN: [direction, norm_len, log_iat]."""
    arr = np.zeros((3, max_len), dtype=np.float32)
    recs = trace["records"][:max_len]
    prev_t = recs[0].get("t", 0.0) if recs else 0.0
    for i, r in enumerate(recs):
        t = r.get("t", prev_t)
        iat = max(0.0, t - prev_t)
        prev_t = t
        arr[0, i] = float(r["d"])
        arr[1, i] = min(float(r["l"]) / 16384.0, 1.0)
        arr[2, i] = math.log1p(iat) / 6.0
    return arr


# =============================================================================
# PyTorch Architectures (1D-CNN & Sirinam CCS'18 Deep Fingerprinting DF)
# =============================================================================

class Traffic1DCNN(nn.Module):
    def __init__(self, in_ch=2, num_classes=1):
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv1d(in_ch, 32, 3, padding=1),
            nn.ReLU(),
            nn.BatchNorm1d(32),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.ReLU(),
            nn.BatchNorm1d(64),
            nn.AdaptiveAvgPool1d(4),
            nn.Flatten(),
            nn.Linear(256, 64),
            nn.ReLU(),
        )
        self.drop = nn.Dropout(0.2)
        self.head = nn.Linear(64, num_classes)

    def embed(self, x):
        return self.features(x)

    def forward(self, x):
        z = self.drop(self.features(x))
        out = self.head(z)
        return out.squeeze(-1) if out.shape[-1] == 1 else out


class DeepFingerprintingNet(nn.Module):
    """
    Deep Fingerprinting (DF, Sirinam et al. ACM CCS 2018) adapted for 3-channel
    (direction, length, log-IAT) traffic sequences, exposing 128-d penultimate
    embeddings for Proteus (NDSS'26) drift & cluster recovery evaluation.
    """

    def __init__(self, in_ch=3, num_classes=20):
        super().__init__()
        self.block1 = nn.Sequential(
            nn.Conv1d(in_ch, 32, kernel_size=7, padding=3),
            nn.BatchNorm1d(32),
            nn.ELU(),
            nn.Conv1d(32, 32, kernel_size=7, padding=3),
            nn.BatchNorm1d(32),
            nn.ELU(),
            nn.MaxPool1d(kernel_size=4, stride=2, padding=1),
            nn.Dropout(0.1),
        )
        self.block2 = nn.Sequential(
            nn.Conv1d(32, 64, kernel_size=5, padding=2),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Conv1d(64, 64, kernel_size=5, padding=2),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=4, stride=2, padding=1),
            nn.Dropout(0.1),
        )
        self.block3 = nn.Sequential(
            nn.Conv1d(64, 128, kernel_size=5, padding=2),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Conv1d(128, 128, kernel_size=5, padding=2),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=4, stride=2, padding=1),
            nn.Dropout(0.15),
        )
        self.block4 = nn.Sequential(
            nn.Conv1d(128, 128, kernel_size=3, padding=1),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(4),
            nn.Flatten(),
        )
        self.fc = nn.Sequential(
            nn.Linear(128 * 4, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
        )
        self.drop = nn.Dropout(0.3)
        self.head = nn.Linear(128, num_classes)

    def embed(self, x):
        h = self.block4(self.block3(self.block2(self.block1(x))))
        return self.fc(h)

    def forward(self, x):
        return self.head(self.drop(self.embed(x)))


def cv_binary_cnn(X_seq, y, device, epochs=18):
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(y), dtype=np.float32)
    for tr, va in skf.split(X_seq, y):
        model = Traffic1DCNN(in_ch=X_seq.shape[1], num_classes=1).to(device)
        opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-3)
        loss_fn = nn.BCEWithLogitsLoss()
        dl = DataLoader(
            TensorDataset(torch.tensor(X_seq[tr]), torch.tensor(y[tr], dtype=torch.float32)),
            batch_size=32,
            shuffle=True,
        )
        model.train()
        for _ in range(epochs):
            for xb, yb in dl:
                xb, yb = xb.to(device), yb.to(device)
                opt.zero_grad()
                loss_fn(model(xb), yb).backward()
                opt.step()
        model.eval()
        with torch.no_grad():
            oof[va] = torch.sigmoid(model(torch.tensor(X_seq[va]).to(device))).cpu().numpy()
    return oof


def train_multiclass_nn(ctor, X_tr, y_tr, device, epochs=28, lr=2e-3):
    model = ctor().to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-3)
    loss_fn = nn.CrossEntropyLoss()
    dl = DataLoader(
        TensorDataset(torch.tensor(X_tr), torch.tensor(y_tr, dtype=torch.long)),
        batch_size=32,
        shuffle=True,
    )
    model.train()
    for _ in range(epochs):
        for xb, yb in dl:
            xb, yb = xb.to(device), yb.to(device)
            opt.zero_grad()
            loss_fn(model(xb), yb).backward()
            opt.step()
    model.eval()
    return model


def cv_multiclass_nn(ctor, X_seq, y, num_classes, device, epochs=28):
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof_proba = np.zeros((len(y), num_classes), dtype=np.float32)
    for tr, va in skf.split(X_seq, y):
        model = train_multiclass_nn(ctor, X_seq[tr], y[tr], device, epochs=epochs)
        with torch.no_grad():
            logits = model(torch.tensor(X_seq[va]).to(device))
            oof_proba[va] = torch.softmax(logits, dim=-1).cpu().numpy()
    return oof_proba


# =============================================================================
# Legacy v6 Evaluation (preserved for --legacy-v6)
# =============================================================================

def eval_variant(name, benign, proxy, device, post_hs=False):
    flows = benign + proxy
    y = np.array([0] * len(benign) + [1] * len(proxy))
    X = np.vstack([extract_features(f, post_hs=post_hs) for f in flows])
    X_seq = np.stack([extract_seq(f, post_hs=post_hs) for f in flows])

    rules_out = {}
    for rk in ("h3", "h4", "h5", "h24"):
        sc = np.array([cheap_rules(f, post_hs=post_hs)[rk] for f in flows])
        rules_out[rk] = tpr_at_fpr_boot(y, sc, target_fpr=0.001)

    mi_nats = mutual_info_classif(X, y, n_neighbors=5, random_state=SEED)
    mi_bits = mi_nats / math.log(2.0)
    mi_first_c2s_bits = float(mi_bits[23])
    mi_first_s2c_bits = float(mi_bits[27])
    mi_mean_top5_bits = float(np.mean(np.sort(mi_bits)[-5:]))

    res_mi = {
        "first_c2s_bits": round(mi_first_c2s_bits, 4),
        "first_s2c_bits": round(mi_first_s2c_bits, 4),
        "top5_mean_bits": round(mi_mean_top5_bits, 4),
        "max_feature_bits": round(float(np.max(mi_bits)), 4),
    }

    if post_hs:
        X20 = np.vstack([extract_early_20_slots(f) for f in flows])
        mi20 = mutual_info_classif(X20, y, n_neighbors=5, random_state=SEED) / math.log(2.0)
        res_mi["early_20_mean_bits"] = round(float(np.mean(mi20)), 4)
        res_mi["early_20_max_bits"] = round(float(np.max(mi20)), 4)
        res_mi["early_20_slots_bits"] = [round(float(v), 4) for v in mi20]

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    models = {
        "rf": lambda: RandomForestClassifier(n_estimators=160, random_state=SEED, n_jobs=-1),
        "gbdt": lambda: HistGradientBoostingClassifier(max_depth=5, random_state=SEED),
        "holdout_extratrees": lambda: ExtraTreesClassifier(n_estimators=160, random_state=SEED, n_jobs=-1),
        "holdout_mlp": lambda: make_pipeline(
            StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=200, early_stopping=True, random_state=SEED),
        ),
    }
    ml_out = {}
    for mname, ctor in models.items():
        oof = np.zeros(len(y))
        for tr, va in skf.split(X, y):
            m = ctor()
            m.fit(X[tr], y[tr])
            oof[va] = m.predict_proba(X[va])[:, 1]
        ml_out[mname] = tpr_at_fpr_boot(y, oof, target_fpr=0.01)

    cnn_oof = cv_binary_cnn(X_seq, y, device)
    ml_out["holdout_1d_cnn"] = tpr_at_fpr_boot(y, cnn_oof, target_fpr=0.01)

    start_bytes = [
        sum(r["l"] for r in (get_post_hs_records(f) if post_hs else f["records"])[:4]) for f in proxy
    ]

    return {
        "variant": name,
        "n_benign": len(benign),
        "n_proxy": len(proxy),
        "avg_start4_bytes": round(float(np.mean(start_bytes)), 1) if start_bytes else 0.0,
        "cheap_rules_0.1pct_fpr": rules_out,
        "wefde_mi_bits": res_mi,
        "ml_1pct_fpr": ml_out,
    }


def eval_start_vs_mid(flows):
    X_rows, y_rows = [], []
    for f in flows:
        app = [r["l"] for r in f["records"] if r["l"] >= 60]
        if len(app) < 6:
            continue
        X_rows.append([app[0], app[1], app[2]])
        y_rows.append(1)
        mid = len(app) // 2
        X_rows.append([app[mid], app[mid + 1], app[min(mid + 2, len(app) - 1)]])
        y_rows.append(0)
    if len(set(y_rows)) < 2:
        return 0.5
    X = np.array(X_rows, dtype=float)
    y = np.array(y_rows)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(y))
    for tr, va in skf.split(X, y):
        clf = RandomForestClassifier(n_estimators=100, random_state=SEED)
        clf.fit(X[tr], y[tr])
        oof[va] = clf.predict_proba(X[va])[:, 1]
    return round(float(roc_auc_score(y, oof)), 4)


def eval_n12_c2st(benign, pert_templates):
    def feat(c2s, s2c):
        c0 = c2s[0] if len(c2s) > 0 else 0
        s0 = s2c[0] if len(s2c) > 0 else 0
        s_mean = float(np.mean(s2c)) if len(s2c) > 0 else 0.0
        s_std = float(np.std(s2c)) if len(s2c) > 0 else 0.0
        return [c0, s0, s_mean, s_std, len(s2c)]

    X_real = []
    for f in benign:
        c2s = [r["l"] for r in f["records"] if r["d"] > 0 and r["l"] >= 60]
        s2c = [r["l"] for r in f["records"] if r["d"] < 0 and r["l"] >= 60]
        X_real.append(feat(c2s, s2c))
    X_pert = [feat(t["c2s"], t["s2c"]) for t in pert_templates[: len(X_real)]]

    X = np.array(X_real + X_pert, dtype=float)
    y = np.array([0] * len(X_real) + [1] * len(X_pert))
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(y))
    for tr, va in skf.split(X, y):
        clf = make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(32,), max_iter=300, random_state=SEED))
        clf.fit(X[tr], y[tr])
        oof[va] = clf.predict_proba(X[va])[:, 1]
    auc = float(roc_auc_score(y, oof))
    acc = float(np.mean((oof >= 0.5) == y))
    return {"c2st_auc": round(auc, 4), "c2st_acc_pct": round(acc * 100.0, 2), "n_per_class": len(X_real)}


# =============================================================================
# v7.1 + v7.2 Anti-ML Website Fingerprinting + Proteus Drift Emulation
# =============================================================================

def eval_proteus_drift(traces, num_classes, device):
    """
    Proteus (NDSS'26) drift & cluster recovery emulation:
      - Train DF encoder on Epoch T0 (pre-rotation machines).
      - Extract penultimate embeddings on Epoch T1 (post-rotation fresh Ephemeral Maybenot-v2 machines).
      - Evaluate direct T0 -> T1 transfer ASR AND unsupervised K-Means + Hungarian cluster alignment.
    """
    t0 = [tr for tr in traces if tr.get("epoch", "T0") == "T0"]
    t1 = [tr for tr in traces if tr.get("epoch", "T0") == "T1"]
    if len(t0) < num_classes * 2 or len(t1) < num_classes * 2:
        return {"skipped": True}

    X0 = np.stack([extract_wf_seq(tr) for tr in t0])
    y0 = np.array([tr["site_id"] for tr in t0], dtype=int)
    X1 = np.stack([extract_wf_seq(tr) for tr in t1])
    y1 = np.array([tr["site_id"] for tr in t1], dtype=int)

    model = train_multiclass_nn(
        lambda: DeepFingerprintingNet(in_ch=3, num_classes=num_classes), X0, y0, device, epochs=30
    )
    with torch.no_grad():
        xt1 = torch.tensor(X1).to(device)
        emb1 = model.embed(xt1).cpu().numpy()
        logits1 = model(xt1)
        pred1 = torch.argmax(logits1, dim=-1).cpu().numpy()

    transfer_asr = float(np.mean(pred1 == y1)) * 100.0
    transfer_f1 = float(f1_score(y1, pred1, average="macro", zero_division=0)) * 100.0

    # Unsupervised cluster alignment on T1 embeddings (Proteus unsupervised drift adaptation)
    km = KMeans(n_clusters=num_classes, n_init=10, random_state=SEED)
    cl1 = km.fit_predict(emb1)
    ari = float(adjusted_rand_score(y1, cl1))
    nmi = float(normalized_mutual_info_score(y1, cl1))

    # Optimal Hungarian mapping from discovered clusters -> ground-truth site IDs
    cm = np.zeros((num_classes, num_classes), dtype=int)
    for yt, ct in zip(y1, cl1):
        cm[ct, yt] += 1
    row_ind, col_ind = linear_sum_assignment(-cm)
    cluster_to_site = {r: c for r, c in zip(row_ind, col_ind)}
    aligned_pred = np.array([cluster_to_site.get(c, 0) for c in cl1])
    aligned_f1 = float(f1_score(y1, aligned_pred, average="macro", zero_division=0)) * 100.0

    return {
        "n_t0": len(t0),
        "n_t1": len(t1),
        "t0_to_t1_transfer_asr_pct": round(transfer_asr, 2),
        "t0_to_t1_transfer_f1_pct": round(transfer_f1, 2),
        "kmeans_ari": round(ari, 4),
        "kmeans_nmi": round(nmi, 4),
        "hungarian_aligned_f1_pct": round(aligned_f1, 2),
    }


def eval_wf_profile(name, traces, device):
    y = np.array([tr["site_id"] for tr in traces], dtype=int)
    classes = np.unique(y)
    num_classes = len(classes)
    # Remap site_id to contiguous 0..num_classes-1 if needed
    id_map = {int(c): i for i, c in enumerate(classes)}
    y_norm = np.array([id_map[int(v)] for v in y], dtype=int)
    norm_traces = [{**tr, "site_id": id_map[int(tr["site_id"])]} for tr in traces]

    X_tab = np.vstack([extract_wf_tabular(tr) for tr in norm_traces])
    X_seq = np.stack([extract_wf_seq(tr) for tr in norm_traces])

    # Bandwidth overhead & delay
    payload_tot = sum(max(1, tr.get("payload_bytes", 1)) for tr in norm_traces)
    wire_tot = sum(max(1, tr.get("wire_bytes", 1)) for tr in norm_traces)
    bwo_ratio = wire_tot / float(payload_tot)
    bwo_pct = (bwo_ratio - 1.0) * 100.0
    avg_delay_ms = float(np.mean([tr.get("added_delay_ms", 0.0) for tr in norm_traces]))

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    classifiers = {}

    # Tabular: RF and MLP
    for cname, ctor in {
        "rf": lambda: RandomForestClassifier(n_estimators=180, random_state=SEED, n_jobs=-1),
        "mlp": lambda: make_pipeline(
            StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=200, early_stopping=True, random_state=SEED),
        ),
    }.items():
        oof_proba = np.zeros((len(y_norm), num_classes), dtype=np.float32)
        for tr_i, va_i in skf.split(X_tab, y_norm):
            m = ctor()
            m.fit(X_tab[tr_i], y_norm[tr_i])
            oof_proba[va_i] = m.predict_proba(X_tab[va_i])
        preds = np.argmax(oof_proba, axis=1)
        classifiers[cname] = {
            "macro_f1_pct": round(float(f1_score(y_norm, preds, average="macro", zero_division=0)) * 100.0, 2),
            "asr_pct": round(float(np.mean(preds == y_norm)) * 100.0, 2),
            "tpr_at_1pct_fpr_pct": multiclass_tpr_at_fpr(y_norm, oof_proba, target_fpr=0.01),
        }

    # Sequence: 1D-CNN and Deep Fingerprinting (DF)
    for cname, ctor in {
        "1d_cnn": lambda: Traffic1DCNN(in_ch=3, num_classes=num_classes),
        "df": lambda: DeepFingerprintingNet(in_ch=3, num_classes=num_classes),
    }.items():
        oof_proba = cv_multiclass_nn(ctor, X_seq, y_norm, num_classes, device, epochs=28)
        preds = np.argmax(oof_proba, axis=1)
        classifiers[cname] = {
            "macro_f1_pct": round(float(f1_score(y_norm, preds, average="macro", zero_division=0)) * 100.0, 2),
            "asr_pct": round(float(np.mean(preds == y_norm)) * 100.0, 2),
            "tpr_at_1pct_fpr_pct": multiclass_tpr_at_fpr(y_norm, oof_proba, target_fpr=0.01),
        }

    mean_f1 = round(float(np.mean([v["macro_f1_pct"] for v in classifiers.values()])), 2)
    mean_tpr1 = round(float(np.mean([v["tpr_at_1pct_fpr_pct"] for v in classifiers.values()])), 2)
    proteus = eval_proteus_drift(norm_traces, num_classes, device)

    return {
        "profile": name,
        "num_classes": num_classes,
        "num_traces": len(norm_traces),
        "bwo_pct": round(bwo_pct, 2),
        "bwo_ratio": round(bwo_ratio, 3),
        "added_delay_ms": round(avg_delay_ms, 3),
        "ensemble_mean_macro_f1_pct": mean_f1,
        "ensemble_mean_tpr_at_1pct_fpr_pct": mean_tpr1,
        "classifiers": classifiers,
        "proteus_drift": proteus,
    }


# =============================================================================
# Reality TLS / JA4 / JA4S / Zero-Parse Splice / Windows JA4T Audit
# =============================================================================

def audit_reality_parity(parity_data):
    """Verify Reality TLS parity from live Go probe + static scan of reality.go."""
    reality_go = ROOT / "pkg" / "aether" / "reality" / "reality.go"
    ja4t_static_clean = False
    ja4t_matches = []
    if reality_go.exists():
        src = reality_go.read_text(encoding="utf-8", errors="ignore")
        # Look for uncommented SetReadBuffer(1<<20) or SetWriteBuffer(1<<20) calls
        for idx, line in enumerate(src.splitlines(), 1):
            stripped = line.split("//", 1)[0]
            if re.search(r"Set(Read|Write)Buffer\s*\(\s*(1\s*<<\s*20|1048576)", stripped):
                ja4t_matches.append(f"reality.go:{idx}: {line.strip()}")
        ja4t_static_clean = len(ja4t_matches) == 0

    p = parity_data or {}
    checks = {
        "chrome_133_plus": int(p.get("chrome_version", 0)) >= 133,
        "alps_17613": int(p.get("alps_codepoint", 0)) == 17613,
        "pq_x25519_mlkem768": bool(p.get("has_x25519_mlkem768", False)),
        "distinct_os_profiles": bool(p.get("distinct_os_profiles", False)),
        "ja4s_match": bool(p.get("ja4s_match", False)),
        "server_hello_len_parity_0b": p.get("server_hello_len_diff") == 0,
        "zero_parse_splice_passed": bool(p.get("zero_parse_splice_passed", False))
        and int(p.get("local_tls_alerts", -1)) == 0,
        "windows_ja4t_no_1mb_override": ja4t_static_clean and bool(p.get("windows_ja4t_clean", True)),
    }
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "probe_details": p,
        "ja4t_static_violations": ja4t_matches,
    }


# =============================================================================
# Runners
# =============================================================================

def run_legacy_v6():
    t0 = time.time()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    all_flows = json.loads(FLOWS_V6.read_text(encoding="utf-8"))
    pert = json.loads(N12_PATH.read_text(encoding="utf-8"))

    benign = [f for f in all_flows if f["label"] == "benign"]
    v4 = [f for f in all_flows if f["label"] == "helix_v4"]
    v51 = [f for f in all_flows if f["label"] == "helix_v5"]
    v60 = [f for f in all_flows if f["label"] == "helix_v6"]

    print(f"=== LEGACY N14 + N15 CI STEALTH GATE ({device}) | benign={len(benign)} v4={len(v4)} v5.1={len(v51)} v6.0={len(v60)} ===")
    r_v4 = eval_variant("Helix v4.0", benign, v4, device)
    r_v51 = eval_variant("Helix v5.1 (Kemeleon + VarPad + BulkFix)", benign, v51, device)
    r_v60 = eval_variant("Helix v6.0 (N2 McEliece-96B + N3/N4 StreamHS + N11-N13 Morph)", benign, v60, device)

    start_mid = {
        "v4.0_start_vs_mid_auc": eval_start_vs_mid(v4),
        "v5.1_start_vs_mid_auc": eval_start_vs_mid(v51),
        "v6.0_real_start_vs_mid_auc": eval_start_vs_mid(v60),
    }
    c2st = eval_n12_c2st(benign, pert)

    for res in (r_v4, r_v51, r_v60):
        cr = res["cheap_rules_0.1pct_fpr"]
        mi = res["wefde_mi_bits"]
        ml = res["ml_1pct_fpr"]
        print(
            f"  {res['variant']:<62} | H3={cr['h3']['tpr_pct']:5.1f}% H4={cr['h4']['tpr_pct']:5.1f}% "
            f"H5={cr['h5']['tpr_pct']:5.1f}% H24={cr['h24']['tpr_pct']:5.1f}% | "
            f"MI(c2s0)={mi['first_c2s_bits']:.3f}b MI(s2c0)={mi['first_s2c_bits']:.3f}b | "
            f"1D-CNN AUC={ml['holdout_1d_cnn']['auc']:.4f} (TPR@1%={ml['holdout_1d_cnn']['tpr_pct']:5.1f}%) "
            f"MLP AUC={ml['holdout_mlp']['auc']:.4f}"
        )
    print(
        f"  N3/N4 Start-vs-Mid AUC: v4={start_mid['v4.0_start_vs_mid_auc']} -> "
        f"v5.1={start_mid['v5.1_start_vs_mid_auc']} -> v6.0 REAL={start_mid['v6.0_real_start_vs_mid_auc']}"
    )
    print(f"  N12 C2ST: AUC={c2st['c2st_auc']} | Acc={c2st['c2st_acc_pct']}% (n={c2st['n_per_class']}/class)")

    gate_pass = (
        r_v60["cheap_rules_0.1pct_fpr"]["h24"]["tpr_pct"] <= 1.0
        and r_v60["wefde_mi_bits"]["first_c2s_bits"] < r_v51["wefde_mi_bits"]["first_c2s_bits"]
    )
    report = {
        "device": str(device),
        "elapsed_sec": round(time.time() - t0, 2),
        "gate_passed": gate_pass,
        "v4": r_v4,
        "v51": r_v51,
        "v60": r_v60,
        "n3_n4_start_vs_mid": start_mid,
        "n12_c2st": c2st,
    }
    OUT_V6_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"LEGACY CI STEALTH GATE RESULT: {'PASS' if gate_pass else 'FAIL'} (saved {OUT_V6_PATH})")
    sys.exit(0 if gate_pass else 1)


def run_v72_gate(input_path: Path, out_path: Path):
    t0 = time.time()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    data = json.loads(input_path.read_text(encoding="utf-8"))

    print(f"=== AETHER-HELIX v7.1 + v7.2 CI STEALTH & ANTI-ML RELEASE GATE ({device}) ===")

    # 1. Post-Handshake FRUGAL / WeFDE MI & Cheap DPI Rules
    ph = data["post_hs_flows"]
    benign = ph["benign"]
    v70 = ph["helix_v70"]
    v72_bal = ph["helix_v72_balanced"]
    v72_max = ph.get("helix_v72_daita_max", [])

    r_v70 = eval_variant("Helix v7.0 Baseline (Cert Corpus + 4x Prekey Burst)", benign, v70, device, post_hs=True)
    r_v72_bal = eval_variant("Helix v7.1/v7.2 Balanced (FRUGAL + Palette + SAC)", benign, v72_bal, device, post_hs=True)
    r_v72_max = (
        eval_variant("Helix v7.2 DAITA-Max (Maybenot-v2 1024+ FSM)", benign, v72_max, device, post_hs=True)
        if v72_max
        else None
    )

    print("\n[Gate 1] Post-Handshake FRUGAL / WeFDE MI & Cheap DPI Rules (0.1% FPR):")
    for res in [r for r in (r_v70, r_v72_bal, r_v72_max) if r is not None]:
        cr = res["cheap_rules_0.1pct_fpr"]
        mi = res["wefde_mi_bits"]
        print(
            f"  {res['variant']:<52} | H24={cr['h24']['tpr_pct']:5.1f}% | "
            f"MI(c2s0)={mi['first_c2s_bits']:.4f}b MI(s2c0)={mi['first_s2c_bits']:.4f}b "
            f"Early20-mean={mi.get('early_20_mean_bits', 0):.4f}b | Start4={res['avg_start4_bytes']:.0f}B"
        )

    s2c0_v72 = r_v72_bal["wefde_mi_bits"]["first_s2c_bits"]
    h24_v72 = r_v72_bal["cheap_rules_0.1pct_fpr"]["h24"]["tpr_pct"]
    gate1_checks = {
        "wefde_s2c0_mi_lt_0_05": s2c0_v72 < 0.05,
        "wefde_s2c0_mi_lt_0_03_v72_target": s2c0_v72 < 0.03,
        "h24_tpr_le_1pct": h24_v72 <= 1.0,
        "handshake_start_bytes_saved": r_v72_bal["avg_start4_bytes"] < r_v70["avg_start4_bytes"],
    }
    gate1_pass = gate1_checks["wefde_s2c0_mi_lt_0_05"] and gate1_checks["h24_tpr_le_1pct"]

    # 2. Anti-ML Website Fingerprinting (DF, 1D-CNN, RF, MLP) + Proteus Drift Emulation
    wf = data["wf_dataset"]
    wf_v70 = eval_wf_profile("v7.0 Baseline (4-const FSM)", wf["v70_baseline"], device)
    wf_bal = eval_wf_profile("v7.2 Balanced (<=15% BWO, 0ms)", wf["v72_balanced"], device)
    wf_max = eval_wf_profile("v7.2 DAITA-Max (<=2.4x BWO)", wf["v72_daita_max"], device)

    f1_cut_pct = (
        100.0 * (1.0 - wf_bal["ensemble_mean_macro_f1_pct"] / max(1e-6, wf_v70["ensemble_mean_macro_f1_pct"]))
    )
    tpr1_cut_pct = (
        100.0
        * (1.0 - wf_bal["ensemble_mean_tpr_at_1pct_fpr_pct"] / max(1e-6, wf_v70["ensemble_mean_tpr_at_1pct_fpr_pct"]))
    )

    print("\n[Gate 2] Anti-ML Website Fingerprinting (DF / 1D-CNN / RF / MLP) + Proteus Drift:")
    for w in (wf_v70, wf_bal, wf_max):
        cl = w["classifiers"]
        pr = w["proteus_drift"]
        print(
            f"  {w['profile']:<32} | BWO={w['bwo_pct']:+6.1f}% ({w['bwo_ratio']:.2f}x) d={w['added_delay_ms']:.2f}ms | "
            f"DF ASR={cl['df']['asr_pct']:5.1f}% F1={cl['df']['macro_f1_pct']:5.1f}% | "
            f"1D-CNN ASR={cl['1d_cnn']['asr_pct']:5.1f}% | RF F1={cl['rf']['macro_f1_pct']:5.1f}% | "
            f"MLP F1={cl['mlp']['macro_f1_pct']:5.1f}% | "
            f"Ens F1={w['ensemble_mean_macro_f1_pct']:5.1f}% TPR@1%={w['ensemble_mean_tpr_at_1pct_fpr_pct']:5.1f}% | "
            f"Proteus T0->T1 ASR={pr.get('t0_to_t1_transfer_asr_pct', -1):5.1f}% ARI={pr.get('kmeans_ari', -1):.3f}"
        )
    print(f"  Balanced reduction vs v7.0: macro-F1 cut = {f1_cut_pct:.1f}%, TPR@1%FPR cut = {tpr1_cut_pct:.1f}% (Gate: >= 60.0%)")

    df_max_asr = wf_max["classifiers"]["df"]["asr_pct"]
    cnn_max_asr = wf_max["classifiers"]["1d_cnn"]["asr_pct"]
    proteus_max_ari = wf_max["proteus_drift"].get("kmeans_ari", 1.0)
    proteus_max_asr = wf_max["proteus_drift"].get("t0_to_t1_transfer_asr_pct", 100.0)

    gate2_checks = {
        "balanced_bwo_le_15pct": wf_bal["bwo_pct"] <= 15.0,
        "balanced_zero_delay": wf_bal["added_delay_ms"] <= 0.1,
        "balanced_cut_ge_60pct": (f1_cut_pct >= 60.0) or (tpr1_cut_pct >= 60.0),
        "balanced_f1_cut_ge_60pct": f1_cut_pct >= 60.0,
        "balanced_tpr1_cut_ge_60pct": tpr1_cut_pct >= 60.0,
        "daita_max_bwo_le_2_4x": wf_max["bwo_ratio"] <= 2.40,
        "daita_max_df_asr_lt_10pct": df_max_asr < 10.0,
        "daita_max_1d_cnn_asr_lt_10pct": cnn_max_asr < 10.0,
        "proteus_cluster_recovery_defeated": proteus_max_ari < 0.15 and proteus_max_asr < 15.0,
    }
    gate2_pass = (
        gate2_checks["balanced_bwo_le_15pct"]
        and gate2_checks["balanced_zero_delay"]
        and gate2_checks["balanced_cut_ge_60pct"]
        and gate2_checks["daita_max_bwo_le_2_4x"]
        and gate2_checks["daita_max_df_asr_lt_10pct"]
        and gate2_checks["daita_max_1d_cnn_asr_lt_10pct"]
        and gate2_checks["proteus_cluster_recovery_defeated"]
    )

    # 3. Reality JA4 / JA4S / Zero-Parse Splice / Windows JA4T Parity
    reality_res = audit_reality_parity(data.get("reality_parity", {}))
    print("\n[Gate 3] Reality TLS / JA4 / JA4S / Zero-Parse Splice / Windows JA4T Parity:")
    for k, v in reality_res["checks"].items():
        print(f"  {k:<34}: {'PASS' if v else 'FAIL'}")
    if reality_res["ja4t_static_violations"]:
        print(f"  JA4T static violations: {reality_res['ja4t_static_violations']}")

    overall_pass = gate1_pass and gate2_pass and reality_res["passed"]
    report = {
        "mode": "v7.1+v7.2",
        "device": str(device),
        "elapsed_sec": round(time.time() - t0, 2),
        "overall_gate_passed": overall_pass,
        "gate1_frugal_wefde": {
            "passed": gate1_pass,
            "checks": gate1_checks,
            "v70": r_v70,
            "v72_balanced": r_v72_bal,
            "v72_daita_max": r_v72_max,
        },
        "gate2_anti_ml_wf": {
            "passed": gate2_pass,
            "checks": gate2_checks,
            "balanced_macro_f1_cut_pct": round(f1_cut_pct, 2),
            "balanced_tpr1_cut_pct": round(tpr1_cut_pct, 2),
            "v70_baseline": wf_v70,
            "v72_balanced": wf_bal,
            "v72_daita_max": wf_max,
        },
        "gate3_reality_parity": reality_res,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n=== OVERALL v7.1 + v7.2 CI STEALTH & ANTI-ML GATE: {'PASS' if overall_pass else 'FAIL'} ({report['elapsed_sec']}s) ===")
    print(f"Saved report -> {out_path}")
    sys.exit(0 if overall_pass else 1)


def main():
    ap = argparse.ArgumentParser(description="Aether-Helix CI Stealth & Anti-ML Release Gate")
    ap.add_argument("--legacy-v6", action="store_true", help="Run legacy v4/v5.1/v6.0 gate")
    ap.add_argument("--v72-input", type=Path, default=None, help="Path to v7.1/v7.2 captured flow + WF + Reality JSON")
    ap.add_argument("--v72-out", type=Path, default=DEFAULT_V72_OUT, help="Output report JSON path for v7.2 gate")
    args = ap.parse_args()

    if args.legacy_v6:
        run_legacy_v6()
        return

    inp = args.v72_input if args.v72_input is not None else DEFAULT_V72_INPUT
    if inp.exists():
        run_v72_gate(inp, args.v72_out)
    elif FLOWS_V6.exists():
        print(f"Note: {inp} not found; falling back to legacy v6 gate (pass --v72-input for v7.1/v7.2).")
        run_legacy_v6()
    else:
        print(f"ERROR: Neither {inp} nor {FLOWS_V6} exists.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
