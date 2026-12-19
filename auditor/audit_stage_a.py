import json
import statistics
import sys
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from pcap_parser import parse_pcap
from run_audit import encapsulated_tls_score, extract_bursts, extract_flow_features
from deep_analysis import FEATURE_NAMES_32, SHAPE_ONLY_IDX

pcap_path = sys.argv[1]
meta_path = sys.argv[2]
meta = json.load(open(meta_path))

flows = parse_pcap(pcap_path, "2.26.137.58")
udp_flows = sorted(
    [fl for (pr, sp, ci, cp), fl in flows.items() if pr == "udp" and sp == 14480 and len([p for p in fl.packets if p[3] > 0]) >= 20],
    key=lambda f: f.packets[0][0],
)

t_obs = meta["obscura_start_unix"]
t_bench = meta["bench_start_unix"]
benign = [f for f in udp_flows if f.packets[0][0] < t_obs]
obscura = [f for f in udp_flows if t_obs <= f.packets[0][0] < t_bench]

print(f"Stage A PCAP flows on UDP :14480 -> benign={len(benign)}, obscura_rtp={len(obscura)}")

X_full = np.array([extract_flow_features(f) for f in benign] + [extract_flow_features(f) for f in obscura])
X_shape = X_full[:, SHAPE_ONLY_IDX]
y = np.array([0] * len(benign) + [1] * len(obscura))

cv = StratifiedKFold(n_splits=min(5, len(benign), len(obscura)), shuffle=True, random_state=42)
rf_f = cross_val_predict(RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42), X_full, y, cv=cv, method="predict_proba")[:, 1]
gb_f = cross_val_predict(GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42), X_full, y, cv=cv, method="predict_proba")[:, 1]
rf_s = cross_val_predict(RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42), X_shape, y, cv=cv, method="predict_proba")[:, 1]
gb_s = cross_val_predict(GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42), X_shape, y, cv=cv, method="predict_proba")[:, 1]

# Cross-layer RTT & eTLS
b_etls = [encapsulated_tls_score(f) for f in benign]
thr = max(0.72, float(np.percentile(b_etls, 90)) + 0.05) if b_etls else 0.75
o_etls = [encapsulated_tls_score(f) for f in obscura]
etls_tpr = round(100.0 * sum(1 for s in o_etls if s >= thr) / max(len(o_etls), 1), 1)

near_t, far_t = [], []
for idx, fl in enumerate(obscura):
    bursts = extract_bursts(fl, skip_outer_tls=False)
    turns = [(bursts[i+1][2]-bursts[i][3])*1000.0 for i in range(len(bursts)-1) if bursts[i][0]==1 and bursts[i+1][0]==-1 and 0 <= (bursts[i+1][2]-bursts[i][3])*1000.0 <= 2000]
    if turns:
        peak = max(turns[:6])
        (far_t if idx % 4 in (2, 3) else near_t).append(peak)
rtt_leak = round(statistics.median(far_t) - statistics.median(near_t), 2) if (near_t and far_t) else 0.0

res = {
    "n_benign": len(benign),
    "n_obscura_rtp": len(obscura),
    "auc_full_rf": round(float(roc_auc_score(y, rf_f)), 3),
    "auc_full_gbdt": round(float(roc_auc_score(y, gb_f)), 3),
    "auc_shape_rf": round(float(roc_auc_score(y, rf_s)), 3),
    "auc_shape_gbdt": round(float(roc_auc_score(y, gb_s)), 3),
    "etls24_tpr_pct": etls_tpr,
    "near_peak_ms": round(statistics.median(near_t), 2) if near_t else 0.0,
    "far_peak_ms": round(statistics.median(far_t), 2) if far_t else 0.0,
    "rtt_leak_ms": rtt_leak,
    "bulk_clean_kbps": round(meta.get("bulk_clean_kbps", 0), 1),
    "bulk_5pct_loss_kbps": round(meta.get("bulk_5pct_loss_kbps", 0), 1),
}

print("\n=== STAGE A: OBSCURA-RTP (IN-BAND SRTP, ZERO SCTP) AUDIT ===")
print(json.dumps(res, indent=2))

# Feature median comparison
idxs = [0, 3, 4, 5, 6, 9, 15, 16, 18, 20, 23]
print("\nFeature Medians (Benign WebRTC vs Obscura-RTP):")
print(f"{'Class':<14} " + " ".join(f"{FEATURE_NAMES_32[i][:9]:>9}" for i in idxs))
for nm, fls in [("benign-rtc", benign), ("obscura-rtp", obscura)]:
    M = np.median(np.array([extract_flow_features(f) for f in fls]), axis=0)
    print(f"{nm:<14} " + " ".join(f"{M[i]:>9.3f}" for i in idxs))

json.dump(res, open("stage_a_audit.json", "w"), indent=2)
