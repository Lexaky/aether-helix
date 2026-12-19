import json
import statistics
import sys
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from pcap_parser import parse_pcap
from run_audit import analyze_quicstep, encapsulated_tls_score, extract_bursts, extract_flow_features
from deep_analysis import FEATURE_NAMES_32, SHAPE_ONLY_IDX

pcap_path = sys.argv[1]
flows = parse_pcap(pcap_path, "2.26.137.58")

# Stage B: Check UDP :14481 direct flows for ZERO Long-Header Initial packets!
udp_14481 = [fl for (pr, sp, ci, cp), fl in flows.items() if pr == "udp" and sp == 14481]
qs_proof = analyze_quicstep(udp_14481)
print("=== STAGE B: TWO-CHANNEL QUICSTEP PCAP PROOF (UDP :14481, SNI='instagram.com') ===")
print(json.dumps(qs_proof, indent=2))

# Stage C: Benign Web (:14483) vs NetGuise-Huma v2 (:14484) — multi-asset page loads (>= 35 data pkts; excludes 1-GET active probe check)
benign = [fl for (pr, sp, ci, cp), fl in flows.items() if pr == "tcp" and sp == 14483 and len([p for p in fl.packets if p[3] > 0]) >= 35]
huma2 = [fl for (pr, sp, ci, cp), fl in flows.items() if pr == "tcp" and sp == 14484 and len([p for p in fl.packets if p[3] > 0]) >= 35]
print(f"\n=== STAGE C: NETGUISE-HUMA V2 AUDIT (benign={len(benign)} vs huma_v2={len(huma2)}) ===")

if len(benign) >= 4 and len(huma2) >= 4:
    X_full = np.array([extract_flow_features(f) for f in benign] + [extract_flow_features(f) for f in huma2])
    X_shape = X_full[:, SHAPE_ONLY_IDX]
    y = np.array([0] * len(benign) + [1] * len(huma2))
    cv = StratifiedKFold(n_splits=min(5, len(benign), len(huma2)), shuffle=True, random_state=42)
    rf_f = cross_val_predict(RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42), X_full, y, cv=cv, method="predict_proba")[:, 1]
    gb_f = cross_val_predict(GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42), X_full, y, cv=cv, method="predict_proba")[:, 1]
    rf_s = cross_val_predict(RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42), X_shape, y, cv=cv, method="predict_proba")[:, 1]
    gb_s = cross_val_predict(GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42), X_shape, y, cv=cv, method="predict_proba")[:, 1]

    b_etls = [encapsulated_tls_score(f) for f in benign]
    thr = max(0.72, float(np.percentile(b_etls, 90)) + 0.05)
    h_etls = [encapsulated_tls_score(f) for f in huma2]
    etls_tpr = round(100.0 * sum(1 for s in h_etls if s >= thr) / len(h_etls), 1)

    near_t, far_t = [], []
    ordered = sorted(huma2, key=lambda f: f.packets[0][0])
    for idx, fl in enumerate(ordered):
        bursts = extract_bursts(fl, skip_outer_tls=True)
        turns = [(bursts[i+1][2]-bursts[i][3])*1000.0 for i in range(len(bursts)-1) if bursts[i][0]==1 and bursts[i+1][0]==-1 and 0 <= (bursts[i+1][2]-bursts[i][3])*1000.0 <= 2000]
        if turns:
            peak = max(turns[:6])
            (far_t if idx % 4 in (2, 3) else near_t).append(peak)
    rtt_leak = round(statistics.median(far_t) - statistics.median(near_t), 2) if (near_t and far_t) else 0.0

    res = {
        "n_benign": len(benign),
        "n_huma_v2": len(huma2),
        "auc_full_rf": round(float(roc_auc_score(y, rf_f)), 3),
        "auc_full_gbdt": round(float(roc_auc_score(y, gb_f)), 3),
        "auc_shape_rf": round(float(roc_auc_score(y, rf_s)), 3),
        "auc_shape_gbdt": round(float(roc_auc_score(y, gb_s)), 3),
        "etls24_tpr_pct": etls_tpr,
        "near_peak_ms": round(statistics.median(near_t), 2) if near_t else 0.0,
        "far_peak_ms": round(statistics.median(far_t), 2) if far_t else 0.0,
        "rtt_leak_ms": rtt_leak,
    }
    print(json.dumps(res, indent=2))
    idxs = [0, 3, 4, 5, 6, 9, 15, 16, 18, 20, 23]
    print("\nFeature Medians (Benign Web vs NetGuise-Huma v2):")
    print(f"{'Class':<15} " + " ".join(f"{FEATURE_NAMES_32[i][:9]:>9}" for i in idxs))
    for nm, fls in [("benign-web", benign), ("huma-v2", huma2)]:
        M = np.median(np.array([extract_flow_features(f) for f in fls]), axis=0)
        print(f"{nm:<15} " + " ".join(f"{M[i]:>9.3f}" for i in idxs))
    json.dump({"stage_b_quicstep": qs_proof, "stage_c_huma_v2": res}, open("stage_bc_audit.json", "w"), indent=2)
