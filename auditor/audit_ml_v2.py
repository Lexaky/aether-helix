import json
import statistics
import sys
from collections import defaultdict
from typing import Dict, List

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from pcap_parser import Flow, parse_pcap
from run_audit import encapsulated_tls_score, extract_bursts, extract_flow_features, gfw_usenix2023_blocked
from deep_analysis import FEATURE_NAMES_32, SHAPE_ONLY_IDX

PORT_MAP_V2 = {
    ("tcp", 14470): "benign-cover-v2",
    ("tcp", 14471): "netguise-huma",
    ("tcp", 14472): "maybenot-ephemeral",
    ("tcp", 14473): "tls-grpc-control",
    ("udp", 14474): "webrtc-v2-all",
}


def eval_pair(benign: List[Flow], target: List[Flow], label: str) -> Dict:
    if len(benign) < 4 or len(target) < 4:
        return {"label": label, "n_benign": len(benign), "n_target": len(target), "auc_full_rf": -1, "auc_shape_rf": -1}

    X_full = np.array([extract_flow_features(f) for f in benign] + [extract_flow_features(f) for f in target])
    X_shape = X_full[:, SHAPE_ONLY_IDX]
    y = np.array([0] * len(benign) + [1] * len(target))
    cv = StratifiedKFold(n_splits=min(5, len(benign), len(target)), shuffle=True, random_state=42)

    rf_full = RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42)
    gb_full = GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)
    rf_shape = RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42)
    gb_shape = GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)

    p_rf_f = cross_val_predict(rf_full, X_full, y, cv=cv, method="predict_proba")[:, 1]
    p_gb_f = cross_val_predict(gb_full, X_full, y, cv=cv, method="predict_proba")[:, 1]
    p_rf_s = cross_val_predict(rf_shape, X_shape, y, cv=cv, method="predict_proba")[:, 1]
    p_gb_s = cross_val_predict(gb_shape, X_shape, y, cv=cv, method="predict_proba")[:, 1]

    rf_shape.fit(X_shape, y)
    top3 = sorted(
        [(FEATURE_NAMES_32[SHAPE_ONLY_IDX[i]], round(float(imp), 3)) for i, imp in enumerate(rf_shape.feature_importances_)],
        key=lambda x: -x[1],
    )[:3]

    # Upstream Cross-layer RTT near (even idx / first half) vs far (idx 2,3,6,7)
    ordered = sorted(target, key=lambda fl: fl.packets[0][0])
    near_t, far_t = [], []
    for idx, fl in enumerate(ordered):
        bursts = extract_bursts(fl, skip_outer_tls=True)
        turns = [
            (bursts[i + 1][2] - bursts[i][3]) * 1000.0
            for i in range(len(bursts) - 1)
            if bursts[i][0] == 1 and bursts[i + 1][0] == -1 and bursts[i][1] >= 40 and bursts[i + 1][1] >= 40
            and 0 <= (bursts[i + 1][2] - bursts[i][3]) * 1000.0 <= 2000
        ]
        if not turns:
            continue
        peak = max(turns[:6]) if turns[:6] else max(turns)
        if idx % 4 in (2, 3):
            far_t.append(peak)
        else:
            near_t.append(peak)

    # eTLS score vs benign 90th pct
    b_etls = [encapsulated_tls_score(f) for f in benign]
    thr = max(0.72, float(np.percentile(b_etls, 90)) + 0.05) if b_etls else 0.75
    t_etls = [encapsulated_tls_score(f) for f in target]
    etls_tpr = round(100.0 * sum(1 for s in t_etls if s >= thr) / len(t_etls), 1)

    return {
        "label": label,
        "n_benign": len(benign),
        "n_target": len(target),
        "auc_full_rf": round(float(roc_auc_score(y, p_rf_f)), 3),
        "auc_full_gbdt": round(float(roc_auc_score(y, p_gb_f)), 3),
        "auc_shape_rf": round(float(roc_auc_score(y, p_rf_s)), 3),
        "auc_shape_gbdt": round(float(roc_auc_score(y, p_gb_s)), 3),
        "etls24_tpr_pct": etls_tpr,
        "near_peak_ms": round(statistics.median(near_t), 1) if near_t else 0.0,
        "far_peak_ms": round(statistics.median(far_t), 1) if far_t else 0.0,
        "rtt_leak_ms": round(statistics.median(far_t) - statistics.median(near_t), 1) if (near_t and far_t) else 0.0,
        "top3_shape_features": top3,
    }


def main():
    pcap_path = sys.argv[1]
    meta_path = sys.argv[2]
    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    flows = parse_pcap(pcap_path, server_ip="2.26.137.58")
    by_proto: Dict[str, List[Flow]] = defaultdict(list)
    for (pstr, sport, cip, cport), fl in flows.items():
        name = PORT_MAP_V2.get((pstr, sport))
        if not name:
            continue
        if len([p for p in fl.packets if p[3] > 0]) >= 5:
            by_proto[name].append(fl)

    # Split UDP :14474 flows into benign-webrtc vs obscura-v2 by timestamp boundary from meta!
    rtc_split_ts = meta.get("obscura_v2_start_unix", 0.0)
    all_rtc = sorted(by_proto.get("webrtc-v2-all", []), key=lambda f: f.packets[0][0])
    benign_rtc = [f for f in all_rtc if f.packets[0][0] < rtc_split_ts]
    obscura_rtc = [f for f in all_rtc if f.packets[0][0] >= rtc_split_ts]

    benign_web = by_proto.get("benign-cover-v2", [])
    results = [
        eval_pair(benign_web, by_proto.get("tls-grpc-control", []), "tls-grpc-control vs benign-web"),
        eval_pair(benign_web, by_proto.get("maybenot-ephemeral", []), "maybenot-ephemeral (PoPETs'26) vs benign-web"),
        eval_pair(benign_web, by_proto.get("netguise-huma", []), "netguise-huma (NDSS'26+NetGuise) vs benign-web"),
        eval_pair(benign_rtc, obscura_rtc, "obscura-v2 (VBR-Compensated WebRTC) vs benign-webrtc"),
    ]

    print(f"\n{'Comparison':<52} {'N':>6} {'AUC-F':>6} {'AUC-S':>6} {'eTLS':>6} {'RTTLeak':>8} {'Top Shape Features'}")
    print("-" * 125)
    for r in results:
        top = ", ".join(f"{k}({v})" for k, v in r.get("top3_shape_features", []))
        print(f"{r['label']:<52} {r['n_benign']:>2}/{r['n_target']:<3} {r['auc_full_rf']:>6.3f} {r['auc_shape_rf']:>6.3f} {r['etls24_tpr_pct']:>5.1f}% {r['rtt_leak_ms']:>+7.1f}m {top}")

    with open("ml_v2_audit.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("\nSaved ml_v2_audit.json")


if __name__ == "__main__":
    main()
