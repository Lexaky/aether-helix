import json
import math
import statistics
import sys
from collections import defaultdict
from typing import Dict, List

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from pcap_parser import Flow, parse_pcap
from run_audit import (
    PORT_TO_PROTO,
    cross_layer_rtt_metrics,
    encapsulated_tls_score,
    extract_bursts,
    extract_flow_features,
    gfw_usenix2023_blocked,
)

FEATURE_NAMES_32 = [
    "n_pkts", "n_c2s", "n_s2c", "bytes_c2s", "bytes_s2c",
    "ratio_bytes_c2s_s2c", "ratio_pkts_c2s_s2c", "duration", "pps",
    "pkt_len_entropy", "n_bursts",
    "c2s_burst_mean", "c2s_burst_max", "s2c_burst_mean", "s2c_burst_max",
    "len_mean", "len_std", "len_p25", "len_p50", "len_p95",
    "iat_mean", "iat_std", "iat_p25", "iat_p50",
    "early_0", "early_1", "early_2", "early_3", "early_4", "early_5", "early_6", "early_7",
]

# Volume-invariant / shape-only indices (drop raw packet/byte counts & total duration!)
SHAPE_ONLY_IDX = [5, 6, 8, 9, 15, 16, 17, 18, 19, 20, 21, 22, 23]


def merge_pcaps(pcap_paths: List[str], server_ip: str = "2.26.137.58") -> Dict[str, List[Flow]]:
    by_proto: Dict[str, List[Flow]] = defaultdict(list)
    for idx, p in enumerate(pcap_paths):
        flows = parse_pcap(p, server_ip=server_ip)
        for (pstr, sport, cip, cport), fl in flows.items():
            name = PORT_TO_PROTO.get((pstr, sport))
            if not name:
                continue
            data_pkts = [x for x in fl.packets if x[3] > 0]
            if len(data_pkts) >= 4:
                # Only take tls-grpc from supplemental pcap if main pcap had 0
                if idx > 0 and name != "tls-grpc":
                    continue
                by_proto[name].append(fl)
    return by_proto


def analyze_top_leaks(benign: List[Flow], proto: List[Flow]):
    if len(benign) < 4 or len(proto) < 4:
        return {"auc_full": -1, "auc_shape_only": -1, "top3_leaking_features": []}
    X_full = np.array([extract_flow_features(f) for f in benign] + [extract_flow_features(f) for f in proto])
    X_shape = X_full[:, SHAPE_ONLY_IDX]
    y = np.array([0] * len(benign) + [1] * len(proto))
    n_splits = min(5, len(benign), len(proto))
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

    rf_full = RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42)
    probs_full = cross_val_predict(rf_full, X_full, y, cv=cv, method="predict_proba")[:, 1]
    auc_full = round(float(roc_auc_score(y, probs_full)), 3)

    rf_shape = RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42)
    probs_shape = cross_val_predict(rf_shape, X_shape, y, cv=cv, method="predict_proba")[:, 1]
    auc_shape = round(float(roc_auc_score(y, probs_shape)), 3)

    # Fit once on shape-only features to inspect which structural features leak most
    rf_shape.fit(X_shape, y)
    imps = sorted(
        [(FEATURE_NAMES_32[SHAPE_ONLY_IDX[i]], round(float(imp), 3)) for i, imp in enumerate(rf_shape.feature_importances_)],
        key=lambda x: -x[1],
    )[:3]
    return {"auc_full": auc_full, "auc_shape_only": auc_shape, "top3_leaking_features": imps}


def analyze_upstream_rtt_leak(flows: List[Flow]) -> Dict:
    """
    Separates flows into chronological order (first 6 flows = TLS-in-TLS workload:
      flows 0,1,4,5 = nearby 0ms target [example.com / github.com];
      flows 2,3 = distant +90/+120ms target [example.com+90ms / wikipedia+120ms])
    and measures whether distant upstream latency leaks onto the wire!
    """
    ordered = sorted(flows, key=lambda fl: fl.packets[0][0])
    tls_flows = ordered[:6]
    near_turns, far_turns = [], []
    all_max_turns = []
    for idx, fl in enumerate(tls_flows):
        bursts = extract_bursts(fl, skip_outer_tls=True)
        turns = []
        for i in range(len(bursts) - 1):
            d1, b1, _, t1e = bursts[i]
            d2, b2, t2s, _ = bursts[i + 1]
            if d1 == 1 and d2 == -1 and b1 >= 40 and b2 >= 40:
                gap = (t2s - t1e) * 1000.0
                if 0.0 <= gap <= 2000.0:
                    turns.append(gap)
        if not turns:
            continue
        # Look at p90 / max turnaround inside early TLS window (captures upstream handshake RTT!)
        peak = max(turns[:6]) if turns[:6] else max(turns)
        med = statistics.median(turns)
        all_max_turns.append(peak)
        if idx in (2, 3):
            far_turns.append(peak)
        else:
            near_turns.append(peak)

    return {
        "near_target_peak_turnaround_ms": round(statistics.median(near_turns), 1) if near_turns else 0.0,
        "far_90_120ms_target_peak_turnaround_ms": round(statistics.median(far_turns), 1) if far_turns else 0.0,
        "upstream_rtt_leak_delta_ms": round((statistics.median(far_turns) - statistics.median(near_turns)), 1) if (near_turns and far_turns) else 0.0,
    }


def main():
    pcaps = sys.argv[1:]
    if not pcaps:
        pcaps = ["live_capture.pcap", "supplemental_capture.pcap"]
    by_proto = merge_pcaps(pcaps)
    benign = by_proto.get("benign-cover", [])

    # Compute benign eTLS 90th percentile baseline
    benign_etls = [encapsulated_tls_score(fl) for fl in benign]
    etls_thresh = max(0.72, float(np.percentile(benign_etls, 90)) + 0.05) if benign_etls else 0.75

    report = {}
    hdr = f"{'Protocol':<17} {'N':>3} {'GFW23':>6} {'eTLS':>6} {'NearPeak':>9} {'FarPeak':>9} {'RTTLeak':>8} {'AUC-Shp':>8} {'Top Leaking Shape Features'}"
    print(hdr)
    print("-" * (len(hdr) + 25))
    for name in sorted(by_proto.keys()):
        flist = by_proto[name]
        # GFW23
        if flist[0].proto == "tcp":
            blk = sum(1 for fl in flist if gfw_usenix2023_blocked(next((p[5] for p in fl.packets if p[1] == 1 and p[3] > 0), b""))[0])
            gfw_pct = round(100.0 * blk / len(flist), 1)
        else:
            gfw_pct = None

        # eTLS
        etls_scores = [encapsulated_tls_score(fl) for fl in flist]
        etls_tpr = round(100.0 * sum(1 for s in etls_scores if s >= etls_thresh) / len(flist), 1)

        # Upstream Cross-layer RTT leak (Near 0ms vs Far +90/+120ms target!)
        rtt_leak = analyze_upstream_rtt_leak(flist)

        # ML shape-only + top leaking features
        ml = {"auc_full": 0.5, "auc_shape_only": 0.5, "top3_leaking_features": []}
        if name != "benign-cover":
            ml = analyze_top_leaks(benign, flist)

        # Wire bytes average for first 6 TLS flows (comparable workload!)
        ordered = sorted(flist, key=lambda fl: fl.packets[0][0])[:6]
        tls_avg_kb = round(sum(sum(p[2] for p in fl.packets) for fl in ordered) / max(len(ordered), 1) / 1024.0, 1)

        report[name] = {
            "flows": len(flist),
            "tls_workload_avg_kb": tls_avg_kb,
            "gfw23_blocked_pct": gfw_pct,
            "etls24_med_score": round(float(np.median(etls_scores)), 3),
            "etls24_tpr_pct": etls_tpr,
            **rtt_leak,
            **ml,
        }
        gstr = f"{gfw_pct:.0f}%" if gfw_pct is not None else "n/a"
        top_str = ", ".join(f"{k}({v})" for k, v in ml["top3_leaking_features"])
        print(f"{name:<17} {len(flist):>3} {gstr:>6} {etls_tpr:>5.1f}% {rtt_leak['near_target_peak_turnaround_ms']:>8.1f}m {rtt_leak['far_90_120ms_target_peak_turnaround_ms']:>8.1f}m {rtt_leak['upstream_rtt_leak_delta_ms']:>+7.1f}m {ml['auc_shape_only']:>8.3f} {top_str}")

    with open("deep_audit_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print("\nSaved deep_audit_report.json")


if __name__ == "__main__":
    main()
