import json
import math
import statistics
import sys
from collections import defaultdict
from typing import Dict, List, Tuple

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from pcap_parser import Flow, parse_pcap

PORT_TO_PROTO = {
    ("tcp", 14430): "benign-cover",
    ("tcp", 14431): "fep-naive",
    ("tcp", 14432): "tls-grpc",
    ("tcp", 14433): "xhttp-1path",
    ("tcp", 14434): "xhttp-3path",
    ("tcp", 14435): "xhttp-3path",
    ("tcp", 14436): "huma-deferred",
    ("tcp", 14437): "water-wasm-tls",
    ("tcp", 14438): "water-wasm-http",
    ("tcp", 14439): "maybenot-daita",
    ("tcp", 14440): "maybenot-low",
    ("tcp", 14441): "maybenot-cbr",
    ("tcp", 14442): "fep-ccs2024",
    ("udp", 14443): "masque-quic",
    ("udp", 14444): "masque-quic-lossy",
    ("tcp", 14445): "webrtc-signal",
    ("udp", 14445): "webrtc-obscura",
}


# =============================================================================
# DETECTOR 1: USENIX Security 2023 (Wu et al.) — GFW Passive FEP Exemption Filter
# =============================================================================
def popcount_avg(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(bin(b).count("1") for b in data) / len(data)


def is_printable(b: int) -> bool:
    return 0x20 <= b <= 0x7E


def gfw_usenix2023_blocked(first_c2s_payload: bytes) -> Tuple[bool, str]:
    """
    Implements the exact 5 passive exemption rules reverse-engineered in:
    'How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic' (USENIX Security 2023).
    Returns (is_blocked, reason).
    """
    if not first_c2s_payload:
        return False, "empty"

    # Ex1: Popcount outside [3.4, 4.6] -> exempted as non-random
    pc = popcount_avg(first_c2s_payload)
    if pc <= 3.4 or pc >= 4.6:
        return False, f"exempt_ex1_popcount({pc:.2f})"

    # Ex2: First 6 bytes are all printable ASCII
    if len(first_c2s_payload) >= 6 and all(is_printable(b) for b in first_c2s_payload[:6]):
        return False, "exempt_ex2_first6_printable"

    # Ex3: >50% of bytes are printable ASCII
    pr_ratio = sum(1 for b in first_c2s_payload if is_printable(b)) / len(first_c2s_payload)
    if pr_ratio > 0.50:
        return False, f"exempt_ex3_printable_ratio({pr_ratio:.2f})"

    # Ex4: >20 contiguous printable ASCII bytes
    run = max_run = 0
    for b in first_c2s_payload:
        if is_printable(b):
            run += 1
            if run > max_run:
                max_run = run
        else:
            run = 0
    if max_run > 20:
        return False, f"exempt_ex4_contiguous_ascii({max_run})"

    # Ex5: TLS ClientHello (0x16 0x03 0x01..0x03) or HTTP method prefix
    if len(first_c2s_payload) >= 3 and first_c2s_payload[0] == 0x16 and first_c2s_payload[1] == 0x03 and first_c2s_payload[2] in (1, 2, 3):
        return False, "exempt_ex5_tls_header"
    for magic in (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"HTTP/"):
        if first_c2s_payload.startswith(magic):
            return False, "exempt_ex5_http_header"

    return True, f"BLOCKED_FEP(popcount={pc:.2f},pr={pr_ratio:.2f},run={max_run})"


# =============================================================================
# DETECTOR 2: USENIX Security 2024 (Xue et al.) — Encapsulated TLS Handshake Detector
# =============================================================================
def extract_bursts(flow: Flow, skip_outer_tls: bool = True) -> List[Tuple[int, int, float, float]]:
    """
    Collapse consecutive same-direction data packets into bursts:
    returns list of (dir [+1/-1], total_payload_bytes, start_ts, end_ts).
    """
    data_pkts = [(ts, d, plen, pay) for (ts, d, iplen, plen, flags, pay) in flow.packets if plen > 0]
    if not data_pkts:
        return []

    bursts: List[Tuple[int, int, float, float]] = []
    cur_dir, cur_bytes, start_ts, end_ts = data_pkts[0][1], data_pkts[0][2], data_pkts[0][0], data_pkts[0][0]
    for ts, d, plen, _ in data_pkts[1:]:
        # Same direction within 80ms = same burst
        if d == cur_dir and (ts - end_ts) < 0.08:
            cur_bytes += plen
            end_ts = ts
        else:
            bursts.append((cur_dir, cur_bytes, start_ts, end_ts))
            cur_dir, cur_bytes, start_ts, end_ts = d, plen, ts, ts
    bursts.append((cur_dir, cur_bytes, start_ts, end_ts))

    # Skip outer TLS 1.3 handshake if first c2s packet starts with TLS ClientHello (0x16 0x03)
    if skip_outer_tls and data_pkts[0][3][:2] == b"\x16\x03" and len(bursts) > 2:
        # Skip initial c2s ClientHello + s2c ServerHello/Cert burst
        return bursts[2:]
    return bursts


def encapsulated_tls_score(flow: Flow) -> float:
    """
    Scores likelihood [0..1] that a flow contains an encapsulated inner TLS 1.3 handshake
    (Xue et al., USENIX Security 2024):
    Searches post-handshake bursts for the canonical 3-step inner handshake motif:
      Step 1 (c2s): inner ClientHello (+ framing/HTTP2 header) ~ 260..1450 bytes
      Step 2 (s2c): inner ServerHello + EncryptedExtensions + Cert (~1400..12000 bytes)
      Step 3 (c2s): inner Finished + HTTP request (~90..1100 bytes), smaller than Step 2 by >=2x
    Also checks for uniform/constant-cell masking (which breaks the motif).
    """
    bursts = extract_bursts(flow, skip_outer_tls=True)
    if len(bursts) < 3:
        return 0.0

    best = 0.0
    # Scan first 14 bursts (early flow window)
    lim = min(len(bursts) - 2, 14)
    for i in range(lim):
        d1, b1, t1s, t1e = bursts[i]
        d2, b2, t2s, t2e = bursts[i + 1]
        d3, b3, t3s, t3e = bursts[i + 2]
        if not (d1 == 1 and d2 == -1 and d3 == 1):
            continue

        # Score sub-criteria smoothly
        s1 = 1.0 if 240 <= b1 <= 1500 else max(0.0, 1.0 - abs(b1 - 650) / 2500.0)
        s2 = 1.0 if 1300 <= b2 <= 11000 else max(0.0, 1.0 - abs(b2 - 4200) / 14000.0)
        s3 = 1.0 if 80 <= b3 <= 1200 else max(0.0, 1.0 - abs(b3 - 350) / 2000.0)
        ratio_ok = 1.0 if (b2 >= 2.0 * max(b1, 1) and b2 >= 2.0 * max(b3, 1)) else 0.35

        # Timing coherence: s2c ServerHello arrives after c2s ClientHello (not continuous CBR noise)
        gap12 = t2s - t1e
        gap23 = t3s - t2e
        timing_ok = 1.0 if (0.004 <= gap12 <= 1.2 and 0.004 <= gap23 <= 1.2) else 0.4

        score = 0.25 * s1 + 0.30 * s2 + 0.20 * s3 + 0.15 * ratio_ok + 0.10 * timing_ok
        if score > best:
            best = score
    return round(best, 3)


# =============================================================================
# DETECTOR 3: NDSS 2025 (Xue et al.) — Cross-Layer RTT Discrepancy Analyzer
# =============================================================================
def cross_layer_rtt_metrics(flow: Flow) -> Tuple[float, float, float]:
    """
    Estimates transport-layer RTT (from server-side TCP SYN-ACK -> ACK or initial handshake turnaround)
    vs application-layer turnaround RTT (time from c2s request burst -> s2c response burst inside tunnel).
    Returns (transport_rtt_ms, app_rtt_ms, delta_ms).
    Note: From server-side vantage point (2.26.137.58):
      - Server-to-client RTT is measured by SYN-ACK (s2c) -> ACK (c2s) = RTT_wan_client.
      - Server-side processing/upstream latency is measured by c2s data burst -> s2c response burst!
        For a LOCAL cover server (benign-cover or Huma Deferred!), c2s -> s2c server turnaround is ~0.1-3 ms!
        For a PROXIED remote target (tls-grpc, xhttp, fep, masque), c2s -> s2c turnaround includes
        the FULL upstream RTT to target (5-140+ ms), creating a massive measurable Cross-Layer RTT gap!
    """
    synack_ts = None
    transport_rtt_ms = 0.0
    for ts, d, iplen, plen, flags, _ in flow.packets[:10]:
        if flow.proto == "tcp":
            if d == -1 and (flags & 0x12) == 0x12 and synack_ts is None:  # SYN+ACK
                synack_ts = ts
            elif d == 1 and synack_ts is not None and (flags & 0x10) == 0x10 and (flags & 0x02) == 0:
                transport_rtt_ms = (ts - synack_ts) * 1000.0
                break

    # Server-side application turnaround: c2s burst end -> next s2c burst start
    bursts = extract_bursts(flow, skip_outer_tls=True)
    c2s_to_s2c_ms = []
    for i in range(len(bursts) - 1):
        d1, b1, t1s, t1e = bursts[i]
        d2, b2, t2s, t2e = bursts[i + 1]
        if d1 == 1 and d2 == -1 and b1 >= 40 and b2 >= 40:
            gap = (t2s - t1e) * 1000.0
            if 0.0 <= gap <= 2000.0:
                c2s_to_s2c_ms.append(gap)

    server_app_turnaround_ms = statistics.median(c2s_to_s2c_ms) if c2s_to_s2c_ms else 0.0
    # Delta between upstream-inclusive app turnaround and local-server baseline (~0.5ms)
    return round(transport_rtt_ms, 2), round(server_app_turnaround_ms, 2), round(max(0.0, server_app_turnaround_ms), 2)


# =============================================================================
# DETECTOR 4: 32-Feature ML Flow Classifier (Benign Web vs Protocol)
# =============================================================================
def extract_flow_features(flow: Flow) -> List[float]:
    data_pkts = [(ts, d, plen) for (ts, d, iplen, plen, flags, _) in flow.packets if plen > 0]
    if len(data_pkts) < 3:
        return [0.0] * 32

    t0 = data_pkts[0][0]
    dur = max(data_pkts[-1][0] - t0, 1e-4)
    c2s_lens = [p for _, d, p in data_pkts if d == 1]
    s2c_lens = [p for _, d, p in data_pkts if d == -1]
    all_lens = [p for _, _, p in data_pkts]
    iats = [data_pkts[i][0] - data_pkts[i - 1][0] for i in range(1, len(data_pkts))]

    def qstats(arr):
        if not arr:
            return [0.0, 0.0, 0.0, 0.0, 0.0]
        a = np.array(arr, dtype=float)
        return [float(np.mean(a)), float(np.std(a)), float(np.percentile(a, 25)), float(np.percentile(a, 50)), float(np.percentile(a, 95))]

    # Packet-length histogram entropy (100B bins)
    bins = defaultdict(int)
    for l in all_lens:
        bins[l // 100] += 1
    tot = len(all_lens)
    len_ent = -sum((c / tot) * math.log2(c / tot) for c in bins.values())

    bursts = extract_bursts(flow, skip_outer_tls=False)
    c2s_b = [b for d, b, _, _ in bursts if d == 1]
    s2c_b = [b for d, b, _, _ in bursts if d == -1]

    # First 8 signed packet lengths
    early = [d * p for _, d, p in data_pkts[:8]]
    while len(early) < 8:
        early.append(0.0)

    c2s_sum = sum(c2s_lens)
    s2c_sum = sum(s2c_lens)
    feats = [
        float(len(data_pkts)),
        float(len(c2s_lens)),
        float(len(s2c_lens)),
        float(c2s_sum),
        float(s2c_sum),
        float(c2s_sum) / max(float(s2c_sum), 1.0),
        float(len(c2s_lens)) / max(float(len(s2c_lens)), 1.0),
        dur,
        float(len(data_pkts)) / dur,
        len_ent,
        float(len(bursts)),
        float(np.mean(c2s_b)) if c2s_b else 0.0,
        float(np.max(c2s_b)) if c2s_b else 0.0,
        float(np.mean(s2c_b)) if s2c_b else 0.0,
        float(np.max(s2c_b)) if s2c_b else 0.0,
    ]
    feats += qstats(all_lens)   # +5 = 20
    feats += qstats(iats)[:4]   # +4 = 24
    feats += early              # +8 = 32
    return feats


def run_ml_comparison(benign_flows: List[Flow], proto_flows: List[Flow]) -> Dict[str, float]:
    if len(benign_flows) < 4 or len(proto_flows) < 4:
        return {"rf_auc": -1.0, "gbdt_auc": -1.0, "n_benign": len(benign_flows), "n_proto": len(proto_flows)}

    X = np.array([extract_flow_features(f) for f in benign_flows] + [extract_flow_features(f) for f in proto_flows])
    y = np.array([0] * len(benign_flows) + [1] * len(proto_flows))

    n_splits = min(5, len(benign_flows), len(proto_flows))
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

    rf = RandomForestClassifier(n_estimators=150, max_depth=8, random_state=42)
    gb = GradientBoostingClassifier(n_estimators=100, max_depth=3, random_state=42)

    rf_probs = cross_val_predict(rf, X, y, cv=cv, method="predict_proba")[:, 1]
    gb_probs = cross_val_predict(gb, X, y, cv=cv, method="predict_proba")[:, 1]

    return {
        "rf_auc": round(float(roc_auc_score(y, rf_probs)), 3),
        "gbdt_auc": round(float(roc_auc_score(y, gb_probs)), 3),
        "n_benign": len(benign_flows),
        "n_proto": len(proto_flows),
    }


def analyze_quicstep(udp_flows: List[Flow]) -> Dict:
    """Checks UDP :14443 flows for QUIC Long Header (bit 7 == 1) vs Short Header 1-RTT (bit 7 == 0)."""
    per_port = []
    migrated_flows = 0
    for fl in udp_flows:
        long_hdr = 0
        short_hdr = 0
        for _, d, _, plen, _, pay in fl.packets:
            if d == 1 and plen > 0 and len(pay) > 0:
                if (pay[0] & 0x80) != 0:
                    long_hdr += 1
                else:
                    short_hdr += 1
        if long_hdr == 0 and short_hdr >= 5:
            migrated_flows += 1
        per_port.append({
            "client_port": fl.client_port,
            "c2s_long_hdr_initial": long_hdr,
            "c2s_short_hdr_1rtt": short_hdr,
            "total_pkts": len(fl.packets),
        })
    return {
        "total_udp_flows": len(udp_flows),
        "zero_initial_migrated_flows": migrated_flows,
        "flows": sorted(per_port, key=lambda x: -x["total_pkts"])[:12],
    }


def main():
    if len(sys.argv) < 3:
        print("Usage: python run_audit.py <capture.pcap> <results.json> [out_audit.json]")
        sys.exit(1)

    pcap_path = sys.argv[1]
    res_path = sys.argv[2]
    out_path = sys.argv[3] if len(sys.argv) > 3 else "audit_report.json"

    with open(res_path, "r", encoding="utf-8") as f:
        client_res = json.load(f)

    flows = parse_pcap(pcap_path, server_ip=client_res.get("server_ip", "2.26.137.58"))
    by_proto: Dict[str, List[Flow]] = defaultdict(list)

    for (pstr, sport, cip, cport), fl in flows.items():
        name = PORT_TO_PROTO.get((pstr, sport))
        if not name:
            continue
        # Filter out tiny active-probe packets (<4 data packets) when building behavioral datasets
        data_pkts = [p for p in fl.packets if p[3] > 0]
        if len(data_pkts) >= 4:
            by_proto[name].append(fl)

    benign_flows = by_proto.get("benign-cover", [])
    print(f"Loaded {len(flows)} total flows from PCAP. Benign control flows: {len(benign_flows)}")

    # Compute benign baseline threshold for Encapsulated TLS detector (90th percentile of benign)
    benign_etls = [encapsulated_tls_score(fl) for fl in benign_flows]
    etls_thresh = max(0.72, float(np.percentile(benign_etls, 90)) + 0.05) if benign_etls else 0.75

    audit_summary = {}
    for name in sorted(by_proto.keys()):
        flist = by_proto[name]
        # 1. USENIX 2023 GFW Passive FEP Filter (first c2s data packet)
        gfw_blocked = 0
        gfw_reasons = defaultdict(int)
        for fl in flist:
            first_c2s = next((p[5] for p in fl.packets if p[1] == 1 and p[3] > 0), b"")
            if fl.proto == "tcp":
                blk, rsn = gfw_usenix2023_blocked(first_c2s)
                if blk:
                    gfw_blocked += 1
                gfw_reasons[rsn.split("(")[0]] += 1

        # 2. USENIX 2024 Encapsulated TLS Handshake Detector
        etls_scores = [encapsulated_tls_score(fl) for fl in flist]
        etls_detected = sum(1 for s in etls_scores if s >= etls_thresh)

        # 3. NDSS 2025 Cross-Layer RTT Discrepancy
        rtt_vals = [cross_layer_rtt_metrics(fl) for fl in flist]
        tr_rtts = [x[0] for x in rtt_vals if x[0] > 0]
        app_turns = [x[1] for x in rtt_vals if x[1] > 0]

        # 4. ML Flow Classifier vs Benign Cover Web
        ml_res = {"rf_auc": 0.5, "gbdt_auc": 0.5, "n_benign": len(benign_flows), "n_proto": len(flist)}
        if name != "benign-cover":
            ml_res = run_ml_comparison(benign_flows, flist)

        # 5. Wire Volume & Packet Size Stats
        total_wire_bytes = sum(sum(p[2] for p in fl.packets) for fl in flist)
        avg_wire_bytes = total_wire_bytes / max(len(flist), 1)
        all_lens = [p[3] for fl in flist for p in fl.packets if p[3] > 0]
        len_std = float(np.std(all_lens)) if all_lens else 0.0
        len_med = float(np.median(all_lens)) if all_lens else 0.0

        audit_summary[name] = {
            "flows_analyzed": len(flist),
            "usenix23_gfw_fep_blocked_pct": round(100.0 * gfw_blocked / max(len(flist), 1), 1) if flist[0].proto == "tcp" else None,
            "usenix23_reasons": dict(gfw_reasons),
            "usenix24_etls_score_med": round(float(np.median(etls_scores)), 3) if etls_scores else 0.0,
            "usenix24_etls_tpr_pct": round(100.0 * etls_detected / max(len(flist), 1), 1),
            "ndss25_transport_rtt_ms_med": round(statistics.median(tr_rtts), 2) if tr_rtts else 0.0,
            "ndss25_server_app_turnaround_ms_med": round(statistics.median(app_turns), 2) if app_turns else 0.0,
            "ml_rf_roc_auc": ml_res["rf_auc"],
            "ml_gbdt_roc_auc": ml_res["gbdt_auc"],
            "avg_wire_bytes_per_flow": round(avg_wire_bytes, 1),
            "pkt_len_med": round(len_med, 1),
            "pkt_len_std": round(len_std, 1),
        }

    # Analyze Active Probing divergence vs benign-cover-ref (:14430)
    probes = client_res.get("active_probes", [])
    ref_probes = {p["probe_type"]: (p["close_behavior"], p["resp_prefix_hex"]) for p in probes if p["target_name"] == "benign-cover-ref"}
    probe_audit = defaultdict(lambda: {"matched_ref": 0, "diverged": 0, "details": []})
    for p in probes:
        t = p["target_name"]
        pt = p["probe_type"]
        if pt in ref_probes:
            ref_beh, ref_hex = ref_probes[pt]
            same = (p["close_behavior"] == ref_beh and p["resp_prefix_hex"][:8] == ref_hex[:8])
            if same:
                probe_audit[t]["matched_ref"] += 1
            else:
                probe_audit[t]["diverged"] += 1
            probe_audit[t]["details"].append({
                "probe": pt,
                "behavior": p["close_behavior"],
                "resp_bytes": p["resp_bytes"],
                "latency_ms": p["latency_ms"],
                "matches_benign_ref": same,
            })
        else:
            # Replay attack check
            probe_audit[t]["details"].append({
                "probe": pt,
                "behavior": p["close_behavior"],
                "resp_bytes": p["resp_bytes"],
                "latency_ms": p["latency_ms"],
                "replay_rejected_cleanly": p["close_behavior"] in ("data", "timeout") and not p["resp_prefix_hex"].startswith("16030300"),
            })

    quicstep_pcap = analyze_quicstep(by_proto.get("masque-quic", []))

    output = {
        "etls_threshold": round(etls_thresh, 3),
        "protocol_audit": audit_summary,
        "active_probe_audit": dict(probe_audit),
        "quicstep_pcap_proof": quicstep_pcap,
        "client_benchmarks": client_res.get("protocols", []),
        "quicstep_client": client_res.get("quicstep", {}),
        "differential_degradation": client_res.get("differential_degradation", []),
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print(f"\n=== AUDIT SUMMARY (saved to {out_path}) ===")
    hdr = f"{'Protocol':<18} {'Flows':>5} {'GFW23%':>7} {'eTLS24%':>8} {'AppRTT':>8} {'ML-RF':>7} {'ML-GB':>7} {'AvgKB':>8}"
    print(hdr)
    print("-" * len(hdr))
    for k, v in audit_summary.items():
        gfw = f"{v['usenix23_gfw_fep_blocked_pct']:.0f}%" if v["usenix23_gfw_fep_blocked_pct"] is not None else "n/a"
        print(f"{k:<18} {v['flows_analyzed']:>5} {gfw:>7} {v['usenix24_etls_tpr_pct']:>7.1f}% {v['ndss25_server_app_turnaround_ms_med']:>7.1f}m {v['ml_rf_roc_auc']:>7.3f} {v['ml_gbdt_roc_auc']:>7.3f} {v['avg_wire_bytes_per_flow']/1024:>7.1f}K")


if __name__ == "__main__":
    main()
