import json
import numpy as np
from pcap_parser import parse_pcap
from run_audit import extract_flow_features
from deep_analysis import FEATURE_NAMES_32

meta = json.load(open("ml_v2_meta.json"))
flows = parse_pcap("ml_v2_capture.pcap", "2.26.137.58")
by = {}
for (pr, sp, ci, cp), fl in flows.items():
    if len([p for p in fl.packets if p[3] > 0]) < 5:
        continue
    if pr == "tcp":
        nm = {14470: "benign-web", 14471: "netguise-huma", 14472: "maybenot-eph", 14473: "tls-grpc"}.get(sp)
    else:
        nm = "benign-rtc" if fl.packets[0][0] < meta["obscura_v2_start_unix"] else "obscura-v2"
    if nm:
        by.setdefault(nm, []).append(fl)

idxs = [0, 3, 4, 5, 6, 9, 15, 16, 18, 20, 23]
hdr = f"{'Proto':<15} " + " ".join(f"{FEATURE_NAMES_32[i][:10]:>10}" for i in idxs)
print(hdr)
print("-" * len(hdr))
for nm in ["benign-web", "tls-grpc", "maybenot-eph", "netguise-huma", "benign-rtc", "obscura-v2"]:
    fls = by.get(nm, [])
    if not fls:
        continue
    M = np.array([extract_flow_features(f) for f in fls])
    vals = np.median(M, axis=0)
    print(f"{nm:<15} " + " ".join(f"{vals[i]:>10.3f}" for i in idxs))
