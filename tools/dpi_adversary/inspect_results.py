import json
import sys
from pathlib import Path

data_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("tools/dpi_adversary/data")

def show_handshake():
    p = data_dir / "handshake_forensics.json"
    if not p.exists():
        print("No handshake_forensics.json")
        return
    d = json.loads(p.read_text(encoding="utf-8"))
    print("=== CLIENT HELLO COMPARE ===")
    for c in d["client_hello_compare"]:
        m = c["meta"]
        print(f"  {c['name']}: JA4={m['ja4']} wire={c['total_wire_len']}B alps17613={m['has_alps_17613']} ff01={m['has_reneg_ff01']} ks={m['key_share_groups']}")
    for don in d["donors"]:
        print("\n" + "=" * 72)
        print(f"DONOR: {don['donor_addr']} (SNI={don['sni']})")
        pp = don.get("probed_profile") or {}
        print(f"  ProbedProfile: SHLen={pp.get('ServerHelloLen')} JA4S={pp.get('JA4S')} PQ={pp.get('NegotiatedPQ')} IsRSA={pp.get('IsRSA')} TargetCert={pp.get('TargetCertRecLen')} CV={pp.get('CertVerifyRecLen')} SendTickets={pp.get('SendTickets')} DonorTLSms={pp.get('DonorTLSms')} Recs={pp.get('RecordLens')}")
        for k in ["direct_to_donor", "fallback_splice", "auth_helix_direct", "auth_helix_http", "auth_tlsrec_desync", "auth_tcp_split"]:
            s = don.get(k)
            if not s:
                continue
            print(f"  [{k}] ok={s['successes']}/{s['trials']}")
            print(f"    JA4={s['ja4_values']}")
            print(f"    JA4S={s['ja4s_values']} SHLen={s['sh_record_lens']}")
            print(f"    Cipher={s['cipher_suites']} Group={s['selected_groups']}")
            print(f"    SH_ExtOrder={s['sh_ext_orders']} ALPN={s['alpn_values']} CCS_S2C={s['has_ccs_s2c_count']}/{s['successes']} CCS_C2S={s['has_ccs_c2s_count']}/{s['successes']}")
            print(f"    ServerFlight(0x17)={s['server_flight_patterns']}")
            print(f"    PostCF_Tickets(0x17)={s['post_cf_ticket_patterns']}")
            print(f"    SH_RTT_ms: min={s['sh_rtt_us_min']/1000:.2f} p50={s['sh_rtt_us_p50']/1000:.2f} mean={s['sh_rtt_us_mean']/1000:.2f} p95={s['sh_rtt_us_p95']/1000:.2f} max={s['sh_rtt_us_max']/1000:.2f}")
            if s.get("sample_flow") and s["sample_flow"].get("client_hello"):
                ch = s["sample_flow"]["client_hello"]
                if ch.get("record_count", 1) > 1 or k in ("auth_tlsrec_desync", "auth_tcp_split"):
                    print(f"    DESYNC CH: recs={ch.get('record_lens')} inter_us={ch.get('inter_record_us')} split_in_sni={ch.get('split_inside_sni')} sni_range={ch.get('sni_offset_range')}")
                    segs = [seg for seg in (s["sample_flow"].get("tcp_segments") or []) if seg["dir"] == "c2s"][:4]
                    print(f"    C2S TCP SEGS: {segs}")
            if s.get("errors"):
                print(f"    ERRORS: {s['errors'][:3]}")

def show_probes():
    p = data_dir / "active_probes.json"
    if not p.exists():
        print("No active_probes.json")
        return
    d = json.loads(p.read_text(encoding="utf-8"))
    for suite in d["suites"]:
        print("\n" + "=" * 72)
        print(f"PROBE SUITE: {suite['suite_name']} (donor={suite['donor_addr']})")
        for pr in suite["probes"]:
            h, r = pr["helix_server"], pr["real_donor"]
            print(f"  [{pr['probe_id']}] {pr['description']}")
            print(f"    HELIX: recv={h['bytes_recv']}B fb={h['first_byte_ms']:.1f}ms close={h['close_ms']:.1f}ms ({h['close_kind']}) alerts={h.get('alerts')} ja4s={h.get('server_hello_ja4s')} shLen={h.get('server_hello_len')} ccs={h.get('has_ccs')} flt={h.get('flight_app_lens')}")
            print(f"    DONOR: recv={r['bytes_recv']}B fb={r['first_byte_ms']:.1f}ms close={r['close_ms']:.1f}ms ({r['close_kind']}) alerts={r.get('alerts')} ja4s={r.get('server_hello_ja4s')} shLen={r.get('server_hello_len')} ccs={r.get('has_ccs')} flt={r.get('flight_app_lens')}")
            if pr.get("diff_notes"):
                for dn in pr["diff_notes"]:
                    print(f"    >>> DIFF: {dn}")
        for bk in ["burst20_helix", "burst20_donor", "burst70_helix_local", "burst70_donor_local"]:
            b = suite.get(bk)
            if not b:
                continue
            print(f"  [{bk}] ok={b['success_sh']}/{b['total_conns']} err={b['errors']} instantDrop={b['instant_drop']} kinds={b['close_kinds']} p50={b['lat_ms_p50']:.1f}ms p95={b['lat_ms_p95']:.1f}ms max={b['lat_ms_max']:.1f}ms first4={b['first_4_mean_ms']:.1f}ms rest={b['rest_mean_ms']:.1f}ms")

if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "handshake"
    if what in ("handshake", "all"):
        show_handshake()
    if what in ("probes", "all"):
        show_probes()
