import json
import sys
from pathlib import Path

data_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tools/dpi_adversary/data")
d = json.loads((data_dir / "dpi_analysis_results.json").read_text(encoding="utf-8"))

print("=== FLOW COUNTS ===")
print(json.dumps(d["flow_counts"], indent=2))

print("\n=== IDLE 30S & PERIODICITY FORENSICS ===")
for k, v in d["idle_30s_forensics"].items():
    print(f"  {k}: tcp_flows={v['total_tcp_flows_opened']} valid={v['valid_flows']} tot_wire_B={v['total_wire_bytes_all_conns']} "
          f"mean_idle_recs={v['mean_idle_recs']} mean_idle_bps={v['mean_idle_bps']} "
          f"fft_snr_dB={v['mean_fft_snr_db']} acorr_2s={v['mean_acorr_2s']} acorr_15s={v['mean_acorr_15s']} "
          f"c2s_iat={v['mean_c2s_iat_ms']}±{v['mean_c2s_iat_std_ms']}ms")
    if v["per_flow"]:
        pf = v["per_flow"][0]
        print(f"    sample[0]: dur={pf['dur_s']}s idle_c2s={pf['idle_c2s_recs']} idle_s2c={pf['idle_s2c_recs']} "
              f"peak={pf['fft_peak_hz']}Hz (T={pf['fft_peak_period_s']}s) snr={pf['fft_snr_db']}dB "
              f"ac2s={pf['acorr_2s']} ac15s={pf['acorr_15s']} c2s_lens={pf['idle_c2s_lens'][:8]} s2c_lens={pf['idle_s2c_lens'][:8]}")

print("\n=== TLS-IN-TLS DOUBLE-FRAMING ===")
print(json.dumps(d["tls_in_tls_forensics"], indent=2))

print("\n=== DIRECTIONALITY & BWO BY WORKLOAD ===")
for k, v in d["directionality_and_bwo"].items():
    print(f"  {k}: n={v['n_active_flows']} c2s/s2c_ratio={v['mean_c2s_s2c_byte_ratio']} (p50={v['p50_c2s_s2c_byte_ratio']})")
    for wl, wv in v["by_workload"].items():
        print(f"    {wl:14s}: n={wv['n_tcp_flows']:3d} c2s={wv['mean_c2s_B']:10.1f}B s2c={wv['mean_s2c_B']:10.1f}B tot={wv['mean_tot_B']:10.1f}B")

print("\n=== STARTUP CARRIER_AUTO SELF-PROBE ===")
for r in d["startup_auto_probe_forensics"]:
    print(f"  {r}")

print("\n=== ARTIFACTS & QUANTIZATION (VS PUBLIC HTTPS) ===")
ben_art = None
for c, v in d["first20_and_artifacts_vs_public"].items():
    ca = v["carrier_artifacts"]
    ben_art = v["benign_artifacts"]
    print(f"  {c}: recs={ca['total_records']} uniq_r={ca['unique_ratio']} max={ca['max_record_len']} "
          f">15820={ca['frac_gt_15820']} >=16384={ca['frac_ge_16384']} "
          f"legacy_tls17={ca['near_legacy_bucket_tls17_cnt']}/adj={ca['adj_band_cnt']} "
          f"go_dyn={ca['go_dyn_frac']} mod16_chi2={ca['mod16_chi2']}(p={ca['mod16_p']}) "
          f"top5={ca['top10_exact_lens'][:5]} bulk={ca['bulk']}")
if ben_art:
    print(f"  BENIGN_PUBLIC: recs={ben_art['total_records']} uniq_r={ben_art['unique_ratio']} max={ben_art['max_record_len']} "
          f">15820={ben_art['frac_gt_15820']} >=16384={ben_art['frac_ge_16384']} "
          f"legacy_tls17={ben_art['near_legacy_bucket_tls17_cnt']}/adj={ben_art['adj_band_cnt']} "
          f"go_dyn={ben_art['go_dyn_frac']} mod16_chi2={ben_art['mod16_chi2']}(p={ben_art['mod16_p']}) "
          f"top5={ben_art['top10_exact_lens'][:5]} bulk={ben_art['bulk']}")

print("\n=== FIRST-10 POST-HS RECORD SLOTS (HELIX BALANCED & DAITA-MAX vs PUBLIC HTTPS) ===")
for c in ["helix_balanced", "helix_daita_max", "h2connect", "anytls_v2"]:
    v = d["first20_and_artifacts_vs_public"].get(c)
    if not v:
        continue
    print(f"\n  --- {c} (RAW POST-CF vs PUBLIC) ---")
    for row in v["c2s_first20_raw_post"][:6]:
        print(f"    {row['slot']:7s} pos={row['pos_p50']:7.1f}({row['pos_min']}..{row['pos_max']}) neg={row['neg_p50']:7.1f} MI={row['wefde_mi_bits']:.4f}b KS={row['ks_stat']:.3f} W1={row['wasserstein_1']:.1f}")
    for row in v["s2c_first20_raw_post"][:6]:
        print(f"    {row['slot']:7s} pos={row['pos_p50']:7.1f}({row['pos_min']}..{row['pos_max']}) neg={row['neg_p50']:7.1f} MI={row['wefde_mi_bits']:.4f}b KS={row['ks_stat']:.3f} W1={row['wasserstein_1']:.1f}")
    print(f"  --- {c} (TICKET-STRIPPED vs PUBLIC) ---")
    for row in v["s2c_first20_ticket_stripped"][:5]:
        print(f"    {row['slot']:7s} pos={row['pos_p50']:7.1f}({row['pos_min']}..{row['pos_max']}) neg={row['neg_p50']:7.1f} MI={row['wefde_mi_bits']:.4f}b KS={row['ks_stat']:.3f} W1={row['wasserstein_1']:.1f}")

print("\n=== FIRST-10 POST-HS RECORD SLOTS (HELIX BALANCED vs MATCHED LOCAL H2) ===")
for c in ["helix_balanced", "helix_daita_max"]:
    v = d["first20_and_artifacts_vs_matched"].get(c)
    if not v:
        continue
    print(f"  --- {c} vs MATCHED_H2 ---")
    for row in v["c2s_first20_raw_post"][:5]:
        print(f"    {row['slot']:7s} pos={row['pos_p50']:7.1f} neg={row['neg_p50']:7.1f} MI={row['wefde_mi_bits']:.4f}b KS={row['ks_stat']:.3f} W1={row['wasserstein_1']:.1f}")
    for row in v["s2c_first20_raw_post"][:5]:
        print(f"    {row['slot']:7s} pos={row['pos_p50']:7.1f} neg={row['neg_p50']:7.1f} MI={row['wefde_mi_bits']:.4f}b KS={row['ks_stat']:.3f} W1={row['wasserstein_1']:.1f}")

print("\n=== FULL ML ATTACK MATRIX ===")
for c, regimes in d["ml_attacks"].items():
    print(f"\n  *** {c} ***")
    for rk, rv in regimes.items():
        if "error" in rv:
            print(f"    {rk}: {rv['error']}")
            continue
        ms = rv["models"]
        print(f"    {rk} (n={rv['n_pos']} vs {rv['n_neg']}):")
        for mn, mv in ms.items():
            print(f"      {mn:20s}: AUC={mv['roc_auc']:.4f} Acc={mv['accuracy_pct']:6.2f}% TPR@0.1%={mv['tpr_at_0_1_fpr_pct']:6.2f}% TPR@1%={mv['tpr_at_1_fpr_pct']:6.2f}%")

print("\n=== TOP-15 MOST LEAKY FEATURES (HELIX BALANCED & DAITA-MAX | REGIME A & B) ===")
for c in ["helix_balanced", "helix_daita_max", "h2connect", "anytls_v2"]:
    for rk in ["regime_A_vs_public_https", "regime_A_vs_matched_h2", "regime_B_vs_matched_h2"]:
        rv = d["ml_attacks"].get(c, {}).get(rk)
        if not rv or "top15_leaky_features" not in rv:
            continue
        if c not in ("helix_balanced", "helix_daita_max") and rk != "regime_A_vs_public_https":
            continue
        print(f"\n  TOP-15 [{c} | {rk}]:")
        for i, fr in enumerate(rv["top15_leaky_features"], 1):
            print(f"    {i:2d}. {fr['feature']:28s} RF={fr['rf_importance']:.4f} Perm={fr['perm_auc_drop']:.4f} MI={fr['wefde_mi_bits']:.4f}b KS={fr['ks_stat']:.3f} | carrier={fr['carrier_mean']}(p50={fr['carrier_p50']}) vs benign={fr['benign_mean']}(p50={fr['benign_p50']})")
