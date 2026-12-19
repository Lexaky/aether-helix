package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"
)

type GoBenchReport struct {
	TimestampUTC string       `json:"timestamp_utc"`
	GOOS         string       `json:"goos"`
	GOARCH       string       `json:"goarch"`
	GoVersion    string       `json:"go_version"`
	NumCPU       int          `json:"num_cpu"`
	Part3A_SPQR  SPQRResults  `json:"part_3a_spqr_helix"`
	Part3B_HCTR2 HCTR2Results `json:"part_3b_hctr2_rprp"`
}

func main() {
	outPath := flag.String("out", "", "Optional path to write JSON results")
	flag.Parse()

	fmt.Printf("=== Aether-Helix v5.0 Track 3 Go Crypto Benchmark (%s/%s, %s, %d CPUs) ===\n",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), runtime.NumCPU())

	spqrRes, err := runSPQRSuite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "SPQR suite failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n[Part 3A: SPQR-Helix (ML-KEM-768 + X25519 + GF(2^8) 0x11D inside 64B padding slack)]")
	fmt.Printf("  CPU: ML-KEM-768 KeyGen=%.2f us, Encap=%.2f us, Decap=%.2f us | X25519 KeyGen=%.2f us, ECDH=%.2f us\n",
		spqrRes.CPUMetrics.MLKEM768KeyGenUs, spqrRes.CPUMetrics.MLKEM768EncapUs, spqrRes.CPUMetrics.MLKEM768DecapUs,
		spqrRes.CPUMetrics.X25519KeyGenUs, spqrRes.CPUMetrics.X25519ECDHUs)
	fmt.Printf("  GF(2^8): EncEK=%.2f us, DecEK=%.2f us, EncCT=%.2f us, DecCT=%.2f us | Total Epoch CPU=%.2f us\n",
		spqrRes.CPUMetrics.GF256EncodeEKUs, spqrRes.CPUMetrics.GF256DecodeEKUs,
		spqrRes.CPUMetrics.GF256EncodeCTUs, spqrRes.CPUMetrics.GF256DecodeCTUs,
		spqrRes.CPUMetrics.TotalEpochCPUUs)
	fmt.Printf("  %-8s %-10s %-12s %-10s %-10s %-11s %-11s %-11s\n",
		"Loss%", "Match", "MeanCells", "P95Cells", "ExtraWire", "1Mbps(ms)", "10Mbps(ms)", "40Mbps(ms)")
	for _, s := range spqrRes.LossScenarios {
		fmt.Printf("  %-8.0f %3d/%-6d %-12.2f %-10d %-10d %-11.1f %-11.2f %-11.2f\n",
			s.LossRatePct, s.SecretMatches, s.Trials, s.MeanTotalCellsSent, s.P95TotalCellsSent,
			s.ExtraWireBurstBytes, s.Refresh1MbpsMs, s.Refresh10MbpsMs, s.Refresh40MbpsMs)
	}

	hctrRes, err := runHCTR2Suite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "HCTR2 suite failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n[Part 3B: HCTR2 & Cascaded HCTR2-BBB on 1280 B Helix-Cells (0 B Explicit Nonce)]")
	fmt.Printf("  POLYVAL RFC8452 ref match: %v | Round-trip 1000x: HCTR2=%d/1000, HCTR2-BBB=%d/1000\n",
		hctrRes.PolyvalRefEquivalenceOK, hctrRes.HCTR2RoundTripPassed, hctrRes.HCTR2BBBRoundTripPassed)
	fmt.Printf("  Avalanche HCTR2:     mean=%.3f%% (std=%.3f%%, range=[%.2f%%, %.2f%%]) | Active Tagging Detect=%d/%d (%.2f%%)\n",
		hctrRes.AvalancheHCTR2.MeanBitFlipPct, hctrRes.AvalancheHCTR2.StdBitFlipPct,
		hctrRes.AvalancheHCTR2.MinBitFlipPct, hctrRes.AvalancheHCTR2.MaxBitFlipPct,
		hctrRes.AvalancheHCTR2.ActiveTaggingDetected, hctrRes.AvalancheHCTR2.Trials,
		hctrRes.AvalancheHCTR2.ActiveTaggingDetectionPct)
	fmt.Printf("  Avalanche HCTR2-BBB: mean=%.3f%% (std=%.3f%%, range=[%.2f%%, %.2f%%]) | Active Tagging Detect=%d/%d (%.2f%%)\n",
		hctrRes.AvalancheHCTR2BBB.MeanBitFlipPct, hctrRes.AvalancheHCTR2BBB.StdBitFlipPct,
		hctrRes.AvalancheHCTR2BBB.MinBitFlipPct, hctrRes.AvalancheHCTR2BBB.MaxBitFlipPct,
		hctrRes.AvalancheHCTR2BBB.ActiveTaggingDetected, hctrRes.AvalancheHCTR2BBB.Trials,
		hctrRes.AvalancheHCTR2BBB.ActiveTaggingDetectionPct)
	fmt.Printf("  %-22s %-8s %-14s %-12s %-14s %-12s\n",
		"Algorithm", "NonceB", "Enc(ns/cell)", "Enc(MB/s)", "Dec(ns/cell)", "Dec(MB/s)")
	for _, b := range hctrRes.ThroughputBenchmarks {
		fmt.Printf("  %-22s %-8d %-14.1f %-12.2f %-14.1f %-12.2f\n",
			b.Algorithm, b.ExplicitNonceB, b.EncryptNsCell, b.EncryptMBps, b.DecryptNsCell, b.DecryptMBps)
	}

	report := GoBenchReport{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339),
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		GoVersion:    runtime.Version(),
		NumCPU:       runtime.NumCPU(),
		Part3A_SPQR:  spqrRes,
		Part3B_HCTR2: hctrRes,
	}

	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "JSON marshal failed: %v\n", err)
		os.Exit(1)
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "WriteFile %s failed: %v\n", *outPath, err)
			os.Exit(1)
		}
		fmt.Printf("\nSaved Go benchmark JSON to %s\n", *outPath)
	}
}
