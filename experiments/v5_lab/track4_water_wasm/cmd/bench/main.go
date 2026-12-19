package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	waterv2 "proto-lab/experiments/v5_lab/track4_water_wasm"
)

type BenchResults struct {
	Environment         EnvInfo             `json:"environment"`
	ModuleSizes         []ModuleSizeInfo    `json:"module_sizes"`
	SizeReduction       SizeReductionInfo   `json:"size_reduction_summary"`
	Ed25519Verification Ed25519VerifyReport `json:"ed25519_verification"`
	WazeroLifecycle     []LifecycleMetric   `json:"wazero_lifecycle"`
	LifecycleSpeedup    LifecycleSpeedup    `json:"lifecycle_speedup_summary"`
	LiveHotSwap         LiveHotSwapReport   `json:"live_hotswap_benchmark"`
	Datapath1280B       []DatapathMetric    `json:"datapath_performance_1280b"`
}

type EnvInfo struct {
	GoVersion     string `json:"go_version"`
	GOOS          string `json:"goos"`
	GOARCH        string `json:"goarch"`
	NumCPU        int    `json:"num_cpu"`
	WazeroVersion string `json:"wazero_version"`
	TimestampUTC  string `json:"timestamp_utc"`
}

type ModuleSizeInfo struct {
	Name                  string  `json:"name"`
	ABI                   string  `json:"abi"`
	RawBytes              int     `json:"raw_bytes"`
	RawKB                 float64 `json:"raw_kb"`
	GzipBytes             int     `json:"gzip_bytes"`
	GzipKB                float64 `json:"gzip_kb"`
	SignedWireBundleBytes int     `json:"signed_wire_bundle_bytes"`
	SHA256                string  `json:"sha256"`
}

type SizeReductionInfo struct {
	RawRatioMorphTLSVsMicro   float64 `json:"raw_ratio_morph_tls_vs_micro"`
	RawRatioTLOGoVsMicro      float64 `json:"raw_ratio_tlo_go_vs_micro"`
	GzipRatioMorphTLSVsMicro  float64 `json:"gzip_ratio_morph_tls_vs_micro"`
	GzipRatioTLOGoVsMicro     float64 `json:"gzip_ratio_tlo_go_vs_micro"`
	WireBundleRatioGoVsMicro  float64 `json:"wire_bundle_ratio_quicstep_go_vs_micro"`
	MicroUnder1KB             bool    `json:"micro_under_1kb"`
}

type LatencyStatsUs struct {
	Iterations int     `json:"iterations"`
	MeanUs     float64 `json:"mean_us"`
	P50Us      float64 `json:"p50_us"`
	P95Us      float64 `json:"p95_us"`
	P99Us      float64 `json:"p99_us"`
}

type TamperReport struct {
	TotalCases    int      `json:"total_cases"`
	RejectedCases int      `json:"rejected_cases"`
	FalseAccepts  int      `json:"false_accepts"`
	AccuracyPct   float64  `json:"accuracy_pct"`
	VectorsTested []string `json:"vectors_tested"`
}

type Ed25519VerifyReport struct {
	PureEd25519VerifyUs LatencyStatsUs            `json:"pure_ed25519_verify_us"`
	FullBundleByModule  map[string]LatencyStatsUs `json:"full_bundle_verify_us_by_module"`
	TamperRejection     TamperReport              `json:"tamper_rejection"`
}

type LifecycleMetric struct {
	Module           string  `json:"module"`
	ABI              string  `json:"abi"`
	Mode             string  `json:"mode"`
	ColdCompileRuns  int     `json:"cold_compile_runs"`
	ColdCompileMeanMs float64 `json:"cold_compile_mean_ms"`
	ColdCompileMinMs float64 `json:"cold_compile_min_ms"`
	ColdCompileMaxMs float64 `json:"cold_compile_max_ms"`
	InstantiateRuns  int     `json:"instantiate_runs"`
	InstantiateMeanUs float64 `json:"instantiate_mean_us"`
	InstantiateP50Us float64 `json:"instantiate_p50_us"`
	InstantiateP95Us float64 `json:"instantiate_p95_us"`
}

type LifecycleSpeedup struct {
	ColdCompileSpeedupCompilerGoVsMicro float64 `json:"cold_compile_speedup_compiler_tlo_go_vs_micro"`
	InstantiateSpeedupCompilerGoVsMicro float64 `json:"instantiate_speedup_compiler_tlo_go_vs_micro"`
}

type TransitionReport struct {
	Transition               string  `json:"transition"`
	InitiatedAtFrame         int     `json:"initiated_at_frame"`
	FlippedAtFrame           int64   `json:"flipped_at_frame"`
	FramesDuringBgCompile    int64   `json:"frames_delivered_during_bg_compile"`
	WireBundleBytes          int     `json:"wire_bundle_bytes"`
	InBandChunks             int     `json:"in_band_chunks"`
	ClientVerifyUs           float64 `json:"client_verify_us"`
	ClientBgCompileMs        float64 `json:"client_bg_compile_ms"`
	ClientBgInstantiateUs    float64 `json:"client_bg_instantiate_us"`
	ClientTotalBgPrepMs      float64 `json:"client_total_bg_prep_ms"`
	ServerTxFlipStallUs      float64 `json:"server_tx_flip_stall_us"`
	ClientRxFlipStallUs      float64 `json:"client_rx_flip_stall_us"`
	ClientTxFlipStallUs      float64 `json:"client_tx_flip_stall_us"`
	BoundaryInterframeDeltaMs float64 `json:"boundary_interframe_delta_ms"`
	SubMillisecondFlipStall  bool    `json:"sub_millisecond_flip_stall"`
}

type LiveHotSwapReport struct {
	TotalFramesSent         int                `json:"total_frames_sent"`
	TotalFramesReceived     int                `json:"total_frames_received"`
	FramesDropped           int                `json:"frames_dropped"`
	FramesCorrupted         int                `json:"frames_corrupted"`
	IntegrityPass           bool               `json:"integrity_pass"`
	CellBytes               int                `json:"cell_bytes"`
	FramePacingMs           float64            `json:"frame_pacing_ms"`
	EpochFrameCounts        map[string]int     `json:"epoch_frame_counts"`
	WireFormatVerified      map[string]bool    `json:"wire_format_verified_per_epoch"`
	Transitions             []TransitionReport `json:"transitions"`
	LiveTamperedSwapRejected bool              `json:"live_tampered_swap_rejected"`
}

type DatapathMetric struct {
	Module                 string  `json:"module"`
	Mode                   string  `json:"mode"`
	CellBytes              int     `json:"cell_bytes"`
	Iterations             int     `json:"iterations"`
	EncodeMeanUs           float64 `json:"encode_mean_us"`
	DecodeMeanUs           float64 `json:"decode_mean_us"`
	RoundtripMeanUs        float64 `json:"roundtrip_mean_us"`
	RoundtripP50Us         float64 `json:"roundtrip_p50_us"`
	RoundtripP95Us         float64 `json:"roundtrip_p95_us"`
	RoundtripP99Us         float64 `json:"roundtrip_p99_us"`
	EncodeThroughputMbps   float64 `json:"encode_throughput_mbps"`
	DecodeThroughputMbps   float64 `json:"decode_throughput_mbps"`
	RoundtripThroughputMbps float64 `json:"roundtrip_throughput_mbps"`
	OverheadVsNativeX      float64 `json:"overhead_vs_native_x"`
	WireFrameBytesSeq0     int     `json:"wire_frame_bytes_seq0"`
	WireFrameBytesSeq1     int     `json:"wire_frame_bytes_seq1"`
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func summarizeUs(samplesUs []float64) LatencyStatsUs {
	cp := append([]float64(nil), samplesUs...)
	slices.Sort(cp)
	var sum float64
	for _, x := range cp {
		sum += x
	}
	return LatencyStatsUs{
		Iterations: len(cp),
		MeanUs:     round2(sum / float64(len(cp))),
		P50Us:      round2(percentile(cp, 50)),
		P95Us:      round2(percentile(cp, 95)),
		P99Us:      round2(percentile(cp, 99)),
	}
}

func loadWasm(diskDir, filename string) ([]byte, error) {
	if diskDir != "" {
		p := filepath.Join(diskDir, filename)
		if b, err := os.ReadFile(p); err == nil {
			return b, nil
		}
	}
	return waterv2.EmbeddedWASM.ReadFile("wasm/" + filename)
}

func main() {
	outPath := flag.String("out", "experiments/v5_lab/track4_water_wasm/results.json", "output results JSON path")
	wasmDir := flag.String("wasm-dir", "experiments/v5_lab/track4_water_wasm/wasm", "directory containing Track 4 .wasm modules")
	morphTLSPath := flag.String("morph-tls", "watm/morph_tls.wasm", "path to existing watm/morph_tls.wasm baseline (optional)")
	flag.Parse()

	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	tloBytes, err := loadWasm(*wasmDir, "watm_tlo_split_go.wasm")
	if err != nil {
		panic(fmt.Errorf("load watm_tlo_split_go.wasm: %w", err))
	}
	quicBytes, err := loadWasm(*wasmDir, "watm_quicstep_go.wasm")
	if err != nil {
		panic(fmt.Errorf("load watm_quicstep_go.wasm: %w", err))
	}
	microBytes, err := loadWasm(*wasmDir, "watm_micro_tlo.wasm")
	if err != nil {
		panic(fmt.Errorf("load watm_micro_tlo.wasm: %w", err))
	}
	morphBytes, morphErr := os.ReadFile(*morphTLSPath)

	type modSpec struct {
		name  string
		abi   string
		bytes []byte
	}
	allMods := []modSpec{}
	if morphErr == nil && len(morphBytes) > 0 {
		allMods = append(allMods, modSpec{"morph_tls_baseline", "wasip1", morphBytes})
	}
	allMods = append(allMods,
		modSpec{"watm_tlo_split_go", "wasip1", tloBytes},
		modSpec{"watm_quicstep_go", "wasip1", quicBytes},
		modSpec{"watm_micro_tlo", "raw_mvp", microBytes},
	)

	res := BenchResults{
		Environment: EnvInfo{
			GoVersion:     runtime.Version(),
			GOOS:          runtime.GOOS,
			GOARCH:        runtime.GOARCH,
			NumCPU:        runtime.NumCPU(),
			WazeroVersion: "v1.12.0",
			TimestampUTC:  time.Now().UTC().Format(time.RFC3339),
		},
	}

	// =========================================================================
	// 1. Module Sizes (Raw, Gzip, Signed Wire Bundle)
	// =========================================================================
	fmt.Println("=== [1/5] Measuring WASM module sizes & compression ===")
	signedBundles := make(map[string]*waterv2.SignedBundle)
	sizeMap := make(map[string]ModuleSizeInfo)

	for idx, m := range allMods {
		gz, err := waterv2.GzipBytes(m.bytes)
		if err != nil {
			panic(err)
		}
		sb, err := waterv2.SignModule(priv, m.name, uint32(idx+1), m.abi, m.bytes)
		if err != nil {
			panic(err)
		}
		signedBundles[m.name] = sb
		wireB, err := waterv2.EncodeBundleWire(sb)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(m.bytes)
		info := ModuleSizeInfo{
			Name:                  m.name,
			ABI:                   m.abi,
			RawBytes:              len(m.bytes),
			RawKB:                 round3(float64(len(m.bytes)) / 1024.0),
			GzipBytes:             len(gz),
			GzipKB:                round3(float64(len(gz)) / 1024.0),
			SignedWireBundleBytes: len(wireB),
			SHA256:                hex.EncodeToString(sum[:]),
		}
		res.ModuleSizes = append(res.ModuleSizes, info)
		sizeMap[m.name] = info
		fmt.Printf("  %-22s [%7s] raw=%9d B (%8.2f KB) | gzip=%7d B (%7.2f KB) | signed_wire=%7d B\n",
			info.Name, info.ABI, info.RawBytes, info.RawKB, info.GzipBytes, info.GzipKB, info.SignedWireBundleBytes)
	}

	microInfo := sizeMap["watm_micro_tlo"]
	tloInfo := sizeMap["watm_tlo_split_go"]
	quicInfo := sizeMap["watm_quicstep_go"]
	res.SizeReduction = SizeReductionInfo{
		RawRatioTLOGoVsMicro:     round2(float64(tloInfo.RawBytes) / float64(microInfo.RawBytes)),
		GzipRatioTLOGoVsMicro:    round2(float64(tloInfo.GzipBytes) / float64(microInfo.GzipBytes)),
		WireBundleRatioGoVsMicro: round2(float64(quicInfo.SignedWireBundleBytes) / float64(microInfo.SignedWireBundleBytes)),
		MicroUnder1KB:            microInfo.RawBytes < 1024,
	}
	if morphInfo, ok := sizeMap["morph_tls_baseline"]; ok {
		res.SizeReduction.RawRatioMorphTLSVsMicro = round2(float64(morphInfo.RawBytes) / float64(microInfo.RawBytes))
		res.SizeReduction.GzipRatioMorphTLSVsMicro = round2(float64(morphInfo.GzipBytes) / float64(microInfo.GzipBytes))
	}

	// =========================================================================
	// 2. Ed25519 Verification Latency & Tamper Rejection Accuracy
	// =========================================================================
	fmt.Println("=== [2/5] Benchmarking Ed25519 verification & tamper rejection ===")
	res.Ed25519Verification = benchEd25519(pub, priv, signedBundles)
	fmt.Printf("  Pure Ed25519 verify: mean=%.2f us (p50=%.2f us, p99=%.2f us)\n",
		res.Ed25519Verification.PureEd25519VerifyUs.MeanUs,
		res.Ed25519Verification.PureEd25519VerifyUs.P50Us,
		res.Ed25519Verification.PureEd25519VerifyUs.P99Us)
	for _, k := range []string{"watm_tlo_split_go", "watm_quicstep_go", "watm_micro_tlo"} {
		st := res.Ed25519Verification.FullBundleByModule[k]
		fmt.Printf("  Full VerifyBundle(%-18s): mean=%.2f us (p50=%.2f us, p99=%.2f us)\n", k, st.MeanUs, st.P50Us, st.P99Us)
	}
	fmt.Printf("  Tamper rejection: %d/%d (%.1f%%)\n",
		res.Ed25519Verification.TamperRejection.RejectedCases,
		res.Ed25519Verification.TamperRejection.TotalCases,
		res.Ed25519Verification.TamperRejection.AccuracyPct)

	// =========================================================================
	// 3. wazero Cold Compile & Instantiation Benchmarks (Compiler & Interpreter)
	// =========================================================================
	fmt.Println("=== [3/5] Benchmarking wazero cold compile & instantiation (Compiler vs Interpreter) ===")
	lifecycleIdx := make(map[string]LifecycleMetric)
	for _, mode := range []waterv2.RuntimeMode{waterv2.ModeCompiler, waterv2.ModeInterpreter} {
		for _, m := range allMods {
			compileRuns := 3
			instRuns := 20
			if m.abi == "raw_mvp" {
				compileRuns = 25
				instRuns = 100
			}
			lm := benchLifecycle(ctx, pub, m.name, m.abi, m.bytes, mode, compileRuns, instRuns)
			res.WazeroLifecycle = append(res.WazeroLifecycle, lm)
			lifecycleIdx[m.name+"_"+mode.String()] = lm
			fmt.Printf("  %-22s [%-11s] cold_compile=%.3f ms (min=%.3f max=%.3f) | instantiate=%.2f us (p50=%.2f p95=%.2f)\n",
				lm.Module, lm.Mode, lm.ColdCompileMeanMs, lm.ColdCompileMinMs, lm.ColdCompileMaxMs,
				lm.InstantiateMeanUs, lm.InstantiateP50Us, lm.InstantiateP95Us)
		}
	}
	tloComp := lifecycleIdx["watm_tlo_split_go_compiler"]
	microComp := lifecycleIdx["watm_micro_tlo_compiler"]
	res.LifecycleSpeedup = LifecycleSpeedup{
		ColdCompileSpeedupCompilerGoVsMicro: round2(tloComp.ColdCompileMeanMs / microComp.ColdCompileMeanMs),
		InstantiateSpeedupCompilerGoVsMicro: round2(tloComp.InstantiateMeanUs / microComp.InstantiateMeanUs),
	}

	// =========================================================================
	// 4. Live Mid-Connection Zero-Downtime Hot-Swap (1500 frames over 127.0.0.1)
	// =========================================================================
	fmt.Println("=== [4/5] Running live 1500-frame zero-downtime hot-swap over loopback TCP ===")
	res.LiveHotSwap = benchLiveHotSwap(ctx, pub, priv, tloBytes, quicBytes, microBytes)
	fmt.Printf("  Integrity: %d/%d frames OK, drops=%d, corrupted=%d | epochs=%v | tampered_rejected=%v\n",
		res.LiveHotSwap.TotalFramesReceived, res.LiveHotSwap.TotalFramesSent,
		res.LiveHotSwap.FramesDropped, res.LiveHotSwap.FramesCorrupted,
		res.LiveHotSwap.EpochFrameCounts, res.LiveHotSwap.LiveTamperedSwapRejected)
	for _, tr := range res.LiveHotSwap.Transitions {
		fmt.Printf("  Swap %-38s: atFrame=%d (%d during bgCompile=%.2fms) wire=%dB (%d chunks) txFlip=%.2fus rxFlip=%.2fus\n",
			tr.Transition, tr.FlippedAtFrame, tr.FramesDuringBgCompile, tr.ClientBgCompileMs,
			tr.WireBundleBytes, tr.InBandChunks, tr.ServerTxFlipStallUs, tr.ClientRxFlipStallUs)
	}

	// =========================================================================
	// 5. 1280 B Cell Datapath Latency & Throughput (Native vs WASM Compiler/Interpreter)
	// =========================================================================
	fmt.Println("=== [5/5] Benchmarking 1280B cell encode+decode latency & sustained throughput ===")
	nativeMetric := benchNative1280B(20000)
	res.Datapath1280B = append(res.Datapath1280B, nativeMetric)
	fmt.Printf("  %-22s [%-11s] enc=%.2fus dec=%.2fus rt=%.2fus (p99=%.2fus) | rt_tput=%.1f Mbps (1.00x)\n",
		nativeMetric.Module, nativeMetric.Mode, nativeMetric.EncodeMeanUs, nativeMetric.DecodeMeanUs,
		nativeMetric.RoundtripMeanUs, nativeMetric.RoundtripP99Us, nativeMetric.RoundtripThroughputMbps)

	for _, mode := range []waterv2.RuntimeMode{waterv2.ModeCompiler, waterv2.ModeInterpreter} {
		rt, err := waterv2.NewRuntimeV2(ctx, pub, mode)
		if err != nil {
			panic(err)
		}
		for _, m := range allMods {
			// Skip morph_tls in interpreter mode to keep benchmark focused
			if mode == waterv2.ModeInterpreter && m.name == "morph_tls_baseline" {
				continue
			}
			iters := 20000
			if mode == waterv2.ModeInterpreter {
				iters = 2000
			}
			dm := benchWASM1280B(ctx, rt, m.name, m.bytes, mode, iters, nativeMetric.RoundtripMeanUs)
			res.Datapath1280B = append(res.Datapath1280B, dm)
			fmt.Printf("  %-22s [%-11s] enc=%.2fus dec=%.2fus rt=%.2fus (p99=%.2fus) | rt_tput=%.1f Mbps (%.2fx vs native)\n",
				dm.Module, dm.Mode, dm.EncodeMeanUs, dm.DecodeMeanUs, dm.RoundtripMeanUs, dm.RoundtripP99Us,
				dm.RoundtripThroughputMbps, dm.OverheadVsNativeX)
		}
		_ = rt.Close(ctx)
	}

	// Write JSON
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		panic(err)
	}
	rawJSON, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(*outPath, rawJSON, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("\nSaved complete empirical results to %s (%d bytes)\n", *outPath, len(rawJSON))
}

func benchEd25519(pub ed25519.PublicKey, priv ed25519.PrivateKey, bundles map[string]*waterv2.SignedBundle) Ed25519VerifyReport {
	// Pure Ed25519 signature verification over canonical manifest payload
	sample := bundles["watm_micro_tlo"]
	domainMsg := append([]byte(waterv2.SigDomain), sample.ManifestJSON...)
	// Warmup
	for i := 0; i < 50; i++ {
		if !ed25519.Verify(pub, domainMsg, sample.Signature) {
			panic("pure ed25519 verify failed")
		}
	}
	const pureIters = 1000
	pureSamples := make([]float64, pureIters)
	for i := 0; i < pureIters; i++ {
		t0 := waterv2.MonoNow()
		ok := ed25519.Verify(pub, domainMsg, sample.Signature)
		d := waterv2.MonoSince(t0)
		if !ok {
			panic("ed25519 verify failed")
		}
		pureSamples[i] = float64(d.Nanoseconds()) / 1e3
	}

	byMod := make(map[string]LatencyStatsUs)
	for _, name := range []string{"watm_tlo_split_go", "watm_quicstep_go", "watm_micro_tlo"} {
		b := bundles[name]
		iters := 200
		if name == "watm_micro_tlo" {
			iters = 1000
		}
		// Warmup
		for i := 0; i < 10; i++ {
			if _, err := waterv2.VerifyBundle(pub, b, 1); err != nil {
				panic(err)
			}
		}
		s := make([]float64, iters)
		for i := 0; i < iters; i++ {
			t0 := waterv2.MonoNow()
			if _, err := waterv2.VerifyBundle(pub, b, 1); err != nil {
				panic(err)
			}
			s[i] = float64(waterv2.MonoSince(t0).Nanoseconds()) / 1e3
		}
		byMod[name] = summarizeUs(s)
	}

	// Explicit 100% tamper rejection sweep across all 3 Track 4 modules
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	rng := mrand.New(mrand.NewPCG(2026, 5))
	total, rejected := 0, 0
	for _, name := range []string{"watm_tlo_split_go", "watm_quicstep_go", "watm_micro_tlo"} {
		valid := bundles[name]
		// 30 random 1-bit flips in .wasm bytecode
		for i := 0; i < 30; i++ {
			total++
			tamp := &waterv2.SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			pos := rng.IntN(len(tamp.WasmBytes))
			tamp.WasmBytes[pos] ^= byte(1 << uint(rng.IntN(8)))
			if _, err := waterv2.VerifyBundle(pub, tamp, 1); err != nil {
				rejected++
			}
		}
		// 10 random 1-bit flips in ManifestJSON
		for i := 0; i < 10; i++ {
			total++
			tamp := &waterv2.SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			tamp.ManifestJSON[rng.IntN(len(tamp.ManifestJSON))] ^= 0x01
			if _, err := waterv2.VerifyBundle(pub, tamp, 1); err != nil {
				rejected++
			}
		}
		// 10 random 1-bit flips in Signature
		for i := 0; i < 10; i++ {
			total++
			tamp := &waterv2.SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			tamp.Signature[rng.IntN(len(tamp.Signature))] ^= 0x01
			if _, err := waterv2.VerifyBundle(pub, tamp, 1); err != nil {
				rejected++
			}
		}
		// Byte append, byte truncate, wrong key, epoch rollback
		for _, tamp := range []*waterv2.SignedBundle{
			{ManifestJSON: valid.ManifestJSON, Signature: valid.Signature, WasmBytes: append(append([]byte(nil), valid.WasmBytes...), 0x42)},
			{ManifestJSON: valid.ManifestJSON, Signature: valid.Signature, WasmBytes: valid.WasmBytes[:len(valid.WasmBytes)-1]},
		} {
			total++
			if _, err := waterv2.VerifyBundle(pub, tamp, 1); err != nil {
				rejected++
			}
		}
		total++
		forged, _ := waterv2.SignModule(wrongPriv, name, 5, "wasip1", valid.WasmBytes)
		if _, err := waterv2.VerifyBundle(pub, forged, 1); err != nil {
			rejected++
		}
		total++
		rollback, _ := waterv2.SignModule(priv, name, 0, "wasip1", valid.WasmBytes)
		if _, err := waterv2.VerifyBundle(pub, rollback, 1); err != nil {
			rejected++
		}
	}

	return Ed25519VerifyReport{
		PureEd25519VerifyUs: summarizeUs(pureSamples),
		FullBundleByModule:  byMod,
		TamperRejection: TamperReport{
			TotalCases:    total,
			RejectedCases: rejected,
			FalseAccepts:  total - rejected,
			AccuracyPct:   round2(100.0 * float64(rejected) / float64(total)),
			VectorsTested: []string{
				"wasm_bytecode_1bit_flip",
				"wasm_append_byte",
				"wasm_truncate_byte",
				"manifest_json_1bit_flip",
				"ed25519_sig_1bit_flip",
				"wrong_signing_key",
				"epoch_rollback",
			},
		},
	}
}

func benchLifecycle(ctx context.Context, pub ed25519.PublicKey, name, abi string, wasmBytes []byte, mode waterv2.RuntimeMode, compileRuns, instRuns int) LifecycleMetric {
	compMs := make([]float64, 0, compileRuns)
	for i := 0; i < compileRuns; i++ {
		rt, err := waterv2.NewRuntimeV2(ctx, pub, mode)
		if err != nil {
			panic(err)
		}
		cw, err := rt.CompileUnsigned(ctx, name, wasmBytes)
		if err != nil {
			panic(err)
		}
		compMs = append(compMs, float64(cw.CompileDur.Nanoseconds())/1e6)
		_ = rt.Close(ctx)
	}
	slices.Sort(compMs)
	var sumComp float64
	for _, x := range compMs {
		sumComp += x
	}

	// Instantiation benchmark on a single compiled module
	rt, err := waterv2.NewRuntimeV2(ctx, pub, mode)
	if err != nil {
		panic(err)
	}
	defer rt.Close(ctx)
	cw, err := rt.CompileUnsigned(ctx, name, wasmBytes)
	if err != nil {
		panic(err)
	}
	// Warmup 2 instantiations
	for i := 0; i < 2; i++ {
		inst, err := rt.Instantiate(ctx, cw)
		if err != nil {
			panic(err)
		}
		_ = inst.Close(ctx)
	}
	instUs := make([]float64, 0, instRuns)
	for i := 0; i < instRuns; i++ {
		inst, err := rt.Instantiate(ctx, cw)
		if err != nil {
			panic(err)
		}
		instUs = append(instUs, float64(inst.InstDur.Nanoseconds())/1e3)
		_ = inst.Close(ctx)
	}
	instStats := summarizeUs(instUs)

	return LifecycleMetric{
		Module:            name,
		ABI:               abi,
		Mode:              mode.String(),
		ColdCompileRuns:   compileRuns,
		ColdCompileMeanMs: round3(sumComp / float64(len(compMs))),
		ColdCompileMinMs:  round3(compMs[0]),
		ColdCompileMaxMs:  round3(compMs[len(compMs)-1]),
		InstantiateRuns:   instRuns,
		InstantiateMeanUs: instStats.MeanUs,
		InstantiateP50Us:  instStats.P50Us,
		InstantiateP95Us:  instStats.P95Us,
	}
}

func benchLiveHotSwap(ctx context.Context, pub ed25519.PublicKey, priv ed25519.PrivateKey, tloBytes, quicBytes, microBytes []byte) LiveHotSwapReport {
	const totalFrames = 1500
	const cellSize = 1280
	const pacing = 2 * time.Millisecond

	b0, _ := waterv2.SignModule(priv, "watm_tlo_split_go", 0, "wasip1", tloBytes)
	b1, _ := waterv2.SignModule(priv, "watm_quicstep_go", 1, "wasip1", quicBytes)
	b2, _ := waterv2.SignModule(priv, "watm_micro_tlo", 2, "raw_mvp", microBytes)

	servRT, err := waterv2.NewRuntimeV2(ctx, pub, waterv2.ModeCompiler)
	if err != nil {
		panic(err)
	}
	defer servRT.Close(ctx)
	cliRT, err := waterv2.NewRuntimeV2(ctx, pub, waterv2.ModeCompiler)
	if err != nil {
		panic(err)
	}
	defer cliRT.Close(ctx)

	// Server pre-compiles its WATM catalog (Client compiles Epoch 1 & Epoch 2 completely COLD in-band!)
	cwServ0, _ := servRT.VerifyAndCompile(ctx, b0, 0)
	cwServ1, _ := servRT.VerifyAndCompile(ctx, b1, 1)
	cwServ2, _ := servRT.VerifyAndCompile(ctx, b2, 2)
	cwCli0, _ := cliRT.VerifyAndCompile(ctx, b0, 0)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	servRawCh := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); servRawCh <- c }()
	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	servRaw := <-servRawCh

	servConn, err := waterv2.NewHotSwapConn(ctx, servRaw, servRT, cwServ0, true)
	if err != nil {
		panic(err)
	}
	defer servConn.Close()
	cliConn, err := waterv2.NewHotSwapConn(ctx, cliRaw, cliRT, cwCli0, false)
	if err != nil {
		panic(err)
	}
	defer cliConn.Close()

	type rxSummary struct {
		received          int
		corrupted         int
		epCounts          map[uint32]int
		wireOK            map[uint32]bool
		boundaryDeltaMs   map[uint32]float64
	}
	rxDone := make(chan rxSummary, 1)
	go func() {
		s := rxSummary{
			epCounts:        make(map[uint32]int),
			wireOK:          make(map[uint32]bool),
			boundaryDeltaMs: make(map[uint32]float64),
		}
		var prevMono int64
		var prevEpoch uint32
		for i := 0; i < totalFrames; i++ {
			df, ok := <-cliConn.RecvChan()
			if !ok {
				break
			}
			s.received++
			s.epCounts[df.Epoch]++
			if i > 0 && df.Epoch != prevEpoch {
				s.boundaryDeltaMs[df.Epoch] = round3(float64(df.RecvMonoNs-prevMono) / 1e6)
			}
			prevMono = df.RecvMonoNs
			prevEpoch = df.Epoch

			switch df.Epoch {
			case 0:
				if df.WireHdr[0] == 0x16 || df.WireHdr[0] == 0x17 {
					s.wireOK[0] = true
				}
			case 1:
				if (df.WireHdr[0] & 0xC0) == 0x40 {
					s.wireOK[1] = true
				}
			case 2:
				if df.WireHdr[0] == 0x16 || df.WireHdr[0] == 0x17 {
					s.wireOK[2] = true
				}
			}

			if len(df.Payload) != cellSize || int(binary.BigEndian.Uint32(df.Payload[0:4])) != i {
				s.corrupted++
				continue
			}
			for j := 4; j < cellSize; j++ {
				if df.Payload[j] != byte((i*37+j*13)&0xFF) {
					s.corrupted++
					break
				}
			}
		}
		rxDone <- s
	}()

	var swap1Done, swap2Done <-chan error
	frame := make([]byte, cellSize)
	for i := 0; i < totalFrames; i++ {
		if i == 500 {
			ch, err := servConn.InitiateHotSwapWithCompiled(b1, cwServ1)
			if err != nil {
				panic(err)
			}
			swap1Done = ch
		}
		if i == 1000 {
			if swap1Done != nil {
				if err := <-swap1Done; err != nil {
					panic(err)
				}
				swap1Done = nil
			}
			ch, err := servConn.InitiateHotSwapWithCompiled(b2, cwServ2)
			if err != nil {
				panic(err)
			}
			swap2Done = ch
		}

		binary.BigEndian.PutUint32(frame[0:4], uint32(i))
		for j := 4; j < cellSize; j++ {
			frame[j] = byte((i*37 + j*13) & 0xFF)
		}
		if _, _, err := servConn.SendData(frame); err != nil {
			panic(err)
		}
		time.Sleep(pacing)
	}
	if swap2Done != nil {
		if err := <-swap2Done; err != nil {
			panic(err)
		}
	}

	rx := <-rxDone
	cliEvents := cliConn.SwapEvents()
	servEvents := servConn.SwapEvents()

	initAt := []int{500, 1000}
	transitions := make([]TransitionReport, 0, len(cliEvents))
	for i, ce := range cliEvents {
		var servTxFlip float64
		if i < len(servEvents) {
			servTxFlip = round2(servEvents[i].TxFlipLockUs)
		}
		initFrame := 0
		if i < len(initAt) {
			initFrame = initAt[i]
		}
		tr := TransitionReport{
			Transition:                fmt.Sprintf("%s -> %s", ce.FromModule, ce.ToModule),
			InitiatedAtFrame:          initFrame,
			FlippedAtFrame:            ce.FlippedAtRxDataCount,
			FramesDuringBgCompile:     ce.FlippedAtRxDataCount - int64(initFrame),
			WireBundleBytes:           ce.WireBundleBytes,
			InBandChunks:              ce.Chunks,
			ClientVerifyUs:            round2(ce.VerifyUs),
			ClientBgCompileMs:         round3(ce.BgCompileMs),
			ClientBgInstantiateUs:     round2(ce.BgInstantiateUs),
			ClientTotalBgPrepMs:       round3(ce.TotalBgPrepMs),
			ServerTxFlipStallUs:       servTxFlip,
			ClientRxFlipStallUs:       round2(ce.RxFlipLockUs),
			ClientTxFlipStallUs:       round2(ce.TxFlipLockUs),
			BoundaryInterframeDeltaMs: rx.boundaryDeltaMs[ce.ToEpoch],
			SubMillisecondFlipStall:   servTxFlip < 1000.0 && ce.RxFlipLockUs < 1000.0 && ce.TxFlipLockUs < 1000.0,
		}
		transitions = append(transitions, tr)
	}

	// Verify live in-band forged bundle rejection
	tamperedRejected := verifyLiveTamperRejection(ctx, pub, priv, microBytes)

	return LiveHotSwapReport{
		TotalFramesSent:     totalFrames,
		TotalFramesReceived: rx.received,
		FramesDropped:       totalFrames - rx.received,
		FramesCorrupted:     rx.corrupted,
		IntegrityPass:       rx.received == totalFrames && rx.corrupted == 0,
		CellBytes:           cellSize,
		FramePacingMs:       float64(pacing) / float64(time.Millisecond),
		EpochFrameCounts: map[string]int{
			"epoch_0_watm_tlo_split_go": rx.epCounts[0],
			"epoch_1_watm_quicstep_go":  rx.epCounts[1],
			"epoch_2_watm_micro_tlo":    rx.epCounts[2],
		},
		WireFormatVerified: map[string]bool{
			"epoch_0_tls_tlo":           rx.wireOK[0],
			"epoch_1_quicstep_short_hdr": rx.wireOK[1],
			"epoch_2_micro_tlo_tls":     rx.wireOK[2],
		},
		Transitions:              transitions,
		LiveTamperedSwapRejected: tamperedRejected,
	}
}

func verifyLiveTamperRejection(ctx context.Context, pub ed25519.PublicKey, priv ed25519.PrivateKey, microBytes []byte) bool {
	_, badPriv, _ := ed25519.GenerateKey(rand.Reader)
	b0, _ := waterv2.SignModule(priv, "watm_micro_tlo", 0, "raw_mvp", microBytes)
	servRT, _ := waterv2.NewRuntimeV2(ctx, badPriv.Public().(ed25519.PublicKey), waterv2.ModeCompiler)
	defer servRT.Close(ctx)
	cliRT, _ := waterv2.NewRuntimeV2(ctx, pub, waterv2.ModeCompiler)
	defer cliRT.Close(ctx)

	cwS, _ := servRT.CompileUnsigned(ctx, "watm_micro_tlo", microBytes)
	cwC, _ := cliRT.VerifyAndCompile(ctx, b0, 0)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	cliRaw, _ := net.Dial("tcp", ln.Addr().String())
	servRaw := <-ch
	sc, _ := waterv2.NewHotSwapConn(ctx, servRaw, servRT, cwS, true)
	defer sc.Close()
	cc, _ := waterv2.NewHotSwapConn(ctx, cliRaw, cliRT, cwC, false)
	defer cc.Close()

	forged, _ := waterv2.SignModule(badPriv, "watm_micro_tlo", 1, "raw_mvp", microBytes)
	doneCh, err := sc.InitiateHotSwap(forged)
	if err != nil {
		return false
	}
	return (<-doneCh) != nil
}

func benchNative1280B(iters int) DatapathMetric {
	const cellSize = 1280
	var framer waterv2.NativeTLOFramer
	cell := make([]byte, cellSize)
	for i := range cell {
		cell[i] = byte((i*73 + 19) & 0xFF)
	}
	wireBuf := make([]byte, 0, waterv2.WATMBufSize)
	decBuf := make([]byte, 0, waterv2.WATMBufSize)

	// Measure wire sizes at seq=0 and seq=1
	w0, err := framer.EncodeInto(cell, 0, wireBuf)
	if err != nil {
		panic(err)
	}
	lenSeq0 := len(w0)
	w1, err := framer.EncodeInto(cell, 1, wireBuf)
	if err != nil {
		panic(err)
	}
	lenSeq1 := len(w1)

	// Warmup
	for i := 0; i < 500; i++ {
		w, _ := framer.EncodeInto(cell, uint32(i+1), wireBuf)
		d, _ := framer.DecodeInto(w, uint32(i+1), decBuf)
		if i == 0 && !bytes.Equal(d, cell) {
			panic("native roundtrip mismatch")
		}
	}

	rtSamples := make([]float64, iters)
	var encNsTotal, decNsTotal int64
	tAll := waterv2.MonoNow()
	for i := 0; i < iters; i++ {
		seq := uint32(i + 1)
		t0 := waterv2.MonoNow()
		w, err := framer.EncodeInto(cell, seq, wireBuf)
		if err != nil {
			panic(err)
		}
		t1 := waterv2.MonoNow()
		d, err := framer.DecodeInto(w, seq, decBuf)
		if err != nil || len(d) != cellSize {
			panic("native decode failed")
		}
		t2 := waterv2.MonoNow()
		encNsTotal += t1 - t0
		decNsTotal += t2 - t1
		rtSamples[i] = float64(t2-t0) / 1e3
	}
	totalDur := waterv2.MonoSince(tAll)
	stats := summarizeUs(rtSamples)
	bits := float64(iters) * float64(cellSize) * 8.0
	encMeanUs := float64(encNsTotal) / float64(iters) / 1e3
	decMeanUs := float64(decNsTotal) / float64(iters) / 1e3
	rtMeanUs := float64(encNsTotal+decNsTotal) / float64(iters) / 1e3
	_ = totalDur

	return DatapathMetric{
		Module:                  "native_go_tlo_baseline",
		Mode:                    "native_go",
		CellBytes:               cellSize,
		Iterations:              iters,
		EncodeMeanUs:            round3(encMeanUs),
		DecodeMeanUs:            round3(decMeanUs),
		RoundtripMeanUs:         round3(rtMeanUs),
		RoundtripP50Us:          round3(stats.P50Us),
		RoundtripP95Us:          round3(stats.P95Us),
		RoundtripP99Us:          round3(stats.P99Us),
		EncodeThroughputMbps:    round2(bits / (float64(encNsTotal) / 1e9) / 1e6),
		DecodeThroughputMbps:    round2(bits / (float64(decNsTotal) / 1e9) / 1e6),
		RoundtripThroughputMbps: round2(bits / (float64(encNsTotal+decNsTotal) / 1e9) / 1e6),
		OverheadVsNativeX:       1.0,
		WireFrameBytesSeq0:      lenSeq0,
		WireFrameBytesSeq1:      lenSeq1,
	}
}

func benchWASM1280B(ctx context.Context, rt *waterv2.RuntimeV2, name string, wasmBytes []byte, mode waterv2.RuntimeMode, iters int, nativeRtUs float64) DatapathMetric {
	const cellSize = 1280
	cw, err := rt.CompileUnsigned(ctx, name, wasmBytes)
	if err != nil {
		panic(err)
	}
	inst, err := rt.Instantiate(ctx, cw)
	if err != nil {
		panic(err)
	}
	defer inst.Close(ctx)

	cell := make([]byte, cellSize)
	for i := range cell {
		cell[i] = byte((i*73 + 19) & 0xFF)
	}
	wireBuf := make([]byte, 0, waterv2.WATMBufSize)
	decBuf := make([]byte, 0, waterv2.WATMBufSize)

	w0, err := inst.EncodeInto(ctx, cell, 0, wireBuf)
	if err != nil {
		panic(err)
	}
	lenSeq0 := len(w0)
	w1, err := inst.EncodeInto(ctx, cell, 1, wireBuf)
	if err != nil {
		panic(err)
	}
	lenSeq1 := len(w1)

	// Warmup
	warmup := 200
	if mode == waterv2.ModeInterpreter {
		warmup = 20
	}
	for i := 0; i < warmup; i++ {
		w, err := inst.EncodeInto(ctx, cell, uint32(i+1), wireBuf)
		if err != nil {
			panic(err)
		}
		d, err := inst.DecodeInto(ctx, w, uint32(i+1), decBuf)
		if err != nil {
			panic(err)
		}
		if i == 0 && !bytes.Equal(d, cell) {
			panic(fmt.Sprintf("%s roundtrip mismatch", name))
		}
	}

	rtSamples := make([]float64, iters)
	var encNsTotal, decNsTotal int64
	for i := 0; i < iters; i++ {
		seq := uint32(i + 1)
		t0 := waterv2.MonoNow()
		w, err := inst.EncodeInto(ctx, cell, seq, wireBuf)
		if err != nil {
			panic(err)
		}
		t1 := waterv2.MonoNow()
		d, err := inst.DecodeInto(ctx, w, seq, decBuf)
		if err != nil || len(d) != cellSize {
			panic(fmt.Sprintf("%s decode failed at %d: %v", name, i, err))
		}
		t2 := waterv2.MonoNow()
		encNsTotal += t1 - t0
		decNsTotal += t2 - t1
		rtSamples[i] = float64(t2-t0) / 1e3
	}

	stats := summarizeUs(rtSamples)
	bits := float64(iters) * float64(cellSize) * 8.0
	encMeanUs := float64(encNsTotal) / float64(iters) / 1e3
	decMeanUs := float64(decNsTotal) / float64(iters) / 1e3
	rtMeanUs := float64(encNsTotal+decNsTotal) / float64(iters) / 1e3

	return DatapathMetric{
		Module:                  name,
		Mode:                    mode.String(),
		CellBytes:               cellSize,
		Iterations:              iters,
		EncodeMeanUs:            round3(encMeanUs),
		DecodeMeanUs:            round3(decMeanUs),
		RoundtripMeanUs:         round3(rtMeanUs),
		RoundtripP50Us:          round3(stats.P50Us),
		RoundtripP95Us:          round3(stats.P95Us),
		RoundtripP99Us:          round3(stats.P99Us),
		EncodeThroughputMbps:    round2(bits / (float64(encNsTotal) / 1e9) / 1e6),
		DecodeThroughputMbps:    round2(bits / (float64(decNsTotal) / 1e9) / 1e6),
		RoundtripThroughputMbps: round2(bits / (float64(encNsTotal+decNsTotal) / 1e9) / 1e6),
		OverheadVsNativeX:       round2(rtMeanUs / nativeRtUs),
		WireFrameBytesSeq0:      lenSeq0,
		WireFrameBytesSeq1:      lenSeq1,
	}
}
