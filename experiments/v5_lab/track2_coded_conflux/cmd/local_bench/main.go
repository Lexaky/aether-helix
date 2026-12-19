package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"proto-lab/experiments/v5_lab/track2_coded_conflux/sim"
)

func main() {
	outPath := flag.String("out", "experiments/v5_lab/track2_coded_conflux/local_results.json", "output JSON path")
	gens := flag.Int("gens", 400, "generations per protocol per drop rate in Experiment 2A (G=8 cells each)")
	seed := flag.Int64("seed", 20260501, "deterministic RNG seed")
	flag.Parse()

	report := &sim.LocalBenchReport{
		Track:        "Track 2: Cross-Path Coded Conflux + STORM + Peekaboo LinUCB",
		WANProfile:   "Russia<->NL WAN Emulator (160ms RTT, 20ms jitter, 180-350ms TCP retransmit stalls)",
		Seed:         *seed,
		Experiment2A: sim.RunExperiment2A(*seed, *gens),
		Experiment2B: sim.RunExperiment2B(*seed + 101),
		Experiment2C: sim.RunExperiment2C(*seed + 202),
	}

	fmt.Print(sim.FormatSummaryTable(report))

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "json marshal error: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s error: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("\nSaved local simulation results to %s\n", *outPath)
}
