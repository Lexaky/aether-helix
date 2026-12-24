package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"
	"time"
)

func main() {
	mode := flag.String("mode", "all", "Capture mode: all | handshake | probes | traces | v811_matched | paired | parity")
	outDir := flag.String("out", filepath.Join("tools", "dpi_adversary", "data"), "Output directory for live wire captures")
	pairs := flag.Int("pairs", 80, "Pairs per arm in -mode=paired (default 80)")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0755); err != nil {
		log.Fatalf("mkdir %s: %v", *outDir, err)
	}

	t0 := time.Now()
	switch *mode {
	case "handshake":
		if err := runHandshakeForensics(*outDir); err != nil {
			log.Fatalf("handshake forensics failed: %v", err)
		}
	case "probes":
		if err := runActiveProbes(*outDir); err != nil {
			log.Fatalf("active probes failed: %v", err)
		}
	case "traces":
		if err := runAllCarrierTraces(*outDir); err != nil {
			log.Fatalf("carrier traces failed: %v", err)
		}
	case "remaining":
		if err := runRemainingCarrierTraces(*outDir); err != nil {
			log.Fatalf("remaining carrier traces failed: %v", err)
		}
	case "hlc8":
		if err := runHLC8QuickCapture(*outDir); err != nil {
			log.Fatalf("hlc8 quick capture failed: %v", err)
		}
	case "v811_matched":
		if err := runV811MatchedCapture(*outDir); err != nil {
			log.Fatalf("v811_matched capture failed: %v", err)
		}
	case "paired":
		if err := runPairedCapture(*outDir, *pairs); err != nil {
			log.Fatalf("paired capture failed: %v", err)
		}
	case "parity":
		if err := runV811ParityOnly(*outDir); err != nil {
			log.Fatalf("parity check failed: %v", err)
		}
	case "all":
		if err := runHandshakeForensics(*outDir); err != nil {
			log.Fatalf("handshake forensics failed: %v", err)
		}
		if err := runActiveProbes(*outDir); err != nil {
			log.Fatalf("active probes failed: %v", err)
		}
		if err := runAllCarrierTraces(*outDir); err != nil {
			log.Fatalf("carrier traces failed: %v", err)
		}
	default:
		log.Fatalf("unknown mode %q (want all|handshake|probes|traces)", *mode)
	}
	log.Printf("[DPI-Adversary] Mode=%s finished cleanly in %s", *mode, time.Since(t0).Round(time.Millisecond))
}
