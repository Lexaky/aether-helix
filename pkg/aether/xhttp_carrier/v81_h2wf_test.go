package xhttp_carrier

import (
	"net/http"
	"testing"
)

// TestH2NativeWFShaping verifies arXiv:2609.05119 (ACM CCS 2026) HTTP/2 native WF defense:
//   - Early packet-up uploads vary chunk sizes instead of fixed 48 KiB spikes, then switch to full 48 KiB bulk.
//   - Early stream-down writes split into multiple H2 DATA chunks, then flush unfragmented on steady bulk.
//   - Response padding headers emit variable compliant hex lengths.
func TestH2NativeWFShaping(t *testing.T) {
	sh := NewH2WFShaper(DefaultH2WFConfig())

	// Early window: first 10 uploads of 64 KiB should vary strictly below 48 KiB
	seenSizes := make(map[int]bool)
	for i := 0; i < 10; i++ {
		sz := sh.NextUploadChunkSize(65536, defaultChunkBytes)
		if sz < 4096 || sz > 28672 {
			t.Fatalf("early upload chunk %d out of expected [4096..28672] range: %d", i, sz)
		}
		seenSizes[sz] = true
	}
	if len(seenSizes) < 3 {
		t.Fatalf("expected non-uniform early upload chunk sizes, got %d unique sizes", len(seenSizes))
	}
	// Steady-state bulk (after EarlyBursts=10): full 48 KiB maxChunk!
	if bulkSz := sh.NextUploadChunkSize(65536, defaultChunkBytes); bulkSz != defaultChunkBytes {
		t.Fatalf("expected full bulk chunk %d after early window, got %d", defaultChunkBytes, bulkSz)
	}

	// Early stream-down: 32 KiB write splits into >= 2 sub-chunks summing exactly to 32 KiB
	chunks, _ := sh.PlanDownlinkChunks(32768)
	if len(chunks) < 2 {
		t.Fatalf("expected early downlink split into >=2 H2 DATA chunks, got %v", chunks)
	}
	sum := 0
	for _, c := range chunks {
		sum += c
	}
	if sum != 32768 {
		t.Fatalf("downlink chunk sum mismatch: %d != 32768", sum)
	}

	// Response header padding varies length
	padLens := make(map[int]bool)
	for i := 0; i < 8; i++ {
		h := http.Header{}
		n := ApplyResponsePaddingHeader(h)
		if n < 32 || h.Get("X-Edge-Pad") == "" {
			t.Fatalf("invalid X-Edge-Pad header: len=%d", n)
		}
		padLens[n] = true
	}
	if len(padLens) < 2 {
		t.Fatalf("expected varying X-Edge-Pad lengths, got %v", padLens)
	}
}
