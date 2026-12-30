package ztb

import (
	"encoding/hex"
	"testing"
)

// TestR2NC03RejectsIdenticalBridgeAndUpstreamPSK verifies R2-NC-03:
// Hop-1 (BridgePSK) and Hop-2 (UpstreamPSK) must never share the same secret.
func TestR2NC03RejectsIdenticalBridgeAndUpstreamPSK(t *testing.T) {
	donorAddr := startMockDonor(t, "donor-r2nc03.example")
	samePSK := "identical-hop1-and-hop2-secret-012345"

	br, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		BridgeSNI:        "donor-r2nc03.example",
		BridgeDonor:      donorAddr,
		BridgePSK:        samePSK,
		UpstreamAddr:     "127.0.0.1:443",
		UpstreamPSK:      samePSK,
		UpstreamCertPin:  hex.EncodeToString(make([]byte, 32)),
		SkipInitialProbe: true,
	})
	if err == nil {
		_ = br.Close()
		t.Fatal("R2-NC-03 VIOLATION: ztb.Start accepted UpstreamPSK == BridgePSK!")
	}
}

// TestR2NC03PerUserStreamCapPreventsGlobalExhaustion verifies R2-NC-03:
// A single user cannot exceed MaxStreamsPerUser and starve other users of the 512 global streamSem slots.
func TestR2NC03PerUserStreamCapPreventsGlobalExhaustion(t *testing.T) {
	br := &Bridge{
		cfg:         Config{MaxStreamsPerUser: 3},
		streamSem:   make(chan struct{}, 16),
		userStreams: make(map[[8]byte]int),
	}
	alice := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	bob := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}

	for i := 0; i < 3; i++ {
		if !br.acquireStreamSlotFor(alice, true) {
			t.Fatalf("alice slot %d unexpectedly denied", i)
		}
	}
	if br.acquireStreamSlotFor(alice, true) {
		t.Fatal("R2-NC-03 VIOLATION: alice exceeded maxStreamsPerUser=3!")
	}
	// Bob MUST still be able to acquire slots cleanly!
	if !br.acquireStreamSlotFor(bob, true) {
		t.Fatal("R2-NC-03 VIOLATION: bob was starved by alice hitting per-user cap!")
	}
	br.releaseStreamSlotFor(alice, true)
	if !br.acquireStreamSlotFor(alice, true) {
		t.Fatal("alice should be able to re-acquire after releasing a slot")
	}
	// Clean up all slots.
	for i := 0; i < 3; i++ {
		br.releaseStreamSlotFor(alice, true)
	}
	br.releaseStreamSlotFor(bob, true)
	if got := len(br.streamSem); got != 0 {
		t.Fatalf("expected 0 active global slots after release, got %d", got)
	}
}
