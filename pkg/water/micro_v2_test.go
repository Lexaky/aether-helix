package water

import (
	"context"
	"testing"
)

func TestWaterV2MicroWASMSignedAndHotSwap(t *testing.T) {
	const psk = "water-v2-unit-test-psk"
	pub, priv := DeriveBundleSigningKey(psk)

	mr, b1, err := DefaultMicroTLORuntime(context.Background(), psk)
	if err != nil {
		t.Fatalf("DefaultMicroTLORuntime: %v", err)
	}
	defer mr.Close()
	if b1.Manifest.RawSize != 952 {
		t.Fatalf("expected 952B micro-WASM, got %d", b1.Manifest.RawSize)
	}
	if _, err := mr.RoundTripVerify([]byte("HELIX-V5-WATER-MICRO-TEST")); err != nil {
		t.Fatalf("RoundTripVerify ep1: %v", err)
	}

	// Verify tamper rejection
	tampered := *b1
	tampered.Manifest.Epoch = 2
	tampered.GzipWasm = append([]byte(nil), b1.GzipWasm...)
	tampered.GzipWasm[0] ^= 0xFF
	if err := mr.HotSwapBundle(&tampered, pub); err == nil {
		t.Fatal("expected tampered bundle rejection!")
	}

	// Verify valid epoch 2 hot-swap
	b2, err := BuildSignedBundle("watm_micro_tlo_ep2", "raw_mvp", 2, EmbeddedMicroTLOWasm, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := mr.HotSwapBundle(b2, pub); err != nil {
		t.Fatalf("HotSwapBundle ep2: %v", err)
	}
	if mr.ActiveManifest().Epoch != 2 {
		t.Fatalf("expected epoch 2, got %d", mr.ActiveManifest().Epoch)
	}
	if _, err := mr.RoundTripVerify([]byte("HELIX-V5-WATER-EPOCH-2")); err != nil {
		t.Fatalf("RoundTripVerify ep2: %v", err)
	}
	t.Logf("PASS: WATER v2 952B micro-WASM Ed25519 verify + tamper rejection + atomic epoch 2 hot-swap verified!")
}
