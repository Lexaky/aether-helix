package fep

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

func makeNonce(v uint64) [16]byte {
	var n [16]byte
	binary.BigEndian.PutUint64(n[:8], v)
	binary.BigEndian.PutUint64(n[8:], ^v)
	return n
}

func TestReplayCacheBasicAndTimeRotation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rc := NewReplayCacheWithConfig(1024, 2*time.Minute)
	rc.nowFn = func() time.Time { return now }
	rc.rotatedAt = now

	n1 := makeNonce(1)
	n2 := makeNonce(2)
	if !rc.CheckAndAdd(n1) {
		t.Fatal("first insert of n1 must succeed")
	}
	if rc.CheckAndAdd(n1) {
		t.Fatal("immediate replay of n1 must be rejected")
	}

	// Advance 1 window -> n1 moves to prev generation, still rejected!
	now = now.Add(2 * time.Minute)
	if !rc.CheckAndAdd(n2) {
		t.Fatal("insert of n2 after 1 window must succeed")
	}
	if rc.CheckAndAdd(n1) {
		t.Fatal("replay of n1 in prev generation must still be rejected")
	}
	if rc.CheckAndAdd(n2) {
		t.Fatal("replay of n2 in cur generation must be rejected")
	}

	// Advance 1 more window -> n1 drops out, n2 moves to prev.
	now = now.Add(2 * time.Minute)
	if rc.CheckAndAdd(n2) {
		t.Fatal("n2 in prev generation must still be rejected")
	}
	if !rc.CheckAndAdd(n1) {
		t.Fatal("expired n1 after 2 windows should be evicted and accepted again")
	}

	// Advance >= 2 windows -> both generations cleared in O(1).
	now = now.Add(5 * time.Minute)
	if !rc.CheckAndAdd(n2) {
		t.Fatal("n2 should be accepted after 2*window expiry")
	}
	if rc.Len() != 1 {
		t.Fatalf("expected Len=1 after double-window expiry, got %d", rc.Len())
	}
}

func TestReplayCacheBoundedFloodO1NoOOM(t *testing.T) {
	// AUD-04 regression proof: 150,000 unique inserts within <10s must remain O(1),
	// finish in milliseconds (never O(N^2) CPU freeze), and NEVER exceed 2*maxPerGen!
	const maxPerGen = 4096
	rc := NewReplayCacheWithConfig(maxPerGen, 10*time.Minute)

	t0 := time.Now()
	const floodCount = 150_000
	for i := uint64(0); i < floodCount; i++ {
		if !rc.CheckAndAdd(makeNonce(i)) {
			t.Fatalf("fresh nonce %d unexpectedly rejected", i)
		}
		if i%4096 == 0 && rc.Len() > 2*maxPerGen {
			t.Fatalf("cache exceeded strict bound: len=%d > cap=%d", rc.Len(), 2*maxPerGen)
		}
	}
	elapsed := time.Since(t0)
	if rc.Len() > rc.Cap() || rc.Cap() != 2*maxPerGen {
		t.Fatalf("strict capacity violated: len=%d cap=%d want<=%d", rc.Len(), rc.Cap(), 2*maxPerGen)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("flood took too long (%v) — possible O(N^2) regression", elapsed)
	}

	// Most recent generation entries MUST still be detected as replays!
	for i := uint64(floodCount - maxPerGen); i < floodCount; i++ {
		if rc.CheckAndAdd(makeNonce(i)) {
			t.Fatalf("recent nonce %d was NOT rejected as replay", i)
		}
	}
	t.Logf("PASS AUD-04: %d unique flood inserts in %v (bounded len=%d/%d)", floodCount, elapsed, rc.Len(), rc.Cap())
}

func TestReplayCacheConcurrentRace(t *testing.T) {
	rc := NewReplayCacheWithConfig(2048, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid uint64) {
			defer wg.Done()
			for i := uint64(0); i < 2000; i++ {
				n := makeNonce((gid << 32) | i)
				_ = rc.CheckAndAdd(n)
				_ = rc.CheckAndAdd(n) // guaranteed replay attempt
			}
		}(uint64(g))
	}
	wg.Wait()
	if rc.Len() > rc.Cap() {
		t.Fatalf("concurrent race exceeded bound: %d > %d", rc.Len(), rc.Cap())
	}
}

func TestReplayCacheDefaultCapacityAndRotationTelemetry(t *testing.T) {
	def := NewReplayCache()
	if def.Cap() < 262144 {
		t.Fatalf("expected default ReplayCache cap >= 262144 (CODE-P3-02), got %d", def.Cap())
	}
	if def.Window() != defaultReplayWindow {
		t.Fatalf("unexpected default window: %v", def.Window())
	}

	now := time.Unix(1_700_000_000, 0)
	rc := NewReplayCacheWithConfig(128, 5*time.Minute)
	rc.nowFn = func() time.Time { return now }
	rc.rotatedAt = now

	// Normal inserts within capacity + time rotation produce 0 early capacity rotations.
	for i := uint64(0); i < 100; i++ {
		if !rc.CheckAndAdd(makeNonce(i)) {
			t.Fatalf("insert %d failed", i)
		}
	}
	now = now.Add(5 * time.Minute)
	if !rc.CheckAndAdd(makeNonce(1000)) {
		t.Fatal("insert after time window failed")
	}
	if got := rc.CapacityRotations(); got != 0 {
		t.Fatalf("expected 0 capacity rotations on time rotation, got %d", got)
	}

	// Flooding beyond maxPerGen inside the active window increments CapacityRotations.
	for i := uint64(2000); i < 2400; i++ {
		if !rc.CheckAndAdd(makeNonce(i)) {
			t.Fatalf("flood insert %d failed", i)
		}
	}
	if got := rc.CapacityRotations(); got < 3 {
		t.Fatalf("expected >=3 early capacity rotations under flood, got %d", got)
	}
}
