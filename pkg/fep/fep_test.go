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

func TestCR08ReplayCacheTimestampedEvictionGuardAndPerScopeRateLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rc := NewReplayCacheWithConfig(32, 5*time.Minute)
	rc.nowFn = func() time.Time { return now }
	rc.rotatedAt = now
	rc.curStartUnix = now.Unix()

	// Honest user inserts nonce nA at T=0
	nA := makeNonce(1)
	if !rc.CheckAndAddTimestamped(nA, now.Unix()) {
		t.Fatal("initial honest insert failed")
	}

	// Advance 10 seconds and flood 64 nonces to trigger 2 early capacity rotations (evicting nA!)
	now = now.Add(10 * time.Second)
	for i := uint64(10); i < 74; i++ {
		if !rc.CheckAndAddTimestamped(makeNonce(i), now.Unix()) {
			t.Fatalf("flood insert %d failed", i)
		}
	}
	if rc.CapacityRotations() < 2 {
		t.Fatalf("expected >=2 early capacity rotations, got %d", rc.CapacityRotations())
	}
	if rc.PrevStartUnix() < now.Unix() {
		t.Fatalf("expected PrevStartUnix >= %d, got %d", now.Unix(), rc.PrevStartUnix())
	}

	// Replay attempt of honest nA with its original timestamp T=0 MUST FAIL CLOSED because T=0 < PrevStartUnix!
	if rc.CheckAndAddTimestamped(nA, now.Add(-10*time.Second).Unix()) {
		t.Fatal("CR-08 FAILURE: evicted nonce replayed after early capacity rotation!")
	}
	if rc.StaleRejects() == 0 {
		t.Fatal("expected StaleRejects > 0")
	}

	// Fresh timestamp >= PrevStartUnix with unseen nonce still succeeds!
	if !rc.CheckAndAddTimestamped(makeNonce(9999), now.Unix()) {
		t.Fatal("fresh unseen nonce at current timestamp unexpectedly rejected")
	}

	// Per-scope rate limit prevents one noisy user from saturating the shared cache
	rc2 := NewReplayCacheWithConfig(128, 5*time.Minute)
	rc2.nowFn = func() time.Time { return now }
	rc2.SetPerScopeLimit(10, time.Minute)
	for i := uint64(1); i <= 10; i++ {
		if !rc2.CheckAndAddScoped("attacker-user-b", makeNonce(i), now.Unix()) {
			t.Fatalf("within-budget insert %d rejected", i)
		}
	}
	if rc2.CheckAndAddScoped("attacker-user-b", makeNonce(11), now.Unix()) {
		t.Fatal("CR-08 FAILURE: attacker exceeded per-scope rate limit")
	}
	if rc2.RateRejects() != 1 {
		t.Fatalf("expected RateRejects=1, got %d", rc2.RateRejects())
	}
	// Honest user A still succeeds cleanly!
	if !rc2.CheckAndAddScoped("honest-user-a", makeNonce(100), now.Unix()) {
		t.Fatal("honest user A blocked by attacker B's rate limit")
	}
}
