package fep

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Shared test PSK constant retained for test compatibility.
	DefaultPSK = "proto-lab-2026-research-psk-v1"

	// AUD-04 + CODE-P3-02 + CR-08: Bounded O(1) 2-generation ReplayCache defaults.
	// 131,072 entries per generation (262,144 total across 2 gens, ~5-6 MiB worst-case RAM)
	// prevents premature capacity-triggered eviction of live nonces on busy gateways while
	// remaining strictly O(1) time and O(maxPerGen) memory.
	defaultReplayMaxPerGen = 131072
	defaultReplayWindow    = 5 * time.Minute

	// CR-08: Per-subject sliding-window rate cap defaults to stop a single compromised user/IP
	// from flooding the shared ReplayCache and forcing clock-skew rejections on honest peers.
	defaultPerScopeLimit  = 4096 // max unique nonces per scopeKey per 60s window
	defaultScopeWindow    = time.Minute
	maxTrackedScopeKeys   = 65536
)

// ReplayCache prevents active replay probes (CCS 2024 requirement) using an O(1)
// bounded 2-generation sliding cache. Memory is strictly capped at 2*maxPerGen
// entries with zero O(N) full-map scans under flood (AUD-04).
//
// CR-08 Hardening:
//   - Tracks curStartUnix / prevStartUnix across rotations and rejects msgUnix < prevStartUnix
//     via CheckAndAddTimestamped whenever an early capacity rotation evicted older entries,
//     closing the capacity-eviction replay window fail-closed.
//   - Provides CheckAndAddScoped with per-subject (user/IP) sliding-window insertion budgets
//     so a single compromised user cannot flush the shared cache and induce clock-skew DoS.
//
// CR-14 Cleanup:
//   - Removed dead insecure prototype handshake functions (DialFormal/AcceptFormal/DialNaive/AcceptNaive).
type ReplayCache struct {
	mu                sync.Mutex
	cur               map[[16]byte]struct{}
	prev              map[[16]byte]struct{}
	rotatedAt         time.Time
	curStartUnix      int64
	prevStartUnix     int64
	curMaxMsgUnix     int64
	prevMaxMsgUnix    int64
	evictedMaxMsgUnix int64
	earlyRotated      bool
	window            time.Duration
	maxPerGen         int
	nowFn             func() time.Time

	// Per-scope bounded 2-generation insertion rate limiter (CR-08 DoS mitigation).
	scopeLimit     int
	scopeWindow    time.Duration
	scopeCur       map[string]int
	scopePrev      map[string]int
	scopeRotatedAt time.Time

	capRotations atomic.Uint64
	staleRejects atomic.Uint64
	rateRejects  atomic.Uint64
}

func NewReplayCache() *ReplayCache {
	return NewReplayCacheWithConfig(defaultReplayMaxPerGen, defaultReplayWindow)
}

// NewReplayCacheWithConfig constructs a bounded 2-generation ReplayCache with custom
// per-generation capacity and sliding rotation window.
func NewReplayCacheWithConfig(maxPerGen int, window time.Duration) *ReplayCache {
	if maxPerGen <= 0 {
		maxPerGen = defaultReplayMaxPerGen
	}
	if window <= 0 {
		window = defaultReplayWindow
	}
	now := time.Now()
	return &ReplayCache{
		cur:            make(map[[16]byte]struct{}),
		prev:           nil,
		rotatedAt:      now,
		curStartUnix:   now.Unix(),
		window:         window,
		maxPerGen:      maxPerGen,
		nowFn:          time.Now,
		scopeLimit:     defaultPerScopeLimit,
		scopeWindow:    defaultScopeWindow,
		scopeRotatedAt: now,
	}
}

// SetPerScopeLimit configures the maximum nonce insertions allowed per scope key within
// one scope window (default 4096/min) when callers use CheckAndAddScoped (CR-08).
func (rc *ReplayCache) SetPerScopeLimit(maxPerWindow int, window time.Duration) {
	rc.mu.Lock()
	if maxPerWindow > 0 {
		rc.scopeLimit = maxPerWindow
	}
	if window > 0 {
		rc.scopeWindow = window
	}
	rc.mu.Unlock()
}

func (rc *ReplayCache) now() time.Time {
	if rc.nowFn != nil {
		return rc.nowFn()
	}
	return time.Now()
}

func (rc *ReplayCache) initLocked(now time.Time) {
	if rc.maxPerGen <= 0 {
		rc.maxPerGen = defaultReplayMaxPerGen
	}
	if rc.window <= 0 {
		rc.window = defaultReplayWindow
	}
	if rc.scopeLimit <= 0 {
		rc.scopeLimit = defaultPerScopeLimit
	}
	if rc.scopeWindow <= 0 {
		rc.scopeWindow = defaultScopeWindow
	}
	if rc.cur == nil {
		rc.cur = make(map[[16]byte]struct{})
		rc.rotatedAt = now
		rc.curStartUnix = now.Unix()
		rc.scopeRotatedAt = now
	}
}

func (rc *ReplayCache) maybeTimeRotateLocked(now time.Time) {
	elapsed := now.Sub(rc.rotatedAt)
	if elapsed >= 2*rc.window {
		if rc.prev != nil && rc.prevMaxMsgUnix > rc.evictedMaxMsgUnix {
			rc.evictedMaxMsgUnix = rc.prevMaxMsgUnix
		}
		if len(rc.cur) > 0 && rc.curMaxMsgUnix > rc.evictedMaxMsgUnix {
			rc.evictedMaxMsgUnix = rc.curMaxMsgUnix
		}
		rc.prev = nil
		rc.cur = make(map[[16]byte]struct{})
		rc.prevStartUnix = 0
		rc.prevMaxMsgUnix = 0
		rc.curStartUnix = now.Unix()
		rc.curMaxMsgUnix = 0
		rc.rotatedAt = now
		rc.earlyRotated = false
	} else if elapsed >= rc.window {
		if rc.prev != nil && rc.prevMaxMsgUnix > rc.evictedMaxMsgUnix {
			rc.evictedMaxMsgUnix = rc.prevMaxMsgUnix
		}
		rc.prev = rc.cur
		rc.prevMaxMsgUnix = rc.curMaxMsgUnix
		rc.cur = make(map[[16]byte]struct{})
		rc.prevStartUnix = rc.curStartUnix
		rc.curStartUnix = now.Unix()
		rc.curMaxMsgUnix = 0
		rc.rotatedAt = now
		rc.earlyRotated = false
	}
}

func (rc *ReplayCache) checkScopeBudgetLocked(scopeKey string, now time.Time) bool {
	if scopeKey == "" {
		return true
	}
	if rc.scopeCur == nil {
		rc.scopeCur = make(map[string]int)
		rc.scopeRotatedAt = now
	}
	if elapsed := now.Sub(rc.scopeRotatedAt); elapsed >= 2*rc.scopeWindow {
		rc.scopePrev = nil
		rc.scopeCur = make(map[string]int)
		rc.scopeRotatedAt = now
	} else if elapsed >= rc.scopeWindow {
		rc.scopePrev = rc.scopeCur
		rc.scopeCur = make(map[string]int)
		rc.scopeRotatedAt = now
	}
	if len(rc.scopeCur) >= maxTrackedScopeKeys {
		rc.scopePrev = rc.scopeCur
		rc.scopeCur = make(map[string]int)
		rc.scopeRotatedAt = now
	}
	// R2-CR-06: Enforce rolling 2-generation scope budget across BOTH scopeCur and scopePrev
	// so window boundaries and 65536-key rotations cannot instantly reset a subject's counter!
	curCnt := rc.scopeCur[scopeKey]
	prevCnt := 0
	if rc.scopePrev != nil {
		prevCnt = rc.scopePrev[scopeKey]
	}
	if curCnt+prevCnt >= rc.scopeLimit {
		rc.rateRejects.Add(1)
		return false
	}
	rc.scopeCur[scopeKey] = curCnt + 1
	return true
}

func (rc *ReplayCache) isStaleTimestampLocked(msgUnix int64) bool {
	if msgUnix <= 0 {
		return true
	}
	if rc.earlyRotated && rc.prevStartUnix > 0 && msgUnix <= rc.prevStartUnix {
		return true
	}
	if rc.evictedMaxMsgUnix > 0 && msgUnix <= rc.evictedMaxMsgUnix {
		return true
	}
	return false
}

func (rc *ReplayCache) checkAndAddLocked(nonce [16]byte, msgUnix int64, hasTimestamp bool, scopeKey string) bool {
	now := rc.now()
	rc.initLocked(now)
	rc.maybeTimeRotateLocked(now)

	// CR-08 + R2-CR-06: When a timestamp is supplied, reject invalid timestamps (<= 0) and fail
	// closed whenever msgUnix <= prevStartUnix after early capacity eviction OR msgUnix <= evictedMaxMsgUnix
	// (closing zero-skew same-second, backward NTP step, and future-skewed eviction replay bypasses!).
	if hasTimestamp && rc.isStaleTimestampLocked(msgUnix) {
		rc.staleRejects.Add(1)
		return false
	}

	if _, exists := rc.cur[nonce]; exists {
		return false // replay in current generation!
	}
	if _, exists := rc.prev[nonce]; exists {
		return false // replay in previous generation!
	}

	if scopeKey != "" && !rc.checkScopeBudgetLocked(scopeKey, now) {
		return false
	}

	// Capacity-based O(1) generation rotation: strictly caps total entries <= 2*maxPerGen
	// without any O(N) full-map scan even under continuous flood. Track premature rotations
	// inside the active time window and advance prevStartUnix / evictedMaxMsgUnix so evicted
	// timestamps (including same-second & future-skewed entries) can NEVER replay!
	if len(rc.cur) >= rc.maxPerGen {
		isEarly := now.Sub(rc.rotatedAt) < rc.window
		if isEarly {
			rc.capRotations.Add(1)
		}
		if len(rc.prev) > 0 {
			if rc.prevMaxMsgUnix > rc.evictedMaxMsgUnix {
				rc.evictedMaxMsgUnix = rc.prevMaxMsgUnix
			}
			if isEarly {
				rc.earlyRotated = true
			}
		}
		rc.prev = rc.cur
		rc.prevMaxMsgUnix = rc.curMaxMsgUnix
		rc.cur = make(map[[16]byte]struct{})
		rc.curMaxMsgUnix = 0
		rc.prevStartUnix = rc.curStartUnix
		rc.curStartUnix = now.Unix()
		rc.rotatedAt = now
		// Re-check timestamp against newly advanced prevStartUnix / evictedMaxMsgUnix before accepting!
		if hasTimestamp && rc.isStaleTimestampLocked(msgUnix) {
			rc.staleRejects.Add(1)
			return false
		}
	}

	rc.cur[nonce] = struct{}{}
	if hasTimestamp && msgUnix > rc.curMaxMsgUnix {
		rc.curMaxMsgUnix = msgUnix
	}
	return true
}

// CheckAndAdd returns true and records nonce if it has not been seen in the active
// 2-generation window, or false if nonce is a replay. Strictly O(1) time and O(maxPerGen) RAM.
func (rc *ReplayCache) CheckAndAdd(nonce [16]byte) bool {
	if rc == nil {
		return true
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.checkAndAddLocked(nonce, 0, false, "")
}

// CheckAndAddTimestamped records nonce if unseen AND rejects fail-closed whenever an early
// capacity rotation evicted nonces older than prevStartUnix and msgUnix < prevStartUnix (CR-08).
func (rc *ReplayCache) CheckAndAddTimestamped(nonce [16]byte, msgUnix int64) bool {
	if rc == nil {
		return true
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.checkAndAddLocked(nonce, msgUnix, true, "")
}

// CheckAndAddWithTimestamp is an alias for CheckAndAddTimestamped.
func (rc *ReplayCache) CheckAndAddWithTimestamp(nonce [16]byte, msgUnix int64) bool {
	return rc.CheckAndAddTimestamped(nonce, msgUnix)
}

// CheckAndAddScoped combines timestamped anti-replay with per-subject (userID or IP) insertion
// rate limiting so a single noisy/compromised subject cannot flush the shared cache (CR-08 + R2-CR-06).
// Always enforces timestamp validation (rejects msgUnix <= 0 fail-closed).
func (rc *ReplayCache) CheckAndAddScoped(scopeKey string, nonce [16]byte, msgUnix int64) bool {
	if rc == nil {
		return true
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.checkAndAddLocked(nonce, msgUnix, true, scopeKey)
}

// PrevStartUnix returns the Unix timestamp when the previous generation began accepting entries
// (0 if no rotation has occurred since creation or full 2*window expiry).
func (rc *ReplayCache) PrevStartUnix() int64 {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.prevStartUnix
}

// StaleRejects returns how many timestamped requests were rejected fail-closed due to
// msgUnix < prevStartUnix after early capacity rotation (CR-08 observability).
func (rc *ReplayCache) StaleRejects() uint64 {
	return rc.staleRejects.Load()
}

// RateRejects returns how many scoped requests were rejected by per-subject rate limits (CR-08).
func (rc *ReplayCache) RateRejects() uint64 {
	return rc.rateRejects.Load()
}

// Len returns the current number of tracked nonces across both active generations.
func (rc *ReplayCache) Len() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.cur) + len(rc.prev)
}

// Cap returns the strict maximum number of entries across both generations (2 * maxPerGen).
func (rc *ReplayCache) Cap() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.maxPerGen <= 0 {
		return 2 * defaultReplayMaxPerGen
	}
	return 2 * rc.maxPerGen
}

// CapacityRotations returns how many times the cache had to rotate early due to hitting
// maxPerGen before the configured time window elapsed (CODE-P3-02 observability).
func (rc *ReplayCache) CapacityRotations() uint64 {
	return rc.capRotations.Load()
}

// Window returns the configured per-generation replay protection duration.
func (rc *ReplayCache) Window() time.Duration {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.window <= 0 {
		return defaultReplayWindow
	}
	return rc.window
}
