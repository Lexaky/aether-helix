package conflux

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

// =============================================================================
// Stage 1 (v7.1): Anti-Siberian XMUX Pacing & StallBreaker Types
//
// Prevents "Siberian" TSPU IP/rate bans and survives the 16 KB TSPU curtain:
//   - Staggered leg ramp-up (1.5-6 s) scaling legs 2..4 ONLY under throughput demand
//   - maxHandshakesPerMin sliding-window limiter + exponential dial failure backoff
//   - Jittered RotateInterval (90-240 s) + cMaxReuseTimes stream reuse cap
//   - StallEvent / OnStall callback for immediate escalation to desync / SNI switch
// =============================================================================

// StallEvent describes a silent stall detected by per-leg StallBreaker (16 KB TSPU curtain).
type StallEvent struct {
	LegID           uint64
	Carrier         string
	TxBytes         int64
	AckedBytes      int64
	RxBytes         int64
	InflightFrames  int
	StallDuration   time.Duration
	CurtainDetected bool // true when stall occurred in the early TSPU curtain zone (low wire-confirmed ACK/RX)
	TotalStalls     int64
}

// XMUXConfig controls Anti-Siberian multipath pacing and handshake rate limiting.
type XMUXConfig struct {
	Enabled             bool          // Enables staggered ramp-up, handshake rate limit, jittered rotation, and cMaxReuseTimes
	MinRampDelay        time.Duration // Min stagger before scaling legs 2..4 (default 1500ms)
	MaxRampDelay        time.Duration // Max stagger before scaling legs 2..4 (default 6000ms)
	MaxHandshakesPerMin int           // Sliding-window cap on dials/handshakes per minute (default 20)
	MinRotateInterval   time.Duration // Min jittered RotateInterval (default 90s)
	MaxRotateInterval   time.Duration // Max jittered RotateInterval (default 240s)
	MaxReuseTimes       int           // cMaxReuseTimes: max streams multiplexed on one leg before rotation (default 64)
	BackoffBase         time.Duration // Exponential backoff base on dial failure (default 500ms)
	BackoffMax          time.Duration // Exponential backoff ceiling on dial failure (default 30s)
}

// DefaultXMUXConfig returns production Anti-Siberian XMUX pacing parameters.
func DefaultXMUXConfig() XMUXConfig {
	return XMUXConfig{
		Enabled:             true,
		MinRampDelay:        1500 * time.Millisecond,
		MaxRampDelay:        6000 * time.Millisecond,
		MaxHandshakesPerMin: 20,
		MinRotateInterval:   90 * time.Second,
		MaxRotateInterval:   240 * time.Second,
		MaxReuseTimes:       256,
		BackoffBase:         500 * time.Millisecond,
		BackoffMax:          30 * time.Second,
	}
}

func (c XMUXConfig) withDefaults() XMUXConfig {
	if !c.Enabled {
		return c
	}
	if c.MinRampDelay <= 0 {
		c.MinRampDelay = 1500 * time.Millisecond
	}
	if c.MaxRampDelay < c.MinRampDelay {
		c.MaxRampDelay = max(6000*time.Millisecond, c.MinRampDelay)
	}
	if c.MaxHandshakesPerMin <= 0 {
		c.MaxHandshakesPerMin = 20
	}
	if c.MinRotateInterval <= 0 {
		c.MinRotateInterval = 90 * time.Second
	}
	if c.MaxRotateInterval < c.MinRotateInterval {
		c.MaxRotateInterval = max(240*time.Second, c.MinRotateInterval)
	}
	if c.MaxReuseTimes < 0 {
		c.MaxReuseTimes = 0
	} else if c.MaxReuseTimes == 0 {
		c.MaxReuseTimes = 256
	}
	if c.BackoffBase <= 0 {
		c.BackoffBase = 500 * time.Millisecond
	}
	if c.BackoffMax < c.BackoffBase {
		c.BackoffMax = max(30*time.Second, c.BackoffBase)
	}
	return c
}

func randDurationRange(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(maxD - minD)
	if span == 0 {
		return minD
	}
	off := binary.BigEndian.Uint64(b[:]) % (span + 1)
	return minD + time.Duration(off)
}

type xmuxPacer struct {
	mu            sync.Mutex
	cfg           XMUXConfig
	handshakes    []time.Time // sliding 60s window of handshake timestamps
	failStreak    int
	curtainWindow []time.Time // v8.2.5: sliding 45s window of early curtain/RST deaths
	curtainStreak int
	curtainUntil  time.Time
}

func newXMUXPacer(cfg XMUXConfig) *xmuxPacer {
	cfg = cfg.withDefaults()
	capHint := cfg.MaxHandshakesPerMin
	if capHint <= 0 || capHint > 128 {
		capHint = 32
	}
	return &xmuxPacer{
		cfg:        cfg,
		handshakes: make([]time.Time, 0, capHint),
	}
}

// AllowHandshake enforces MaxHandshakesPerMin over a 60-second sliding window.
// Returns (true, 0) if the dial may proceed now, or (false, waitDuration) if rate-limited.
func (p *xmuxPacer) AllowHandshake(now time.Time) (bool, time.Duration) {
	if !p.cfg.Enabled || p.cfg.MaxHandshakesPerMin <= 0 {
		return true, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	cutoff := now.Add(-time.Minute)
	keep := 0
	for _, ts := range p.handshakes {
		if ts.After(cutoff) {
			p.handshakes[keep] = ts
			keep++
		}
	}
	p.handshakes = p.handshakes[:keep]

	if len(p.handshakes) < p.cfg.MaxHandshakesPerMin {
		p.handshakes = append(p.handshakes, now)
		return true, 0
	}
	wait := p.handshakes[0].Add(time.Minute).Sub(now)
	if wait < 50*time.Millisecond {
		wait = 50 * time.Millisecond
	}
	return false, wait
}

// NextRampDelay returns a randomized stagger delay in [MinRampDelay..MaxRampDelay] (1.5-6 s).
func (p *xmuxPacer) NextRampDelay() time.Duration {
	if !p.cfg.Enabled {
		return 0
	}
	return randDurationRange(p.cfg.MinRampDelay, p.cfg.MaxRampDelay)
}

// NextRotateInterval returns a randomized rotation interval in [MinRotateInterval..MaxRotateInterval] (90-240 s)
// when XMUX is enabled, or fallback with +0..33% jitter when XMUX is disabled.
func (p *xmuxPacer) NextRotateInterval(fallback time.Duration) time.Duration {
	if p.cfg.Enabled {
		return randDurationRange(p.cfg.MinRotateInterval, p.cfg.MaxRotateInterval)
	}
	if fallback <= 0 {
		return 0
	}
	return randDurationRange(fallback, fallback+fallback/3)
}

// OnDialSuccess resets consecutive failure backoff.
func (p *xmuxPacer) OnDialSuccess() {
	p.mu.Lock()
	p.failStreak = 0
	p.mu.Unlock()
}

// OnDialFailure records a dial failure and returns an exponentially backed-off wait duration.
func (p *xmuxPacer) OnDialFailure() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	base := p.cfg.BackoffBase
	ceiling := p.cfg.BackoffMax
	if !p.cfg.Enabled {
		base = 150 * time.Millisecond
		ceiling = 3 * time.Second
	}
	shift := p.failStreak
	if shift > 10 {
		shift = 10
	}
	p.failStreak++
	d := base << shift
	if d <= 0 || d > ceiling {
		d = ceiling
	}
	// Apply ±20% jitter so retries never synchronize into detectable periodic spikes.
	lo := d * 8 / 10
	hi := d * 12 / 10
	if hi > ceiling {
		hi = ceiling
	}
	if lo > hi {
		lo = hi
	}
	return randDurationRange(lo, hi)
}

const (
	curtainBurstWindow   = 45 * time.Second
	curtainBackoffMinHit = 3
	curtainBackoffBase   = 5 * time.Second
	curtainBackoffMax    = 30 * time.Second
)

// OnCurtainStall records an early post-handshake curtain/RST leg death (low wire-confirmed ACK/RX).
// The first 2 events within 45s return 0 delay so normal SNI/tlsrec evasion recovers in <3s.
// From the 3rd consecutive event within 45s (IP-level curtain / mobile whitelist storm), it applies
// jittered exponential backoff (5s -> 10s -> 20s -> 30s) to prevent reconnect/goroutine storms (v8.2.5).
func (p *xmuxPacer) OnCurtainStall(now time.Time) (int, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cutoff := now.Add(-curtainBurstWindow)
	keep := 0
	for _, ts := range p.curtainWindow {
		if ts.After(cutoff) {
			p.curtainWindow[keep] = ts
			keep++
		}
	}
	p.curtainWindow = append(p.curtainWindow[:keep], now)
	if len(p.curtainWindow) < curtainBackoffMinHit {
		p.curtainStreak = len(p.curtainWindow)
		return p.curtainStreak, 0
	}
	p.curtainStreak++
	if p.curtainStreak < curtainBackoffMinHit {
		p.curtainStreak = curtainBackoffMinHit
	}
	shift := p.curtainStreak - curtainBackoffMinHit
	if shift > 4 {
		shift = 4
	}
	d := curtainBackoffBase << shift
	if d > curtainBackoffMax {
		d = curtainBackoffMax
	}
	lo := d * 8 / 10
	hi := d * 12 / 10
	if hi > curtainBackoffMax {
		hi = curtainBackoffMax
	}
	if lo > hi {
		lo = hi
	}
	wait := randDurationRange(lo, hi)
	until := now.Add(wait)
	if until.After(p.curtainUntil) {
		p.curtainUntil = until
	}
	return p.curtainStreak, wait
}

// CurtainWait returns the remaining IP-curtain backoff duration at now (0 if none active).
func (p *xmuxPacer) CurtainWait(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.curtainUntil.IsZero() || !now.Before(p.curtainUntil) {
		return 0
	}
	return p.curtainUntil.Sub(now)
}

// OnTrafficHealthy clears IP-curtain backoff once a leg confirms genuine bidirectional traffic.
func (p *xmuxPacer) OnTrafficHealthy() {
	p.mu.Lock()
	p.curtainStreak = 0
	p.curtainWindow = p.curtainWindow[:0]
	p.curtainUntil = time.Time{}
	p.mu.Unlock()
}

// ResetCurtainBackoff immediately cancels any IP-curtain sleep (e.g. on LTE <-> Wi-Fi handover).
func (p *xmuxPacer) ResetCurtainBackoff() {
	p.OnTrafficHealthy()
}
