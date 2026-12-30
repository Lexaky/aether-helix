package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// DialPolicy — Single-Mutex Dial State Machine & Local Salted Per-Network Memory
// (IMPROVEMENT_PLAN §2.4, §2.5, §2.6)
//
// Consolidates Reality SNI rotation, failure cooldowns, fragmentation suppression,
// OuterPQ fallback, attempt-ID strike deduplication, and local salted per-network
// working-profile memory behind one mutex with an injectable clock so all transitions
// can be tested deterministically without sleeping.
// =============================================================================

const (
	defaultNetworkProfileTTL  = 24 * time.Hour
	maxNetworkProfileTTL      = 7 * 24 * time.Hour // CO-13: cap loaded profile ExpiresAt <= now+7d
	maxNetworkStoreReadBytes  = 1 << 20            // CO-13: bound AttachStore read to 1 MiB
	defaultMaxNetworkProfiles = 32

	// silentDropStrikes is how many independent plain ClientHello timeouts are blamed on the SNI
	// before tcp_oob is probed. On Yota LTE plain hellos to our server failed 31/31 across all
	// SNIs, so every further strike only adds a 4 s timeout to the first connect
	// (docs/research/experiments/LTE-2026-12-26.md).
	silentDropStrikes = 2
	// oobRetryAfter bounds how long one failed tcp_oob probe keeps tcp_oob disabled.
	oobRetryAfter = 3 * time.Minute
	// oobFreezeWindow is the period in which two frozen tcp_oob flows revert to plain hellos.
	oobFreezeWindow = 45 * time.Second
)

// DialEventKind identifies a dial/stall/network transition fed into DialPolicy.Observe.
type DialEventKind string

const (
	DialEventDialSuccess     DialEventKind = "dial_success"
	DialEventDialTimeout     DialEventKind = "dial_timeout"
	DialEventClientHelloRST  DialEventKind = "client_hello_rst"
	DialEventEarlyCurtain    DialEventKind = "early_curtain"
	DialEventCongestionStall DialEventKind = "congestion_stall"
	DialEventNetworkChanged  DialEventKind = "network_changed"
)

// DialEvent describes a single observation for DialPolicy.Observe.
type DialEvent struct {
	Kind            DialEventKind
	AttemptID       uint64
	Phase           reality.DialPhase
	SNI             string
	DesyncMode      string
	BaseDesyncMode  string
	OuterPQ         bool // true if OuterPQ was enabled on this dial (i.e. !DisableOuterPQ)
	ConfigOuterPQ   bool // cfg.OuterPQ configured baseline
	Carrier         string
	Candidates      []string
	NetworkIdentity string // Raw local interface/gateway/SSID identity; hashed locally with salt, never exported
	AckedBytes      int64
	RxBytes         int64
	Curtain         bool
	RotationOnly    bool // true for rotation-only helpers (no streak / desync escalation)
}

// DialDecision summarizes the state transition chosen by DialPolicy.Observe.
type DialDecision struct {
	Changed           bool
	IgnoreForSNI      bool
	NextSNI           string
	NextDesyncMode    string
	NextDesyncLevel   int32
	ForceClassicPQ    bool
	FragSuppressed    bool
	RotatedSNI        bool
	RevertedFrag      bool
	EscalatedDesync   bool
	TriggeredPQFall   bool
	ThrottledBurn     bool
	BurstCount        int
	RestoredNetwork   bool
	SameNetworkFlap   bool
	Reason            string
}

// NetworkProfile remembers the last known working dial combination for one local network (§2.5).
// Keyed strictly by a local salted BLAKE3 hash; NEVER serialized into URIs or diagnostic exports.
type NetworkProfile struct {
	WorkingSNI            string
	DesyncMode            string
	OuterPQ               bool
	Carrier               string
	SuppressFragmentation bool
	ForceClassicOuterPQ   bool
	UpdatedAt             time.Time
	ExpiresAt             time.Time
}

// DialPolicy owns all adaptive Reality dial/desync/SNI/OuterPQ state under a single mutex
// with an injectable clock (`now`).
type DialPolicy struct {
	mu  sync.Mutex
	now func() time.Time

	netSalt        [32]byte
	storePath      string
	storeRecoveries int64
	currentNetKey  string
	lastErrPhase   string
	netProfiles    map[string]NetworkProfile
	preferredSNI   string // Restored working SNI for current network (if present in candidates)
	preferredMode  string

	desyncLevel             int32
	baseDesyncLevel         int32
	activeSNIIdx            int32
	sniCooldown             map[string]time.Time
	forceClassicOuterPQ     bool
	pqTimeoutStreak         int32
	desyncTimeoutStreak     int32
	plainTimeoutStreak      int32
	lastPQStrikeAttempt     uint64
	lastDesyncStrikeAttempt uint64
	lastPlainStrikeAttempt  uint64
	fragSuppressedOnNet     bool
	fragSuppressedUntil     time.Time // Back-compat / fallback expiry when no named network is bound
	oobFailedUntil          time.Time // tcp_oob is not probed again before this moment
	oobFreezesFlows         bool      // tcp_oob handshakes pass here, but the flows freeze afterwards
	firstOOBFreeze          time.Time
	oobProvenOnNet          bool
	plainProvenOnNet        bool // a ClientHello without desync has completed a handshake on this network
	silentDropEscalated     bool
	lastDesyncEscalate      time.Time
	lastStallSNIRotate      time.Time
	curtainBurstStart       time.Time
	curtainBurstCount       int
	lastIPCurtainRotate     time.Time
	stallEscalations        int64
	nextAttemptID           uint64
}

// NewDialPolicy constructs a DialPolicy with an injectable clock (defaults to time.Now).
func NewDialPolicy(nowFn func() time.Time) *DialPolicy {
	if nowFn == nil {
		nowFn = time.Now
	}
	p := &DialPolicy{
		now:         nowFn,
		netProfiles: make(map[string]NetworkProfile, 8),
		sniCooldown: make(map[string]time.Time, 8),
	}
	_, _ = rand.Read(p.netSalt[:])
	return p
}

// persistedNetworkStore is the local 0600 JSON format stored on disk (§C2).
// NEVER serialized into aether:// URIs or diag.Bundle exports.
type persistedNetworkStore struct {
	Version  int                       `json:"version"`
	SaltHex  string                    `json:"salt_hex"`
	Profiles map[string]NetworkProfile `json:"profiles"`
}

// AttachStore attaches a local 0600 file backing DialPolicy's salted network salt and
// learned per-network profiles across restarts (§C2).
// Missing files start cleanly; corrupt/truncated files fail open to a fresh empty state
// without blocking startup.
func (p *DialPolicy) AttachStore(path string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.storePath = strings.TrimSpace(path)
	if p.storePath == "" {
		return nil
	}
	// CO-13: Reject symlinks/non-regular files and bound store read to 1 MiB.
	fi, lerr := os.Lstat(p.storePath)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return nil
		}
		p.storeRecoveries++
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		p.storeRecoveries++
		p.storePath = ""
		return nil
	}
	f, err := os.Open(p.storePath)
	if err != nil {
		p.storeRecoveries++
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxNetworkStoreReadBytes+1))
	_ = f.Close()
	if err != nil || len(raw) > maxNetworkStoreReadBytes {
		p.storeRecoveries++
		_, _ = rand.Read(p.netSalt[:])
		p.netProfiles = make(map[string]NetworkProfile, 8)
		return nil
	}
	var st persistedNetworkStore
	if err := json.Unmarshal(raw, &st); err != nil || st.Version != 1 {
		// Corrupt JSON: reset cleanly to empty state with fresh salt (§C2.4).
		p.storeRecoveries++
		_, _ = rand.Read(p.netSalt[:])
		p.netProfiles = make(map[string]NetworkProfile, 8)
		return nil
	}
	saltBytes, err := hex.DecodeString(strings.TrimSpace(st.SaltHex))
	if err != nil || len(saltBytes) != 32 {
		p.storeRecoveries++
		_, _ = rand.Read(p.netSalt[:])
		p.netProfiles = make(map[string]NetworkProfile, 8)
		return nil
	}
	copy(p.netSalt[:], saltBytes)
	now := p.now()
	maxExpires := now.Add(maxNetworkProfileTTL)
	loaded := make(map[string]NetworkProfile, len(st.Profiles))
	for k, prof := range st.Profiles {
		if k == "" || now.After(prof.ExpiresAt) {
			continue
		}
		if prof.ExpiresAt.After(maxExpires) {
			prof.ExpiresAt = maxExpires
		}
		loaded[k] = prof
	}
	// Enforce hard cap of defaultMaxNetworkProfiles (32) keeping most recently updated entries.
	if len(loaded) > defaultMaxNetworkProfiles {
		type kv struct {
			k string
			t time.Time
		}
		arr := make([]kv, 0, len(loaded))
		for k, v := range loaded {
			arr = append(arr, kv{k: k, t: v.UpdatedAt})
		}
		sort.Slice(arr, func(i, j int) bool { return arr[i].t.After(arr[j].t) })
		trimmed := make(map[string]NetworkProfile, defaultMaxNetworkProfiles)
		for i := 0; i < defaultMaxNetworkProfiles; i++ {
			trimmed[arr[i].k] = loaded[arr[i].k]
		}
		loaded = trimmed
	}
	p.netProfiles = loaded
	if p.currentNetKey != "" {
		p.restoreProfileLocked(p.currentNetKey, now)
	}
	return nil
}

func (p *DialPolicy) persistLocked() {
	if p.storePath == "" {
		return
	}
	now := p.now()
	live := make(map[string]NetworkProfile, len(p.netProfiles))
	for k, v := range p.netProfiles {
		if !now.After(v.ExpiresAt) {
			live[k] = v
		}
	}
	st := persistedNetworkStore{
		Version:  1,
		SaltHex:  hex.EncodeToString(p.netSalt[:]),
		Profiles: live,
	}
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	if fi, lerr := os.Lstat(p.storePath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
	}
	dir := filepath.Dir(p.storePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
	}
	tmp, err := os.CreateTemp(dir, ".aether-netprof-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if fi, lerr := os.Lstat(p.storePath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = os.Remove(tmpName)
			return
		}
	}
	if err := os.Rename(tmpName, p.storePath); err != nil {
		_ = os.Remove(tmpName)
	}
}

// CurrentNetKey returns the current local salted BLAKE3 network key (empty if unbound).
func (p *DialPolicy) CurrentNetKey() string {
	p.mu.Lock()
	k := p.currentNetKey
	p.mu.Unlock()
	return k
}

// LastErrPhase returns the most recent dial error phase observed by DialPolicy.
func (p *DialPolicy) LastErrPhase() string {
	p.mu.Lock()
	ph := p.lastErrPhase
	p.mu.Unlock()
	return ph
}

// StoreRecoveries returns how many times a corrupt/unreadable profile store was safely reset.
func (p *DialPolicy) StoreRecoveries() int64 {
	p.mu.Lock()
	v := p.storeRecoveries
	p.mu.Unlock()
	return v
}

// AllowedArms returns the policy-filtered user-allowed dial arms for the current network state
// together with the currently remembered working arm (if active and not in cooldown).
func (p *DialPolicy) AllowedArms(candidates []string, cfg Config, carrier string) ([]DialArm, *DialArm) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	mode := p.desyncModeLocked(cfg.DesyncMode)
	pq := cfg.OuterPQ && !p.forceClassicOuterPQ
	if len(candidates) == 0 && cfg.SNI != "" {
		candidates = []string{cfg.SNI}
	}
	allowed := make([]DialArm, 0, len(candidates))
	for _, sni := range candidates {
		if !now.Before(p.sniCooldown[strings.ToLower(sni)]) {
			allowed = append(allowed, DialArm{
				SNI:        sni,
				Carrier:    carrier,
				DesyncMode: mode,
				OuterPQ:    pq,
			})
		}
	}
	if len(allowed) == 0 && len(candidates) > 0 {
		allowed = append(allowed, DialArm{
			SNI:        candidates[0],
			Carrier:    carrier,
			DesyncMode: mode,
			OuterPQ:    pq,
		})
	}
	var working *DialArm
	if p.preferredSNI != "" && !now.Before(p.sniCooldown[strings.ToLower(p.preferredSNI)]) {
		for i := range allowed {
			if strings.EqualFold(allowed[i].SNI, p.preferredSNI) {
				armCopy := allowed[i]
				working = &armCopy
				break
			}
		}
	}
	return allowed, working
}

// NetworkKey returns the local salted BLAKE3-128 hex key for a raw local network identity.
// Never contains plaintext SSID/gateway/interface strings. Protected by p.mu (CO-13).
func (p *DialPolicy) NetworkKey(rawIdentity string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.networkKeyLocked(rawIdentity)
}

func (p *DialPolicy) networkKeyLocked(rawIdentity string) string {
	norm := strings.ToLower(strings.TrimSpace(rawIdentity))
	if norm == "" {
		return ""
	}
	h := blake3.New(32, p.netSalt[:])
	_, _ = h.Write([]byte("helix-local-net-profile-v828:"))
	_, _ = h.Write([]byte(norm))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// NextAttemptID allocates a monotonically increasing attempt ID for Happy Eyeballs leg deduplication (§2.3).
func (p *DialPolicy) NextAttemptID() uint64 {
	p.mu.Lock()
	p.nextAttemptID++
	id := p.nextAttemptID
	p.mu.Unlock()
	return id
}

// ResetForStart initializes transient dial state for a new engine Start while retaining
// local per-network working profiles learned earlier in this process.
func (p *DialPolicy) ResetForStart(baseDesyncMode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.baseDesyncLevel = initialDesyncLevel(baseDesyncMode)
	p.desyncLevel = p.baseDesyncLevel
	p.activeSNIIdx = 0
	p.sniCooldown = make(map[string]time.Time, 8)
	p.forceClassicOuterPQ = false
	p.pqTimeoutStreak = 0
	p.desyncTimeoutStreak = 0
	p.plainTimeoutStreak = 0
	p.lastPQStrikeAttempt = 0
	p.lastDesyncStrikeAttempt = 0
	p.lastPlainStrikeAttempt = 0
	p.fragSuppressedOnNet = false
	p.fragSuppressedUntil = time.Time{}
	p.oobFailedUntil = time.Time{}
	p.oobFreezesFlows = false
	p.firstOOBFreeze = time.Time{}
	p.oobProvenOnNet = false
	p.plainProvenOnNet = false
	p.silentDropEscalated = false
	p.lastDesyncEscalate = time.Time{}
	p.lastStallSNIRotate = time.Time{}
	p.curtainBurstStart = time.Time{}
	p.curtainBurstCount = 0
	p.lastIPCurtainRotate = time.Time{}
	p.preferredSNI = ""
	p.preferredMode = ""
	// If a current network is already known and has a live profile, restore it immediately.
	if p.currentNetKey != "" {
		p.restoreProfileLocked(p.currentNetKey, p.now())
	}
}

// ResetCurtainCounters clears only transient burst counters (used during same-network handover).
func (p *DialPolicy) ResetCurtainCounters() {
	p.mu.Lock()
	p.curtainBurstStart = time.Time{}
	p.curtainBurstCount = 0
	p.lastIPCurtainRotate = time.Time{}
	p.lastStallSNIRotate = time.Time{}
	p.mu.Unlock()
}

// CurrentDesyncMode returns the active Reality ClientHello desync preset.
func (p *DialPolicy) CurrentDesyncMode(cfgDesyncMode string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.desyncModeLocked(cfgDesyncMode)
}

func (p *DialPolicy) desyncModeLocked(cfgDesyncMode string) string {
	switch p.desyncLevel {
	case 0:
		return reality.DesyncNone
	case 1:
		return reality.DesyncTLSRecSoft
	case 2:
		return reality.DesyncTLSRec
	default:
		switch NormalizeDesyncMode(cfgDesyncMode) {
		case DesyncPresetTLSRecSoft:
			return reality.DesyncTLSRecSoft
		case DesyncPresetTLSRec:
			return reality.DesyncTLSRec
		default:
			return reality.DesyncTCPOOB
		}
	}
}

// DesyncLevel returns the current numeric desync level.
func (p *DialPolicy) DesyncLevel() int32 {
	p.mu.Lock()
	v := p.desyncLevel
	p.mu.Unlock()
	return v
}

// ForceClassicOuterPQ reports whether OuterPQ has fallen back to 1-segment classical X25519.
func (p *DialPolicy) ForceClassicOuterPQ() bool {
	p.mu.Lock()
	v := p.forceClassicOuterPQ
	p.mu.Unlock()
	return v
}

// IsFragSuppressed reports whether auto-fragmentation is currently suppressed on this network.
func (p *DialPolicy) IsFragSuppressed(baseDesyncMode string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.isFragSuppressedLocked(baseDesyncMode, p.now())
}

func (p *DialPolicy) isFragSuppressedLocked(baseDesyncMode string, now time.Time) bool {
	if initialDesyncLevel(baseDesyncMode) != 0 {
		return false
	}
	if p.fragSuppressedOnNet {
		// On a known network, suppression persists until the network changes or 24h profile expiry (§2.5).
		if p.fragSuppressedUntil.IsZero() || now.Before(p.fragSuppressedUntil) {
			return true
		}
		p.fragSuppressedOnNet = false
		return false
	}
	return !p.fragSuppressedUntil.IsZero() && now.Before(p.fragSuppressedUntil)
}

// CooledSNICount returns the number of SNIs currently in active failure cooldown.
func (p *DialPolicy) CooledSNICount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	n := 0
	for _, until := range p.sniCooldown {
		if now.Before(until) {
			n++
		}
	}
	return n
}

// StallEscalations returns the total escalation counter for status/telemetry display.
func (p *DialPolicy) StallEscalations() int64 {
	p.mu.Lock()
	v := p.stallEscalations
	p.mu.Unlock()
	return v
}

// CurrentSNI selects the active SNI from candidates, respecting per-network remembered
// working SNI, active rotation index, and active failure cooldowns.
func (p *DialPolicy) CurrentSNI(candidates []string, fallbackSNI string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentSNILocked(candidates, fallbackSNI, p.now())
}

func (p *DialPolicy) currentSNILocked(candidates []string, fallbackSNI string, now time.Time) string {
	if len(candidates) <= 1 {
		if len(candidates) == 1 {
			return candidates[0]
		}
		return fallbackSNI
	}
	// If we have a remembered working SNI for this network and haven't rotated off it yet, start from it (§2.5).
	if p.activeSNIIdx == 0 && p.preferredSNI != "" {
		if !now.Before(p.sniCooldown[strings.ToLower(p.preferredSNI)]) {
			for _, c := range candidates {
				if strings.EqualFold(c, p.preferredSNI) {
					return c
				}
			}
		}
	}
	if p.desyncLevel < 3 && p.activeSNIIdx == 0 {
		if !now.Before(p.sniCooldown[strings.ToLower(candidates[0])]) {
			return candidates[0]
		}
	}
	rawIdx := int(p.activeSNIIdx)
	if rawIdx < 0 {
		rawIdx = -rawIdx
	}
	start := rawIdx % len(candidates)
	if len(p.sniCooldown) > 0 {
		for off := 0; off < len(candidates); off++ {
			cand := candidates[(start+off)%len(candidates)]
			if !now.Before(p.sniCooldown[strings.ToLower(cand)]) {
				return cand
			}
		}
	}
	return candidates[start]
}

// RememberedProfile returns a copy of the cached local profile for rawIdentity, if active.
func (p *DialPolicy) RememberedProfile(rawIdentity string) (NetworkProfile, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := p.networkKeyLocked(rawIdentity)
	if k == "" {
		return NetworkProfile{}, false
	}
	prof, ok := p.netProfiles[k]
	if !ok || p.now().After(prof.ExpiresAt) {
		return NetworkProfile{}, false
	}
	return prof, true
}

func (p *DialPolicy) markSNICooldownLocked(sni string, now time.Time, d time.Duration) {
	key := strings.ToLower(strings.TrimSpace(sni))
	if key == "" {
		return
	}
	if p.sniCooldown == nil {
		p.sniCooldown = make(map[string]time.Time, 8)
	}
	p.sniCooldown[key] = now.Add(d)
}

func (p *DialPolicy) saveProfileLocked(now time.Time, workingSNI, desyncMode, carrier string, outerPQ bool) {
	if p.currentNetKey == "" {
		return
	}
	if len(p.netProfiles) >= defaultMaxNetworkProfiles {
		// Evict expired or oldest entry to keep bounded memory.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range p.netProfiles {
			if now.After(v.ExpiresAt) {
				delete(p.netProfiles, k)
				continue
			}
			if oldestKey == "" || v.UpdatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.UpdatedAt
			}
		}
		if len(p.netProfiles) >= defaultMaxNetworkProfiles && oldestKey != "" {
			delete(p.netProfiles, oldestKey)
		}
	}
	prev := p.netProfiles[p.currentNetKey]
	if workingSNI == "" {
		workingSNI = prev.WorkingSNI
	}
	if carrier == "" {
		carrier = prev.Carrier
	}
	p.netProfiles[p.currentNetKey] = NetworkProfile{
		WorkingSNI:            workingSNI,
		DesyncMode:            desyncMode,
		OuterPQ:               outerPQ,
		Carrier:               carrier,
		SuppressFragmentation: p.fragSuppressedOnNet,
		ForceClassicOuterPQ:   p.forceClassicOuterPQ,
		UpdatedAt:             now,
		ExpiresAt:             now.Add(defaultNetworkProfileTTL),
	}
	p.persistLocked()
}

func (p *DialPolicy) restoreProfileLocked(netKey string, now time.Time) bool {
	if netKey == "" {
		return false
	}
	prof, ok := p.netProfiles[netKey]
	if !ok || now.After(prof.ExpiresAt) {
		if ok {
			delete(p.netProfiles, netKey)
		}
		return false
	}
	p.preferredSNI = prof.WorkingSNI
	p.preferredMode = prof.DesyncMode
	p.plainProvenOnNet = prof.DesyncMode == reality.DesyncNone && prof.WorkingSNI != ""
	p.fragSuppressedOnNet = prof.SuppressFragmentation
	if prof.DesyncMode == reality.DesyncTCPOOB {
		p.desyncLevel = initialDesyncLevel(prof.DesyncMode)
		p.oobProvenOnNet = true
		p.silentDropEscalated = true
		if prof.SuppressFragmentation {
			p.fragSuppressedUntil = prof.ExpiresAt
		}
	} else if prof.SuppressFragmentation {
		p.fragSuppressedUntil = prof.ExpiresAt
		p.desyncLevel = 0
	} else {
		p.desyncLevel = initialDesyncLevel(prof.DesyncMode)
	}
	p.forceClassicOuterPQ = prof.ForceClassicOuterPQ
	return true
}

// HedgeWithOOB reports whether the second Happy Eyeballs leg should use tcp_oob because the plain
// first leg is still silent. It is limited to networks where no plain ClientHello has worked yet,
// so that a slow answer on a clean network does not put an urgent byte on the wire.
func (p *DialPolicy) HedgeWithOOB(baseDesyncMode string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return initialDesyncLevel(baseDesyncMode) == 0 && p.desyncLevel == 0 &&
		!p.plainProvenOnNet && !p.oobFreezesFlows && !p.now().Before(p.oobFailedUntil)
}

// ladderTopLocked is the highest level the RST/curtain ladder may reach: tcp_oob (3), or tlsrec (2)
// once tcp_oob has been seen to freeze flows on this network.
func (p *DialPolicy) ladderTopLocked() int32 {
	if p.oobFreezesFlows {
		return 2
	}
	return 3
}

// Observe processes one dial/stall/network event under a single lock and returns the resulting Decision.
func (p *DialPolicy) Observe(ev DialEvent) DialDecision {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()

	switch ev.Kind {
	case DialEventNetworkChanged:
		newKey := p.networkKeyLocked(ev.NetworkIdentity)
		// §2.4: Same-network route flap on Windows (identical salted network key) MUST NOT
		// wipe learned working state (WorkingSNI, fragmentation suppression, OuterPQ choice).
		if newKey != "" && newKey == p.currentNetKey {
			p.curtainBurstStart = time.Time{}
			p.curtainBurstCount = 0
			p.lastIPCurtainRotate = time.Time{}
			p.lastStallSNIRotate = time.Time{}
			return DialDecision{
				SameNetworkFlap: true,
				NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
				Reason:          "same_network_flap_preserved",
			}
		}
		// Persist current network's learned state before switching away.
		if p.currentNetKey != "" && (p.preferredSNI != "" || p.fragSuppressedOnNet || p.forceClassicOuterPQ || p.oobProvenOnNet) {
			p.saveProfileLocked(now, p.preferredSNI, p.desyncModeLocked(ev.BaseDesyncMode), ev.Carrier, !p.forceClassicOuterPQ)
		}
		// Full transient reset for the new network.
		p.baseDesyncLevel = initialDesyncLevel(ev.BaseDesyncMode)
		p.desyncLevel = p.baseDesyncLevel
		p.activeSNIIdx = 0
		p.sniCooldown = make(map[string]time.Time, 8)
		p.forceClassicOuterPQ = false
		p.pqTimeoutStreak = 0
		p.desyncTimeoutStreak = 0
		p.plainTimeoutStreak = 0
		p.lastPQStrikeAttempt = 0
		p.lastDesyncStrikeAttempt = 0
		p.lastPlainStrikeAttempt = 0
		p.fragSuppressedOnNet = false
		p.fragSuppressedUntil = time.Time{}
		p.oobFailedUntil = time.Time{}
		p.oobFreezesFlows = false
		p.firstOOBFreeze = time.Time{}
		p.oobProvenOnNet = false
		p.plainProvenOnNet = false
		p.silentDropEscalated = false
		p.lastDesyncEscalate = time.Time{}
		p.lastStallSNIRotate = time.Time{}
		p.curtainBurstStart = time.Time{}
		p.curtainBurstCount = 0
		p.lastIPCurtainRotate = time.Time{}
		p.preferredSNI = ""
		p.preferredMode = ""
		p.currentNetKey = newKey

		restored := p.restoreProfileLocked(newKey, now)
		return DialDecision{
			Changed:         true,
			RestoredNetwork: restored,
			NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
			NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
			NextDesyncLevel: p.desyncLevel,
			ForceClassicPQ:  p.forceClassicOuterPQ,
			FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
			Reason:          map[bool]string{true: "network_profile_restored", false: "network_changed_reset"}[restored],
		}

	case DialEventDialSuccess:
		p.lastErrPhase = ""
		p.pqTimeoutStreak = 0
		p.desyncTimeoutStreak = 0
		p.plainTimeoutStreak = 0
		p.lastPQStrikeAttempt = 0
		p.lastDesyncStrikeAttempt = 0
		p.lastPlainStrikeAttempt = 0
		if ev.SNI != "" {
			p.preferredSNI = ev.SNI
		}
		base := initialDesyncLevel(ev.BaseDesyncMode)
		if ev.DesyncMode == reality.DesyncTCPOOB {
			p.oobProvenOnNet = true
			p.oobFailedUntil = time.Time{}
			if base == 0 && p.desyncLevel == 0 && !p.plainProvenOnNet && !p.oobFreezesFlows {
				// A hedged tcp_oob leg (HedgeWithOOB) answered while the plain leg was still silent.
				p.desyncLevel = 3
				p.silentDropEscalated = true
				p.lastDesyncEscalate = now
			}
		} else if ev.DesyncMode == reality.DesyncNone {
			p.plainProvenOnNet = true
			if p.silentDropEscalated && !p.oobProvenOnNet {
				// A plain leg won the race before tcp_oob was ever needed: only some SNIs are dropped.
				p.desyncLevel = base
				p.silentDropEscalated = false
			}
		}
		decayed := false
		if p.desyncLevel > base && !p.silentDropEscalated && !p.lastDesyncEscalate.IsZero() && now.Sub(p.lastDesyncEscalate) >= 10*time.Minute {
			p.desyncLevel--
			p.lastDesyncEscalate = now
			decayed = true
		}
		mode := p.desyncModeLocked(ev.BaseDesyncMode)
		p.preferredMode = mode
		if p.currentNetKey != "" {
			p.saveProfileLocked(now, ev.SNI, mode, ev.Carrier, ev.OuterPQ)
		}
		return DialDecision{
			Changed:         decayed,
			NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
			NextDesyncMode:  mode,
			NextDesyncLevel: p.desyncLevel,
			ForceClassicPQ:  p.forceClassicOuterPQ,
			FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
			Reason:          "dial_success",
		}

	case DialEventDialTimeout:
		if ev.Phase != "" {
			p.lastErrPhase = string(ev.Phase)
		} else {
			p.lastErrPhase = "timeout"
		}
		// §2.2: Never blame SNI, desync, or OuterPQ when TCP connect itself failed before ClientHello!
		if ev.Phase == reality.DialPhaseTCPConnect {
			return DialDecision{
				IgnoreForSNI:    true,
				NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
				Reason:          "tcp_connect_unreachable",
			}
		}

		dec := DialDecision{Reason: "clienthello_timeout"}

		// 1. Rotate past timed-out SNI (only if failedSNI still matches active SNI).
		if len(ev.Candidates) > 1 {
			curSNI := p.currentSNILocked(ev.Candidates, ev.SNI, now)
			if ev.SNI == "" || strings.EqualFold(curSNI, ev.SNI) {
				if ev.SNI != "" {
					p.markSNICooldownLocked(ev.SNI, now, 5*time.Minute)
					if strings.EqualFold(p.preferredSNI, ev.SNI) {
						p.preferredSNI = ""
					}
				}
				p.activeSNIIdx++
				nextIdx := int(p.activeSNIIdx) % len(ev.Candidates)
				if nextIdx < 0 {
					nextIdx = -nextIdx
				}
				for off := 0; off < len(ev.Candidates); off++ {
					tryIdx := (nextIdx + off) % len(ev.Candidates)
					if !now.Before(p.sniCooldown[strings.ToLower(ev.Candidates[tryIdx])]) {
						p.activeSNIIdx = int32(tryIdx)
						break
					}
				}
				p.stallEscalations++
				dec.RotatedSNI = true
				dec.Changed = true
			}
		}

		// 2. Fragmentation / OOB Timeout Breaker (§2.3 attempt-dedup + §2.5 per-network persistence).
		if !ev.RotationOnly && ev.DesyncMode != reality.DesyncNone && initialDesyncLevel(ev.BaseDesyncMode) == 0 {
			if ev.AttemptID == 0 || p.lastDesyncStrikeAttempt != ev.AttemptID {
				p.lastDesyncStrikeAttempt = ev.AttemptID
				p.desyncTimeoutStreak++
				if ev.DesyncMode == reality.DesyncTCPOOB {
					// Initial silent-drop OOB probe reverts after 1 miss so multi-SNI cluster blocks
					// never burn extra attempts; once OOB has succeeded on this network (oobProvenOnNet),
					// require 2 independent misses before discarding a proven working OOB profile.
					limit := int32(1)
					if p.oobProvenOnNet {
						limit = 2
					}
					if p.desyncTimeoutStreak >= limit {
						wasLevel := p.desyncLevel
						p.desyncLevel = 0
						p.desyncTimeoutStreak = 0
						p.plainTimeoutStreak = 0
						p.oobFailedUntil = now.Add(oobRetryAfter)
						p.oobProvenOnNet = false
						p.silentDropEscalated = false
						if limit >= 2 {
							p.sniCooldown = make(map[string]time.Time, 8)
						}
						if p.currentNetKey != "" {
							p.saveProfileLocked(now, "", reality.DesyncNone, ev.Carrier, !p.forceClassicOuterPQ)
						}
						if wasLevel > 0 {
							dec.RevertedFrag = true
							dec.Changed = true
							dec.Reason = "oob_reverted_single_seg"
						}
					}
				} else if p.desyncTimeoutStreak >= 2 {
					wasLevel := p.desyncLevel
					p.desyncLevel = 0
					p.desyncTimeoutStreak = 0
					p.plainTimeoutStreak = 0
					p.silentDropEscalated = false
					p.fragSuppressedOnNet = true
					p.fragSuppressedUntil = now.Add(defaultNetworkProfileTTL)
					p.sniCooldown = make(map[string]time.Time, 8)
					if p.currentNetKey != "" {
						p.saveProfileLocked(now, "", reality.DesyncNone, ev.Carrier, !p.forceClassicOuterPQ)
					}
					if wasLevel > 0 {
						dec.RevertedFrag = true
						dec.Changed = true
						dec.Reason = "fragmentation_reverted_single_seg"
					}
				}
			}
		}

		// 3. Opt-in OuterPQ 2-strike classical fallback (§2.3 attempt-dedup).
		if ev.OuterPQ {
			if ev.AttemptID == 0 || p.lastPQStrikeAttempt != ev.AttemptID {
				p.lastPQStrikeAttempt = ev.AttemptID
				p.pqTimeoutStreak++
				if p.pqTimeoutStreak >= 2 || len(ev.Candidates) <= 1 {
					if !p.forceClassicOuterPQ {
						p.forceClassicOuterPQ = true
						p.plainTimeoutStreak = 0
						p.sniCooldown = make(map[string]time.Time, 8)
						if p.currentNetKey != "" {
							p.saveProfileLocked(now, "", p.desyncModeLocked(ev.BaseDesyncMode), ev.Carrier, false)
						}
						dec.TriggeredPQFall = true
						dec.Changed = true
					}
				}
			}
		}

		// 4. Silent ClientHello DROP Escalation (e.g. mobile TSPU silently dropping unfragmented
		// ClientHello without TCP RST): after silentDropStrikes independent plain client_hello_sent
		// timeouts across distinct SNIs, probe DesyncTCPOOB (SNI-mid TCP split + 1-byte TCP MSG_OOB
		// urgent pointer) unless a probe failed on this network within oobRetryAfter.
		if !ev.RotationOnly && !dec.TriggeredPQFall && ev.DesyncMode == reality.DesyncNone && initialDesyncLevel(ev.BaseDesyncMode) == 0 && p.desyncLevel == 0 && !now.Before(p.oobFailedUntil) {
			if ev.AttemptID == 0 || p.lastPlainStrikeAttempt != ev.AttemptID {
				p.lastPlainStrikeAttempt = ev.AttemptID
				p.plainTimeoutStreak++
				plainLimit := int32(silentDropStrikes)
				if len(ev.Candidates) > 0 && int32(len(ev.Candidates)) < plainLimit {
					plainLimit = int32(len(ev.Candidates))
				}
				if p.plainTimeoutStreak >= plainLimit {
					p.desyncLevel = 3 // DesyncTCPOOB
					p.plainTimeoutStreak = 0
					p.desyncTimeoutStreak = 0
					p.silentDropEscalated = true
					p.plainProvenOnNet = false
					p.oobFreezesFlows = false
					p.firstOOBFreeze = time.Time{}
					p.lastDesyncEscalate = now
					p.stallEscalations++
					dec.EscalatedDesync = true
					dec.Changed = true
					dec.Reason = "silent_drop_escalate_tcp_oob"
				}
			}
		}

		dec.NextSNI = p.currentSNILocked(ev.Candidates, ev.SNI, now)
		dec.NextDesyncMode = p.desyncModeLocked(ev.BaseDesyncMode)
		dec.NextDesyncLevel = p.desyncLevel
		dec.ForceClassicPQ = p.forceClassicOuterPQ
		dec.FragSuppressed = p.isFragSuppressedLocked(ev.BaseDesyncMode, now)
		return dec

	case DialEventClientHelloRST:
		if ev.Phase != "" {
			p.lastErrPhase = string(ev.Phase)
		} else {
			p.lastErrPhase = "client_hello_sent"
		}
		if ev.Phase == reality.DialPhaseTCPConnect {
			return DialDecision{
				IgnoreForSNI:    true,
				NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
				Reason:          "tcp_connect_refused",
			}
		}
		prevSNI := p.currentSNILocked(ev.Candidates, ev.SNI, now)
		p.stallEscalations++
		p.lastDesyncEscalate = now
		suppressed := p.isFragSuppressedLocked(ev.BaseDesyncMode, now)
		dec := DialDecision{Changed: true, Reason: "torst_escalate"}
		if suppressed {
			p.desyncLevel = 0
			p.markSNICooldownLocked(prevSNI, now, 2*time.Minute)
			p.activeSNIIdx++
			dec.RotatedSNI = true
			dec.Reason = "torst_suppressed_rotate_sni"
		} else {
			switch {
			case p.desyncLevel <= 0:
				p.desyncLevel = 1
			case p.desyncLevel == 1:
				p.desyncLevel = 2
			default:
				p.desyncLevel = p.ladderTopLocked()
				p.markSNICooldownLocked(prevSNI, now, 2*time.Minute)
				p.activeSNIIdx++
				dec.RotatedSNI = true
			}
		}
		dec.NextSNI = p.currentSNILocked(ev.Candidates, ev.SNI, now)
		dec.NextDesyncMode = p.desyncModeLocked(ev.BaseDesyncMode)
		dec.NextDesyncLevel = p.desyncLevel
		dec.ForceClassicPQ = p.forceClassicOuterPQ
		dec.FragSuppressed = suppressed
		return dec

	case DialEventEarlyCurtain, DialEventCongestionStall:
		const (
			maxCurtainAckedBytes int64 = 64 * 1024
			maxCurtainRxBytes    int64 = 128 * 1024
		)
		prevSNI := p.currentSNILocked(ev.Candidates, ev.SNI, now)
		if ev.Kind == DialEventCongestionStall || !ev.Curtain || ev.AckedBytes > maxCurtainAckedBytes || ev.RxBytes > maxCurtainRxBytes {
			return DialDecision{
				NextSNI:         prevSNI,
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
				Reason:          "congestion_stall_no_escalation",
			}
		}
		suppressed := p.isFragSuppressedLocked(ev.BaseDesyncMode, now)
		willRotateSNI := suppressed || p.desyncLevel >= 2

		// §2.1: 3-second debounce applies whenever this event would rotate SNI (including during suppression!).
		if willRotateSNI && !p.lastStallSNIRotate.IsZero() && now.Sub(p.lastDesyncEscalate) < 3*time.Second {
			return DialDecision{
				ThrottledBurn:   true,
				NextSNI:         prevSNI,
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  suppressed,
				Reason:          "sni_burn_debounce_3s",
			}
		}
		if p.curtainBurstStart.IsZero() || now.Sub(p.curtainBurstStart) > 45*time.Second {
			p.curtainBurstStart = now
			p.curtainBurstCount = 1
		} else {
			p.curtainBurstCount++
		}
		burst := p.curtainBurstCount

		// §2.1: 30-second IP-curtain throttle applies whenever willRotateSNI && burst >= 3.
		if willRotateSNI && burst >= 3 && !p.lastIPCurtainRotate.IsZero() && now.Sub(p.lastIPCurtainRotate) < 30*time.Second {
			return DialDecision{
				ThrottledBurn:   true,
				BurstCount:      burst,
				NextSNI:         prevSNI,
				NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
				NextDesyncLevel: p.desyncLevel,
				ForceClassicPQ:  p.forceClassicOuterPQ,
				FragSuppressed:  suppressed,
				Reason:          "ip_curtain_throttle_30s",
			}
		}

		// Some paths pass a tcp_oob ClientHello and then freeze the flow after ~20 KB, while plain
		// flows to the same address complete. Rotating SNIs cannot fix that; dropping tcp_oob can.
		if initialDesyncLevel(ev.BaseDesyncMode) == 0 && p.desyncModeLocked(ev.BaseDesyncMode) == reality.DesyncTCPOOB {
			if p.firstOOBFreeze.IsZero() || now.Sub(p.firstOOBFreeze) > oobFreezeWindow {
				p.firstOOBFreeze = now
			} else {
				p.desyncLevel = 0
				p.oobFreezesFlows = true
				p.oobProvenOnNet = false
				p.silentDropEscalated = false
				p.firstOOBFreeze = time.Time{}
				p.plainTimeoutStreak = 0
				p.lastDesyncEscalate = now
				p.stallEscalations++
				p.sniCooldown = make(map[string]time.Time, 8)
				if p.currentNetKey != "" {
					p.saveProfileLocked(now, "", reality.DesyncNone, ev.Carrier, !p.forceClassicOuterPQ)
				}
				return DialDecision{
					Changed:        true,
					BurstCount:     burst,
					NextSNI:        p.currentSNILocked(ev.Candidates, ev.SNI, now),
					NextDesyncMode: reality.DesyncNone,
					ForceClassicPQ: p.forceClassicOuterPQ,
					FragSuppressed: suppressed,
					RevertedFrag:   true,
					Reason:         "oob_flow_freeze_reverted",
				}
			}
		}

		p.stallEscalations++
		p.lastDesyncEscalate = now
		dec := DialDecision{Changed: true, BurstCount: burst, Reason: "early_curtain_escalate"}
		if suppressed {
			p.desyncLevel = 0
			p.markSNICooldownLocked(prevSNI, now, 2*time.Minute)
			p.activeSNIIdx++
			p.lastStallSNIRotate = now
			if burst >= 2 {
				p.lastIPCurtainRotate = now
			}
			dec.RotatedSNI = true
			dec.Reason = "early_curtain_suppressed_rotate_sni"
		} else if p.desyncLevel < 2 {
			p.desyncLevel = 2
		} else {
			p.desyncLevel = p.ladderTopLocked()
			p.markSNICooldownLocked(prevSNI, now, 2*time.Minute)
			p.activeSNIIdx++
			p.lastStallSNIRotate = now
			if burst >= 2 {
				p.lastIPCurtainRotate = now
			}
			dec.RotatedSNI = true
		}
		dec.NextSNI = p.currentSNILocked(ev.Candidates, ev.SNI, now)
		dec.NextDesyncMode = p.desyncModeLocked(ev.BaseDesyncMode)
		dec.NextDesyncLevel = p.desyncLevel
		dec.ForceClassicPQ = p.forceClassicOuterPQ
		dec.FragSuppressed = suppressed
		return dec
	}

	return DialDecision{
		NextSNI:         p.currentSNILocked(ev.Candidates, ev.SNI, now),
		NextDesyncMode:  p.desyncModeLocked(ev.BaseDesyncMode),
		NextDesyncLevel: p.desyncLevel,
		ForceClassicPQ:  p.forceClassicOuterPQ,
		FragSuppressed:  p.isFragSuppressedLocked(ev.BaseDesyncMode, now),
	}
}
