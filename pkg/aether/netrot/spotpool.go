package netrot

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// SpotState represents the lifecycle status of a cloud spot instance in the pool.
type SpotState uint8

const (
	SpotHealthy SpotState = iota
	SpotDraining
	SpotPreempted
	SpotUnhealthy
	SpotRetired
)

// String returns a human-readable state name.
func (s SpotState) String() string {
	switch s {
	case SpotHealthy:
		return "healthy"
	case SpotDraining:
		return "draining"
	case SpotPreempted:
		return "preempted"
	case SpotUnhealthy:
		return "unhealthy"
	case SpotRetired:
		return "retired"
	default:
		return "unknown"
	}
}

// SpotInstanceConfig describes a spot instance to register in the pool.
type SpotInstanceConfig struct {
	ID            string
	Provider      string
	Region        string
	ASN           uint32
	Prefix64      netip.Prefix
	Port          uint16
	Mode          RotationMode
	SecretKey     []byte
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// SpotInstance holds runtime health, churn, and /64 rotator state for a single spot node.
type SpotInstance struct {
	ID                  string
	Provider            string
	Region              string
	ASN                 uint32
	Prefix64            netip.Prefix
	Port                uint16
	CreatedAt           time.Time
	ExpiresAt           time.Time
	PreemptAt           time.Time
	State               SpotState
	HealthScore         float64 // EWMA success rate in [0, 1]
	ConsecutiveFailures int
	LastProbeAt         time.Time
	LastRTT             time.Duration
	Rotator             *IPv6Rotator
}

// HandoverEvent records a graceful session migration away from an expiring,
// preempted, or unhealthy spot instance to a healthy replacement instance.
type HandoverEvent struct {
	SessionID      string
	FromInstanceID string
	ToInstanceID   string
	OldAddr        netip.Addr
	NewAddr        netip.Addr
	Reason         string // "pre-expiry", "preemption-notice", "unhealthy"
	TimeRemaining  time.Duration
	OccurredAt     time.Time
}

// PoolConfig configures SpotPool churn and failover thresholds.
type PoolConfig struct {
	PreExpiryHandoverWindow time.Duration // Start draining sessions this long before ExpiresAt
	MaxConsecutiveFailures  int           // Mark unhealthy after this many consecutive probe failures
	MinHealthScore          float64       // Minimum EWMA score to remain healthy
	DefaultSessionTTL       time.Duration
	HandoverCallback        func(HandoverEvent)
}

// DefaultPoolConfig returns sensible defaults for spot-instance churn management.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		PreExpiryHandoverWindow: 5 * time.Minute,
		MaxConsecutiveFailures:  3,
		MinHealthScore:          0.60,
		DefaultSessionTTL:       30 * time.Minute,
	}
}

// PoolStats summarizes the current state of the spot-instance pool.
type PoolStats struct {
	TotalInstances   int
	HealthyInstances int
	DrainingCount    int
	UnhealthyCount   int
	RetiredCount     int
	ActiveSessions   int
}

type activeSession struct {
	sessionID  string
	instanceID string
	endpoint   SessionEndpoint
}

// SpotPool manages a fleet of ephemeral spot instances, allocates per-session IPv6 /64
// addresses, tracks probe health, and executes graceful pre-expiry session handovers.
type SpotPool struct {
	mu        sync.RWMutex
	cfg       PoolConfig
	instances map[string]*SpotInstance
	sessions  map[string]*activeSession
}

// NewSpotPool creates a new spot-instance pool manager.
func NewSpotPool(cfg PoolConfig) *SpotPool {
	if cfg.PreExpiryHandoverWindow <= 0 {
		cfg.PreExpiryHandoverWindow = 5 * time.Minute
	}
	if cfg.MaxConsecutiveFailures <= 0 {
		cfg.MaxConsecutiveFailures = 3
	}
	if cfg.MinHealthScore <= 0 {
		cfg.MinHealthScore = 0.60
	}
	if cfg.DefaultSessionTTL <= 0 {
		cfg.DefaultSessionTTL = 30 * time.Minute
	}
	return &SpotPool{
		cfg:       cfg,
		instances: make(map[string]*SpotInstance),
		sessions:  make(map[string]*activeSession),
	}
}

// RegisterInstance adds a spot instance and initializes its IPv6 /64 rotator.
func (p *SpotPool) RegisterInstance(cfg SpotInstanceConfig) error {
	if cfg.ID == "" {
		return fmt.Errorf("netrot: instance ID required")
	}
	rot, err := NewIPv6Rotator(RotatorConfig{
		Prefix:        cfg.Prefix64,
		Mode:          cfg.Mode,
		SecretKey:     cfg.SecretKey,
		InterfaceName: cfg.ID,
	})
	if err != nil {
		return err
	}
	port := cfg.Port
	if port == 0 {
		port = defaultPortHint
	}
	created := cfg.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.instances[cfg.ID]; exists {
		return ErrDuplicateInstance
	}
	p.instances[cfg.ID] = &SpotInstance{
		ID:          cfg.ID,
		Provider:    cfg.Provider,
		Region:      cfg.Region,
		ASN:         cfg.ASN,
		Prefix64:    rot.Prefix(),
		Port:        port,
		CreatedAt:   created,
		ExpiresAt:   cfg.ExpiresAt,
		State:       SpotHealthy,
		HealthScore: 1.0,
		Rotator:     rot,
	}
	return nil
}

// MarkPreemptionNotice signals an imminent cloud spot preemption notice (e.g., AWS/GCP 2-minute warning).
// The instance immediately enters SpotDraining so EvaluateChurn migrates its active sessions.
func (p *SpotPool) MarkPreemptionNotice(id string, terminateAt time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	inst, ok := p.instances[id]
	if !ok {
		return ErrInstanceNotFound
	}
	inst.PreemptAt = terminateAt
	if inst.ExpiresAt.IsZero() || terminateAt.Before(inst.ExpiresAt) {
		inst.ExpiresAt = terminateAt
	}
	if inst.State == SpotHealthy {
		inst.State = SpotDraining
	}
	return nil
}

// RecordProbe updates an instance's EWMA health score and failure counters.
func (p *SpotPool) RecordProbe(id string, success bool, rtt time.Duration, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	inst, ok := p.instances[id]
	if !ok {
		return ErrInstanceNotFound
	}
	inst.LastProbeAt = now
	inst.LastRTT = rtt
	const alpha = 0.25
	sample := 0.0
	if success {
		sample = 1.0
		inst.ConsecutiveFailures = 0
	} else {
		inst.ConsecutiveFailures++
	}
	inst.HealthScore = (1-alpha)*inst.HealthScore + alpha*sample

	if inst.State == SpotHealthy {
		if inst.ConsecutiveFailures >= p.cfg.MaxConsecutiveFailures || inst.HealthScore < p.cfg.MinHealthScore {
			inst.State = SpotUnhealthy
		}
	}
	return nil
}

// selectTargetLocked picks the best healthy spot instance, preferring higher health,
// longer remaining lifetime, and fewer active sessions.
func (p *SpotPool) selectTargetLocked(excludeID string, now time.Time) *SpotInstance {
	load := make(map[string]int, len(p.instances))
	for _, s := range p.sessions {
		load[s.instanceID]++
	}

	candidates := make([]*SpotInstance, 0, len(p.instances))
	for _, inst := range p.instances {
		if inst.ID == excludeID || inst.State != SpotHealthy {
			continue
		}
		if !inst.ExpiresAt.IsZero() && inst.ExpiresAt.Sub(now) <= p.cfg.PreExpiryHandoverWindow {
			continue
		}
		candidates = append(candidates, inst)
	}
	if len(candidates) == 0 {
		return nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		// Prefer fewer active sessions first when health is comparable
		scoreA := a.HealthScore - 0.05*float64(load[a.ID])
		scoreB := b.HealthScore - 0.05*float64(load[b.ID])
		if scoreA != scoreB {
			return scoreA > scoreB
		}
		// Tie-break by longer remaining lifetime, then deterministic ID
		if !a.ExpiresAt.Equal(b.ExpiresAt) {
			return a.ExpiresAt.After(b.ExpiresAt)
		}
		return a.ID < b.ID
	})
	return candidates[0]
}

// AllocateSession chooses a healthy spot instance and assigns an ephemeral IPv6 /64 endpoint.
func (p *SpotPool) AllocateSession(sessionID string, now time.Time) (SessionEndpoint, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if now.IsZero() {
		now = time.Now().UTC()
	}
	target := p.selectTargetLocked("", now)
	if target == nil {
		return SessionEndpoint{}, "", ErrNoHealthyInstance
	}
	ep, err := target.Rotator.NextSessionEndpoint(sessionID, target.Port, p.cfg.DefaultSessionTTL, now)
	if err != nil {
		return SessionEndpoint{}, "", err
	}
	p.sessions[sessionID] = &activeSession{
		sessionID:  sessionID,
		instanceID: target.ID,
		endpoint:   ep,
	}
	return ep, target.ID, nil
}

// ReleaseSession removes a completed session from active tracking.
func (p *SpotPool) ReleaseSession(sessionID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, sessionID)
}

// EvaluateChurn scans the spot pool at time now, transitions instances approaching
// expiry into SpotDraining, executes graceful pre-expiry / preemption / unhealthy
// session handovers to healthy replacements, and retires expired instances.
func (p *SpotPool) EvaluateChurn(now time.Time) ([]HandoverEvent, error) {
	p.mu.Lock()
	var events []HandoverEvent
	var firstErr error

	// 1. Update instance lifecycle states based on expiry & pre-expiry window.
	drainingReasons := make(map[string]string)
	for _, inst := range p.instances {
		if inst.State == SpotRetired {
			continue
		}
		if !inst.ExpiresAt.IsZero() && !now.Before(inst.ExpiresAt) {
			if !inst.PreemptAt.IsZero() {
				inst.State = SpotPreempted
				drainingReasons[inst.ID] = "preemption-notice"
			} else {
				inst.State = SpotRetired
				drainingReasons[inst.ID] = "pre-expiry"
			}
			continue
		}
		if inst.State == SpotDraining {
			if !inst.PreemptAt.IsZero() {
				drainingReasons[inst.ID] = "preemption-notice"
			} else {
				drainingReasons[inst.ID] = "pre-expiry"
			}
			continue
		}
		if inst.State == SpotUnhealthy {
			drainingReasons[inst.ID] = "unhealthy"
			continue
		}
		if inst.State == SpotHealthy && !inst.ExpiresAt.IsZero() {
			if inst.ExpiresAt.Sub(now) <= p.cfg.PreExpiryHandoverWindow {
				inst.State = SpotDraining
				drainingReasons[inst.ID] = "pre-expiry"
			}
		}
	}

	// 2. Hand over all active sessions pinned to draining/unhealthy/retired instances.
	sessionIDs := make([]string, 0, len(p.sessions))
	for sid := range p.sessions {
		sessionIDs = append(sessionIDs, sid)
	}
	sort.Strings(sessionIDs)

	for _, sid := range sessionIDs {
		sess := p.sessions[sid]
		reason, needsHandover := drainingReasons[sess.instanceID]
		if !needsHandover {
			continue
		}
		fromInst := p.instances[sess.instanceID]
		target := p.selectTargetLocked(sess.instanceID, now)
		if target == nil {
			if firstErr == nil {
				firstErr = ErrNoHealthyInstance
			}
			continue
		}
		// Derive a fresh ephemeral session endpoint on the target instance's /64.
		handoverSessionKey := fmt.Sprintf("%s#ho:%d", sid, now.UnixNano())
		newEP, err := target.Rotator.NextSessionEndpoint(handoverSessionKey, target.Port, p.cfg.DefaultSessionTTL, now)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		newEP.SessionID = sid

		var remaining time.Duration
		if fromInst != nil && !fromInst.ExpiresAt.IsZero() {
			remaining = fromInst.ExpiresAt.Sub(now)
			if remaining < 0 {
				remaining = 0
			}
		}
		ev := HandoverEvent{
			SessionID:      sid,
			FromInstanceID: sess.instanceID,
			ToInstanceID:   target.ID,
			OldAddr:        sess.endpoint.Addr,
			NewAddr:        newEP.Addr,
			Reason:         reason,
			TimeRemaining:  remaining,
			OccurredAt:     now,
		}
		sess.instanceID = target.ID
		sess.endpoint = newEP
		events = append(events, ev)
	}

	// 3. Finalize expired preempted nodes as retired once drained.
	for _, inst := range p.instances {
		if inst.State == SpotPreempted && !inst.ExpiresAt.IsZero() && !now.Before(inst.ExpiresAt) {
			inst.State = SpotRetired
		}
	}

	cb := p.cfg.HandoverCallback
	p.mu.Unlock()

	if cb != nil {
		for _, ev := range events {
			cb(ev)
		}
	}
	return events, firstErr
}

// InstanceSnapshot returns a copy of the spot instance state.
func (p *SpotPool) InstanceSnapshot(id string) (SpotInstance, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	inst, ok := p.instances[id]
	if !ok {
		return SpotInstance{}, false
	}
	return *inst, true
}

// SessionEndpoint returns the current endpoint and instance ID for an active session.
func (p *SpotPool) SessionEndpoint(sessionID string) (SessionEndpoint, string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	sess, ok := p.sessions[sessionID]
	if !ok {
		return SessionEndpoint{}, "", false
	}
	return sess.endpoint, sess.instanceID, true
}

// Stats returns pool-wide instance and session counts.
func (p *SpotPool) Stats() PoolStats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	st := PoolStats{
		TotalInstances: len(p.instances),
		ActiveSessions: len(p.sessions),
	}
	for _, inst := range p.instances {
		switch inst.State {
		case SpotHealthy:
			st.HealthyInstances++
		case SpotDraining:
			st.DrainingCount++
		case SpotUnhealthy, SpotPreempted:
			st.UnhealthyCount++
		case SpotRetired:
			st.RetiredCount++
		}
	}
	return st
}
