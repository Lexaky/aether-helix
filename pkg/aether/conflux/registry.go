package conflux

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// SERVER REGISTRY (Idle Session/Leg Eviction + Clean Close() — AUD-14 & AUD-20!)
// =============================================================================

type preHsEntry struct {
	uid     [8]byte
	hasUser bool
}

type ServerRegistry struct {
	psk            string
	rc             *fep.ReplayCache
	opts           helix_crypto.Options
	cfg            SessionConfig
	onStream       func(io.ReadWriteCloser)
	idleTimeout    time.Duration
	zeroLegTimeout time.Duration

	mu                         sync.Mutex
	sessions                   map[[16]byte]*Session
	onUserAcquire              func([8]byte) bool
	onUserRelease              func([8]byte)
	onUserValidate             func([8]byte) bool
	onSessionMaster            func(sess *Session, master [32]byte)
	onSessionMasterWithCarrier func(sess *Session, master [32]byte, carrierName string)
	onSessionClose             func(sid [16]byte)

	// XV-NC-01 & CF-15: Bounded pre-handshake tracking, deadlines, and default per-user session ceiling.
	preHandshakeTimeout     time.Duration
	preHandshakeMailTimeout time.Duration
	maxPreHandshakeGlobal   int
	maxPreHandshakePerUser  int
	maxSessionsPerUser      int
	preHsGlobal             int
	preHsByUser             map[[8]byte]int
	preHsConns              map[io.Closer]preHsEntry

	gcResetCh chan struct{} // MEM-P2-3: wakes gcLoop immediately on SetIdleTimeouts()
	closed    chan struct{}
	closeOnce sync.Once
}

type authenticatedUserProvider interface {
	AuthenticatedUser() (userID [8]byte, userSecret string, ok bool)
}

func isBridgeRelayTransport(raw any) bool {
	if reality.IsBridgeRelayConn(raw) {
		return true
	}
	cur := raw
	for i := 0; i < 8 && cur != nil; i++ {
		if b, ok := cur.(interface{ IsBridgeRelay() bool }); ok && b.IsBridgeRelay() {
			return true
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			next := u.Unwrap()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(interface{ UnderlyingConn() net.Conn }); ok {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return false
}

func extractAuthenticatedUser(raw any) ([8]byte, string, bool) {
	cur := raw
	for i := 0; i < 8 && cur != nil; i++ {
		if a, ok := cur.(authenticatedUserProvider); ok {
			if uid, sec, valid := a.AuthenticatedUser(); valid {
				return uid, sec, true
			}
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			next := u.Unwrap()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(interface{ UnderlyingConn() net.Conn }); ok {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return [8]byte{}, "", false
}

// SetUserCallbacks configures per-user session acquisition (quota check) and release hooks.
func (r *ServerRegistry) SetUserCallbacks(acquire func([8]byte) bool, release func([8]byte)) {
	r.mu.Lock()
	r.onUserAcquire = acquire
	r.onUserRelease = release
	r.mu.Unlock()
}

// SetUserValidator configures a live active-status validator invoked on secondary 1-RTT attaches,
// 0-RTT resumes, pre-handshake admissions, and R4-wire user auth (XV-CP-02).
func (r *ServerRegistry) SetUserValidator(fn func([8]byte) bool) {
	r.mu.Lock()
	r.onUserValidate = fn
	r.mu.Unlock()
}

// SetSessionLifecycleHooks configures optional hooks fired when a session establishes/rotates its
// SessionMaster and when a session closes (used by Phase C UDP-Sidecar token binding).
func (r *ServerRegistry) SetSessionLifecycleHooks(onMaster func(*Session, [32]byte), onClose func([16]byte)) {
	r.mu.Lock()
	r.onSessionMaster = onMaster
	r.onSessionClose = onClose
	r.mu.Unlock()
}

// SetOnSessionMasterWithCarrier configures an optional carrier-aware SessionMaster callback
// invoked after registerLeg (so ActiveCarrier/HasCarrier and carrierName are populated) (XV-NC-04).
func (r *ServerRegistry) SetOnSessionMasterWithCarrier(fn func(sess *Session, master [32]byte, carrierName string)) {
	r.mu.Lock()
	r.onSessionMasterWithCarrier = fn
	r.mu.Unlock()
}

// SetPreHandshakeTimeouts overrides pre-handshake deadlines (defaults: 15s TCP/H2/XHTTP, 30s mail) (XV-NC-01).
func (r *ServerRegistry) SetPreHandshakeTimeouts(normal, mail time.Duration) {
	r.mu.Lock()
	if normal > 0 {
		r.preHandshakeTimeout = normal
	}
	if mail > 0 {
		r.preHandshakeMailTimeout = mail
	}
	r.mu.Unlock()
}

// SetPreHandshakeLimits overrides global and per-user concurrent pre-handshake limits (defaults: 512, 16) (XV-NC-01).
func (r *ServerRegistry) SetPreHandshakeLimits(global, perUser int) {
	r.mu.Lock()
	if global > 0 {
		r.maxPreHandshakeGlobal = global
	}
	if perUser > 0 {
		r.maxPreHandshakePerUser = perUser
	}
	r.mu.Unlock()
}

// SetMaxSessionsPerUser configures the default per-user active session cap (default 32; <=0 disables) (CF-15).
func (r *ServerRegistry) SetMaxSessionsPerUser(maxPerUser int) {
	r.mu.Lock()
	r.maxSessionsPerUser = maxPerUser
	r.mu.Unlock()
}

func (r *ServerRegistry) fireSessionMaster(sess *Session, master [32]byte, carrierName string) {
	if sess == nil || master == ([32]byte{}) {
		return
	}
	r.mu.Lock()
	onMasterFn := r.onSessionMaster
	onMasterCarrierFn := r.onSessionMasterWithCarrier
	r.mu.Unlock()
	if onMasterFn != nil {
		onMasterFn(sess, master)
	}
	if onMasterCarrierFn != nil {
		onMasterCarrierFn(sess, master, carrierName)
	}
}

func (r *ServerRegistry) acquirePreHandshake(raw io.Closer, uid [8]byte, hasUser bool, carrierName string) (time.Duration, error) {
	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		return 0, io.ErrClosedPipe
	default:
	}
	if hasUser && r.onUserValidate != nil && !r.onUserValidate(uid) {
		r.mu.Unlock()
		return 0, fmt.Errorf("conflux pre-handshake rejected: user inactive")
	}
	if r.maxPreHandshakeGlobal > 0 && r.preHsGlobal >= r.maxPreHandshakeGlobal {
		r.mu.Unlock()
		return 0, fmt.Errorf("conflux pre-handshake global limit (%d) reached", r.maxPreHandshakeGlobal)
	}
	if hasUser && r.maxPreHandshakePerUser > 0 && r.preHsByUser[uid] >= r.maxPreHandshakePerUser {
		r.mu.Unlock()
		return 0, fmt.Errorf("conflux pre-handshake per-user limit (%d) reached", r.maxPreHandshakePerUser)
	}
	r.preHsGlobal++
	if hasUser {
		r.preHsByUser[uid]++
	}
	r.preHsConns[raw] = preHsEntry{uid: uid, hasUser: hasUser}
	hsTimeout := r.preHandshakeTimeout
	if isHighLatencyMailCarrier(carrierName) {
		hsTimeout = r.preHandshakeMailTimeout
	}
	r.mu.Unlock()
	return hsTimeout, nil
}

func (r *ServerRegistry) updatePreHandshakeUser(raw io.Closer, uid [8]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-r.closed:
		return io.ErrClosedPipe
	default:
	}
	ent, ok := r.preHsConns[raw]
	if !ok {
		return io.ErrClosedPipe
	}
	if ent.hasUser {
		if ent.uid != uid {
			return fmt.Errorf("conflux pre-handshake cross-user mismatch")
		}
		return nil
	}
	if r.maxPreHandshakePerUser > 0 && r.preHsByUser[uid] >= r.maxPreHandshakePerUser {
		return fmt.Errorf("conflux pre-handshake per-user limit (%d) reached", r.maxPreHandshakePerUser)
	}
	r.preHsByUser[uid]++
	r.preHsConns[raw] = preHsEntry{uid: uid, hasUser: true}
	return nil
}

func (r *ServerRegistry) releasePreHandshake(raw io.Closer) bool {
	r.mu.Lock()
	ent, ok := r.preHsConns[raw]
	if ok {
		delete(r.preHsConns, raw)
		r.preHsGlobal--
		if r.preHsGlobal < 0 {
			r.preHsGlobal = 0
		}
		if ent.hasUser {
			if n := r.preHsByUser[ent.uid] - 1; n <= 0 {
				delete(r.preHsByUser, ent.uid)
			} else {
				r.preHsByUser[ent.uid] = n
			}
		}
	}
	r.mu.Unlock()
	return ok
}

func (r *ServerRegistry) cleanupOrphanSession(sid [16]byte, sess *Session) {
	if sess == nil || sess.ActiveLegCount() > 0 {
		return
	}
	r.mu.Lock()
	if cur, ok := r.sessions[sid]; ok && cur == sess && cur.ActiveLegCount() == 0 {
		delete(r.sessions, sid)
	} else {
		sess = nil
	}
	r.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// KickUser immediately disconnects and evicts all active Conflux sessions AND stalled
// pre-handshake carrier streams belonging to userID (XV-NC-01).
func (r *ServerRegistry) KickUser(userID [8]byte) int {
	if r == nil || userID == ([8]byte{}) {
		return 0
	}
	r.mu.Lock()
	var victims []*Session
	for id, s := range r.sessions {
		if s.hasUser && s.userID == userID {
			victims = append(victims, s)
			delete(r.sessions, id)
		}
	}
	var preVictims []io.Closer
	for c, ent := range r.preHsConns {
		if ent.hasUser && ent.uid == userID {
			preVictims = append(preVictims, c)
			delete(r.preHsConns, c)
			r.preHsGlobal--
			if r.preHsGlobal < 0 {
				r.preHsGlobal = 0
			}
		}
	}
	delete(r.preHsByUser, userID)
	r.mu.Unlock()
	for _, s := range victims {
		_ = s.Close()
	}
	for _, c := range preVictims {
		_ = c.Close()
	}
	return len(victims) + len(preVictims)
}

// UserSessionCount returns the number of active Conflux sessions currently owned by userID.
func (r *ServerRegistry) UserSessionCount(userID [8]byte) int {
	if r == nil || userID == ([8]byte{}) {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.sessions {
		if s.hasUser && s.userID == userID && !s.IsClosed() {
			n++
		}
	}
	return n
}

func NewServerRegistry(psk string, opts helix_crypto.Options, onStream func(io.ReadWriteCloser)) *ServerRegistry {
	return NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:          1,
		EnableSplitPath:     true,
		EnableCrossPathRLNC: true,
		EnableSTORM:         true,
	}, onStream)
}

// NewServerRegistryWithConfig creates a ServerRegistry with custom SessionConfig (e.g. StealthProfile, ReceiveWindows).
func NewServerRegistryWithConfig(psk string, opts helix_crypto.Options, cfg SessionConfig, onStream func(io.ReadWriteCloser)) *ServerRegistry {
	if opts.PrekeyStore == nil {
		opts.PrekeyStore = helix_crypto.NewPrekeyStore(4096)
	}
	cfg = cfg.withDefaults()
	if opts.StealthProfile == "" {
		opts.StealthProfile = cfg.StealthProfile
	}
	reg := &ServerRegistry{
		psk:                     psk,
		rc:                      fep.NewReplayCache(),
		opts:                    opts,
		cfg:                     cfg,
		onStream:                onStream,
		idleTimeout:             defaultServerIdleTimeout,
		zeroLegTimeout:          defaultServerZeroLegTimeout,
		sessions:                make(map[[16]byte]*Session),
		preHandshakeTimeout:     defaultPreHandshakeTimeout,
		preHandshakeMailTimeout: defaultPreHandshakeMailTimeout,
		maxPreHandshakeGlobal:   maxPreHandshakeGlobal,
		maxPreHandshakePerUser:  maxPreHandshakePerUser,
		maxSessionsPerUser:      defaultMaxSessionsPerUser,
		preHsByUser:             make(map[[8]byte]int),
		preHsConns:              make(map[io.Closer]preHsEntry),
		gcResetCh:               make(chan struct{}, 1),
		closed:                  make(chan struct{}),
	}
	go reg.gcLoop()
	return reg
}

// Close stops gcLoop and cleanly closes all active sessions and in-flight pre-handshake streams (AUD-14, AUD-20, XV-NC-01).
func (r *ServerRegistry) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.mu.Lock()
		all := make([]*Session, 0, len(r.sessions))
		for id, s := range r.sessions {
			all = append(all, s)
			delete(r.sessions, id)
		}
		preAll := make([]io.Closer, 0, len(r.preHsConns))
		for c := range r.preHsConns {
			preAll = append(preAll, c)
			delete(r.preHsConns, c)
		}
		clear(r.preHsByUser)
		r.preHsGlobal = 0
		r.mu.Unlock()
		for _, s := range all {
			_ = s.Close()
		}
		for _, c := range preAll {
			_ = c.Close()
		}
	})
	return nil
}

// SessionCount returns the number of active sessions tracked in the registry.
func (r *ServerRegistry) SessionCount() int {
	r.mu.Lock()
	n := len(r.sessions)
	r.mu.Unlock()
	return n
}

func (r *ServerRegistry) lookupResumeSecret(sid [16]byte) ([32]byte, bool) {
	r.mu.Lock()
	sess, ok := r.sessions[sid]
	r.mu.Unlock()
	if !ok || sess.IsClosed() {
		return [32]byte{}, false
	}
	sess.legMu.Lock()
	defer sess.legMu.Unlock()
	return sess.resSecret, sess.hasResSecret
}

func (r *ServerRegistry) lookupResumeSecrets(sid [16]byte) ([][32]byte, bool) {
	r.mu.Lock()
	sess, ok := r.sessions[sid]
	r.mu.Unlock()
	if !ok || sess.IsClosed() {
		return nil, false
	}
	sess.legMu.Lock()
	defer sess.legMu.Unlock()
	if !sess.hasResSecret {
		return nil, false
	}
	if sess.resSecretRingLen > 0 {
		out := make([][32]byte, sess.resSecretRingLen)
		copy(out, sess.resSecretRing[:sess.resSecretRingLen])
		return out, true
	}
	return [][32]byte{sess.resSecret}, true
}

// evictIdleLocked removes closed and idle sessions (EVEN WHEN len(s.legs) > 0, preventing 1024-idle-leg DoS!).
// Caller MUST hold r.mu.
func (r *ServerRegistry) evictIdleLocked(nowUnix int64) []*Session {
	zeroSec := int64(r.zeroLegTimeout.Seconds())
	if zeroSec < 1 {
		zeroSec = 1
	}
	idleSec := int64(r.idleTimeout.Seconds())
	if idleSec < 1 {
		idleSec = 1
	}
	var toClose []*Session
	for id, s := range r.sessions {
		last := s.lastActiveUnix.Load()
		age := nowUnix - last
		s.legMu.Lock()
		nLegs := len(s.legs)
		s.legMu.Unlock()
		evict := s.IsClosed() || (nLegs == 0 && age >= zeroSec) || (age >= idleSec)
		if evict {
			toClose = append(toClose, s)
			delete(r.sessions, id)
		}
	}
	return toClose
}

func (r *ServerRegistry) gcIntervalLocked() time.Duration {
	interval := 20 * time.Second
	if r.idleTimeout > 0 && r.idleTimeout/2 < interval {
		interval = r.idleTimeout / 2
	}
	if r.zeroLegTimeout > 0 && r.zeroLegTimeout/2 < interval {
		interval = r.zeroLegTimeout / 2
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	return interval
}

// SetIdleTimeouts configures idle session eviction intervals safely (under lock) and wakes gcLoop (MEM-P2-3!).
func (r *ServerRegistry) SetIdleTimeouts(idle, zeroLeg time.Duration) {
	r.mu.Lock()
	if idle > 0 {
		r.idleTimeout = idle
	}
	if zeroLeg > 0 {
		r.zeroLegTimeout = zeroLeg
	}
	r.mu.Unlock()
	select {
	case r.gcResetCh <- struct{}{}:
	default:
	}
}

func (r *ServerRegistry) gcLoop() {
	r.mu.Lock()
	interval := r.gcIntervalLocked()
	r.mu.Unlock()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-r.gcResetCh:
			r.mu.Lock()
			nextInt := r.gcIntervalLocked()
			toClose := r.evictIdleLocked(time.Now().Unix())
			r.mu.Unlock()
			t.Reset(nextInt)
			for _, s := range toClose {
				_ = s.Close()
			}
		case <-t.C:
			r.mu.Lock()
			toClose := r.evictIdleLocked(time.Now().Unix())
			r.mu.Unlock()
			for _, s := range toClose {
				_ = s.Close()
			}
		}
	}
}

func (r *ServerRegistry) verifyAndAttachSession(
	sid [16]byte,
	carrierName string,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
	cb []byte,
	uid [8]byte,
	hasUser bool,
	effectivePSK string,
) (*Session, bool, error) {
	var evicted []*Session
	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		return nil, false, io.ErrClosedPipe
	default:
	}
	sess, exists := r.sessions[sid]
	if exists {
		validateFn := r.onUserValidate
		r.mu.Unlock()
		if sess.IsClosed() {
			return nil, true, io.ErrClosedPipe
		}
		// v8.0 Phase A: Enforce strict cross-user session isolation on secondary leg attach!
		if sess.hasUser != hasUser || (hasUser && sess.userID != uid) {
			return nil, true, fmt.Errorf("conflux secondary leg cross-user attach rejected")
		}
		// XV-CP-02: Re-verify live user active status before attaching a new leg to an existing session.
		if hasUser && validateFn != nil && !validateFn(uid) {
			return nil, true, fmt.Errorf("conflux secondary leg rejected: user inactive")
		}
		// M-19 (OC-04): Secondary leg attach MUST prove knowledge of existing session's SessionMaster
		// in constant time! Rejects bearer-SID hijacking even by an attacker holding the shared PSK.
		if !hasAuth {
			return nil, true, fmt.Errorf("conflux secondary leg attach missing attachTag")
		}
		sess.legMu.Lock()
		hasMaster := sess.hasSessionMaster
		master := sess.sessionMaster
		hasPrev := sess.hasPrevSessionMaster
		prevMaster := sess.prevSessionMaster
		sess.legMu.Unlock()
		if !hasMaster {
			return nil, true, fmt.Errorf("conflux secondary leg attach before session master established")
		}
		want := helix_crypto.ComputeAttachTag(master, sid, attachNonce[:], cb)
		valid := subtle.ConstantTimeCompare(attachTag[:], want[:]) == 1
		if !valid && hasPrev {
			wantPrev := helix_crypto.ComputeAttachTag(prevMaster, sid, attachNonce[:], cb)
			valid = subtle.ConstantTimeCompare(attachTag[:], wantPrev[:]) == 1
		}
		if !valid {
			return nil, true, fmt.Errorf("conflux secondary leg attachTag verification failed")
		}
		if r.rc != nil {
			scopeKey := "s:" + hex.EncodeToString(sid[:8])
			if hasUser {
				scopeKey = "u:" + hex.EncodeToString(uid[:])
			}
			if !r.rc.CheckAndAddScoped(scopeKey, attachNonce, time.Now().Unix()) {
				return nil, true, fmt.Errorf("conflux secondary leg attachNonce replay rejected")
			}
		}
		return sess, true, nil
	}

	// v8.1.1: If the client explicitly set attachV2FlagAuth (proving it expects an EXISTING session,
	// i.e., Leg 2+ after a temporary drop or server restart/eviction), NEVER silently create a brand-new
	// session at rxNext=1! Signal ErrSessionExpired so the client immediately auto-resets to a clean session.
	if hasAuth {
		r.mu.Unlock()
		return nil, false, ErrSessionExpired
	}

	if hasUser && r.onUserValidate != nil && !r.onUserValidate(uid) {
		r.mu.Unlock()
		return nil, false, fmt.Errorf("conflux session rejected: user inactive")
	}

	if len(r.sessions) >= maxRegistrySessions {
		evicted = r.evictIdleLocked(time.Now().Unix())
	}

	if len(r.sessions) >= maxRegistrySessions {
		r.mu.Unlock()
		for _, s := range evicted {
			_ = s.Close()
		}
		return nil, false, fmt.Errorf("conflux server session limit (%d) reached", maxRegistrySessions)
	}
	// CF-15: Enforce a sane default per-user session ceiling so a single tenant with MaxConns=0
	// cannot exhaust global maxRegistrySessions (1024) across all tenants.
	if hasUser && r.maxSessionsPerUser > 0 {
		countForUser := func() int {
			n := 0
			for _, existing := range r.sessions {
				if existing.hasUser && existing.userID == uid && !existing.IsClosed() {
					n++
				}
			}
			return n
		}
		if countForUser() >= r.maxSessionsPerUser {
			evicted = append(evicted, r.evictIdleLocked(time.Now().Unix())...)
			if countForUser() >= r.maxSessionsPerUser {
				r.mu.Unlock()
				for _, s := range evicted {
					_ = s.Close()
				}
				return nil, false, fmt.Errorf("conflux per-user default session cap (%d) reached", r.maxSessionsPerUser)
			}
		}
	}
	acquireFn := r.onUserAcquire
	releaseFn := r.onUserRelease
	onCloseFn := r.onSessionClose
	if hasUser && acquireFn != nil && !acquireFn(uid) {
		r.mu.Unlock()
		for _, s := range evicted {
			_ = s.Close()
		}
		return nil, false, fmt.Errorf("conflux per-user session limit reached")
	}
	sessPSK := effectivePSK
	if sessPSK == "" {
		sessPSK = r.psk
	}
	sessCfg := r.cfg
	if isHighLatencyMailCarrier(carrierName) {
		// Whitelist IMAP Drafts legs have ~0.5-3s RTT and internal parallel APPEND batching:
		// disable 2s StallBreaker false kills, decoy Maybenot cover drafts, and tight RTOs.
		sessCfg.EnableMaybenot = false
		sessCfg.EnableSplitPath = false
		sessCfg.EnableCrossPathRLNC = false
		sessCfg.EnableSTORM = false
		sessCfg.RTOMin = 3 * time.Second
		sessCfg.PongTimeout = 45 * time.Second
		sessCfg.StallTimeout = 45 * time.Second
		if sessCfg.StreamReceiveWindow < 4*1024*1024 {
			sessCfg.StreamReceiveWindow = 4 * 1024 * 1024
		}
	}
	sess = newSession(sid, true, sessPSK, r.opts, sessCfg, nil)
	sess.userID = uid
	sess.hasUser = hasUser
	sess.onClose = func() {
		if hasUser && releaseFn != nil {
			releaseFn(uid)
		}
		if onCloseFn != nil {
			onCloseFn(sid)
		}
	}
	r.sessions[sid] = sess
	r.mu.Unlock()
	for _, s := range evicted {
		_ = s.Close()
	}
	return sess, false, nil
}

func (r *ServerRegistry) startAcceptPumpOnce(sess *Session) {
	if r.onStream != nil && sess.acceptStarted.CompareAndSwap(false, true) {
		go func(s *Session) {
			for {
				st, err := s.AcceptStream()
				if err != nil {
					return
				}
				go r.onStream(st)
			}
		}(sess)
	}
}

func (r *ServerRegistry) HandleCarrierLeg(raw io.ReadWriteCloser, carrierName string) error {
	select {
	case <-r.closed:
		_ = raw.Close()
		return io.ErrClosedPipe
	default:
	}

	legCB := resolveLegCB(raw, r.opts)
	var (
		authUID     [8]byte
		authSecret  string
		hasAuthUser bool
	)
	// CF-03 / XV-NC-03: Never treat outer ZTB Hop-2 bridge relay credentials as the inner end-user identity!
	if !isBridgeRelayTransport(raw) {
		authUID, authSecret, hasAuthUser = extractAuthenticatedUser(raw)
	}
	effectivePSK := r.psk
	if hasAuthUser && authSecret != "" {
		effectivePSK = authSecret
	}

	// XV-NC-01 + R2-NC-02: Enforce bounded global & per-user pre-handshake semaphore, track raw by authUID
	// for instant KickUser cancellation through BOTH handshake and fallback attach phases, and enforce strict deadlines!
	hsTimeout, preErr := r.acquirePreHandshake(raw, authUID, hasAuthUser, carrierName)
	if preErr != nil {
		_ = raw.Close()
		return preErr
	}
	defer r.releasePreHandshake(raw)

	// DPI-P0-3 + M-19: Handle authenticated opAttachV2 folded directly inside HLX8/HLC8 ClientHello ->
	// embed opAttachOKV2 directly inside ServerHello (ZERO 2nd-RTT attach fingerprint!).
	var (
		foldedDone    bool
		foldedExists  bool
		foldedExpired bool
		foldedSID     [16]byte
		foldedLastRx  uint64
		foldedSess    *Session
	)
	hsOpts := r.opts
	hsOpts.OnUserAuthenticated = func(uid [8]byte, sec string) error {
		if hasAuthUser && authUID != uid {
			return fmt.Errorf("conflux r4-wire cross-user mismatch")
		}
		r.mu.Lock()
		validateFn := r.onUserValidate
		r.mu.Unlock()
		if validateFn != nil && !validateFn(uid) {
			return fmt.Errorf("conflux r4-wire rejected: user inactive")
		}
		if uerr := r.updatePreHandshakeUser(raw, uid); uerr != nil {
			return uerr
		}
		authUID = uid
		authSecret = sec
		hasAuthUser = true
		effectivePSK = sec
		return nil
	}
	hsOpts.OnHandshakePayload = func(cliPay []byte) ([]byte, error) {
		sid, cliLastRx, cliConsumed, cliStreamWin, cliSessWin, hasAuth, attachNonce, attachTag, ok := decodeAttachV2Payload(cliPay)
		if !ok {
			return nil, nil
		}
		sess, exists, aerr := r.verifyAndAttachSession(sid, carrierName, hasAuth, attachNonce, attachTag, legCB, authUID, hasAuthUser, effectivePSK)
		if aerr != nil {
			if errors.Is(aerr, ErrSessionExpired) {
				foldedExpired = true
				return []byte{opAttachExpired}, nil
			}
			return nil, aerr
		}
		if cliStreamWin >= minReceiveWindow && cliSessWin >= minReceiveWindow {
			sess.onPeerSessionWindowUpdate(cliConsumed, cliSessWin, cliStreamWin)
		}
		foldedDone = true
		foldedExists = exists
		foldedSID = sid
		foldedLastRx = cliLastRx
		foldedSess = sess
		return encodeAttachOKV2(
			sess.lastContiguousRx(),
			sess.rxSessionConsumed.Load(),
			uint32(sess.cfg.StreamReceiveWindow),
			sess.rxSessionWindow.Load(),
			0,
		), nil
	}

	dlConn, hasDL := raw.(interface{ SetReadDeadline(time.Time) error })
	wdlConn, hasWDL := raw.(interface{ SetWriteDeadline(time.Time) error })
	if hsTimeout > 0 {
		dl := time.Now().Add(hsTimeout)
		if hasDL {
			_ = dlConn.SetReadDeadline(dl)
		}
		if hasWDL {
			_ = wdlConn.SetWriteDeadline(dl)
		}
	}
	var hsFinished atomic.Bool
	var hsWatchdog *time.Timer
	if hsTimeout > 0 {
		hsWatchdog = time.AfterFunc(hsTimeout, func() {
			if hsFinished.CompareAndSwap(false, true) {
				_ = raw.Close()
			}
		})
	}

	hs, resumedSID, isZeroRTT, err := helix_crypto.ServerHandshakeOrResumeMulti(raw, effectivePSK, r.rc, r.lookupResumeSecrets, hsOpts)
	timedOut := false
	if hsWatchdog != nil {
		timedOut = !hsFinished.CompareAndSwap(false, true)
		hsWatchdog.Stop()
	}
	if hsTimeout > 0 {
		if hasDL {
			_ = dlConn.SetReadDeadline(time.Time{})
		}
		if hasWDL {
			_ = wdlConn.SetWriteDeadline(time.Time{})
		}
	}

	if err == nil && timedOut {
		err = fmt.Errorf("conflux pre-handshake timeout")
	}
	if err != nil {
		// Clean up newly created session if HLX8 ServerHello write failed before leg registration.
		if foldedDone && !foldedExists && foldedSess != nil {
			r.cleanupOrphanSession(foldedSID, foldedSess)
		}
		if hs != nil {
			_ = hs.Close()
		} else {
			_ = raw.Close()
		}
		return err
	}
	if foldedExpired {
		_ = hs.Close()
		return ErrSessionExpired
	}

	initRTTUs := int64(50_000)
	if isHighLatencyMailCarrier(carrierName) {
		initRTTUs = 600_000
	}
	if isZeroRTT {
		r.mu.Lock()
		sess, exists := r.sessions[resumedSID]
		validateFn := r.onUserValidate
		r.mu.Unlock()
		if !exists || sess.IsClosed() {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt session expired")
		}
		// XV-CP-05: Verified canonical HLR7 0-RTT proves session resSecret over srvStaticPub+ssES0
		// even on anonymous outer carriers (ZTB/Mail) where outer AuthenticatedUser is absent.
		// Derive authUID from the authenticated session and enforce live userValidator below!
		isHLR7 := strings.HasPrefix(hs.Info().PQAlgo, "0RTT-HLR7-")
		if isHLR7 && sess.hasUser && !hasAuthUser {
			authUID = sess.userID
			hasAuthUser = true
			if uerr := r.updatePreHandshakeUser(raw, authUID); uerr != nil {
				_ = hs.Close()
				return uerr
			}
		}
		if sess.hasUser != hasAuthUser || (hasAuthUser && sess.userID != authUID) {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt cross-user resume rejected")
		}
		// XV-CP-02 + XV-CP-05: Re-verify live user active status before attaching a 0-RTT leg!
		if hasAuthUser && validateFn != nil && !validateFn(authUID) {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt resume rejected: user inactive")
		}
		// M-20 + v8.1.1: Push ratcheted resumption secret into bounded 4-slot ring!
		if nextRes := hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
			sess.legMu.Lock()
			sess.setResSecretLocked(nextRes)
			sess.legMu.Unlock()
		}
		// AUD-15: NO immediate SendPrekeys burst on 0-RTT leg attach! Prekeys trickle lazily after >2.5-5s in txLegLoop.
		sess.ZeroRTTResumes.Add(1)
		r.startAcceptPumpOnce(sess)
		if !r.releasePreHandshake(raw) {
			_ = hs.Close()
			return io.ErrClosedPipe
		}
		legDone := sess.registerLeg(hs, carrierName, true, 0, false, initRTTUs)
		<-legDone
		return nil
	}

	if foldedDone && foldedSess != nil {
		sess := foldedSess
		newRes := hs.GetResumptionSecret()
		newMaster := hs.GetSessionMaster()
		if newMaster == ([32]byte{}) {
			newMaster = newRes
		}
		sess.legMu.Lock()
		sess.setResSecretLocked(newRes)
		master, myEpoch := sess.recordSessionMasterLocked(newMaster)
		sess.legMu.Unlock()

		if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
			sess.maybenot.Reseed(master, foldedSID)
		}
		// M-22: Use atomic acceptStarted so concurrent folded-attach legs NEVER drop or double-start AcceptStream!
		r.startAcceptPumpOnce(sess)
		if !r.releasePreHandshake(raw) {
			if !foldedExists {
				r.cleanupOrphanSession(foldedSID, sess)
			}
			_ = hs.Close()
			return io.ErrClosedPipe
		}
		// XV-NC-04: Register the leg BEFORE firing onSessionMaster so sess.ActiveCarrier() and
		// sess.HasCarrier("mail") are already populated on Leg 1!
		legDone := sess.registerLeg(hs, carrierName, false, foldedLastRx, false, initRTTUs)
		if sess.SessionMasterEpoch() == myEpoch {
			r.fireSessionMaster(sess, master, carrierName)
		}
		<-legDone
		return nil
	}

	// Fallback wire path: read opAttachV2 (0xA3) or legacy opAttach (0xA1) AND write attach reply
	// under strict read+write deadlines + watchdog while keeping pre-handshake semaphore & KickUser tracking held (M-22 / XV-NC-01 / R2-NC-02)!
	attachTimeout := legacyAttachReadTimeout
	if isHighLatencyMailCarrier(carrierName) && attachTimeout < 30*time.Second {
		attachTimeout = 30 * time.Second
	}
	attachDeadline := time.Now().Add(attachTimeout)
	if hasDL {
		_ = dlConn.SetReadDeadline(attachDeadline)
	}
	if hasWDL {
		_ = wdlConn.SetWriteDeadline(attachDeadline)
	}
	var attachFinished atomic.Bool
	attachWatchdog := time.AfterFunc(attachTimeout, func() {
		if attachFinished.CompareAndSwap(false, true) {
			_ = raw.Close()
		}
	})
	var attachCleared atomic.Bool
	clearAttachDeadline := func() {
		if !attachCleared.CompareAndSwap(false, true) {
			return
		}
		attachFinished.Store(true)
		attachWatchdog.Stop()
		if hasDL {
			_ = dlConn.SetReadDeadline(time.Time{})
		}
		if hasWDL {
			_ = wdlConn.SetWriteDeadline(time.Time{})
		}
	}
	defer clearAttachDeadline()

	var opByte [1]byte
	if _, err := io.ReadFull(hs, opByte[:]); err != nil {
		clearAttachDeadline()
		_ = hs.Close()
		return fmt.Errorf("conflux server read attach: %w", err)
	}
	var sid [16]byte
	var cliLastRx, cliConsumed uint64
	var cliStreamWin, cliSessWin uint32
	var hasAuth bool
	var attachNonce [attachNonceLen]byte
	var attachTag [attachTagLen]byte
	isAttachV2 := false
	switch opByte[0] {
	case opAttachV2:
		isAttachV2 = true
		var body [42]byte
		if _, err := io.ReadFull(hs, body[:]); err != nil {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux server read attach v2: %w", err)
		}
		copy(sid[:], body[0:16])
		cliLastRx = binary.BigEndian.Uint64(body[16:24])
		cliConsumed = binary.BigEndian.Uint64(body[24:32])
		cliStreamWin = binary.BigEndian.Uint32(body[32:36])
		cliSessWin = binary.BigEndian.Uint32(body[36:40])
		rawPad := binary.BigEndian.Uint16(body[40:42])
		hasAuth = (rawPad & attachV2FlagAuth) != 0
		padLen := int(rawPad &^ attachV2FlagAuth)
		if padLen > maxAttachPadBytes {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux attach v2 pad too large: %d", padLen)
		}
		if hasAuth {
			var authBuf [attachNonceLen + attachTagLen]byte
			if _, err := io.ReadFull(hs, authBuf[:]); err != nil {
				clearAttachDeadline()
				_ = hs.Close()
				return fmt.Errorf("conflux server read attach v2 auth: %w", err)
			}
			copy(attachNonce[:], authBuf[:attachNonceLen])
			copy(attachTag[:], authBuf[attachNonceLen:])
		}
		if padLen > 0 {
			var discard [maxAttachPadBytes]byte
			if _, err := io.ReadFull(hs, discard[:padLen]); err != nil {
				clearAttachDeadline()
				_ = hs.Close()
				return fmt.Errorf("conflux server read attach v2 pad: %w", err)
			}
		}
	case opAttach:
		var body [32]byte
		if _, err := io.ReadFull(hs, body[:]); err != nil {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux server read attach v1: %w", err)
		}
		copy(sid[:], body[0:16])
		cliLastRx = binary.BigEndian.Uint64(body[16:24])
		cliStreamWin = binary.BigEndian.Uint32(body[24:28])
		cliSessWin = binary.BigEndian.Uint32(body[28:32])
	default:
		clearAttachDeadline()
		_ = hs.Close()
		return fmt.Errorf("conflux bad attach op 0x%x", opByte[0])
	}

	wireCB := hs.ChannelBinding()
	if len(wireCB) == 0 {
		wireCB = legCB
	}
	sess, exists, aerr := r.verifyAndAttachSession(sid, carrierName, hasAuth, attachNonce, attachTag, wireCB, authUID, hasAuthUser, effectivePSK)
	if aerr != nil {
		if errors.Is(aerr, ErrSessionExpired) {
			if hasWDL {
				_ = wdlConn.SetWriteDeadline(time.Now().Add(attachTimeout))
			}
			_, _ = hs.Write([]byte{opAttachExpired})
		}
		clearAttachDeadline()
		_ = hs.Close()
		return aerr
	}

	if cliStreamWin >= minReceiveWindow && cliSessWin >= minReceiveWindow {
		sess.onPeerSessionWindowUpdate(cliConsumed, cliSessWin, cliStreamWin)
	}

	newRes := hs.GetResumptionSecret()
	newMaster := hs.GetSessionMaster()
	if newMaster == ([32]byte{}) {
		newMaster = newRes
	}
	sess.legMu.Lock()
	sess.setResSecretLocked(newRes)
	master, myEpoch := sess.recordSessionMasterLocked(newMaster)
	sess.legMu.Unlock()

	if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
		sess.maybenot.Reseed(master, sid)
	}

	r.startAcceptPumpOnce(sess)

	// R2-NC-02: Enforce write deadline + active attachWatchdog across fallback attach reply write!
	if hasWDL {
		_ = wdlConn.SetWriteDeadline(time.Now().Add(attachTimeout))
	}
	if isAttachV2 {
		repPad := sampleAttachPadLen(false, r.opts.DisableCellQuantize)
		rep := encodeAttachOKV2(
			sess.lastContiguousRx(),
			sess.rxSessionConsumed.Load(),
			uint32(sess.cfg.StreamReceiveWindow),
			sess.rxSessionWindow.Load(),
			repPad,
		)
		if _, err := hs.Write(rep); err != nil {
			// CF-14: Clean up newly created 0-leg session if fallback attach reply write fails!
			if !exists {
				r.cleanupOrphanSession(sid, sess)
			}
			clearAttachDeadline()
			_ = hs.Close()
			return err
		}
	} else {
		// Legacy opAttachOK (17B): [1B op][8B lastRx][4B streamRxWin][4B sessionRxWin]
		var rep [1 + 8 + 4 + 4]byte
		rep[0] = opAttachOK
		binary.BigEndian.PutUint64(rep[1:9], sess.lastContiguousRx())
		binary.BigEndian.PutUint32(rep[9:13], uint32(sess.cfg.StreamReceiveWindow))
		binary.BigEndian.PutUint32(rep[13:17], sess.rxSessionWindow.Load())
		if _, err := hs.Write(rep[:]); err != nil {
			if !exists {
				r.cleanupOrphanSession(sid, sess)
			}
			clearAttachDeadline()
			_ = hs.Close()
			return err
		}
	}
	clearAttachDeadline()
	// AUD-15: Removed immediate burst of 4 unmorphed SendPrekeys on connect!
	// Server legs emit 1 prekey lazily inside regular morphed cmdDATA traffic strictly after >2.5-5s prefix.

	if !r.releasePreHandshake(raw) {
		if !exists {
			r.cleanupOrphanSession(sid, sess)
		}
		_ = hs.Close()
		return io.ErrClosedPipe
	}
	// XV-NC-04: Register the leg BEFORE firing onSessionMaster so sess.ActiveCarrier() and
	// sess.HasCarrier("mail") are already populated on Leg 1!
	legDone := sess.registerLeg(hs, carrierName, false, cliLastRx, false, initRTTUs)
	if sess.SessionMasterEpoch() == myEpoch {
		r.fireSessionMaster(sess, master, carrierName)
	}
	<-legDone
	return nil
}
