package conflux

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/fep"
	"sync"
	"time"
)

// =============================================================================
// SERVER REGISTRY (Idle Session/Leg Eviction + Clean Close() — AUD-14 & AUD-20!)
// =============================================================================

type ServerRegistry struct {
	psk            string
	rc             *fep.ReplayCache
	opts           helix_crypto.Options
	cfg            SessionConfig
	onStream       func(io.ReadWriteCloser)
	idleTimeout    time.Duration
	zeroLegTimeout time.Duration

	mu              sync.Mutex
	sessions        map[[16]byte]*Session
	onUserAcquire   func([8]byte) bool
	onUserRelease   func([8]byte)
	onSessionMaster func(sess *Session, master [32]byte)
	onSessionClose  func(sid [16]byte)
	gcResetCh       chan struct{} // MEM-P2-3: wakes gcLoop immediately on SetIdleTimeouts()
	closed          chan struct{}
	closeOnce       sync.Once
}

type authenticatedUserProvider interface {
	AuthenticatedUser() (userID [8]byte, userSecret string, ok bool)
}

func extractAuthenticatedUser(raw any) ([8]byte, string, bool) {
	cur := raw
	for i := 0; i < 8 && cur != nil; i++ {
		if a, ok := cur.(authenticatedUserProvider); ok {
			if uid, sec, valid := a.AuthenticatedUser(); valid {
				return uid, sec, true
			}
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

// SetSessionLifecycleHooks configures optional hooks fired when a session establishes/rotates its
// SessionMaster and when a session closes (used by Phase C UDP-Sidecar token binding).
func (r *ServerRegistry) SetSessionLifecycleHooks(onMaster func(*Session, [32]byte), onClose func([16]byte)) {
	r.mu.Lock()
	r.onSessionMaster = onMaster
	r.onSessionClose = onClose
	r.mu.Unlock()
}

// KickUser immediately disconnects and evicts all active Conflux sessions belonging to userID.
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
	r.mu.Unlock()
	for _, s := range victims {
		_ = s.Close()
	}
	return len(victims)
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
		psk:            psk,
		rc:             fep.NewReplayCache(),
		opts:           opts,
		cfg:            cfg,
		onStream:       onStream,
		idleTimeout:    defaultServerIdleTimeout,
		zeroLegTimeout: defaultServerZeroLegTimeout,
		sessions:       make(map[[16]byte]*Session),
		gcResetCh:      make(chan struct{}, 1),
		closed:         make(chan struct{}),
	}
	go reg.gcLoop()
	return reg
}

// Close stops gcLoop and cleanly closes all active sessions in the registry (AUD-14 & AUD-20!).
func (r *ServerRegistry) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.mu.Lock()
		all := make([]*Session, 0, len(r.sessions))
		for id, s := range r.sessions {
			all = append(all, s)
			delete(r.sessions, id)
		}
		r.mu.Unlock()
		for _, s := range all {
			_ = s.Close()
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
		r.mu.Unlock()
		if sess.IsClosed() {
			return nil, true, io.ErrClosedPipe
		}
		// v8.0 Phase A: Enforce strict cross-user session isolation on secondary leg attach!
		if sess.hasUser != hasUser || (hasUser && sess.userID != uid) {
			return nil, true, fmt.Errorf("conflux secondary leg cross-user attach rejected")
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
		if r.rc != nil && !r.rc.CheckAndAdd(attachNonce) {
			return nil, true, fmt.Errorf("conflux secondary leg attachNonce replay rejected")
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

	if len(r.sessions) >= maxRegistrySessions {
		evicted = r.evictIdleLocked(time.Now().Unix())
	}
	// v8.1.1: If the client explicitly set attachV2FlagAuth (proving it expects an EXISTING session,
	// i.e., Leg 2+ after a temporary drop or server restart/eviction), NEVER silently create a brand-new
	// session at rxNext=1! Signal ErrSessionExpired so the client immediately auto-resets to a clean session.
	if hasAuth {
		r.mu.Unlock()
		return nil, false, ErrSessionExpired
	}

	if len(r.sessions) >= maxRegistrySessions {
		r.mu.Unlock()
		for _, s := range evicted {
			_ = s.Close()
		}
		return nil, false, fmt.Errorf("conflux server session limit (%d) reached", maxRegistrySessions)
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
	authUID, authSecret, hasAuthUser := extractAuthenticatedUser(raw)
	effectivePSK := r.psk
	if hasAuthUser && authSecret != "" {
		effectivePSK = authSecret
	}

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

	hs, resumedSID, isZeroRTT, err := helix_crypto.ServerHandshakeOrResumeMulti(raw, effectivePSK, r.rc, r.lookupResumeSecrets, hsOpts)
	if err != nil {
		// Clean up newly created session if HLX8 ServerHello write failed before leg registration.
		if foldedDone && !foldedExists && foldedSess != nil && foldedSess.ActiveLegCount() == 0 {
			r.mu.Lock()
			if cur, ok := r.sessions[foldedSID]; ok && cur == foldedSess && cur.ActiveLegCount() == 0 {
				delete(r.sessions, foldedSID)
			} else {
				foldedSess = nil
			}
			r.mu.Unlock()
			if foldedSess != nil {
				_ = foldedSess.Close()
			}
		}
		_ = raw.Close()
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
		r.mu.Unlock()
		if !exists || sess.IsClosed() {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt session expired")
		}
		if sess.hasUser != hasAuthUser || (hasAuthUser && sess.userID != authUID) {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt cross-user resume rejected")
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
		if newMaster != ([32]byte{}) {
			if sess.hasSessionMaster && sess.sessionMaster != newMaster {
				sess.prevSessionMaster = sess.sessionMaster
				sess.hasPrevSessionMaster = true
			}
			sess.sessionMaster = newMaster
			sess.hasSessionMaster = true
		}
		master := sess.sessionMaster
		sess.legMu.Unlock()
		r.mu.Lock()
		onMasterFn := r.onSessionMaster
		r.mu.Unlock()
		if onMasterFn != nil && master != ([32]byte{}) {
			onMasterFn(sess, master)
		}

		if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
			sess.maybenot.Reseed(master, foldedSID)
		}
		// M-22: Use atomic acceptStarted so concurrent folded-attach legs NEVER drop or double-start AcceptStream!
		r.startAcceptPumpOnce(sess)
		legDone := sess.registerLeg(hs, carrierName, false, foldedLastRx, false, initRTTUs)
		<-legDone
		return nil
	}

	// Fallback wire path: read opAttachV2 (0xA3) or legacy opAttach (0xA1) under strict read deadline (M-22)!
	attachTimeout := legacyAttachReadTimeout
	if isHighLatencyMailCarrier(carrierName) && attachTimeout < 30*time.Second {
		attachTimeout = 30 * time.Second
	}
	dlConn, hasDL := raw.(interface{ SetReadDeadline(time.Time) error })
	if hasDL {
		_ = dlConn.SetReadDeadline(time.Now().Add(attachTimeout))
	}
	clearAttachDeadline := func() {
		if hasDL {
			_ = dlConn.SetReadDeadline(time.Time{})
		}
	}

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
	clearAttachDeadline()

	wireCB := hs.ChannelBinding()
	if len(wireCB) == 0 {
		wireCB = legCB
	}
	sess, _, aerr := r.verifyAndAttachSession(sid, carrierName, hasAuth, attachNonce, attachTag, wireCB, authUID, hasAuthUser, effectivePSK)
	if aerr != nil {
		if errors.Is(aerr, ErrSessionExpired) {
			_, _ = hs.Write([]byte{opAttachExpired})
		}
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
	if newMaster != ([32]byte{}) {
		if sess.hasSessionMaster && sess.sessionMaster != newMaster {
			sess.prevSessionMaster = sess.sessionMaster
			sess.hasPrevSessionMaster = true
		}
		sess.sessionMaster = newMaster
		sess.hasSessionMaster = true
	}
	master := sess.sessionMaster
	sess.legMu.Unlock()
	r.mu.Lock()
	onMasterFn := r.onSessionMaster
	r.mu.Unlock()
	if onMasterFn != nil && master != ([32]byte{}) {
		onMasterFn(sess, master)
	}

	if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
		sess.maybenot.Reseed(master, sid)
	}

	r.startAcceptPumpOnce(sess)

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
			_ = hs.Close()
			return err
		}
	}
	// AUD-15: Removed immediate burst of 4 unmorphed SendPrekeys on connect!
	// Server legs emit 1 prekey lazily inside regular morphed cmdDATA traffic strictly after >2.5-5s prefix.

	legDone := sess.registerLeg(hs, carrierName, false, cliLastRx, false, initRTTUs)
	<-legDone
	return nil
}
