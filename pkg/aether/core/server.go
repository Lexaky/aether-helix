package core

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/xhttp_carrier"
	"strings"
	"sync"
	"time"
)

type httpConnUserKey struct{}

type httpConnUserVal struct {
	userID     [8]byte
	userSecret string
}

// makeHTTPRequestUserResolver returns a UserResolver for H2Connect HTTP requests that re-verifies
// userStore.LookupSecret(v.userID) in constant time on EVERY HTTP request (CO-02 / XV-CP-02)
// so a revoked or rotated user cannot reuse an already-open HTTP/2 connection!
func makeHTTPRequestUserResolver(userStore *users.Store) func(r *http.Request) ([8]byte, string, bool) {
	return func(r *http.Request) ([8]byte, string, bool) {
		if r == nil {
			return [8]byte{}, "", false
		}
		v, ok := r.Context().Value(httpConnUserKey{}).(httpConnUserVal)
		if !ok || v.userSecret == "" {
			return [8]byte{}, "", false
		}
		if userStore != nil {
			liveSecret, active := userStore.LookupSecret(v.userID)
			if !active || subtle.ConstantTimeCompare([]byte(liveSecret), []byte(v.userSecret)) != 1 {
				return [8]byte{}, "", false
			}
			userStore.TouchLastSeen(v.userID)
			return v.userID, liveSecret, true
		}
		return v.userID, v.userSecret, true
	}
}

func extractHTTPRequestUser(r *http.Request) ([8]byte, string, bool) {
	return makeHTTPRequestUserResolver(nil)(r)
}

// ServerConfig configures the unified Aether-Helix v7.5 multi-carrier server.
type ServerConfig struct {
	PublicIP                  string                // Public IP (used by optional full_carriers WebRTC ICE)
	TCPPort                   int                   // Unified HTTPS/HTTP2 port (default 443; explicit overrides e.g. 8443 honored)
	UDPSidecarPort            int                   // Phase C: Lightweight stateless UDP-Sidecar port (0 = same as TCPPort; <0 = disabled)
	XHTTPPath                 string                // Phase D: CDN Split-HTTP base path (default "/api/v2/xhttp")
	XHTTPOriginAddr           string                // Phase D: Optional local HTTP origin listener (e.g. "127.0.0.1:8080") for Caddy/Nginx/Cloudflare Tunnel
	MailCarrier               mail_carrier.Config   // Whitelist Mode: Optional IMAP4rev1 Drafts listener (enabled when Username+Password set)
	MailCarriers              []mail_carrier.Config // Whitelist Mode: Optional multiple simultaneous IMAP mailboxes (e.g. Yandex + Rambler)
	QUICPort                  int                   // Optional MASQUE QUIC UDP port (full_carriers tag)
	RTCPort                   int                   // Optional Obscura-RTP WebRTC UDP port (full_carriers tag)
	WATMPort                  int                   // Optional WATER WASM TCP port (full_carriers tag)
	WATMPath                  string                // Optional .wasm WATM module path (full_carriers tag)
	PSK                       string                // Pre-shared key (legacy single-PSK or fallback when UserStore is also set)
	AdminPSK                  string                // Dedicated admin PSK for /api/v1/diag, /api/v1/telemetry/stats, /api/v1/probe (CO-02; falls back to PSK only when !DisableLegacyPSK)
	BridgeRelayPSK            string                // Dedicated bridge relay PSK authorizing ZTB v2 FlagBridgeRelay on Reality listener (CF-03 / XV-CP-03 / RL-14)
	AllowBridgeRelay          func(userID [8]byte, hasUser bool) bool // Optional bridge relay authorization callback on Reality listener (XV-CP-03)
	UsersFile                 string                // Optional path to users.json for v8.0 O(1) per-user accounts + hot-reload
	UserStore                 *users.Store          // Optional pre-constructed in-memory/file UserStore (supersedes UsersFile when set)
	DisableLegacyPSK          bool                  // When true, reject legacy single-PSK auth UNCONDITIONALLY (requires UserStore/UsersFile, CO-02)
	ServerStaticSeed          []byte                // Independent 32-byte server static X25519 seed (AUD-08; generated if nil)
	PrevServerStaticSeed      []byte                // §7.6: Optional previous 32-byte server static seed accepted during rotation grace period
	NextServerStaticPub       []byte                // §7.6: Optional next 32-byte static pubkey advertised in SignedServerStatement before cutover
	NextKeyGraceUntil         int64                 // §7.6: Unix timestamp until which both old and next static keys are accepted
	LatestClientVersion       string                // §6.4: Optional signed latest client version advertised as notice-only update banner
	ReleaseURL                string                // §6.4: Optional signed https:// release URL paired with LatestClientVersion
	AllowedShortIDs           [][8]byte             // Optional per-user allowed 8-byte Reality ShortIDs (empty allows default [8]byte{})
	IdentityKeyPath           string                // Optional file path (mode 0600) to persist ServerStaticSeed
	RequireExplicitServerKey  bool                  // Strict server static key enforcement (default true when seed is present)
	AllowPSKServerKeyFallback bool                  // Opt-in test-only escape hatch allowing PSK-derived server key fallback
	SNI                       string                // Certificate CommonName/SAN (defaults to RealityDonor host)
	AllowedSNIs               []string              // Optional additional SNIs permitted for authenticated Reality handshakes
	RealityDonor              string                // Real TLS 1.3 donor host:port for unauthenticated probers
	DonorAuto                 bool                  // Enable automatic nearby TLS 1.3+H2 donor selection
	DonorCandidates           []string              // Optional rotating candidate donor hosts (default: curated 0x1301 ParityCompatible pool)
	DonorPool                 *reality.DonorPool    // Optional explicit DonorPool (supersedes DonorCandidates when set)
	DonorRotationInterval     time.Duration         // Optional donor rotation/parity refresh interval (0 = randomized 6-12h)
	AnonPQRotateInterval      time.Duration         // Optional R4 ML-KEM-768 anonymity key rotation interval (0 = 6h, <0 disables auto-rotate)
	RequireXHTTPR4            bool                  // R2-NC-19: Reject non-R4 XHTTP Bearer tokens when AnonPQRing is active
	AllowEpoch0SNIFallback    bool                  // R2-NC-28: Opt-in indefinite Epoch-0 SNI grace (default false bounds Epoch-0 strictly)
	ManifestWitnessKeys       []ed25519.PrivateKey  // Optional R5 independent witness Ed25519 co-signing keys for SignedServerStatement
	StealthProfile            string                // "balanced" (default) | "daita-max"
	AnyTLSPaddingScheme       string                // Optional Stage 2 AnyTLS v2 server-pushed PaddingScheme
	AllowPrivateForTest       bool                  // ONLY for local loopback unit tests; MUST stay false in production (AUD-02)
	HTTP1IdleTimeout          time.Duration         // CO-04: Optional idle keep-alive deadline for HTTP/1.1 connections (default 120s; keeps httpSrv.IdleTimeout=0 for MEM-P1-1)
	VideoFPSPkt               int                   // Optional Obscura-FEC packets per 33ms frame (default 5)
	DiagLogPath               string                // Rotating JSONL diagnostic log file path (optional)
	TelemetryDir              string                // Optional R0 multi-day wire-trace & DPI telemetry directory (empty disables)
}

const (
	// maxServerManifestChainLinks retains a rolling 32-epoch (~8 days at 6h rotation) signed
	// chain-link window so offline clients bridge multi-epoch jumps cleanly (R2-NC-28 / CR-05).
	maxServerManifestChainLinks = 32
	// defaultEpoch0SNIGraceWindow bounds offline-provisioned Epoch-0 SNI fallback for unsynced users (R2-NC-28).
	defaultEpoch0SNIGraceWindow = 24 * time.Hour
)

type userManifestCacheKey struct {
	uid    [8]byte
	epoch  uint64
	isMail bool
}

type userManifestChainKey struct {
	uid    [8]byte
	isMail bool
}

type userManifestChainState struct {
	lastEpoch uint64
	lastHash  [32]byte
	links     []helix_crypto.ManifestChainLink
}

type Server struct {
	cfg                ServerConfig
	ctx                context.Context
	cancel             context.CancelFunc
	startedAt          time.Time
	bgWG               sync.WaitGroup // R2-NC-32: tracks background lifecycle goroutines prior to seed wipe
	httpSrv            *http.Server
	http1Idle          *http1IdleTracker // CO-04: enforces bounded HTTP/1.1 keep-alive idle deadline without setting httpSrv.IdleTimeout
	realityLn          *reality.Listener
	opt                *optServerCarriers
	helixReg           *conflux.ServerRegistry
	udpSidecar         *udpsidecar.Server
	xhttpSrv           *xhttp_carrier.Server
	xhttpOriginHTTP    *http.Server
	mailMu             sync.Mutex
	mailSrvs           []*mail_carrier.Server
	userStore          *users.Store
	ownsUserStore      bool
	revokeUnsub        func() // R2-CR-10: unsubscribes Server's OnRevoke callback on Server.Close()
	Diag               *diag.Recorder
	Telemetry          *telemetry.Collector
	seedMu             sync.RWMutex // R2-NC-32: guards serverStaticSeed reads vs Server.Close() wipe
	serverStaticSeed   []byte
	serverStaticPub    []byte
	anonPQRing         *helix_crypto.AnonPQKeyRing
	manifestPub        ed25519.PublicKey
	manifestPriv       ed25519.PrivateKey
	manifestMu         sync.RWMutex
	manifestLast       helix_crypto.ServerManifest
	manifestLastHash   [32]byte
	manifestHasHash    bool
	manifestChainLinks []helix_crypto.ManifestChainLink
	manifestWitness    []ed25519.PrivateKey
	manifestWire       []byte
	manifestEpoch      uint64
	userManifestMu     sync.Mutex
	userManifestCache  map[userManifestCacheKey][]byte
	userManifestChains map[userManifestChainKey]*userManifestChainState
	userSyncedMu       sync.RWMutex
	userSyncedEpoch    map[[8]byte]uint64
	sessionsMu         sync.RWMutex
	activeSessions     map[[16]byte]*conflux.Session
	activeSessionMail  map[[16]byte]bool
	certPinHex         string
	certPin            [32]byte
	certPinDualB64     string
	effectiveSNI       string
	realityDonor       string
}

// ServerStaticPub returns a copy of the server's 32-byte X25519 static public key.
func (s *Server) ServerStaticPub() []byte {
	out := make([]byte, len(s.serverStaticPub))
	copy(out, s.serverStaticPub)
	return out
}

// ServerStaticPubB64 returns the base64url-encoded 32-byte server static public key (for aether:// spub=...).
func (s *Server) ServerStaticPubB64() string {
	return EncodeKey32(s.serverStaticPub)
}

// ManifestSignerPub returns the server's Ed25519 Signed Server Statement public key (ePrint 2026/2924).
func (s *Server) ManifestSignerPub() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), s.manifestPub...)
}

// SignedManifestBytes returns the latest signed wire statement bytes pushed to clients on CmdManifest (0x0E).
func (s *Server) SignedManifestBytes() []byte {
	if s == nil {
		return nil
	}
	s.manifestMu.RLock()
	out := append([]byte(nil), s.manifestWire...)
	s.manifestMu.RUnlock()
	return out
}

func (s *Server) registerActiveSession(sess *conflux.Session, isMail bool) {
	if s == nil || sess == nil {
		return
	}
	s.sessionsMu.Lock()
	if s.activeSessions == nil {
		s.activeSessions = make(map[[16]byte]*conflux.Session)
		s.activeSessionMail = make(map[[16]byte]bool)
	}
	s.activeSessions[sess.ID] = sess
	if isMail {
		s.activeSessionMail[sess.ID] = true
	}
	s.sessionsMu.Unlock()
}

func (s *Server) unregisterActiveSession(sid [16]byte) {
	if s == nil {
		return
	}
	s.sessionsMu.Lock()
	delete(s.activeSessions, sid)
	delete(s.activeSessionMail, sid)
	s.sessionsMu.Unlock()
}

func (s *Server) unbindUserUDPSessions(uid [8]byte) int {
	if s == nil || s.udpSidecar == nil || uid == ([8]byte{}) {
		return 0
	}
	var sids [][16]byte
	s.sessionsMu.RLock()
	for sid, sess := range s.activeSessions {
		if sess == nil {
			continue
		}
		if suid, ok := sess.UserID(); ok && suid == uid {
			sids = append(sids, sid)
		}
	}
	s.sessionsMu.RUnlock()
	for _, sid := range sids {
		s.udpSidecar.UnbindSession(sid)
	}
	return len(sids)
}

func (s *Server) fullSNIPool() []string {
	if s == nil {
		return nil
	}
	alt := s.AllowedAltSNIs()
	pool := make([]string, 0, 1+len(alt))
	if eff := strings.TrimSpace(s.effectiveSNI); eff != "" {
		pool = append(pool, eff)
	}
	pool = append(pool, alt...)
	return reality.NormalizeSNIPool(pool)
}

func (s *Server) isR7PerUserSNIActive() bool {
	if s == nil || s.userStore == nil {
		return false
	}
	return len(s.fullSNIPool()) > reality.MinUserSNISubsetSize
}

func appendChainLinkRolling(links []helix_crypto.ManifestChainLink, lk helix_crypto.ManifestChainLink) []helix_crypto.ManifestChainLink {
	links = append(links, lk)
	if len(links) > maxServerManifestChainLinks {
		trimmed := make([]helix_crypto.ManifestChainLink, maxServerManifestChainLinks)
		copy(trimmed, links[len(links)-maxServerManifestChainLinks:])
		return trimmed
	}
	return links
}

func synthesizeManifestStepHash(domain string, uid [8]byte, isMail bool, epoch uint64, prevHash [32]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(uid[:])
	if isMail {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	_, _ = h.Write(epBuf[:])
	_, _ = h.Write(prevHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func marshalStatementWithChainLinks(stmt *helix_crypto.SignedServerStatement, links []helix_crypto.ManifestChainLink) ([]byte, error) {
	if len(links) > maxServerManifestChainLinks {
		links = links[len(links)-maxServerManifestChainLinks:]
	}
	if len(links) > 0 {
		stmt.ChainLinks = append([]helix_crypto.ManifestChainLink(nil), links...)
	} else {
		stmt.ChainLinks = nil
	}
	for {
		raw, err := stmt.Marshal()
		if err == nil || len(stmt.ChainLinks) == 0 {
			return raw, err
		}
		// Trim oldest links if the serialized statement exceeds wire budget.
		stmt.ChainLinks = stmt.ChainLinks[1:]
	}
}

func (s *Server) markUserManifestSynced(uid [8]byte, epoch uint64) {
	if s == nil || uid == ([8]byte{}) || epoch == 0 {
		return
	}
	s.userSyncedMu.Lock()
	if s.userSyncedEpoch == nil {
		s.userSyncedEpoch = make(map[[8]byte]uint64)
	}
	if epoch > s.userSyncedEpoch[uid] {
		s.userSyncedEpoch[uid] = epoch
	}
	s.userSyncedMu.Unlock()
}

func (s *Server) userSyncedManifestEpoch(uid [8]byte) uint64 {
	if s == nil || uid == ([8]byte{}) {
		return 0
	}
	s.userSyncedMu.RLock()
	ep := s.userSyncedEpoch[uid]
	s.userSyncedMu.RUnlock()
	return ep
}

func (s *Server) allowEpoch0SNIGrace(uid [8]byte, curEpoch uint64) bool {
	if s == nil {
		return curEpoch <= 1
	}
	if s.cfg.AllowEpoch0SNIFallback {
		return true
	}
	if curEpoch <= 1 {
		return true
	}
	// R2-NC-28: Once a user has synced any Epoch >= 1 manifest, retire Epoch-0 SNIs immediately
	// so compromised Epoch-0 URIs rotate out cleanly instead of keeping 3 subsets (~63.6% of pool) valid forever.
	if s.userSyncedManifestEpoch(uid) >= 1 {
		return false
	}
	// For users who have not yet synced a live manifest in this server lifetime, bound Epoch-0 grace
	// strictly to the initial grace window after server start (and never for previously seen users).
	if s.userStore != nil {
		if u, ok := s.userStore.Lookup(uid); ok && u.LastSeenUnix.Load() > 0 {
			return false
		}
	}
	if !s.startedAt.IsZero() && time.Since(s.startedAt) > defaultEpoch0SNIGraceWindow {
		return false
	}
	return true
}

// SignedManifestBytesForSession builds/caches a session-appropriate signed ServerManifest (RL-02 / XV-NC-02 / XV-NC-04 / R2-NC-28):
//   - For multi-user sessions with donor pool > 8, signs a per-user R7 keyed AltSNIs subset (never the full pool!)
//     while preserving independent Direct vs Mail R5 PrevManifestHash chain continuity and signed ChainLinks across epoch gaps.
//   - For "mail" carrier sessions, strips DirectUDPHost and DirectUDPPort so no direct VPS IP leaks over IMAP.
func (s *Server) SignedManifestBytesForSession(sess *conflux.Session, isMail bool) []byte {
	var uid [8]byte
	var hasUser bool
	if sess != nil {
		uid, hasUser = sess.UserID()
		if sess.HasCarrier("mail") || sess.ActiveCarrier() == "mail" {
			isMail = true
		}
	}
	return s.signedManifestBytesForUser(uid, hasUser, isMail)
}

func (s *Server) signedManifestBytesForUser(uid [8]byte, hasUser bool, isMail bool) []byte {
	if s == nil || len(s.manifestPriv) != ed25519.PrivateKeySize {
		return nil
	}
	s.manifestMu.RLock()
	base := s.manifestLast
	epoch := s.manifestEpoch
	globalWire := append([]byte(nil), s.manifestWire...)
	witnesses := append([]ed25519.PrivateKey(nil), s.manifestWitness...)
	s.manifestMu.RUnlock()
	if epoch == 0 {
		return nil
	}
	if hasUser && uid != ([8]byte{}) {
		s.markUserManifestSynced(uid, epoch)
	}
	needPerUserR7 := hasUser && uid != ([8]byte{}) && s.isR7PerUserSNIActive()
	needMailStrip := isMail && (strings.TrimSpace(base.DirectUDPHost) != "" || base.DirectUDPPort != 0)
	if !needPerUserR7 && !needMailStrip {
		return globalWire
	}

	key := userManifestCacheKey{uid: uid, epoch: epoch, isMail: needMailStrip}
	chainKey := userManifestChainKey{uid: uid, isMail: needMailStrip}
	s.userManifestMu.Lock()
	defer s.userManifestMu.Unlock()
	if s.userManifestCache == nil {
		s.userManifestCache = make(map[userManifestCacheKey][]byte)
	}
	if s.userManifestChains == nil {
		s.userManifestChains = make(map[userManifestChainKey]*userManifestChainState)
	}
	if cached, ok := s.userManifestCache[key]; ok && len(cached) > 0 {
		return append([]byte(nil), cached...)
	}

	m := base
	m.Epoch = epoch
	m.ServerStaticPub = append([]byte(nil), s.serverStaticPub...)
	m.PrevManifestHash = nil
	if needMailStrip {
		m.DirectUDPHost = ""
		m.DirectUDPPort = 0
	}
	if needPerUserR7 {
		m.AltSNIs = s.AllowedAltSNIsForUser(uid, epoch)
	}

	st := s.userManifestChains[chainKey]
	var prevHashArr [32]byte
	var hasPrev bool
	if st != nil && st.lastEpoch > 0 && st.lastEpoch < epoch {
		curPrev := st.lastHash
		// R2-NC-28 / CR-05: If the user skipped intermediate epochs while offline, synthesize
		// and sign deterministic intermediate ManifestChainLinks bridging lastEpoch -> epoch-1!
		if epoch > st.lastEpoch+1 {
			startEp := st.lastEpoch + 1
			if epoch-startEp > maxServerManifestChainLinks {
				startEp = epoch - maxServerManifestChainLinks
			}
			for ep := startEp; ep < epoch; ep++ {
				stepHash := synthesizeManifestStepHash("aether-user-manifest-gap-v1:", uid, needMailStrip, ep, curPrev)
				if lk, lerr := helix_crypto.SignManifestChainLink(s.manifestPriv, ep, curPrev, stepHash); lerr == nil {
					st.links = appendChainLinkRolling(st.links, lk)
				}
				curPrev = stepHash
			}
		}
		prevHashArr = curPrev
		hasPrev = true
		m.PrevManifestHash = append([]byte(nil), prevHashArr[:]...)
	}

	stmt, err := helix_crypto.SignServerManifest(s.manifestPriv, m)
	if err != nil {
		return nil
	}
	for _, wPriv := range witnesses {
		if len(stmt.WitnessSigs) >= 16 {
			break
		}
		if ws, werr := helix_crypto.CoSignManifestWitness(wPriv, stmt); werr == nil {
			stmt.WitnessSigs = append(stmt.WitnessSigs, ws)
		}
	}
	var attachLinks []helix_crypto.ManifestChainLink
	if st != nil && len(st.links) > 0 {
		attachLinks = st.links
	}
	raw, err := marshalStatementWithChainLinks(stmt, attachLinks)
	if err != nil {
		return nil
	}
	payHash := helix_crypto.ManifestPayloadHash(stmt.Payload)
	if st == nil {
		if len(s.userManifestChains) >= 16384 {
			for ck, cv := range s.userManifestChains {
				if cv == nil || cv.lastEpoch+maxServerManifestChainLinks < epoch {
					delete(s.userManifestChains, ck)
				}
			}
		}
		st = &userManifestChainState{}
		s.userManifestChains[chainKey] = st
	}
	if hasPrev {
		if lk, lerr := helix_crypto.SignManifestChainLink(s.manifestPriv, epoch, prevHashArr, payHash); lerr == nil {
			st.links = appendChainLinkRolling(st.links, lk)
		}
	}
	st.lastEpoch = epoch
	st.lastHash = payHash
	if len(s.userManifestCache) >= 8192 {
		for k := range s.userManifestCache {
			if k.epoch < epoch {
				delete(s.userManifestCache, k)
			}
		}
	}
	s.userManifestCache[key] = raw
	return append([]byte(nil), raw...)
}

func (s *Server) broadcastSignedManifestToActiveSessions() {
	if s == nil {
		return
	}
	ep := s.SignedManifestEpoch()
	if ep == 0 {
		return
	}
	type sessEntry struct {
		sess   *conflux.Session
		isMail bool
	}
	var targets []sessEntry
	s.sessionsMu.RLock()
	for sid, sess := range s.activeSessions {
		if sess != nil && !sess.IsClosed() {
			targets = append(targets, sessEntry{sess: sess, isMail: s.activeSessionMail[sid]})
		}
	}
	s.sessionsMu.RUnlock()
	for _, t := range targets {
		if t.sess.MarkManifestPushed(ep) {
			if mw := s.SignedManifestBytesForSession(t.sess, t.isMail); len(mw) > 0 {
				_ = t.sess.SendControlExtension(conflux.CmdManifest, mw)
			}
		}
	}
}

// SignedManifestEpoch returns the current monotonic epoch of the server's Signed Server Statement.
func (s *Server) SignedManifestEpoch() uint64 {
	if s == nil {
		return 0
	}
	s.manifestMu.RLock()
	ep := s.manifestEpoch
	s.manifestMu.RUnlock()
	return ep
}

// SignedManifestLastHash returns the canonical 32B BLAKE3 hash of the latest signed manifest payload (R5).
func (s *Server) SignedManifestLastHash() ([32]byte, bool) {
	if s == nil {
		return [32]byte{}, false
	}
	s.manifestMu.RLock()
	h := s.manifestLastHash
	ok := s.manifestHasHash
	s.manifestMu.RUnlock()
	return h, ok
}

// UpdateSignedManifest signs a fresh ServerManifest with monotonic Epoch+1 (Swell ePrint 2026/2924),
// linking PrevManifestHash to the previous epoch's payload hash and attaching any configured R5 witness co-signatures.
func (s *Server) UpdateSignedManifest(m helix_crypto.ServerManifest) ([]byte, error) {
	if s == nil || len(s.manifestPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("server manifest signing key unavailable")
	}
	s.manifestMu.Lock()
	defer s.manifestMu.Unlock()
	if m.Epoch <= s.manifestEpoch {
		m.Epoch = s.manifestEpoch + 1
	}
	m.ServerStaticPub = append([]byte(nil), s.serverStaticPub...)
	if len(m.NextServerStaticPub) == 0 && len(s.cfg.NextServerStaticPub) == 32 {
		m.NextServerStaticPub = append([]byte(nil), s.cfg.NextServerStaticPub...)
		m.NextKeyGraceUntil = s.cfg.NextKeyGraceUntil
	}
	if m.LatestVersion == "" && s.cfg.LatestClientVersion != "" {
		m.LatestVersion = s.cfg.LatestClientVersion
		m.ReleaseURL = s.cfg.ReleaseURL
	}
	if m.AnonPQEpoch == 0 && len(m.AnonPQEK) == 0 && s.anonPQRing != nil {
		if ep, ek, ok := s.anonPQRing.Active(); ok {
			m.AnonPQEpoch = ep
			m.AnonPQEK = ek
		}
	}
	// R5 Hash-Chain Continuity (CR-05 / R2-NC-28): automatically commit to previous epoch's
	// canonical payload hash and maintain a rolling 32-epoch signed ManifestChainLink history!
	var prevHashArr [32]byte
	var hasPrevHash bool
	if s.manifestHasHash && len(m.PrevManifestHash) == 0 {
		curPrev := s.manifestLastHash
		if m.Epoch > s.manifestEpoch+1 {
			startEp := s.manifestEpoch + 1
			if m.Epoch-startEp > maxServerManifestChainLinks {
				startEp = m.Epoch - maxServerManifestChainLinks
			}
			for ep := startEp; ep < m.Epoch; ep++ {
				stepHash := synthesizeManifestStepHash("aether-global-manifest-gap-v1:", [8]byte{}, false, ep, curPrev)
				if lk, lerr := helix_crypto.SignManifestChainLink(s.manifestPriv, ep, curPrev, stepHash); lerr == nil {
					s.manifestChainLinks = appendChainLinkRolling(s.manifestChainLinks, lk)
				}
				curPrev = stepHash
			}
		}
		prevHashArr = curPrev
		hasPrevHash = true
		m.PrevManifestHash = append([]byte(nil), prevHashArr[:]...)
	} else if len(m.PrevManifestHash) == 32 {
		copy(prevHashArr[:], m.PrevManifestHash)
		hasPrevHash = true
	}
	stmt, err := helix_crypto.SignServerManifest(s.manifestPriv, m)
	if err != nil {
		return nil, err
	}
	for _, wPriv := range s.manifestWitness {
		if len(stmt.WitnessSigs) >= 16 {
			break
		}
		if ws, werr := helix_crypto.CoSignManifestWitness(wPriv, stmt); werr == nil {
			stmt.WitnessSigs = append(stmt.WitnessSigs, ws)
		}
	}
	raw, err := marshalStatementWithChainLinks(stmt, s.manifestChainLinks)
	if err != nil {
		return nil, err
	}
	payHash := helix_crypto.ManifestPayloadHash(stmt.Payload)
	if hasPrevHash {
		if lk, lerr := helix_crypto.SignManifestChainLink(s.manifestPriv, m.Epoch, prevHashArr, payHash); lerr == nil {
			s.manifestChainLinks = appendChainLinkRolling(s.manifestChainLinks, lk)
		}
	}
	s.manifestEpoch = m.Epoch
	s.manifestLast = m
	s.manifestLastHash = payHash
	s.manifestHasHash = true
	s.manifestWire = raw
	return append([]byte(nil), raw...), nil
}

// AnonPQKeyRing returns the server's epoch-rotated ML-KEM-768 anonymity key ring (R4).
func (s *Server) AnonPQKeyRing() *helix_crypto.AnonPQKeyRing {
	if s == nil {
		return nil
	}
	return s.anonPQRing
}

// RotateAnonPQEpoch advances the server's ML-KEM-768 anonymity key ring (evicting and wiping
// expired decapsulation keys for forward secrecy) and re-signs the server manifest so newly
// attached sessions learn the fresh (AnonPQEpoch, AnonPQEK).
func (s *Server) RotateAnonPQEpoch() (uint64, []byte, error) {
	if s == nil || s.anonPQRing == nil {
		return 0, nil, fmt.Errorf("server PQ anonymity ring unavailable")
	}
	ep, ek, err := s.anonPQRing.Rotate()
	if err != nil {
		return 0, nil, err
	}
	s.manifestMu.RLock()
	next := s.manifestLast
	s.manifestMu.RUnlock()
	next.Epoch = 0 // auto-increment monotonic manifest epoch
	next.IssuedAt = 0
	next.ExpiresAt = 0
	next.PrevManifestHash = nil // let UpdateSignedManifest commit to latest manifestLastHash
	next.AnonPQEpoch = ep
	next.AnonPQEK = append([]byte(nil), ek...)
	if _, err := s.UpdateSignedManifest(next); err != nil {
		return ep, ek, err
	}
	// XV-CP-01: Actively push refreshed signed CmdManifest to all currently connected sessions!
	s.broadcastSignedManifestToActiveSessions()
	return ep, ek, nil
}

// CertPinSHA256 returns the SHA-256 fingerprint of the server's outer Reality TLS SPKI pin.
func (s *Server) CertPinSHA256() [32]byte {
	return s.certPin
}

// CertPinHex returns the hex-encoded SHA-256 SPKI pin matching reality.Listener.CertPinSHA256().
func (s *Server) CertPinHex() string {
	if s.realityLn != nil {
		if p := s.realityLn.CertPinSHA256(); p != "" {
			return p
		}
	}
	return s.certPinHex
}

// CertPinB64 returns the base64url-encoded SHA-256 certificate pin (for aether:// certpin=...).
func (s *Server) CertPinB64() string {
	if p := s.CertPinHex(); p != "" {
		if b, err := DecodeKey32(p); err == nil && len(b) == 32 {
			return EncodeKey32(b)
		}
		return p
	}
	return EncodeKey32(s.certPin[:])
}

// CertPinDualB64 returns the base64url-encoded ECDSA+RSA dual SPKI pin when persistent RSA key is available,
// or the active single SPKI pin otherwise (CO-07 / XV-CO-02).
func (s *Server) CertPinDualB64() string {
	if s == nil {
		return ""
	}
	if s.certPinDualB64 != "" {
		active := s.CertPinB64()
		if active == "" || strings.Contains(s.certPinDualB64, active) {
			return s.certPinDualB64
		}
		return active
	}
	return s.CertPinB64()
}

// SetAnyTLSPaddingScheme updates the live Stage 2 AnyTLS v2 server-pushed PaddingScheme.
func (s *Server) SetAnyTLSPaddingScheme(raw string) error {
	if s.opt == nil {
		return errOptionalCarrierDisabled
	}
	return s.opt.SetAnyTLSPaddingScheme(raw)
}

// EffectiveSNI returns the SNI used by the server certificate.
func (s *Server) EffectiveSNI() string {
	return s.effectiveSNI
}

// AllowedAltSNIs returns deduplicated alternate SNI hostnames from the server's active donor pool
// (excluding EffectiveSNI) so generated client URIs automatically carry TSPU SNI-rotation fallbacks.
func (s *Server) AllowedAltSNIs() []string {
	dp := s.DonorPool()
	if dp == nil {
		return nil
	}
	primary := strings.ToLower(strings.TrimSpace(s.effectiveSNI))
	seen := map[string]struct{}{}
	if primary != "" {
		seen[primary] = struct{}{}
	}
	var out []string
	for _, cand := range dp.Candidates() {
		host := strings.TrimSpace(cand)
		if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
			host = h
		}
		lower := strings.ToLower(host)
		if lower == "" || net.ParseIP(lower) != nil {
			continue
		}
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, host)
	}
	return out
}

// RealityDonor returns the active TLS 1.3 Reality fallback donor.
func (s *Server) RealityDonor() string {
	if s.realityLn != nil {
		if d := s.realityLn.ActiveDonor(); d != "" {
			return d
		}
	}
	return s.realityDonor
}

// DonorPool returns the server's rotating Reality DonorPool (or nil in single-donor mode).
func (s *Server) DonorPool() *reality.DonorPool {
	if s.realityLn == nil {
		return nil
	}
	return s.realityLn.DonorPool()
}

// XHTTPServer returns the Phase D CDN-compatible Split-HTTP handler (useful for mounting behind custom proxies/tests).
func (s *Server) XHTTPServer() *xhttp_carrier.Server {
	if s == nil {
		return nil
	}
	return s.xhttpSrv
}

// MailServer returns the first active Whitelist IMAP Drafts carrier server (nil if disabled or connecting).
func (s *Server) MailServer() *mail_carrier.Server {
	if s == nil {
		return nil
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	if len(s.mailSrvs) == 0 {
		return nil
	}
	return s.mailSrvs[0]
}

// MailServers returns all currently active Whitelist IMAP Drafts carrier listeners.
func (s *Server) MailServers() []*mail_carrier.Server {
	if s == nil {
		return nil
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	out := make([]*mail_carrier.Server, len(s.mailSrvs))
	copy(out, s.mailSrvs)
	return out
}

// UDPSidecar returns the active Phase C stateless UDP-Sidecar server (nil if disabled).
func (s *Server) UDPSidecar() *udpsidecar.Server {
	if s == nil {
		return nil
	}
	return s.udpSidecar
}

// UserStore returns the active v8.0 per-user store (nil when single-PSK mode is used).
func (s *Server) UserStore() *users.Store {
	if s == nil {
		return nil
	}
	return s.userStore
}

// ReloadUsers reloads users.json from disk and immediately kicks any newly revoked users.
func (s *Server) ReloadUsers() error {
	if s == nil || s.userStore == nil {
		return nil
	}
	return s.userStore.Reload()
}

// KickUser immediately disconnects all active Reality conns, Conflux sessions, XHTTP sessions,
// and UDP-Sidecar bindings belonging to userID (CO-02 / XV-CP-02 / R2-NC-11).
func (s *Server) KickUser(userID [8]byte) int {
	if s == nil || userID == ([8]byte{}) {
		return 0
	}
	kicked := 0
	// Kick underlying Reality TLS connections FIRST so any H2 zero-window blocked writers unblock immediately.
	if s.realityLn != nil {
		kicked += s.realityLn.KickUserConns(userID)
	}
	if s.helixReg != nil {
		kicked += s.helixReg.KickUser(userID)
	}
	if s.xhttpSrv != nil {
		kicked += s.xhttpSrv.KickUser(userID)
	}
	_ = s.unbindUserUDPSessions(userID)
	return kicked
}

func (s *Server) copyServerStaticSeed() []byte {
	if s == nil {
		return nil
	}
	s.seedMu.RLock()
	var cp []byte
	if len(s.serverStaticSeed) > 0 {
		cp = append([]byte(nil), s.serverStaticSeed...)
	}
	s.seedMu.RUnlock()
	return cp
}

// AllowedAltSNIsForUser returns a deterministic Block-A-Mole (Stage 5 R7, RL-02 / XV-NC-02)
// server-secret-keyed k-anonymous SNI subset (k >= 8) derived from the server's active donor pool for (userID, epoch).
// Returns nil when the server runs in single-donor/loopback mode without a multi-donor pool.
func (s *Server) AllowedAltSNIsForUser(userID [8]byte, epoch uint64) []string {
	alt := s.AllowedAltSNIs()
	if len(alt) == 0 {
		return nil
	}
	pool := s.fullSNIPool()
	if userID == ([8]byte{}) || len(pool) <= reality.MinUserSNISubsetSize {
		return alt
	}
	if seed := s.copyServerStaticSeed(); len(seed) > 0 {
		defer clear(seed)
		return reality.DeriveUserSNISubsetKeyed(seed, userID, epoch, pool, reality.DefaultUserSNISubsetSize)
	}
	return reality.DeriveUserSNISubset(pool, userID, epoch, reality.DefaultUserSNISubsetSize)
}

// UserURIOptions configures shared R7 Block-A-Mole per-user URI construction used by
// BOTH the live Server.BuildUserURI() and the offline `aether-server user add/uri` CLI (§4.1).
type UserURIOptions struct {
	PublicHost       string
	TCPPort          int
	QUICPort         int
	RTCPort          int
	PrimarySNI       string
	DonorPool        []string // Full donor pool; when > MinUserSNISubsetSize, strictly emits the user's k-subset
	Epoch            uint64   // R7 rotation epoch (0 for initial offline URI, or live SignedManifestEpoch)
	SubsetSize       int      // Optional override (0 = reality.DefaultUserSNISubsetSize = 8)
	ServerStaticSeed []byte   // RL-02: 32-byte server identity seed for keyed R7 SNI subset derivation
	ServerStaticPub  string
	ServerCertPin    string
	StealthProfile   string
	DonorAuto        bool
	VideoFPSPkt      int
}

// BuildUserClientConfig builds a personal v8.0+ O(1) multi-user client Config with strict R7
// Block-A-Mole k-anonymous SNI subset containment (§4.1): when the pool has more than
// reality.MinUserSNISubsetSize (8) SNIs, ONLY the user's deterministic (uid, epoch) k-subset
// is placed in SNI + AltSNIs (never the entire pool).
func BuildUserClientConfig(rec users.Record, opts UserURIOptions) Config {
	host := strings.TrimSpace(opts.PublicHost)
	if host == "" {
		host = "127.0.0.1"
	}
	cliCfg := DefaultConfig(host, rec.Secret)
	if rec.Label != "" {
		cliCfg.Name = "Aether (" + rec.Label + ")"
	}
	if opts.TCPPort > 0 {
		cliCfg.TCPPort = opts.TCPPort
	}
	if opts.QUICPort > 0 {
		cliCfg.QUICPort = opts.QUICPort
	}
	if opts.RTCPort > 0 {
		cliCfg.RTCPort = opts.RTCPort
	}
	cliCfg.ShortID = rec.ID
	cliCfg.MultiUserAuth = true

	effSNI := strings.TrimSpace(opts.PrimarySNI)
	if effSNI == "" {
		effSNI = defaultSNIFromDonor()
	}
	cliCfg.SNI = effSNI
	cliCfg.QUICSNI = effSNI

	pool := reality.NormalizeSNIPool(opts.DonorPool)
	subsetSize := opts.SubsetSize
	if subsetSize <= 0 {
		subsetSize = reality.DefaultUserSNISubsetSize
	}
	if uid, err := ParseShortID(rec.ID); err == nil && uid != ([8]byte{}) && len(pool) > reality.MinUserSNISubsetSize {
		var sub []string
		if len(opts.ServerStaticSeed) > 0 {
			sub = reality.DeriveUserSNISubsetKeyed(opts.ServerStaticSeed, uid, opts.Epoch, pool, subsetSize)
		} else {
			sub = reality.DeriveUserSNISubset(pool, uid, opts.Epoch, subsetSize)
		}
		if len(sub) > 0 {
			cliCfg.SNI = sub[0]
			cliCfg.QUICSNI = sub[0]
			if len(sub) > 1 {
				cliCfg.AltSNIs = append([]string(nil), sub[1:]...)
			}
		}
	} else if len(pool) > 0 {
		primary := effSNI
		if strings.TrimSpace(opts.PrimarySNI) == "" {
			primary = pool[0]
		}
		cliCfg.SNI = primary
		cliCfg.QUICSNI = primary
		for _, h := range pool {
			if !strings.EqualFold(h, primary) {
				cliCfg.AltSNIs = append(cliCfg.AltSNIs, h)
			}
		}
	}

	cliCfg.ServerStaticPub = strings.TrimSpace(opts.ServerStaticPub)
	cliCfg.ServerCertPin = strings.TrimSpace(opts.ServerCertPin)
	if opts.StealthProfile != "" {
		cliCfg.StealthProfile = NormalizeStealthProfile(opts.StealthProfile)
	}
	cliCfg.DonorAuto = opts.DonorAuto
	if opts.VideoFPSPkt > 0 {
		cliCfg.VideoFPSPkt = opts.VideoFPSPkt
	}
	return cliCfg
}

// BuildUserURI encodes BuildUserClientConfig into a portable `aether://` URI.
func BuildUserURI(rec users.Record, opts UserURIOptions) string {
	return BuildUserClientConfig(rec, opts).ToURI()
}

// BuildUserURI generates a personal ready-to-paste v8.0 O(1) multi-user `aether://` URI for rec.
// Shares BuildUserClientConfig with the CLI so compromising 1 user reveals only their R7 k-subset.
func (s *Server) BuildUserURI(rec users.Record) string {
	pool := s.fullSNIPool()
	seed := s.copyServerStaticSeed()
	defer clear(seed)
	return BuildUserURI(rec, UserURIOptions{
		PublicHost:       s.cfg.PublicIP,
		TCPPort:          s.cfg.TCPPort,
		QUICPort:         s.cfg.QUICPort,
		RTCPort:          s.cfg.RTCPort,
		PrimarySNI:       s.EffectiveSNI(),
		DonorPool:        pool,
		Epoch:            s.SignedManifestEpoch(),
		ServerStaticSeed: seed,
		ServerStaticPub:  s.ServerStaticPubB64(),
		ServerCertPin:    s.CertPinDualB64(),
		StealthProfile:   s.cfg.StealthProfile,
		DonorAuto:        s.cfg.DonorAuto,
		VideoFPSPkt:      s.cfg.VideoFPSPkt,
	})
}

// LoadServerIdentityPins reads (or creates) the server's persistent static X25519 public key and TLS SPKI certpin(s)
// for offline CLI URI generation (e.g. `aether-server user add`) without requiring the server to be stopped.
// CO-07 / XV-CO-02: Emits SPKI SHA-256 (matching reality.CertSPKIPinSHA256) for BOTH persistent ECDSA (.tls)
// and RSA (.rsa) signing keys ("ecdsaPin,rsaPin") so RSA donor rotation never invalidates offline client URIs!
func LoadServerIdentityPins(identityKeyPath string, explicitSeed []byte, sni string) (spubB64, certPinB64 string, err error) {
	seed := explicitSeed
	if len(seed) == 0 {
		seed, err = loadOrCreateServerSeed(identityKeyPath)
		if err != nil {
			return "", "", fmt.Errorf("server identity seed: %w", err)
		}
	}
	srvPub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		return "", "", fmt.Errorf("derive server static pub: %w", err)
	}
	tlsKeyPath := ""
	rsaKeyPath := ""
	if p := strings.TrimSpace(identityKeyPath); p != "" {
		tlsKeyPath = p + ".tls"
		rsaKeyPath = p + ".rsa"
	}
	if strings.TrimSpace(sni) == "" {
		sni = defaultSNIFromDonor()
	}
	cert, err := loadOrCreateSelfSignedCert(sni, tlsKeyPath)
	if err != nil {
		return "", "", fmt.Errorf("server tls cert: %w", err)
	}
	ecdsaPin, err := certSPKIPinSHA256(cert)
	if err != nil {
		return "", "", fmt.Errorf("server tls spki pin: %w", err)
	}
	pinStr := EncodeKey32(ecdsaPin[:])
	if rsaKeyPath != "" {
		rsaKey, rerr := loadOrCreateRSASigningKey(rsaKeyPath)
		if rerr != nil {
			return "", "", fmt.Errorf("server rsa key: %w", rerr)
		}
		if rsaKey != nil {
			rsaPin, perr := pubKeySPKIPinSHA256(&rsaKey.PublicKey)
			if perr != nil {
				return "", "", fmt.Errorf("server rsa spki pin: %w", perr)
			}
			pinStr = pinStr + "," + EncodeKey32(rsaPin[:])
		}
	}
	return EncodeKey32(srvPub), pinStr, nil
}

// RotateRealityDonor rotates to the next healthy ParityCompatible donor in the pool while
// keeping persistent ECDSA/RSA signing keys and SPKI certpin completely unchanged.
func (s *Server) RotateRealityDonor() (string, error) {
	if s.realityLn == nil {
		return "", fmt.Errorf("reality listener not initialized")
	}
	return s.realityLn.RotateDonor()
}
