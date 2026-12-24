package core

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netguise_huma"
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

func extractHTTPRequestUser(r *http.Request) ([8]byte, string, bool) {
	if r == nil {
		return [8]byte{}, "", false
	}
	if v, ok := r.Context().Value(httpConnUserKey{}).(httpConnUserVal); ok && v.userSecret != "" {
		return v.userID, v.userSecret, true
	}
	return [8]byte{}, "", false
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
	UsersFile                 string                // Optional path to users.json for v8.0 O(1) per-user accounts + hot-reload
	UserStore                 *users.Store          // Optional pre-constructed in-memory/file UserStore (supersedes UsersFile when set)
	DisableLegacyPSK          bool                  // When true and UserStore has users, reject legacy single-PSK auth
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
	ManifestWitnessKeys       []ed25519.PrivateKey  // Optional R5 independent witness Ed25519 co-signing keys for SignedServerStatement
	StealthProfile            string                // "balanced" (default) | "daita-max"
	AnyTLSPaddingScheme       string                // Optional Stage 2 AnyTLS v2 server-pushed PaddingScheme
	AllowPrivateForTest       bool                  // ONLY for local loopback unit tests; MUST stay false in production (AUD-02)
	VideoFPSPkt               int                   // Optional Obscura-FEC packets per 33ms frame (default 5)
	DiagLogPath               string                // Rotating JSONL diagnostic log file path (optional)
	TelemetryDir              string                // Optional R0 multi-day wire-trace & DPI telemetry directory (empty disables)
}

type Server struct {
	cfg              ServerConfig
	ctx              context.Context
	cancel           context.CancelFunc
	httpSrv          *http.Server
	realityLn        *reality.Listener
	opt              *optServerCarriers
	helixReg         *conflux.ServerRegistry
	udpSidecar       *udpsidecar.Server
	xhttpSrv         *xhttp_carrier.Server
	xhttpOriginHTTP  *http.Server
	mailMu           sync.Mutex
	mailSrvs         []*mail_carrier.Server
	userStore        *users.Store
	ownsUserStore    bool
	humaSrv          *netguise_huma.Server
	anytlsSrv        *anytls_tcp.Server
	Diag             *diag.Recorder
	Telemetry        *telemetry.Collector
	serverStaticPub  []byte
	anonPQRing       *helix_crypto.AnonPQKeyRing
	manifestPub      ed25519.PublicKey
	manifestPriv     ed25519.PrivateKey
	manifestMu       sync.RWMutex
	manifestLast     helix_crypto.ServerManifest
	manifestLastHash [32]byte
	manifestHasHash  bool
	manifestWitness  []ed25519.PrivateKey
	manifestWire     []byte
	manifestEpoch    uint64
	certPinHex       string
	certPin          [32]byte
	effectiveSNI     string
	realityDonor     string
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
	// R5 Hash-Chain Continuity: automatically commit to previous epoch's canonical payload hash!
	if s.manifestHasHash && len(m.PrevManifestHash) == 0 {
		m.PrevManifestHash = append([]byte(nil), s.manifestLastHash[:]...)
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
	raw, err := stmt.Marshal()
	if err != nil {
		return nil, err
	}
	s.manifestEpoch = m.Epoch
	s.manifestLast = m
	s.manifestLastHash = helix_crypto.ManifestPayloadHash(stmt.Payload)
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

// SetAnyTLSPaddingScheme updates the live Stage 2 AnyTLS v2 server-pushed PaddingScheme.
func (s *Server) SetAnyTLSPaddingScheme(raw string) error {
	if s.anytlsSrv == nil {
		return fmt.Errorf("anytls server not initialized")
	}
	return s.anytlsSrv.SetPaddingScheme(raw)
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

// KickUser immediately disconnects all active Conflux sessions belonging to userID.
func (s *Server) KickUser(userID [8]byte) int {
	if s == nil || s.helixReg == nil {
		return 0
	}
	return s.helixReg.KickUser(userID)
}

// AllowedAltSNIsForUser returns a deterministic Block-A-Mole (Stage 5 R7, arXiv:2606.08886)
// k-anonymous SNI subset (k >= 8) derived from the server's active donor pool for (userID, epoch).
// Returns nil when the server runs in single-donor/loopback mode without a multi-donor pool.
func (s *Server) AllowedAltSNIsForUser(userID [8]byte, epoch uint64) []string {
	alt := s.AllowedAltSNIs()
	if len(alt) == 0 {
		return nil
	}
	pool := make([]string, 0, 1+len(alt))
	if eff := strings.TrimSpace(s.effectiveSNI); eff != "" {
		pool = append(pool, eff)
	}
	pool = append(pool, alt...)
	if userID == ([8]byte{}) || len(pool) <= reality.MinUserSNISubsetSize {
		return alt
	}
	return reality.DeriveUserSNISubset(pool, userID, epoch, reality.DefaultUserSNISubsetSize)
}

// UserURIOptions configures shared R7 Block-A-Mole per-user URI construction used by
// BOTH the live Server.BuildUserURI() and the offline `aether-server user add/uri` CLI (§4.1).
type UserURIOptions struct {
	PublicHost      string
	TCPPort         int
	QUICPort        int
	RTCPort         int
	PrimarySNI      string
	DonorPool       []string // Full donor pool; when > MinUserSNISubsetSize, strictly emits the user's k-subset
	Epoch           uint64   // R7 rotation epoch (0 for initial offline URI, or live SignedManifestEpoch)
	SubsetSize      int      // Optional override (0 = reality.DefaultUserSNISubsetSize = 8)
	ServerStaticPub string
	ServerCertPin   string
	StealthProfile  string
	DonorAuto       bool
	VideoFPSPkt     int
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
		sub := reality.DeriveUserSNISubset(pool, uid, opts.Epoch, subsetSize)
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
	alt := s.AllowedAltSNIs()
	pool := make([]string, 0, 1+len(alt))
	if eff := strings.TrimSpace(s.EffectiveSNI()); eff != "" {
		pool = append(pool, eff)
	}
	pool = append(pool, alt...)
	return BuildUserURI(rec, UserURIOptions{
		PublicHost:      s.cfg.PublicIP,
		TCPPort:         s.cfg.TCPPort,
		QUICPort:        s.cfg.QUICPort,
		RTCPort:         s.cfg.RTCPort,
		PrimarySNI:      s.EffectiveSNI(),
		DonorPool:       pool,
		Epoch:           s.SignedManifestEpoch(),
		ServerStaticPub: s.ServerStaticPubB64(),
		ServerCertPin:   s.CertPinB64(),
		StealthProfile:  s.cfg.StealthProfile,
		DonorAuto:       s.cfg.DonorAuto,
		VideoFPSPkt:     s.cfg.VideoFPSPkt,
	})
}

// LoadServerIdentityPins reads (or creates) the server's persistent static X25519 public key and TLS SPKI certpin
// for offline CLI URI generation (e.g. `aether-server user add`) without requiring the server to be stopped.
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
	if p := strings.TrimSpace(identityKeyPath); p != "" {
		tlsKeyPath = p + ".tls"
	}
	if strings.TrimSpace(sni) == "" {
		sni = defaultSNIFromDonor()
	}
	cert, err := loadOrCreateSelfSignedCert(sni, tlsKeyPath)
	if err != nil {
		return "", "", fmt.Errorf("server tls cert: %w", err)
	}
	pin := certSHA256Pin(cert)
	return EncodeKey32(srvPub), EncodeKey32(pin[:]), nil
}

// RotateRealityDonor rotates to the next healthy ParityCompatible donor in the pool while
// keeping persistent ECDSA/RSA signing keys and SPKI certpin completely unchanged.
func (s *Server) RotateRealityDonor() (string, error) {
	if s.realityLn == nil {
		return "", fmt.Errorf("reality listener not initialized")
	}
	return s.realityLn.RotateDonor()
}
