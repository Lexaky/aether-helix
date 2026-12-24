package core

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/version"
	"proto-lab/pkg/aether/xhttp_carrier"
	"proto-lab/pkg/fep"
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
	PublicIP                 string             // Public IP (used by optional full_carriers WebRTC ICE)
	TCPPort                  int                // Unified HTTPS/HTTP2 port (default 443; explicit overrides e.g. 8443 honored)
	UDPSidecarPort           int                // Phase C: Lightweight stateless UDP-Sidecar port (0 = same as TCPPort; <0 = disabled)
	XHTTPPath                string              // Phase D: CDN Split-HTTP base path (default "/api/v2/xhttp")
	XHTTPOriginAddr          string              // Phase D: Optional local HTTP origin listener (e.g. "127.0.0.1:8080") for Caddy/Nginx/Cloudflare Tunnel
	MailCarrier              mail_carrier.Config   // Whitelist Mode: Optional IMAP4rev1 Drafts listener (enabled when Username+Password set)
	MailCarriers             []mail_carrier.Config // Whitelist Mode: Optional multiple simultaneous IMAP mailboxes (e.g. Yandex + Rambler)
	QUICPort                 int                // Optional MASQUE QUIC UDP port (full_carriers tag)
	RTCPort                  int                // Optional Obscura-RTP WebRTC UDP port (full_carriers tag)
	WATMPort                 int                // Optional WATER WASM TCP port (full_carriers tag)
	WATMPath                 string             // Optional .wasm WATM module path (full_carriers tag)
	PSK                      string             // Pre-shared key (legacy single-PSK or fallback when UserStore is also set)
	UsersFile                string             // Optional path to users.json for v8.0 O(1) per-user accounts + hot-reload
	UserStore                *users.Store       // Optional pre-constructed in-memory/file UserStore (supersedes UsersFile when set)
	DisableLegacyPSK         bool               // When true and UserStore has users, reject legacy single-PSK auth
	ServerStaticSeed         []byte             // Independent 32-byte server static X25519 seed (AUD-08; generated if nil)
	AllowedShortIDs          [][8]byte          // Optional per-user allowed 8-byte Reality ShortIDs (empty allows default [8]byte{})
	IdentityKeyPath           string             // Optional file path (mode 0600) to persist ServerStaticSeed
	RequireExplicitServerKey  bool               // Strict server static key enforcement (default true when seed is present)
	AllowPSKServerKeyFallback bool               // Opt-in test-only escape hatch allowing PSK-derived server key fallback
	SNI                      string             // Certificate CommonName/SAN (defaults to RealityDonor host)
	AllowedSNIs              []string           // Optional additional SNIs permitted for authenticated Reality handshakes
	RealityDonor             string             // Real TLS 1.3 donor host:port for unauthenticated probers
	DonorAuto                bool               // Enable automatic nearby TLS 1.3+H2 donor selection
	DonorCandidates          []string           // Optional rotating candidate donor hosts (default: curated 0x1301 ParityCompatible pool)
	DonorPool                *reality.DonorPool // Optional explicit DonorPool (supersedes DonorCandidates when set)
	DonorRotationInterval    time.Duration      // Optional donor rotation/parity refresh interval (0 = randomized 6-12h)
	AnonPQRotateInterval     time.Duration        // Optional R4 ML-KEM-768 anonymity key rotation interval (0 = 6h, <0 disables auto-rotate)
	ManifestWitnessKeys      []ed25519.PrivateKey // Optional R5 independent witness Ed25519 co-signing keys for SignedServerStatement
	StealthProfile           string               // "balanced" (default) | "daita-max"
	AnyTLSPaddingScheme      string   // Optional Stage 2 AnyTLS v2 server-pushed PaddingScheme
	AllowPrivateForTest      bool     // ONLY for local loopback unit tests; MUST stay false in production (AUD-02)
	VideoFPSPkt              int      // Optional Obscura-FEC packets per 33ms frame (default 5)
	DiagLogPath              string   // Rotating JSONL diagnostic log file path (optional)
	TelemetryDir             string   // Optional R0 multi-day wire-trace & DPI telemetry directory (empty disables)
}

type Server struct {
	cfg             ServerConfig
	ctx             context.Context
	cancel          context.CancelFunc
	httpSrv         *http.Server
	realityLn       *reality.Listener
	opt             *optServerCarriers
	helixReg        *conflux.ServerRegistry
	udpSidecar      *udpsidecar.Server
	xhttpSrv        *xhttp_carrier.Server
	xhttpOriginHTTP *http.Server
	mailMu          sync.Mutex
	mailSrvs        []*mail_carrier.Server
	userStore       *users.Store
	ownsUserStore   bool
	humaSrv         *netguise_huma.Server
	anytlsSrv       *anytls_tcp.Server
	Diag            *diag.Recorder
	Telemetry       *telemetry.Collector
	serverStaticPub []byte
	anonPQRing      *helix_crypto.AnonPQKeyRing
	manifestPub      ed25519.PublicKey
	manifestPriv     ed25519.PrivateKey
	manifestMu       sync.RWMutex
	manifestLast     helix_crypto.ServerManifest
	manifestLastHash [32]byte
	manifestHasHash  bool
	manifestWitness  []ed25519.PrivateKey
	manifestWire     []byte
	manifestEpoch    uint64
	certPinHex      string
	certPin         [32]byte
	effectiveSNI    string
	realityDonor    string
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

func StartServer(cfg ServerConfig) (*Server, error) {
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	explicitDonor := strings.TrimSpace(cfg.RealityDonor)
	if cfg.RealityDonor == "" {
		if cfg.DonorPool != nil {
			cfg.RealityDonor, _, _ = cfg.DonorPool.Active()
		} else if len(cfg.DonorCandidates) > 0 {
			cfg.RealityDonor = strings.TrimSpace(cfg.DonorCandidates[0])
		} else {
			cfg.RealityDonor = reality.DefaultDonor
		}
	}
	if cfg.SNI == "" {
		if host, _, err := net.SplitHostPort(cfg.RealityDonor); err == nil && host != "" && net.ParseIP(host) == nil {
			cfg.SNI = host
		} else {
			cfg.SNI = defaultSNIFromDonor()
		}
	}
	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}

	// AUD-08: Independent 32-byte server static X25519 identity seed (decoupled from PSK).
	seed := cfg.ServerStaticSeed
	if len(seed) == 0 {
		var err error
		seed, err = loadOrCreateServerSeed(cfg.IdentityKeyPath)
		if err != nil {
			return nil, fmt.Errorf("server identity seed: %w", err)
		}
	}
	srvPub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("derive server static pub: %w", err)
	}
	srvStaticPriv, err := helix_crypto.DeriveServerStaticKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("derive server static key: %w", err)
	}

	tlsKeyPath := ""
	rsaKeyPath := ""
	if p := strings.TrimSpace(cfg.IdentityKeyPath); p != "" {
		tlsKeyPath = p + ".tls"
		rsaKeyPath = p + ".rsa"
	}
	cert, err := loadOrCreateSelfSignedCert(cfg.SNI, tlsKeyPath)
	if err != nil {
		return nil, fmt.Errorf("cert: %w", err)
	}
	rsaKey, err := loadOrCreateRSASigningKey(rsaKeyPath)
	if err != nil {
		return nil, fmt.Errorf("rsa signing key: %w", err)
	}
	certPin := certSHA256Pin(cert)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	rec := diag.NewRecorder("server", cfg.DiagLogPath)
	proxyOpts := ProxyOptions{
		AllowPrivateForTest: cfg.AllowPrivateForTest,
		Context:             srvCtx,
	}

	// v8.0 Phase A: Optional lock-free O(1) per-user store with fsnotify hot-reload & instant session kick.
	userStore := cfg.UserStore
	ownsUserStore := false
	if userStore == nil && strings.TrimSpace(cfg.UsersFile) != "" {
		var uerr error
		userStore, uerr = users.NewStore(cfg.UsersFile)
		if uerr != nil {
			srvCancel()
			rec.Close()
			return nil, fmt.Errorf("users store %s: %w", cfg.UsersFile, uerr)
		}
		ownsUserStore = true
		if werr := userStore.StartWatch(func(err error) {
			log.Printf("[Aether-Users] hot-reload warning: %v", err)
		}); werr != nil {
			log.Printf("[Aether-Users] fsnotify watch unavailable (%v); SIGHUP reload still active", werr)
		}
	}
	legacyPSK := cfg.PSK
	if cfg.DisableLegacyPSK && userStore != nil && userStore.HasUsers() {
		legacyPSK = ""
	}

	// R4 (ePrint 2026/1926 + PQLint ePrint 2026/3182): Initialize epoch-rotated ML-KEM-768
	// anonymity key ring (cap=2: current + 1 grace epoch) BEFORE Conflux & XHTTP so both
	// share the exact same live PQ forward-secret key ring.
	anonPQRing, aerr := helix_crypto.NewAnonPQKeyRing(2)
	if aerr != nil {
		srvCancel()
		rec.Close()
		return nil, fmt.Errorf("anon pq ring: %w", aerr)
	}

	var anonUserLookup func([8]byte) (string, bool)
	if userStore != nil {
		anonUserLookup = userStore.LookupSecret
	}

	// Strict explicit server identity key enforcement by default (never silently fall back to PSK derivation).
	helixOpts := helix_crypto.Options{
		ServerStaticSeed:         seed,
		RequireExplicitServerKey: !cfg.AllowPSKServerKeyFallback,
		StealthProfile:           cfg.StealthProfile,
		EnableScheduleDriven:     cfg.StealthProfile == StealthDAITAMax,
		AnonPQRing:               anonPQRing,
		AnonUserLookup:           anonUserLookup,
	}

	srvSessCfg := conflux.DefaultMultiPathConfig()
	srvSessCfg.StealthProfile = cfg.StealthProfile
	srvSessCfg.OnDatagram = func(sess *conflux.Session, flowID uint32, payload []byte) {
		handleServerUDPDatagram(srvCtx, sess, flowID, payload, rec, proxyOpts)
	}

	helixReg := conflux.NewServerRegistryWithConfig(legacyPSK, helixOpts, srvSessCfg, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "helix", rec, nil, proxyOpts)
	})

	// v8.1 P0.3 (Swell ePrint 2026/2924): Derive deterministic Ed25519 Signed Server Statement key
	// from the server identity seed and prepare the initial Epoch=1 signed manifest!
	manifestPub, manifestPriv, merr := helix_crypto.DeriveManifestSigningKey(seed)
	if merr != nil {
		anonPQRing.Close()
		_ = helixReg.Close()
		srvCancel()
		rec.Close()
		return nil, fmt.Errorf("manifest key: %w", merr)
	}
	var srvRef atomic.Pointer[Server]

	// Phase C: Start lightweight zero-dependency Helix-UDP-Sidecar (LWO/CPS + SW-RLNC + Olympus RL-CC + Stork).
	var udpSidecarSrv *udpsidecar.Server
	var udpSidecarActualPort uint16
	if cfg.UDPSidecarPort >= 0 {
		uPort := cfg.UDPSidecarPort
		if uPort == 0 {
			uPort = cfg.TCPPort
		}
		us, uerr := udpsidecar.StartServer(fmt.Sprintf(":%d", uPort), srvPub, cfg.PSK, func(sess *conflux.Session, bst *udpsidecar.BulkStream) {
			HandleServerStreamFullWithOptions(bst, "udp-brutal", rec, nil, proxyOpts)
		})
		if uerr != nil {
			log.Printf("[Aether-UDP-Sidecar] disabled on :%d/udp (%v); TCP fallback active", uPort, uerr)
		} else {
			udpSidecarSrv = us
			if ua, ok := us.Addr().(*net.UDPAddr); ok && ua.Port > 0 {
				udpSidecarActualPort = uint16(ua.Port)
			} else {
				udpSidecarActualPort = uint16(uPort)
			}
		}
	}

	// Register session lifecycle hooks for UDP-Sidecar binding, Signed Server Statement push (CmdManifest),
	// and Stork Direct-UDP Migration offer (CmdUDPMigrate, arXiv:2610.06179)!
	helixReg.SetSessionLifecycleHooks(
		func(sess *conflux.Session, master [32]byte) {
			if udpSidecarSrv != nil {
				_ = udpSidecarSrv.BindSession(sess, master)
			}
			// Push Signed Server Statement once per manifest epoch over E2E Conflux priority lane
			if liveSrv := srvRef.Load(); liveSrv != nil {
				if ep := liveSrv.SignedManifestEpoch(); ep > 0 && sess.MarkManifestPushed(ep) {
					if mw := liveSrv.SignedManifestBytes(); len(mw) > 0 {
						_ = sess.SendControlExtension(conflux.CmdManifest, mw)
					}
				}
			}
			// Push Stork Direct-UDP Migration offer once per session when Exit-VPS has a direct UDP-Sidecar listener
			// (skip for Whitelist Mail sessions, where the client has zero direct connectivity to the VPS IP).
			if udpSidecarSrv != nil && sess.ActiveCarrier() != "mail" && strings.TrimSpace(cfg.PublicIP) != "" && udpSidecarActualPort > 0 && sess.MarkUDPMigrateOffered() {
				if offer, oerr := udpsidecar.NewMigrationOffer(strings.TrimSpace(cfg.PublicIP), udpSidecarActualPort, 90*time.Second); oerr == nil {
					if rawOffer, merr := offer.Marshal(); merr == nil {
						_ = sess.SendControlExtension(conflux.CmdUDPMigrate, rawOffer)
					}
				}
			}
		},
		func(sid [16]byte) {
			if udpSidecarSrv != nil {
				udpSidecarSrv.UnbindSession(sid)
			}
		},
	)
	if userStore != nil {
		helixReg.SetUserCallbacks(userStore.TryAcquireSession, userStore.ReleaseSession)
		userStore.OnRevoke(func(uid [8]byte) {
			kicked := helixReg.KickUser(uid)
			rec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "user_revoked_kicked",
				Detail: map[string]any{
					"user_id": fmt.Sprintf("%x", uid[:]),
					"kicked":  kicked,
				},
			})
			log.Printf("[Aether-Users] Revoked user %x -> kicked %d active Conflux session(s)", uid[:], kicked)
		})
	}

	humaSrv := netguise_huma.NewServerWithOptions(cfg.PSK, netguise_huma.ServerOptions{}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "huma", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	humaSrv.SetDiag(rec)

	anytlsRC := fep.NewReplayCache()
	anytlsSrv := anytls_tcp.NewServerWithOptions(cfg.PSK, anytls_tcp.ServerOptions{
		PaddingScheme: cfg.AnyTLSPaddingScheme,
		AllowEKMAuth:  true,
		ReplayCache:   anytlsRC,
	}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "anytls", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	anytlsSrv.SetDiag(rec)

	probeKey := sha256.Sum256([]byte("aether-selfprobe-" + cfg.PSK))
	probeAEAD, _ := chacha20poly1305.New(probeKey[:])
	diagRC := fep.NewReplayCache()
	probeRC := fep.NewReplayCache()
	h2RC := fep.NewReplayCache()

	verifyDiag := func(r *http.Request) bool {
		return VerifyDiagEKMRequest(r, cfg.PSK, diagRC)
	}

	var telCol *telemetry.Collector
	if strings.TrimSpace(cfg.TelemetryDir) != "" {
		if tc, terr := telemetry.NewCollector(telemetry.Config{
			Dir:      cfg.TelemetryDir,
			HostRole: "vps",
			NetType:  "vps",
		}); terr != nil {
			log.Printf("[Aether-Telemetry] disabled (%s): %v", cfg.TelemetryDir, terr)
		} else {
			telCol = tc
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		anytlsSrv.HandleHTTP(w, r, humaSrv)
	})
	// AUD-01 / AUD-20 / AUD-29: EKM+nonce-bound HMAC auth (no static token!), POST/DELETE only for reset.
	mux.HandleFunc("/api/v1/diag", func(w http.ResponseWriter, r *http.Request) {
		if !verifyDiag(r) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodDelete || (r.Method == http.MethodPost && r.URL.Query().Get("reset") == "1") {
			rec.Reset()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec.Snapshot())
	})
	mux.HandleFunc("/api/v1/telemetry/stats", func(w http.ResponseWriter, r *http.Request) {
		if !verifyDiag(r) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(telCol.Stats())
	})
	// AUD-20: ReplayCache checked strictly AFTER probeAEAD.Open succeeds (AUD-04).
	mux.HandleFunc("/api/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			humaSrv.ServeHTTP(w, r)
			return
		}
		ct, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || len(ct) < 12+chacha20poly1305.Overhead {
			humaSrv.ServeHTTP(w, r)
			return
		}
		plain, err := probeAEAD.Open(nil, ct[:12], ct[12:], nil)
		if err != nil || string(plain) != "AETHER-PROBE-V1" {
			humaSrv.ServeHTTP(w, r)
			return
		}
		var probeKey16 [16]byte
		probeTag := sha256.Sum256(append([]byte("probe:"), ct[:12]...))
		copy(probeKey16[:], probeTag[:16])
		if !probeRC.CheckAndAdd(probeKey16) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		rec.Record(diag.Event{Carrier: "probe", Kind: "self_probe_ok", Peer: r.RemoteAddr})
		nonce := make([]byte, 12)
		_, _ = rand.Read(nonce)
		resp := probeAEAD.Seal(nonce, nonce, []byte("AETHER-OK-V1"), nil)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(resp)
	})
	mux.HandleFunc(h2connect.EndpointPath, h2connect.NewServerHandlerWithOptions(legacyPSK, h2connect.ServerOptions{
		CoverHandler:        humaSrv,
		ReplayCache:         h2RC,
		AcceptLegacyHeaders: true,
		UserResolver:        extractHTTPRequestUser,
	}, func(st io.ReadWriteCloser) {
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": "h2connect"}})
		if err := helixReg.HandleCarrierLeg(st, "h2connect"); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "h2connect"}})
		}
	}))

	// Phase D: CDN-compatible Helix-XHTTP Split-HTTP carrier (packet-up POST + stream-down GET + O(1) per-user auth).
	var xhttpUserLookup func([8]byte) (string, bool)
	if userStore != nil {
		xhttpUserLookup = userStore.LookupSecret
	}
	xhttpRC := fep.NewReplayCache()
	xhttpSrv := xhttp_carrier.NewServer(legacyPSK, xhttp_carrier.ServerOptions{
		BasePath:         cfg.XHTTPPath,
		ServerStaticPub:  srvPub,
		ServerStaticPriv: srvStaticPriv,
		AnonPQRing:       anonPQRing,
		UserLookup:       xhttpUserLookup,
		CoverHandler:     humaSrv,
		ReplayCache:      xhttpRC,
	}, func(st io.ReadWriteCloser) {
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": "xhttp"}})
		if err := helixReg.HandleCarrierLeg(st, "xhttp"); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "xhttp"}})
		}
	})
	mux.Handle(xhttpSrv.BasePath()+"/", xhttpSrv)

	var xhttpOriginHTTP *http.Server
	if originAddr := strings.TrimSpace(cfg.XHTTPOriginAddr); originAddr != "" {
		oLn, oErr := netutil.ListenTCPNoMPTCP(srvCtx, "tcp", originAddr)
		if oErr != nil {
			log.Printf("[Aether-XHTTP Origin] listen %s failed: %v", originAddr, oErr)
		} else {
			xhttpOriginHTTP = &http.Server{
				Handler:           xhttpSrv,
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() { _ = xhttpOriginHTTP.Serve(oLn) }()
			log.Printf("[Aether-XHTTP Origin] listening on http://%s%s (ready for Caddy/Nginx/Cloudflare Tunnel)",
				oLn.Addr().String(), xhttpSrv.BasePath())
		}
	}

	// Whitelist Mode: Optional IMAP4rev1 Drafts carrier(s) (Yandex / Rambler / Mail.ru / Custom).
	// Supports running multiple mailboxes simultaneously (e.g. Yandex + Rambler side by side).
	var rawMailCfgs []mail_carrier.Config
	if strings.TrimSpace(cfg.MailCarrier.Username) != "" || strings.TrimSpace(cfg.MailCarrier.Password) != "" {
		rawMailCfgs = append(rawMailCfgs, cfg.MailCarrier)
	}
	for _, extra := range cfg.MailCarriers {
		if strings.TrimSpace(extra.Username) != "" || strings.TrimSpace(extra.Password) != "" {
			rawMailCfgs = append(rawMailCfgs, extra)
		}
	}

	var mailCfgs []mail_carrier.Config
	seenMail := make(map[string]struct{}, len(rawMailCfgs))
	for _, mc := range rawMailCfgs {
		if strings.TrimSpace(mc.PSK) == "" {
			mc.PSK = cfg.PSK
		}
		mc = mc.Normalized()
		if err := mc.Validate(); err != nil {
			srvCancel()
			if xhttpOriginHTTP != nil {
				_ = xhttpOriginHTTP.Close()
			}
			_ = xhttpSrv.Close()
			if udpSidecarSrv != nil {
				_ = udpSidecarSrv.Close()
			}
			anonPQRing.Close()
			_ = helixReg.Close()
			_ = humaSrv.Close()
			if telCol != nil {
				telCol.Close()
			}
			rec.Close()
			return nil, fmt.Errorf("mail carrier config (%s): %w", mc.Username, err)
		}
		dedupKey := strings.ToLower(mc.ServerAddr + "|" + mc.Username + "|" + mc.Channel)
		if _, dup := seenMail[dedupKey]; dup {
			continue
		}
		seenMail[dedupKey] = struct{}{}
		if mc.Logf == nil {
			mc.Logf = log.Printf
		}
		mailCfgs = append(mailCfgs, mc)
	}

	var mailSrvs []*mail_carrier.Server
	var mailRetryCfgs []mail_carrier.Config
	for _, mcfg := range mailCfgs {
		provTag := mcfg.Provider
		onMailStream := func(st io.ReadWriteCloser) {
			rec.Record(diag.Event{Carrier: "mail", Kind: "session_ok", Detail: map[string]any{"via": "mail", "provider": provTag}})
			if err := helixReg.HandleCarrierLeg(st, "mail"); err != nil {
				rec.Record(diag.Event{Level: "warn", Carrier: "mail", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "mail", "provider": provTag}})
			}
		}
		ms, merr := mail_carrier.StartServer(srvCtx, mcfg, onMailStream)
		if merr != nil {
			if cfg.AllowPrivateForTest {
				srvCancel()
				for _, started := range mailSrvs {
					_ = started.Close()
				}
				if xhttpOriginHTTP != nil {
					_ = xhttpOriginHTTP.Close()
				}
				_ = xhttpSrv.Close()
				if udpSidecarSrv != nil {
					_ = udpSidecarSrv.Close()
				}
				anonPQRing.Close()
				_ = helixReg.Close()
				_ = humaSrv.Close()
				if telCol != nil {
					telCol.Close()
				}
				rec.Close()
				return nil, fmt.Errorf("start mail carrier (%s): %w", mcfg.Username, merr)
			}
			log.Printf("[Aether-Mail:%s] initial IMAP connect failed (%v); retrying in background while :%d Reality stays active", mcfg.Provider, merr, cfg.TCPPort)
			mailRetryCfgs = append(mailRetryCfgs, mcfg)
		} else {
			mailSrvs = append(mailSrvs, ms)
		}
	}

	cleanupInit := func() {
		srvCancel()
		for _, ms := range mailSrvs {
			_ = ms.Close()
		}
		if xhttpOriginHTTP != nil {
			_ = xhttpOriginHTTP.Close()
		}
		if xhttpSrv != nil {
			_ = xhttpSrv.Close()
		}
		if udpSidecarSrv != nil {
			_ = udpSidecarSrv.Close()
		}
		if anonPQRing != nil {
			anonPQRing.Close()
		}
		_ = helixReg.Close()
		_ = humaSrv.Close()
		if telCol != nil {
			telCol.Close()
		}
		rec.Close()
	}

	optSrv, err := startOptServerCarriers(srvCtx, cfg, cert, mux, humaSrv, helixReg, rec, verifyDiag)
	if err != nil {
		cleanupInit()
		return nil, err
	}

	// All other paths (including retired /api/v1/pdk) -> NetGuise-Huma v2 + Cover Site
	mux.Handle("/", humaSrv)

	var ln *reality.Listener
	// MEM-P1-1: Leave http.Server.IdleTimeout=0 and http2.Server.IdleTimeout=0 to avoid the
	// x/net/http2 LIFO defer bug where closeAllStreamsOnConnClose() re-arms sc.idleTimer AFTER
	// defer sc.idleTimer.Stop(), pinning ~20-33 MiB of closed serverConn graphs for 30s!
	// Use http2.Server.ReadIdleTimeout + PingTimeout instead (cleanly stopped on defer, never re-armed).
	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       0,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if ln != nil {
				if uid, sec, ok := ln.LookupConnUser(c); ok {
					return context.WithValue(ctx, httpConnUserKey{}, httpConnUserVal{userID: uid, userSecret: sec})
				}
			}
			return ctx
		},
		ConnState: func(c net.Conn, cs http.ConnState) {
			if (cs == http.StateClosed || cs == http.StateHijacked) && ln != nil {
				ln.ForgetConnUser(c)
			}
		},
	}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{
		MaxUploadBufferPerConnection: 16 << 20, // 16MB connection window for high-BDP WAN
		MaxUploadBufferPerStream:     4 << 20,  // 4MB per-stream window
		MaxReadFrameSize:             65536,    // 64KB max H2 DATA frame
		IdleTimeout:                  0,
		ReadIdleTimeout:              45 * time.Second,
		PingTimeout:                  15 * time.Second,
	}); err != nil {
		optSrv.Close()
		cleanupInit()
		return nil, err
	}

	rawLn, err := netutil.ListenTCPNoMPTCP(srvCtx, "tcp", fmt.Sprintf(":%d", cfg.TCPPort))
	if err != nil {
		optSrv.Close()
		cleanupInit()
		return nil, fmt.Errorf("tcp listen :%d: %w", cfg.TCPPort, err)
	}
	isLoopbackDonor := strings.HasPrefix(cfg.RealityDonor, "127.0.0.1:") || strings.HasPrefix(cfg.RealityDonor, "[::1]:")
	isLocalhostDonor := strings.HasPrefix(strings.ToLower(cfg.RealityDonor), "localhost:")
	skipInitialProbe := isLoopbackDonor && cfg.DonorPool == nil && len(cfg.DonorCandidates) == 0

	donorPool := cfg.DonorPool
	if donorPool == nil {
		if len(cfg.DonorCandidates) > 0 {
			cands := make([]string, 0, 1+len(cfg.DonorCandidates))
			if explicitDonor != "" {
				cands = append(cands, explicitDonor)
			}
			cands = append(cands, cfg.DonorCandidates...)
			donorPool = reality.NewDonorPool(cands)
		} else if (explicitDonor == "" || cfg.DonorAuto) && !isLoopbackDonor && !isLocalhostDonor {
			cands := make([]string, 0, 1+len(reality.DefaultDonors))
			if cfg.RealityDonor != "" {
				cands = append(cands, cfg.RealityDonor)
			}
			cands = append(cands, reality.DefaultDonors...)
			donorPool = reality.NewDonorPool(cands)
		}
	}
	donorList := cfg.DonorCandidates
	if len(donorList) == 0 && donorPool != nil {
		donorList = donorPool.Candidates()
	}

	var rsaSigner crypto.Signer
	if rsaKey != nil {
		rsaSigner = rsaKey
	}
	var userLookupFn func([8]byte) (string, bool)
	if userStore != nil {
		userLookupFn = userStore.LookupSecret
	}
	var wrapWireFn func(net.Conn, string) (net.Conn, func(reality.WireConnVerdict))
	var onDonorEvFn func(kind, donor, detail string)
	if telCol != nil {
		stealthProf := cfg.StealthProfile
		wrapWireFn = func(raw net.Conn, remoteIP string) (net.Conn, func(reality.WireConnVerdict)) {
			peerHash := telCol.HashPeer(remoteIP)
			tap := telCol.WrapConn(raw, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:    "vps_incoming",
					Carrier:  "reality",
					Profile:  stealthProf,
					Workload: "live_vpn",
					PeerHash: peerHash,
				},
				ServerSide: true,
				KeepSNI:    true,
			})
			return tap, func(v reality.WireConnVerdict) {
				tap.UpdateMeta(func(m *telemetry.FlowMeta) {
					m.AuthMode = v.AuthMode
					if v.SNI != "" {
						m.SNI = v.SNI
					}
					switch v.AuthMode {
					case "direct":
						m.Label = "helix_vps_direct"
						m.Carrier = "direct"
					case "http":
						m.Label = "helix_vps_http"
						m.Carrier = "h2"
					default:
						m.Label = "vps_probe_fallback"
						m.Carrier = "fallback"
						m.Workload = "probe"
					}
				})
				if strings.HasPrefix(v.AuthMode, "fallback") {
					telCol.RecordEvent(telemetry.DPIEvent{
						Kind:    "vps_probe_fallback",
						Carrier: "fallback",
						SNI:     v.SNI,
						FlowID:  tap.FlowID(),
						Detail: map[string]any{
							"auth_mode": v.AuthMode,
							"donor":     v.Donor,
							"peer_hash": peerHash,
						},
					})
				}
			}
		}
		onDonorEvFn = func(kind, donor, detail string) {
			telCol.RecordEvent(telemetry.DPIEvent{
				Kind:    kind,
				Carrier: "reality",
				SNI:     donor,
				Detail:  map[string]any{"detail": detail},
			})
		}
	}

	ln = reality.NewListenerWithOptions(rawLn, cert, legacyPSK, cfg.RealityDonor, rec, reality.ListenerOptions{
		ServerStaticSeed:      seed,
		AllowedShortIDs:       cfg.AllowedShortIDs,
		UserLookup:            userLookupFn,
		DonorList:             donorList,
		DonorPool:             donorPool,
		AutoScanDonor:         cfg.DonorAuto,
		ParityRefreshInterval: cfg.DonorRotationInterval,
		SkipInitialProbe:      skipInitialProbe,
		SigningKeyRSA:         rsaSigner,
		AllowedSNIs:           cfg.AllowedSNIs,
		WrapWireConn:          wrapWireFn,
		OnDonorEvent:          onDonorEvFn,
	})
	ln.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		// Stage 2: Bind outer Reality TLS 1.3 RFC 5705 EKM directly into inner HLX8/HLX9 handshake.
		// Phase B (ZTB v2): Skip outer Hop-2 EKM wrapping on bridge-relayed connections so the client's
		// end-to-end HLX9 X-Wing handshake (pinned to ExitStaticPub) completes cleanly across the RU bridge!
		leg := c
		via := "direct"
		if reality.IsBridgeRelayConn(c) {
			via = "ztb-direct"
		} else {
			leg = reality.WrapEKMConn(c)
		}
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Peer: c.RemoteAddr().String(), Detail: map[string]any{"via": via}})
		if err := helixReg.HandleCarrierLeg(leg, via); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": via}})
		}
	})
	go func() { _ = httpSrv.Serve(ln) }()

	pinHex := ln.CertPinSHA256()
	if pinBytes, perr := DecodeKey32(pinHex); perr == nil && len(pinBytes) == 32 {
		copy(certPin[:], pinBytes)
	}

	activeDonor := ln.ActiveDonor()
	poolSize := 1
	if donorPool != nil && donorPool.Len() > 0 {
		poolSize = donorPool.Len()
	}
	srv := &Server{
		cfg:             cfg,
		ctx:             srvCtx,
		cancel:          srvCancel,
		httpSrv:         httpSrv,
		realityLn:       ln,
		opt:             optSrv,
		helixReg:        helixReg,
		udpSidecar:      udpSidecarSrv,
		xhttpSrv:        xhttpSrv,
		xhttpOriginHTTP: xhttpOriginHTTP,
		mailSrvs:        mailSrvs,
		userStore:       userStore,
		ownsUserStore:   ownsUserStore,
		humaSrv:         humaSrv,
		anytlsSrv:       anytlsSrv,
		Diag:            rec,
		Telemetry:       telCol,
		serverStaticPub: srvPub,
		anonPQRing:      anonPQRing,
		manifestPub:     manifestPub,
		manifestPriv:    manifestPriv,
		manifestWitness: append([]ed25519.PrivateKey(nil), cfg.ManifestWitnessKeys...),
		certPinHex:      pinHex,
		certPin:         certPin,
		effectiveSNI:    cfg.SNI,
		realityDonor:    activeDonor,
	}
	// Sign initial Epoch=1 Signed Server Statement (Swell ePrint 2026/2924) with current SNI pool & XHTTP/UDP metadata.
	_, _ = srv.UpdateSignedManifest(helix_crypto.ServerManifest{
		Epoch:         1,
		AltSNIs:       srv.AllowedAltSNIs(),
		DirectUDPHost: strings.TrimSpace(cfg.PublicIP),
		DirectUDPPort: udpSidecarActualPort,
		XHTTPPath:     xhttpSrv.BasePath(),
		Capabilities:  []string{"swrlnc", "olympus-rlcc", "uniproxy", "stork", "h2wf", "netguise", "hlx91", "akem-pq-fs", "akem-pq-wire", "manifest-chain"},
	})
	srvRef.Store(srv)
	for _, retryCfg := range mailRetryCfgs {
		go func(ctx context.Context, s *Server, mcfg mail_carrier.Config) {
			provTag := mcfg.Provider
			onMailStream := func(st io.ReadWriteCloser) {
				rec.Record(diag.Event{Carrier: "mail", Kind: "session_ok", Detail: map[string]any{"via": "mail", "provider": provTag}})
				if err := helixReg.HandleCarrierLeg(st, "mail"); err != nil {
					rec.Record(diag.Event{Level: "warn", Carrier: "mail", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "mail", "provider": provTag}})
				}
			}
			backoff := 5 * time.Second
			for ctx.Err() == nil {
				t := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
				ms, merr := mail_carrier.StartServer(ctx, mcfg, onMailStream)
				if merr != nil {
					log.Printf("[Aether-Mail:%s] reconnect retry failed (%v); next retry in %s", mcfg.Provider, merr, backoff)
					backoff = min(backoff*2, 60*time.Second)
					continue
				}
				s.mailMu.Lock()
				if ctx.Err() != nil {
					s.mailMu.Unlock()
					_ = ms.Close()
					return
				}
				s.mailSrvs = append(s.mailSrvs, ms)
				s.mailMu.Unlock()
				return
			}
		}(srvCtx, srv, retryCfg)
	}
	// R4-wire: Periodically rotate the ML-KEM-768 anonymity key ring (default 6h, 12h grace window)
	// so expired decapsulation seeds are proactively evicted & wiped in production for Forward Secrecy.
	rotInterval := cfg.AnonPQRotateInterval
	if rotInterval == 0 {
		rotInterval = 6 * time.Hour
	}
	if rotInterval > 0 {
		go func(ctx context.Context, s *Server, interval time.Duration) {
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if ep, _, rerr := s.RotateAnonPQEpoch(); rerr == nil {
						log.Printf("[Aether-R4] Rotated ML-KEM-768 anonymity epoch -> %d (evicted expired keys wiped)", ep)
					}
				}
			}
		}(srvCtx, srv, rotInterval)
	}
	if telCol != nil {
		// Periodic 15-minute VPS health & DPI pressure heartbeat (bound strictly to srvCtx).
		go func(ctx context.Context, s *Server, col *telemetry.Collector) {
			emit := func(kind string) {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				var anonEp uint64
				if s.anonPQRing != nil {
					if ep, _, ok := s.anonPQRing.Active(); ok {
						anonEp = ep
					}
				}
				det := map[string]any{
					"active_donor":   s.RealityDonor(),
					"manifest_epoch": s.SignedManifestEpoch(),
					"anon_pq_epoch":  anonEp,
					"goroutines":     runtime.NumGoroutine(),
					"heap_mb":        float64(ms.HeapAlloc) / (1024.0 * 1024.0),
				}
				if s.realityLn != nil {
					det["reality_authed"] = s.realityLn.AuthedCount.Load()
					det["reality_direct"] = s.realityLn.DirectCount.Load()
					det["reality_fallbacks"] = s.realityLn.FallbackCount.Load()
					det["sniff_dropped"] = s.realityLn.SniffDroppedCount.Load()
					det["fallback_dropped"] = s.realityLn.FallbackDroppedCount.Load()
					det["donor_rotations"] = s.realityLn.DonorRotationCount.Load()
				}
				col.RecordEvent(telemetry.DPIEvent{
					Kind:    kind,
					Carrier: "system",
					SNI:     s.EffectiveSNI(),
					Detail:  det,
				})
			}
			emit("vps_started")
			t := time.NewTicker(15 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					emit("health_heartbeat")
				}
			}
		}(srvCtx, srv, telCol)
	}
	rec.Record(diag.Event{
		Carrier: "system",
		Kind:    "server_started",
		Detail: map[string]any{
			"version":         "Aether-Helix v" + version.Version,
			"public_ip":       cfg.PublicIP,
			"tcp_port":        cfg.TCPPort,
			"sni":             cfg.SNI,
			"reality_donor":   activeDonor,
			"donor_pool_size": poolSize,
			"stealth_profile": cfg.StealthProfile,
			"spub_prefix":     srv.ServerStaticPubB64()[:min(8, len(srv.ServerStaticPubB64()))],
			"pq_algo":         "Helix-v8.2(HLXA/R4-PQAnonFS+R5-ManifestChain+R8-TLSident+R0-Telemetry+SWRLNC-R6+OlympusRLCC-R6)",
			"carriers":        optSrv.Banner(),
			"diag_log":        cfg.DiagLogPath,
			"telemetry_dir":   cfg.TelemetryDir,
		},
	})

	log.Printf("[Aether-Helix v%s Server] READY -> Reality+O1Users+R4Wire+R5Chain+R7Sub+R8Parity+R0Tel(%v)+NoMPTCP+(:%d/tcp -> %s, pool=%d) | XHTTP=%s(H2WF) | MailDrafts=%d | UDP-Sidecar=%v | Stealth=%s | %s",
		version.Version, telCol != nil, cfg.TCPPort, activeDonor, poolSize, xhttpSrv.BasePath(), len(mailCfgs), udpSidecarSrv != nil, cfg.StealthProfile, optSrv.Banner())
	return srv, nil
}

func (s *Server) Close() error {
	// Cancel server shutdown context FIRST so all active proxy splices and upstream dials
	// tear down immediately with zero 15s half-close wedge (MEM-P1-3).
	if s.cancel != nil {
		s.cancel()
	}
	if s.opt != nil {
		s.opt.Close()
	}
	var firstErr error
	if s.httpSrv != nil {
		if err := s.httpSrv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// MEM-P2-3: Close realityLn explicitly in case Close() races ahead of httpSrv.Serve(ln) trackListener.
	if s.realityLn != nil {
		_ = s.realityLn.Close()
	}
	if s.helixReg != nil {
		_ = s.helixReg.Close()
	}
	if s.udpSidecar != nil {
		_ = s.udpSidecar.Close()
	}
	if s.xhttpOriginHTTP != nil {
		_ = s.xhttpOriginHTTP.Close()
	}
	if s.xhttpSrv != nil {
		_ = s.xhttpSrv.Close()
	}
	s.mailMu.Lock()
	allMail := s.mailSrvs
	s.mailSrvs = nil
	s.mailMu.Unlock()
	for _, ms := range allMail {
		if ms != nil {
			_ = ms.Close()
		}
	}
	if s.ownsUserStore && s.userStore != nil {
		_ = s.userStore.Close()
	}
	if s.humaSrv != nil {
		_ = s.humaSrv.Close()
	}
	if s.anonPQRing != nil {
		s.anonPQRing.Close()
	}
	if s.Telemetry != nil {
		s.Telemetry.Close()
	}
	if s.Diag != nil {
		s.Diag.Close()
	}
	return firstErr
}
