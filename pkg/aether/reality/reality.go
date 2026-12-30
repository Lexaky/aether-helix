package reality

import (
	"context"
	"crypto"
	"errors"
	"net"
	"proto-lab/pkg/aether/morph"
	"sync"
	"time"
)

// Module 4: Aether-Reality v3 — Zero-Domain TLS 1.3 Handshake Borrowing, Active-MITM Immunity,
// PQ/JA4S Parity, Zero-Parse Fallback Splice, and Userspace No-Root Desync.
//
// Security & Stealth Guarantees (v7.1 + v7.2):
//  1. Chrome 133 uTLS ClientHello (ALPS 17613, X25519MLKEM768 + X25519) with distinct Desktop vs Android profiles.
//  2. ZERO blind InsecureSkipVerify: every client connection enforces cryptographic VerifyPeerCertificate
//     against ServerCertPin and/or per-handshake Reality cert proof (X25519 ServerStaticPub or PSK binding
//     to ClientHello.Random + SessionID + SPKI + Serial) BEFORE any inner H2/AnyTLS/Helix bytes or headers leave!
//  3. RFC 5705 ExportKeyingMaterial (EKM) exported cleanly on both client (*utls.UConn) and server (*tls.Conn).
//  4. Zero-Parse Fallback Splice (USENIX'25): unauthenticated, malformed, or replayed connections are
//     transparently L4-spliced to the real donor with ZERO local TLS alerts, bounded by concurrency semaphore
//     + idle/total deadlines (slowloris/open-proxy DoS immune).
//  5. Periodic 6-12h DonorProfile refresh + PQ/JA4S CurvePreferences matching (±0B ServerHello & Certificate parity).
//  6. Server-side 2-record TLS ClientHello reassembly supporting userspace tlsrec desync (--auto=torst).

const (
	AuthNone   = 0
	AuthHTTP   = 1 // Standard HTTP/2 Reality client (H2Connect, AnyTLS, Huma, /api/v1/probe, /api/v1/diag)
	AuthDirect = 2 // Helix-Direct raw TLS 1.3 leg (ZERO HTTP/2, ZERO AnyTLS, ZERO WINDOW_UPDATE!)

	// DefaultEKMLabel is the standardized RFC 5705 exporter label binding outer Reality TLS 1.3 to inner HLX8.
	DefaultEKMLabel = "EXPORTER-aether-helix-v72-ekm"

	OSProfileAuto    = "auto"
	OSProfileDesktop = "desktop"
	OSProfileAndroid = "android"

	defaultMaxConcurrentFallbacks = 64
	defaultMaxFallbacksPerIP      = 4
	defaultMaxConcurrentSniffs    = 256
	defaultMaxSniffsPerIP         = 32
	defaultFallbackIdleTimeout    = 30 * time.Second
	defaultFallbackWriteTimeout   = 5 * time.Second
	defaultFallbackMaxLifetime    = 120 * time.Second
	defaultFallbackHalfCloseGrace = 2 * time.Second
	defaultParityRefreshMin       = 6 * time.Hour
	defaultParityRefreshMax       = 12 * time.Hour
	defaultWarmPoolSize           = 2
	defaultWarmTTLMin             = 15 * time.Second
	defaultWarmTTLMax             = 25 * time.Second
	defaultFirstByteSniffTimeout  = 1800 * time.Millisecond
	defaultChunkSniffTimeout      = 1200 * time.Millisecond
	defaultMaxTotalSniffTimeout   = 3000 * time.Millisecond
)

var defaultAllowedShortIDs = [1][8]byte{{}}

var sniffBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

var (
	ErrPeerVerificationFailed = errors.New("reality: cryptographic TLS peer verification failed (possible active MITM)")
	ErrEKMUnsupported         = errors.New("reality: connection does not support RFC 5705 ExportKeyingMaterial")
)

// WireDialInfo describes an outbound client Reality TCP connection for raw wire telemetry tapping.
type WireDialInfo struct {
	Addr       string
	SNI        string
	Direct     bool
	DesyncMode string
	OuterPQ    bool
}

// WireConnVerdict tags an accepted server TCP connection after ClientHello classification.
type WireConnVerdict struct {
	AuthMode        string // "direct" | "http" | "fallback_non_ch" | "fallback_no_state" | "fallback_sni" | "fallback_invalid_ch" | "fallback_unauth"
	SNI             string // Matched allowed SNI (empty for unmatched probe SNIs)
	Donor           string
	EmulatedDelayMs float64
}

// DialOptions configures client-side Reality TLS verification, OS fingerprint, and userspace desync.
type DialOptions struct {
	ServerCertPin    string                                                            // Optional SHA-256 hex/base64url pin of server leaf cert DER or SPKI
	ServerStaticPub  []byte                                                            // Optional 32-byte server static X25519 public key (matches helix_crypto ServerStaticPub)
	ShortID          [8]byte                                                           // Optional 8-byte per-user Reality ShortID / UserID (default all-zero)
	MultiUserAuth    bool                                                              // Use v8.0 O(1) masked-UserID ECDH-bound SessionID (requires non-zero ShortID & ServerStaticPub)
	BridgeRelay      bool                                                              // v8.0 Phase B: ZTB v2 Hop-2 bridge relay flag (disables outer EKM binding on Exit while keeping full E2E HLX9)
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error) // Optional custom TCP dialer (e.g., physical NIC binding on TUN)
	WrapWireConn     func(raw net.Conn, info WireDialInfo) net.Conn                    // Optional zero-payload TLS wire-tap wrapper placed directly over the raw TCP socket
	DesyncMode       string                                                            // "", "tlsrec_soft", "tlsrec", "tcp_split", "tcp_oob", "tlsrec+split" (--auto=torst fallback / preset)
	DesyncSplitBytes int                                                               // Optional split offset for tcp_split (1..3 bytes, default 2)
	DesyncSplitDelay time.Duration                                                     // Optional inter-segment delay for desync (default 1-2ms)
	OSProfile        string                                                            // "auto" | "desktop" | "android"
	DisableOuterPQ   bool                                                              // Omit X25519MLKEM768 from outer ClientHello (~517B 1-segment X25519; avoids 3-strike PQ TSPU blackhole while inner HLX8 provides full ML-KEM-768!)
	HandshakeTimeout time.Duration                                                     // Optional handshake timeout (default 10s)
}

// ListenerOptions configures server-side Reality parity, static key binding, donor scanning, and DoS limits.
type ListenerOptions struct {
	ServerStaticSeed       []byte                                                                // Optional 32+ byte server static seed (matches helix_crypto ServerStaticSeed)
	PrevServerStaticSeed   []byte                                                                // §7.6: Optional previous 32+ byte server static seed accepted during key-rotation grace period
	AllowedShortIDs        [][8]byte                                                             // Optional per-user allowed 8-byte ShortIDs (empty allows default [8]byte{})
	UserLookup             func(userID [8]byte) (string, bool)                                   // Optional v8.0 O(1) lock-free per-user secret lookup (returns userSecret, active)
	DonorList              []string                                                              // Optional ordered fallback donor candidates
	DonorPool              *DonorPool                                                            // Optional rotating pool of 0x1301 ParityCompatible donors (supersedes DonorList when set)
	AutoScanDonor          bool                                                                  // If true and primary donor fails, probe DonorPool / DonorList / DefaultDonors for clean TLS1.3+H2 donor
	ParityRefreshInterval  time.Duration                                                         // Parity recalibration & rotation interval (default randomized 6-12h)
	MaxConcurrentFallbacks int                                                                   // Semaphore limit for concurrent Zero-Parse fallback splices (default 64)
	MaxFallbacksPerIP      int                                                                   // Per-IP / per-/24 (IPv4) / per-/56 (IPv6) concurrent fallback cap (default 4, RL-07)
	MaxConcurrentSniffs    int                                                                   // Semaphore limit for concurrent pre-auth ClientHello sniffs (default 256)
	MaxSniffsPerIP         int                                                                   // Per-source-IP concurrent pre-auth sniff cap (default 32)
	FallbackIdleTimeout    time.Duration                                                         // Per-splice idle read/write timeout (default 30s)
	FallbackMaxLifetime    time.Duration                                                         // Hard max lifetime of a fallback splice (default 120s)
	FirstByteSniffTimeout  time.Duration                                                         // Pre-splice wait before transparently forwarding idle 0-byte conns to donor (default 1800ms, RL-04)
	SkipInitialProbe       bool                                                                  // Skip synchronous initial donor probe (useful for fast startup / isolated unit tests)
	AllowPrivateDonorForTest bool                                                                // ONLY for local loopback unit tests: disables post-DNS SSRF IP filter on donor dials (default false, RL-06)
	UserSNIValidator       func(userID [8]byte, sni string) bool                                 // Optional Block-A-Mole (R7) per-user SNI subset enforcement (RL-02); false -> silent donor fallback
	AllowBridgeRelay       func(userID [8]byte, hasUser bool) bool                               // Optional predicate authorizing FlagBridgeRelay=0x01 on direct auth (default nil -> ignore FlagBridgeRelay, XV-CP-03/RL-14)
	BridgeRelayPSK         string                                                                // Optional dedicated Hop-2 bridge PSK automatically authorized to assert FlagBridgeRelay (XV-CP-03/RL-14)
	SigningKeyRSA          crypto.Signer                                                         // Optional persistent RSA-2048 signing key so certpin stays stable for RSA donors across restarts
	AllowedSNIs            []string                                                              // Optional additional SNIs permitted for authenticated Reality handshakes
	DisableTrafficProbe    bool                                                                  // Disable background CenShaper per-donor HTTP/2 traffic profiling
	OnDonorTrafficProfile  func(*morph.DonorTrafficProfile)                                      // Optional callback when a new per-donor H2 traffic profile is captured
	WrapWireConn           func(raw net.Conn, remoteIP string) (net.Conn, func(WireConnVerdict)) // Optional zero-payload TLS wire-tap for both authed & fallback/probe flows
	OnDonorEvent           func(kind, donor, detail string)                                      // Optional callback for donor rotation/failure telemetry events
}
