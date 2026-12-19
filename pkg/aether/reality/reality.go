package reality

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/fep"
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
	defaultMaxConcurrentSniffs    = 256
	defaultMaxSniffsPerIP         = 32
	defaultFallbackIdleTimeout    = 30 * time.Second
	defaultFallbackMaxLifetime    = 120 * time.Second
	defaultFallbackHalfCloseGrace = 2 * time.Second
	defaultParityRefreshMin       = 6 * time.Hour
	defaultParityRefreshMax       = 12 * time.Hour
	defaultWarmPoolSize           = 2
	defaultWarmTTLMin             = 15 * time.Second
	defaultWarmTTLMax             = 25 * time.Second
	defaultFirstByteSniffTimeout  = 1800 * time.Millisecond
	defaultChunkSniffTimeout      = 1500 * time.Millisecond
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

// DialOptions configures client-side Reality TLS verification, OS fingerprint, and userspace desync.
type DialOptions struct {
	ServerCertPin    string                                                            // Optional SHA-256 hex/base64url pin of server leaf cert DER or SPKI
	ServerStaticPub  []byte                                                            // Optional 32-byte server static X25519 public key (matches helix_crypto ServerStaticPub)
	ShortID          [8]byte                                                           // Optional 8-byte per-user Reality ShortID / UserID (default all-zero)
	MultiUserAuth    bool                                                              // Use v8.0 O(1) masked-UserID ECDH-bound SessionID (requires non-zero ShortID & ServerStaticPub)
	BridgeRelay      bool                                                              // v8.0 Phase B: ZTB v2 Hop-2 bridge relay flag (disables outer EKM binding on Exit while keeping full E2E HLX9)
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error) // Optional custom TCP dialer (e.g., physical NIC binding on TUN)
	DesyncMode       string                                                            // "", "tlsrec_soft", "tlsrec", "tcp_split", "tcp_oob", "tlsrec+split" (--auto=torst fallback / preset)
	DesyncSplitBytes int                                                               // Optional split offset for tcp_split (1..3 bytes, default 2)
	DesyncSplitDelay time.Duration                                                     // Optional inter-segment delay for desync (default 1-2ms)
	OSProfile        string                                                            // "auto" | "desktop" | "android"
	DisableOuterPQ   bool                                                              // Omit X25519MLKEM768 from outer ClientHello (~517B 1-segment X25519; avoids 3-strike PQ TSPU blackhole while inner HLX8 provides full ML-KEM-768!)
	HandshakeTimeout time.Duration                                                     // Optional handshake timeout (default 10s)
}

// ListenerOptions configures server-side Reality parity, static key binding, donor scanning, and DoS limits.
type ListenerOptions struct {
	ServerStaticSeed       []byte                                 // Optional 32+ byte server static seed (matches helix_crypto ServerStaticSeed)
	AllowedShortIDs        [][8]byte                              // Optional per-user allowed 8-byte ShortIDs (empty allows default [8]byte{})
	UserLookup             func(userID [8]byte) (string, bool)    // Optional v8.0 O(1) lock-free per-user secret lookup (returns userSecret, active)
	DonorList              []string                               // Optional ordered fallback donor candidates
	DonorPool              *DonorPool    // Optional rotating pool of 0x1301 ParityCompatible donors (supersedes DonorList when set)
	AutoScanDonor          bool          // If true and primary donor fails, probe DonorPool / DonorList / DefaultDonors for clean TLS1.3+H2 donor
	ParityRefreshInterval  time.Duration // Parity recalibration & rotation interval (default randomized 6-12h)
	MaxConcurrentFallbacks int           // Semaphore limit for concurrent Zero-Parse fallback splices (default 64)
	MaxConcurrentSniffs    int           // Semaphore limit for concurrent pre-auth ClientHello sniffs (default 256)
	MaxSniffsPerIP         int           // Per-source-IP concurrent pre-auth sniff cap (default 32)
	FallbackIdleTimeout    time.Duration // Per-splice idle read/write timeout (default 30s)
	FallbackMaxLifetime    time.Duration // Hard max lifetime of a fallback splice (default 120s)
	SkipInitialProbe       bool          // Skip synchronous initial donor probe (useful for fast startup / isolated unit tests)
	SigningKeyRSA          crypto.Signer                   // Optional persistent RSA-2048 signing key so certpin stays stable for RSA donors across restarts
	AllowedSNIs            []string                        // Optional additional SNIs permitted for authenticated Reality handshakes
	DisableTrafficProbe    bool                            // Disable background CenShaper per-donor HTTP/2 traffic profiling
	OnDonorTrafficProfile  func(*morph.DonorTrafficProfile) // Optional callback when a new per-donor H2 traffic profile is captured
}

func deriveKey(psk string) [32]byte {
	return blake3.Sum256([]byte("aether-reality-key-v1:" + psk))
}

// deriveServerStaticKeyFromSeed matches helix_crypto.DeriveServerStaticKey(psk, seed) exactly so
// one ServerStaticSeed / ServerStaticPub pair authenticates BOTH outer Reality TLS and inner HLX8!
func deriveServerStaticKeyFromSeed(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) < 32 {
		return nil, errors.New("reality: server static seed must be at least 32 bytes")
	}
	raw := blake3.Sum256(append([]byte("aether-helix-srv-static-v5-seed:"), seed...))
	return ecdh.X25519().NewPrivateKey(raw[:])
}

func computeSIDTagDomain(key [32]byte, domain string, salt []byte, bucket int64) [16]byte {
	var bb [8]byte
	binary.BigEndian.PutUint64(bb[:], uint64(bucket))
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(salt)
	_, _ = h.Write(bb[:])
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

// GenerateSessionID creates a 32-byte random-looking TLS SessionID for HTTP/2 Reality mode.
func GenerateSessionID(psk string) [32]byte {
	return generateSessionIDDomain(psk, "aether-reality-sid-v1")
}

// GenerateDirectSessionID creates a 32-byte random-looking TLS SessionID for Helix-Direct raw TLS 1.3 mode!
func GenerateDirectSessionID(psk string) [32]byte {
	return generateSessionIDDomain(psk, "aether-reality-direct-v4")
}

func generateSessionIDDomain(psk, domain string) [32]byte {
	var sid [32]byte
	_, _ = rand.Read(sid[:16])
	key := deriveKey(psk)
	tag := computeSIDTagDomain(key, domain, sid[:16], time.Now().Unix()/30)
	copy(sid[16:], tag[:])
	return sid
}

// VerifySessionID validates an HTTP-mode Reality SessionID (backward-compatible helper).
func VerifySessionID(sid []byte, psk string, rc *fep.ReplayCache) bool {
	return VerifySessionIDMode(sid, psk, rc) != AuthNone
}

// VerifySessionIDMode classifies a 32-byte ClientHello.SessionID into AuthHTTP, AuthDirect, or AuthNone
// across ±1 30s time buckets in constant time (always evaluates all 6 MAC checks, AUD-16 fix)
// and enforces single-use via CCS'24 ReplayCache.
func VerifySessionIDMode(sid []byte, psk string, rc *fep.ReplayCache) int {
	if len(sid) != 32 || psk == "" {
		return AuthNone
	}
	key := deriveKey(psk)
	salt := sid[:16]
	gotTag := sid[16:]
	nowB := time.Now().Unix() / 30

	mode := AuthNone
	for _, delta := range []int64{0, -1, 1} {
		wHTTP := computeSIDTagDomain(key, "aether-reality-sid-v1", salt, nowB+delta)
		httpMatch := subtle.ConstantTimeCompare(gotTag, wHTTP[:])
		mode = subtle.ConstantTimeSelect(httpMatch, AuthHTTP, mode)

		wDir := computeSIDTagDomain(key, "aether-reality-direct-v4", salt, nowB+delta)
		dirMatch := subtle.ConstantTimeCompare(gotTag, wDir[:])
		mode = subtle.ConstantTimeSelect(dirMatch, AuthDirect, mode)
	}
	if mode == AuthNone {
		return AuthNone
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], salt)
		if !rc.CheckAndAdd(rkey) {
			return AuthNone // replay attack -> seamlessly falls through to real donor!
		}
	}
	return mode
}

// =============================================================================
// M-01 (OC-01 / OC-02 / OC-16): ECDH-Bound Reality v7.5 SessionID
// =============================================================================

const (
	realitySIDVerMajor byte = 7
	realitySIDVerMinor byte = 5
	realitySIDMaxSkew       = 45 // ±45s timestamp skew window
	// FlagBridgeRelay marks a Reality-authenticated Hop-2 connection from a Zero-Trust Domestic Bridge (ZTB v2),
	// instructing the Exit server not to bind Hop-2's outer EKM into the client's E2E HLX9 handshake.
	FlagBridgeRelay byte = 0x01
)

func deriveECDHAuthKey(psk string, ss, chRandom []byte, shortID [8]byte) [32]byte {
	pskKey := deriveKey(psk)
	h := blake3.New(32, pskKey[:])
	_, _ = h.Write([]byte("aether-reality-sid-v75"))
	_, _ = h.Write(ss)
	_, _ = h.Write(chRandom)
	_, _ = h.Write(shortID[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	clear(pskKey[:])
	return out
}

// zeroClientHelloSID returns a copy of a ClientHello handshake message (starting at 0x01)
// with the 32-byte legacy_session_id zeroed out for deterministic AEAD AAD authentication.
func zeroClientHelloSID(hs []byte) ([]byte, bool) {
	const sidOff = 4 + 2 + 32 + 1 // 39
	if len(hs) < sidOff+32 || hs[0] != 0x01 || hs[sidOff-1] != 32 {
		return nil, false
	}
	aad := make([]byte, len(hs))
	copy(aad, hs)
	clear(aad[sidOff : sidOff+32])
	return aad, true
}

// SealECDHBoundSessionID seals ver(4B) || ts(4B) || shortId(8B) into an exact 32-byte
// ChaCha20-Poly1305 ciphertext+tag bound to ECDH(cli_eph, spub), ClientHello.Random, ShortID,
// and the full ClientHello AAD (with zeroed SessionID).
func SealECDHBoundSessionID(psk string, ss, chRandom []byte, shortID [8]byte, mode byte, aad []byte, nowUnix int64) ([32]byte, error) {
	return sealECDHBoundSessionIDWithFlags(psk, ss, chRandom, shortID, mode, 0, aad, nowUnix)
}

func sealECDHBoundSessionIDWithFlags(psk string, ss, chRandom []byte, shortID [8]byte, mode, flags byte, aad []byte, nowUnix int64) ([32]byte, error) {
	var out [32]byte
	if psk == "" || len(ss) != 32 || len(chRandom) != 32 || len(aad) < 71 {
		return out, errors.New("reality: invalid inputs for ECDH-bound SessionID")
	}
	if mode != AuthHTTP && mode != AuthDirect {
		return out, errors.New("reality: invalid auth mode for ECDH-bound SessionID")
	}
	authKey := deriveECDHAuthKey(psk, ss, chRandom, shortID)
	defer clear(authKey[:])
	aead, err := chacha20poly1305.New(authKey[:])
	if err != nil {
		return out, err
	}
	var plain [16]byte
	plain[0] = realitySIDVerMajor
	plain[1] = realitySIDVerMinor
	plain[2] = flags
	plain[3] = mode
	binary.BigEndian.PutUint32(plain[4:8], uint32(nowUnix))
	copy(plain[8:16], shortID[:])

	sealed := aead.Seal(out[:0], chRandom[20:32], plain[:], aad)
	clear(plain[:])
	if len(sealed) != 32 {
		return [32]byte{}, errors.New("reality: unexpected sealed SessionID length")
	}
	return out, nil
}

// VerifyECDHBoundSessionID decrypts and authenticates a 32-byte ECDH-bound Reality v7.5 SessionID
// against ECDH(srv_static_priv, cli_ephemeral_pub), ClientHello.Random, full zeroed-SID ClientHello AAD,
// timestamp freshness (±45s), per-user AllowedShortIDs, and single-use ReplayCache.
func VerifyECDHBoundSessionID(sid []byte, psk string, ss, chRandom, aad []byte, allowedShortIDs [][8]byte, rc *fep.ReplayCache, nowUnix int64) (mode int, shortID [8]byte, ok bool) {
	m, short, _, valid := verifyECDHBoundSessionIDWithFlags(sid, psk, ss, chRandom, aad, allowedShortIDs, rc, nowUnix)
	return m, short, valid
}

func verifyECDHBoundSessionIDWithFlags(sid []byte, psk string, ss, chRandom, aad []byte, allowedShortIDs [][8]byte, rc *fep.ReplayCache, nowUnix int64) (mode int, shortID [8]byte, flags byte, ok bool) {
	if len(sid) != 32 || psk == "" || len(ss) != 32 || len(chRandom) != 32 || len(aad) < 71 {
		return AuthNone, [8]byte{}, 0, false
	}
	if len(allowedShortIDs) == 0 {
		allowedShortIDs = defaultAllowedShortIDs[:]
	}
	nonce := chRandom[20:32]
	var (
		matched      bool
		matchedMode  int
		matchedSID   [8]byte
		matchedFlags byte
		plainBuf     [16]byte
	)
	for _, cand := range allowedShortIDs {
		authKey := deriveECDHAuthKey(psk, ss, chRandom, cand)
		aead, err := chacha20poly1305.New(authKey[:])
		clear(authKey[:])
		if err != nil {
			continue
		}
		plain, err := aead.Open(plainBuf[:0], nonce, sid, aad)
		if err != nil || len(plain) != 16 {
			continue
		}
		if plain[0] != realitySIDVerMajor || plain[1] != realitySIDVerMinor || (plain[2]&^FlagBridgeRelay) != 0 {
			continue
		}
		m := int(plain[3])
		if m != AuthHTTP && m != AuthDirect {
			continue
		}
		if subtle.ConstantTimeCompare(plain[8:16], cand[:]) != 1 {
			continue
		}
		ts := int64(binary.BigEndian.Uint32(plain[4:8]))
		diff := nowUnix - ts
		if diff < -realitySIDMaxSkew || diff > realitySIDMaxSkew {
			continue
		}
		if !matched {
			matched = true
			matchedMode = m
			matchedSID = cand
			matchedFlags = plain[2]
		}
	}
	clear(plainBuf[:])
	if !matched {
		return AuthNone, [8]byte{}, 0, false
	}
	if rc != nil {
		var rkey [16]byte
		h := blake3.New(32, nil)
		_, _ = h.Write([]byte("aether-reality-rc-v75:"))
		_, _ = h.Write(chRandom)
		_, _ = h.Write(sid)
		copy(rkey[:], h.Sum(nil)[:16])
		if !rc.CheckAndAdd(rkey) {
			return AuthNone, [8]byte{}, 0, false
		}
	}
	return matchedMode, matchedSID, matchedFlags, true
}

// =============================================================================
// v8.0 Phase A: O(1) Per-User Masked-UserID ECDH-Bound SessionID
//
// Wire layout (exact 32 bytes, indistinguishable from uniform random to DPI):
//   sid[0:8]  = userID[0:8] XOR BLAKE3_keyed(ss, "aether-reality-uid-v80" || chRandom)[:8]
//   sid[8:32] = ChaCha20-Poly1305(key=BLAKE3_keyed(H(userSecret), "aether-reality-sid-v80" || ss || chRandom || userID),
//                                 nonce=chRandom[20:32],
//                                 aad=zeroClientHelloSID(hs) || sid[0:8],
//                                 plain=[8, 0, mode, flags, ts_be32])
//
// Security properties:
//   - Strict O(1) server lookup regardless of user count (1..1,000,000+ users).
//   - Zero UserID metadata leakage to passive or active DPI.
//   - Full cross-user cryptographic isolation: even if User B learns User A's 64-bit UserID and spub,
//     without User A's 256-bit UserSecret the Poly1305 tag fails deterministically -> donor fallback!
// =============================================================================

const (
	realityO1VerMajor byte = 8
	realityO1VerMinor byte = 0
)

func deriveO1UserMask(ss, chRandom []byte) [8]byte {
	h := blake3.New(32, ss)
	_, _ = h.Write([]byte("aether-reality-uid-v80"))
	_, _ = h.Write(chRandom)
	var out [8]byte
	copy(out[:], h.Sum(nil)[:8])
	return out
}

func deriveO1UserAuthKey(userSecret string, ss, chRandom []byte, userID [8]byte) [32]byte {
	sk := deriveKey(userSecret)
	h := blake3.New(32, sk[:])
	_, _ = h.Write([]byte("aether-reality-sid-v80"))
	_, _ = h.Write(ss)
	_, _ = h.Write(chRandom)
	_, _ = h.Write(userID[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	clear(sk[:])
	return out
}

// SealO1UserSessionID seals a v8.0 O(1) per-user Reality SessionID bound to ECDH(cli_eph, spub),
// ClientHello.Random, full zeroed-SID ClientHello AAD, and the user's independent 256-bit secret.
func SealO1UserSessionID(userSecret string, ss, chRandom []byte, userID [8]byte, mode byte, aad []byte, nowUnix int64) ([32]byte, error) {
	return sealO1UserSessionIDWithFlags(userSecret, ss, chRandom, userID, mode, 0, aad, nowUnix)
}

func sealO1UserSessionIDWithFlags(userSecret string, ss, chRandom []byte, userID [8]byte, mode, flags byte, aad []byte, nowUnix int64) ([32]byte, error) {
	var out [32]byte
	if userSecret == "" || len(ss) != 32 || len(chRandom) != 32 || len(aad) < 71 || userID == ([8]byte{}) {
		return out, errors.New("reality: invalid inputs for v8.0 O(1) user SessionID")
	}
	if mode != AuthHTTP && mode != AuthDirect {
		return out, errors.New("reality: invalid auth mode for v8.0 O(1) user SessionID")
	}
	mask := deriveO1UserMask(ss, chRandom)
	for i := 0; i < 8; i++ {
		out[i] = userID[i] ^ mask[i]
	}
	fullAAD := make([]byte, len(aad)+8)
	copy(fullAAD, aad)
	copy(fullAAD[len(aad):], out[0:8])

	authKey := deriveO1UserAuthKey(userSecret, ss, chRandom, userID)
	defer clear(authKey[:])
	aead, err := chacha20poly1305.New(authKey[:])
	if err != nil {
		return out, err
	}
	var plain [8]byte
	plain[0] = realityO1VerMajor
	plain[1] = realityO1VerMinor
	plain[2] = mode
	plain[3] = flags
	binary.BigEndian.PutUint32(plain[4:8], uint32(nowUnix))

	sealed := aead.Seal(out[8:8], chRandom[20:32], plain[:], fullAAD)
	clear(plain[:])
	if len(sealed) != 24 {
		return [32]byte{}, errors.New("reality: unexpected v8.0 O(1) SessionID length")
	}
	return out, nil
}

// VerifyO1UserSessionID authenticates a v8.0 O(1) per-user SessionID in constant O(1) time.
// ReplayCache is touched strictly AFTER AEAD authentication and freshness succeed (AUD-04).
func VerifyO1UserSessionID(
	sid, ss, chRandom, aad []byte,
	lookup func([8]byte) (string, bool),
	rc *fep.ReplayCache,
	nowUnix int64,
) (mode int, userID [8]byte, userSecret string, ok bool) {
	m, uid, sec, _, valid := verifyO1UserSessionIDWithFlags(sid, ss, chRandom, aad, lookup, rc, nowUnix)
	return m, uid, sec, valid
}

func verifyO1UserSessionIDWithFlags(
	sid, ss, chRandom, aad []byte,
	lookup func([8]byte) (string, bool),
	rc *fep.ReplayCache,
	nowUnix int64,
) (mode int, userID [8]byte, userSecret string, flags byte, ok bool) {
	if len(sid) != 32 || len(ss) != 32 || len(chRandom) != 32 || len(aad) < 71 || lookup == nil {
		return AuthNone, [8]byte{}, "", 0, false
	}
	mask := deriveO1UserMask(ss, chRandom)
	var uid [8]byte
	for i := 0; i < 8; i++ {
		uid[i] = sid[i] ^ mask[i]
	}

	fullAAD := make([]byte, len(aad)+8)
	copy(fullAAD, aad)
	copy(fullAAD[len(aad):], sid[0:8])
	nonce := chRandom[20:32]

	sec, found := lookup(uid)
	if !found || sec == "" || uid == ([8]byte{}) {
		// Equalize work between miss and bad-tag hit to avoid micro-timing side-channel.
		var dummyKey [32]byte
		if daead, err := chacha20poly1305.New(dummyKey[:]); err == nil {
			var sink [8]byte
			_, _ = daead.Open(sink[:0], nonce, sid[8:32], fullAAD)
		}
		return AuthNone, [8]byte{}, "", 0, false
	}

	authKey := deriveO1UserAuthKey(sec, ss, chRandom, uid)
	aead, err := chacha20poly1305.New(authKey[:])
	clear(authKey[:])
	if err != nil {
		return AuthNone, [8]byte{}, "", 0, false
	}
	var plainBuf [8]byte
	plain, err := aead.Open(plainBuf[:0], nonce, sid[8:32], fullAAD)
	if err != nil || len(plain) != 8 {
		clear(plainBuf[:])
		return AuthNone, [8]byte{}, "", 0, false
	}
	vMaj, vMin, m, fl := plain[0], plain[1], int(plain[2]), plain[3]
	ts := int64(binary.BigEndian.Uint32(plain[4:8]))
	clear(plainBuf[:])

	if vMaj != realityO1VerMajor || vMin != realityO1VerMinor || (fl&^FlagBridgeRelay) != 0 {
		return AuthNone, [8]byte{}, "", 0, false
	}
	if m != AuthHTTP && m != AuthDirect {
		return AuthNone, [8]byte{}, "", 0, false
	}
	diff := nowUnix - ts
	if diff < -realitySIDMaxSkew || diff > realitySIDMaxSkew {
		return AuthNone, [8]byte{}, "", 0, false
	}
	if rc != nil {
		var rkey [16]byte
		h := blake3.New(32, nil)
		_, _ = h.Write([]byte("aether-reality-rc-v80:"))
		_, _ = h.Write(chRandom)
		_, _ = h.Write(sid)
		copy(rkey[:], h.Sum(nil)[:16])
		if !rc.CheckAndAdd(rkey) {
			return AuthNone, [8]byte{}, "", 0, false
		}
	}
	return m, uid, sec, fl, true
}

// ExtractClientHelloSessionID parses legacy_session_id from a raw TLS Handshake ClientHello record.
func ExtractClientHelloSessionID(record []byte) ([]byte, bool) {
	if len(record) < 5+4+2+32+1 || record[0] != 0x16 {
		return nil, false
	}
	return extractClientHelloSessionIDFromHS(record[5:])
}

func extractClientHelloSessionIDFromHS(hs []byte) ([]byte, bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil, false
	}
	sidLen := int(hs[4+2+32])
	start := 4 + 2 + 32 + 1
	if sidLen != 32 || start+sidLen > len(hs) {
		return nil, false
	}
	return hs[start : start+sidLen], true
}

func extractClientHelloRandomFromHS(hs []byte) ([]byte, bool) {
	if len(hs) < 4+2+32 || hs[0] != 0x01 {
		return nil, false
	}
	return hs[4+2 : 4+2+32], true
}

// extractClientHelloSNI parses the TLS SNI extension (0x0000) hostname from a reassembled
// ClientHello handshake message (starting at HandshakeType 0x01).
func extractClientHelloSNI(hs []byte) (string, bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return "", false
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return "", false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", false
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		return "", false
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return "", false
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return "", false
			}
			sPos := extStart + 2
			sEnd := sPos + listLen
			for sPos+3 <= sEnd {
				nameType := hs[sPos]
				nameLen := int(binary.BigEndian.Uint16(hs[sPos+1 : sPos+3]))
				nStart := sPos + 3
				nEnd := nStart + nameLen
				if nEnd > sEnd {
					return "", false
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(string(hs[nStart:nEnd])), true
				}
				sPos = nEnd
			}
		}
		pos = extEnd
	}
	return "", false
}

var (
	x25519ProbeCheckOnce sync.Once
	x25519ProbeCheckKey  *ecdh.PrivateKey
)

func isValidX25519PublicKey(raw []byte) bool {
	if len(raw) != 32 {
		return false
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	x25519ProbeCheckOnce.Do(func() {
		var seed [32]byte
		seed[0] = 0x42
		seed[31] = 0x24
		x25519ProbeCheckKey, _ = ecdh.X25519().NewPrivateKey(seed[:])
	})
	if x25519ProbeCheckKey == nil {
		return true
	}
	// Go's RFC 7748 ECDH rejects all-zero and all small-order Curve25519 points!
	_, err = x25519ProbeCheckKey.ECDH(pub)
	return err == nil
}

func isAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// validateClientHelloStructureAndKeyShares performs strict structural + cryptographic validation
// of a ClientHello (RFC 8446 legacy_version, compression_methods=[0x00], TLS 1.3 cipher suite,
// duplicate extension rejection, pre_shared_key-last rule, duplicate key_share group rejection,
// supported_versions TLS 1.3, and X25519/ML-KEM-768/P-256/P-384 key validation) BEFORE passing
// to local Go crypto/tls. Corrupted or TLSident edge-case probes (arXiv:2612.18289, P05a/P05b)
// fail here and route directly to Zero-Parse Fallback Splice so ZERO local Go TLS alerts leak!
func validateClientHelloStructureAndKeyShares(hs []byte) bool {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return false
	}
	hsLen := (int(hs[1]) << 16) | (int(hs[2]) << 8) | int(hs[3])
	if 4+hsLen != len(hs) {
		return false
	}
	// TLSident / RFC 8446 §4.1.2: TLS 1.3 ClientHello MUST advertise legacy_version = 0x0303.
	if binary.BigEndian.Uint16(hs[4:6]) != tls.VersionTLS12 {
		return false
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	if csLen < 2 || csLen%2 != 0 || pos+2+csLen > len(hs) {
		return false
	}
	hasTLS13Cipher := false
	for cp := pos + 2; cp+2 <= pos+2+csLen; cp += 2 {
		cs := binary.BigEndian.Uint16(hs[cp : cp+2])
		if cs == tls.TLS_AES_128_GCM_SHA256 || cs == tls.TLS_AES_256_GCM_SHA384 || cs == tls.TLS_CHACHA20_POLY1305_SHA256 {
			hasTLS13Cipher = true
		}
	}
	if !hasTLS13Cipher {
		return false
	}
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return false
	}
	compLen := int(hs[pos])
	// TLSident / RFC 8446 §4.1.2: TLS 1.3 requires legacy_compression_methods = [0x00] exactly.
	if compLen != 1 || pos+1+compLen > len(hs) || hs[pos+1] != 0x00 {
		return false
	}
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return false
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd != len(hs) {
		return false
	}

	hasTLS13 := false
	hasKeyShare := false
	seenExt := make(map[uint16]struct{}, 24)
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return false
		}
		// TLSident / RFC 8446 §4.2: duplicate extensions are forbidden in TLS 1.3 ClientHello.
		if _, dup := seenExt[extType]; dup {
			return false
		}
		seenExt[extType] = struct{}{}
		// TLSident / RFC 8446 §4.2.11: pre_shared_key (0x0029), if present, MUST be the last extension.
		if extType == 0x0029 && extEnd != extsEnd {
			return false
		}
		switch extType {
		case 0x002b: // supported_versions
			if extLen < 3 {
				return false
			}
			vLen := int(hs[extStart])
			if 1+vLen != extLen || vLen%2 != 0 {
				return false
			}
			for vp := extStart + 1; vp+2 <= extEnd; vp += 2 {
				if binary.BigEndian.Uint16(hs[vp:vp+2]) == tls.VersionTLS13 {
					hasTLS13 = true
				}
			}
		case 0x0033: // key_share
			if extLen < 2 {
				return false
			}
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return false
			}
			seenGroups := make(map[uint16]struct{}, 4)
			ksPos := extStart + 2
			ksEnd := ksPos + listLen
			for ksPos < ksEnd {
				if ksPos+4 > ksEnd {
					return false
				}
				group := binary.BigEndian.Uint16(hs[ksPos : ksPos+2])
				if _, dupG := seenGroups[group]; dupG {
					// TLSident / RFC 8446 §4.2.8: duplicate key_share groups are forbidden.
					return false
				}
				seenGroups[group] = struct{}{}
				klen := int(binary.BigEndian.Uint16(hs[ksPos+2 : ksPos+4]))
				kStart := ksPos + 4
				kEnd := kStart + klen
				if kEnd > ksEnd {
					return false
				}
				keyBytes := hs[kStart:kEnd]
				switch group {
				case uint16(tls.X25519):
					if !isValidX25519PublicKey(keyBytes) {
						return false
					}
					hasKeyShare = true
				case uint16(tls.X25519MLKEM768):
					if klen != 1216 {
						return false
					}
					if isAllZeroBytes(keyBytes[:1184]) {
						return false
					}
					if _, err := mlkem.NewEncapsulationKey768(keyBytes[:1184]); err != nil {
						return false
					}
					if !isValidX25519PublicKey(keyBytes[1184:1216]) {
						return false
					}
					hasKeyShare = true
				case uint16(tls.CurveP256):
					if klen != 65 {
						return false
					}
					if _, err := ecdh.P256().NewPublicKey(keyBytes); err != nil {
						return false
					}
					hasKeyShare = true
				case uint16(tls.CurveP384):
					if klen != 97 {
						return false
					}
					if _, err := ecdh.P384().NewPublicKey(keyBytes); err != nil {
						return false
					}
					hasKeyShare = true
				}
				ksPos = kEnd
			}
		}
		pos = extEnd
	}
	if pos != extsEnd {
		return false
	}
	return hasTLS13 && hasKeyShare
}

// extractClientHelloX25519KeyShares parses the TLS 1.3 key_share extension (0x0033) from a
// reassembled ClientHello handshake message and returns both any standalone X25519 (0x001d, 32B)
// public key and the X25519 tail ([1184:1216]) of any X25519MLKEM768 (0x11ec, 1216B) hybrid share.
func extractClientHelloX25519KeyShares(hs []byte) (standalone []byte, hybrid []byte) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil, nil
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return nil, nil
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return nil, nil
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return nil, nil
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		return nil, nil
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return nil, nil
		}
		if extType == 0x0033 && extLen >= 2 { // key_share
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return nil, nil
			}
			ksPos := extStart + 2
			ksEnd := ksPos + listLen
			for ksPos+4 <= ksEnd {
				group := binary.BigEndian.Uint16(hs[ksPos : ksPos+2])
				klen := int(binary.BigEndian.Uint16(hs[ksPos+2 : ksPos+4]))
				kStart := ksPos + 4
				kEnd := kStart + klen
				if kEnd > ksEnd {
					return nil, nil
				}
				if group == uint16(tls.X25519) && klen == 32 && standalone == nil {
					standalone = hs[kStart:kEnd]
				} else if group == uint16(tls.X25519MLKEM768) && klen == 1216 && hybrid == nil {
					// RFC / draft-kwiatkowski-tls-ecdhe-mlkem: [1184B ML-KEM-768 EK][32B X25519 pub]
					hybrid = hs[kEnd-32 : kEnd]
				}
				ksPos = kEnd
			}
		}
		pos = extEnd
	}
	return standalone, hybrid
}

// extractClientHelloX25519KeyShare extracts the client's 32-byte X25519 ephemeral key_share public key
// from a reassembled ClientHello handshake message (supports both standalone X25519 0x001d and
// X25519MLKEM768 0x11ec hybrid key shares).
func extractClientHelloX25519KeyShare(hs []byte) ([]byte, bool) {
	standalone, hybrid := extractClientHelloX25519KeyShares(hs)
	if len(standalone) == 32 {
		return standalone, true
	}
	if len(hybrid) == 32 {
		return hybrid, true
	}
	return nil, false
}

func selectClientX25519Key(uconn *utls.UConn) *ecdh.PrivateKey {
	if uconn == nil {
		return nil
	}
	if ksk := uconn.HandshakeState.State13.KeyShareKeys; ksk != nil {
		if ksk.Ecdhe != nil && ksk.Ecdhe.Curve() == ecdh.X25519() {
			return ksk.Ecdhe
		}
		if ksk.MlkemEcdhe != nil && ksk.MlkemEcdhe.Curve() == ecdh.X25519() {
			return ksk.MlkemEcdhe
		}
	}
	if ek := uconn.HandshakeState.State13.EcdheKey; ek != nil && ek.Curve() == ecdh.X25519() {
		return ek
	}
	return nil
}

// =============================================================================
// OS-Matched Chrome 133+ uTLS Profiles (ALPS 17613, Distinct Desktop vs Android)
// =============================================================================

func utlsAndroidID() utls.ClientHelloID { return utls.HelloChrome_133 }

// chooseOSMatchedClientHello returns the Chrome 133 ClientHelloID (ALPS 17613, PQ X25519MLKEM768)
// and resolves the host OS profile via ChooseClientHelloSpec (distinct Android vs Desktop).
func chooseOSMatchedClientHello() utls.ClientHelloID {
	return utls.HelloChrome_133
}

func resolveOSProfile(profile string) string {
	switch profile {
	case OSProfileDesktop, OSProfileAndroid:
		return profile
	default:
		if runtime.GOOS == "android" || (runtime.GOOS == "linux" && (runtime.GOARCH == "arm64" || runtime.GOARCH == "arm")) {
			return OSProfileAndroid
		}
		return OSProfileDesktop
	}
}

// ChooseClientHelloSpec builds a Chrome 133 uTLS ClientHelloSpec (ALPS 17613 + X25519MLKEM768)
// with distinct Desktop (Windows/Linux/macOS) vs Android mobile fingerprints.
func ChooseClientHelloSpec(profile string) (utls.ClientHelloSpec, string, error) {
	return ChooseClientHelloSpecForMode(profile, false)
}

// ChooseClientHelloSpecForMode builds a Chrome 133 uTLS ClientHelloSpec. When disableOuterPQ
// is true, X25519MLKEM768 (1216B) is omitted so the ClientHello fits strictly inside a single
// TCP MSS (~517B, standalone X25519 + P256 + P384), preventing ISP 3-strike >1440B PQ ClientHello
// blackholes while helix_crypto's M-06 automatically runs full inner HLX8 (ML-KEM-768 + SPQR v2).
func ChooseClientHelloSpecForMode(profile string, disableOuterPQ bool) (utls.ClientHelloSpec, string, error) {
	resolved := resolveOSProfile(profile)
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return utls.ClientHelloSpec{}, resolved, err
	}
	if resolved == OSProfileAndroid {
		// Chrome 133 on Android ARM64/ARM: preserves all 15 ciphers (JA4 parity with Chrome 133
		// ARMv8 AES-CE), ALPS 17613, while using Android BoringSSL mobile ChaCha20-Poly1305 ordering at index 2.
		spec.CipherSuites = []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		}
	}
	// Keep extension 0xff01 (renegotiation_info) byte-identical on the wire for Chrome 133 JA4 parity,
	// while setting Renegotiation=RenegotiateNever so TLS 1.3 RFC 5705 ExportKeyingMaterial works natively!
	for _, ext := range spec.Extensions {
		if ri, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			ri.Renegotiation = utls.RenegotiateNever
		}
		if disableOuterPQ {
			switch e := ext.(type) {
			case *utls.SupportedCurvesExtension:
				filtered := make([]utls.CurveID, 0, len(e.Curves))
				for _, cid := range e.Curves {
					if cid == utls.X25519MLKEM768 {
						continue
					}
					filtered = append(filtered, cid)
				}
				e.Curves = filtered
			case *utls.KeyShareExtension:
				filtered := make([]utls.KeyShare, 0, len(e.KeyShares))
				for _, ks := range e.KeyShares {
					if ks.Group == utls.X25519MLKEM768 {
						continue
					}
					filtered = append(filtered, ks)
				}
				if len(filtered) == 0 {
					filtered = []utls.KeyShare{{Group: utls.X25519}}
				}
				e.KeyShares = filtered
			}
		}
	}
	return spec, resolved, nil
}

// =============================================================================
// RFC 5705 ExportKeyingMaterial (EKM) Channel Binding
// =============================================================================

type ekmProvider interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

type outerPQProvider interface {
	HelixOuterPQ() bool
}

type netConnUnwrapper interface {
	NetConn() net.Conn
}

type underlyingConnUnwrapper interface {
	UnderlyingConn() net.Conn
}

// IsOuterPQConn reports true STRICTLY when conn is (or wraps) a completed TLS 1.3 connection
// that negotiated hybrid post-quantum key exchange X25519MLKEM768 (0x11ec).
// Used by helix_crypto (M-06 / OC-03) to gate HLC8-Compact on genuine outer PQ security.
func IsOuterPQConn(conn net.Conn) bool {
	cur := conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if p, ok := cur.(outerPQProvider); ok {
			return p.HelixOuterPQ()
		}
		switch c := cur.(type) {
		case *tls.Conn:
			cs := c.ConnectionState()
			return cs.HandshakeComplete && cs.Version == tls.VersionTLS13 && cs.CurveID == tls.X25519MLKEM768
		case *utls.UConn:
			cs := c.ConnectionState()
			return cs.HandshakeComplete && cs.Version == utls.VersionTLS13 &&
				c.HandshakeState.ServerHello != nil &&
				c.HandshakeState.ServerHello.ServerShare.Group == utls.X25519MLKEM768
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(underlyingConnUnwrapper); ok {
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

// ExportKeyingMaterial extracts RFC 5705 / RFC 8446 §7.5 exporter keying material from any
// completed TLS 1.3 connection (*utls.UConn, *utls.Conn, *tls.Conn, or wrapped Reality conn).
func ExportKeyingMaterial(conn net.Conn, label string, context []byte, length int) ([]byte, error) {
	if conn == nil {
		return nil, ErrEKMUnsupported
	}
	if label == "" {
		label = DefaultEKMLabel
	}
	if length <= 0 {
		length = 32
	}
	cur := conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if p, ok := cur.(ekmProvider); ok {
			return p.ExportKeyingMaterial(label, context, length)
		}
		switch c := cur.(type) {
		case *utls.UConn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		case *utls.Conn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		case *tls.Conn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(underlyingConnUnwrapper); ok {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return nil, ErrEKMUnsupported
}

// AuthenticatedUserConn is implemented by connections carrying an O(1) authenticated per-user identity.
type AuthenticatedUserConn interface {
	AuthenticatedUser() (userID [8]byte, userSecret string, ok bool)
}

// ExtractAuthenticatedUser walks conn wrappers to retrieve per-user authentication metadata, if any.
func ExtractAuthenticatedUser(conn any) (userID [8]byte, userSecret string, ok bool) {
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if a, hit := cur.(AuthenticatedUserConn); hit {
			if uid, sec, valid := a.AuthenticatedUser(); valid {
				return uid, sec, true
			}
		}
		if u, hit := cur.(netConnUnwrapper); hit {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, hit := cur.(underlyingConnUnwrapper); hit {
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

type ekmWrappedConn struct {
	net.Conn
	userID     [8]byte
	userSecret string
	hasUser    bool
}

func (e *ekmWrappedConn) NetConn() net.Conn { return e.Conn }

func (e *ekmWrappedConn) AuthenticatedUser() ([8]byte, string, bool) {
	return e.userID, e.userSecret, e.hasUser
}

func (e *ekmWrappedConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	return ExportKeyingMaterial(e.Conn, label, context, length)
}

// HelixChannelBinding satisfies helix_crypto's automatic ChannelBindingProvider interface
// using the standardized DefaultEKMLabel ("EXPORTER-aether-helix-v72-ekm").
func (e *ekmWrappedConn) HelixChannelBinding() ([]byte, error) {
	return ExportKeyingMaterial(e.Conn, DefaultEKMLabel, nil, 32)
}

// HelixOuterPQ satisfies helix_crypto's OuterPQProvider interface (M-06 / OC-03),
// returning true STRICTLY when outer TLS negotiated CurveID == tls.X25519MLKEM768 (0x11ec).
func (e *ekmWrappedConn) HelixOuterPQ() bool {
	return IsOuterPQConn(e.Conn)
}

// bridgeRelayWrappedConn tags a Hop-2 ZTB v2 connection so Exit servers skip outer Hop-2 EKM binding
// while preserving full E2E HLX9 X-Wing ML-KEM-768 + optional per-user authentication.
type bridgeRelayWrappedConn struct {
	net.Conn
	userID     [8]byte
	userSecret string
	hasUser    bool
}

func (b *bridgeRelayWrappedConn) NetConn() net.Conn { return b.Conn }
func (b *bridgeRelayWrappedConn) IsBridgeRelay() bool { return true }
func (b *bridgeRelayWrappedConn) AuthenticatedUser() ([8]byte, string, bool) {
	return b.userID, b.userSecret, b.hasUser
}

// IsBridgeRelayConn reports whether conn arrived via a ZTB v2 Zero-Trust Domestic Bridge Hop-2 relay.
func IsBridgeRelayConn(conn any) bool {
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if b, ok := cur.(interface{ IsBridgeRelay() bool }); ok && b.IsBridgeRelay() {
			return true
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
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

// WrapEKMConn wraps a TLS net.Conn so helix_crypto automatically extracts its RFC 5705 EKM channel binding
// (preserving any attached per-user authentication metadata).
func WrapEKMConn(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	if _, ok := conn.(*ekmWrappedConn); ok {
		return conn
	}
	uid, sec, hasUser := ExtractAuthenticatedUser(conn)
	return &ekmWrappedConn{Conn: conn, userID: uid, userSecret: sec, hasUser: hasUser}
}

// WrapEKMConnWithUser wraps a TLS net.Conn with explicit per-user authentication metadata and EKM binding.
func WrapEKMConnWithUser(conn net.Conn, userID [8]byte, userSecret string) net.Conn {
	if conn == nil {
		return nil
	}
	if ew, ok := conn.(*ekmWrappedConn); ok {
		return &ekmWrappedConn{Conn: ew.Conn, userID: userID, userSecret: userSecret, hasUser: userID != ([8]byte{}) && userSecret != ""}
	}
	return &ekmWrappedConn{Conn: conn, userID: userID, userSecret: userSecret, hasUser: userID != ([8]byte{}) && userSecret != ""}
}

// =============================================================================
// CLIENT DIALERS (Zero Blind InsecureSkipVerify, Chrome 133, No Windows JA4T Distortion)
// =============================================================================

// DialRealityUTLS connects using OS-matched Chrome 133 uTLS (ALPS 17613) with HTTP/2 Reality
// SessionID auth and strict cryptographic peer certificate verification (AUD-01).
func DialRealityUTLS(ctx context.Context, addr, sni, psk string) (net.Conn, error) {
	return DialRealityWithOptions(ctx, addr, sni, psk, false, DialOptions{})
}

// DialRealityDirectUTLS connects using OS-matched Chrome 133 uTLS (ALPS 17613) with Helix-Direct
// raw TLS 1.3 auth and strict cryptographic peer certificate verification (AUD-01).
func DialRealityDirectUTLS(ctx context.Context, addr, sni, psk string) (net.Conn, error) {
	return DialRealityWithOptions(ctx, addr, sni, psk, true, DialOptions{})
}

// DialRealityWithOptions connects to a Reality listener with configurable cert pinning,
// ServerStaticPub X25519 verification, OS profile selection, and userspace no-root desync.
func DialRealityWithOptions(ctx context.Context, addr, sni, psk string, direct bool, opts DialOptions) (net.Conn, error) {
	spec, _, err := ChooseClientHelloSpecForMode(opts.OSProfile, opts.DisableOuterPQ)
	if err != nil {
		return nil, err
	}
	return dialRealitySpec(ctx, addr, sni, psk, direct, spec, opts)
}

func dialRealityMode(ctx context.Context, addr, sni, psk string, direct bool, helloID utls.ClientHelloID) (net.Conn, error) {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		spec, _, err = ChooseClientHelloSpec(OSProfileAuto)
		if err != nil {
			return nil, err
		}
	}
	return dialRealitySpec(ctx, addr, sni, psk, direct, spec, DialOptions{})
}

func dialRealitySpec(ctx context.Context, addr, sni, psk string, direct bool, spec utls.ClientHelloSpec, opts DialOptions) (net.Conn, error) {
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	var (
		raw net.Conn
		err error
	)
	if opts.DialContext != nil {
		dialCtx := ctx
		var dialCancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			dialCtx, dialCancel = context.WithTimeout(ctx, hsTimeout)
			defer dialCancel()
		}
		raw, err = opts.DialContext(dialCtx, "tcp", addr)
	} else {
		d := netutil.NewNoMPTCPDialer(hsTimeout)
		raw, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// AUD-16 / JA4T Fix: NEVER override SetReadBuffer / SetWriteBuffer on Windows or Linux!
		// Overriding SO_RCVBUF/SO_SNDBUF distorts Windows TCP initial window (JA4T) and disables Linux autotuning.
	}

	// Optional userspace no-root desync (strictly for --auto=torst / StallBreaker fallback).
	wireConn := NewDesyncConn(raw, opts.DesyncMode, opts.DesyncSplitBytes, opts.DesyncSplitDelay)

	var (
		clientRandom [32]byte
		sid          [32]byte
		cliEcdheKey  *ecdh.PrivateKey
		srvStaticPub *ecdh.PublicKey
		ecdhShared   []byte
	)
	defer func() {
		if len(ecdhShared) > 0 {
			clear(ecdhShared)
		}
	}()
	if len(opts.ServerStaticPub) > 0 {
		if len(opts.ServerStaticPub) != 32 {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: invalid ServerStaticPub length %d (want 32)", len(opts.ServerStaticPub))
		}
		pub, err := ecdh.X25519().NewPublicKey(opts.ServerStaticPub)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: invalid ServerStaticPub: %w", err)
		}
		srvStaticPub = pub
	}
	if opts.ServerCertPin != "" {
		if _, err := parsePinBytes(opts.ServerCertPin); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}

	// AUD-01 + M-01 / M-18: Mandatory cryptographic peer verification!
	// InsecureSkipVerify bypasses WebPKI CA chains (Reality uses ephemeral donor-sized certs),
	// while VerifyPeerCertificate ALWAYS enforces cryptographic peer authentication BEFORE
	// HandshakeContext succeeds — active MITM fails BEFORE any H2/AnyTLS/Helix bytes or headers are sent!
	verifyPeer := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrPeerVerificationFailed
		}
		if opts.ServerCertPin != "" {
			if err := VerifyCertPin(rawCerts[0], opts.ServerCertPin); err != nil {
				return fmt.Errorf("%w: cert pin mismatch", ErrPeerVerificationFailed)
			}
			// If ONLY cert pin was configured (no ServerStaticPub), pin match is cryptographically sufficient.
			if srvStaticPub == nil {
				return nil
			}
		}

		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("%w: invalid peer cert: %v", ErrPeerVerificationFailed, err)
		}
		payload, ok := extractRealityProofPayload(leaf)
		if !ok {
			return fmt.Errorf("%w: missing reality auth proof", ErrPeerVerificationFailed)
		}
		serialBytes := leaf.SerialNumber.Bytes()

		if srvStaticPub != nil {
			if len(ecdhShared) != 32 || len(payload) < 64 {
				return fmt.Errorf("%w: missing X25519 keyshare proof", ErrPeerVerificationFailed)
			}
			wantX := computeCertX25519Proof(ecdhShared, clientRandom[:], sid[:], leaf.RawSubjectPublicKeyInfo, serialBytes)
			if subtle.ConstantTimeCompare(payload[32:64], wantX[:]) != 1 {
				return fmt.Errorf("%w: X25519 server static key proof mismatch", ErrPeerVerificationFailed)
			}
			return nil
		}

		if psk == "" {
			return fmt.Errorf("%w: no PSK, ServerStaticPub, or ServerCertPin configured", ErrPeerVerificationFailed)
		}
		wantPSK := computeCertPSKProof(psk, clientRandom[:], sid[:], leaf.RawSubjectPublicKeyInfo, serialBytes)
		if subtle.ConstantTimeCompare(payload[:32], wantPSK[:]) != 1 {
			return fmt.Errorf("%w: PSK reality proof mismatch", ErrPeerVerificationFailed)
		}
		return nil
	}

	utlsCfg := &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true, // WebPKI CA skipped only; strict VerifyPeerCertificate enforced below!
		VerifyPeerCertificate:       verifyPeer,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true, // H3: eliminates Go 1186*k+17 dynamic record sizing fingerprint!
	}
	uconn := utls.UClient(wireConn, utlsCfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if len(uconn.HandshakeState.Hello.SessionId) != 32 || len(uconn.HandshakeState.Hello.Raw) < 71 {
		uconn.HandshakeState.Hello.SessionId = make([]byte, 32)
		if err := uconn.MarshalClientHello(); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}

	copy(clientRandom[:], uconn.HandshakeState.Hello.Random)
	cliEcdheKey = selectClientX25519Key(uconn)

	// Inject 32-byte stealth Reality auth token into legacy_session_id (100% uniform random to DPI!).
	// M-01 (OC-01/OC-02): When ServerStaticPub is configured, STRICTLY seal ECDH-bound SessionID
	// bound to ECDH(cli_ephemeral_x25519_priv, spub) + ClientHello.Random + ShortID + full ClientHello AAD!
	if srvStaticPub != nil {
		if cliEcdheKey == nil {
			_ = raw.Close()
			return nil, errors.New("reality: missing client X25519 ephemeral key for ECDH-bound SessionID")
		}
		ss, err := cliEcdheKey.ECDH(srvStaticPub)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: X25519 ECDH failed: %w", err)
		}
		ecdhShared = ss
		aad, ok := zeroClientHelloSID(uconn.HandshakeState.Hello.Raw)
		if !ok {
			_ = raw.Close()
			return nil, errors.New("reality: failed to build ClientHello AAD for ECDH-bound SessionID")
		}
		mode := byte(AuthHTTP)
		if direct {
			mode = byte(AuthDirect)
		}
		var sidFlags byte
		if opts.BridgeRelay {
			sidFlags |= FlagBridgeRelay
		}
		if opts.MultiUserAuth && opts.ShortID != ([8]byte{}) {
			sid, err = sealO1UserSessionIDWithFlags(psk, ecdhShared, clientRandom[:], opts.ShortID, mode, sidFlags, aad, time.Now().Unix())
		} else {
			sid, err = sealECDHBoundSessionIDWithFlags(psk, ecdhShared, clientRandom[:], opts.ShortID, mode, sidFlags, aad, time.Now().Unix())
		}
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	} else if direct {
		sid = GenerateDirectSessionID(psk)
	} else {
		sid = GenerateSessionID(psk)
	}
	uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)

	if err := uconn.MarshalClientHello(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// Chrome 133's RenegotiationInfoExtension sets utlsCfg.Renegotiation=RenegotiateOnceAsClient,
	// which blocks RFC 5705 ExportKeyingMaterial in TLS 1.3 (even though TLS 1.3 has no renegotiation).
	// Resetting after MarshalClientHello keeps 0xff01 intact on the wire while enabling EKM!
	utlsCfg.Renegotiation = utls.RenegotiateNever

	hsCtx := ctx
	var hsCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		hsCtx, hsCancel = context.WithTimeout(ctx, hsTimeout)
		defer hsCancel()
	}
	if err := uconn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uconn, nil
}

// =============================================================================
// SERVER: Front-Door Reality Listener (Zero-Parse Fallback Splice + PQ/JA4S Parity)
// =============================================================================

// parityConn replays the already-sniffed ClientHello bytes into Go's tls.Server, defers Go's
// 5th initial 0x17 record (NewSessionTicket #1) post-ClientFinished when the donor sends tickets
// post-CF, and supports emitting a matched 2nd RFC 8446 NewSessionTicket record in the same
// post-CF burst so authenticated and donor s2c[0] flights match record-for-record.
type parityConn struct {
	net.Conn
	buf *bytes.Reader

	deferTicket       bool
	trackTickets      bool
	holdTicketForPair bool

	wMu               sync.Mutex
	s2cAppDataSeen    int
	s2cPending        []byte
	deferredTicket    []byte
	deferredCaptured  bool
	deferredFlushed   bool
	replaceNextWrite  bool
	replacementRecord []byte
	replacePending    []byte

	// Tiny C2S framing state machine to detect completion of ClientFinished (0x17) post-ClientHello.
	c2sHdr       [5]byte
	c2sHdrLen    int
	c2sBodyRem   int
	c2sIsAppData bool
}

func (p *parityConn) flushDeferredLocked() error {
	if p.deferredFlushed || len(p.deferredTicket) == 0 {
		p.deferredFlushed = true
		return nil
	}
	err := writeAll(p.Conn, p.deferredTicket)
	p.deferredTicket = nil
	p.deferredFlushed = true
	return err
}

func (p *parityConn) flushDeferred() error {
	p.wMu.Lock()
	defer p.wMu.Unlock()
	return p.flushDeferredLocked()
}

func (p *parityConn) hasSentFirstTicket() bool {
	p.wMu.Lock()
	defer p.wMu.Unlock()
	return p.s2cAppDataSeen >= 5
}

func (p *parityConn) armSecondTicketReplacement(rec []byte) {
	p.wMu.Lock()
	p.replaceNextWrite = true
	p.replacementRecord = rec
	p.replacePending = nil
	p.wMu.Unlock()
}

func (p *parityConn) observeClientBytes(data []byte) {
	for i := 0; i < len(data); {
		if p.c2sBodyRem > 0 {
			take := len(data) - i
			if take > p.c2sBodyRem {
				take = p.c2sBodyRem
			}
			p.c2sBodyRem -= take
			i += take
			if p.c2sBodyRem == 0 && p.c2sIsAppData {
				p.wMu.Lock()
				_ = p.flushDeferredLocked()
				p.wMu.Unlock()
				return
			}
			continue
		}
		need := 5 - p.c2sHdrLen
		take := len(data) - i
		if take > need {
			take = need
		}
		copy(p.c2sHdr[p.c2sHdrLen:], data[i:i+take])
		p.c2sHdrLen += take
		i += take
		if p.c2sHdrLen == 5 {
			p.c2sHdrLen = 0
			p.c2sIsAppData = p.c2sHdr[0] == 0x17
			p.c2sBodyRem = int(binary.BigEndian.Uint16(p.c2sHdr[3:5]))
			if p.c2sBodyRem == 0 && p.c2sIsAppData {
				p.wMu.Lock()
				_ = p.flushDeferredLocked()
				p.wMu.Unlock()
				return
			}
		}
	}
}

func (p *parityConn) Read(b []byte) (int, error) {
	if p.buf.Len() > 0 {
		return p.buf.Read(b)
	}
	n, err := p.Conn.Read(b)
	if n > 0 && p.deferTicket && !p.holdTicketForPair {
		p.wMu.Lock()
		needObserve := p.deferredCaptured && !p.deferredFlushed
		p.wMu.Unlock()
		if needObserve {
			p.observeClientBytes(b[:n])
		}
	}
	return n, err
}

func (p *parityConn) Write(b []byte) (int, error) {
	if !p.deferTicket && !p.trackTickets {
		return p.Conn.Write(b)
	}
	p.wMu.Lock()
	defer p.wMu.Unlock()

	if p.replaceNextWrite {
		p.replacePending = append(p.replacePending, b...)
		if len(p.replacePending) < 5 {
			return len(b), nil
		}
		rlen := int(binary.BigEndian.Uint16(p.replacePending[3:5]))
		if len(p.replacePending) < 5+rlen {
			return len(b), nil
		}
		trailing := p.replacePending[5+rlen:]
		var out []byte
		if !p.deferredFlushed && len(p.deferredTicket) > 0 {
			out = append(out, p.deferredTicket...)
		}
		out = append(out, p.replacementRecord...)
		if len(trailing) > 0 {
			out = append(out, trailing...)
		}
		p.deferredTicket = nil
		p.deferredFlushed = true
		p.replacementRecord = nil
		p.replacePending = nil
		p.replaceNextWrite = false
		p.s2cAppDataSeen++
		if err := writeAll(p.Conn, out); err != nil {
			return 0, err
		}
		return len(b), nil
	}

	if p.deferredFlushed || (!p.deferTicket && p.s2cAppDataSeen >= 5) {
		return p.Conn.Write(b)
	}
	if p.deferredCaptured {
		// Safety belt: if application data is written before Read observed CF, flush ticket first
		// so TLS 1.3 record sequence numbers remain strictly ordered.
		if err := p.flushDeferredLocked(); err != nil {
			return 0, err
		}
		return p.Conn.Write(b)
	}

	p.s2cPending = append(p.s2cPending, b...)
	var emit []byte
	for len(p.s2cPending) >= 5 {
		rtype := p.s2cPending[0]
		rlen := int(binary.BigEndian.Uint16(p.s2cPending[3:5]))
		if len(p.s2cPending) < 5+rlen {
			break
		}
		rec := p.s2cPending[:5+rlen]
		if rtype == 0x17 {
			p.s2cAppDataSeen++
		}
		if rtype == 0x17 && p.s2cAppDataSeen == 5 && p.deferTicket {
			p.deferredTicket = append(p.deferredTicket, rec...)
			p.deferredCaptured = true
		} else {
			emit = append(emit, rec...)
		}
		p.s2cPending = p.s2cPending[5+rlen:]
	}
	if len(p.s2cPending) == 0 {
		p.s2cPending = nil
	}
	if len(emit) > 0 {
		if err := writeAll(p.Conn, emit); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// emitSecondSessionTicket emits a 2nd RFC 8446-valid NewSessionTicket at TLS 1.3 server
// application sequence number 1 (advancing tconn's internal out.seq from 1 to 2 via a
// single intercepted placeholder write) and flushes Ticket #1 + Ticket #2 together when deferred.
func emitSecondSessionTicket(tconn *tls.Conn, pconn *parityConn, keyLog *tls13KeyLogCapture, targetRecLen int) error {
	var sec []byte
	if keyLog != nil {
		sec = keyLog.TakeSecret()
		defer clear(sec)
	}
	if !pconn.hasSentFirstTicket() || len(sec) < 32 {
		return pconn.flushDeferred()
	}
	cs := tconn.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		return pconn.flushDeferred()
	}
	rec2, err := buildTLS13NewSessionTicketRecord(cs.CipherSuite, sec, 1, []byte{0x01}, targetRecLen)
	if err != nil {
		return pconn.flushDeferred()
	}
	pconn.armSecondTicketReplacement(rec2)
	_, err = tconn.Write([]byte{0x00})
	return err
}

type warmDonorConn struct {
	conn      net.Conn
	donorAddr string
	createdAt time.Time
	expiresAt time.Time
}

type listenerState struct {
	donorAddr   string
	sni         string
	allowedSNIs []string
	prof        *DonorProfile
	parityMat   *parityMaterial
	baseTLSCfg  *tls.Config
}

type connUserMeta struct {
	userID     [8]byte
	userSecret string
}

type Listener struct {
	rawLn            net.Listener
	fallbackCert     tls.Certificate
	psk              string
	serverStaticPriv *ecdh.PrivateKey
	allowedShortIDs  [][8]byte
	userLookup       func([8]byte) (string, bool)
	connUsers        sync.Map // *tls.Conn -> connUserMeta (for HTTP/2 http.Server without breaking *tls.Conn type check)
	opts             ListenerOptions
	state            atomic.Pointer[listenerState]
	rc               *fep.ReplayCache
	diagRec          *diag.Recorder

	ctx         context.Context
	cancel      context.CancelFunc
	activeMu    sync.Mutex
	closing     bool
	activeConns map[net.Conn]struct{}

	donors          *DonorPool
	rotateMu        sync.Mutex
	rotateCh        chan struct{}
	donorPool       chan warmDonorConn
	refillCh        chan struct{}
	sniffSem        chan struct{}
	maxSniffsPerIP  int
	sniffIPMu       sync.Mutex
	sniffIPCounts   map[string]int
	fallbackSem     chan struct{}
	acceptCh        chan net.Conn
	onDirectMu      sync.RWMutex
	onDirect        func(net.Conn)
	closed          chan struct{}
	closeOnce       sync.Once
	fallbackRTTBits atomic.Uint64 // float64 EWMA of live fallback first-byte RTT in ms

	AuthedCount          atomic.Int64
	DirectCount          atomic.Int64
	FallbackCount        atomic.Int64
	FallbackDroppedCount atomic.Int64
	SniffDroppedCount    atomic.Int64
	DonorRotationCount   atomic.Int64
}

// SetDirectHandler registers the Helix-Direct raw TLS 1.3 handler (zero HTTP/2 overhead!).
func (l *Listener) SetDirectHandler(fn func(net.Conn)) {
	l.onDirectMu.Lock()
	l.onDirect = fn
	l.onDirectMu.Unlock()
}

// NewListener wraps a raw TCP listener with Aether-Reality v3 front-door demultiplexing.
func NewListener(rawLn net.Listener, cert tls.Certificate, psk, donorAddr string, rec *diag.Recorder) *Listener {
	return NewListenerWithOptions(rawLn, cert, psk, donorAddr, rec, ListenerOptions{})
}

// NewListenerWithOptions wraps a raw TCP listener with configurable ServerStaticSeed binding,
// rotating DonorPool selection, periodic 6-12h parity refresh, and Zero-Parse Fallback Splice DoS bounds.
func NewListenerWithOptions(rawLn net.Listener, cert tls.Certificate, psk, donorAddr string, rec *diag.Recorder, opts ListenerOptions) *Listener {
	pool := opts.DonorPool
	if donorAddr == "" {
		if pool != nil {
			donorAddr, _, _ = pool.Active()
		} else if len(opts.DonorList) > 0 {
			donorAddr = opts.DonorList[0]
		} else {
			donorAddr = DefaultDonor
		}
	}
	if pool == nil && (len(opts.DonorList) > 1 || opts.AutoScanDonor) {
		cands := make([]string, 0, 1+len(opts.DonorList)+len(DefaultDonors))
		if donorAddr != "" {
			cands = append(cands, donorAddr)
		}
		if len(opts.DonorList) > 0 {
			cands = append(cands, opts.DonorList...)
		} else if opts.AutoScanDonor {
			cands = append(cands, DefaultDonors...)
		}
		pool = NewDonorPool(cands)
	}
	if opts.MaxConcurrentFallbacks <= 0 {
		opts.MaxConcurrentFallbacks = defaultMaxConcurrentFallbacks
	}
	if opts.MaxConcurrentSniffs <= 0 {
		opts.MaxConcurrentSniffs = defaultMaxConcurrentSniffs
	}
	if opts.MaxSniffsPerIP <= 0 {
		opts.MaxSniffsPerIP = defaultMaxSniffsPerIP
	}
	if opts.FallbackIdleTimeout <= 0 {
		opts.FallbackIdleTimeout = defaultFallbackIdleTimeout
	}
	if opts.FallbackMaxLifetime <= 0 {
		opts.FallbackMaxLifetime = defaultFallbackMaxLifetime
	}

	var srvStaticPriv *ecdh.PrivateKey
	if len(opts.ServerStaticSeed) >= 32 {
		if k, err := deriveServerStaticKeyFromSeed(opts.ServerStaticSeed); err == nil {
			srvStaticPriv = k
		}
	}
	var allowedShortIDs [][8]byte
	if len(opts.AllowedShortIDs) == 0 {
		allowedShortIDs = [][8]byte{{}}
	} else {
		allowedShortIDs = append([][8]byte(nil), opts.AllowedShortIDs...)
	}

	lctx, lcancel := context.WithCancel(context.Background())
	l := &Listener{
		rawLn:            rawLn,
		fallbackCert:     cert,
		psk:              psk,
		serverStaticPriv: srvStaticPriv,
		allowedShortIDs:  allowedShortIDs,
		userLookup:       opts.UserLookup,
		opts:             opts,
		rc:               fep.NewReplayCache(),
		diagRec:          rec,
		ctx:              lctx,
		cancel:           lcancel,
		activeConns:      make(map[net.Conn]struct{}),
		donors:           pool,
		rotateCh:         make(chan struct{}, 1),
		donorPool:        make(chan warmDonorConn, defaultWarmPoolSize),
		refillCh:         make(chan struct{}, 1),
		sniffSem:         make(chan struct{}, opts.MaxConcurrentSniffs),
		maxSniffsPerIP:   opts.MaxSniffsPerIP,
		sniffIPCounts:    make(map[string]int),
		fallbackSem:      make(chan struct{}, opts.MaxConcurrentFallbacks),
		acceptCh:         make(chan net.Conn, 128),
		closed:           make(chan struct{}),
	}

	st := l.buildListenerState(donorAddr, !opts.SkipInitialProbe)
	l.state.Store(st)

	if !opts.SkipInitialProbe && !opts.DisableTrafficProbe && st != nil && st.donorAddr != "" {
		l.triggerDonorTrafficProbe(st.donorAddr, st.sni)
	}
	go l.donorPoolLoop()
	go l.parityRefreshLoop()
	go l.dispatchLoop()
	return l
}

// triggerDonorTrafficProbe runs CenShaper per-donor HTTP/2 traffic profiling asynchronously
// under l.ctx so listener startup and fallback splices are never blocked, and publishes the
// captured empirical profile into morph.SetActiveDonorProfile.
func (l *Listener) triggerDonorTrafficProbe(donorAddr, sni string) {
	if l.isClosing() || l.opts.DisableTrafficProbe || donorAddr == "" {
		return
	}
	go func() {
		pctx, cancel := context.WithTimeout(l.ctx, 5*time.Second)
		defer cancel()
		tp, err := ProbeDonorTrafficProfile(pctx, donorAddr, sni, DefaultTrafficProbeSamples)
		if err != nil || !tp.Valid() || l.isClosing() {
			return
		}
		morph.SetActiveDonorProfile(tp)
		if cur := l.state.Load(); cur != nil && cur.prof != nil && cur.donorAddr == donorAddr {
			profCopy := *cur.prof
			profCopy.TrafficProfile = tp
			next := *cur
			next.prof = &profCopy
			l.state.Store(&next)
		}
		if l.opts.OnDonorTrafficProfile != nil {
			l.opts.OnDonorTrafficProfile(tp)
		}
		if l.diagRec != nil {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_donor_traffic_profiled",
				Detail: map[string]any{
					"donor":        donorAddr,
					"sni":          sni,
					"c2s_samples":  len(tp.C2SRecords),
					"s2c_samples":  len(tp.S2CRecords),
					"mean_iat_ms":  tp.MeanIATMs,
					"dir_ratio_50": tp.DirRatio50ms,
				},
			})
		}
	}()
}

func (l *Listener) resolveDonorSNI(donorAddr string) string {
	sni, _, err := net.SplitHostPort(donorAddr)
	if err == nil && sni != "" && net.ParseIP(sni) == nil {
		return sni
	}
	if l.fallbackCert.Leaf != nil && l.fallbackCert.Leaf.Subject.CommonName != "" {
		return l.fallbackCert.Leaf.Subject.CommonName
	}
	if len(l.fallbackCert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(l.fallbackCert.Certificate[0]); err == nil && parsed.Subject.CommonName != "" {
			return parsed.Subject.CommonName
		}
	}
	return defaultDonorSNI()
}

func (l *Listener) collectAllowedSNIs(primarySNI string, prof *DonorProfile) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || net.ParseIP(h) != nil {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	add(primarySNI)
	if l.fallbackCert.Leaf != nil {
		add(l.fallbackCert.Leaf.Subject.CommonName)
		for _, dn := range l.fallbackCert.Leaf.DNSNames {
			add(dn)
		}
	} else if len(l.fallbackCert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(l.fallbackCert.Certificate[0]); err == nil {
			add(parsed.Subject.CommonName)
			for _, dn := range parsed.DNSNames {
				add(dn)
			}
		}
	}
	if prof != nil {
		add(prof.SNI)
		add(prof.CertCN)
		for _, dn := range prof.CertDNSNames {
			add(dn)
		}
	}
	for _, d := range l.opts.DonorList {
		if h, _, err := net.SplitHostPort(d); err == nil {
			add(h)
		} else {
			add(d)
		}
	}
	if l.donors != nil {
		for _, h := range l.donors.SNIs() {
			add(h)
		}
	}
	for _, a := range l.opts.AllowedSNIs {
		add(a)
	}
	return out
}

func matchSNIPattern(sni, pattern string) bool {
	if sni == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(sni, suffix) {
			prefix := sni[:len(sni)-len(suffix)]
			return len(prefix) > 0 && !strings.Contains(prefix, ".")
		}
	}
	return false
}

func (l *Listener) isAllowedSNI(st *listenerState, cliSNI string) bool {
	if st == nil || cliSNI == "" {
		return false
	}
	cliSNI = strings.ToLower(strings.TrimSpace(cliSNI))
	for _, pat := range st.allowedSNIs {
		if matchSNIPattern(cliSNI, pat) {
			return true
		}
	}
	return false
}

func configureTicketParity(cfg *tls.Config, prof *DonorProfile) {
	count, len1, _ := desiredTicketParity(prof)
	if count == 0 {
		cfg.SessionTicketsDisabled = true
		cfg.WrapSession = nil
		return
	}
	cfg.SessionTicketsDisabled = false
	if len1 >= 36 {
		// Go TLS 1.3 NewSessionTicket 0x17 record overhead = 34B + len(label)
		// (4B hsHdr + 4B lifetime + 4B ageAdd + 1B nonceLen(0) + 2B labelLen + 2B extLen + 1B innerType + 16B AEAD tag).
		labelLen := len1 - 34
		if labelLen < 1 {
			labelLen = 1
		}
		if labelLen > 4096 {
			labelLen = 4096
		}
		cfg.WrapSession = func(_ tls.ConnectionState, _ *tls.SessionState) ([]byte, error) {
			lbl := make([]byte, labelLen)
			_, _ = rand.Read(lbl)
			return lbl, nil
		}
	} else {
		cfg.WrapSession = nil
	}
}

func (l *Listener) buildListenerState(donorAddr string, doProbe bool) *listenerState {
	activeDonor := donorAddr
	sni := l.resolveDonorSNI(activeDonor)

	var prof *DonorProfile
	if doProbe {
		if l.donors != nil {
			if pAddr, pSNI, pProf, ok := l.donors.ProbeAndSelectInitial(nil); ok && pProf != nil {
				activeDonor = pAddr
				if pSNI != "" {
					sni = pSNI
				} else {
					sni = l.resolveDonorSNI(activeDonor)
				}
				prof = pProf
			}
		} else {
			if p, err := ProbeDonorProfile(activeDonor, sni); err == nil && p != nil {
				prof = p
			}
		}
		// If AutoScanDonor is enabled and primary/pool probe failed OR did not find a Go-parity match,
		// scan DonorList / DefaultDonors for a clean match.
		if l.opts.AutoScanDonor && (prof == nil || !prof.IsServerParityCompatible()) {
			cands := append([]string(nil), l.opts.DonorList...)
			if len(cands) == 0 && l.donors != nil {
				cands = l.donors.Candidates()
			}
			if len(cands) == 0 {
				cands = DefaultDonors
			}
			ctx, cancel := context.WithTimeout(l.ctx, 4*time.Second)
			found := ScanNearbyDonors(ctx, "", ScanOptions{Candidates: cands, Timeout: 2 * time.Second})
			cancel()
			if len(found) > 0 && (prof == nil || found[0].ParityCompatible) {
				candAddr := found[0].Addr
				candSNI := found[0].SNI
				if candSNI == "" {
					candSNI = l.resolveDonorSNI(candAddr)
				}
				if p2, err2 := ProbeDonorProfile(candAddr, candSNI); err2 == nil && p2 != nil {
					activeDonor = candAddr
					sni = candSNI
					prof = p2
				}
			}
		}
	}

	var prevMat *parityMaterial
	if cur := l.state.Load(); cur != nil {
		prevMat = cur.parityMat
	}
	mat, err := newParityMaterialWithKeys(sni, prof, l.fallbackCert, l.opts.SigningKeyRSA, prevMat)
	if err != nil {
		// Guaranteed fallback material with ephemeral ECDSA key
		mat, _ = newParityMaterial(sni, nil, tls.Certificate{})
	}
	initialCert := l.fallbackCert
	if mat != nil {
		var zero32 [32]byte
		if c0, cerr := mat.mintBoundCert(zero32[:], zero32[:], nil, l.psk, l.serverStaticPriv); cerr == nil {
			initialCert = c0
		}
	}

	baseTLSCfg := &tls.Config{
		Certificates:                []tls.Certificate{initialCert},
		MinVersion:                  tls.VersionTLS13,
		CurvePreferences:            CurvePreferencesForProfile(prof),
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		NextProtos:                  []string{"h2", "http/1.1"},
	}
	configureTicketParity(baseTLSCfg, prof)

	if l.diagRec != nil && prof != nil {
		tcnt, _, _ := desiredTicketParity(prof)
		l.diagRec.SetExtra("system", "reality_parity_cert_len", int64(prof.TargetCertRecLen))
		l.diagRec.SetExtra("system", "reality_parity_sh_len", int64(prof.ServerHelloLen))
		l.diagRec.SetExtra("system", "reality_donor_tls_ms", int64(prof.DonorTLSms))
		l.diagRec.SetExtra("system", "reality_ticket_count", int64(tcnt))
		if prof.CertFormat != "" {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_cert_format",
				Detail: map[string]any{
					"donor":      activeDonor,
					"format":     prof.CertFormat,
					"cert_bytes": prof.CertFlightTotalBytes,
				},
			})
		}
	}
	return &listenerState{
		donorAddr:   activeDonor,
		sni:         sni,
		allowedSNIs: l.collectAllowedSNIs(sni, prof),
		prof:        prof,
		parityMat:   mat,
		baseTLSCfg:  baseTLSCfg,
	}
}

// DonorPool returns the listener's rotating donor pool (or nil if single-donor mode).
func (l *Listener) DonorPool() *DonorPool {
	return l.donors
}

// DonorProfile returns the auto-calibrated TLS 1.3 donor profile (lock-free).
func (l *Listener) DonorProfile() *DonorProfile {
	st := l.state.Load()
	if st == nil {
		return nil
	}
	return st.prof
}

// ActiveDonor returns the currently active Reality fallback donor host:port.
func (l *Listener) ActiveDonor() string {
	st := l.state.Load()
	if st == nil {
		return DefaultDonor
	}
	return st.donorAddr
}

// CertPinSHA256 returns the hex-encoded SHA-256 SPKI pin of the listener's active certificate keypair,
// suitable for DialOptions.ServerCertPin / `aether://...?certpin=...`.
func (l *Listener) CertPinSHA256() string {
	st := l.state.Load()
	if st != nil && st.parityMat != nil {
		return st.parityMat.spkiPinHex
	}
	pin, _ := CertSPKIPinSHA256(l.fallbackCert)
	return pin
}

// RotateDonor synchronously rotates to the next healthy ParityCompatible donor in the pool
// while preserving the listener's exact signing keypair and SPKI certpin.
func (l *Listener) RotateDonor() (string, error) {
	if l.isClosing() {
		return "", net.ErrClosed
	}
	if l.donors == nil {
		return l.ActiveDonor(), errors.New("reality: donor pool not configured")
	}
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	if l.isClosing() {
		return "", net.ErrClosed
	}
	cur := l.state.Load()
	if cur == nil {
		return "", errors.New("reality: listener state unavailable")
	}
	var preferIsRSA *bool
	if cur.parityMat != nil {
		v := cur.parityMat.isRSA
		preferIsRSA = &v
	}
	nextAddr, nextSNI, newProf, ok := l.donors.Rotate(preferIsRSA)
	if !ok || newProf == nil {
		return cur.donorAddr, errors.New("reality: no healthy donor available for rotation")
	}
	l.applyDonorUpdateLocked(cur, nextAddr, nextSNI, newProf, "manual")
	return l.ActiveDonor(), nil
}

func (l *Listener) reportDonorSuccess(donorAddr string) {
	if l.donors != nil {
		l.donors.RecordSuccess(donorAddr)
	}
}

func (l *Listener) reportDonorFailure(donorAddr string, err error) {
	if l.donors == nil || l.isClosing() {
		return
	}
	if l.donors.RecordFailure(donorAddr, err) {
		select {
		case l.rotateCh <- struct{}{}:
		default:
		}
	}
}

func (l *Listener) applyDonorUpdateLocked(cur *listenerState, nextAddr, nextSNI string, newProf *DonorProfile, reason string) {
	if cur == nil || newProf == nil {
		return
	}
	if nextSNI == "" {
		nextSNI = l.resolveDonorSNI(nextAddr)
	}
	// CODE-P0-5 & certpin invariance: ALWAYS preserve the established signing keypair and
	// spkiPinHex across parity refreshes and donor pool rotations! Only recalibrate SNI and
	// certificate padding budget to hit ±0B TargetCertRecLen parity.
	mat := cur.parityMat
	if mat != nil {
		needRecal := mat.sni != nextSNI ||
			(newProf.TargetCertRecLen > 300 && mat.targetDERLen != newProf.TargetCertRecLen-30)
		if needRecal {
			mat = mat.recalibrate(nextSNI, newProf)
		}
	} else {
		if freshMat, merr := newParityMaterialWithKeys(nextSNI, newProf, l.fallbackCert, l.opts.SigningKeyRSA, nil); merr == nil {
			mat = freshMat
		}
	}
	newCfg := cur.baseTLSCfg.Clone()
	if mat != nil {
		var zero32 [32]byte
		if c0, cerr := mat.mintBoundCert(zero32[:], zero32[:], nil, l.psk, l.serverStaticPriv); cerr == nil {
			newCfg.Certificates = []tls.Certificate{c0}
		}
	}
	newCfg.CurvePreferences = CurvePreferencesForProfile(newProf)
	configureTicketParity(newCfg, newProf)
	l.state.Store(&listenerState{
		donorAddr:   nextAddr,
		sni:         nextSNI,
		allowedSNIs: l.collectAllowedSNIs(nextSNI, newProf),
		prof:        newProf,
		parityMat:   mat,
		baseTLSCfg:  newCfg,
	})
	if nextAddr != cur.donorAddr {
		l.DonorRotationCount.Add(1)
		// Reset live fallback EWMA so emulated handshake latency tracks the newly active donor immediately.
		l.fallbackRTTBits.Store(0)
		select {
		case l.refillCh <- struct{}{}:
		default:
		}
		if l.diagRec != nil {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_donor_rotated",
				Detail: map[string]any{
					"from":              cur.donorAddr,
					"to":                nextAddr,
					"reason":            reason,
					"parity_compatible": newProf.IsServerParityCompatible(),
					"certpin_preserved": true,
				},
			})
		}
	}
	if l.diagRec != nil {
		tcnt, _, _ := desiredTicketParity(newProf)
		l.diagRec.SetExtra("system", "reality_parity_cert_len", int64(newProf.TargetCertRecLen))
		l.diagRec.SetExtra("system", "reality_parity_sh_len", int64(newProf.ServerHelloLen))
		l.diagRec.SetExtra("system", "reality_donor_tls_ms", int64(newProf.DonorTLSms))
		l.diagRec.SetExtra("system", "reality_ticket_count", int64(tcnt))
	}
	if !l.opts.SkipInitialProbe && !l.opts.DisableTrafficProbe {
		l.triggerDonorTrafficProbe(nextAddr, nextSNI)
	}
}

func (l *Listener) refreshOrRotate(reason string) {
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	if l.isClosing() {
		return
	}
	cur := l.state.Load()
	if cur == nil {
		return
	}
	if l.donors != nil && l.donors.Len() > 1 {
		// M-02 (Code-F-01): Before rotating on failover, run a single lightweight health probe
		// against the currently active donor to prevent false rotations from transient glitches.
		if reason == "failover" {
			if healthyProf, ok := l.donors.ProbeActive(); ok && healthyProf != nil {
				l.applyDonorUpdateLocked(cur, cur.donorAddr, cur.sni, healthyProf, "failover_probe_ok")
				return
			}
		}
		var preferIsRSA *bool
		if cur.parityMat != nil {
			v := cur.parityMat.isRSA
			preferIsRSA = &v
		}
		nextAddr, nextSNI, newProf, ok := l.donors.Rotate(preferIsRSA)
		if !ok || newProf == nil {
			return
		}
		l.applyDonorUpdateLocked(cur, nextAddr, nextSNI, newProf, reason)
		return
	}
	var newProf *DonorProfile
	var err error
	if l.donors != nil {
		_, _, newProf, _ = l.donors.ProbeAndSelectInitial(nil)
	} else {
		newProf, err = ProbeDonorProfile(cur.donorAddr, cur.sni)
	}
	if err != nil || newProf == nil {
		return
	}
	l.applyDonorUpdateLocked(cur, cur.donorAddr, cur.sni, newProf, reason)
}

func nextParityRefreshDuration(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	span := defaultParityRefreshMax - defaultParityRefreshMin
	jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % span
	return defaultParityRefreshMin + jitter
}

func (l *Listener) parityRefreshLoop() {
	for {
		wait := nextParityRefreshDuration(l.opts.ParityRefreshInterval)
		timer := time.NewTimer(wait)
		select {
		case <-l.closed:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-l.rotateCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			l.refreshOrRotate("failover")
		case <-timer.C:
			l.refreshOrRotate("refresh")
		}
	}
}

func randomWarmTTL(slot, total int) time.Duration {
	span := defaultWarmTTLMax - defaultWarmTTLMin
	if span <= 0 {
		return defaultWarmTTLMin
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	// Stagger sockets across distinct sub-windows when dialing multiple slots so sockets
	// NEVER expire in lockstep (M-02 / Code-F-01: eliminates 16-conn synchronized storms).
	if total >= 2 {
		bucketSpan := span / time.Duration(total)
		if bucketSpan > 0 {
			base := defaultWarmTTLMin + time.Duration(slot%total)*bucketSpan
			jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % bucketSpan
			return base + jitter
		}
	}
	jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % span
	return defaultWarmTTLMin + jitter
}

func (l *Listener) coldDialDonor(donorAddr string) (net.Conn, error) {
	dialer := netutil.NewNoMPTCPDialer(4 * time.Second)
	return dialer.DialContext(l.ctx, "tcp", donorAddr)
}

func (l *Listener) donorPoolLoop() {
	if l.opts.SkipInitialProbe {
		// Still keep pool warm lazily on demand without hammering unreachable test endpoints at start.
		<-l.closed
		l.drainDonorPool()
		return
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	defer l.drainDonorPool()

	failStreak := 0
	lastDonorAddr := l.ActiveDonor()
	syncDonorChange := func(donorAddr string) {
		if donorAddr != lastDonorAddr {
			// M-02 (Code-F-01): Always reset failStreak when active donor changes!
			failStreak = 0
			lastDonorAddr = donorAddr
		}
	}

	refill := func() {
		donorAddr := l.ActiveDonor()
		syncDonorChange(donorAddr)
		// M-02 (Code-F-01): Keep a lean warm pool (defaultWarmPoolSize=2) with staggered 15-25s TTL
		// (<=8 idle connects/min vs 80-120/min lockstep storm).
		need := defaultWarmPoolSize - len(l.donorPool)
		if need <= 0 {
			return
		}
		if need > 1 && failStreak > 0 {
			need = 1
		}
		var errCnt atomic.Int32
		var okCnt atomic.Int32
		dialer := netutil.NewNoMPTCPDialer(2500 * time.Millisecond)
		for i := 0; i < need; i++ {
			select {
			case <-l.closed:
				return
			default:
			}
			c, err := dialer.DialContext(l.ctx, "tcp", donorAddr)
			if err != nil {
				errCnt.Add(1)
				break
			}
			okCnt.Add(1)
			now := time.Now()
			wc := warmDonorConn{
				conn:      c,
				donorAddr: donorAddr,
				createdAt: now,
				expiresAt: now.Add(randomWarmTTL(i, need)),
			}
			select {
			case l.donorPool <- wc:
			case <-l.closed:
				_ = c.Close()
				return
			default:
				_ = c.Close()
				return
			}
		}
		if okCnt.Load() > 0 {
			failStreak = 0
			l.reportDonorSuccess(donorAddr)
		} else if errCnt.Load() > 0 {
			failStreak++
			l.reportDonorFailure(donorAddr, errors.New("donor warm-pool dial failed"))
		}
	}
	refill()

	ticks := 0
	for {
		select {
		case <-l.closed:
			return
		case <-l.refillCh:
			syncDonorChange(l.ActiveDonor())
			if failStreak == 0 {
				refill()
			}
		case <-t.C:
			ticks++
			donorAddr := l.ActiveDonor()
			syncDonorChange(donorAddr)
			now := time.Now()
			n := len(l.donorPool)
			for i := 0; i < n; i++ {
				select {
				case wc := <-l.donorPool:
					if now.After(wc.expiresAt) || wc.donorAddr != donorAddr {
						_ = wc.conn.Close()
					} else {
						select {
						case l.donorPool <- wc:
						default:
							_ = wc.conn.Close()
						}
					}
				default:
				}
			}
			// Backoff when donor is unreachable so tests with dummy donor addresses don't spin.
			if failStreak == 0 || ticks%(1<<minInt(failStreak, 4)) == 0 {
				refill()
			}
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (l *Listener) drainDonorPool() {
	for {
		select {
		case wc := <-l.donorPool:
			_ = wc.conn.Close()
		default:
			return
		}
	}
}

func (l *Listener) popWarmDonor(donorAddr string) (conn net.Conn, fromWarmPool bool, err error) {
	now := time.Now()
	for {
		select {
		case <-l.closed:
			return nil, false, net.ErrClosed
		case wc := <-l.donorPool:
			if len(l.donorPool) < defaultWarmPoolSize {
				select {
				case l.refillCh <- struct{}{}:
				default:
				}
			}
			if !now.After(wc.expiresAt) && wc.donorAddr == donorAddr {
				return wc.conn, true, nil
			}
			_ = wc.conn.Close()
		default:
			select {
			case l.refillCh <- struct{}{}:
			default:
			}
			c, cerr := l.coldDialDonor(donorAddr)
			return c, false, cerr
		}
	}
}

func (l *Listener) trackConn(c net.Conn) bool {
	l.activeMu.Lock()
	if l.closing {
		l.activeMu.Unlock()
		_ = c.Close()
		return false
	}
	l.activeConns[c] = struct{}{}
	l.activeMu.Unlock()
	return true
}

func (l *Listener) untrackConn(c net.Conn) {
	l.activeMu.Lock()
	delete(l.activeConns, c)
	l.activeMu.Unlock()
}

func (l *Listener) isClosing() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func (l *Listener) recordFallbackRTT(ms float64) {
	if ms <= 0 || ms > 5000 {
		return
	}
	for {
		oldBits := l.fallbackRTTBits.Load()
		old := math.Float64frombits(oldBits)
		var next float64
		if old <= 0 {
			next = ms
		} else {
			next = old*0.7 + ms*0.3
		}
		if l.fallbackRTTBits.CompareAndSwap(oldBits, math.Float64bits(next)) {
			return
		}
	}
}

func (l *Listener) loadFallbackEWMA() float64 {
	return math.Float64frombits(l.fallbackRTTBits.Load())
}

// computeEmulatedHandshakeDelay computes the donor-matched handshake latency to eliminate the
// 62x auth-vs-fallback timing oracle (DPI-P0-2). Removes the old <=60ms skip bug and always
// emulates the active donor's real RTT (live fallback EWMA or DonorTCPms+DonorTLSms) with
// natural bell-shaped ±15% jitter minus already-elapsed local processing time.
func (l *Listener) computeEmulatedHandshakeDelay(st *listenerState, elapsed time.Duration) time.Duration {
	var baseMs float64
	if ewma := l.loadFallbackEWMA(); ewma > 0 {
		baseMs = ewma
	} else if st != nil && st.prof != nil {
		if len(l.donorPool) > 0 {
			baseMs = st.prof.DonorTLSms
		} else {
			baseMs = st.prof.DonorTCPms + st.prof.DonorTLSms
		}
	}
	if baseMs < 1.5 {
		return 0
	}
	if baseMs > 1500.0 {
		baseMs = 1500.0
	}
	// Bell-shaped ±15% natural jitter using sum of 4 uniform crypto-random bytes.
	var jb [4]byte
	_, _ = rand.Read(jb[:])
	z := (float64(jb[0])+float64(jb[1])+float64(jb[2])+float64(jb[3]))/510.0 - 1.0 // [-1..+1], mean 0
	targetMs := baseMs * (1.0 + 0.15*z)
	if targetMs < baseMs*0.80 {
		targetMs = baseMs * 0.80
	}
	target := time.Duration(targetMs * float64(time.Millisecond))
	rem := target - elapsed
	if rem <= 0 {
		return 0
	}
	return rem
}

func remoteIPKey(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	addr := c.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (l *Listener) acquirePerIPSniff(ip string) bool {
	if ip == "" || l.maxSniffsPerIP <= 0 {
		return true
	}
	l.sniffIPMu.Lock()
	defer l.sniffIPMu.Unlock()
	if l.sniffIPCounts[ip] >= l.maxSniffsPerIP {
		return false
	}
	l.sniffIPCounts[ip]++
	return true
}

func (l *Listener) releasePerIPSniff(ip string) {
	if ip == "" || l.maxSniffsPerIP <= 0 {
		return
	}
	l.sniffIPMu.Lock()
	if cur := l.sniffIPCounts[ip]; cur <= 1 {
		delete(l.sniffIPCounts, ip)
	} else {
		l.sniffIPCounts[ip] = cur - 1
	}
	l.sniffIPMu.Unlock()
}

func (l *Listener) dispatchLoop() {
	for {
		c, err := l.rawLn.Accept()
		if err != nil {
			_ = l.Close()
			return
		}
		// M-08 (Code-F-03): Bound concurrent pre-auth ClientHello sniffs + per-IP concurrency
		// BEFORE spawning classifyAndRoute or allocating any sniff buffer!
		select {
		case l.sniffSem <- struct{}{}:
		default:
			l.SniffDroppedCount.Add(1)
			_ = c.Close()
			continue
		}
		ip := remoteIPKey(c)
		if !l.acquirePerIPSniff(ip) {
			<-l.sniffSem
			l.SniffDroppedCount.Add(1)
			_ = c.Close()
			continue
		}
		go l.classifyAndRoute(c, ip)
	}
}

// readClientHelloRecords reads a TLS 0x16 ClientHello across 1..4 RFC 8446 handshake records
// (supporting userspace tlsrec / tlsrec_soft multi-record splits!). It returns:
//   - rawWire: EVERY byte read from c untouched (for parityConn AND Zero-Parse Fallback Splice!)
//   - reassembledHS: concatenated handshake payload across all records (if valid 0x16 ClientHello)
//   - isClientHello: true only when an exact ClientHello handshake message (no trailing bytes) was parsed.
//
// M-08 (Code-F-03 + OC-10): Uses a SINGLE uniform sniff window (1000ms chunk / 2000ms total)
// for ALL connections regardless of SessionID — ZERO PSK-dependent timeout branching (0ms timing oracle!).
// Non-TLS traffic (byte 0 != 0x16) splices at 0ms; trailing bytes inside or after the ClientHello
// record fail strictly to Zero-Parse Fallback Splice so Go tls.Server never emits fast local alerts.
func readClientHelloRecords(c net.Conn) (rawWire []byte, reassembledHS []byte, isClientHello bool) {
	const (
		maxRecords   = 4
		maxTotalWire = 16384
	)
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()

	bufPtr := sniffBufPool.Get().(*[]byte)
	tmp := *bufPtr
	defer sniffBufPool.Put(bufPtr)

	hardDeadline := time.Now().Add(defaultMaxTotalSniffTimeout)
	chunkTimeout := defaultChunkSniffTimeout
	parsePos := 0
	recCount := 0
	hsTotalExpected := 0

	for {
		// Parse as many complete TLS 0x16 records as have arrived so far.
		for len(rawWire)-parsePos >= 1 {
			if rawWire[parsePos] != 0x16 {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos >= 2 && rawWire[parsePos+1] != 0x03 {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos >= 3 && rawWire[parsePos+2] > 0x04 {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos < 5 {
				break
			}
			recLen := int(binary.BigEndian.Uint16(rawWire[parsePos+3 : parsePos+5]))
			if recLen <= 0 || parsePos+5+recLen > maxTotalWire {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos < 5+recLen {
				break
			}
			body := rawWire[parsePos+5 : parsePos+5+recLen]
			reassembledHS = append(reassembledHS, body...)
			parsePos += 5 + recLen
			recCount++

			if hsTotalExpected == 0 && len(reassembledHS) >= 4 {
				if reassembledHS[0] != 0x01 { // Not a ClientHello
					return rawWire, nil, false
				}
				hsLen := (int(reassembledHS[1]) << 16) | (int(reassembledHS[2]) << 8) | int(reassembledHS[3])
				if hsLen <= 0 || hsLen > maxTotalWire {
					return rawWire, nil, false
				}
				hsTotalExpected = 4 + hsLen
			}
			if hsTotalExpected > 0 && len(reassembledHS) >= hsTotalExpected {
				// M-08 / Code-F-03: Strictly require exact length with ZERO trailing bytes inside
				// the ClientHello record or unparsed wire bytes after it!
				if len(reassembledHS) != hsTotalExpected || parsePos != len(rawWire) {
					return rawWire, nil, false
				}
				return rawWire, reassembledHS, true
			}
			if recCount >= maxRecords {
				return rawWire, nil, false
			}
		}

		if len(rawWire) >= maxTotalWire {
			return rawWire, nil, false
		}
		now := time.Now()
		var dl time.Time
		if len(rawWire) == 0 {
			dl = now.Add(defaultFirstByteSniffTimeout)
		} else {
			dl = now.Add(chunkTimeout)
			if dl.After(hardDeadline) {
				dl = hardDeadline
			}
		}
		if !dl.After(now) {
			return rawWire, nil, false
		}
		_ = c.SetReadDeadline(dl)
		maxRead := maxTotalWire - len(rawWire)
		if maxRead > len(tmp) {
			maxRead = len(tmp)
		}
		n, err := c.Read(tmp[:maxRead])
		if n > 0 {
			rawWire = append(rawWire, tmp[:n]...)
			// Reset hard deadline once first byte arrives so slow-start WAN gets full uniform window.
			if len(rawWire) == n {
				hardDeadline = time.Now().Add(defaultMaxTotalSniffTimeout)
			}
			// Fast-fail immediately on non-TLS first byte (P08 slowloris HTTP 0ms splice!).
			if rawWire[0] != 0x16 || (len(rawWire) >= 2 && rawWire[1] != 0x03) || (len(rawWire) >= 3 && rawWire[2] > 0x04) {
				return rawWire, nil, false
			}
		}
		if err != nil {
			return rawWire, nil, false
		}
	}
}

// LookupConnUser retrieves the O(1) authenticated user metadata attached to an HTTP *tls.Conn
// accepted from this Listener (used inside http.Server.ConnContext).
func (l *Listener) LookupConnUser(c net.Conn) (userID [8]byte, userSecret string, ok bool) {
	if l == nil || c == nil {
		return [8]byte{}, "", false
	}
	if v, hit := l.connUsers.Load(c); hit {
		if m, okM := v.(connUserMeta); okM {
			return m.userID, m.userSecret, true
		}
	}
	return [8]byte{}, "", false
}

// ForgetConnUser releases the connection-scoped user metadata entry (called on http.StateClosed).
func (l *Listener) ForgetConnUser(c net.Conn) {
	if l == nil || c == nil {
		return
	}
	l.connUsers.Delete(c)
}

func (l *Listener) authenticateClientHello(hs, sid []byte) (mode int, matchedX25519Pub []byte, userID [8]byte, userSecret string, hasUser bool, sidFlags byte) {
	if l.serverStaticPriv != nil {
		// M-01 (OC-01 / OC-02 / OC-16) + v8.0 Phase A/B: STRICT ECDH-bound SessionID verification!
		// ZERO fallback to static-PSK SID when ServerStaticSeed is configured!
		clientRandom, okR := extractClientHelloRandomFromHS(hs)
		aad, okA := zeroClientHelloSID(hs)
		if !okR || !okA {
			return AuthNone, nil, [8]byte{}, "", false, 0
		}
		nowUnix := time.Now().Unix()
		standalonePub, hybridPub := extractClientHelloX25519KeyShares(hs)
		tryPub := func(rawPub []byte) (int, [8]byte, string, bool, byte, bool) {
			if len(rawPub) != 32 {
				return AuthNone, [8]byte{}, "", false, 0, false
			}
			cpub, err := ecdh.X25519().NewPublicKey(rawPub)
			if err != nil {
				return AuthNone, [8]byte{}, "", false, 0, false
			}
			ss, err := l.serverStaticPriv.ECDH(cpub)
			if err != nil {
				return AuthNone, [8]byte{}, "", false, 0, false
			}
			defer clear(ss)
			if l.userLookup != nil {
				if m, uid, sec, fl, ok := verifyO1UserSessionIDWithFlags(sid, ss, clientRandom, aad, l.userLookup, l.rc, nowUnix); ok {
					return m, uid, sec, true, fl, true
				}
			}
			if l.psk != "" {
				if m, _, fl, ok := verifyECDHBoundSessionIDWithFlags(sid, l.psk, ss, clientRandom, aad, l.allowedShortIDs, l.rc, nowUnix); ok {
					return m, [8]byte{}, l.psk, false, fl, true
				}
			}
			return AuthNone, [8]byte{}, "", false, 0, false
		}
		if m, uid, sec, hu, fl, ok := tryPub(standalonePub); ok {
			return m, standalonePub, uid, sec, hu, fl
		}
		if len(hybridPub) == 32 && !bytes.Equal(hybridPub, standalonePub) {
			if m, uid, sec, hu, fl, ok := tryPub(hybridPub); ok {
				return m, hybridPub, uid, sec, hu, fl
			}
		}
		return AuthNone, nil, [8]byte{}, "", false, 0
	}
	// Legacy isolated-test mode ONLY when ServerStaticSeed is unset.
	if l.psk == "" {
		return AuthNone, nil, [8]byte{}, "", false, 0
	}
	m := VerifySessionIDMode(sid, l.psk, l.rc)
	if m == AuthNone {
		return AuthNone, nil, [8]byte{}, "", false, 0
	}
	cliPub, _ := extractClientHelloX25519KeyShare(hs)
	return m, cliPub, [8]byte{}, l.psk, false, 0
}

func (l *Listener) classifyAndRoute(c net.Conn, remoteIP string) {
	sniffReleased := false
	releaseSniff := func() {
		if !sniffReleased {
			sniffReleased = true
			l.releasePerIPSniff(remoteIP)
			<-l.sniffSem
		}
	}
	defer releaseSniff()

	if !l.trackConn(c) {
		return
	}
	untracked := false
	defer func() {
		if !untracked {
			l.untrackConn(c)
		}
	}()

	rawWire, hs, isCH := readClientHelloRecords(c)
	// Release sniff semaphore + per-IP sniff slot immediately after ClientHello sniffing completes
	// so long-lived authenticated connections or fallback splices don't occupy sniff capacity.
	releaseSniff()

	hsStart := time.Now()
	if l.isClosing() {
		_ = c.Close()
		return
	}
	if len(rawWire) == 0 {
		_ = c.Close()
		return
	}
	if !isCH {
		// USENIX'25 Zero-Parse Fallback Splice: non-TLS, truncated, or malformed bytes ->
		// forward transparently to real donor WITHOUT generating any local TLS alert!
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	st := l.state.Load()
	if st == nil {
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// P06 fix: Validate ClientHello SNI against configured donor/allowed SNIs BEFORE auth!
	// Mismatched SNI (e.g. active probe with wrong-probe-host.invalid + valid SID) falls back to donor.
	cliSNI, hasSNI := extractClientHelloSNI(hs)
	if !hasSNI || !l.isAllowedSNI(st, cliSNI) {
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// P05a/P05b fix: Strictly validate ClientHello structure & X25519/ML-KEM-768 key_share
	// BEFORE authenticating or entering Go crypto/tls so corrupted probes never trigger fast local alerts!
	if !validateClientHelloStructureAndKeyShares(hs) {
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	sid, ok := extractClientHelloSessionIDFromHS(hs)
	mode := AuthNone
	var (
		cliX25519Pub []byte
		authUID      [8]byte
		authSecret   string
		hasAuthUser  bool
		sidFlags     byte
	)
	if ok {
		mode, cliX25519Pub, authUID, authSecret, hasAuthUser, sidFlags = l.authenticateClientHello(hs, sid)
	}
	if mode == AuthNone {
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// Authenticated Aether-Reality client: tune NoDelay + Linux TCP_NOTSENT_LOWAT (128 KiB) ONLY
	// (NEVER modify SO_RCVBUF/SO_SNDBUF — preserves JA4T and Linux autotuning!).
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		applyServerTCPNotsentLowat(tc)
	}

	// Mint per-connection Reality-authenticated leaf cert binding ClientHello.Random + SessionID + SPKI!
	// In v8.0 multi-user mode, binds strictly to the authenticated user's independent 256-bit secret!
	// Done BEFORE timing sleep so local minting time is subtracted from emulated donor RTT.
	certPSK := l.psk
	if hasAuthUser && authSecret != "" {
		certPSK = authSecret
	}
	tlsCfg := st.baseTLSCfg.Clone()
	if st.parityMat != nil {
		clientRandom, _ := extractClientHelloRandomFromHS(hs)
		if boundCert, err := st.parityMat.mintBoundCert(clientRandom, sid, cliX25519Pub, certPSK, l.serverStaticPriv); err == nil {
			tlsCfg.Certificates = []tls.Certificate{boundCert}
		}
	}

	// DPI-P0-2 fix: Always emulate real donor handshake RTT (NO <=60ms skip bug!) with natural jitter,
	// interruptible on Listener.Close() so shutdown is instant.
	if delay := l.computeEmulatedHandshakeDelay(st, time.Since(hsStart)); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-l.closed:
			timer.Stop()
			_ = c.Close()
			return
		}
	}

	l.AuthedCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_authed", l.AuthedCount.Load())
	}

	// Pass exact rawWire (even if split across 2-4 TLS records via tlsrec / tlsrec_soft!) into Go's
	// TLS 1.3 server, deferring NewSessionTicket post-ClientFinished whenever the active donor sends
	// tickets post-CF, and emitting a matched 2nd NewSessionTicket when the donor sends 2 tickets!
	ticketCount, _, ticket2Len := desiredTicketParity(st.prof)
	deferTicket := st.prof != nil && st.prof.DeferTicketsPostCF
	wantSecondTicket := ticketCount >= 2
	var keyLog *tls13KeyLogCapture
	if wantSecondTicket {
		keyLog = &tls13KeyLogCapture{}
		tlsCfg.KeyLogWriter = keyLog
		defer keyLog.Wipe()
	}
	pconn := &parityConn{
		Conn:              c,
		buf:               bytes.NewReader(rawWire),
		deferTicket:       deferTicket,
		trackTickets:      deferTicket || wantSecondTicket,
		holdTicketForPair: deferTicket && wantSecondTicket,
	}
	tconn := tls.Server(pconn, tlsCfg)

	l.onDirectMu.RLock()
	onDirect := l.onDirect
	l.onDirectMu.RUnlock()

	_ = tconn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tconn.Handshake(); err != nil {
		_ = tconn.Close()
		return
	}
	if wantSecondTicket {
		if err := emitSecondSessionTicket(tconn, pconn, keyLog, ticket2Len); err != nil {
			_ = tconn.Close()
			return
		}
	} else if deferTicket {
		if err := pconn.flushDeferred(); err != nil {
			_ = tconn.Close()
			return
		}
	}
	_ = tconn.SetDeadline(time.Time{})

	if mode == AuthDirect && onDirect != nil {
		l.untrackConn(c)
		untracked = true
		l.DirectCount.Add(1)
		if l.diagRec != nil {
			l.diagRec.SetExtra("system", "reality_direct_legs", l.DirectCount.Load())
		}
		var outConn net.Conn = tconn
		if (sidFlags & FlagBridgeRelay) != 0 {
			outConn = &bridgeRelayWrappedConn{Conn: tconn, userID: authUID, userSecret: authSecret, hasUser: hasAuthUser}
		} else if hasAuthUser {
			outConn = WrapEKMConnWithUser(tconn, authUID, authSecret)
		}
		onDirect(outConn)
		return
	}
	if hasAuthUser {
		l.connUsers.Store(tconn, connUserMeta{userID: authUID, userSecret: authSecret})
	}
	l.untrackConn(c)
	untracked = true
	select {
	case l.acceptCh <- tconn:
	case <-l.closed:
		if hasAuthUser {
			l.connUsers.Delete(tconn)
		}
		_ = tconn.Close()
	}
}

// idleDeadlineConn refreshes a bounded idle deadline on every read/write while clamping
// strictly to an absolute maxLifetime (defeating slowloris and open-proxy DoS).
type idleDeadlineConn struct {
	net.Conn
	idleTimeout time.Duration
	hardEnd     time.Time
}

func (c *idleDeadlineConn) nextDeadline() time.Time {
	d := time.Now().Add(c.idleTimeout)
	if d.After(c.hardEnd) {
		return c.hardEnd
	}
	return d
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(c.nextDeadline())
	return c.Conn.Read(p)
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(c.nextDeadline())
	return c.Conn.Write(p)
}

func isTCPResetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection reset") ||
		strings.Contains(s, "forcibly closed") ||
		strings.Contains(s, "wsarecv") && strings.Contains(s, "aborted") ||
		strings.Contains(s, "rst")
}

// zeroParseFallbackSplice implements USENIX Security'25 Zero-Parse Fallback Splice:
// transparently L4-splices unmodified raw bytes to the donor without ever emitting a local TLS alert,
// propagating donor TCP RST via SetLinger(0) (P01/P07), updating live fallback RTT EWMA (DPI-P0-2),
// and terminating immediately on Listener.Close() (MEM-P1-2).
func (l *Listener) zeroParseFallbackSplice(cli net.Conn, peeked []byte) {
	defer cli.Close()
	if l.isClosing() {
		return
	}

	// Concurrency semaphore prevents slowloris / FD / goroutine exhaustion.
	select {
	case l.fallbackSem <- struct{}{}:
		defer func() { <-l.fallbackSem }()
	case <-l.closed:
		return
	default:
		l.FallbackDroppedCount.Add(1)
		return
	}

	donorAddr := l.ActiveDonor()
	l.FallbackCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_fallbacks", l.FallbackCount.Load())
		l.diagRec.Record(diag.Event{
			Level:   "info",
			Carrier: "system",
			Kind:    "reality_fallback",
			Peer:    cli.RemoteAddr().String(),
			Detail:  map[string]any{"donor": donorAddr, "peeked_bytes": len(peeked)},
		})
	}

	tStart := time.Now()
	donor, fromWarm, err := l.popWarmDonor(donorAddr)
	if err != nil {
		// Real cold-dial DialContext failure (popWarmDonor only returns err on cold dial or l.closed).
		if !l.isClosing() {
			l.reportDonorFailure(donorAddr, err)
		}
		return
	}
	if !l.trackConn(donor) {
		return
	}
	var spliceClosing atomic.Bool
	defer func() {
		spliceClosing.Store(true)
		if donor != nil {
			l.untrackConn(donor)
			_ = donor.Close()
		}
	}()

	hardEnd := time.Now().Add(l.opts.FallbackMaxLifetime)
	_ = cli.SetDeadline(hardEnd)
	_ = donor.SetDeadline(hardEnd)

	isTLSFallback := len(peeked) > 0 && peeked[0] == 0x16
	firstReadDone := false

	if len(peeked) > 0 {
		_ = donor.SetWriteDeadline(time.Now().Add(5 * time.Second))
		werr := writeAll(donor, peeked)
		if werr == nil && fromWarm {
			// M-02 (Code-F-01): Catch pre-reaped warm-pool sockets (already FIN/RST'd by donor LB
			// while idle in pool) BEFORE entering splice, so we transparently retry once with a cold dial.
			probeBuf := make([]byte, 4096)
			_ = donor.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			rn, rerr := donor.Read(probeBuf)
			_ = donor.SetReadDeadline(hardEnd)
			if rn > 0 {
				firstReadDone = true
				l.reportDonorSuccess(donorAddr)
				if isTLSFallback {
					l.recordFallbackRTT(float64(time.Since(tStart).Microseconds()) / 1000.0)
				}
				if cwerr := writeAll(cli, probeBuf[:rn]); cwerr != nil {
					return
				}
			} else if rerr != nil {
				var ne net.Error
				if !(errors.As(rerr, &ne) && ne.Timeout()) {
					werr = rerr
				}
			}
		}
		if werr != nil {
			if fromWarm && !l.isClosing() {
				// 1 transparent cold-dial retry on stale warm-pool socket BEFORE blaming donor!
				l.untrackConn(donor)
				_ = donor.Close()
				donor = nil

				tStart = time.Now()
				cold, cerr := l.coldDialDonor(donorAddr)
				if cerr != nil {
					if !l.isClosing() {
						l.reportDonorFailure(donorAddr, cerr)
					}
					return
				}
				donor = cold
				if !l.trackConn(donor) {
					donor = nil
					return
				}
				_ = donor.SetDeadline(hardEnd)
				_ = donor.SetWriteDeadline(time.Now().Add(5 * time.Second))
				werr = writeAll(donor, peeked)
			}
			if werr != nil {
				if isTCPResetErr(werr) {
					if tc, ok := cli.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
				}
				return
			}
		}
	}

	wCli := &idleDeadlineConn{Conn: cli, idleTimeout: l.opts.FallbackIdleTimeout, hardEnd: hardEnd}
	wDonor := &idleDeadlineConn{Conn: donor, idleTimeout: l.opts.FallbackIdleTimeout, hardEnd: hardEnd}

	done1 := make(chan struct{})
	done2 := make(chan struct{})
	var donorReset atomic.Bool
	go func() {
		defer close(done1)
		_, err := io.Copy(wDonor, wCli)
		if isTCPResetErr(err) {
			donorReset.Store(true)
			if tc, ok := cli.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = cli.Close()
			return
		}
		if tc, ok := donor.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer close(done2)
		buf := make([]byte, 32*1024)
		firstRead := !firstReadDone
		for {
			n, rerr := wDonor.Read(buf)
			if n > 0 {
				if firstRead {
					firstRead = false
					l.reportDonorSuccess(donorAddr)
					if isTLSFallback {
						l.recordFallbackRTT(float64(time.Since(tStart).Microseconds()) / 1000.0)
					}
				}
				if werr := writeAll(wCli, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				// M-02 (Code-F-01): NEVER call reportDonorFailure on donor read EOF/net.ErrClosed
				// during splice teardown or malformed client 0x16 probes (eliminates 2-packet rotation DoS!).
				// Real cold-dial DialContext failures are reported strictly at dial time above.
				if !spliceClosing.Load() && isTCPResetErr(rerr) {
					// P01/P07 fix: propagate donor TCP RST to client instead of converting RST -> FIN!
					donorReset.Store(true)
					if tc, ok := cli.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = cli.Close()
					return
				}
				break
			}
		}
		if !donorReset.Load() {
			if tc, ok := cli.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}
	}()

	// Wait for first direction to finish, then allow a short half-close grace before closing BOTH sides.
	closeBoth := func() {
		spliceClosing.Store(true)
		_ = cli.Close()
		_ = donor.Close()
	}
	select {
	case <-done1:
		if donorReset.Load() {
			closeBoth()
			<-done2
			return
		}
		grace := time.NewTimer(defaultFallbackHalfCloseGrace)
		select {
		case <-done2:
			grace.Stop()
		case <-grace.C:
			closeBoth()
			<-done2
		case <-l.closed:
			grace.Stop()
			closeBoth()
			<-done2
		}
	case <-done2:
		if donorReset.Load() {
			closeBoth()
			<-done1
			return
		}
		grace := time.NewTimer(defaultFallbackHalfCloseGrace)
		select {
		case <-done1:
			grace.Stop()
		case <-grace.C:
			closeBoth()
			<-done1
		case <-l.closed:
			grace.Stop()
			closeBoth()
			<-done1
		}
	case <-l.closed:
		closeBoth()
		<-done1
		<-done2
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.activeMu.Lock()
		l.closing = true
		conns := make([]net.Conn, 0, len(l.activeConns))
		for c := range l.activeConns {
			conns = append(conns, c)
		}
		clear(l.activeConns)
		l.activeMu.Unlock()

		close(l.closed)
		l.cancel()
		for _, c := range conns {
			_ = c.Close()
		}
		for {
			select {
			case ac := <-l.acceptCh:
				_ = ac.Close()
			default:
				return
			}
		}
	})
	return l.rawLn.Close()
}

func (l *Listener) Addr() net.Addr { return l.rawLn.Addr() }
