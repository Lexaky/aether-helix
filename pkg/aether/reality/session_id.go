package reality

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
	"proto-lab/pkg/fep"
	"time"
)

var o1DummySecret string

func init() {
	var b [32]byte
	_, _ = rand.Read(b[:])
	o1DummySecret = hex.EncodeToString(b[:])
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
	matchedDelta := 0
	for _, delta := range []int64{0, -1, 1} {
		wHTTP := computeSIDTagDomain(key, "aether-reality-sid-v1", salt, nowB+delta)
		httpMatch := subtle.ConstantTimeCompare(gotTag, wHTTP[:])
		mode = subtle.ConstantTimeSelect(httpMatch, AuthHTTP, mode)
		matchedDelta = subtle.ConstantTimeSelect(httpMatch, int(delta), matchedDelta)

		wDir := computeSIDTagDomain(key, "aether-reality-direct-v4", salt, nowB+delta)
		dirMatch := subtle.ConstantTimeCompare(gotTag, wDir[:])
		mode = subtle.ConstantTimeSelect(dirMatch, AuthDirect, mode)
		matchedDelta = subtle.ConstantTimeSelect(dirMatch, int(delta), matchedDelta)
	}
	if mode == AuthNone {
		return AuthNone
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], salt)
		msgUnix := (nowB + int64(matchedDelta)) * 30
		if !rc.CheckAndAddScoped("reality:psk", rkey, msgUnix) {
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
		matchedTS    int64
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
			matchedTS = ts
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
		scopeKey := "reality:sid:" + hex.EncodeToString(matchedSID[:])
		if !rc.CheckAndAddScoped(scopeKey, rkey, matchedTS) {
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
		// Equalize work between miss and bad-tag hit to avoid micro-timing side-channel (CR-07):
		// execute full deriveO1UserAuthKey + ChaCha20-Poly1305 Open with per-boot random dummy secret.
		dummyKey := deriveO1UserAuthKey(o1DummySecret, ss, chRandom, uid)
		if daead, err := chacha20poly1305.New(dummyKey[:]); err == nil {
			var sink [8]byte
			_, _ = daead.Open(sink[:0], nonce, sid[8:32], fullAAD)
			clear(sink[:])
		}
		clear(dummyKey[:])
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
		scopeKey := "reality:u:" + hex.EncodeToString(uid[:])
		if !rc.CheckAndAddScoped(scopeKey, rkey, ts) {
			return AuthNone, [8]byte{}, "", 0, false
		}
	}
	return m, uid, sec, fl, true
}

// ExtractClientHelloSessionID parses legacy_session_id from a raw TLS Handshake ClientHello record.
