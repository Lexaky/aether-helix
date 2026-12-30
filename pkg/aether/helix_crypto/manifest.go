package helix_crypto

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"lukechampine.com/blake3"
)

// =============================================================================
// Helix v8.1 P0.3: Signed Server Statement (Swell Protocol, IACR ePrint 2026/2924)
//
// Enables zero-touch automatic rotation of backup VPS endpoints, CDN XHTTP paths,
// Reality donor SNIs, and direct-UDP Stork ports inside an active HLX9 tunnel —
// cryptographically authenticated by the Exit-VPS's deterministic Ed25519 manifest
// signing key with strict monotonic anti-rollback Epoch and TTL expiry!
// =============================================================================

const (
	ManifestVersion         uint8 = 1
	manifestSignDomain            = "helix-signed-statement-v81:"
	manifestKeySeedDomain         = "helix-manifest-ed25519-v81:"
	manifestChainDomain           = "helix-manifest-chain-v82:"
	manifestWitnessDomain         = "helix-manifest-witness-v82:"
	manifestWitnessDomainV2       = "helix-manifest-witness-v83:"
	manifestChainLinkDomain       = "helix-manifest-link-v83:"
	maxManifestWireBytes          = 12 * 1024
	maxSignedStatementWire        = maxManifestWireBytes + 8192
	maxManifestWitnesses          = 16
	maxManifestChainLinks         = 64
	maxManifestTTLSeconds   int64 = 30 * 24 * 3600 // CR-05: bounded <= 30-day TTL
	maxManifestClockSkew    int64 = 300            // CR-05: 5-minute clock skew allowance
)

var (
	// ErrManifestEquivocation is returned when a server signs two DIFFERENT payloads for the same epoch (split-view attack).
	ErrManifestEquivocation = errors.New("helix_crypto: manifest equivocation detected (conflicting payload for same epoch)")
	// ErrManifestRollback is returned when a manifest epoch is older than or duplicates the highest accepted epoch.
	ErrManifestRollback = errors.New("helix_crypto: manifest rollback rejected")
	// ErrManifestChainBroken is returned when Epoch N+1 fails to commit to the exact BLAKE3 hash of Epoch N's payload.
	ErrManifestChainBroken = errors.New("helix_crypto: manifest hash-chain continuity broken")
	// ErrManifestWitnessQuorum is returned when fewer than MinWitnessQuorum distinct trusted witnesses co-signed the manifest.
	ErrManifestWitnessQuorum = errors.New("helix_crypto: manifest witness quorum not met")
)

// ManifestEndpoint describes a signed backup/CDN/bridge upstream advertised by Exit-VPS.
type ManifestEndpoint struct {
	Name            string   `json:"name,omitempty"`
	Tier            string   `json:"tier,omitempty"` // "direct" | "cdn" | "bridge"
	Host            string   `json:"host"`
	TCPPort         int      `json:"tcp_port,omitempty"`
	UDPPort         int      `json:"udp_port,omitempty"`
	Carrier         string   `json:"carrier,omitempty"`
	SNI             string   `json:"sni,omitempty"`
	AltSNIs         []string `json:"alt_snis,omitempty"`
	XHTTPPath       string   `json:"xhttp_path,omitempty"`
	XHTTPDialIP     string   `json:"xhttp_dial_ip,omitempty"`
	ServerStaticPub string   `json:"server_static_pub,omitempty"` // CO-03: Hop-1 Reality X25519 static pubkey (e.g. for TierBridge endpoints)
	ServerCertPin   string   `json:"server_cert_pin,omitempty"`   // CO-03: Hop-1 Reality SPKI cert pin (single or comma-separated dual pin)
	ExitStaticPub   string   `json:"exit_static_pub,omitempty"`
}

// ServerManifest is the signed configuration statement issued by an Exit-VPS.
type ServerManifest struct {
	Version         uint8              `json:"v"`
	Epoch           uint64             `json:"epoch"` // Strictly monotonic anti-rollback counter
	IssuedAt        int64              `json:"iat"`
	ExpiresAt       int64              `json:"exp"`
	ServerStaticPub []byte             `json:"spub"` // 32B Exit-VPS X25519 static pubkey
	AltSNIs         []string           `json:"alt_snis,omitempty"`
	Endpoints       []ManifestEndpoint `json:"endpoints,omitempty"`
	DirectUDPHost   string             `json:"udp_host,omitempty"`
	DirectUDPPort   uint16             `json:"udp_port,omitempty"`
	XHTTPPath       string             `json:"xhttp_path,omitempty"`
	Capabilities     []string           `json:"caps,omitempty"`
	AnonPQEpoch         uint64 `json:"anon_pq_epoch,omitempty"`  // R4: active epoch ID for PQ masked-UserID key
	AnonPQEK            []byte `json:"anon_pq_ek,omitempty"`     // R4: 1184B ML-KEM-768 encapsulation key (ephemeral, rotated)
	PrevManifestHash    []byte `json:"prev_hash,omitempty"`      // R5 (Swell ePrint 2026/2924): 32B BLAKE3 hash of previous epoch payload
	NextServerStaticPub []byte `json:"next_spub,omitempty"`      // §7.6: 32B next X25519 static pubkey advertised before server key rotation
	NextKeyGraceUntil   int64  `json:"next_key_grace,omitempty"` // §7.6: Unix timestamp until which both old and next static keys are accepted
	LatestVersion       string `json:"latest_version,omitempty"` // §6.4: signed latest client semver for notice-only update banner
	ReleaseURL          string `json:"release_url,omitempty"`    // §6.4: signed official https:// release URL (notice-only, never auto-installed)
}

// CompareSemver compares two dotted semver strings (e.g. "8.3.0" vs "8.2.8"),
// returning +1 if a > b, -1 if a < b, or 0 if equal.
func CompareSemver(a, b string) int {
	parse := func(s string) [3]int {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		if idx := strings.IndexAny(s, "-+"); idx >= 0 {
			s = s[:idx]
		}
		parts := strings.Split(s, ".")
		var out [3]int
		for i := 0; i < 3 && i < len(parts); i++ {
			if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 {
				out[i] = n
			}
		}
		return out
	}
	pa, pb := parse(a), parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

// WitnessSignature is an independent Ed25519 transparency co-signature over (SignerPub || Payload) (R5).
type WitnessSignature struct {
	WitnessPub []byte `json:"wpk"`         // 32B Ed25519 witness public key
	Signature  []byte `json:"sig"`         // 64B Ed25519 signature over domain-separated (SignerPub || Payload)
	Version    uint8  `json:"v,omitempty"` // 0/1 = v82 domain||SignerPub||Payload; 2 = v83 length-prefixed domain||SignerPub||Payload
}

// ManifestChainLink records a compact signed intermediate hash-chain link connecting
// Epoch-1's PayloadHash (PrevHash) to Epoch's PayloadHash so offline (>6h) clients
// can verify chain continuity across multi-epoch jumps (CR-05).
type ManifestChainLink struct {
	Epoch       uint64 `json:"epoch"`
	PrevHash    []byte `json:"prev_hash"` // 32B ManifestPayloadHash of Epoch-1
	PayloadHash []byte `json:"pay_hash"`  // 32B ManifestPayloadHash of Epoch
	Signature   []byte `json:"sig"`       // 64B Ed25519 signature by SignerPub
}

// SignedServerStatement is the wire container carried inside Conflux CmdManifest (0x0E).
type SignedServerStatement struct {
	SignerPub   []byte              `json:"pk"`                    // 32B Ed25519 public key
	Payload     []byte              `json:"pay"`                   // Canonical JSON bytes of ServerManifest
	Signature   []byte              `json:"sig"`                   // 64B Ed25519 signature over manifestSignDomain || Payload
	WitnessSigs []WitnessSignature  `json:"witnesses,omitempty"`   // R5: optional independent witness co-signatures
	ChainLinks  []ManifestChainLink `json:"chain_links,omitempty"` // CR-05: optional intermediate hash links for Epoch > LastEpoch+1
}

// ManifestPayloadHash computes the canonical 32-byte BLAKE3 commitment to a signed manifest payload
// used as PrevManifestHash for Epoch+1 and for same-epoch equivocation detection (R5).
func ManifestPayloadHash(payload []byte) [32]byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte(manifestChainDomain))
	_, _ = h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func manifestSignMessage(payload []byte) []byte {
	msg := make([]byte, len(manifestSignDomain)+len(payload))
	copy(msg, manifestSignDomain)
	copy(msg[len(manifestSignDomain):], payload)
	return msg
}

func manifestWitnessMessage(signerPub, payload []byte) []byte {
	msg := make([]byte, len(manifestWitnessDomain)+len(signerPub)+len(payload))
	off := copy(msg, manifestWitnessDomain)
	off += copy(msg[off:], signerPub)
	copy(msg[off:], payload)
	return msg
}

func manifestWitnessMessageV2(signerPub, payload []byte) []byte {
	payHash := ManifestPayloadHash(payload)
	msg := make([]byte, len(manifestWitnessDomainV2)+4+len(signerPub)+4+len(payHash)+4+len(payload))
	off := copy(msg, manifestWitnessDomainV2)
	binary.BigEndian.PutUint32(msg[off:off+4], uint32(len(signerPub)))
	off += 4
	off += copy(msg[off:], signerPub)
	binary.BigEndian.PutUint32(msg[off:off+4], uint32(len(payHash)))
	off += 4
	off += copy(msg[off:], payHash[:])
	binary.BigEndian.PutUint32(msg[off:off+4], uint32(len(payload)))
	off += 4
	copy(msg[off:], payload)
	return msg
}

func manifestChainLinkMessage(signerPub []byte, epoch uint64, prevHash, payHash []byte) []byte {
	msg := make([]byte, len(manifestChainLinkDomain)+len(signerPub)+8+len(prevHash)+len(payHash))
	off := copy(msg, manifestChainLinkDomain)
	off += copy(msg[off:], signerPub)
	binary.BigEndian.PutUint64(msg[off:off+8], epoch)
	off += 8
	off += copy(msg[off:], prevHash)
	copy(msg[off:], payHash)
	return msg
}

// SignManifestChainLink produces a compact signed intermediate chain link for Epoch,
// binding (SignerPub, Epoch, PrevHash, PayloadHash) so offline clients can verify
// multi-epoch jumps (Epoch > LastEpoch+1) without downloading full intermediate manifests (CR-05).
func SignManifestChainLink(priv ed25519.PrivateKey, epoch uint64, prevHash, payloadHash [32]byte) (ManifestChainLink, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return ManifestChainLink{}, errors.New("helix_crypto: invalid ed25519 manifest signing key")
	}
	if epoch == 0 {
		return ManifestChainLink{}, errors.New("helix_crypto: chain link epoch must be >= 1")
	}
	pub := priv.Public().(ed25519.PublicKey)
	msg := manifestChainLinkMessage(pub, epoch, prevHash[:], payloadHash[:])
	sig := ed25519.Sign(priv, msg)
	return ManifestChainLink{
		Epoch:       epoch,
		PrevHash:    append([]byte(nil), prevHash[:]...),
		PayloadHash: append([]byte(nil), payloadHash[:]...),
		Signature:   sig,
	}, nil
}

// CoSignManifestWitness creates an independent Ed25519 witness co-signature over a SignedServerStatement (R5).
// CR-05: Verifies the statement's primary Ed25519 signature BEFORE signing so a witness can never
// be tricked into co-signing forged unauthenticated payloads!
func CoSignManifestWitness(witnessPriv ed25519.PrivateKey, stmt *SignedServerStatement) (WitnessSignature, error) {
	if len(witnessPriv) != ed25519.PrivateKeySize {
		return WitnessSignature{}, errors.New("helix_crypto: invalid ed25519 witness signing key")
	}
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Signature) != ed25519.SignatureSize || len(stmt.Payload) == 0 {
		return WitnessSignature{}, errors.New("helix_crypto: malformed statement for witness co-signing")
	}
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), manifestSignMessage(stmt.Payload), stmt.Signature) {
		return WitnessSignature{}, errors.New("helix_crypto: refusing to witness-sign statement with invalid primary signature")
	}
	msg := manifestWitnessMessage(stmt.SignerPub, stmt.Payload)
	sig := ed25519.Sign(witnessPriv, msg)
	pub := witnessPriv.Public().(ed25519.PublicKey)
	return WitnessSignature{
		WitnessPub: append([]byte(nil), pub...),
		Signature:  sig,
	}, nil
}

// CoSignManifestWitnessV2 creates a v2 length-prefixed domain-separated Ed25519 witness
// co-signature over (SignerPub || PayloadHash || Payload) after verifying stmt.Signature (CR-05).
func CoSignManifestWitnessV2(witnessPriv ed25519.PrivateKey, stmt *SignedServerStatement) (WitnessSignature, error) {
	if len(witnessPriv) != ed25519.PrivateKeySize {
		return WitnessSignature{}, errors.New("helix_crypto: invalid ed25519 witness signing key")
	}
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Signature) != ed25519.SignatureSize || len(stmt.Payload) == 0 {
		return WitnessSignature{}, errors.New("helix_crypto: malformed statement for witness co-signing")
	}
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), manifestSignMessage(stmt.Payload), stmt.Signature) {
		return WitnessSignature{}, errors.New("helix_crypto: refusing to witness-sign statement with invalid primary signature")
	}
	msg := manifestWitnessMessageV2(stmt.SignerPub, stmt.Payload)
	sig := ed25519.Sign(witnessPriv, msg)
	pub := witnessPriv.Public().(ed25519.PublicKey)
	return WitnessSignature{
		WitnessPub: append([]byte(nil), pub...),
		Signature:  sig,
		Version:    2,
	}, nil
}

// VerifyManifestWitness verifies an individual WitnessSignature (v1 or v2) over (SignerPub || Payload)
// after confirming the statement's primary Ed25519 signature is valid (CR-05).
func VerifyManifestWitness(stmt *SignedServerStatement, ws WitnessSignature) bool {
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Signature) != ed25519.SignatureSize || len(stmt.Payload) == 0 {
		return false
	}
	if len(ws.WitnessPub) != ed25519.PublicKeySize || len(ws.Signature) != ed25519.SignatureSize {
		return false
	}
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), manifestSignMessage(stmt.Payload), stmt.Signature) {
		return false
	}
	return verifyWitnessSigOnly(stmt.SignerPub, stmt.Payload, ws)
}

func verifyWitnessSigOnly(signerPub, payload []byte, ws WitnessSignature) bool {
	if len(ws.WitnessPub) != ed25519.PublicKeySize || len(ws.Signature) != ed25519.SignatureSize {
		return false
	}
	switch ws.Version {
	case 0, 1:
		return ed25519.Verify(ed25519.PublicKey(ws.WitnessPub), manifestWitnessMessage(signerPub, payload), ws.Signature)
	case 2:
		return ed25519.Verify(ed25519.PublicKey(ws.WitnessPub), manifestWitnessMessageV2(signerPub, payload), ws.Signature)
	default:
		return false
	}
}

// DeriveManifestSigningKey deterministically derives the Exit-VPS's Ed25519 manifest
// signing keypair from its 32-byte server identity seed (zero extra key files on VPS!).
func DeriveManifestSigningKey(serverStaticSeed []byte) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if len(serverStaticSeed) < 32 {
		return nil, nil, errors.New("helix_crypto: server static seed must be >= 32 bytes")
	}
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte(manifestKeySeedDomain))
	_, _ = h.Write(serverStaticSeed[:32])
	seed := h.Sum(nil)
	defer wipe(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}

// SignServerManifest signs a ServerManifest with the Exit-VPS Ed25519 manifest key.
func SignServerManifest(priv ed25519.PrivateKey, m ServerManifest) (*SignedServerStatement, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("helix_crypto: invalid ed25519 manifest signing key")
	}
	if m.Version == 0 {
		m.Version = ManifestVersion
	}
	if m.Epoch == 0 {
		return nil, errors.New("helix_crypto: manifest epoch must be >= 1")
	}
	if len(m.ServerStaticPub) != 32 {
		return nil, errors.New("helix_crypto: manifest must bind 32B ServerStaticPub")
	}
	if len(m.PrevManifestHash) != 0 && len(m.PrevManifestHash) != 32 {
		return nil, ErrManifestChainBroken
	}
	if len(m.NextServerStaticPub) != 0 && len(m.NextServerStaticPub) != 32 {
		return nil, errors.New("helix_crypto: NextServerStaticPub must be 32 bytes")
	}
	if m.ReleaseURL != "" && !strings.HasPrefix(m.ReleaseURL, "https://") {
		return nil, errors.New("helix_crypto: ReleaseURL must use https://")
	}
	if m.AnonPQEpoch != 0 || len(m.AnonPQEK) != 0 {
		if m.AnonPQEpoch == 0 || len(m.AnonPQEK) != mlkem.EncapsulationKeySize768 {
			return nil, ErrAnonPQInvalidEK
		}
		if _, err := mlkem.NewEncapsulationKey768(m.AnonPQEK); err != nil {
			return nil, ErrAnonPQInvalidEK
		}
	}
	now := time.Now().Unix()
	if m.IssuedAt == 0 {
		m.IssuedAt = now
	}
	if m.ExpiresAt <= m.IssuedAt {
		m.ExpiresAt = m.IssuedAt + 7*24*3600 // default 7-day validity
	}
	if m.ExpiresAt-m.IssuedAt > maxManifestTTLSeconds {
		return nil, fmt.Errorf("helix_crypto: manifest TTL %ds exceeds max %ds (30d)", m.ExpiresAt-m.IssuedAt, maxManifestTTLSeconds)
	}
	pay, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(pay) > maxManifestWireBytes {
		return nil, fmt.Errorf("helix_crypto: manifest payload %d exceeds limit %d", len(pay), maxManifestWireBytes)
	}
	sig := ed25519.Sign(priv, manifestSignMessage(pay))
	pub := priv.Public().(ed25519.PublicKey)
	return &SignedServerStatement{
		SignerPub: append([]byte(nil), pub...),
		Payload:   pay,
		Signature: sig,
	}, nil
}

// Marshal encodes SignedServerStatement for transport inside Conflux CmdManifest (0x0E).
func (s *SignedServerStatement) Marshal() ([]byte, error) {
	if s == nil {
		return nil, errors.New("helix_crypto: nil signed statement")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSignedStatementWire {
		return nil, errors.New("helix_crypto: signed statement too large")
	}
	return raw, nil
}

// UnmarshalSignedStatement parses a wire-encoded SignedServerStatement.
func UnmarshalSignedStatement(raw []byte) (*SignedServerStatement, error) {
	if len(raw) == 0 || len(raw) > maxSignedStatementWire {
		return nil, errors.New("helix_crypto: invalid signed statement length")
	}
	var st SignedServerStatement
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if len(st.SignerPub) != ed25519.PublicKeySize || len(st.Signature) != ed25519.SignatureSize || len(st.Payload) == 0 {
		return nil, errors.New("helix_crypto: malformed signed statement fields")
	}
	if len(st.WitnessSigs) > maxManifestWitnesses {
		return nil, errors.New("helix_crypto: too many manifest witness signatures")
	}
	for _, ws := range st.WitnessSigs {
		if len(ws.WitnessPub) != ed25519.PublicKeySize || len(ws.Signature) != ed25519.SignatureSize {
			return nil, errors.New("helix_crypto: malformed manifest witness signature")
		}
		if ws.Version != 0 && ws.Version != 1 && ws.Version != 2 {
			return nil, errors.New("helix_crypto: unsupported manifest witness version")
		}
	}
	if len(st.ChainLinks) > maxManifestChainLinks {
		return nil, errors.New("helix_crypto: too many manifest chain links")
	}
	for _, lk := range st.ChainLinks {
		if lk.Epoch == 0 || len(lk.PrevHash) != 32 || len(lk.PayloadHash) != 32 || len(lk.Signature) != ed25519.SignatureSize {
			return nil, errors.New("helix_crypto: malformed manifest chain link")
		}
	}
	return &st, nil
}

// ManifestVerifyOptions configures R5 hash-chain continuity, anti-equivocation, and witness quorum checks.
type ManifestVerifyOptions struct {
	ExpectedSignerPub       ed25519.PublicKey   // Pinned Ed25519 manifest signer pubkey (nil allows TOFU on first E2E session)
	ExpectedServerStaticPub []byte              // Optional 32B X25519 ServerStaticPub binding
	LastEpoch               uint64              // Highest previously accepted manifest epoch (0 on cold start)
	LastPayloadHash         [32]byte            // ManifestPayloadHash of LastEpoch's canonical Payload
	HasLastHash             bool                // True once LastPayloadHash is populated
	RequireHashChain        bool                // Reject unchained Epoch+1 updates once chain mode is active
	WitnessPubs             []ed25519.PublicKey // Optional trusted witness Ed25519 public keys
	MinWitnessQuorum        int                 // Minimum distinct trusted witness co-signatures required (0 disables)
	NowUnix                 int64               // Current Unix timestamp (0 uses time.Now().Unix())
}

// VerifySignedManifestChain verifies Ed25519 signature, ServerStaticPub binding, TTL freshness,
// R4 AnonPQEK validity, R5 same-epoch anti-equivocation, R5 PrevManifestHash chain continuity,
// and optional R5 independent witness quorum (Swell, IACR ePrint 2026/2924).
func VerifySignedManifestChain(
	stmt *SignedServerStatement,
	opts ManifestVerifyOptions,
) (ServerManifest, [32]byte, error) {
	var zeroHash [32]byte
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Signature) != ed25519.SignatureSize || len(stmt.Payload) == 0 {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: malformed signed server statement")
	}
	if len(stmt.WitnessSigs) > maxManifestWitnesses {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: too many manifest witness signatures")
	}
	if len(stmt.ChainLinks) > maxManifestChainLinks {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: too many manifest chain links")
	}
	// CR-05: Fail closed on malformed pinning key lengths (never silently skip pinning!).
	if len(opts.ExpectedSignerPub) > 0 {
		if len(opts.ExpectedSignerPub) != ed25519.PublicKeySize {
			return ServerManifest{}, zeroHash, fmt.Errorf("helix_crypto: invalid ExpectedSignerPub length %d (want %d)", len(opts.ExpectedSignerPub), ed25519.PublicKeySize)
		}
		if subtle.ConstantTimeCompare(stmt.SignerPub, opts.ExpectedSignerPub) != 1 {
			return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest signer pubkey mismatch (possible MITM)")
		}
	}
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), manifestSignMessage(stmt.Payload), stmt.Signature) {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: invalid Ed25519 manifest signature")
	}

	var m ServerManifest
	if err := json.Unmarshal(stmt.Payload, &m); err != nil {
		return ServerManifest{}, zeroHash, fmt.Errorf("helix_crypto: decode manifest payload: %w", err)
	}
	if m.Version != ManifestVersion {
		return ServerManifest{}, zeroHash, fmt.Errorf("helix_crypto: unsupported manifest version %d", m.Version)
	}
	if m.Epoch == 0 {
		return ServerManifest{}, zeroHash, fmt.Errorf("%w: epoch 0 invalid", ErrManifestRollback)
	}
	if len(m.ServerStaticPub) != 32 {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest ServerStaticPub must be 32 bytes")
	}
	if len(opts.ExpectedServerStaticPub) > 0 {
		if len(opts.ExpectedServerStaticPub) != 32 {
			return ServerManifest{}, zeroHash, fmt.Errorf("helix_crypto: invalid ExpectedServerStaticPub length %d (want 32)", len(opts.ExpectedServerStaticPub))
		}
		if subtle.ConstantTimeCompare(m.ServerStaticPub, opts.ExpectedServerStaticPub) != 1 {
			return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest ServerStaticPub mismatch")
		}
	}
	if len(m.PrevManifestHash) != 0 && len(m.PrevManifestHash) != 32 {
		return ServerManifest{}, zeroHash, ErrManifestChainBroken
	}
	if len(m.NextServerStaticPub) != 0 && len(m.NextServerStaticPub) != 32 {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest NextServerStaticPub must be 32 bytes")
	}
	if m.ReleaseURL != "" && !strings.HasPrefix(m.ReleaseURL, "https://") {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest ReleaseURL must use https://")
	}

	nowUnix := opts.NowUnix
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	// CR-05: Strictly require IssuedAt > 0, ExpiresAt > 0, ExpiresAt > IssuedAt, bounded TTL <= 30d,
	// not expired (nowUnix <= ExpiresAt), and IssuedAt <= nowUnix + skew (overflow-safe).
	if m.IssuedAt <= 0 || m.ExpiresAt <= 0 || m.ExpiresAt <= m.IssuedAt {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest missing or invalid IssuedAt/ExpiresAt")
	}
	if m.ExpiresAt-m.IssuedAt > maxManifestTTLSeconds {
		return ServerManifest{}, zeroHash, fmt.Errorf("helix_crypto: manifest TTL %ds exceeds max %ds (30d)", m.ExpiresAt-m.IssuedAt, maxManifestTTLSeconds)
	}
	if nowUnix > m.ExpiresAt {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: signed server manifest expired")
	}
	if nowUnix > 0 && m.IssuedAt-nowUnix > maxManifestClockSkew {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest IssuedAt too far in future")
	}
	if m.AnonPQEpoch != 0 || len(m.AnonPQEK) != 0 {
		if m.AnonPQEpoch == 0 || len(m.AnonPQEK) != mlkem.EncapsulationKeySize768 {
			return ServerManifest{}, zeroHash, ErrAnonPQInvalidEK
		}
		if _, err := mlkem.NewEncapsulationKey768(m.AnonPQEK); err != nil {
			return ServerManifest{}, zeroHash, ErrAnonPQInvalidEK
		}
	}

	payHash := ManifestPayloadHash(stmt.Payload)

	// R5 Witness Quorum Verification (deduplicated by witness pubkey; computed before epoch-jump check
	// so multi-epoch jumps can require either verified ChainLinks OR a verified witness quorum).
	validWitnessCount := 0
	if len(opts.WitnessPubs) > 0 && len(stmt.WitnessSigs) > 0 {
		allowed := make(map[[32]byte]struct{}, len(opts.WitnessPubs))
		for _, wp := range opts.WitnessPubs {
			if len(wp) == ed25519.PublicKeySize {
				var k [32]byte
				copy(k[:], wp)
				allowed[k] = struct{}{}
			}
		}
		seen := make(map[[32]byte]struct{}, len(stmt.WitnessSigs))
		for _, ws := range stmt.WitnessSigs {
			if len(ws.WitnessPub) != ed25519.PublicKeySize || len(ws.Signature) != ed25519.SignatureSize {
				continue
			}
			var wk [32]byte
			copy(wk[:], ws.WitnessPub)
			if _, trusted := allowed[wk]; !trusted {
				continue
			}
			if _, dup := seen[wk]; dup {
				continue
			}
			if verifyWitnessSigOnly(stmt.SignerPub, stmt.Payload, ws) {
				seen[wk] = struct{}{}
				validWitnessCount++
			}
		}
	}
	if opts.MinWitnessQuorum > 0 && validWitnessCount < opts.MinWitnessQuorum {
		return ServerManifest{}, payHash, fmt.Errorf("%w (got %d, need %d)", ErrManifestWitnessQuorum, validWitnessCount, opts.MinWitnessQuorum)
	}

	// R5 Anti-Equivocation, Anti-Rollback, & CR-05 Gap-Safe Hash-Chain Continuity:
	if opts.LastEpoch > 0 {
		if m.Epoch == opts.LastEpoch {
			if opts.HasLastHash && subtle.ConstantTimeCompare(payHash[:], opts.LastPayloadHash[:]) != 1 {
				return ServerManifest{}, payHash, fmt.Errorf("%w (epoch %d)", ErrManifestEquivocation, m.Epoch)
			}
			return m, payHash, fmt.Errorf("%w (duplicate epoch %d)", ErrManifestRollback, m.Epoch)
		}
		if m.Epoch < opts.LastEpoch {
			return ServerManifest{}, payHash, fmt.Errorf("%w (epoch %d < %d)", ErrManifestRollback, m.Epoch, opts.LastEpoch)
		}
		// R5 Hash-Chain Continuity:
		if opts.HasLastHash {
			if m.Epoch == opts.LastEpoch+1 {
				if opts.RequireHashChain || len(m.PrevManifestHash) > 0 {
					if len(m.PrevManifestHash) != 32 || subtle.ConstantTimeCompare(m.PrevManifestHash, opts.LastPayloadHash[:]) != 1 {
						return ServerManifest{}, payHash, fmt.Errorf("%w (epoch %d prev_hash mismatch)", ErrManifestChainBroken, m.Epoch)
					}
				}
			} else if opts.RequireHashChain {
				// CR-05: Epoch jump > LastEpoch+1 under strict chain mode MUST NOT accept arbitrary
				// unlinked 32-byte PrevManifestHash! Require either:
				//   (a) contiguous signed intermediate ChainLinks bridging LastPayloadHash -> m.PrevManifestHash, OR
				//   (b) a verified trusted witness quorum (opts.MinWitnessQuorum >= 1 satisfied) with non-zero PrevManifestHash.
				if len(m.PrevManifestHash) != 32 || isAllZeroConstantTime(m.PrevManifestHash) {
					return ServerManifest{}, payHash, fmt.Errorf("%w (epoch %d missing valid prev_hash under strict chain mode)", ErrManifestChainBroken, m.Epoch)
				}
				chainBridged := verifyManifestChainLinks(stmt.SignerPub, opts.LastEpoch, opts.LastPayloadHash[:], m.Epoch, m.PrevManifestHash, stmt.ChainLinks)
				if !chainBridged {
					if !(opts.MinWitnessQuorum >= 1 && validWitnessCount >= opts.MinWitnessQuorum) {
						return ServerManifest{}, payHash, fmt.Errorf("%w (epoch jump %d->%d lacks intermediate ChainLinks or trusted witness quorum)", ErrManifestChainBroken, opts.LastEpoch, m.Epoch)
					}
				}
			}
		}
	}

	return m, payHash, nil
}

func verifyManifestChainLinks(
	signerPub []byte,
	lastEpoch uint64,
	lastHash []byte,
	targetEpoch uint64,
	targetPrevHash []byte,
	links []ManifestChainLink,
) bool {
	if targetEpoch <= lastEpoch+1 || len(links) == 0 {
		return false
	}
	wantLinks := targetEpoch - lastEpoch - 1
	if uint64(len(links)) != wantLinks {
		return false
	}
	curEp := lastEpoch
	curHash := lastHash
	for _, lk := range links {
		if lk.Epoch != curEp+1 {
			return false
		}
		if len(lk.PrevHash) != 32 || len(lk.PayloadHash) != 32 || len(lk.Signature) != ed25519.SignatureSize {
			return false
		}
		if subtle.ConstantTimeCompare(lk.PrevHash, curHash) != 1 {
			return false
		}
		msg := manifestChainLinkMessage(signerPub, lk.Epoch, lk.PrevHash, lk.PayloadHash)
		if !ed25519.Verify(ed25519.PublicKey(signerPub), msg, lk.Signature) {
			return false
		}
		curEp = lk.Epoch
		curHash = lk.PayloadHash
	}
	return curEp == targetEpoch-1 && subtle.ConstantTimeCompare(targetPrevHash, curHash) == 1
}

// VerifySignedManifest verifies a SignedServerStatement (backward-compatible wrapper around VerifySignedManifestChain).
func VerifySignedManifest(
	stmt *SignedServerStatement,
	expectedSignerPub ed25519.PublicKey,
	expectedServerStaticPub []byte,
	minEpoch uint64,
	nowUnix int64,
) (ServerManifest, error) {
	m, _, err := VerifySignedManifestChain(stmt, ManifestVerifyOptions{
		ExpectedSignerPub:       expectedSignerPub,
		ExpectedServerStaticPub: expectedServerStaticPub,
		LastEpoch:               minEpoch,
		NowUnix:                 nowUnix,
	})
	return m, err
}
