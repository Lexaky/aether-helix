package helix_crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/subtle"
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
	ManifestVersion       uint8 = 1
	manifestSignDomain          = "helix-signed-statement-v81:"
	manifestKeySeedDomain       = "helix-manifest-ed25519-v81:"
	manifestChainDomain         = "helix-manifest-chain-v82:"
	manifestWitnessDomain       = "helix-manifest-witness-v82:"
	maxManifestWireBytes        = 12 * 1024
	maxManifestWitnesses        = 16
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
	Name          string   `json:"name,omitempty"`
	Tier          string   `json:"tier,omitempty"` // "direct" | "cdn" | "bridge"
	Host          string   `json:"host"`
	TCPPort       int      `json:"tcp_port,omitempty"`
	UDPPort       int      `json:"udp_port,omitempty"`
	Carrier       string   `json:"carrier,omitempty"`
	SNI           string   `json:"sni,omitempty"`
	AltSNIs       []string `json:"alt_snis,omitempty"`
	XHTTPPath     string   `json:"xhttp_path,omitempty"`
	XHTTPDialIP   string   `json:"xhttp_dial_ip,omitempty"`
	ExitStaticPub string   `json:"exit_static_pub,omitempty"`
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
	WitnessPub []byte `json:"wpk"` // 32B Ed25519 witness public key
	Signature  []byte `json:"sig"` // 64B Ed25519 signature over manifestWitnessDomain || SignerPub || Payload
}

// SignedServerStatement is the wire container carried inside Conflux CmdManifest (0x0E).
type SignedServerStatement struct {
	SignerPub   []byte             `json:"pk"`                  // 32B Ed25519 public key
	Payload     []byte             `json:"pay"`                 // Canonical JSON bytes of ServerManifest
	Signature   []byte             `json:"sig"`                 // 64B Ed25519 signature over manifestSignDomain || Payload
	WitnessSigs []WitnessSignature `json:"witnesses,omitempty"` // R5: optional independent witness co-signatures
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

func manifestWitnessMessage(signerPub, payload []byte) []byte {
	msg := make([]byte, len(manifestWitnessDomain)+len(signerPub)+len(payload))
	off := copy(msg, manifestWitnessDomain)
	off += copy(msg[off:], signerPub)
	copy(msg[off:], payload)
	return msg
}

// CoSignManifestWitness creates an independent Ed25519 witness co-signature over a SignedServerStatement (R5).
func CoSignManifestWitness(witnessPriv ed25519.PrivateKey, stmt *SignedServerStatement) (WitnessSignature, error) {
	if len(witnessPriv) != ed25519.PrivateKeySize {
		return WitnessSignature{}, errors.New("helix_crypto: invalid ed25519 witness signing key")
	}
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Payload) == 0 {
		return WitnessSignature{}, errors.New("helix_crypto: malformed statement for witness co-signing")
	}
	msg := manifestWitnessMessage(stmt.SignerPub, stmt.Payload)
	sig := ed25519.Sign(witnessPriv, msg)
	pub := witnessPriv.Public().(ed25519.PublicKey)
	return WitnessSignature{
		WitnessPub: append([]byte(nil), pub...),
		Signature:  sig,
	}, nil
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
	pay, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(pay) > maxManifestWireBytes {
		return nil, fmt.Errorf("helix_crypto: manifest payload %d exceeds limit %d", len(pay), maxManifestWireBytes)
	}
	msg := make([]byte, len(manifestSignDomain)+len(pay))
	copy(msg, manifestSignDomain)
	copy(msg[len(manifestSignDomain):], pay)
	sig := ed25519.Sign(priv, msg)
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
	if len(raw) > maxManifestWireBytes+2560 {
		return nil, errors.New("helix_crypto: signed statement too large")
	}
	return raw, nil
}

// UnmarshalSignedStatement parses a wire-encoded SignedServerStatement.
func UnmarshalSignedStatement(raw []byte) (*SignedServerStatement, error) {
	if len(raw) == 0 || len(raw) > maxManifestWireBytes+2560 {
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
	if len(opts.ExpectedSignerPub) == ed25519.PublicKeySize {
		if subtle.ConstantTimeCompare(stmt.SignerPub, opts.ExpectedSignerPub) != 1 {
			return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest signer pubkey mismatch (possible MITM)")
		}
	}
	msg := make([]byte, len(manifestSignDomain)+len(stmt.Payload))
	copy(msg, manifestSignDomain)
	copy(msg[len(manifestSignDomain):], stmt.Payload)
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), msg, stmt.Signature) {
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
	if len(opts.ExpectedServerStaticPub) == 32 && !bytes.Equal(m.ServerStaticPub, opts.ExpectedServerStaticPub) {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: manifest ServerStaticPub mismatch")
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
	if nowUnix > m.ExpiresAt {
		return ServerManifest{}, zeroHash, errors.New("helix_crypto: signed server manifest expired")
	}
	if m.IssuedAt > nowUnix+300 {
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

	// R5 Anti-Equivocation & Anti-Rollback:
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
			} else if opts.RequireHashChain && len(m.PrevManifestHash) != 32 {
				return ServerManifest{}, payHash, fmt.Errorf("%w (epoch %d missing prev_hash under strict chain mode)", ErrManifestChainBroken, m.Epoch)
			}
		}
	}

	// R5 Optional Witness Quorum Verification (deduplicated by witness pubkey):
	if opts.MinWitnessQuorum > 0 {
		allowed := make(map[[32]byte]struct{}, len(opts.WitnessPubs))
		for _, wp := range opts.WitnessPubs {
			if len(wp) == ed25519.PublicKeySize {
				var k [32]byte
				copy(k[:], wp)
				allowed[k] = struct{}{}
			}
		}
		seen := make(map[[32]byte]struct{}, len(stmt.WitnessSigs))
		wMsg := manifestWitnessMessage(stmt.SignerPub, stmt.Payload)
		validCount := 0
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
			if ed25519.Verify(ed25519.PublicKey(ws.WitnessPub), wMsg, ws.Signature) {
				seen[wk] = struct{}{}
				validCount++
			}
		}
		if validCount < opts.MinWitnessQuorum {
			return ServerManifest{}, payHash, fmt.Errorf("%w (got %d, need %d)", ErrManifestWitnessQuorum, validCount, opts.MinWitnessQuorum)
		}
	}

	return m, payHash, nil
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
