package helix_crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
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
	maxManifestWireBytes        = 12 * 1024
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
	Capabilities    []string           `json:"caps,omitempty"`
	AnonPQEpoch     uint64             `json:"anon_pq_epoch,omitempty"` // R4: active epoch ID for PQ masked-UserID key
	AnonPQEK        []byte             `json:"anon_pq_ek,omitempty"`    // R4: 1184B ML-KEM-768 encapsulation key (ephemeral, rotated)
}

// SignedServerStatement is the wire container carried inside Conflux CmdManifest (0x0E).
type SignedServerStatement struct {
	SignerPub []byte `json:"pk"`  // 32B Ed25519 public key
	Payload   []byte `json:"pay"` // Canonical JSON bytes of ServerManifest
	Signature []byte `json:"sig"` // 64B Ed25519 signature over manifestSignDomain || Payload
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
	if len(raw) > maxManifestWireBytes+512 {
		return nil, errors.New("helix_crypto: signed statement too large")
	}
	return raw, nil
}

// UnmarshalSignedStatement parses a wire-encoded SignedServerStatement.
func UnmarshalSignedStatement(raw []byte) (*SignedServerStatement, error) {
	if len(raw) == 0 || len(raw) > maxManifestWireBytes+512 {
		return nil, errors.New("helix_crypto: invalid signed statement length")
	}
	var st SignedServerStatement
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if len(st.SignerPub) != ed25519.PublicKeySize || len(st.Signature) != ed25519.SignatureSize || len(st.Payload) == 0 {
		return nil, errors.New("helix_crypto: malformed signed statement fields")
	}
	return &st, nil
}

// VerifySignedManifest verifies:
//  1. Ed25519 signature validity under `expectedSignerPub` (or stmt.SignerPub if pinned TOFU after E2E HLX9).
//  2. Exact 32-byte binding to `expectedServerStaticPub` (if provided).
//  3. Strict monotonic anti-rollback: `manifest.Epoch > minEpoch`.
//  4. Freshness: `now <= manifest.ExpiresAt` (with small 60s skew guard on IssuedAt).
func VerifySignedManifest(
	stmt *SignedServerStatement,
	expectedSignerPub ed25519.PublicKey,
	expectedServerStaticPub []byte,
	minEpoch uint64,
	nowUnix int64,
) (ServerManifest, error) {
	if stmt == nil || len(stmt.SignerPub) != ed25519.PublicKeySize || len(stmt.Signature) != ed25519.SignatureSize {
		return ServerManifest{}, errors.New("helix_crypto: malformed signed server statement")
	}
	if len(expectedSignerPub) == ed25519.PublicKeySize {
		if subtle.ConstantTimeCompare(stmt.SignerPub, expectedSignerPub) != 1 {
			return ServerManifest{}, errors.New("helix_crypto: manifest signer pubkey mismatch (possible MITM)")
		}
	}
	msg := make([]byte, len(manifestSignDomain)+len(stmt.Payload))
	copy(msg, manifestSignDomain)
	copy(msg[len(manifestSignDomain):], stmt.Payload)
	if !ed25519.Verify(ed25519.PublicKey(stmt.SignerPub), msg, stmt.Signature) {
		return ServerManifest{}, errors.New("helix_crypto: invalid Ed25519 manifest signature")
	}

	var m ServerManifest
	if err := json.Unmarshal(stmt.Payload, &m); err != nil {
		return ServerManifest{}, fmt.Errorf("helix_crypto: decode manifest payload: %w", err)
	}
	if m.Version != ManifestVersion {
		return ServerManifest{}, fmt.Errorf("helix_crypto: unsupported manifest version %d", m.Version)
	}
	if m.Epoch <= minEpoch {
		return ServerManifest{}, fmt.Errorf("helix_crypto: manifest rollback rejected (epoch %d <= %d)", m.Epoch, minEpoch)
	}
	if len(expectedServerStaticPub) == 32 && !bytes.Equal(m.ServerStaticPub, expectedServerStaticPub) {
		return ServerManifest{}, errors.New("helix_crypto: manifest ServerStaticPub mismatch")
	}
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	if nowUnix > m.ExpiresAt {
		return ServerManifest{}, errors.New("helix_crypto: signed server manifest expired")
	}
	if m.IssuedAt > nowUnix+300 {
		return ServerManifest{}, errors.New("helix_crypto: manifest IssuedAt too far in future")
	}
	if m.AnonPQEpoch != 0 || len(m.AnonPQEK) != 0 {
		if m.AnonPQEpoch == 0 || len(m.AnonPQEK) != mlkem.EncapsulationKeySize768 {
			return ServerManifest{}, ErrAnonPQInvalidEK
		}
		if _, err := mlkem.NewEncapsulationKey768(m.AnonPQEK); err != nil {
			return ServerManifest{}, ErrAnonPQInvalidEK
		}
	}
	return m, nil
}
