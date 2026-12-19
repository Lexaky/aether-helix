// Package lox implements Approach N22: a Lox-style Anonymous Credential Bridge
// Distributor (Tulloch & Goldberg, PoPETs 2023) for Aether-Helix v6.0.
//
// It provides:
//   - Trust levels L0..L4 with clean-epoch survival promotion
//   - HMAC-SHA256 + Ed25519-signed blinded bucket credentials (ephemeral holder key
//     commitments with single-use transition nullifiers)
//   - Offline invite tokens with a hidden inviter graph via salted one-way
//     commitments so even the distributor cannot link invitees to inviters
//   - Authenticated encrypted bridge tables per bucket
//   - Troll-Patrol block reports and Sybil bridge-burn containment/revocation
package lox

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

// TrustLevel represents a user/bucket trust tier in the Lox reputation lattice.
type TrustLevel uint8

const (
	Level0 TrustLevel = 0 // Untrusted open-invitation entry (1-bridge bucket, 0 invites)
	Level1 TrustLevel = 1 // Proven 1-epoch or invited user (3-bridge trusted bucket, 0 invites)
	Level2 TrustLevel = 2 // Trusted inviter (3-bridge bucket, 2 invites)
	Level3 TrustLevel = 3 // Established inviter (3-bridge bucket, 4 invites)
	Level4 TrustLevel = 4 // Trusted steward (3-bridge bucket, 6 invites, priority migration)
)

// String returns the canonical label (L0..L4).
func (l TrustLevel) String() string {
	if l <= Level4 {
		return fmt.Sprintf("L%d", l)
	}
	return fmt.Sprintf("L?(%d)", l)
}

// BridgeStatus describes the current reachability state of a bridge.
type BridgeStatus uint8

const (
	BridgeActive BridgeStatus = iota
	BridgeBlocked
	BridgeRetired
)

// BucketStatus describes the reputation and operational state of a bridge bucket.
type BucketStatus uint8

const (
	BucketActive   BucketStatus = iota // Healthy, eligible for promotion and bridge access
	BucketDegraded                     // Experienced a burn incident; promotion & invites frozen
	BucketRevoked                      // Burned/revoked due to Sybil activity; blocked from new bridges
)

// String returns a human-readable bucket status name.
func (s BucketStatus) String() string {
	switch s {
	case BucketActive:
		return "active"
	case BucketDegraded:
		return "degraded"
	case BucketRevoked:
		return "revoked"
	default:
		return "unknown"
	}
}

// Bridge represents a single Aether-Helix obfuscated bridge endpoint.
type Bridge struct {
	ID           string       `json:"id"`
	Address      string       `json:"address"`
	Port         uint16       `json:"port"`
	Transport    string       `json:"transport"`
	PubKeyHash   [32]byte     `json:"pub_key_hash"`
	Status       BridgeStatus `json:"status"`
	AssignedTo   [16]byte     `json:"assigned_to"`
	BlockedEpoch uint64       `json:"blocked_epoch"`
}

// Bucket holds a group of bridges shared by users at a given trust tier.
// Open L0 buckets hold 1 bridge; trusted L1..L4 buckets hold 3 bridges.
type Bucket struct {
	ID                 [16]byte
	Level              TrustLevel
	Status             BucketStatus
	CreatedEpoch       uint64
	CleanEpochs        uint64
	LastIncidentEpoch  uint64
	TotalBurnedBridges uint32
	ReputationScore    int
	MaxInvitesPerEpoch uint32
	RedeemedInvites    map[uint64]uint32 // epoch -> count redeemed
	BridgeIDs          []string
	BucketKey          [32]byte // Symmetric encryption key for this bucket's bridge table entry
}

// Credential is a distributor-signed blinded bucket credential.
// CredCommitment binds a client-chosen ephemeral Ed25519 public key and random salt:
//
//	CredCommitment = SHA256("lox:cred-commit:v1" || HolderPubKey || CredSalt)
//
// The distributor never learns HolderPubKey until the credential is spent in a
// one-time state transition, and never learns the holder's private key.
type Credential struct {
	CredCommitment   [32]byte
	BucketID         [16]byte
	Level            TrustLevel
	IssuedEpoch      uint64
	BucketEpoch      uint64
	InvitesRemaining uint32
	BucketMAC        [32]byte // HMAC-SHA256 bound to distributor master key
	Signature        []byte   // 64-byte Ed25519 signature by distributor
}

// BucketInviteAuth is the per-bucket, per-epoch authorization issued to L2+ members.
// Because every L2+ member in the same bucket and epoch receives the exact same
// BucketInviteAuth, using it to mint an InviteToken leaks zero per-inviter identity.
type BucketInviteAuth struct {
	BucketID        [16]byte
	Epoch           uint64
	ExpiryEpoch     uint64
	BucketInviteKey [32]byte // HMAC(masterKey, "lox:bucket-inv-key:v1" || BucketID || Epoch)
	AuthSignature   []byte   // Ed25519 signature over (BucketID, Epoch, ExpiryEpoch, SHA256(BucketInviteKey))
}

// InviteToken is an offline invitation passed out-of-band from an L2+ inviter to an invitee.
// InviterCommit is a salted one-way commitment to the inviter's private secret:
//
//	InviterCommit = SHA256("lox:inviter-commit:v1" || InviteSalt || InviterPrivateSeed)
//
// Because InviteSalt is fresh per invite and InviterPrivateSeed is never disclosed to
// the distributor, even the distributor cannot link redeemed invitees back to inviters
// or correlate two invites issued by the same inviter.
type InviteToken struct {
	BucketID      [16]byte
	IssuedEpoch   uint64
	ExpiryEpoch   uint64
	InviteSalt    [32]byte
	InviterCommit [32]byte
	AuthMAC       [32]byte // HMAC-SHA256(BucketInviteKey, "lox:invite-mac:v1" || ...)
	BucketAuthSig []byte   // Copies BucketInviteAuth.AuthSignature (identical for all bucket members)
}

// CredentialOpening proves ownership of a blinded Credential during promotion,
// migration, or invite-credit debit.
type CredentialOpening struct {
	HolderPubKey ed25519.PublicKey
	CredSalt     [32]byte
	Signature    []byte // Ed25519 signature by HolderPrivKey over transition message
}

// EncryptedBridgeEntry is an authenticated encrypted record in the published bridge table.
type EncryptedBridgeEntry struct {
	BucketID   [16]byte
	Epoch      uint64
	Nonce      [16]byte
	Ciphertext []byte
	MAC        [32]byte // HMAC-SHA256(BucketKey, BucketID || Epoch || Nonce || Ciphertext)
}

// BlockReport is submitted by Troll-Patrol when an active bridge is detected as blocked.
type BlockReport struct {
	BridgeID     string
	VantagePoint string
	DetectedAt   uint64 // Epoch
	EvidenceHash [32]byte
	ReporterSig  []byte // Optional Ed25519 signature by Troll-Patrol key
}

// Config configures the Lox bridge distributor.
type Config struct {
	// PromotionEpochs specifies how many consecutive clean epochs are required
	// to promote from level i to level i+1 (indices 0..3 for L0->L1..L3->L4).
	PromotionEpochs [4]uint64

	// InviteQuotas specifies invite credits granted upon reaching level i (L0..L4).
	InviteQuotas [5]uint32

	// InviteValidityEpochs is how many epochs an issued invite remains redeemable.
	InviteValidityEpochs uint64

	// OpenBucketSize is the number of bridges per L0 open-entry bucket (default 1).
	OpenBucketSize int

	// TrustedBucketSize is the number of bridges per L1..L4 trusted bucket (default 3).
	TrustedBucketSize int

	// TrustedBurnRevokeThreshold is how many burned bridges cause an L2+ bucket
	// to transition from Degraded to permanently Revoked (default 1 for strict
	// Sybil containment, or 2 to tolerate 1 collateral burn at L2+).
	TrustedBurnRevokeThreshold uint32

	// TrollPatrolPubKey optionally enforces Ed25519 signature verification on BlockReports.
	TrollPatrolPubKey ed25519.PublicKey
}

// DefaultConfig returns production defaults following Tulloch & Goldberg (PoPETs'23).
func DefaultConfig() Config {
	return Config{
		PromotionEpochs:            [4]uint64{1, 1, 2, 2},
		InviteQuotas:               [5]uint32{0, 0, 2, 4, 6},
		InviteValidityEpochs:       3,
		OpenBucketSize:             1,
		TrustedBucketSize:          3,
		TrustedBurnRevokeThreshold: 1,
	}
}

var (
	ErrInvalidCredential    = errors.New("lox: invalid credential signature or MAC")
	ErrInvalidOpening       = errors.New("lox: invalid blinded credential opening or holder signature")
	ErrNullifierSpent       = errors.New("lox: credential transition nullifier already spent")
	ErrNotEligibleToPromote = errors.New("lox: insufficient clean epochs for trust promotion")
	ErrMaxTrustLevel        = errors.New("lox: credential already at maximum trust level L4")
	ErrBucketNotFound       = errors.New("lox: bucket not found")
	ErrBucketBurned         = errors.New("lox: bucket is degraded or revoked due to bridge burn")
	ErrNoBridgesAvailable   = errors.New("lox: insufficient spare bridges in distributor pool")
	ErrBridgeNotFound       = errors.New("lox: bridge not found")
	ErrInvalidInvite        = errors.New("lox: invalid invite token MAC or signature")
	ErrInviteExpired        = errors.New("lox: invite token expired")
	ErrInviteAlreadySpent   = errors.New("lox: invite token already redeemed")
	ErrInviteQuotaExceeded  = errors.New("lox: invite quota exhausted")
	ErrInviterBucketRevoked = errors.New("lox: inviter bucket is degraded, revoked, or below L2")
	ErrInvalidBlockReport   = errors.New("lox: invalid Troll-Patrol block report signature")
	ErrDecryptFailed        = errors.New("lox: encrypted bridge table authentication failed")
)
