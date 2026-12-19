package lox

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sync"
)

// DistributorAuditState exposes the complete internal linkable state held by
// the distributor for privacy/unlinkability auditing.
type DistributorAuditState struct {
	Epoch                 uint64
	TotalBuckets          int
	ActiveBuckets         int
	RevokedBuckets        int
	SpentNullifierCount   int
	SpentInviteCount      int
	SpentInviteNullifiers [][32]byte
	IssuedCommitments     [][32]byte
}

// Distributor implements the Lox Bridge Authority (BA).
type Distributor struct {
	mu sync.RWMutex

	cfg       Config
	pubKey    ed25519.PublicKey
	privKey   ed25519.PrivateKey
	masterKey [32]byte

	currentEpoch uint64

	bridges               map[string]*Bridge
	spareBridgeIDs        []string
	buckets               map[[16]byte]*Bucket
	spentNullifiers       map[[32]byte]struct{}
	spentInviteNullifiers map[[32]byte]struct{}
	issuedCommitments     [][32]byte
}

// NewDistributor creates a new Lox Bridge Authority with fresh Ed25519 and HMAC master keys.
func NewDistributor(cfg Config) (*Distributor, error) {
	if cfg.OpenBucketSize <= 0 {
		cfg.OpenBucketSize = 1
	}
	if cfg.TrustedBucketSize <= 0 {
		cfg.TrustedBucketSize = 3
	}
	if cfg.InviteValidityEpochs == 0 {
		cfg.InviteValidityEpochs = 3
	}
	if cfg.TrustedBurnRevokeThreshold == 0 {
		cfg.TrustedBurnRevokeThreshold = 1
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("lox: generate distributor key: %w", err)
	}
	var master [32]byte
	if err := randomBytes(master[:]); err != nil {
		return nil, fmt.Errorf("lox: generate master key: %w", err)
	}

	return &Distributor{
		cfg:                   cfg,
		pubKey:                pub,
		privKey:               priv,
		masterKey:             master,
		currentEpoch:          1, // 1-indexed so LastIncidentEpoch==0 means no incidents
		bridges:               make(map[string]*Bridge),
		buckets:               make(map[[16]byte]*Bucket),
		spentNullifiers:       make(map[[32]byte]struct{}),
		spentInviteNullifiers: make(map[[32]byte]struct{}),
	}, nil
}

// PublicKey returns the distributor's Ed25519 verification public key.
func (d *Distributor) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), d.pubKey...)
}

// CurrentEpoch returns the active distributor epoch.
func (d *Distributor) CurrentEpoch() uint64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.currentEpoch
}

// AddBridge registers an unassigned spare bridge into the distributor's pool.
func (d *Distributor) AddBridge(b Bridge) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if b.ID == "" {
		return fmt.Errorf("lox: bridge ID required")
	}
	if _, exists := d.bridges[b.ID]; exists {
		return fmt.Errorf("lox: duplicate bridge ID %q", b.ID)
	}
	cp := b
	cp.Status = BridgeActive
	cp.AssignedTo = [16]byte{}
	d.bridges[cp.ID] = &cp
	d.spareBridgeIDs = append(d.spareBridgeIDs, cp.ID)
	return nil
}

// AdvanceEpoch closes the current epoch, awards clean-epoch survival credit to
// unburned active buckets, and increments the epoch counter.
func (d *Distributor) AdvanceEpoch() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, b := range d.buckets {
		if b.Status == BucketActive && b.LastIncidentEpoch < d.currentEpoch {
			b.CleanEpochs++
			if b.ReputationScore < 100 {
				b.ReputationScore += 10
				if b.ReputationScore > 100 {
					b.ReputationScore = 100
				}
			}
		}
	}
	d.currentEpoch++
	return d.currentEpoch
}

// allocateBucketLocked creates a new bucket of the requested size and trust level.
func (d *Distributor) allocateBucketLocked(level TrustLevel, size int) (*Bucket, error) {
	if len(d.spareBridgeIDs) < size {
		return nil, ErrNoBridgesAvailable
	}
	var bucketID [16]byte
	if err := randomBytes(bucketID[:]); err != nil {
		return nil, err
	}
	var bucketKey [32]byte
	if err := randomBytes(bucketKey[:]); err != nil {
		return nil, err
	}

	selected := make([]string, 0, size)
	remaining := d.spareBridgeIDs[:0]
	for _, id := range d.spareBridgeIDs {
		br := d.bridges[id]
		if len(selected) < size && br != nil && br.Status == BridgeActive {
			br.AssignedTo = bucketID
			selected = append(selected, id)
		} else {
			remaining = append(remaining, id)
		}
	}
	d.spareBridgeIDs = remaining
	if len(selected) < size {
		// Roll back partial assignment
		for _, id := range selected {
			d.bridges[id].AssignedTo = [16]byte{}
			d.spareBridgeIDs = append(d.spareBridgeIDs, id)
		}
		return nil, ErrNoBridgesAvailable
	}

	maxInv := d.cfg.InviteQuotas[level]
	if maxInv < 4 && level >= Level2 {
		maxInv = 4
	}
	b := &Bucket{
		ID:                 bucketID,
		Level:              level,
		Status:             BucketActive,
		CreatedEpoch:       d.currentEpoch,
		CleanEpochs:        0,
		ReputationScore:    100,
		MaxInvitesPerEpoch: maxInv,
		RedeemedInvites:    make(map[uint64]uint32),
		BridgeIDs:          selected,
		BucketKey:          bucketKey,
	}
	d.buckets[bucketID] = b
	return b, nil
}

// signCredentialLocked builds an HMAC+Ed25519 signed blinded Credential.
func (d *Distributor) signCredentialLocked(credCommit [32]byte, bucket *Bucket, level TrustLevel, invites uint32) *Credential {
	cred := &Credential{
		CredCommitment:   credCommit,
		BucketID:         bucket.ID,
		Level:            level,
		IssuedEpoch:      d.currentEpoch,
		BucketEpoch:      bucket.CreatedEpoch,
		InvitesRemaining: invites,
	}
	cred.BucketMAC = computeBucketMAC(d.masterKey, cred)
	cred.Signature = ed25519.Sign(d.privKey, credentialSignBytes(cred))
	d.issuedCommitments = append(d.issuedCommitments, credCommit)
	return cred
}

// VerifyCredential verifies both the Ed25519 signature and the internal HMAC-SHA256 MAC.
func (d *Distributor) VerifyCredential(cred *Credential) error {
	if cred == nil || len(cred.Signature) != ed25519.SignatureSize {
		return ErrInvalidCredential
	}
	expectedMAC := computeBucketMAC(d.masterKey, cred)
	if !hmac.Equal(expectedMAC[:], cred.BucketMAC[:]) {
		return ErrInvalidCredential
	}
	if !ed25519.Verify(d.pubKey, credentialSignBytes(cred), cred.Signature) {
		return ErrInvalidCredential
	}
	return nil
}

// buildBucketInviteAuthLocked produces the per-bucket, per-epoch invite authorization.
// Every L2+ user in the same bucket & epoch gets the exact same BucketInviteAuth.
func (d *Distributor) buildBucketInviteAuthLocked(bucket *Bucket) *BucketInviteAuth {
	invKey := deriveBucketInviteKey(d.masterKey, bucket.ID, d.currentEpoch)
	keyHash := sha256.Sum256(invKey[:])
	expiry := d.currentEpoch + d.cfg.InviteValidityEpochs
	sig := ed25519.Sign(d.privKey, bucketInviteAuthSignBytes(bucket.ID, d.currentEpoch, expiry, keyHash))
	return &BucketInviteAuth{
		BucketID:        bucket.ID,
		Epoch:           d.currentEpoch,
		ExpiryEpoch:     expiry,
		BucketInviteKey: invKey,
		AuthSignature:   sig,
	}
}

// IssueOpenEntryCredential onboards a new untrusted user at Level0 with a
// blinded credential commitment and a 1-bridge open-entry bucket.
func (d *Distributor) IssueOpenEntryCredential(credCommitment [32]byte) (*Credential, [32]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	bucket, err := d.allocateBucketLocked(Level0, d.cfg.OpenBucketSize)
	if err != nil {
		return nil, [32]byte{}, err
	}
	cred := d.signCredentialLocked(credCommitment, bucket, Level0, d.cfg.InviteQuotas[Level0])
	return cred, bucket.BucketKey, nil
}

// PromoteCredential upgrades a valid credential by one trust level (L0->L1..L3->L4)
// after its bucket has survived the required number of clean epochs without bridge burns.
//
// L0->L1 migrates the user from their 1-bridge open bucket into a fresh 3-bridge trusted bucket.
// L1->L2 (and higher) returns a BucketInviteAuth allowing offline hidden-graph invites.
func (d *Distributor) PromoteCredential(
	oldCred *Credential,
	opening CredentialOpening,
	newCredCommitment [32]byte,
) (*Credential, [32]byte, *BucketInviteAuth, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.VerifyCredential(oldCred); err != nil {
		return nil, [32]byte{}, nil, err
	}
	if oldCred.Level >= Level4 {
		return nil, [32]byte{}, nil, ErrMaxTrustLevel
	}
	if !verifyOpening(oldCred, opening, "promote", newCredCommitment, d.currentEpoch) {
		return nil, [32]byte{}, nil, ErrInvalidOpening
	}

	nullifier := computeTransitionNullifier(oldCred.CredCommitment, oldCred.IssuedEpoch)
	if _, spent := d.spentNullifiers[nullifier]; spent {
		return nil, [32]byte{}, nil, ErrNullifierSpent
	}

	bucket, ok := d.buckets[oldCred.BucketID]
	if !ok {
		return nil, [32]byte{}, nil, ErrBucketNotFound
	}
	if bucket.Status != BucketActive {
		return nil, [32]byte{}, nil, ErrBucketBurned
	}
	if bucket.LastIncidentEpoch >= oldCred.IssuedEpoch {
		return nil, [32]byte{}, nil, ErrBucketBurned
	}

	requiredEpochs := d.cfg.PromotionEpochs[oldCred.Level]
	elapsed := uint64(0)
	if d.currentEpoch > oldCred.IssuedEpoch {
		elapsed = d.currentEpoch - oldCred.IssuedEpoch
	}
	if elapsed < requiredEpochs || bucket.CleanEpochs < requiredEpochs {
		return nil, [32]byte{}, nil, ErrNotEligibleToPromote
	}

	nextLevel := oldCred.Level + 1
	targetBucket := bucket
	if oldCred.Level == Level0 {
		// Migrate from 1-bridge open bucket to a fresh 3-bridge trusted bucket.
		nb, err := d.allocateBucketLocked(Level1, d.cfg.TrustedBucketSize)
		if err != nil {
			return nil, [32]byte{}, nil, err
		}
		targetBucket = nb
	} else {
		if targetBucket.Level < nextLevel {
			targetBucket.Level = nextLevel
		}
		quotaCap := d.cfg.InviteQuotas[targetBucket.Level] * 4
		if quotaCap > targetBucket.MaxInvitesPerEpoch {
			targetBucket.MaxInvitesPerEpoch = quotaCap
		}
	}

	// Mark old credential nullifier as spent.
	d.spentNullifiers[nullifier] = struct{}{}

	newCred := d.signCredentialLocked(newCredCommitment, targetBucket, nextLevel, d.cfg.InviteQuotas[nextLevel])
	var invAuth *BucketInviteAuth
	if nextLevel >= Level2 {
		invAuth = d.buildBucketInviteAuthLocked(targetBucket)
	}
	return newCred, targetBucket.BucketKey, invAuth, nil
}

// DebitInviteCredit spends one invite credit from an L2+ credential and returns
// an updated credential plus the current epoch's BucketInviteAuth.
// The distributor never receives any invite salt, token hash, or invitee identity.
func (d *Distributor) DebitInviteCredit(
	oldCred *Credential,
	opening CredentialOpening,
	newCredCommitment [32]byte,
) (*Credential, *BucketInviteAuth, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.VerifyCredential(oldCred); err != nil {
		return nil, nil, err
	}
	if oldCred.Level < Level2 {
		return nil, nil, ErrInviterBucketRevoked
	}
	if oldCred.InvitesRemaining == 0 {
		return nil, nil, ErrInviteQuotaExceeded
	}
	if !verifyOpening(oldCred, opening, "debit-invite", newCredCommitment, d.currentEpoch) {
		return nil, nil, ErrInvalidOpening
	}

	nullifier := computeTransitionNullifier(oldCred.CredCommitment, oldCred.IssuedEpoch)
	if _, spent := d.spentNullifiers[nullifier]; spent {
		return nil, nil, ErrNullifierSpent
	}

	bucket, ok := d.buckets[oldCred.BucketID]
	if !ok {
		return nil, nil, ErrBucketNotFound
	}
	if bucket.Status != BucketActive || bucket.Level < Level2 {
		return nil, nil, ErrInviterBucketRevoked
	}

	d.spentNullifiers[nullifier] = struct{}{}
	// Preserve original IssuedEpoch semantics via a refreshed credential at same level.
	updated := &Credential{
		CredCommitment:   newCredCommitment,
		BucketID:         bucket.ID,
		Level:            oldCred.Level,
		IssuedEpoch:      oldCred.IssuedEpoch,
		BucketEpoch:      bucket.CreatedEpoch,
		InvitesRemaining: oldCred.InvitesRemaining - 1,
	}
	updated.BucketMAC = computeBucketMAC(d.masterKey, updated)
	updated.Signature = ed25519.Sign(d.privKey, credentialSignBytes(updated))
	d.issuedCommitments = append(d.issuedCommitments, newCredCommitment)

	return updated, d.buildBucketInviteAuthLocked(bucket), nil
}

// RedeemInvite validates an offline InviteToken and issues a Level1 credential
// in the inviter's trusted bucket without ever learning which inviter minted it.
func (d *Distributor) RedeemInvite(token *InviteToken, inviteeCredCommitment [32]byte) (*Credential, [32]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if token == nil || len(token.BucketAuthSig) != ed25519.SignatureSize {
		return nil, [32]byte{}, ErrInvalidInvite
	}
	if token.ExpiryEpoch < d.currentEpoch {
		return nil, [32]byte{}, ErrInviteExpired
	}

	bucket, ok := d.buckets[token.BucketID]
	if !ok {
		return nil, [32]byte{}, ErrBucketNotFound
	}
	if bucket.Status != BucketActive || bucket.Level < Level2 {
		return nil, [32]byte{}, ErrInviterBucketRevoked
	}

	// Re-derive the bucket's epoch invite key and verify both Ed25519 bucket auth & HMAC.
	invKey := deriveBucketInviteKey(d.masterKey, token.BucketID, token.IssuedEpoch)
	keyHash := sha256.Sum256(invKey[:])
	authMsg := bucketInviteAuthSignBytes(token.BucketID, token.IssuedEpoch, token.ExpiryEpoch, keyHash)
	if !ed25519.Verify(d.pubKey, authMsg, token.BucketAuthSig) {
		return nil, [32]byte{}, ErrInvalidInvite
	}
	expectedMAC := computeInviteMAC(invKey, token)
	if !hmac.Equal(expectedMAC[:], token.AuthMAC[:]) {
		return nil, [32]byte{}, ErrInvalidInvite
	}

	// Prevent double-redemption using only the one-way salted nullifier.
	redeemNullifier := ComputeInviteRedemptionNullifier(token)
	if _, spent := d.spentInviteNullifiers[redeemNullifier]; spent {
		return nil, [32]byte{}, ErrInviteAlreadySpent
	}

	if bucket.MaxInvitesPerEpoch > 0 && bucket.RedeemedInvites[token.IssuedEpoch] >= bucket.MaxInvitesPerEpoch {
		return nil, [32]byte{}, ErrInviteQuotaExceeded
	}

	d.spentInviteNullifiers[redeemNullifier] = struct{}{}
	bucket.RedeemedInvites[token.IssuedEpoch]++

	// Invited users start directly at Level1 in the trusted 3-bridge bucket.
	cred := d.signCredentialLocked(inviteeCredCommitment, bucket, Level1, d.cfg.InviteQuotas[Level1])
	return cred, bucket.BucketKey, nil
}

// RequestBridgeMigration issues a replacement trusted bucket ONLY if the user's
// current bucket has a clean reputation (not burned/revoked). Burned buckets are
// blocked from harvesting fresh bridges, containing Sybil censors.
func (d *Distributor) RequestBridgeMigration(
	oldCred *Credential,
	opening CredentialOpening,
	newCredCommitment [32]byte,
) (*Credential, [32]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.VerifyCredential(oldCred); err != nil {
		return nil, [32]byte{}, err
	}
	if !verifyOpening(oldCred, opening, "migrate", newCredCommitment, d.currentEpoch) {
		return nil, [32]byte{}, ErrInvalidOpening
	}

	nullifier := computeTransitionNullifier(oldCred.CredCommitment, oldCred.IssuedEpoch)
	if _, spent := d.spentNullifiers[nullifier]; spent {
		return nil, [32]byte{}, ErrNullifierSpent
	}

	bucket, ok := d.buckets[oldCred.BucketID]
	if !ok {
		return nil, [32]byte{}, ErrBucketNotFound
	}
	// Sybil bridge-burn containment: burned/degraded/revoked buckets cannot harvest new bridges.
	if bucket.Status != BucketActive || bucket.TotalBurnedBridges > 0 {
		return nil, [32]byte{}, ErrBucketBurned
	}

	size := d.cfg.OpenBucketSize
	if oldCred.Level >= Level1 {
		size = d.cfg.TrustedBucketSize
	}
	newBucket, err := d.allocateBucketLocked(oldCred.Level, size)
	if err != nil {
		return nil, [32]byte{}, err
	}
	d.spentNullifiers[nullifier] = struct{}{}
	newCred := d.signCredentialLocked(newCredCommitment, newBucket, oldCred.Level, oldCred.InvitesRemaining)
	return newCred, newBucket.BucketKey, nil
}

// ReportBridgeBlocked processes a Troll-Patrol block report for a burned bridge.
// Burning a bridge resets clean-epoch progress, damages reputation, and demotes/revokes
// the owning bucket so Sybil censors cannot promote or harvest new bridges.
func (d *Distributor) ReportBridgeBlocked(report BlockReport) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.cfg.TrollPatrolPubKey) == ed25519.PublicKeySize {
		if len(report.ReporterSig) != ed25519.SignatureSize ||
			!ed25519.Verify(d.cfg.TrollPatrolPubKey, BlockReportSignBytes(report), report.ReporterSig) {
			return ErrInvalidBlockReport
		}
	}

	br, ok := d.bridges[report.BridgeID]
	if !ok {
		return ErrBridgeNotFound
	}
	if br.Status == BridgeBlocked {
		return nil // idempotent
	}

	br.Status = BridgeBlocked
	br.BlockedEpoch = d.currentEpoch

	bucket, ok := d.buckets[br.AssignedTo]
	if !ok {
		return nil
	}

	bucket.TotalBurnedBridges++
	bucket.LastIncidentEpoch = d.currentEpoch
	bucket.CleanEpochs = 0
	bucket.ReputationScore -= 60
	if bucket.ReputationScore < 0 {
		bucket.ReputationScore = 0
	}

	// L0/L1 buckets or any bucket reaching TrustedBurnRevokeThreshold are immediately revoked.
	if bucket.Level <= Level1 || bucket.TotalBurnedBridges >= d.cfg.TrustedBurnRevokeThreshold {
		bucket.Status = BucketRevoked
		bucket.Level = Level0
		bucket.MaxInvitesPerEpoch = 0
	} else {
		bucket.Status = BucketDegraded
		if bucket.Level > Level0 {
			bucket.Level--
		}
		bucket.MaxInvitesPerEpoch = 0
	}
	return nil
}

// FetchEncryptedBucketEntry returns the authenticated encrypted bridge table
// entry for the requested bucket. Revoked buckets are excluded.
func (d *Distributor) FetchEncryptedBucketEntry(bucketID [16]byte) (EncryptedBridgeEntry, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	bucket, ok := d.buckets[bucketID]
	if !ok {
		return EncryptedBridgeEntry{}, ErrBucketNotFound
	}
	if bucket.Status == BucketRevoked {
		return EncryptedBridgeEntry{}, ErrBucketBurned
	}
	activeBridges := make([]Bridge, 0, len(bucket.BridgeIDs))
	for _, id := range bucket.BridgeIDs {
		if br := d.bridges[id]; br != nil && br.Status == BridgeActive {
			activeBridges = append(activeBridges, *br)
		}
	}
	return EncryptBucketBridges(bucket.ID, d.currentEpoch, bucket.BucketKey, activeBridges)
}

// EncryptedBridgeTable publishes encrypted entries for all non-revoked buckets,
// enabling clients to download the table obliviously and decrypt only their bucket.
func (d *Distributor) EncryptedBridgeTable() ([]EncryptedBridgeEntry, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	entries := make([]EncryptedBridgeEntry, 0, len(d.buckets))
	for _, bucket := range d.buckets {
		if bucket.Status == BucketRevoked {
			continue
		}
		activeBridges := make([]Bridge, 0, len(bucket.BridgeIDs))
		for _, id := range bucket.BridgeIDs {
			if br := d.bridges[id]; br != nil && br.Status == BridgeActive {
				activeBridges = append(activeBridges, *br)
			}
		}
		e, err := EncryptBucketBridges(bucket.ID, d.currentEpoch, bucket.BucketKey, activeBridges)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// BucketSnapshot returns a read-only copy of a bucket's state.
func (d *Distributor) BucketSnapshot(bucketID [16]byte) (Bucket, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	b, ok := d.buckets[bucketID]
	if !ok {
		return Bucket{}, false
	}
	cp := *b
	cp.BridgeIDs = append([]string(nil), b.BridgeIDs...)
	cp.RedeemedInvites = make(map[uint64]uint32, len(b.RedeemedInvites))
	for k, v := range b.RedeemedInvites {
		cp.RedeemedInvites[k] = v
	}
	return cp, true
}

// AuditState returns a snapshot of the distributor's stored metadata for
// verifying that no inviter-to-invitee social graph links are retained.
func (d *Distributor) AuditState() DistributorAuditState {
	d.mu.RLock()
	defer d.mu.RUnlock()

	st := DistributorAuditState{
		Epoch:               d.currentEpoch,
		TotalBuckets:        len(d.buckets),
		SpentNullifierCount: len(d.spentNullifiers),
		SpentInviteCount:    len(d.spentInviteNullifiers),
		IssuedCommitments:   append([][32]byte(nil), d.issuedCommitments...),
	}
	for _, b := range d.buckets {
		if b.Status == BucketActive {
			st.ActiveBuckets++
		} else if b.Status == BucketRevoked {
			st.RevokedBuckets++
		}
	}
	for n := range d.spentInviteNullifiers {
		st.SpentInviteNullifiers = append(st.SpentInviteNullifiers, n)
	}
	return st
}
