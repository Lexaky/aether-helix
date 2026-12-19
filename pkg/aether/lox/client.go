package lox

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
)

// ClientWallet manages a single Lox user's ephemeral credential secrets,
// blinded credential, bucket decryption key, and invite authorizations.
type ClientWallet struct {
	holderPub  ed25519.PublicKey
	holderPriv ed25519.PrivateKey
	credSalt   [32]byte

	Credential *Credential
	BucketKey  [32]byte
	InviteAuth *BucketInviteAuth
}

func generateBlindedIdentity() (ed25519.PublicKey, ed25519.PrivateKey, [32]byte, [32]byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, [32]byte{}, [32]byte{}, err
	}
	var salt [32]byte
	if err := randomBytes(salt[:]); err != nil {
		return nil, nil, [32]byte{}, [32]byte{}, err
	}
	commit := ComputeCredCommitment(pub, salt)
	return pub, priv, salt, commit, nil
}

// JoinOpenEntry onboards a new client at Level0 via an open-entry bucket.
func JoinOpenEntry(d *Distributor) (*ClientWallet, error) {
	pub, priv, salt, commit, err := generateBlindedIdentity()
	if err != nil {
		return nil, err
	}
	cred, bucketKey, err := d.IssueOpenEntryCredential(commit)
	if err != nil {
		return nil, err
	}
	return &ClientWallet{
		holderPub:  pub,
		holderPriv: priv,
		credSalt:   salt,
		Credential: cred,
		BucketKey:  bucketKey,
	}, nil
}

// RedeemInvite joins a trusted bucket directly at Level1 using an offline InviteToken.
func RedeemInvite(d *Distributor, token *InviteToken) (*ClientWallet, error) {
	pub, priv, salt, commit, err := generateBlindedIdentity()
	if err != nil {
		return nil, err
	}
	cred, bucketKey, err := d.RedeemInvite(token, commit)
	if err != nil {
		return nil, err
	}
	return &ClientWallet{
		holderPub:  pub,
		holderPriv: priv,
		credSalt:   salt,
		Credential: cred,
		BucketKey:  bucketKey,
	}, nil
}

// Promote rotates the client's ephemeral identity and promotes their credential
// to the next trust level after surviving clean epochs.
func (w *ClientWallet) Promote(d *Distributor) error {
	if w.Credential == nil {
		return ErrInvalidCredential
	}
	newPub, newPriv, newSalt, newCommit, err := generateBlindedIdentity()
	if err != nil {
		return err
	}
	epoch := d.CurrentEpoch()
	msg := transitionSignBytes("promote", w.Credential.CredCommitment, newCommit, epoch)
	opening := CredentialOpening{
		HolderPubKey: w.holderPub,
		CredSalt:     w.credSalt,
		Signature:    ed25519.Sign(w.holderPriv, msg),
	}

	newCred, newBucketKey, invAuth, err := d.PromoteCredential(w.Credential, opening, newCommit)
	if err != nil {
		return err
	}
	w.holderPub = newPub
	w.holderPriv = newPriv
	w.credSalt = newSalt
	w.Credential = newCred
	w.BucketKey = newBucketKey
	if invAuth != nil {
		w.InviteAuth = invAuth
	}
	return nil
}

// CreateInvite mints an offline InviteToken with a salted one-way InviterCommit.
// It first debits one invite credit from the wallet's credential and refreshes
// the bucket's epoch authorization without revealing any invite token material
// to the distributor.
func (w *ClientWallet) CreateInvite(d *Distributor) (*InviteToken, error) {
	if w.Credential == nil {
		return nil, ErrInvalidCredential
	}
	newPub, newPriv, newSalt, newCommit, err := generateBlindedIdentity()
	if err != nil {
		return nil, err
	}
	epoch := d.CurrentEpoch()
	msg := transitionSignBytes("debit-invite", w.Credential.CredCommitment, newCommit, epoch)
	opening := CredentialOpening{
		HolderPubKey: w.holderPub,
		CredSalt:     w.credSalt,
		Signature:    ed25519.Sign(w.holderPriv, msg),
	}
	updatedCred, invAuth, err := d.DebitInviteCredit(w.Credential, opening, newCommit)
	if err != nil {
		return nil, err
	}
	w.holderPub = newPub
	w.holderPriv = newPriv
	w.credSalt = newSalt
	w.Credential = updatedCred
	w.InviteAuth = invAuth

	// Generate fresh random salt and salted one-way commitment locally (offline!).
	var inviteSalt [32]byte
	if err := randomBytes(inviteSalt[:]); err != nil {
		return nil, err
	}
	inviterCommit := ComputeInviterCommitment(w.holderPriv.Seed(), inviteSalt)

	tok := &InviteToken{
		BucketID:      invAuth.BucketID,
		IssuedEpoch:   invAuth.Epoch,
		ExpiryEpoch:   invAuth.ExpiryEpoch,
		InviteSalt:    inviteSalt,
		InviterCommit: inviterCommit,
		BucketAuthSig: append([]byte(nil), invAuth.AuthSignature...),
	}
	tok.AuthMAC = computeInviteMAC(invAuth.BucketInviteKey, tok)
	return tok, nil
}

// RequestMigration attempts to obtain a fresh bucket of bridges. Succeeds only
// for clean unburned buckets; fails with ErrBucketBurned for Sybil-burned buckets.
func (w *ClientWallet) RequestMigration(d *Distributor) error {
	if w.Credential == nil {
		return ErrInvalidCredential
	}
	newPub, newPriv, newSalt, newCommit, err := generateBlindedIdentity()
	if err != nil {
		return err
	}
	epoch := d.CurrentEpoch()
	msg := transitionSignBytes("migrate", w.Credential.CredCommitment, newCommit, epoch)
	opening := CredentialOpening{
		HolderPubKey: w.holderPub,
		CredSalt:     w.credSalt,
		Signature:    ed25519.Sign(w.holderPriv, msg),
	}
	newCred, newBucketKey, err := d.RequestBridgeMigration(w.Credential, opening, newCommit)
	if err != nil {
		return err
	}
	w.holderPub = newPub
	w.holderPriv = newPriv
	w.credSalt = newSalt
	w.Credential = newCred
	w.BucketKey = newBucketKey
	return nil
}

// FetchBridges fetches and decrypts the client's current active bridges from
// the distributor's encrypted bridge table.
func (w *ClientWallet) FetchBridges(d *Distributor) ([]Bridge, error) {
	if w.Credential == nil {
		return nil, ErrInvalidCredential
	}
	entry, err := d.FetchEncryptedBucketEntry(w.Credential.BucketID)
	if err != nil {
		return nil, err
	}
	bridges, err := DecryptBucketBridges(w.BucketKey, entry)
	if err != nil {
		return nil, fmt.Errorf("lox: decrypt bridges: %w", err)
	}
	return bridges, nil
}
