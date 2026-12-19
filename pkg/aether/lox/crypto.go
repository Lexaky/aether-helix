package lox

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"io"
)

const (
	domainCredCommit      = "lox:cred-commit:v1"
	domainBucketMAC       = "lox:bucket-mac:v1"
	domainCredSig         = "lox:cred-sig:v1"
	domainBucketInvKey    = "lox:bucket-inv-key:v1"
	domainBucketInvAuth   = "lox:bucket-inv-auth:v1"
	domainInviterCommit   = "lox:inviter-commit:v1"
	domainInviteMAC       = "lox:invite-mac:v1"
	domainInviteRedeem    = "lox:invite-redeem:v1"
	domainNullifier       = "lox:nullifier:v1"
	domainTransitionMsg   = "lox:transition:v1"
	domainBridgeTableKey  = "lox:bridge-table-enc:v1"
	domainBridgeTableMAC  = "lox:bridge-table-mac:v1"
	domainBlockReportSign = "lox:troll-patrol:v1"
)

func randomBytes(dst []byte) error {
	_, err := io.ReadFull(rand.Reader, dst)
	return err
}

// ComputeCredCommitment computes the blinded credential commitment:
//
//	SHA256("lox:cred-commit:v1" || holderPubKey || salt)
func ComputeCredCommitment(holderPubKey ed25519.PublicKey, salt [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainCredCommit))
	h.Write(holderPubKey)
	h.Write(salt[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ComputeInviterCommitment computes a salted one-way commitment to the inviter's
// private key seed. Because inviteSalt is fresh per invite and inviterPrivSeed is
// never sent to the distributor, the distributor cannot link the commitment back
// to any inviter credential or link two invites from the same inviter.
func ComputeInviterCommitment(inviterPrivSeed []byte, inviteSalt [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainInviterCommit))
	h.Write(inviteSalt[:])
	h.Write(inviterPrivSeed)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// computeBucketMAC binds credential attributes to the distributor's master secret.
func computeBucketMAC(masterKey [32]byte, cred *Credential) [32]byte {
	mac := hmac.New(sha256.New, masterKey[:])
	mac.Write([]byte(domainBucketMAC))
	mac.Write(cred.CredCommitment[:])
	mac.Write(cred.BucketID[:])
	mac.Write([]byte{byte(cred.Level)})
	var buf [20]byte
	binary.BigEndian.PutUint64(buf[0:8], cred.IssuedEpoch)
	binary.BigEndian.PutUint64(buf[8:16], cred.BucketEpoch)
	binary.BigEndian.PutUint32(buf[16:20], cred.InvitesRemaining)
	mac.Write(buf[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// credentialSignBytes serializes the canonical fields covered by Ed25519.
func credentialSignBytes(cred *Credential) []byte {
	buf := make([]byte, 0, len(domainCredSig)+32+16+1+8+8+4+32)
	buf = append(buf, domainCredSig...)
	buf = append(buf, cred.CredCommitment[:]...)
	buf = append(buf, cred.BucketID[:]...)
	buf = append(buf, byte(cred.Level))
	buf = binary.BigEndian.AppendUint64(buf, cred.IssuedEpoch)
	buf = binary.BigEndian.AppendUint64(buf, cred.BucketEpoch)
	buf = binary.BigEndian.AppendUint32(buf, cred.InvitesRemaining)
	buf = append(buf, cred.BucketMAC[:]...)
	return buf
}

// deriveBucketInviteKey derives the per-bucket, per-epoch invite HMAC key.
func deriveBucketInviteKey(masterKey [32]byte, bucketID [16]byte, epoch uint64) [32]byte {
	mac := hmac.New(sha256.New, masterKey[:])
	mac.Write([]byte(domainBucketInvKey))
	mac.Write(bucketID[:])
	var ebuf [8]byte
	binary.BigEndian.PutUint64(ebuf[:], epoch)
	mac.Write(ebuf[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// bucketInviteAuthSignBytes serializes the per-bucket invite authorization signed by Ed25519.
func bucketInviteAuthSignBytes(bucketID [16]byte, epoch, expiryEpoch uint64, keyHash [32]byte) []byte {
	buf := make([]byte, 0, len(domainBucketInvAuth)+16+8+8+32)
	buf = append(buf, domainBucketInvAuth...)
	buf = append(buf, bucketID[:]...)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	buf = binary.BigEndian.AppendUint64(buf, expiryEpoch)
	buf = append(buf, keyHash[:]...)
	return buf
}

// computeInviteMAC authenticates an offline InviteToken using the bucket's shared epoch key.
func computeInviteMAC(bucketInviteKey [32]byte, tok *InviteToken) [32]byte {
	mac := hmac.New(sha256.New, bucketInviteKey[:])
	mac.Write([]byte(domainInviteMAC))
	mac.Write(tok.BucketID[:])
	var ebuf [16]byte
	binary.BigEndian.PutUint64(ebuf[0:8], tok.IssuedEpoch)
	binary.BigEndian.PutUint64(ebuf[8:16], tok.ExpiryEpoch)
	mac.Write(ebuf[:])
	mac.Write(tok.InviteSalt[:])
	mac.Write(tok.InviterCommit[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// ComputeInviteRedemptionNullifier returns the single-use redemption nullifier
// stored by the distributor to prevent double-redemption without storing inviter identity.
func ComputeInviteRedemptionNullifier(tok *InviteToken) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainInviteRedeem))
	h.Write(tok.InviteSalt[:])
	h.Write(tok.InviterCommit[:])
	h.Write(tok.AuthMAC[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// computeTransitionNullifier derives the unique single-use spend nullifier for a credential.
// Because action is intentionally excluded, a credential can be spent at most once across
// all state transitions (promote, debit-invite, migrate), preventing cross-action double spends.
func computeTransitionNullifier(credCommit [32]byte, issuedEpoch uint64) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainNullifier))
	h.Write(credCommit[:])
	var ebuf [8]byte
	binary.BigEndian.PutUint64(ebuf[:], issuedEpoch)
	h.Write(ebuf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// transitionSignBytes builds the message signed by the ephemeral holder key when
// spending a blinded credential.
func transitionSignBytes(action string, oldCommit, newCommit [32]byte, epoch uint64) []byte {
	buf := make([]byte, 0, len(domainTransitionMsg)+len(action)+64+8)
	buf = append(buf, domainTransitionMsg...)
	buf = append(buf, action...)
	buf = append(buf, oldCommit[:]...)
	buf = append(buf, newCommit[:]...)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	return buf
}

// BlockReportSignBytes builds the canonical message signed by Troll-Patrol.
func BlockReportSignBytes(r BlockReport) []byte {
	buf := make([]byte, 0, len(domainBlockReportSign)+len(r.BridgeID)+len(r.VantagePoint)+8+32)
	buf = append(buf, domainBlockReportSign...)
	buf = append(buf, r.BridgeID...)
	buf = append(buf, 0)
	buf = append(buf, r.VantagePoint...)
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint64(buf, r.DetectedAt)
	buf = append(buf, r.EvidenceHash[:]...)
	return buf
}

// verifyOpening checks that the opening validly opens cred.CredCommitment and
// carries a valid Ed25519 signature by the committed HolderPubKey.
func verifyOpening(cred *Credential, opening CredentialOpening, action string, newCommit [32]byte, epoch uint64) bool {
	if len(opening.HolderPubKey) != ed25519.PublicKeySize || len(opening.Signature) != ed25519.SignatureSize {
		return false
	}
	expected := ComputeCredCommitment(opening.HolderPubKey, opening.CredSalt)
	if subtle.ConstantTimeCompare(expected[:], cred.CredCommitment[:]) != 1 {
		return false
	}
	msg := transitionSignBytes(action, cred.CredCommitment, newCommit, epoch)
	return ed25519.Verify(opening.HolderPubKey, msg, opening.Signature)
}

// sha256CTR XOR-encrypts/decrypts plaintext using a SHA-256 counter-mode keystream
// derived from key and nonce.
func sha256CTR(key [32]byte, nonce [16]byte, in []byte) []byte {
	out := make([]byte, len(in))
	var counter uint32
	for offset := 0; offset < len(in); offset += sha256.Size {
		h := sha256.New()
		h.Write([]byte(domainBridgeTableKey))
		h.Write(key[:])
		h.Write(nonce[:])
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], counter)
		h.Write(cbuf[:])
		block := h.Sum(nil)
		counter++
		n := len(in) - offset
		if n > sha256.Size {
			n = sha256.Size
		}
		for i := 0; i < n; i++ {
			out[offset+i] = in[offset+i] ^ block[i]
		}
	}
	return out
}

func computeEntryMAC(key [32]byte, entry *EncryptedBridgeEntry) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(domainBridgeTableMAC))
	mac.Write(entry.BucketID[:])
	var ebuf [8]byte
	binary.BigEndian.PutUint64(ebuf[:], entry.Epoch)
	mac.Write(ebuf[:])
	mac.Write(entry.Nonce[:])
	mac.Write(entry.Ciphertext)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// EncryptBucketBridges encrypts and authenticates a bucket's bridge list using BucketKey.
func EncryptBucketBridges(bucketID [16]byte, epoch uint64, bucketKey [32]byte, bridges []Bridge) (EncryptedBridgeEntry, error) {
	raw, err := json.Marshal(bridges)
	if err != nil {
		return EncryptedBridgeEntry{}, err
	}
	var nonce [16]byte
	if err := randomBytes(nonce[:]); err != nil {
		return EncryptedBridgeEntry{}, err
	}
	entry := EncryptedBridgeEntry{
		BucketID:   bucketID,
		Epoch:      epoch,
		Nonce:      nonce,
		Ciphertext: sha256CTR(bucketKey, nonce, raw),
	}
	entry.MAC = computeEntryMAC(bucketKey, &entry)
	return entry, nil
}

// DecryptBucketBridges authenticates and decrypts a bucket's encrypted bridge table entry.
func DecryptBucketBridges(bucketKey [32]byte, entry EncryptedBridgeEntry) ([]Bridge, error) {
	expectedMAC := computeEntryMAC(bucketKey, &entry)
	if !hmac.Equal(expectedMAC[:], entry.MAC[:]) {
		return nil, ErrDecryptFailed
	}
	plain := sha256CTR(bucketKey, entry.Nonce, entry.Ciphertext)
	var bridges []Bridge
	if err := json.Unmarshal(plain, &bridges); err != nil {
		return nil, ErrDecryptFailed
	}
	return bridges, nil
}
