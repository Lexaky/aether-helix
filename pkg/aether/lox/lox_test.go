package lox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

func seedBridges(t *testing.T, d *Distributor, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("aether-bridge-pk-%d", i)))
		err := d.AddBridge(Bridge{
			ID:         fmt.Sprintf("br-%03d", i),
			Address:    fmt.Sprintf("2001:db8:aether::%x", i+1),
			Port:       443,
			Transport:  "aether-v6-masque",
			PubKeyHash: h,
		})
		if err != nil {
			t.Fatalf("AddBridge(%d): %v", i, err)
		}
	}
}

func TestL0ToL2AndL4Promotion(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PromotionEpochs = [4]uint64{1, 1, 2, 2}
	d, err := NewDistributor(cfg)
	if err != nil {
		t.Fatalf("NewDistributor: %v", err)
	}
	seedBridges(t, d, 30)

	// Onboard at L0 (1-bridge open bucket).
	user, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("JoinOpenEntry: %v", err)
	}
	if user.Credential.Level != Level0 {
		t.Fatalf("expected L0, got %v", user.Credential.Level)
	}
	if err := d.VerifyCredential(user.Credential); err != nil {
		t.Fatalf("VerifyCredential(L0): %v", err)
	}
	l0Bridges, err := user.FetchBridges(d)
	if err != nil {
		t.Fatalf("FetchBridges(L0): %v", err)
	}
	if len(l0Bridges) != 1 {
		t.Fatalf("expected 1 bridge in L0 open bucket, got %d", len(l0Bridges))
	}

	// Wrong bucket key must fail authenticated bridge table decryption.
	entry, err := d.FetchEncryptedBucketEntry(user.Credential.BucketID)
	if err != nil {
		t.Fatalf("FetchEncryptedBucketEntry: %v", err)
	}
	var wrongKey [32]byte
	wrongKey[0] = user.BucketKey[0] ^ 0xFF
	if _, err := DecryptBucketBridges(wrongKey, entry); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with wrong key, got %v", err)
	}

	// Premature promotion before clean epoch survival must fail.
	if err := user.Promote(d); !errors.Is(err, ErrNotEligibleToPromote) {
		t.Fatalf("expected ErrNotEligibleToPromote before epoch advance, got %v", err)
	}

	// Advance 1 clean epoch -> promote L0 -> L1 (migrates to 3-bridge trusted bucket).
	l0BucketID := user.Credential.BucketID
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("Promote L0->L1: %v", err)
	}
	if user.Credential.Level != Level1 {
		t.Fatalf("expected L1, got %v", user.Credential.Level)
	}
	if user.Credential.BucketID == l0BucketID {
		t.Fatalf("expected L0->L1 migration to a fresh trusted bucket")
	}
	l1Bridges, err := user.FetchBridges(d)
	if err != nil {
		t.Fatalf("FetchBridges(L1): %v", err)
	}
	if len(l1Bridges) != 3 {
		t.Fatalf("expected 3 bridges in L1 trusted bucket, got %d", len(l1Bridges))
	}

	// Advance 1 clean epoch -> promote L1 -> L2 (gains invite credits + BucketInviteAuth).
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("Promote L1->L2: %v", err)
	}
	if user.Credential.Level != Level2 {
		t.Fatalf("expected L2, got %v", user.Credential.Level)
	}
	if user.Credential.InvitesRemaining != cfg.InviteQuotas[Level2] {
		t.Fatalf("expected %d invites at L2, got %d", cfg.InviteQuotas[Level2], user.Credential.InvitesRemaining)
	}
	if user.InviteAuth == nil {
		t.Fatalf("expected non-nil BucketInviteAuth upon reaching L2")
	}

	// Promote L2 -> L3 (requires 2 clean epochs).
	d.AdvanceEpoch()
	if err := user.Promote(d); !errors.Is(err, ErrNotEligibleToPromote) {
		t.Fatalf("expected ErrNotEligibleToPromote after 1/2 epochs for L2->L3, got %v", err)
	}
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("Promote L2->L3: %v", err)
	}
	if user.Credential.Level != Level3 || user.Credential.InvitesRemaining != cfg.InviteQuotas[Level3] {
		t.Fatalf("unexpected L3 state: level=%v invites=%d", user.Credential.Level, user.Credential.InvitesRemaining)
	}

	// Promote L3 -> L4 (requires 2 clean epochs).
	d.AdvanceEpoch()
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("Promote L3->L4: %v", err)
	}
	if user.Credential.Level != Level4 || user.Credential.InvitesRemaining != cfg.InviteQuotas[Level4] {
		t.Fatalf("unexpected L4 state: level=%v invites=%d", user.Credential.Level, user.Credential.InvitesRemaining)
	}

	// Further promotion beyond L4 must fail.
	d.AdvanceEpoch()
	d.AdvanceEpoch()
	if err := user.Promote(d); !errors.Is(err, ErrMaxTrustLevel) {
		t.Fatalf("expected ErrMaxTrustLevel at L4, got %v", err)
	}
	t.Logf("Verified full L0 -> L1 (3 bridges) -> L2 (%d invites) -> L3 (%d invites) -> L4 (%d invites) lifecycle",
		cfg.InviteQuotas[Level2], cfg.InviteQuotas[Level3], cfg.InviteQuotas[Level4])
}

func TestHiddenInviterGraphRedemption(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PromotionEpochs = [4]uint64{1, 1, 1, 1}
	d, err := NewDistributor(cfg)
	if err != nil {
		t.Fatalf("NewDistributor: %v", err)
	}
	seedBridges(t, d, 40)

	// Bring inviterA to L2.
	inviterA, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("JoinOpenEntry: %v", err)
	}
	d.AdvanceEpoch()
	if err := inviterA.Promote(d); err != nil {
		t.Fatalf("inviterA L0->L1: %v", err)
	}
	d.AdvanceEpoch()
	if err := inviterA.Promote(d); err != nil {
		t.Fatalf("inviterA L1->L2: %v", err)
	}

	// InviterA mints two offline invites.
	tok1, err := inviterA.CreateInvite(d)
	if err != nil {
		t.Fatalf("CreateInvite(1): %v", err)
	}
	tok2, err := inviterA.CreateInvite(d)
	if err != nil {
		t.Fatalf("CreateInvite(2): %v", err)
	}
	if inviterA.Credential.InvitesRemaining != 0 {
		t.Fatalf("expected 0 remaining invites after minting 2, got %d", inviterA.Credential.InvitesRemaining)
	}
	// Quota exhaustion must block a 3rd invite.
	if _, err := inviterA.CreateInvite(d); !errors.Is(err, ErrInviteQuotaExceeded) {
		t.Fatalf("expected ErrInviteQuotaExceeded, got %v", err)
	}

	// Two invites from the SAME inviter must have independent random salts & commitments,
	// while carrying identical per-bucket BucketAuthSig (zero inviter fingerprinting).
	if tok1.InviteSalt == tok2.InviteSalt {
		t.Fatalf("invite salts must be unique")
	}
	if tok1.InviterCommit == tok2.InviterCommit {
		t.Fatalf("salted one-way inviter commitments must be unlinkable across invites")
	}
	if !bytes.Equal(tok1.BucketAuthSig, tok2.BucketAuthSig) {
		t.Fatalf("BucketAuthSig should be identical per bucket/epoch to avoid per-inviter linkability")
	}

	// Invitee1 redeems tok1 -> joins directly at L1 in the trusted 3-bridge bucket.
	invitee1, err := RedeemInvite(d, tok1)
	if err != nil {
		t.Fatalf("RedeemInvite(tok1): %v", err)
	}
	if invitee1.Credential.Level != Level1 {
		t.Fatalf("invited user should start at L1, got %v", invitee1.Credential.Level)
	}
	if invitee1.Credential.BucketID != inviterA.Credential.BucketID {
		t.Fatalf("invitee should share inviter's trusted bucket for Sybil accountability")
	}
	bridges, err := invitee1.FetchBridges(d)
	if err != nil || len(bridges) != 3 {
		t.Fatalf("invitee FetchBridges: len=%d err=%v", len(bridges), err)
	}

	// Replay of tok1 must be rejected.
	if _, err := RedeemInvite(d, tok1); !errors.Is(err, ErrInviteAlreadySpent) {
		t.Fatalf("expected ErrInviteAlreadySpent on replay, got %v", err)
	}

	// Tampering with tok2 must be rejected.
	tampered := *tok2
	tampered.InviterCommit[0] ^= 0x01
	if _, err := RedeemInvite(d, &tampered); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expected ErrInvalidInvite on tampered token, got %v", err)
	}

	// Promote invitee1 to L2 in the same bucket, then have invitee1 (now inviterB)
	// also mint an invite in the same epoch as inviterA (promoted to L3).
	d.AdvanceEpoch()
	if err := invitee1.Promote(d); err != nil {
		t.Fatalf("invitee1 L1->L2: %v", err)
	}
	if err := inviterA.Promote(d); err != nil {
		t.Fatalf("inviterA L2->L3: %v", err)
	}
	tokFromA, err := inviterA.CreateInvite(d)
	if err != nil {
		t.Fatalf("inviterA CreateInvite: %v", err)
	}
	tokFromB, err := invitee1.CreateInvite(d)
	if err != nil {
		t.Fatalf("invitee1 CreateInvite: %v", err)
	}
	// Both inviters in the same bucket & epoch share the EXACT same BucketAuthSig!
	if !bytes.Equal(tokFromA.BucketAuthSig, tokFromB.BucketAuthSig) {
		t.Fatalf("two distinct inviters in the same bucket/epoch must produce identical BucketAuthSig")
	}

	// Invitee2 redeems tokFromB.
	invitee2, err := RedeemInvite(d, tokFromB)
	if err != nil {
		t.Fatalf("RedeemInvite(tokFromB): %v", err)
	}

	// Privacy Audit: verify distributor cannot link InviterCommit or spent invite
	// nullifiers back to either inviter's public key or issued credential commitments.
	audit := d.AuditState()
	if audit.SpentInviteCount != 2 {
		t.Fatalf("expected 2 spent invite nullifiers, got %d", audit.SpentInviteCount)
	}
	for _, issued := range audit.IssuedCommitments {
		if issued == tok1.InviterCommit || issued == tokFromB.InviterCommit {
			t.Fatalf("InviterCommit leaked into issued commitments")
		}
	}
	// Even if distributor tries hashing inviter public keys with the observed InviteSalt,
	// it cannot match InviterCommit because InviterCommit commits to private seed!
	guessFromPubA := ComputeInviterCommitment(inviterA.holderPub, tokFromA.InviteSalt)
	guessFromPubB := ComputeInviterCommitment(invitee1.holderPub, tokFromB.InviteSalt)
	if guessFromPubA == tokFromA.InviterCommit || guessFromPubB == tokFromB.InviterCommit {
		t.Fatalf("distributor must not be able to recompute InviterCommit from public keys")
	}
	if invitee2.Credential.CredCommitment == inviterA.Credential.CredCommitment ||
		invitee2.Credential.CredCommitment == invitee1.Credential.CredCommitment {
		t.Fatalf("invitee credential commitment must be independent of inviters")
	}

	// Verify invite expiration works.
	for i := uint64(0); i <= cfg.InviteValidityEpochs+1; i++ {
		d.AdvanceEpoch()
	}
	if _, err := RedeemInvite(d, tok2); !errors.Is(err, ErrInviteExpired) {
		t.Fatalf("expected ErrInviteExpired after validity window, got %v", err)
	}
	t.Logf("Verified hidden-graph invite redemption: 2 inviters share identical BucketAuthSig, 0 linkable graph edges in distributor audit state")
}

func TestSybilBridgeBurnContainment(t *testing.T) {
	// Configure Troll-Patrol Ed25519 reporter authentication.
	tpPub, tpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Troll-Patrol key: %v", err)
	}

	cfg := DefaultConfig()
	cfg.PromotionEpochs = [4]uint64{1, 1, 1, 1}
	cfg.TrollPatrolPubKey = tpPub
	d, err := NewDistributor(cfg)
	if err != nil {
		t.Fatalf("NewDistributor: %v", err)
	}
	seedBridges(t, d, 50)

	signReport := func(bridgeID, vantage string) BlockReport {
		rep := BlockReport{
			BridgeID:     bridgeID,
			VantagePoint: vantage,
			DetectedAt:   d.CurrentEpoch(),
			EvidenceHash: sha256.Sum256([]byte(bridgeID + ":" + vantage)),
		}
		rep.ReporterSig = ed25519.Sign(tpPriv, BlockReportSignBytes(rep))
		return rep
	}

	// 1. Onboard an honest user and two Sybil censors (one at L0, one infiltrating L2).
	honest, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("honest JoinOpenEntry: %v", err)
	}
	sybilL0, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("sybilL0 JoinOpenEntry: %v", err)
	}
	infiltratedInviter, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("infiltratedInviter JoinOpenEntry: %v", err)
	}

	// Unsigned / forged Troll-Patrol report must be rejected.
	sybilL0Bridges, err := sybilL0.FetchBridges(d)
	if err != nil || len(sybilL0Bridges) != 1 {
		t.Fatalf("sybilL0 FetchBridges: %v", err)
	}
	forged := BlockReport{
		BridgeID:     sybilL0Bridges[0].ID,
		VantagePoint: "tspu-msk-01",
		DetectedAt:   d.CurrentEpoch(),
	}
	if err := d.ReportBridgeBlocked(forged); !errors.Is(err, ErrInvalidBlockReport) {
		t.Fatalf("expected ErrInvalidBlockReport for unsigned report, got %v", err)
	}

	// 2. Sybil at L0 immediately burns their open bridge -> Troll-Patrol reports it.
	if err := d.ReportBridgeBlocked(signReport(sybilL0Bridges[0].ID, "tspu-msk-01")); err != nil {
		t.Fatalf("ReportBridgeBlocked(sybilL0): %v", err)
	}

	// Verify Sybil L0 bucket is revoked & cannot promote, migrate, or fetch bridges.
	snapL0, ok := d.BucketSnapshot(sybilL0.Credential.BucketID)
	if !ok || snapL0.Status != BucketRevoked {
		t.Fatalf("expected sybilL0 bucket revoked, got %+v", snapL0)
	}

	// Advance epoch: honest and infiltratedInviter advance to L1, while sybilL0 stays blocked!
	d.AdvanceEpoch()
	if err := sybilL0.Promote(d); !errors.Is(err, ErrBucketBurned) {
		t.Fatalf("sybilL0 must not promote after burning bridge, got %v", err)
	}
	if err := sybilL0.RequestMigration(d); !errors.Is(err, ErrBucketBurned) {
		t.Fatalf("sybilL0 must not harvest new bridges via migration, got %v", err)
	}
	if _, err := sybilL0.FetchBridges(d); !errors.Is(err, ErrBucketBurned) {
		t.Fatalf("sybilL0 must be blocked from bridge table, got %v", err)
	}

	// Honest user promotes L0 -> L1 -> L2 cleanly.
	if err := honest.Promote(d); err != nil {
		t.Fatalf("honest L0->L1: %v", err)
	}
	if err := infiltratedInviter.Promote(d); err != nil {
		t.Fatalf("infiltratedInviter L0->L1: %v", err)
	}
	d.AdvanceEpoch()
	if err := honest.Promote(d); err != nil {
		t.Fatalf("honest L1->L2: %v", err)
	}
	if err := infiltratedInviter.Promote(d); err != nil {
		t.Fatalf("infiltratedInviter L1->L2: %v", err)
	}

	// 3. Infiltrated L2 inviter mints 2 invites; a Sybil censor redeems one and burns a trusted bridge!
	sybilInvite, err := infiltratedInviter.CreateInvite(d)
	if err != nil {
		t.Fatalf("infiltratedInviter CreateInvite(1): %v", err)
	}
	unredeemedInvite, err := infiltratedInviter.CreateInvite(d)
	if err != nil {
		t.Fatalf("infiltratedInviter CreateInvite(2): %v", err)
	}
	sybilL1, err := RedeemInvite(d, sybilInvite)
	if err != nil {
		t.Fatalf("sybilL1 RedeemInvite: %v", err)
	}
	trustedBridges, err := sybilL1.FetchBridges(d)
	if err != nil || len(trustedBridges) != 3 {
		t.Fatalf("sybilL1 FetchBridges: len=%d err=%v", len(trustedBridges), err)
	}

	// Sybil censor burns one of the trusted bucket's bridges -> Troll-Patrol detects and reports it.
	if err := d.ReportBridgeBlocked(signReport(trustedBridges[0].ID, "tspu-spb-04")); err != nil {
		t.Fatalf("ReportBridgeBlocked(trusted): %v", err)
	}

	// Infiltrated bucket must now be revoked & demoted, blocking promotion, migration, and unredeemed invites!
	snapInfiltrated, _ := d.BucketSnapshot(infiltratedInviter.Credential.BucketID)
	if snapInfiltrated.Status != BucketRevoked || snapInfiltrated.Level != Level0 {
		t.Fatalf("expected infiltrated bucket revoked & demoted to L0, got status=%v level=%v",
			snapInfiltrated.Status, snapInfiltrated.Level)
	}
	if _, err := RedeemInvite(d, unredeemedInvite); !errors.Is(err, ErrInviterBucketRevoked) {
		t.Fatalf("unredeemed invite from burned bucket must be rejected, got %v", err)
	}

	// Advance clean epochs: burned bucket stays permanently blocked from promotion/migration,
	// while the unrelated HONEST bucket keeps promoting L2 -> L3 -> L4 cleanly!
	d.AdvanceEpoch()
	if err := sybilL1.Promote(d); !errors.Is(err, ErrBucketBurned) {
		t.Fatalf("sybilL1 must not promote after bucket burn, got %v", err)
	}
	if err := infiltratedInviter.RequestMigration(d); !errors.Is(err, ErrBucketBurned) {
		t.Fatalf("burned bucket must not obtain new bridges via migration, got %v", err)
	}

	if err := honest.Promote(d); err != nil {
		t.Fatalf("honest L2->L3 should succeed unaffected by Sybil burn: %v", err)
	}
	d.AdvanceEpoch()
	if err := honest.Promote(d); err != nil {
		t.Fatalf("honest L3->L4 should succeed unaffected by Sybil burn: %v", err)
	}
	honestBridges, err := honest.FetchBridges(d)
	if err != nil || len(honestBridges) != 3 {
		t.Fatalf("honest bucket should still have 3 active bridges, got %d err=%v", len(honestBridges), err)
	}
	t.Logf("Verified Sybil containment: burned L0 & L2 buckets revoked/blocked from new bridges while honest bucket promoted to %v with %d active bridges",
		honest.Credential.Level, len(honestBridges))
}

func TestCredentialForgeryAndCrossActionDoubleSpend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PromotionEpochs = [4]uint64{1, 1, 1, 1}
	d, err := NewDistributor(cfg)
	if err != nil {
		t.Fatalf("NewDistributor: %v", err)
	}
	seedBridges(t, d, 30)

	user, err := JoinOpenEntry(d)
	if err != nil {
		t.Fatalf("JoinOpenEntry: %v", err)
	}
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("L0->L1: %v", err)
	}
	d.AdvanceEpoch()
	if err := user.Promote(d); err != nil {
		t.Fatalf("L1->L2: %v", err)
	}

	// Tampered credential level must fail verification.
	forged := *user.Credential
	forged.Level = Level4
	if err := d.VerifyCredential(&forged); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("expected ErrInvalidCredential on forged level, got %v", err)
	}

	// Snapshot the L2 credential and holder keys before spending.
	savedCred := *user.Credential
	savedPub := append(ed25519.PublicKey(nil), user.holderPub...)
	savedPriv := append(ed25519.PrivateKey(nil), user.holderPriv...)
	savedSalt := user.credSalt

	// Spend once via CreateInvite (debit-invite).
	if _, err := user.CreateInvite(d); err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Advance epoch and attempt cross-action double-spend by replaying savedCred for Promote.
	d.AdvanceEpoch()
	_, _, _, newCommit, err := generateBlindedIdentity()
	if err != nil {
		t.Fatalf("generateBlindedIdentity: %v", err)
	}
	msg := transitionSignBytes("promote", savedCred.CredCommitment, newCommit, d.CurrentEpoch())
	opening := CredentialOpening{
		HolderPubKey: savedPub,
		CredSalt:     savedSalt,
		Signature:    ed25519.Sign(savedPriv, msg),
	}
	if _, _, _, err := d.PromoteCredential(&savedCred, opening, newCommit); !errors.Is(err, ErrNullifierSpent) {
		t.Fatalf("expected ErrNullifierSpent on cross-action replay, got %v", err)
	}
}
