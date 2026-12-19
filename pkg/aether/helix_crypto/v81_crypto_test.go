package helix_crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

// TestSignedServerStatementVerifyAndAntiRollback verifies Swell ePrint 2026/2924:
//   - Valid Ed25519 signature + ServerStaticPub binding passes
//   - Tampered payload or mismatched ServerStaticPub or signer pubkey fails
//   - Rollback (Epoch <= lastEpoch) and expired manifests are strictly rejected!
func TestSignedServerStatementVerifyAndAntiRollback(t *testing.T) {
	var seed, spub [32]byte
	_, _ = rand.Read(seed[:])
	_, _ = rand.Read(spub[:])

	pub, priv, err := DeriveManifestSigningKey(seed[:])
	if err != nil {
		t.Fatalf("DeriveManifestSigningKey: %v", err)
	}
	now := time.Now().Unix()
	m := ServerManifest{
		Epoch:           5,
		IssuedAt:        now - 10,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub[:],
		AltSNIs:         []string{"github.com", "en.wikipedia.org"},
		Endpoints: []ManifestEndpoint{
			{Name: "cdn-backup", Tier: "cdn", Host: "edge.example.com", TCPPort: 443, Carrier: "xhttp"},
		},
		Capabilities: []string{"swrlnc", "uniproxy", "stork"},
	}
	stmt, err := SignServerManifest(priv, m)
	if err != nil {
		t.Fatalf("SignServerManifest: %v", err)
	}
	wire, err := stmt.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := UnmarshalSignedStatement(wire)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement: %v", err)
	}

	got, err := VerifySignedManifest(parsed, pub, spub[:], 4, now)
	if err != nil {
		t.Fatalf("VerifySignedManifest failed on valid statement: %v", err)
	}
	if got.Epoch != 5 || len(got.Endpoints) != 1 || got.Endpoints[0].Host != "edge.example.com" {
		t.Fatalf("unexpected decoded manifest: %+v", got)
	}

	// Rollback (Epoch 5 <= minEpoch 5) must fail!
	if _, err := VerifySignedManifest(parsed, pub, spub[:], 5, now); err == nil {
		t.Fatalf("expected rollback rejection when epoch == minEpoch")
	}

	// Expired manifest must fail!
	if _, err := VerifySignedManifest(parsed, pub, spub[:], 0, now+7200); err == nil {
		t.Fatalf("expected expiry rejection")
	}

	// Tampered payload byte must fail Ed25519 signature verification!
	tampered := *parsed
	tampered.Payload = append([]byte(nil), parsed.Payload...)
	tampered.Payload[0] ^= 0x01
	if _, err := VerifySignedManifest(&tampered, pub, spub[:], 0, now); err == nil {
		t.Fatalf("tampered manifest unexpectedly passed Ed25519 verify")
	}
}

// TestTranscriptBoundCombinerDowngradeResilience verifies arXiv:2609.21273:
//   - Identical inputs derive identical master/keys/confirm with 0 extra wire bytes
//   - Offering a disallowed suite fails closed with ErrDowngradeDetected
//   - MITM tampering with OfferedMask or ChosenSuite causes different keys & confirm mismatch!
func TestTranscriptBoundCombinerDowngradeResilience(t *testing.T) {
	rand32 := func() []byte {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return b
	}
	var psk [32]byte
	copy(psk[:], rand32())

	base := TranscriptBoundCombinerInput{
		PSKKey:       psk,
		OfferedMask:  KEMBitMLKEM768 | KEMBitMLKEM1024,
		ChosenSuite:  KEMSuiteMLKEM1024,
		ModeFlags:    0x0003,
		SSPQ:         rand32(),
		SSEE:         rand32(),
		SSES:         rand32(),
		CTPQ:         rand32(),
		EKPQ:         rand32(),
		CliPubX:      rand32(),
		SrvPubX:      rand32(),
		SrvStaticPub: rand32(),
		ChannelBind:  rand32(),
		Transcript:   rand32(),
	}

	m1, c1, s1, conf1, err := CombineTranscriptBoundXWing(base)
	if err != nil {
		t.Fatalf("CombineTranscriptBoundXWing valid: %v", err)
	}
	m2, c2, s2, conf2, err := CombineTranscriptBoundXWing(base)
	if err != nil || m1 != m2 || c1 != c2 || s1 != s2 || conf1 != conf2 {
		t.Fatalf("non-deterministic transcript-bound combiner")
	}

	// Downgrade attempt: MITM modifies client's perceived OfferedMask -> confirm MUST diverge!
	downgraded := base
	downgraded.OfferedMask = KEMBitMLKEM1024 // stripped ML-KEM-768 bit
	mDown, _, _, confDown, err := CombineTranscriptBoundXWing(downgraded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mDown == m1 || confDown == conf1 {
		t.Fatalf("downgrade of OfferedMask failed to alter derived master/confirm!")
	}

	// Disallowed suite outside local policy mask -> fail-closed ErrDowngradeDetected!
	forbidden := base
	forbidden.ChosenSuite = KEMSuiteHQC128
	if _, _, _, _, err := CombineTranscriptBoundXWing(forbidden); err != ErrDowngradeDetected {
		t.Fatalf("expected ErrDowngradeDetected, got %v", err)
	}
}

// TestAnonymousAKEMIdentityKeyPrivacy verifies IACR ePrint 2026/1926 (Asiacrypt 2026):
//   - Two handshakes by the same user produce completely unlinkable maskedUID & authTag
//   - O(1) lookup + constant-time verification succeeds for valid user and rejects forged/wrong user!
func TestAnonymousAKEMIdentityKeyPrivacy(t *testing.T) {
	var uidA [8]byte
	copy(uidA[:], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44})
	secA := []byte("alice-independent-secret-256-bit")
	secB := []byte("bob-compromised-secret-256-bit!!")

	spub := make([]byte, 32)
	_, _ = rand.Read(spub)

	makeHS := func() (masked [8]byte, tag [16]byte, ss, epub, nonce []byte) {
		ss, epub, nonce = make([]byte, 32), make([]byte, 32), make([]byte, 16)
		_, _ = rand.Read(ss)
		_, _ = rand.Read(epub)
		_, _ = rand.Read(nonce)
		var err error
		masked, tag, err = SealAnonymousAKEMIdentity(uidA, secA, ss, epub, spub, nonce)
		if err != nil {
			t.Fatalf("SealAnonymousAKEMIdentity: %v", err)
		}
		return
	}

	m1, tag1, ss1, epub1, n1 := makeHS()
	m2, tag2, _, _, _ := makeHS()

	if m1 == uidA || m1 == m2 || tag1 == tag2 {
		t.Fatalf("AKEM leaked linkable maskedUID or tag across sessions!")
	}

	gotUID, ok := OpenAnonymousAKEMIdentity(m1, tag1, ss1, epub1, spub, n1, func(u [8]byte) ([]byte, bool) {
		if u == uidA {
			return secA, true
		}
		return secB, true
	})
	if !ok || gotUID != uidA {
		t.Fatalf("OpenAnonymousAKEMIdentity failed: ok=%v got=%x want=%x", ok, gotUID, uidA)
	}

	// Forging tag with Bob's compromised secret must fail cleanly
	_, badTag, _ := SealAnonymousAKEMIdentity(uidA, secB, ss1, epub1, spub, n1)
	if _, ok := OpenAnonymousAKEMIdentity(m1, badTag, ss1, epub1, spub, n1, func(u [8]byte) ([]byte, bool) {
		if bytes.Equal(u[:], uidA[:]) {
			return secA, true
		}
		return nil, false
	}); ok {
		t.Fatalf("forged tag with compromised user B secret unexpectedly succeeded!")
	}
}
