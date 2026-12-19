package helix_crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestR5ManifestHashChainAndAntiEquivocation(t *testing.T) {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	spub, err := DeriveServerStaticPubFromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	mpub, mpriv, err := DeriveManifestSigningKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}

	const now = int64(1766200000)

	// Epoch 1 (genesis)
	st1, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           1,
		IssuedAt:        now - 10,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub,
		AltSNIs:         []string{"github.com"},
		Capabilities:    []string{"manifest-chain"},
	})
	if err != nil {
		t.Fatalf("SignServerManifest ep1: %v", err)
	}
	m1, h1, err := VerifySignedManifestChain(st1, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		NowUnix:                 now,
	})
	if err != nil || m1.Epoch != 1 {
		t.Fatalf("Verify ep1 failed: err=%v ep=%d", err, m1.Epoch)
	}

	// Epoch 2 properly chained to h1
	st2, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:            2,
		IssuedAt:         now,
		ExpiresAt:        now + 3600,
		ServerStaticPub:  spub,
		AltSNIs:          []string{"github.com", "www.figma.com"},
		PrevManifestHash: h1[:],
		Capabilities:     []string{"manifest-chain"},
	})
	if err != nil {
		t.Fatalf("SignServerManifest ep2: %v", err)
	}
	m2, h2, err := VerifySignedManifestChain(st2, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               1,
		LastPayloadHash:         h1,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now,
	})
	if err != nil || m2.Epoch != 2 {
		t.Fatalf("Verify chained ep2 failed: err=%v ep=%d", err, m2.Epoch)
	}

	// Attack 1: Same-epoch EQUIVOCATION (compromised server signs conflicting Epoch 2 pointing to rogue endpoint!)
	st2Evil, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:            2,
		IssuedAt:         now,
		ExpiresAt:        now + 3600,
		ServerStaticPub:  spub,
		AltSNIs:          []string{"evil-mitm.example"},
		PrevManifestHash: h1[:],
		Capabilities:     []string{"manifest-chain"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySignedManifestChain(st2Evil, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               2,
		LastPayloadHash:         h2,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now,
	}); !errors.Is(err, ErrManifestEquivocation) {
		t.Fatalf("expected ErrManifestEquivocation on conflicting epoch 2, got: %v", err)
	}

	// Attack 2: Broken hash-chain fork (Epoch 3 commits to wrong prev_hash instead of h2)
	wrongPrev := h1 // skipped h2!
	st3Fork, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:            3,
		IssuedAt:         now + 1,
		ExpiresAt:        now + 3600,
		ServerStaticPub:  spub,
		PrevManifestHash: wrongPrev[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySignedManifestChain(st3Fork, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               2,
		LastPayloadHash:         h2,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 1,
	}); !errors.Is(err, ErrManifestChainBroken) {
		t.Fatalf("expected ErrManifestChainBroken on forked epoch 3, got: %v", err)
	}

	// Attack 3: Omitting PrevManifestHash under strict chain mode fails closed!
	st3Unchained, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           3,
		IssuedAt:        now + 1,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySignedManifestChain(st3Unchained, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               2,
		LastPayloadHash:         h2,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 1,
	}); !errors.Is(err, ErrManifestChainBroken) {
		t.Fatalf("expected ErrManifestChainBroken when prev_hash omitted under strict mode, got: %v", err)
	}

	// Attack 4: Rollback to Epoch 1 rejected with ErrManifestRollback
	if _, _, err := VerifySignedManifestChain(st1, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               2,
		LastPayloadHash:         h2,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 1,
	}); !errors.Is(err, ErrManifestRollback) {
		t.Fatalf("expected ErrManifestRollback on epoch 1 replay, got: %v", err)
	}
}

func TestR5ManifestWitnessQuorumAndDedup(t *testing.T) {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	spub, _ := DeriveServerStaticPubFromSeed(seed[:])
	mpub, mpriv, _ := DeriveManifestSigningKey(seed[:])

	wPub1, wPriv1, _ := ed25519.GenerateKey(rand.Reader)
	wPub2, wPriv2, _ := ed25519.GenerateKey(rand.Reader)
	wPub3, _, _ := ed25519.GenerateKey(rand.Reader)
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	trusted := []ed25519.PublicKey{wPub1, wPub2, wPub3}

	const now = int64(1766200000)
	stmt, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           1,
		IssuedAt:        now,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub,
		AltSNIs:         []string{"github.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 0 witnesses fails 2-of-3 quorum
	if _, _, err := VerifySignedManifestChain(stmt, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		WitnessPubs:             trusted,
		MinWitnessQuorum:        2,
		NowUnix:                 now,
	}); !errors.Is(err, ErrManifestWitnessQuorum) {
		t.Fatalf("expected ErrManifestWitnessQuorum with 0 witnesses, got %v", err)
	}

	// 2. Duplicate signature from the SAME trusted witness + 1 untrusted rogue witness MUST STILL FAIL 2-of-3 quorum!
	ws1, err := CoSignManifestWitness(wPriv1, stmt)
	if err != nil {
		t.Fatal(err)
	}
	wsRogue, err := CoSignManifestWitness(roguePriv, stmt)
	if err != nil {
		t.Fatal(err)
	}
	stmt.WitnessSigs = []WitnessSignature{ws1, ws1, wsRogue}
	if _, _, err := VerifySignedManifestChain(stmt, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		WitnessPubs:             trusted,
		MinWitnessQuorum:        2,
		NowUnix:                 now,
	}); !errors.Is(err, ErrManifestWitnessQuorum) {
		t.Fatalf("expected duplicate/rogue witnesses to fail 2-of-3 quorum, got %v", err)
	}

	// 3. Adding a second DISTINCT trusted witness passes 2-of-3 quorum and round-trips through Marshal/Unmarshal!
	ws2, err := CoSignManifestWitness(wPriv2, stmt)
	if err != nil {
		t.Fatal(err)
	}
	stmt.WitnessSigs = []WitnessSignature{ws1, ws2}
	wire, err := stmt.Marshal()
	if err != nil {
		t.Fatalf("Marshal with witnesses: %v", err)
	}
	parsed, err := UnmarshalSignedStatement(wire)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement with witnesses: %v", err)
	}
	if _, _, err := VerifySignedManifestChain(parsed, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		WitnessPubs:             trusted,
		MinWitnessQuorum:        2,
		NowUnix:                 now,
	}); err != nil {
		t.Fatalf("2-of-3 distinct witness quorum unexpectedly failed: %v", err)
	}
}

// FuzzUnmarshalSignedStatement exercises pre-auth JSON parsing and signature/chain verification
// bounds against arbitrary malformed inputs (R5 post-audit DoS & panic gate).
func FuzzUnmarshalSignedStatement(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"pk":"","pay":"","sig":"","witnesses":[]}`))

	var seed [32]byte
	copy(seed[:], bytes.Repeat([]byte{0x31}, 32))
	spub, _ := DeriveServerStaticPubFromSeed(seed[:])
	_, mpriv, _ := DeriveManifestSigningKey(seed[:])
	if st, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           1,
		IssuedAt:        1766200000,
		ExpiresAt:       1766800000,
		ServerStaticPub: spub,
	}); err == nil {
		if raw, merr := st.Marshal(); merr == nil {
			f.Add(raw)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := UnmarshalSignedStatement(data)
		if err != nil {
			return
		}
		_, _, _ = VerifySignedManifestChain(st, ManifestVerifyOptions{
			ExpectedServerStaticPub: spub,
			RequireHashChain:        true,
			NowUnix:                 1766200000,
		})
	})
}
