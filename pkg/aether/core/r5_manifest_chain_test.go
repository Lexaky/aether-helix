package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"proto-lab/pkg/aether/helix_crypto"
)

// TestR5ServerManifestHashChainAndWitnessFailover verifies end-to-end R5 hash-chain continuity,
// witness quorum enforcement, and equivocation rejection between core.Server and core.FailoverManager.
func TestR5ServerManifestHashChainAndWitnessFailover(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	wPub1, wPriv1, _ := ed25519.GenerateKey(rand.Reader)
	wPub2, wPriv2, _ := ed25519.GenerateKey(rand.Reader)

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	srv, err := StartServer(ServerConfig{
		PublicIP:             "127.0.0.1",
		TCPPort:              allocFreePort(t),
		UDPSidecarPort:       -1,
		PSK:                  "r5-chain-test-psk-0123456789abcdef",
		ServerStaticSeed:     seed[:],
		SNI:                  "github.com",
		RealityDonor:         donorAddr,
		AnonPQRotateInterval: -1,
		ManifestWitnessKeys:  []ed25519.PrivateKey{wPriv1, wPriv2},
		AllowPrivateForTest:  true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cfg := DefaultConfig("127.0.0.1", "r5-chain-test-psk-0123456789abcdef")
	fm := NewFailoverManager(cfg)
	fm.SetManifestWitnessPolicy([]ed25519.PublicKey{wPub1, wPub2}, 2)

	// 1. Apply Epoch 1 (genesis, witness-signed 2-of-2)
	st1, err := helix_crypto.UnmarshalSignedStatement(srv.SignedManifestBytes())
	if err != nil {
		t.Fatalf("Unmarshal ep1: %v", err)
	}
	applied, m1, err := fm.ApplySignedManifest(st1, srv.ServerStaticPub())
	if err != nil || !applied || m1.Epoch != 1 {
		t.Fatalf("ApplySignedManifest ep1: applied=%v ep=%d err=%v", applied, m1.Epoch, err)
	}

	// 2. Rotate AnonPQEpoch -> Server auto-chains Epoch 2 to Epoch 1's payload hash + co-signs with both witnesses!
	if _, _, err := srv.RotateAnonPQEpoch(); err != nil {
		t.Fatalf("RotateAnonPQEpoch: %v", err)
	}
	st2, err := helix_crypto.UnmarshalSignedStatement(srv.SignedManifestBytes())
	if err != nil {
		t.Fatalf("Unmarshal ep2: %v", err)
	}
	applied, m2, err := fm.ApplySignedManifest(st2, srv.ServerStaticPub())
	if err != nil || !applied || m2.Epoch != 2 || len(m2.PrevManifestHash) != 32 {
		t.Fatalf("ApplySignedManifest ep2: applied=%v ep=%d prevLen=%d err=%v", applied, m2.Epoch, len(m2.PrevManifestHash), err)
	}

	// 3. Replaying identical Epoch 2 is idempotent (applied=false, err=nil)
	if dupApplied, _, dupErr := fm.ApplySignedManifest(st2, srv.ServerStaticPub()); dupErr != nil || dupApplied {
		t.Fatalf("expected idempotent duplicate ep2 -> (false, nil), got (%v, %v)", dupApplied, dupErr)
	}

	// 4. Same-epoch equivocation attack (conflicting Epoch 2 payload signed by server + both witnesses)
	//    MUST be caught by FailoverManager with ErrManifestEquivocation!
	_, mpriv, _ := helix_crypto.DeriveManifestSigningKey(seed[:])
	evilEp2, err := helix_crypto.SignServerManifest(mpriv, helix_crypto.ServerManifest{
		Epoch:            2,
		ServerStaticPub:  srv.ServerStaticPub(),
		AltSNIs:          []string{"split-view-evil.example"},
		PrevManifestHash: m2.PrevManifestHash,
		Capabilities:     []string{"manifest-chain"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ws1, _ := helix_crypto.CoSignManifestWitness(wPriv1, evilEp2)
	ws2, _ := helix_crypto.CoSignManifestWitness(wPriv2, evilEp2)
	evilEp2.WitnessSigs = []helix_crypto.WitnessSignature{ws1, ws2}
	if _, _, err := fm.ApplySignedManifest(evilEp2, srv.ServerStaticPub()); !errors.Is(err, helix_crypto.ErrManifestEquivocation) {
		t.Fatalf("expected ErrManifestEquivocation on split-view Epoch 2, got: %v", err)
	}

	// 5. Unchained Epoch 3 fork MUST be rejected with ErrManifestChainBroken!
	unchainedEp3, err := helix_crypto.SignServerManifest(mpriv, helix_crypto.ServerManifest{
		Epoch:           3,
		ServerStaticPub: srv.ServerStaticPub(),
		AltSNIs:         []string{"github.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ws1b, _ := helix_crypto.CoSignManifestWitness(wPriv1, unchainedEp3)
	ws2b, _ := helix_crypto.CoSignManifestWitness(wPriv2, unchainedEp3)
	unchainedEp3.WitnessSigs = []helix_crypto.WitnessSignature{ws1b, ws2b}
	if _, _, err := fm.ApplySignedManifest(unchainedEp3, srv.ServerStaticPub()); !errors.Is(err, helix_crypto.ErrManifestChainBroken) {
		t.Fatalf("expected ErrManifestChainBroken on unchained Epoch 3, got: %v", err)
	}

	// 6. Legitimate Epoch 3 chained by srv.RotateAnonPQEpoch() succeeds!
	if _, _, err := srv.RotateAnonPQEpoch(); err != nil {
		t.Fatalf("RotateAnonPQEpoch #2: %v", err)
	}
	st3, err := helix_crypto.UnmarshalSignedStatement(srv.SignedManifestBytes())
	if err != nil {
		t.Fatal(err)
	}
	if applied3, m3, err := fm.ApplySignedManifest(st3, srv.ServerStaticPub()); err != nil || !applied3 || m3.Epoch != 3 {
		t.Fatalf("ApplySignedManifest ep3 failed: applied=%v ep=%d err=%v", applied3, m3.Epoch, err)
	}
}
