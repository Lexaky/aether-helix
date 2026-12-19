package helix_crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
)

func TestR4PQAnonymousAKEMForwardSecrecyAndIsolation(t *testing.T) {
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()

	ep1, ek1, ok := ring.Active()
	if !ok || ep1 != 1 || len(ek1) != 1184 {
		t.Fatalf("unexpected initial PQ ring: ok=%v ep=%d ekLen=%d", ok, ep1, len(ek1))
	}

	srvStatic, _ := ecdh.X25519().GenerateKey(rand.Reader)
	cliEphem, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ssES, err := cliEphem.ECDH(srvStatic.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	cliNonce := make([]byte, 32)
	_, _ = rand.Read(cliNonce)

	uidA := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	secA := bytes.Repeat([]byte{0xA1}, 32)
	uidB := [8]byte{0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}
	secB := bytes.Repeat([]byte{0xB2}, 32)

	lookup := func(u [8]byte) ([]byte, bool) {
		switch u {
		case uidA:
			return secA, true
		case uidB:
			return secB, true
		default:
			return nil, false
		}
	}

	// 1. Seal & Open in epoch 1
	sealed1, err := SealAnonymousAKEMIdentityPQ(
		uidA, secA, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), ep1, ek1, cliNonce,
	)
	if err != nil {
		t.Fatalf("SealAnonymousAKEMIdentityPQ: %v", err)
	}
	gotUID, ok := OpenAnonymousAKEMIdentityPQ(
		sealed1, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	)
	if !ok || gotUID != uidA {
		t.Fatalf("OpenAnonymousAKEMIdentityPQ failed: ok=%v got=%x want=%x", ok, gotUID, uidA)
	}

	// 2. Two seals of the same Alice produce unlinkable ciphertexts and maskedUIDs
	sealed2, err := SealAnonymousAKEMIdentityPQ(
		uidA, secA, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), ep1, ek1, cliNonce,
	)
	if err != nil {
		t.Fatalf("second Seal: %v", err)
	}
	if sealed1.MaskedUID == sealed2.MaskedUID || bytes.Equal(sealed1.CTPQ, sealed2.CTPQ) {
		t.Fatal("R4 FAILURE: repeated seals produced identical maskedUID or ctPQ (linkable)")
	}

	// 3. Cross-user isolation: compromised User B secret cannot forge tag for Alice's maskedUID
	badSealed, err := SealAnonymousAKEMIdentityPQ(
		uidA, secB, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), ep1, ek1, cliNonce,
	)
	if err != nil {
		t.Fatalf("forged Seal: %v", err)
	}
	if _, ok := OpenAnonymousAKEMIdentityPQ(
		badSealed, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	); ok {
		t.Fatal("R4 FAILURE: server accepted User B's forged tag for Alice's UID")
	}

	// 4. PQLint check: tampering ctPQ, epoch, or zeroing ssES MUST fail closed!
	tampered := sealed1
	tampered.CTPQ = append([]byte(nil), sealed1.CTPQ...)
	tampered.CTPQ[0] ^= 0xFF
	if _, ok := OpenAnonymousAKEMIdentityPQ(
		tampered, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	); ok {
		t.Fatal("PQLint FAILURE: tampered ctPQ was accepted")
	}
	zeroSS := make([]byte, 32)
	if _, err := SealAnonymousAKEMIdentityPQ(
		uidA, secA, zeroSS, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), ep1, ek1, cliNonce,
	); !errors.Is(err, ErrZeroSharedSecret) {
		t.Fatalf("PQLint FAILURE: zero ephemSS returned %v, want ErrZeroSharedSecret", err)
	}

	// 5. Forward secrecy across epoch rotations:
	//    - Rotate to epoch 2 -> epoch 1 still works during grace window (maxKeep=2).
	//    - Rotate to epoch 3 -> epoch 1 is evicted & wiped; historical sealed1 can NO LONGER be opened!
	ep2, _, err := ring.Rotate()
	if err != nil || ep2 != 2 {
		t.Fatalf("Rotate->2: ep=%d err=%v", ep2, err)
	}
	if got, ok := OpenAnonymousAKEMIdentityPQ(
		sealed1, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	); !ok || got != uidA {
		t.Fatal("grace epoch 1 should still open while within maxKeep=2")
	}
	ep3, ek3, err := ring.Rotate()
	if err != nil || ep3 != 3 {
		t.Fatalf("Rotate->3: ep=%d err=%v", ep3, err)
	}
	if _, ok := OpenAnonymousAKEMIdentityPQ(
		sealed1, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	); ok {
		t.Fatal("R4 FORWARD SECRECY FAILURE: evicted epoch 1 key still opened historical maskedUID")
	}
	// Epoch 3 opens cleanly
	sealed3, err := SealAnonymousAKEMIdentityPQ(
		uidA, secA, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), ep3, ek3, cliNonce,
	)
	if err != nil {
		t.Fatalf("Seal epoch 3: %v", err)
	}
	if got, ok := OpenAnonymousAKEMIdentityPQ(
		sealed3, ring, ssES, cliEphem.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup,
	); !ok || got != uidA {
		t.Fatalf("Open epoch 3 failed: ok=%v got=%x", ok, got)
	}
}
