package helix_crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/fep"
)

// =============================================================================
// Crypto Hygiene (IACR ePrint 2026/3388 — ACVP ML-KEM Mutation Analysis):
//
// Verifies strict FIPS 203 ML-KEM-768 input/modulus validation and fail-closed
// behavior across every Helix handshake & R4 anonymity layer:
//   1. Encapsulation key (ek) 12-bit polynomial coefficient modulus check (< q=3329):
//      boundary q-1=3328 vs invalid q=3329 (0x0D01) and 0x0FFF across all NTT slots.
//   2. Pre-allocation length rejection on malformed ek/ct inputs.
//   3. Corrupted ciphertext FIPS 203 implicit rejection -> constant-time MAC failure
//      AND zero ReplayCache pollution (AUD-04) on HLX9 and HLXA.
// =============================================================================

// setMLKEM12BitCoeff overwrites the pair of 12-bit coefficients (c0, c1) at 3-byte
// group index `pairIdx` inside an encoded ML-KEM-768 encapsulation key (tHat: 1152B = 384 pairs).
func setMLKEM12BitCoeff(ek []byte, pairIdx int, c0, c1 uint16) {
	off := pairIdx * 3
	ek[off] = byte(c0 & 0xFF)
	ek[off+1] = byte(((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4))
	ek[off+2] = byte((c1 >> 4) & 0xFF)
}

// buildMutatedMLKEM768EK derives a deterministic valid-looking 1184B EK whose specified
// 12-bit polynomial coefficient pair violates FIPS 203 modulus q = 3329.
func buildMutatedMLKEM768EK(t *testing.T, pairIdx int, c0, c1 uint16) []byte {
	t.Helper()
	var seed [64]byte
	for i := range seed {
		seed[i] = byte(0x31 + i)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed[:])
	if err != nil {
		t.Fatalf("NewDecapsulationKey768: %v", err)
	}
	ek := append([]byte(nil), dk.EncapsulationKey().Bytes()...)
	setMLKEM12BitCoeff(ek, pairIdx, c0, c1)
	return ek
}

func TestACVPMLKEM768ModulusAndLengthMutations(t *testing.T) {
	// 1. Exact FIPS 203 boundary: coeff = q-1 = 3328 (0x0D00) MUST pass;
	//    coeff = q = 3329 (0x0D01), 3330, and 4095 (0x0FFF) MUST fail closed!
	validBoundary := buildMutatedMLKEM768EK(t, 0, 3328, 3328)
	if _, err := mlkem.NewEncapsulationKey768(validBoundary); err != nil {
		t.Fatalf("FIPS 203 boundary coeff=3328 (q-1) unexpectedly rejected: %v", err)
	}

	outOfRangeCases := []struct {
		name    string
		pairIdx int
		c0, c1  uint16
	}{
		{"pair0_c0_eq_q_3329", 0, 3329, 100},
		{"pair0_c1_eq_q_3329", 0, 100, 3329},
		{"pair0_c0_max_4095", 0, 4095, 0},
		{"pair0_c1_max_4095", 0, 0, 4095},
		{"pair191_mid_c0_3330", 191, 3330, 512},
		{"pair383_last_c1_3329", 383, 12, 3329},
	}

	ephemSS := bytes.Repeat([]byte{0x44}, 32)
	ephemPub := bytes.Repeat([]byte{0x55}, 32)
	srvStaticPub := bytes.Repeat([]byte{0x66}, 32)
	cliNonce := bytes.Repeat([]byte{0x77}, 32)
	uid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	secret := []byte("acvp-mutation-user-secret-0123456789")

	for _, tc := range outOfRangeCases {
		t.Run(tc.name, func(t *testing.T) {
			mutEK := buildMutatedMLKEM768EK(t, tc.pairIdx, tc.c0, tc.c1)
			if _, err := mlkem.NewEncapsulationKey768(mutEK); err == nil {
				t.Fatalf("ePrint 2026/3388 VIOLATION: NewEncapsulationKey768 accepted out-of-range coeff (%d, %d) at pair %d",
					tc.c0, tc.c1, tc.pairIdx)
			}
			// Verify R4 SealAnonymousAKEMIdentityPQ also fails closed with ErrAnonPQInvalidEK!
			if _, err := SealAnonymousAKEMIdentityPQ(uid, secret, ephemSS, ephemPub, srvStaticPub, 1, mutEK, cliNonce); !errors.Is(err, ErrAnonPQInvalidEK) {
				t.Fatalf("SealAnonymousAKEMIdentityPQ(%s): want ErrAnonPQInvalidEK, got %v", tc.name, err)
			}
		})
	}

	// 2. Malformed length mutations (pre-alloc fail-closed)
	for _, badLen := range []int{0, 1, 32, mlkem.EncapsulationKeySize768 - 1, mlkem.EncapsulationKeySize768 + 1} {
		badEK := bytes.Repeat([]byte{0x01}, badLen)
		if _, err := mlkem.NewEncapsulationKey768(badEK); err == nil {
			t.Fatalf("NewEncapsulationKey768 accepted invalid len=%d", badLen)
		}
		if _, err := SealAnonymousAKEMIdentityPQ(uid, secret, ephemSS, ephemPub, srvStaticPub, 1, badEK, cliNonce); !errors.Is(err, ErrAnonPQInvalidEK) {
			t.Fatalf("SealAnonymousAKEMIdentityPQ accepted invalid ek len=%d: %v", badLen, err)
		}
	}

	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()
	ep, _, _ := ring.Active()
	for _, badCTLen := range []int{0, 1, 32, mlkem.CiphertextSize768 - 1, mlkem.CiphertextSize768 + 1} {
		badCT := bytes.Repeat([]byte{0x02}, badCTLen)
		if _, _, err := ring.Decapsulate(ep, badCT); !errors.Is(err, ErrAnonPQEpochUnknown) {
			t.Fatalf("AnonPQKeyRing.Decapsulate accepted bad ct len=%d: err=%v", badCTLen, err)
		}
	}
}

// TestACVPMLKEM768CorruptedCiphertextImplicitRejectionAndNoReplayPollution verifies that
// single-bit ciphertext mutations trigger FIPS 203 implicit rejection -> constant-time MAC
// rejection on BOTH R4 OpenAnonymousAKEMIdentityPQ and full 1-RTT HLXA server handshake,
// with ZERO ReplayCache pollution (AUD-04).
func TestACVPMLKEM768CorruptedCiphertextImplicitRejectionAndNoReplayPollution(t *testing.T) {
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()
	ep, ekBytes, ok := ring.Active()
	if !ok {
		t.Fatal("ring has no active epoch")
	}

	srvSeed := bytes.Repeat([]byte{0x27}, 32)
	srvStatic, err := DeriveServerStaticKeyFromSeed(srvSeed)
	if err != nil {
		t.Fatalf("DeriveServerStaticKeyFromSeed: %v", err)
	}
	cliX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen cliX: %v", err)
	}
	ssES, err := cliX.ECDH(srvStatic.PublicKey())
	if err != nil {
		t.Fatalf("ecdh: %v", err)
	}
	uid := [8]byte{0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44}
	userSecret := "acvp-corrupted-ct-user-secret-0123456789abcdef"
	cliNonce := make([]byte, 32)
	_, _ = rand.Read(cliNonce)

	// 1. Direct R4 OpenAnonymousAKEMIdentityPQ corrupted-ct check (1-bit flips across ctPQ)
	pqID, err := SealAnonymousAKEMIdentityPQ(
		uid, []byte(userSecret), ssES, cliX.PublicKey().Bytes(),
		srvStatic.PublicKey().Bytes(), ep, ekBytes, cliNonce,
	)
	if err != nil {
		t.Fatalf("SealAnonymousAKEMIdentityPQ: %v", err)
	}
	lookup := func(id [8]byte) ([]byte, bool) {
		if id == uid {
			return []byte(userSecret), true
		}
		return nil, false
	}
	// Sanity: valid ctPQ opens cleanly
	gotUID, ok := OpenAnonymousAKEMIdentityPQ(pqID, ring, ssES, cliX.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup)
	if !ok || gotUID != uid {
		t.Fatalf("valid PQMaskedIdentity failed to open: ok=%v uid=%x", ok, gotUID)
	}
	// Mutate 1 bit at start, middle, and end of ctPQ -> FIPS 203 implicit rejection MUST fail auth!
	for _, pos := range []int{0, 1, 543, mlkem.CiphertextSize768 - 1} {
		corrupt := pqID
		corrupt.CTPQ = append([]byte(nil), pqID.CTPQ...)
		corrupt.CTPQ[pos] ^= 0x01
		// Confirm underlying stdlib performs FIPS 203 implicit rejection (returns pseudorandom ss, nil err)
		ssBad, _, derr := ring.Decapsulate(ep, corrupt.CTPQ)
		if derr != nil || len(ssBad) != mlkem.SharedKeySize {
			t.Fatalf("expected FIPS 203 implicit rejection (32B key, nil err) at pos=%d, got len=%d err=%v", pos, len(ssBad), derr)
		}
		if _, opened := OpenAnonymousAKEMIdentityPQ(corrupt, ring, ssES, cliX.PublicKey().Bytes(), srvStatic.PublicKey().Bytes(), cliNonce, lookup); opened {
			t.Fatalf("ePrint 2026/3388 VIOLATION: corrupted ctPQ (pos=%d) unexpectedly authenticated!", pos)
		}
	}

	// 2. Full 1-RTT HLXA wire handshake with corrupted ctPQ -> server rejects AND ReplayCache stays empty!
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	rc := fep.NewReplayCache()
	srvErrCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(sConn, "", rc, Options{
			ServerStaticSeed:         srvSeed,
			RequireExplicitServerKey: true,
			AnonPQRing:               ring,
			AnonUserLookup: func(id [8]byte) (string, bool) {
				if id == uid {
					return userSecret, true
				}
				return "", false
			},
			DisableSPQR:         true,
			DisableCellQuantize: true,
		})
		srvErrCh <- err
	}()

	// Build a valid HLXA Flight 1, then flip 1 bit inside maskedPQID (which flips 1 bit of ctPQ upon unmasking!)
	userPSKKey := derivePSKKey(userSecret)
	cliPQ, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("gen cliPQ: %v", err)
	}
	ekWire, err := KemeleonEncodeEK768Checked(cliPQ.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatalf("KemeleonEncodeEK768Checked: %v", err)
	}
	pqWire, err := MarshalPQMaskedIdentity(pqID)
	if err != nil {
		t.Fatalf("MarshalPQMaskedIdentity: %v", err)
	}
	// Flip 1 bit inside ctPQ field (offset 8 + 42) BEFORE masking so server unmasks a corrupted ctPQ!
	pqWire[8+42] ^= 0x80

	hsPad := 32
	plainBody := make([]byte, 4+8+2+1+len(ekWire)+hsPad)
	copy(plainBody[0:4], magicV82AnonPQ)
	binary.BigEndian.PutUint64(plainBody[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plainBody[12:14], uint16(hsPad))
	plainBody[14] = cipherChaCha20Poly1305
	copy(plainBody[15:15+len(ekWire)], ekWire)

	srvStaticPubBytes := srvStatic.PublicKey().Bytes()
	cliPubXBytes := cliX.PublicKey().Bytes()

	pubMask := blake3XOF(srvStaticPubBytes, 32, []byte("helix-hlxa-pubx-v82"), cliNonce)
	maskedPubX := make([]byte, 32)
	xorBytes(maskedPubX, cliPubXBytes, pubMask)

	idMask := blake3XOF(ssES, len(pqWire), []byte("helix-hlxa-id-v82"), cliNonce, cliPubXBytes, srvStaticPubBytes)
	maskedID := make([]byte, len(pqWire))
	xorBytes(maskedID, pqWire, idMask)

	c2sMask := blake3XOF(userPSKKey[:], len(plainBody), []byte("helix-hlxa-c2s-v82"), cliNonce, pqID.AuthTag[:])
	maskedBody := make([]byte, len(plainBody))
	xorBytes(maskedBody, plainBody, c2sMask)

	cliAuth := blake3KeyedLenPrefixed(
		userPSKKey[:], "helix-cli-auth-hlxa",
		ssES, cliPubXBytes, srvStaticPubBytes, pqWire, ekWire, plainBody, cliNonce, nil,
	)

	var frame []byte
	frame = append(frame, cliNonce...)
	frame = append(frame, maskedPubX...)
	frame = append(frame, maskedID...)
	frame = append(frame, maskedBody...)
	frame = append(frame, cliAuth[:]...)

	_ = cConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = cConn.Write(frame)
	_ = cConn.Close()

	select {
	case serr := <-srvErrCh:
		if serr == nil {
			t.Fatal("HLXA server MUST reject corrupted ctPQ Flight 1!")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HLXA server hung on corrupted ctPQ Flight 1")
	}

	// AUD-04 invariant: failed auth MUST NOT pollute ReplayCache!
	var rkey [16]byte
	copy(rkey[:], cliNonce[:16])
	if !rc.CheckAndAdd(rkey) {
		t.Fatal("AUD-04 VIOLATION: rejected corrupted-ctPQ HLXA Flight 1 polluted ReplayCache!")
	}
}

// TestACVPMLKEM768KemeleonBoundaryAndClientImplicitRejection verifies:
//   1. KemeleonEncodeEK768Checked rejects out-of-range ML-KEM-768 coefficients (>= q=3329) fail-closed.
//   2. KemeleonDecodeEK768 on extremal wire inputs (all-0xFF, all-0x00) is panic-free and always
//      produces a canonical [0..3328] FIPS 203 key accepted by mlkem.NewEncapsulationKey768.
//   3. A 1-bit flip in ServerHello ctPQ during HLX9 triggers FIPS 203 implicit rejection on the
//      client and fails closed on srvConfirm verification!
func TestACVPMLKEM768KemeleonBoundaryAndClientImplicitRejection(t *testing.T) {
	// 1. KemeleonEncodeEK768Checked rejects out-of-range coefficients (>= 3329) fail-closed.
	badEK := buildMutatedMLKEM768EK(t, 7, 3329, 4095)
	if _, err := KemeleonEncodeEK768Checked(badEK); err == nil {
		t.Fatal("ePrint 2026/3388 VIOLATION: KemeleonEncodeEK768Checked accepted coeff >= 3329!")
	}

	// 2. KemeleonDecodeEK768 on extremal wire bytes (all-0xFF and all-0x00) never panics and yields valid FIPS 203 EK.
	for _, fill := range []byte{0x00, 0xFF, 0xA5} {
		rawWire := bytes.Repeat([]byte{fill}, mlkem.EncapsulationKeySize768)
		dec := KemeleonDecodeEK768(rawWire)
		if _, err := mlkem.NewEncapsulationKey768(dec); err != nil {
			t.Fatalf("KemeleonDecodeEK768(fill=0x%02x) produced invalid FIPS 203 EK: %v", fill, err)
		}
	}

	// 3. Full HLX9 handshake with a MITM flipping 1 bit in ServerHello's masked ctPQ:
	//    Client MUST fail closed (implicit rejection produces wrong ssPQ -> srvConfirm MAC fails!).
	const psk = "acvp-hlx9-corrupt-ct-psk-0123456789abcdef"
	srvSeed := bytes.Repeat([]byte{0x29}, 32)
	srvPub, err := DeriveServerStaticPubFromSeed(srvSeed)
	if err != nil {
		t.Fatalf("DeriveServerStaticPubFromSeed: %v", err)
	}

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	// MITM wrapper on server writes: flips 1 bit inside ServerHello ctPQ region (offset 34+32+10 = 76)
	corruptSrv := &flipOnceWriter{ReadWriteCloser: sRaw, targetOffset: 76}

	srvErrCh := make(chan error, 1)
	go func() {
		st, serr := ServerHandshake(corruptSrv, psk, fep.NewReplayCache(), Options{
			ServerStaticSeed:         srvSeed,
			RequireExplicitServerKey: true,
			DisableSPQR:              true,
			DisableCellQuantize:      true,
		})
		if st != nil {
			_ = st.Close()
		}
		srvErrCh <- serr
	}()

	cliSt, cliErr := ClientHandshake(cRaw, psk, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		DisableSPQR:              true,
		DisableCellQuantize:      true,
		DisableCompactInit:       true,
	})
	if cliSt != nil {
		_ = cliSt.Close()
	}
	if cliErr == nil {
		t.Fatal("ePrint 2026/3388 VIOLATION: HLX9 client accepted ServerHello with corrupted ctPQ!")
	}
	<-srvErrCh
}

type flipOnceWriter struct {
	io.ReadWriteCloser
	targetOffset int
	written      int
	flipped      bool
}

func (f *flipOnceWriter) Write(p []byte) (int, error) {
	if !f.flipped && f.targetOffset >= f.written && f.targetOffset < f.written+len(p) {
		cp := append([]byte(nil), p...)
		cp[f.targetOffset-f.written] ^= 0x04
		f.flipped = true
		f.written += len(p)
		return f.ReadWriteCloser.Write(cp)
	}
	f.written += len(p)
	return f.ReadWriteCloser.Write(p)
}
