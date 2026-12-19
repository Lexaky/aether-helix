package helix_crypto

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
)

// =============================================================================
// R4-wire: Post-Quantum Forward-Secret Anonymous Multi-User Wire Protocol
//
// Provides:
//   1. Canonical fixed-size wire codecs for PQMaskedIdentity:
//        - PQMaskedIdentityWireLen        = 1120B ([epoch(8B)][ctPQ(1088B)][maskedUID(8B)][authTag(16B)])
//        - PQMaskedIdentityWithPubWireLen = 1152B ([epoch(8B)][ephemPub(32B)][ctPQ(1088B)][maskedUID(8B)][authTag(16B)])
//   2. Canonical 1-RTT "HLXA" Anonymous PQ Multi-User Handshake:
//        - Eliminates reliance on outer classical 32B Reality SessionID or public-key XHTTP UID masking.
//        - Flight 1 carries zero plaintext headers:
//            [cliNonce(32B)]
//            [maskedCliPubX(32B)]   = cliPubX XOR BLAKE3-XOF(srvStaticPub, "helix-hlxa-pubx-v82", cliNonce)
//            [maskedPQID(1120B)]    = pqIDWire XOR BLAKE3-XOF(ssES, "helix-hlxa-id-v82", cliNonce, cliPubX, srvStaticPub)
//            [maskedBody(1199+pad)] = ("HLXA" || ts || hsPad || flags|cipher || ekWire || appData+pad)
//                                      XOR BLAKE3-XOF(userPSKKey, "helix-hlxa-c2s-v82", cliNonce, pqID.AuthTag)
//            [cliAuth(32B)]         = BLAKE3-LP(userPSKKey, "helix-cli-auth-hlxa",
//                                      ssES, cliPubX, srvStaticPub, pqIDWire, ekWire, plainBody, cliNonce, cb)
//        - Server resolves (uid, userSecret) in O(1) via OpenAnonymousAKEMIdentityPQ against its
//          epoch-rotated AnonPQKeyRing, verifies cliAuth in constant time, checks ReplayCache strictly
//          AFTER auth (AUD-04), fires OnUserAuthenticated + OnHandshakePayload, and completes the
//          canonical HLX9 X-Wing ServerHello binding the ENTIRE HLXA Flight 1 into the transcript!
// =============================================================================

const (
	magicV82AnonPQ = "HLXA"

	// PQMaskedIdentityWireLen is the exact wire size of a serialized PQMaskedIdentity (1120B).
	PQMaskedIdentityWireLen = 8 + mlkem.CiphertextSize768 + 8 + 16

	// PQMaskedIdentityWithPubWireLen is the exact wire size including a 32B X25519 ephemeral pubkey (1152B).
	PQMaskedIdentityWithPubWireLen = 8 + 32 + mlkem.CiphertextSize768 + 8 + 16
)

var (
	// ErrInvalidPQIdentityWire is returned when a wire-encoded R4 PQMaskedIdentity has invalid framing.
	ErrInvalidPQIdentityWire = errors.New("helix_crypto: invalid R4 PQMaskedIdentity wire encoding")
)

// MarshalPQMaskedIdentity encodes a PQMaskedIdentity into its canonical 1120-byte wire form.
func MarshalPQMaskedIdentity(id PQMaskedIdentity) ([]byte, error) {
	if id.Epoch == 0 || len(id.CTPQ) != mlkem.CiphertextSize768 {
		return nil, ErrInvalidPQIdentityWire
	}
	out := make([]byte, PQMaskedIdentityWireLen)
	binary.BigEndian.PutUint64(out[0:8], id.Epoch)
	copy(out[8:8+mlkem.CiphertextSize768], id.CTPQ)
	off := 8 + mlkem.CiphertextSize768
	copy(out[off:off+8], id.MaskedUID[:])
	copy(out[off+8:off+24], id.AuthTag[:])
	return out, nil
}

// UnmarshalPQMaskedIdentity parses an exact 1120-byte canonical wire-encoded PQMaskedIdentity.
func UnmarshalPQMaskedIdentity(raw []byte) (PQMaskedIdentity, error) {
	var id PQMaskedIdentity
	if len(raw) != PQMaskedIdentityWireLen {
		return id, ErrInvalidPQIdentityWire
	}
	ep := binary.BigEndian.Uint64(raw[0:8])
	if ep == 0 {
		return id, ErrInvalidPQIdentityWire
	}
	id.Epoch = ep
	id.CTPQ = append([]byte(nil), raw[8:8+mlkem.CiphertextSize768]...)
	off := 8 + mlkem.CiphertextSize768
	copy(id.MaskedUID[:], raw[off:off+8])
	copy(id.AuthTag[:], raw[off+8:off+24])
	return id, nil
}

// MarshalPQMaskedIdentityWithPub encodes (epoch, 32B ephemPub, 1088B ctPQ, 8B maskedUID, 16B authTag)
// into a fixed 1152-byte wire envelope (used by XHTTP R4 Bearer authentication).
func MarshalPQMaskedIdentityWithPub(id PQMaskedIdentity, ephemPub []byte) ([]byte, error) {
	if id.Epoch == 0 || len(ephemPub) != 32 || len(id.CTPQ) != mlkem.CiphertextSize768 {
		return nil, ErrInvalidPQIdentityWire
	}
	out := make([]byte, PQMaskedIdentityWithPubWireLen)
	binary.BigEndian.PutUint64(out[0:8], id.Epoch)
	copy(out[8:40], ephemPub)
	copy(out[40:40+mlkem.CiphertextSize768], id.CTPQ)
	off := 40 + mlkem.CiphertextSize768
	copy(out[off:off+8], id.MaskedUID[:])
	copy(out[off+8:off+24], id.AuthTag[:])
	return out, nil
}

// UnmarshalPQMaskedIdentityWithPub parses an exact 1152-byte wire envelope into (PQMaskedIdentity, 32B ephemPub).
func UnmarshalPQMaskedIdentityWithPub(raw []byte) (PQMaskedIdentity, []byte, error) {
	var id PQMaskedIdentity
	if len(raw) != PQMaskedIdentityWithPubWireLen {
		return id, nil, ErrInvalidPQIdentityWire
	}
	ep := binary.BigEndian.Uint64(raw[0:8])
	if ep == 0 {
		return id, nil, ErrInvalidPQIdentityWire
	}
	ephemPub := append([]byte(nil), raw[8:40]...)
	id.Epoch = ep
	id.CTPQ = append([]byte(nil), raw[40:40+mlkem.CiphertextSize768]...)
	off := 40 + mlkem.CiphertextSize768
	copy(id.MaskedUID[:], raw[off:off+8])
	copy(id.AuthTag[:], raw[off+8:off+24])
	return id, ephemPub, nil
}

// clientHandshakeV82AnonPQ executes the R4-wire "HLXA" 1-RTT PQ forward-secret anonymous multi-user handshake.
func clientHandshakeV82AnonPQ(raw io.ReadWriteCloser, userSecret string, opts Options) (*Stream, error) {
	t0 := time.Now()
	if opts.AnonPQUserID == ([8]byte{}) || opts.AnonPQEpoch == 0 || len(opts.AnonPQEK) != mlkem.EncapsulationKeySize768 {
		return nil, ErrAnonPQInvalidEK
	}
	if userSecret == "" {
		return nil, errors.New("helix hlxa: empty user secret")
	}
	if len(opts.HandshakePayload) > maxHandshakePayload {
		return nil, fmt.Errorf("helix hlxa handshake payload %d exceeds max %d", len(opts.HandshakePayload), maxHandshakePayload)
	}

	userPSKKey := derivePSKKey(userSecret)
	defer wipe(userPSKKey[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}
	srvStaticPub, err := resolveClientServerStaticPub(userSecret, opts)
	if err != nil {
		return nil, fmt.Errorf("helix hlxa server static pub: %w", err)
	}
	srvStaticPubBytes := srvStaticPub.Bytes()

	cliX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES, err := cliX.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES)
	cliPubXBytes := cliX.PublicKey().Bytes()

	cliPQ, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ekRawBytes := cliPQ.EncapsulationKey().Bytes()
	ekWire, err := KemeleonEncodeEK768Checked(ekRawBytes)
	if err != nil {
		return nil, fmt.Errorf("helix hlxa kemeleon encode: %w", err)
	}

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}

	pqID, err := SealAnonymousAKEMIdentityPQ(
		opts.AnonPQUserID, []byte(userSecret), ssES, cliPubXBytes, srvStaticPubBytes,
		opts.AnonPQEpoch, opts.AnonPQEK, cliNonce[:],
	)
	if err != nil {
		return nil, fmt.Errorf("helix hlxa seal pq identity: %w", err)
	}
	pqIDWire, err := MarshalPQMaskedIdentity(pqID)
	if err != nil {
		return nil, err
	}

	cipherID := selectPreferredCipher(opts)
	profile := morph.NormalizeProfile(opts.StealthProfile)
	hasAppData := len(opts.HandshakePayload) > 0
	minCliPad := 0
	if hasAppData {
		minCliPad = 2 + len(opts.HandshakePayload)
	}

	const baseCliMsgLen = 32 + 32 + PQMaskedIdentityWireLen + 15 + mlkem.EncapsulationKeySize768 + 32
	hsPad := randRange(max(minHSPad, minCliPad), max(maxHSPad, minCliPad+64))
	var morpher *morph.StreamMorpher
	var cliSplits []int
	if !opts.DisableCellQuantize {
		morpher = morph.NewStreamMorpherWithProfile(true, profile)
		hsPad, cliSplits = morpher.HandshakeRecordPlanWithMinPad(true, baseCliMsgLen, minCliPad)
	}

	plainLen := 15 + len(ekWire) + hsPad
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	copy(plainBody[0:4], magicV82AnonPQ)
	binary.BigEndian.PutUint64(plainBody[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plainBody[12:14], uint16(hsPad))
	plainBody[14] = cipherID
	if hasAppData {
		plainBody[14] |= flagHSAppData
	}
	copy(plainBody[15:15+len(ekWire)], ekWire)
	padOff := 15 + len(ekWire)
	if hasAppData {
		binary.BigEndian.PutUint16(plainBody[padOff:padOff+2], uint16(len(opts.HandshakePayload)))
		copy(plainBody[padOff+2:padOff+2+len(opts.HandshakePayload)], opts.HandshakePayload)
		if remPad := hsPad - (2 + len(opts.HandshakePayload)); remPad > 0 {
			_, _ = rand.Read(plainBody[padOff+2+len(opts.HandshakePayload):])
		}
	} else if hsPad > 0 {
		_, _ = rand.Read(plainBody[padOff:])
	}

	pubXMask := blake3XOF(srvStaticPubBytes, 32, []byte("helix-hlxa-pubx-v82"), cliNonce[:])
	pqIDMask := blake3XOF(ssES, PQMaskedIdentityWireLen, []byte("helix-hlxa-id-v82"), cliNonce[:], cliPubXBytes, srvStaticPubBytes)
	defer wipe(pqIDMask)
	c2sMask := blake3XOF(userPSKKey[:], plainLen, []byte("helix-hlxa-c2s-v82"), cliNonce[:], pqID.AuthTag[:])
	defer wipe(c2sMask)
	authTag := blake3KeyedLenPrefixed(
		userPSKKey[:], "helix-cli-auth-hlxa",
		ssES, cliPubXBytes, srvStaticPubBytes, pqIDWire, ekWire, plainBody, cliNonce[:], cb,
	)

	cliMsg := make([]byte, 32+32+PQMaskedIdentityWireLen+plainLen+32)
	copy(cliMsg[0:32], cliNonce[:])
	xorBytes(cliMsg[32:64], cliPubXBytes, pubXMask)
	xorBytes(cliMsg[64:64+PQMaskedIdentityWireLen], pqIDWire, pqIDMask)
	bodyStart := 64 + PQMaskedIdentityWireLen
	xorBytes(cliMsg[bodyStart:bodyStart+plainLen], plainBody, c2sMask)
	copy(cliMsg[bodyStart+plainLen:], authTag[:])

	if err := writeFragmentedSplits(raw, cliMsg, cliSplits); err != nil {
		return nil, fmt.Errorf("helix hlxa client write hello: %w", err)
	}

	var srvHdr [34]byte
	if _, err := io.ReadFull(raw, srvHdr[:]); err != nil {
		return nil, fmt.Errorf("helix hlxa read server prefix: %w", err)
	}
	srvNonce := srvHdr[:32]
	padLenMask := blake3XOF(userPSKKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce[:], srvNonce)
	var unmaskedPad [2]byte
	xorBytes(unmaskedPad[:], srvHdr[32:34], padLenMask)
	srvPad := int(binary.BigEndian.Uint16(unmaskedPad[:]))
	if srvPad > 8192 {
		return nil, fmt.Errorf("helix hlxa invalid server pad %d", srvPad)
	}

	srvPlainLen := 32 + mlkem.CiphertextSize768 + srvPad
	srvRest := make([]byte, srvPlainLen+32)
	if _, err := io.ReadFull(raw, srvRest); err != nil {
		return nil, fmt.Errorf("helix hlxa read server hello: %w", err)
	}
	maskedSrvBody := srvRest[:srvPlainLen]
	srvConfirm := srvRest[srvPlainLen:]

	s2cMask := blake3XOF(userPSKKey[:], srvPlainLen, []byte("helix-obfukem-s2c-v5"), cliNonce[:], srvNonce)
	defer wipe(s2cMask)
	srvBody := make([]byte, srvPlainLen)
	defer wipe(srvBody)
	xorBytes(srvBody, maskedSrvBody, s2cMask)

	srvPubX, err := ecdh.X25519().NewPublicKey(srvBody[:32])
	if err != nil {
		return nil, fmt.Errorf("helix hlxa invalid server x25519: %w", err)
	}
	ctPQ := srvBody[32 : 32+mlkem.CiphertextSize768]
	ssEE, err := cliX.ECDH(srvPubX)
	if err != nil {
		return nil, fmt.Errorf("helix hlxa x25519 ecdh: %w", err)
	}
	ssPQ, err := cliPQ.Decapsulate(ctPQ)
	if err != nil {
		wipe(ssEE)
		return nil, fmt.Errorf("helix hlxa mlkem768 decaps: %w", err)
	}
	defer wipe(ssEE)
	defer wipe(ssPQ)

	master, c2sKey, s2cKey, resSecret, wantConfirm, kerr := deriveXWingSessionKeys(
		true, userPSKKey, ssPQ, ssEE, ssES, ctPQ, ekRawBytes,
		cliPubXBytes, srvPubX.Bytes(), srvStaticPubBytes, cb, cliMsg, srvHdr[:], maskedSrvBody,
	)
	if kerr != nil {
		return nil, kerr
	}
	if subtle.ConstantTimeCompare(srvConfirm, wantConfirm[:]) != 1 {
		wipe(master[:])
		wipe(c2sKey[:])
		wipe(s2cKey[:])
		wipe(resSecret[:])
		return nil, errors.New("helix hlxa server confirm/CMT-4 mismatch (possible MITM!)")
	}

	var peerPayload []byte
	if hasAppData {
		if srvPad < 2 {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, errors.New("helix hlxa truncated server handshake payload")
		}
		srvPadBuf := srvBody[32+mlkem.CiphertextSize768:]
		appLen := int(binary.BigEndian.Uint16(srvPadBuf[:2]))
		if appLen > srvPad-2 || appLen > maxHandshakePayload {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, fmt.Errorf("helix hlxa invalid server handshake payload len %d", appLen)
		}
		if appLen > 0 {
			peerPayload = append([]byte(nil), srvPadBuf[2:2+appLen]...)
		}
	}

	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, true, cipherID, c2sKey, s2cKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         "Helix-v8.2(HLXA/R4-PQAnonFS+X-Wing:X25519+Kemeleon-ML-KEM-768)",
		PQAnonFS:       true,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(profile),
	})
	if err != nil {
		wipe(master[:])
		return nil, err
	}
	st.setSessionMaster(master)
	st.setChannelBinding(cb)
	st.setAuthenticatedUser(opts.AnonPQUserID)
	st.peerHSPayload = peerPayload
	return st, nil
}

// serverHandshakeV82AnonPQ authenticates an incoming R4-wire "HLXA" handshake against the server's
// AnonPQKeyRing in O(1), enforces replay protection strictly after authentication, and completes
// the canonical X-Wing session key exchange.
func serverHandshakeV82AnonPQ(
	raw io.ReadWriteCloser,
	srvStaticKey *ecdh.PrivateKey,
	rc *fep.ReplayCache,
	cb []byte,
	prefix [47]byte,
	opts Options,
	t0 time.Time,
) (*Stream, [16]byte, bool, error) {
	if opts.AnonPQRing == nil || opts.AnonUserLookup == nil {
		return nil, [16]byte{}, false, errors.New("helix hlxa: server PQ anonymity ring or user lookup unavailable")
	}

	cliNonce := prefix[:32]
	srvStaticPubBytes := srvStaticKey.PublicKey().Bytes()

	// Read remaining 17B of maskedCliPubX + 1120B of maskedPQID + 15B of masked inner header
	const headTailLen = 17 + PQMaskedIdentityWireLen + 15
	headTail := make([]byte, headTailLen)
	if _, err := io.ReadFull(raw, headTail); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa server read identity envelope: %w", err)
	}

	var maskedCliPubX [32]byte
	copy(maskedCliPubX[0:15], prefix[32:47])
	copy(maskedCliPubX[15:32], headTail[0:17])
	maskedPQID := headTail[17 : 17+PQMaskedIdentityWireLen]
	maskedInnerHdr := headTail[17+PQMaskedIdentityWireLen : headTailLen]

	pubXMask := blake3XOF(srvStaticPubBytes, 32, []byte("helix-hlxa-pubx-v82"), cliNonce)
	var cliPubXBytes [32]byte
	xorBytes(cliPubXBytes[:], maskedCliPubX[:], pubXMask)

	cliPubX, err := ecdh.X25519().NewPublicKey(cliPubXBytes[:])
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa invalid client x25519: %w", err)
	}
	ssES, err := srvStaticKey.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssES)
	if isAllZeroConstantTime(ssES) {
		return nil, [16]byte{}, false, ErrZeroSharedSecret
	}

	pqIDMask := blake3XOF(ssES, PQMaskedIdentityWireLen, []byte("helix-hlxa-id-v82"), cliNonce, cliPubXBytes[:], srvStaticPubBytes)
	defer wipe(pqIDMask)
	pqIDWire := make([]byte, PQMaskedIdentityWireLen)
	defer wipe(pqIDWire)
	xorBytes(pqIDWire, maskedPQID, pqIDMask)

	pqID, err := UnmarshalPQMaskedIdentity(pqIDWire)
	if err != nil {
		return nil, [16]byte{}, false, err
	}

	var resolvedSecret string
	uid, ok := OpenAnonymousAKEMIdentityPQ(
		pqID, opts.AnonPQRing, ssES, cliPubXBytes[:], srvStaticPubBytes, cliNonce,
		func(cand [8]byte) ([]byte, bool) {
			sec, found := opts.AnonUserLookup(cand)
			if !found || sec == "" {
				return nil, false
			}
			resolvedSecret = sec
			return []byte(sec), true
		},
	)
	if !ok || resolvedSecret == "" {
		return nil, [16]byte{}, false, errors.New("helix hlxa anonymous PQ user auth failed")
	}

	userPSKKey := derivePSKKey(resolvedSecret)
	defer wipe(userPSKKey[:])

	hdrMask := blake3XOF(userPSKKey[:], 15, []byte("helix-hlxa-c2s-v82"), cliNonce, pqID.AuthTag[:])
	var innerHdr [15]byte
	xorBytes(innerHdr[:], maskedInnerHdr, hdrMask)
	if string(innerHdr[0:4]) != magicV82AnonPQ {
		return nil, [16]byte{}, false, errors.New("helix hlxa invalid inner magic")
	}
	tsSec := int64(binary.BigEndian.Uint64(innerHdr[4:12]))
	hsPad := int(binary.BigEndian.Uint16(innerHdr[12:14]))
	if hsPad > 2048 {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa bad hsPad %d", hsPad)
	}
	nowSec := time.Now().Unix()
	if nowSec-tsSec > maxClockSkewSec || tsSec-nowSec > maxClockSkewSec {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa timestamp skew rejected (%ds)", nowSec-tsSec)
	}
	hasAppData := (innerHdr[14] & flagHSAppData) != 0
	cipherID := innerHdr[14] & cipherIDMask
	if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherXChaCha20 {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa invalid cipherID 0x%x", cipherID)
	}

	plainLen := 15 + mlkem.EncapsulationKeySize768 + hsPad
	bodyStart := 64 + PQMaskedIdentityWireLen
	cliMsg := make([]byte, bodyStart+plainLen+32)
	copy(cliMsg[0:47], prefix[:])
	copy(cliMsg[47:47+headTailLen], headTail)
	if _, err := io.ReadFull(raw, cliMsg[47+headTailLen:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa server read body: %w", err)
	}

	c2sMask := blake3XOF(userPSKKey[:], plainLen, []byte("helix-hlxa-c2s-v82"), cliNonce, pqID.AuthTag[:])
	defer wipe(c2sMask)
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	xorBytes(plainBody, cliMsg[bodyStart:bodyStart+plainLen], c2sMask)

	ekWire := plainBody[15 : 15+mlkem.EncapsulationKeySize768]
	cliAuth := cliMsg[bodyStart+plainLen:]
	wantAuth := blake3KeyedLenPrefixed(
		userPSKKey[:], "helix-cli-auth-hlxa",
		ssES, cliPubXBytes[:], srvStaticPubBytes, pqIDWire, ekWire, plainBody, cliNonce, cb,
	)
	if subtle.ConstantTimeCompare(cliAuth, wantAuth[:]) != 1 {
		return nil, [16]byte{}, false, errors.New("helix hlxa client auth tag mismatch")
	}

	// AUD-04: Record cliNonce in ReplayCache strictly AFTER both PQ-AKEM and full cliAuth succeed!
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], cliNonce[:16])
		if !rc.CheckAndAdd(rkey) {
			return nil, [16]byte{}, false, errors.New("helix hlxa replay rejected")
		}
	}

	if opts.OnUserAuthenticated != nil {
		if err := opts.OnUserAuthenticated(uid, resolvedSecret); err != nil {
			return nil, [16]byte{}, false, err
		}
	}

	var cliPayload []byte
	var srvAppPayload []byte
	if hasAppData {
		if hsPad < 2 {
			return nil, [16]byte{}, false, errors.New("helix hlxa truncated client handshake payload")
		}
		padBuf := plainBody[15+mlkem.EncapsulationKeySize768:]
		appLen := int(binary.BigEndian.Uint16(padBuf[:2]))
		if appLen > hsPad-2 || appLen > maxHandshakePayload {
			return nil, [16]byte{}, false, fmt.Errorf("helix hlxa invalid client handshake payload len %d", appLen)
		}
		if appLen > 0 {
			cliPayload = append([]byte(nil), padBuf[2:2+appLen]...)
		}
		if opts.OnHandshakePayload != nil {
			var herr error
			srvAppPayload, herr = opts.OnHandshakePayload(cliPayload)
			if herr != nil {
				return nil, [16]byte{}, false, herr
			}
			if len(srvAppPayload) > maxHandshakePayload {
				return nil, [16]byte{}, false, fmt.Errorf("helix hlxa server handshake payload %d exceeds max %d", len(srvAppPayload), maxHandshakePayload)
			}
		}
	}

	ekBytes := KemeleonDecodeEK768(ekWire)
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa invalid mlkem768 ek: %w", err)
	}
	srvX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	ssEE, err := srvX.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	ssPQ, ctPQ := ek.Encapsulate()
	defer wipe(ssEE)
	defer wipe(ssPQ)

	var srvNonce [32]byte
	if _, err := rand.Read(srvNonce[:]); err != nil {
		return nil, [16]byte{}, false, err
	}

	profile := morph.NormalizeProfile(opts.StealthProfile)
	var morpher *morph.StreamMorpher
	baseSrvMsgLen := 34 + 32 + len(ctPQ) + 32
	minSrvPad := 0
	if hasAppData {
		minSrvPad = 2 + len(srvAppPayload)
	}
	srvPad := randRange(max(32, minSrvPad), max(192, minSrvPad+64))
	var srvSplits []int
	if !opts.DisableCellQuantize {
		morpher = morph.NewStreamMorpherWithProfile(false, profile)
		srvPad, srvSplits = morpher.HandshakeRecordPlanWithMinPad(false, baseSrvMsgLen, minSrvPad)
	}

	var srvHdr [34]byte
	copy(srvHdr[:32], srvNonce[:])
	var rawPadLen [2]byte
	binary.BigEndian.PutUint16(rawPadLen[:], uint16(srvPad))
	padLenMask := blake3XOF(userPSKKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce, srvNonce[:])
	xorBytes(srvHdr[32:34], rawPadLen[:], padLenMask)

	srvPlain := make([]byte, 32+len(ctPQ)+srvPad)
	defer wipe(srvPlain)
	srvPubXBytes := srvX.PublicKey().Bytes()
	copy(srvPlain[:32], srvPubXBytes)
	copy(srvPlain[32:32+len(ctPQ)], ctPQ)
	srvPadOff := 32 + len(ctPQ)
	if hasAppData {
		binary.BigEndian.PutUint16(srvPlain[srvPadOff:srvPadOff+2], uint16(len(srvAppPayload)))
		if len(srvAppPayload) > 0 {
			copy(srvPlain[srvPadOff+2:srvPadOff+2+len(srvAppPayload)], srvAppPayload)
		}
		if remPad := srvPad - (2 + len(srvAppPayload)); remPad > 0 {
			_, _ = rand.Read(srvPlain[srvPadOff+2+len(srvAppPayload):])
		}
	} else if srvPad > 0 {
		_, _ = rand.Read(srvPlain[srvPadOff:])
	}
	s2cMask := blake3XOF(userPSKKey[:], len(srvPlain), []byte("helix-obfukem-s2c-v5"), cliNonce, srvNonce[:])
	defer wipe(s2cMask)
	maskedSrvBody := make([]byte, len(srvPlain))
	xorBytes(maskedSrvBody, srvPlain, s2cMask)

	master, c2sKey, s2cKey, resSecret, confirm, kerr := deriveXWingSessionKeys(
		true, userPSKKey, ssPQ, ssEE, ssES, ctPQ, ekBytes,
		cliPubXBytes[:], srvPubXBytes, srvStaticPubBytes, cb, cliMsg, srvHdr[:], maskedSrvBody,
	)
	if kerr != nil {
		return nil, [16]byte{}, false, kerr
	}

	srvMsg := make([]byte, 34+len(maskedSrvBody)+32)
	copy(srvMsg[0:34], srvHdr[:])
	copy(srvMsg[34:34+len(maskedSrvBody)], maskedSrvBody)
	copy(srvMsg[34+len(maskedSrvBody):], confirm[:])

	if err := writeFragmentedSplits(raw, srvMsg, srvSplits); err != nil {
		wipe(master[:])
		wipe(c2sKey[:])
		wipe(s2cKey[:])
		wipe(resSecret[:])
		return nil, [16]byte{}, false, fmt.Errorf("helix hlxa server write hello: %w", err)
	}

	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, false, cipherID, s2cKey, c2sKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         "Helix-v8.2(HLXA/R4-PQAnonFS+X-Wing:X25519+Kemeleon-ML-KEM-768)",
		PQAnonFS:       true,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(profile),
	})
	if err != nil {
		wipe(master[:])
		return nil, [16]byte{}, false, err
	}
	st.setSessionMaster(master)
	st.setChannelBinding(cb)
	st.setAuthenticatedUser(uid)
	st.peerHSPayload = cliPayload
	return st, [16]byte{}, false, nil
}
