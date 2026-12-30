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
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
	"time"
)

// =============================================================================
// FULL 1-RTT HANDSHAKE (Canonical "HLX9" X-Wing / "HLC9" Compact EKM+PQ)
// =============================================================================

func ClientHandshake(raw io.ReadWriteCloser, psk string, opts Options) (*Stream, error) {
	if opts.AnonPQUserID != ([8]byte{}) && opts.AnonPQEpoch > 0 && len(opts.AnonPQEK) == mlkem.EncapsulationKeySize768 {
		return clientHandshakeV82AnonPQ(raw, psk, opts)
	}
	return clientHandshakeV6(raw, psk, opts)
}

// =============================================================================
// 0-RTT RESUMPTION ("HLR7" canonical / "HLR6" legacy grace):
//   - N1 One-Time ML-KEM-768 Prekey + Ratcheted Fallback
//   - CR-09: PQLint-bound legMaster + ssES0/ssPQ0-mixed deriveRatchetResSecretV83
//   - XV-CP-05: HLR7 masks prefix with srvStaticPub & body with ssES0 so multi-user
//     HLXA/HLXB sessions resume cleanly over ZTB/Mail without outer AuthenticatedUser!
// =============================================================================

func ClientResume0RTT(raw io.ReadWriteCloser, psk string, sessionID [16]byte, resSecret [32]byte, opts Options) (*Stream, error) {
	if opts.PreferLegacyHLR6 {
		return clientResume0RTTV6(raw, psk, sessionID, resSecret, opts)
	}
	return clientResume0RTTV83(raw, psk, sessionID, resSecret, opts)
}

func clientResume0RTTV83(raw io.ReadWriteCloser, psk string, sessionID [16]byte, resSecret [32]byte, opts Options) (*Stream, error) {
	t0 := time.Now()
	defer wipe(resSecret[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}

	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, err
	}
	srvStaticPubBytes := srvStaticPub.Bytes()
	cliX0, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES0, err := cliX0.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES0)
	if isAllZeroConstantTime(ssES0) {
		return nil, ErrZeroSharedSecret
	}
	cliPubX0Bytes := cliX0.PublicKey().Bytes()

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}

	var hasPQPrekey byte
	var prekeyID [PrekeyIDSize]byte
	var prekeyIDSlice []byte
	var ekPQ0 []byte
	var ctPQ0 []byte
	var ssPQ0 []byte
	if opts.PrekeyPool != nil {
		if pk, ok := opts.PrekeyPool.Pop(); ok {
			// CR-09: Fail closed on malformed N1 prekey EK (never silently downgrade to classical-only!).
			ek, perr := mlkem.NewEncapsulationKey768(pk.EK)
			if perr != nil {
				return nil, fmt.Errorf("helix hlr7 invalid N1 prekey ek: %w", perr)
			}
			ssPQ0, ctPQ0 = ek.Encapsulate()
			defer wipe(ssPQ0)
			if isAllZeroConstantTime(ssPQ0) {
				return nil, ErrZeroSharedSecret
			}
			hasPQPrekey = 1
			prekeyID = pk.ID
			prekeyIDSlice = prekeyID[:]
			ekPQ0 = pk.EK
		}
	}

	cipherID := selectPreferredCipher(opts)
	hsPad := randRange(48, 256)
	var prePlain [15]byte
	defer wipe(prePlain[:])
	copy(prePlain[0:4], magicRes83)
	binary.BigEndian.PutUint64(prePlain[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(prePlain[12:14], uint16(hsPad))
	prePlain[14] = hasPQPrekey | (cipherID << 4)

	bodyLen := 16 + hsPad
	if hasPQPrekey == 1 {
		bodyLen += PrekeyIDSize + len(ctPQ0)
	}
	bodyPlain := make([]byte, bodyLen)
	defer wipe(bodyPlain)
	copy(bodyPlain[0:16], sessionID[:])
	off := 16
	if hasPQPrekey == 1 {
		copy(bodyPlain[off:off+PrekeyIDSize], prekeyID[:])
		off += PrekeyIDSize
		copy(bodyPlain[off:off+len(ctPQ0)], ctPQ0)
		off += len(ctPQ0)
	}
	if hsPad > 0 {
		_, _ = rand.Read(bodyPlain[off:])
	}

	hdrMask := blake3XOF(srvStaticPubBytes, 15, []byte("helix-hlr7-hdr-v83"), cliNonce[:])
	defer wipe(hdrMask)
	pubX0Mask := blake3XOF(srvStaticPubBytes, 32, []byte("helix-hlr7-pubx-v83"), cliNonce[:])
	defer wipe(pubX0Mask)
	bodyMask := blake3XOF(ssES0, bodyLen, []byte("helix-hlr7-body-v83"), cliNonce[:], cliPubX0Bytes, srvStaticPubBytes)
	defer wipe(bodyMask)

	hasPQFlag := [1]byte{hasPQPrekey}
	ticketAuth := blake3KeyedLenPrefixed(
		resSecret[:], "helix-0rtt-auth-v83",
		ssES0, ssPQ0, ctPQ0, prekeyIDSlice, ekPQ0, cliPubX0Bytes, srvStaticPubBytes, hasPQFlag[:], prePlain[:], bodyPlain, cliNonce[:], cb,
	)

	wire := make([]byte, 32+15+32+bodyLen+32)
	copy(wire[0:32], cliNonce[:])
	xorBytes(wire[32:47], prePlain[:], hdrMask)
	xorBytes(wire[47:79], cliPubX0Bytes, pubX0Mask)
	xorBytes(wire[79:79+bodyLen], bodyPlain, bodyMask)
	copy(wire[79+bodyLen:], ticketAuth[:])
	if _, err := raw.Write(wire); err != nil {
		return nil, fmt.Errorf("helix hlr7 0-rtt write: %w", err)
	}

	legMaster := blake3KeyedLenPrefixed(
		resSecret[:], "helix-0rtt-master-v83",
		ssES0, ssPQ0, ctPQ0, prekeyIDSlice, ekPQ0, cliPubX0Bytes, srvStaticPubBytes, hasPQFlag[:], sessionID[:], cliNonce[:], cb,
	)
	c2sKey := blake3KeyedLenPrefixed(legMaster[:], "helix-0rtt-c2s-v83", cliNonce[:])
	s2cKey := blake3KeyedLenPrefixed(legMaster[:], "helix-0rtt-s2c-v83", cliNonce[:])
	nextRes := deriveRatchetResSecretV83(legMaster, resSecret, ssES0, ssPQ0, cliNonce[:])

	pqAlgo := "0RTT-HLR7-X25519-FS-Ratcheted"
	if hasPQPrekey == 1 {
		pqAlgo = "0RTT-HLR7-N1-OneTime-ML-KEM-768-PQFS"
	}
	st, err := newStream(raw, true, cipherID, c2sKey, s2cKey, nextRes, opts, HandshakeInfo{
		CipherSuite:    "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
		ZeroRTT:        true,
		ZeroRTTPQFS:    hasPQPrekey == 1,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(legMaster[:])
		return nil, err
	}
	st.setSessionMaster(legMaster)
	st.setChannelBinding(cb)
	return st, nil
}

func clientResume0RTTV6(raw io.ReadWriteCloser, psk string, sessionID [16]byte, resSecret [32]byte, opts Options) (*Stream, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])
	defer wipe(resSecret[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}

	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, err
	}
	cliX0, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES0, err := cliX0.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES0)

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}

	var hasPQPrekey byte
	var prekeyID [PrekeyIDSize]byte
	var ctPQ0 []byte
	var ssPQ0 []byte
	if opts.PrekeyPool != nil {
		if pk, ok := opts.PrekeyPool.Pop(); ok {
			ek, perr := mlkem.NewEncapsulationKey768(pk.EK)
			if perr != nil {
				return nil, fmt.Errorf("helix hlr6 invalid N1 prekey ek: %w", perr)
			}
			ssPQ0, ctPQ0 = ek.Encapsulate()
			defer wipe(ssPQ0)
			hasPQPrekey = 1
			prekeyID = pk.ID
		}
	}

	cipherID := selectPreferredCipher(opts)
	hsPad := randRange(48, 256)
	plainLen := 63 + hsPad
	if hasPQPrekey == 1 {
		plainLen += PrekeyIDSize + len(ctPQ0)
	}
	plain := make([]byte, plainLen)
	defer wipe(plain)
	copy(plain[0:4], magicRes51)
	binary.BigEndian.PutUint64(plain[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plain[12:14], uint16(hsPad))
	plain[14] = hasPQPrekey | (cipherID << 4)
	copy(plain[15:31], sessionID[:])
	copy(plain[31:63], cliX0.PublicKey().Bytes())
	off := 63
	if hasPQPrekey == 1 {
		copy(plain[off:off+PrekeyIDSize], prekeyID[:])
		off += PrekeyIDSize
		copy(plain[off:off+len(ctPQ0)], ctPQ0)
		off += len(ctPQ0)
	}
	if hsPad > 0 {
		_, _ = rand.Read(plain[off:])
	}

	mask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce[:])
	defer wipe(mask)
	ticketAuth := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-auth-v5"), ssES0, ssPQ0, plain, cliNonce[:])

	wire := make([]byte, 32+plainLen+32)
	copy(wire[0:32], cliNonce[:])
	xorBytes(wire[32:32+plainLen], plain, mask)
	copy(wire[32+plainLen:], ticketAuth[:])
	if _, err := raw.Write(wire); err != nil {
		return nil, fmt.Errorf("helix v5 0-rtt write: %w", err)
	}

	legMaster := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-master-v5"), ssES0, ssPQ0, sessionID[:], cliNonce[:])
	c2sKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-c2s-v5"), cliNonce[:])
	s2cKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-s2c-v5"), cliNonce[:])
	nextRes := deriveRatchetResSecret(resSecret, cliNonce[:])

	pqAlgo := "0RTT-X25519-FS-Ratcheted"
	if hasPQPrekey == 1 {
		pqAlgo = "0RTT-N1-OneTime-ML-KEM-768-PQFS"
	}
	st, err := newStream(raw, true, cipherID, c2sKey, s2cKey, nextRes, opts, HandshakeInfo{
		CipherSuite:    "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
		ZeroRTT:        true,
		ZeroRTTPQFS:    hasPQPrekey == 1,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(legMaster[:])
		return nil, err
	}
	st.setSessionMaster(legMaster) // AUD-24: always populate SessionMaster
	st.setChannelBinding(cb)
	return st, nil
}

// =============================================================================
// SERVER HANDSHAKE & 0-RTT ACCEPTOR ("HLX8", "HLX6", "HLR6")
// =============================================================================

func ServerHandshake(raw io.ReadWriteCloser, psk string, rc *fep.ReplayCache, opts Options) (*Stream, error) {
	st, _, _, err := ServerHandshakeOrResume(raw, psk, rc, nil, opts)
	return st, err
}

func ServerHandshakeOrResume(
	raw io.ReadWriteCloser,
	psk string,
	rc *fep.ReplayCache,
	lookupResume func([16]byte) ([32]byte, bool),
	opts Options,
) (*Stream, [16]byte, bool, error) {
	var multi func([16]byte) ([][32]byte, bool)
	if lookupResume != nil {
		multi = func(sid [16]byte) ([][32]byte, bool) {
			sec, ok := lookupResume(sid)
			if !ok {
				return nil, false
			}
			return [][32]byte{sec}, true
		}
	}
	return ServerHandshakeOrResumeMulti(raw, psk, rc, multi, opts)
}

// ServerHandshakeOrResumeMulti accepts a bounded ring of recent valid 0-RTT resumption secrets
// per session so in-flight SPQR or concurrent-leg ratchets never cause false 0-rtt auth failures.
// Replay immunity remains strictly enforced by ReplayCache (per-cliNonce) and one-time PrekeyStore.
func ServerHandshakeOrResumeMulti(
	raw io.ReadWriteCloser,
	psk string,
	rc *fep.ReplayCache,
	lookupResume func([16]byte) ([][32]byte, bool),
	opts Options,
) (*Stream, [16]byte, bool, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

	srvStaticKey, err := resolveServerStaticKey(psk, opts)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	prevSrvStaticKey, err := resolvePrevServerStaticKey(opts)
	if err != nil {
		return nil, [16]byte{}, false, err
	}

	// CODE-P0-01: Resolve RFC 5705 EKM channel binding ONCE up front before magic dispatch
	// so NO handshake path (HLX9, HLC9, HLXB, HLXA, HLR7, HLR6, or legacy) can bypass EKM!
	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	outerPQ := resolveOuterPQ(raw, opts)

	var prefix [47]byte
	if _, err := io.ReadFull(raw, prefix[:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 server read prefix: %w", err)
	}
	cliNonce := prefix[:32]
	nowSec := time.Now().Unix()

	// Try standard PSK-masked magic dispatch ("HLC9", "HLX9", legacy "HLR6", or fail-closed legacy) when psk != "".
	// Otherwise try "HLR7" (srvStaticPub-masked 0-RTT, works with psk=="" on ZTB/Mail HLXA/HLXB sessions!),
	// and finally R4-wire "HLXB"/"HLXA" PQ anonymous multi-user auth when AnonPQRing is configured.
	var prePlain [15]byte
	defer wipe(prePlain[:])
	var magic string
	var hsPad int
	var tsSec int64
	pskMagicValid := false
	if psk != "" {
		preMask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), cliNonce)
		xorBytes(prePlain[:], prefix[32:47], preMask)
		wipe(preMask)
		magic = string(prePlain[0:4])
		tsSec = int64(binary.BigEndian.Uint64(prePlain[4:12]))
		hsPad = int(binary.BigEndian.Uint16(prePlain[12:14]))
		isKnownMagic := magic == magicV76Compact || magic == magicV76XWing || magic == magicRes51 ||
			magic == magicV6 || magic == magicV7Compact || magic == magicV7XWing ||
			magic == magicV5 || magic == magicResV5 || magic == magicV51
		skewOK := checkTimestampSkew(nowSec, tsSec, maxClockSkewSec)
		if isKnownMagic && hsPad <= 2048 && skewOK {
			pskMagicValid = true
		} else if isKnownMagic && (opts.AnonPQRing == nil || (hsPad <= 2048 && tsSec > 1_577_836_800 && tsSec < 4_102_444_800)) {
			// CR-16: Preserve fast timestamp-skew/hsPad diagnostics even when AnonPQRing != nil
			// so skewed HLX9/HLC9/HLR6 clients never stall waiting for 1152B in serverHandshakeV82AnonPQ.
			if hsPad > 2048 {
				return nil, [16]byte{}, false, fmt.Errorf("helix v5 bad hsPad %d", hsPad)
			}
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 timestamp skew rejected (%ds)", nowSec-tsSec)
		}
	}
	if !pskMagicValid {
		// CR-09 + CR-11 + XV-CP-05: Try canonical "HLR7" 0-RTT masked with srvStaticPub (and PrevServerStaticSeed).
		// Works seamlessly with psk=="" or psk!=userSecret (ZTB v2 Bridge, Mail carrier, DisableLegacyPSK).
		staticKeys := []*ecdh.PrivateKey{srvStaticKey}
		if prevSrvStaticKey != nil {
			staticKeys = append(staticKeys, prevSrvStaticKey)
		}
		for _, sk := range staticKeys {
			candPub := sk.PublicKey().Bytes()
			h7Mask := blake3XOF(candPub, 15, []byte("helix-hlr7-hdr-v83"), cliNonce)
			var h7Plain [15]byte
			xorBytes(h7Plain[:], prefix[32:47], h7Mask)
			wipe(h7Mask)
			if string(h7Plain[0:4]) == magicRes83 {
				h7Ts := int64(binary.BigEndian.Uint64(h7Plain[4:12]))
				h7Pad := int(binary.BigEndian.Uint16(h7Plain[12:14]))
				h7Reserved := h7Plain[14] & 0x0E
				h7Cipher := h7Plain[14] >> 4
				validCipher := h7Cipher == cipherAES256GCM || h7Cipher == cipherChaCha20Poly1305 || h7Cipher == cipherAEGIS256
				if h7Pad <= 2048 && checkTimestampSkew(nowSec, h7Ts, maxClockSkewSec) {
					return serverResume0RTTV83(raw, sk, rc, cb, prefix, h7Plain, h7Pad, h7Ts, lookupResume, opts, t0)
				}
				if opts.AnonPQRing == nil || (h7Pad <= 2048 && h7Reserved == 0 && validCipher && h7Ts > 1_577_836_800 && h7Ts < 4_102_444_800) {
					wipe(h7Plain[:])
					if h7Pad > 2048 {
						return nil, [16]byte{}, false, fmt.Errorf("helix hlr7 bad hsPad %d", h7Pad)
					}
					return nil, [16]byte{}, false, fmt.Errorf("helix hlr7 timestamp skew rejected (%ds)", nowSec-h7Ts)
				}
			}
			wipe(h7Plain[:])
		}

		if opts.AnonPQRing != nil && opts.AnonUserLookup != nil {
			return serverHandshakeV82AnonPQ(raw, srvStaticKey, rc, cb, prefix, opts, t0)
		}
		if psk == "" {
			return nil, [16]byte{}, false, errors.New("helix server handshake: missing PSK and R4 AnonPQRing")
		}
		if hsPad > 2048 {
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 bad hsPad %d", hsPad)
		}
		if !checkTimestampSkew(nowSec, tsSec, maxClockSkewSec) {
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 timestamp skew rejected (%ds)", nowSec-tsSec)
		}
	}

	// -------------------- PATH 0: CANONICAL 1-RTT ("HLC9"/"HLX9") --------------------
	if magic == magicV76Compact {
		return serverHandshakeV7Compact(raw, pskKey, srvStaticKey, rc, cb, outerPQ, prefix, prePlain, hsPad, opts, t0)
	}
	if magic == magicV76XWing {
		return serverHandshakeV7XWing(raw, pskKey, srvStaticKey, rc, cb, prefix, prePlain, hsPad, opts, t0)
	}
	if magic == magicV6 {
		return nil, [16]byte{}, false, ErrPDKDisabled
	}
	if magic == magicV7Compact || magic == magicV7XWing || magic == magicV5 || magic == magicResV5 || magic == magicV51 {
		return nil, [16]byte{}, false, ErrLegacyHandshakeDisabled
	}

	// -------------------- PATH A: LEGACY GRACE 0-RTT RESUMPTION ("HLR6") --------------------
	if magic == magicRes51 {
		if opts.DisableLegacyHLR6Grace {
			return nil, [16]byte{}, false, ErrLegacyHandshakeDisabled
		}
		if lookupResume == nil {
			return nil, [16]byte{}, false, errors.New("helix 0-rtt resumption not enabled")
		}
		// CR-09: Reject nonzero reserved flag bits 0x0E!
		if (prePlain[14] & 0x0E) != 0 {
			return nil, [16]byte{}, false, errors.New("helix 0-rtt invalid reserved flag bits")
		}
		hasPQPrekey := prePlain[14] & 0x01
		cipherID := prePlain[14] >> 4
		if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherAEGIS256 {
			return nil, [16]byte{}, false, errors.New("helix invalid 0-rtt cipher")
		}
		plainLen := 63 + hsPad
		if hasPQPrekey == 1 {
			plainLen += PrekeyIDSize + mlkem.CiphertextSize768
		}
		restLen := (plainLen - 15) + 32
		rest := make([]byte, restLen)
		if _, err := io.ReadFull(raw, rest); err != nil {
			return nil, [16]byte{}, false, fmt.Errorf("helix server read 0-rtt body: %w", err)
		}
		fullMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce)
		defer wipe(fullMask)
		plain := make([]byte, plainLen)
		defer wipe(plain)
		copy(plain[:15], prePlain[:])
		xorBytes(plain[15:], rest[:plainLen-15], fullMask[15:])
		gotAuth := rest[plainLen-15:]

		var sid [16]byte
		copy(sid[:], plain[15:31])
		cliPubX0, err := ecdh.X25519().NewPublicKey(plain[31:63])
		if err != nil {
			return nil, [16]byte{}, false, fmt.Errorf("helix 0-rtt bad x25519: %w", err)
		}
		ssES0, err := srvStaticKey.ECDH(cliPubX0)
		if err != nil {
			return nil, [16]byte{}, false, err
		}
		defer wipe(ssES0)

		resCandidates, ok := lookupResume(sid)
		if !ok || len(resCandidates) == 0 {
			return nil, [16]byte{}, false, errors.New("helix 0-rtt unknown session")
		}
		defer func() {
			for i := range resCandidates {
				wipe(resCandidates[i][:])
			}
		}()

		// Peek prekey WITHOUT consuming it yet; verify wantAuth FIRST before mutating state.
		var ssPQ0 []byte
		var pid [PrekeyIDSize]byte
		if hasPQPrekey == 1 {
			if opts.PrekeyStore == nil {
				return nil, [16]byte{}, false, errors.New("helix N1 prekey store missing on server")
			}
			copy(pid[:], plain[63:63+PrekeyIDSize])
			ctPQ0 := plain[63+PrekeyIDSize : 63+PrekeyIDSize+mlkem.CiphertextSize768]
			ssPQ0, err = opts.PrekeyStore.DecapsulatePeekForSession(sid, pid, ctPQ0)
			if err != nil {
				return nil, [16]byte{}, false, err
			}
			defer wipe(ssPQ0)
		}

		var resSecret [32]byte
		matched := false
		for i := range resCandidates {
			cand := resCandidates[i]
			wantAuth := blake3KeyedWithOptionalCB(cand[:], cb, []byte("helix-0rtt-auth-v5"), ssES0, ssPQ0, plain, cliNonce)
			if subtle.ConstantTimeCompare(gotAuth, wantAuth[:]) == 1 && !matched {
				resSecret = cand
				matched = true
			}
		}
		// CR-11: Support §7.6 PrevServerStaticSeed dual-key fallback on HLR6 0-RTT!
		if !matched && prevSrvStaticKey != nil {
			if prevSS, eerr := prevSrvStaticKey.ECDH(cliPubX0); eerr == nil {
				for i := range resCandidates {
					cand := resCandidates[i]
					wantAuth := blake3KeyedWithOptionalCB(cand[:], cb, []byte("helix-0rtt-auth-v5"), prevSS, ssPQ0, plain, cliNonce)
					if subtle.ConstantTimeCompare(gotAuth, wantAuth[:]) == 1 && !matched {
						resSecret = cand
						copy(ssES0, prevSS)
						matched = true
					}
				}
				wipe(prevSS)
			}
		}
		defer wipe(resSecret[:])
		if !matched {
			return nil, [16]byte{}, false, errors.New("helix 0-rtt auth failed")
		}

		if hasPQPrekey == 1 {
			if !opts.PrekeyStore.Consume(pid) {
				return nil, [16]byte{}, false, errors.New("helix N1 prekey already consumed (0-RTT replay)")
			}
		}
		if rc != nil {
			var rkey [16]byte
			copy(rkey[:], cliNonce[:16])
			if !rc.CheckAndAddTimestamped(rkey, tsSec) {
				return nil, [16]byte{}, false, errors.New("helix 0-rtt replay rejected")
			}
		}

		legMaster := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-master-v5"), ssES0, ssPQ0, sid[:], cliNonce)
		c2sKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-c2s-v5"), cliNonce)
		s2cKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-s2c-v5"), cliNonce)
		nextRes := deriveRatchetResSecret(resSecret, cliNonce)

		pqAlgo := "0RTT-X25519-FS-Ratcheted"
		if hasPQPrekey == 1 {
			pqAlgo = "0RTT-N1-OneTime-ML-KEM-768-PQFS"
		}
		csName := "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR"
		st, err := newStream(raw, false, cipherID, s2cKey, c2sKey, nextRes, opts, HandshakeInfo{
			CipherSuite:    csName,
			PQAlgo:         pqAlgo,
			ZeroRTT:        true,
			ZeroRTTPQFS:    hasPQPrekey == 1,
			HandshakeMs:    time.Since(t0).Milliseconds(),
			ChannelBound:   len(cb) > 0,
			StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
		})
		if err != nil {
			wipe(legMaster[:])
			return nil, [16]byte{}, false, err
		}
		st.setSessionMaster(legMaster)
		st.setChannelBinding(cb)
		return st, sid, true, nil
	}

	return nil, [16]byte{}, false, errors.New("helix bad magic / PSK")
}

// serverResume0RTTV83 completes a canonical "HLR7" 0-RTT resumption (CR-09 + CR-11 + XV-CP-05).
func serverResume0RTTV83(
	raw io.ReadWriteCloser,
	srvStaticKey *ecdh.PrivateKey,
	rc *fep.ReplayCache,
	cb []byte,
	prefix [47]byte,
	prePlain [15]byte,
	hsPad int,
	tsSec int64,
	lookupResume func([16]byte) ([][32]byte, bool),
	opts Options,
	t0 time.Time,
) (*Stream, [16]byte, bool, error) {
	defer wipe(prePlain[:])
	if lookupResume == nil {
		return nil, [16]byte{}, false, errors.New("helix hlr7 0-rtt resumption not enabled")
	}
	// CR-09: Reject nonzero reserved flag bits 0x0E!
	if (prePlain[14] & 0x0E) != 0 {
		return nil, [16]byte{}, false, errors.New("helix hlr7 invalid reserved flag bits")
	}
	hasPQPrekey := prePlain[14] & 0x01
	cipherID := prePlain[14] >> 4
	if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherAEGIS256 {
		return nil, [16]byte{}, false, errors.New("helix hlr7 invalid 0-rtt cipher")
	}

	bodyLen := 16 + hsPad
	if hasPQPrekey == 1 {
		bodyLen += PrekeyIDSize + mlkem.CiphertextSize768
	}
	rest := make([]byte, 32+bodyLen+32)
	if _, err := io.ReadFull(raw, rest); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlr7 server read 0-rtt body: %w", err)
	}

	cliNonce := prefix[:32]
	srvStaticPubBytes := srvStaticKey.PublicKey().Bytes()

	pubX0Mask := blake3XOF(srvStaticPubBytes, 32, []byte("helix-hlr7-pubx-v83"), cliNonce)
	defer wipe(pubX0Mask)
	var cliPubX0Bytes [32]byte
	xorBytes(cliPubX0Bytes[:], rest[:32], pubX0Mask)

	cliPubX0, err := ecdh.X25519().NewPublicKey(cliPubX0Bytes[:])
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix hlr7 bad x25519: %w", err)
	}
	ssES0, err := srvStaticKey.ECDH(cliPubX0)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssES0)
	if isAllZeroConstantTime(ssES0) {
		return nil, [16]byte{}, false, ErrZeroSharedSecret
	}

	bodyMask := blake3XOF(ssES0, bodyLen, []byte("helix-hlr7-body-v83"), cliNonce, cliPubX0Bytes[:], srvStaticPubBytes)
	defer wipe(bodyMask)
	bodyPlain := make([]byte, bodyLen)
	defer wipe(bodyPlain)
	xorBytes(bodyPlain, rest[32:32+bodyLen], bodyMask)
	gotAuth := rest[32+bodyLen:]

	var sid [16]byte
	copy(sid[:], bodyPlain[0:16])

	resCandidates, ok := lookupResume(sid)
	if !ok || len(resCandidates) == 0 {
		return nil, [16]byte{}, false, errors.New("helix hlr7 unknown session")
	}
	defer func() {
		for i := range resCandidates {
			wipe(resCandidates[i][:])
		}
	}()

	var ssPQ0 []byte
	var ekPQ0 []byte
	var ctPQ0 []byte
	var pid [PrekeyIDSize]byte
	var pidSlice []byte
	if hasPQPrekey == 1 {
		if opts.PrekeyStore == nil {
			return nil, [16]byte{}, false, errors.New("helix hlr7 N1 prekey store missing on server")
		}
		copy(pid[:], bodyPlain[16:16+PrekeyIDSize])
		pidSlice = pid[:]
		ctPQ0 = bodyPlain[16+PrekeyIDSize : 16+PrekeyIDSize+mlkem.CiphertextSize768]
		ssPQ0, ekPQ0, err = opts.PrekeyStore.DecapsulatePeekForSessionWithEK(sid, pid, ctPQ0)
		if err != nil {
			return nil, [16]byte{}, false, err
		}
		defer wipe(ssPQ0)
		if isAllZeroConstantTime(ssPQ0) {
			return nil, [16]byte{}, false, ErrZeroSharedSecret
		}
	}

	hasPQFlag := [1]byte{hasPQPrekey}
	var resSecret [32]byte
	matched := false
	for i := range resCandidates {
		cand := resCandidates[i]
		wantAuth := blake3KeyedLenPrefixed(
			cand[:], "helix-0rtt-auth-v83",
			ssES0, ssPQ0, ctPQ0, pidSlice, ekPQ0, cliPubX0Bytes[:], srvStaticPubBytes, hasPQFlag[:], prePlain[:], bodyPlain, cliNonce, cb,
		)
		if subtle.ConstantTimeCompare(gotAuth, wantAuth[:]) == 1 && !matched {
			resSecret = cand
			matched = true
		}
	}
	defer wipe(resSecret[:])
	if !matched {
		return nil, [16]byte{}, false, errors.New("helix hlr7 0-rtt auth failed")
	}

	// AUD-09 + AUD-04 + CR-08: Consume prekey and update ReplayCache strictly AFTER auth succeeds!
	if hasPQPrekey == 1 {
		if !opts.PrekeyStore.Consume(pid) {
			return nil, [16]byte{}, false, errors.New("helix hlr7 N1 prekey already consumed (0-RTT replay)")
		}
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], cliNonce[:16])
		if !rc.CheckAndAddTimestamped(rkey, tsSec) {
			return nil, [16]byte{}, false, errors.New("helix hlr7 0-rtt replay rejected")
		}
	}

	legMaster := blake3KeyedLenPrefixed(
		resSecret[:], "helix-0rtt-master-v83",
		ssES0, ssPQ0, ctPQ0, pidSlice, ekPQ0, cliPubX0Bytes[:], srvStaticPubBytes, hasPQFlag[:], sid[:], cliNonce, cb,
	)
	c2sKey := blake3KeyedLenPrefixed(legMaster[:], "helix-0rtt-c2s-v83", cliNonce)
	s2cKey := blake3KeyedLenPrefixed(legMaster[:], "helix-0rtt-s2c-v83", cliNonce)
	nextRes := deriveRatchetResSecretV83(legMaster, resSecret, ssES0, ssPQ0, cliNonce)

	pqAlgo := "0RTT-HLR7-X25519-FS-Ratcheted"
	if hasPQPrekey == 1 {
		pqAlgo = "0RTT-HLR7-N1-OneTime-ML-KEM-768-PQFS"
	}
	csName := "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR"
	st, err := newStream(raw, false, cipherID, s2cKey, c2sKey, nextRes, opts, HandshakeInfo{
		CipherSuite:    csName,
		PQAlgo:         pqAlgo,
		ZeroRTT:        true,
		ZeroRTTPQFS:    hasPQPrekey == 1,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(legMaster[:])
		return nil, [16]byte{}, false, err
	}
	st.setSessionMaster(legMaster)
	st.setChannelBinding(cb)
	return st, sid, true, nil
}
