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
// 0-RTT RESUMPTION ("HLR6"): N1 One-Time ML-KEM-768 Prekey + Ratcheted Fallback
// =============================================================================

func ClientResume0RTT(raw io.ReadWriteCloser, psk string, sessionID [16]byte, resSecret [32]byte, opts Options) (*Stream, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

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
			if ek, err := mlkem.NewEncapsulationKey768(pk.EK); err == nil {
				ssPQ0, ctPQ0 = ek.Encapsulate()
				defer wipe(ssPQ0)
				hasPQPrekey = 1
				prekeyID = pk.ID
			}
		}
	}

	cipherID := selectPreferredCipher(opts)
	hsPad := randRange(48, 256)
	plainLen := 63 + hsPad
	if hasPQPrekey == 1 {
		plainLen += PrekeyIDSize + len(ctPQ0)
	}
	plain := make([]byte, plainLen)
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

	// CODE-P0-01: Resolve RFC 5705 EKM channel binding ONCE up front before magic dispatch
	// so NO handshake path (HLX8, HLR6, or legacy HLX6/HLX5/HLR5) can bypass EKM!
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

	// Try standard PSK-masked magic dispatch ("HLC9", "HLX9", "HLR6", or fail-closed legacy) when psk != "".
	// If psk is empty OR prefix does not decode to a valid PSK-masked magic+timestamp and the server has
	// R4-wire AnonPQRing + AnonUserLookup configured, dispatch cleanly to "HLXA" PQ anonymous multi-user auth!
	var prePlain [15]byte
	var magic string
	var hsPad int
	pskMagicValid := false
	if psk != "" {
		preMask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), cliNonce)
		xorBytes(prePlain[:], prefix[32:47], preMask)
		magic = string(prePlain[0:4])
		tsSec := int64(binary.BigEndian.Uint64(prePlain[4:12]))
		hsPad = int(binary.BigEndian.Uint16(prePlain[12:14]))
		isKnownMagic := magic == magicV76Compact || magic == magicV76XWing || magic == magicRes51 ||
			magic == magicV6 || magic == magicV7Compact || magic == magicV7XWing ||
			magic == magicV5 || magic == magicResV5 || magic == magicV51
		if isKnownMagic && hsPad <= 2048 && nowSec-tsSec <= maxClockSkewSec && tsSec-nowSec <= maxClockSkewSec {
			pskMagicValid = true
		} else if isKnownMagic && opts.AnonPQRing == nil {
			// Preserve exact error diagnostics for standard PSK clients when R4-wire isn't enabled.
			if hsPad > 2048 {
				return nil, [16]byte{}, false, fmt.Errorf("helix v5 bad hsPad %d", hsPad)
			}
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 timestamp skew rejected (%ds)", nowSec-tsSec)
		}
	}
	if !pskMagicValid {
		if opts.AnonPQRing != nil && opts.AnonUserLookup != nil {
			return serverHandshakeV82AnonPQ(raw, srvStaticKey, rc, cb, prefix, opts, t0)
		}
		if psk == "" {
			return nil, [16]byte{}, false, errors.New("helix server handshake: missing PSK and R4 AnonPQRing")
		}
		tsSec := int64(binary.BigEndian.Uint64(prePlain[4:12]))
		if hsPad > 2048 {
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 bad hsPad %d", hsPad)
		}
		if nowSec-tsSec > maxClockSkewSec || tsSec-nowSec > maxClockSkewSec {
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

	// -------------------- PATH A: 0-RTT RESUMPTION ("HLR6") --------------------
	if magic == magicRes51 {
		if lookupResume == nil {
			return nil, [16]byte{}, false, errors.New("helix 0-rtt resumption not enabled")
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
		plain := make([]byte, plainLen)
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
		for i := range resCandidates {
			wipe(resCandidates[i][:])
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
			if !rc.CheckAndAdd(rkey) {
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
