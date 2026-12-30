package helix_crypto

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
)

// =============================================================================
// Aether-Helix v7.1 / v7.2 Handshakes ("HLX8" X-Wing Stream HS):
//   - Profile A (DEFAULT, "HLX8"): Constant-time X-Wing (X25519 EE+ES + Kemeleon
//     FIPS 203 ML-KEM-768, 0.37ms) with FRUGAL Front-MI Equalizer shaping BOTH
//     c2s[0..2] and s2c[0..2] onto real POST-TLS HTTP/2 AppData density (WeFDE
//     s2c0 MI < 0.05b, saving 2-5 KB vs v7.0's certificate-bloated ServerHello!).
//   - AUD-08: Explicit ServerStaticSeed / ServerStaticPub decoupling from PSK
//     (+ strict RequireExplicitServerKey enforcement).
//   - AUD-10: Legacy "HLX7" Classic McEliece PDK path RETIRED (returns ErrPDKDisabled).
//   - Stage 2 (v7.2): Optional RFC 5705 EKM ChannelBinding binds inner HLX8
//     transcript & key schedule cryptographically to outer Reality TLS 1.3 EKM
//     (zero breakage when nil).
//   - AUD-11: Full 256-bit handshake CMT-4 + O(1) 256-bit per-frame Bellare-Hoang CTX!
// =============================================================================

const (
	magicV6         = "HLX7" // Retired Classic McEliece PDK (AUD-10 -> ErrPDKDisabled)
	magicV7XWing    = "HLX8" // v7.5 compat X-Wing (X25519 + Kemeleon ML-KEM-768)
	magicV7Compact  = "HLC8" // v7.5 compat Compact EKM-bound init
	magicV76XWing   = "HLX9" // v7.6 Canonical length-prefixed X-Wing combiner (PQLint ePrint 2026/3182)
	magicV76Compact = "HLC9" // v7.6 Canonical length-prefixed Compact EKM-bound init (PQLint + M-06)
	cipherXChaCha20 = byte(0x03)
	cipherAEGIS256  = cipherXChaCha20 // Backward-compat alias (constant-time XChaCha20-Poly1305)

	// DefaultEKMLabel is the standardized RFC 5705 TLS 1.3 exporter label for HLX8 channel binding (v7.2).
	DefaultEKMLabel = "EXPORTER-aether-helix-v72-ekm"

	ekmDomainTag = "helix-ekm-cb-v72"

	// flagHSAppData is OR'd onto plainBody[14] (cipherID byte) when HLX8 carries an encrypted
	// application handshake payload (e.g. folded Conflux opAttach / opAttachOK, eliminating 2nd RTT).
	flagHSAppData       = byte(0x80)
	cipherIDMask        = byte(0x7F)
	maxHandshakePayload = 1024
)

// ChannelBindingProvider may be implemented by an outer transport connection (e.g. Reality TLS 1.3)
// to supply per-connection RFC 5705 Exported Keying Material (EKM) for inner HLX8 binding.
type ChannelBindingProvider interface {
	HelixChannelBinding() ([]byte, error)
}

// OuterPQProvider may be implemented by an outer transport connection (e.g. Reality TLS 1.3
// ekmWrappedConn or ekmBoundStream) to report whether the negotiated outer TLS 1.3 key exchange
// is post-quantum (e.g., tls.X25519MLKEM768). HLC8-Compact is strictly gated on HelixOuterPQ() == true
// to prevent silent PQ downgrade on classical donors (M-06 / OC-03).
type OuterPQProvider interface {
	HelixOuterPQ() bool
}

func resolveChannelBinding(raw io.ReadWriteCloser, opts Options) ([]byte, error) {
	if len(opts.ChannelBinding) > 0 {
		return opts.ChannelBinding, nil
	}
	if opts.ChannelBindingFunc != nil {
		cb, err := opts.ChannelBindingFunc(raw)
		if err != nil {
			return nil, fmt.Errorf("helix channel binding func: %w", err)
		}
		return cb, nil
	}
	cur := any(raw)
	for depth := 0; cur != nil && depth < 8; depth++ {
		if p, ok := cur.(ChannelBindingProvider); ok {
			cb, err := p.HelixChannelBinding()
			if err != nil {
				return nil, fmt.Errorf("helix channel binding provider: %w", err)
			}
			return cb, nil
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			nxt := u.Unwrap()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			nxt := u.NetConn()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		break
	}
	return nil, nil
}

// resolveOuterPQ determines whether the outer transport negotiated a post-quantum key exchange.
// Fails closed (returns false) unless Options.OuterPQ is explicitly true or raw (or a wrapped
// transport) implements OuterPQProvider returning true (M-06 / OC-03).
func resolveOuterPQ(raw io.ReadWriteCloser, opts Options) bool {
	if opts.OuterPQ != nil {
		return *opts.OuterPQ
	}
	cur := any(raw)
	for depth := 0; cur != nil && depth < 8; depth++ {
		if p, ok := cur.(OuterPQProvider); ok {
			return p.HelixOuterPQ()
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			nxt := u.Unwrap()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			nxt := u.NetConn()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		break
	}
	return false
}

// ComputeAttachTag derives a 256-bit constant-time verifiable Conflux secondary-leg attach
// authenticator bound to the existing session's SessionMaster, sid, fresh attach/client nonce,
// and optional outer TLS RFC 5705 EKM channel binding using unambiguous length-prefixed framing
// (M-19 / OC-04).
func ComputeAttachTag(sessionMaster [32]byte, sid [16]byte, cliNonce []byte, cb []byte) [32]byte {
	return blake3KeyedLenPrefixed(sessionMaster[:], "helix-conflux-attach-v75", sid[:], cliNonce, cb)
}

// blake3KeyedWithOptionalCB computes blake3Keyed(key, parts...) unchanged when cb is empty,
// or appends domain-separated length-prefixed RFC 5705 EKM channel binding when len(cb) > 0.
func blake3KeyedWithOptionalCB(key []byte, cb []byte, parts ...[]byte) [32]byte {
	if len(cb) == 0 {
		return blake3Keyed(key, parts...)
	}
	var cbLen [4]byte
	binary.BigEndian.PutUint32(cbLen[:], uint32(len(cb)))
	all := make([]byte, 0, len(ekmDomainTag)+4+len(cb))
	all = append(all, ekmDomainTag...)
	all = append(all, cbLen[:]...)
	all = append(all, cb...)
	ext := make([][]byte, 0, len(parts)+1)
	ext = append(ext, parts...)
	ext = append(ext, all)
	return blake3Keyed(key, ext...)
}

// DeriveSessionLegKeys implements N27: ticketless cryptographic binding of multipath leg `legIndex`
// directly to the live session's master secret (eliminating standalone ticket files!).
func DeriveSessionLegKeys(sessionMaster [32]byte, legIndex uint32, legNonce []byte) (c2sKey, s2cKey [32]byte) {
	var idxB [4]byte
	binary.BigEndian.PutUint32(idxB[:], legIndex)
	legMaster := blake3Keyed(sessionMaster[:], []byte("helix-n27-leg-master-v6"), idxB[:], legNonce)
	defer wipe(legMaster[:])
	c2sKey = blake3Keyed(legMaster[:], []byte("helix-n27-c2s-v6"), idxB[:])
	s2cKey = blake3Keyed(legMaster[:], []byte("helix-n27-s2c-v6"), idxB[:])
	return c2sKey, s2cKey
}

// SealStatelessAEGIS256 is a compatibility wrapper forwarding to constant-time SealStatelessPacket (XChaCha20-Poly1305 + 256-bit CMT-4).
func SealStatelessAEGIS256(key [32]byte, plaintext, aad []byte) ([]byte, error) {
	return SealStatelessPacket(key, plaintext, aad)
}

// OpenStatelessAEGIS256 is a compatibility wrapper forwarding to constant-time OpenStatelessPacket (XChaCha20-Poly1305 + 256-bit CMT-4).
func OpenStatelessAEGIS256(key [32]byte, wire, aad []byte) ([]byte, error) {
	return OpenStatelessPacket(key, wire, aad)
}

// fillFrameNonce writes a clean counter nonce directly into dst (0 heap allocations).
func fillFrameNonce(dst *[24]byte, cipherID byte, epoch uint32, seq uint64) []byte {
	binary.BigEndian.PutUint32(dst[0:4], epoch)
	binary.BigEndian.PutUint64(dst[4:12], seq)
	if cipherID == cipherXChaCha20 {
		clear(dst[12:24])
		return dst[:24]
	}
	return dst[:12]
}

// writeFragmentedSplits emits msg across exact FRUGAL record boundaries matching post-TLS HTTP/2 AppData.
func writeFragmentedSplits(raw io.Writer, msg []byte, splits []int) error {
	if len(splits) <= 1 {
		_, err := raw.Write(msg)
		return err
	}
	off := 0
	for i, sz := range splits {
		if sz <= 0 || off+sz > len(msg) {
			break
		}
		if _, err := raw.Write(msg[off : off+sz]); err != nil {
			return fmt.Errorf("write hs frag %d: %w", i+1, err)
		}
		off += sz
	}
	if off < len(msg) {
		if _, err := raw.Write(msg[off:]); err != nil {
			return fmt.Errorf("write hs tail: %w", err)
		}
	}
	return nil
}

// deriveXWingSessionKeys derives (master, c2sKey, s2cKey, resSecret, confirm) using the
// canonical HLX9 length-prefixed X-Wing combiner explicitly binding
// (ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, th).
func deriveXWingSessionKeys(
	_ bool,
	pskKey [32]byte,
	ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, cliMsg, srvHdr, maskedSrvBody []byte,
) (master, c2sKey, s2cKey, resSecret, confirm [32]byte, err error) {
	if isAllZeroConstantTime(ssPQ) || isAllZeroConstantTime(ssEE) || isAllZeroConstantTime(ssES) {
		return master, c2sKey, s2cKey, resSecret, confirm, ErrZeroSharedSecret
	}
	th := blake3KeyedLenPrefixed(pskKey[:], "helix-th-v76", cliMsg, srvHdr, maskedSrvBody, cb)
	master = blake3KeyedLenPrefixed(
		pskKey[:], "helix-xwing-master-v76",
		ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, th[:],
	)
	c2sKey = blake3KeyedLenPrefixed(master[:], "helix-c2s-v76", th[:])
	s2cKey = blake3KeyedLenPrefixed(master[:], "helix-s2c-v76", th[:])
	resSecret = blake3KeyedLenPrefixed(master[:], "helix-resume-v76", th[:])
	confirm = blake3KeyedLenPrefixed(master[:], "helix-srv-cmt4-v76", c2sKey[:], s2cKey[:], th[:])
	return master, c2sKey, s2cKey, resSecret, confirm, nil
}

// deriveHLXBSessionKeys derives (master, c2sKey, s2cKey, resSecret, confirm) for R4-wire
// "HLXB" handshakes, explicitly mixing the ephemeral ML-KEM-768 anonymity secret ssPQAnon
// into both the transcript hash and master key (CR-01 + PQLint ePrint 2026/3182).
func deriveHLXBSessionKeys(
	pskKey [32]byte,
	ssPQAnon, ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, cliMsg, srvHdr, maskedSrvBody []byte,
) (master, c2sKey, s2cKey, resSecret, confirm [32]byte, err error) {
	if isAllZeroConstantTime(ssPQAnon) || isAllZeroConstantTime(ssPQ) || isAllZeroConstantTime(ssEE) || isAllZeroConstantTime(ssES) {
		return master, c2sKey, s2cKey, resSecret, confirm, ErrZeroSharedSecret
	}
	th := blake3KeyedLenPrefixed(pskKey[:], "helix-th-hlxb-v83", ssPQAnon, cliMsg, srvHdr, maskedSrvBody, cb)
	master = blake3KeyedLenPrefixed(
		pskKey[:], "helix-xwing-master-hlxb-v83",
		ssPQAnon, ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, th[:],
	)
	c2sKey = blake3KeyedLenPrefixed(master[:], "helix-c2s-hlxb-v83", th[:])
	s2cKey = blake3KeyedLenPrefixed(master[:], "helix-s2c-hlxb-v83", th[:])
	resSecret = blake3KeyedLenPrefixed(master[:], "helix-resume-hlxb-v83", th[:])
	confirm = blake3KeyedLenPrefixed(master[:], "helix-srv-cmt4-hlxb-v83", c2sKey[:], s2cKey[:], th[:])
	return master, c2sKey, s2cKey, resSecret, confirm, nil
}

// deriveCompactSessionKeys derives (master, c2sKey, s2cKey, resSecret, confirm) using the
// canonical HLC9 length-prefixed combiner explicitly binding
// (cb, ssEE, ssES, cliPubX, srvPubX, srvStaticPub, th).
func deriveCompactSessionKeys(
	_ bool,
	pskKey [32]byte,
	cb, ssEE, ssES, cliPubX, srvPubX, srvStaticPub, cliMsg, srvHdr, maskedSrvBody []byte,
) (master, c2sKey, s2cKey, resSecret, confirm [32]byte, err error) {
	if len(cb) < 32 {
		return master, c2sKey, s2cKey, resSecret, confirm, ErrCompactRequiresEKM
	}
	if isAllZeroConstantTime(cb) || isAllZeroConstantTime(ssEE) || isAllZeroConstantTime(ssES) {
		return master, c2sKey, s2cKey, resSecret, confirm, ErrZeroSharedSecret
	}
	th := blake3KeyedLenPrefixed(pskKey[:], "helix-th-hlc9", cliMsg, srvHdr, maskedSrvBody, cb)
	master = blake3KeyedLenPrefixed(
		pskKey[:], "helix-master-hlc9",
		cb, ssEE, ssES, cliPubX, srvPubX, srvStaticPub, th[:],
	)
	c2sKey = blake3KeyedLenPrefixed(master[:], "helix-c2s-hlc9", th[:])
	s2cKey = blake3KeyedLenPrefixed(master[:], "helix-s2c-hlc9", th[:])
	resSecret = blake3KeyedLenPrefixed(master[:], "helix-resume-hlc9", th[:])
	confirm = blake3KeyedLenPrefixed(master[:], "helix-srv-cmt4-hlc9", c2sKey[:], s2cKey[:], th[:])
	return master, c2sKey, s2cKey, resSecret, confirm, nil
}

// clientHandshakeV7XWing executes the default fast X-Wing ("HLX9" canonical / "HLX8" compat) stream handshake:
//   - X25519 (EE + static ES) + FIPS 203 ML-KEM-768 (Kemeleon uniform encoding, +0B)
//   - FRUGAL Front-MI Equalizer: c2s[0..2] & s2c[0..2] matched to post-TLS HTTP/2 AppData
//   - Optional RFC 5705 EKM ChannelBinding (v7.2) binding inner HLX8 to outer Reality TLS 1.3
//   - 256-bit Key-Committed transcript confirmation + O(1) per-frame 256-bit CTX!
func clientHandshakeV7XWing(raw io.ReadWriteCloser, psk string, opts Options) (*Stream, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}
	outerPQ := resolveOuterPQ(raw, opts)
	// M-06 (OC-03): Permit HLC8-Compact STRICTLY when outer Reality TLS 1.3 negotiated a PQ
	// key exchange (outerPQ == true, e.g. X25519MLKEM768) AND provides >=32B RFC 5705 EKM AND
	// !opts.DisableCompactInit! On classical outer donors (outerPQ == false), automatically
	// fall back to full HLX8 (inner Kemeleon ML-KEM-768) so PQ HNDL protection never downgrades!
	if len(cb) >= 32 && outerPQ && !opts.DisableCompactInit {
		return clientHandshakeV7Compact(raw, psk, pskKey, cb, opts, t0)
	}

	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, fmt.Errorf("helix v7 server static pub: %w", err)
	}
	cliX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES, err := cliX.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES)

	cliPQ, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ekRawBytes := cliPQ.EncapsulationKey().Bytes()
	ekWire, err := KemeleonEncodeEK768Checked(ekRawBytes)
	if err != nil {
		return nil, fmt.Errorf("helix v7 kemeleon encode: %w", err)
	}

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}
	cipherID := selectPreferredCipher(opts)
	profile := morph.NormalizeProfile(opts.StealthProfile)
	if len(opts.HandshakePayload) > maxHandshakePayload {
		return nil, fmt.Errorf("helix v7 handshake payload %d exceeds max %d", len(opts.HandshakePayload), maxHandshakePayload)
	}
	hasAppData := len(opts.HandshakePayload) > 0
	minCliPad := 0
	if hasAppData {
		minCliPad = 2 + len(opts.HandshakePayload)
	}

	var morpher *morph.StreamMorpher
	const baseCliMsgLen = 32 + 4 + 8 + 2 + 1 + 32 + mlkem.EncapsulationKeySize768 + 32 // 1295B
	hsPad := randRange(max(minHSPad, minCliPad), max(maxHSPad, minCliPad+64))
	var cliSplits []int
	if !opts.DisableCellQuantize {
		morpher = morph.NewStreamMorpherWithProfile(true, profile)
		hsPad, cliSplits = morpher.HandshakeRecordPlanWithMinPad(true, baseCliMsgLen, minCliPad)
	}

	plainLen := 4 + 8 + 2 + 1 + 32 + len(ekWire) + hsPad
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	copy(plainBody[0:4], magicV76XWing)
	binary.BigEndian.PutUint64(plainBody[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plainBody[12:14], uint16(hsPad))
	plainBody[14] = cipherID
	if hasAppData {
		plainBody[14] |= flagHSAppData
	}
	cliPubXBytes := cliX.PublicKey().Bytes()
	srvStaticPubBytes := srvStaticPub.Bytes()
	copy(plainBody[15:47], cliPubXBytes)
	copy(plainBody[47:47+len(ekWire)], ekWire)
	padOff := 47 + len(ekWire)
	if hasAppData {
		binary.BigEndian.PutUint16(plainBody[padOff:padOff+2], uint16(len(opts.HandshakePayload)))
		copy(plainBody[padOff+2:padOff+2+len(opts.HandshakePayload)], opts.HandshakePayload)
		if remPad := hsPad - (2 + len(opts.HandshakePayload)); remPad > 0 {
			_, _ = rand.Read(plainBody[padOff+2+len(opts.HandshakePayload):])
		}
	} else if hsPad > 0 {
		_, _ = rand.Read(plainBody[padOff:])
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce[:])
	authTag := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-v76", ssES, cliPubXBytes, srvStaticPubBytes, ekWire, plainBody, cliNonce[:], cb)

	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[0:32], cliNonce[:])
	xorBytes(cliMsg[32:32+plainLen], plainBody, c2sMask)
	copy(cliMsg[32+plainLen:], authTag[:])

	if err := writeFragmentedSplits(raw, cliMsg, cliSplits); err != nil {
		return nil, fmt.Errorf("helix v7 client write hello: %w", err)
	}

	var srvHdr [34]byte
	if _, err := io.ReadFull(raw, srvHdr[:]); err != nil {
		return nil, fmt.Errorf("helix v7 read server prefix: %w", err)
	}
	srvNonce := srvHdr[:32]
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce[:], srvNonce)
	var unmaskedPad [2]byte
	xorBytes(unmaskedPad[:], srvHdr[32:34], padLenMask)
	srvPad := int(binary.BigEndian.Uint16(unmaskedPad[:]))
	if srvPad > 8192 {
		return nil, fmt.Errorf("helix v7 invalid server pad %d", srvPad)
	}

	srvPlainLen := 32 + mlkem.CiphertextSize768 + srvPad
	srvRest := make([]byte, srvPlainLen+32)
	if _, err := io.ReadFull(raw, srvRest); err != nil {
		return nil, fmt.Errorf("helix v7 read server hello: %w", err)
	}
	maskedSrvBody := srvRest[:srvPlainLen]
	srvConfirm := srvRest[srvPlainLen:]

	s2cMask := blake3XOF(pskKey[:], srvPlainLen, []byte("helix-obfukem-s2c-v5"), cliNonce[:], srvNonce)
	srvBody := make([]byte, srvPlainLen)
	defer wipe(srvBody)
	xorBytes(srvBody, maskedSrvBody, s2cMask)

	srvPubX, err := ecdh.X25519().NewPublicKey(srvBody[:32])
	if err != nil {
		return nil, fmt.Errorf("helix v7 invalid server x25519: %w", err)
	}
	ctPQ := srvBody[32 : 32+mlkem.CiphertextSize768]
	ssEE, err := cliX.ECDH(srvPubX)
	if err != nil {
		return nil, fmt.Errorf("helix v7 x25519 ecdh: %w", err)
	}
	ssPQ, err := cliPQ.Decapsulate(ctPQ)
	if err != nil {
		wipe(ssEE)
		return nil, fmt.Errorf("helix v7 mlkem768 decaps: %w", err)
	}
	defer wipe(ssEE)
	defer wipe(ssPQ)

	master, c2sKey, s2cKey, resSecret, wantConfirm, kerr := deriveXWingSessionKeys(
		true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekRawBytes,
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
		return nil, errors.New("helix v7 server confirm/CMT-4 mismatch (possible MITM!)")
	}

	var peerPayload []byte
	if hasAppData {
		if srvPad < 2 {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, errors.New("helix v7 truncated server handshake payload")
		}
		srvPadBuf := srvBody[32+mlkem.CiphertextSize768:]
		appLen := int(binary.BigEndian.Uint16(srvPadBuf[:2]))
		if appLen > srvPad-2 || appLen > maxHandshakePayload {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, fmt.Errorf("helix v7 invalid server handshake payload len %d (srvPad=%d)", appLen, srvPad)
		}
		if appLen > 0 {
			peerPayload = append([]byte(nil), srvPadBuf[2:2+appLen]...)
		}
	}

	pqAlgo := "Helix-v7.6(HLX9/X-Wing:Canonical-X25519+Kemeleon-ML-KEM-768+N4-StreamHS)"
	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, true, cipherID, c2sKey, s2cKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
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
	st.peerHSPayload = peerPayload
	return st, nil
}

func serverHandshakeV7XWing(
	raw io.ReadWriteCloser,
	pskKey [32]byte,
	srvStaticKey *ecdh.PrivateKey,
	rc *fep.ReplayCache,
	cb []byte,
	prefix [47]byte,
	prePlain [15]byte,
	hsPad int,
	opts Options,
	t0 time.Time,
) (*Stream, [16]byte, bool, error) {
	cliNonce := prefix[:32]
	hasAppData := (prePlain[14] & flagHSAppData) != 0
	cipherID := prePlain[14] & cipherIDMask
	if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherXChaCha20 {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7 invalid cipherID 0x%x", cipherID)
	}

	plainLen := 4 + 8 + 2 + 1 + 32 + mlkem.EncapsulationKeySize768 + hsPad
	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[:47], prefix[:])
	if _, err := io.ReadFull(raw, cliMsg[47:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7 server read hello body: %w", err)
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce)
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	xorBytes(plainBody, cliMsg[32:32+plainLen], c2sMask)

	cliPubXBytes := plainBody[15:47]
	ekWire := plainBody[47 : 47+mlkem.EncapsulationKeySize768]
	cliAuth := cliMsg[32+plainLen:]
	srvStaticPubBytes := srvStaticKey.PublicKey().Bytes()

	cliPubX, err := ecdh.X25519().NewPublicKey(cliPubXBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7 invalid client x25519: %w", err)
	}
	ssES, err := srvStaticKey.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssES)

	wantAuth := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-v76", ssES, cliPubXBytes, srvStaticPubBytes, ekWire, plainBody, cliNonce, cb)
	if subtle.ConstantTimeCompare(cliAuth, wantAuth[:]) != 1 {
		// §7.6: During zero-reissue server key rotation grace window, also try PrevServerStaticSeed.
		matchedPrev := false
		if len(opts.PrevServerStaticSeed) >= 32 {
			if prevKey, perr := DeriveServerStaticKeyFromSeed(opts.PrevServerStaticSeed); perr == nil {
				if prevSS, eerr := prevKey.ECDH(cliPubX); eerr == nil {
					prevPub := prevKey.PublicKey().Bytes()
					prevWant := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-v76", prevSS, cliPubXBytes, prevPub, ekWire, plainBody, cliNonce, cb)
					if subtle.ConstantTimeCompare(cliAuth, prevWant[:]) == 1 {
						copy(ssES, prevSS)
						srvStaticPubBytes = prevPub
						matchedPrev = true
					}
					wipe(prevSS)
				}
			}
		}
		if !matchedPrev {
			return nil, [16]byte{}, false, errors.New("helix v7 client auth failed")
		}
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], cliNonce[:16])
		tsSec := int64(binary.BigEndian.Uint64(prePlain[4:12]))
		if !rc.CheckAndAddScoped(pskReplayScopeKey(pskKey), rkey, tsSec) {
			return nil, [16]byte{}, false, errors.New("helix v7 replay rejected")
		}
	}

	var cliPayload []byte
	var srvAppPayload []byte
	if hasAppData {
		if hsPad < 2 {
			return nil, [16]byte{}, false, errors.New("helix v7 truncated client handshake payload")
		}
		padBuf := plainBody[47+mlkem.EncapsulationKeySize768:]
		appLen := int(binary.BigEndian.Uint16(padBuf[:2]))
		if appLen > hsPad-2 || appLen > maxHandshakePayload {
			return nil, [16]byte{}, false, fmt.Errorf("helix v7 invalid client handshake payload len %d", appLen)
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
				return nil, [16]byte{}, false, fmt.Errorf("helix v7 server handshake payload %d exceeds max %d", len(srvAppPayload), maxHandshakePayload)
			}
		}
	}

	ekBytes := KemeleonDecodeEK768(ekWire)
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7 invalid mlkem768 ek: %w", err)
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
	baseSrvMsgLen := 34 + 32 + len(ctPQ) + 32 // 1186B
	minSrvPad := 0
	if hasAppData {
		minSrvPad = 2 + len(srvAppPayload)
	}
	srvPad := randRange(max(32, minSrvPad), max(192, minSrvPad+64))
	var srvSplits []int
	if !opts.DisableCellQuantize {
		// AUD-15 + FRUGAL Front-MI Equalizer: NEVER bloat HLX8 ServerHello to 2.6-4 KB TLS certs!
		// Shape s2c[0..3] tightly onto post-TLS HTTP/2 AppData density (s2c0 MI < 0.05b, saving 2-5 KB!).
		morpher = morph.NewStreamMorpherWithProfile(false, profile)
		srvPad, srvSplits = morpher.HandshakeRecordPlanWithMinPad(false, baseSrvMsgLen, minSrvPad)
	}

	var srvHdr [34]byte
	copy(srvHdr[:32], srvNonce[:])
	var rawPadLen [2]byte
	binary.BigEndian.PutUint16(rawPadLen[:], uint16(srvPad))
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce, srvNonce[:])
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
	s2cMask := blake3XOF(pskKey[:], len(srvPlain), []byte("helix-obfukem-s2c-v5"), cliNonce, srvNonce[:])
	maskedSrvBody := make([]byte, len(srvPlain))
	xorBytes(maskedSrvBody, srvPlain, s2cMask)

	master, c2sKey, s2cKey, resSecret, confirm, kerr := deriveXWingSessionKeys(
		true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekBytes,
		cliPubXBytes, srvPubXBytes, srvStaticPubBytes, cb, cliMsg, srvHdr[:], maskedSrvBody,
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
		return nil, [16]byte{}, false, fmt.Errorf("helix v7 server write hello: %w", err)
	}

	pqAlgo := "Helix-v7.6(HLX9/X-Wing:Canonical-X25519+Kemeleon-ML-KEM-768+N4-StreamHS)"
	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, false, cipherID, s2cKey, c2sKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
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
	st.peerHSPayload = cliPayload
	return st, [16]byte{}, false, nil
}

// clientHandshakeV7Compact executes the v7.3 "HLC8" (HLX8-Compact) EKM-bound handshake:
//   - Requires >=32B RFC 5705 EKM (cb) exported from outer Reality TLS 1.3 (inheriting outer
//     X25519MLKEM768 PQ key exchange), combined with inner X25519 EE + static ES + PSK!
//   - Shrinks Flight 1 from ~1537B down to ~340B (exact Chrome HTTP/2 [87B, ~229B, 26B] burst)
//     and Flight 2 from ~1343B down to ~200B ([62B, 26B, ~115B]), eliminating KS=1.0 burst leaks!
//   - Inner ML-KEM-768 PQ forward secrecy activates lazily inside normal traffic via SPQR!
func clientHandshakeV7Compact(raw io.ReadWriteCloser, psk string, pskKey [32]byte, cb []byte, opts Options, t0 time.Time) (*Stream, error) {
	if len(cb) < 32 {
		return nil, ErrCompactRequiresEKM
	}
	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, fmt.Errorf("helix v7.3 compact server static pub: %w", err)
	}
	cliX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES, err := cliX.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES)

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}
	cipherID := selectPreferredCipher(opts)
	profile := morph.NormalizeProfile(opts.StealthProfile)
	if len(opts.HandshakePayload) > maxHandshakePayload {
		return nil, fmt.Errorf("helix v7.3 handshake payload %d exceeds max %d", len(opts.HandshakePayload), maxHandshakePayload)
	}
	hasAppData := len(opts.HandshakePayload) > 0
	minCliPad := 0
	if hasAppData {
		minCliPad = 2 + len(opts.HandshakePayload)
	}

	var morpher *morph.StreamMorpher
	const baseCliMsgLen = 32 + 4 + 8 + 2 + 1 + 32 + 32 // 111B
	hsPad := randRange(max(24, minCliPad), max(160, minCliPad+64))
	var cliSplits []int
	if !opts.DisableCellQuantize {
		morpher = morph.NewStreamMorpherWithProfile(true, profile)
		hsPad, cliSplits = morpher.HandshakeRecordPlanCompact(true, baseCliMsgLen, minCliPad)
	}

	plainLen := 4 + 8 + 2 + 1 + 32 + hsPad
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	copy(plainBody[0:4], magicV76Compact)
	binary.BigEndian.PutUint64(plainBody[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plainBody[12:14], uint16(hsPad))
	plainBody[14] = cipherID
	if hasAppData {
		plainBody[14] |= flagHSAppData
	}
	cliPubXBytes := cliX.PublicKey().Bytes()
	srvStaticPubBytes := srvStaticPub.Bytes()
	copy(plainBody[15:47], cliPubXBytes)
	padOff := 47
	if hasAppData {
		binary.BigEndian.PutUint16(plainBody[padOff:padOff+2], uint16(len(opts.HandshakePayload)))
		copy(plainBody[padOff+2:padOff+2+len(opts.HandshakePayload)], opts.HandshakePayload)
		if remPad := hsPad - (2 + len(opts.HandshakePayload)); remPad > 0 {
			_, _ = rand.Read(plainBody[padOff+2+len(opts.HandshakePayload):])
		}
	} else if hsPad > 0 {
		_, _ = rand.Read(plainBody[padOff:])
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce[:])
	authTag := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-hlc9", ssES, cliPubXBytes, srvStaticPubBytes, plainBody, cliNonce[:], cb)

	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[0:32], cliNonce[:])
	xorBytes(cliMsg[32:32+plainLen], plainBody, c2sMask)
	copy(cliMsg[32+plainLen:], authTag[:])

	if err := writeFragmentedSplits(raw, cliMsg, cliSplits); err != nil {
		return nil, fmt.Errorf("helix v7.3 compact client write hello: %w", err)
	}

	var srvHdr [34]byte
	if _, err := io.ReadFull(raw, srvHdr[:]); err != nil {
		return nil, fmt.Errorf("helix v7.3 compact read server prefix: %w", err)
	}
	srvNonce := srvHdr[:32]
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce[:], srvNonce)
	var unmaskedPad [2]byte
	xorBytes(unmaskedPad[:], srvHdr[32:34], padLenMask)
	srvPad := int(binary.BigEndian.Uint16(unmaskedPad[:]))
	if srvPad > 4096 {
		return nil, fmt.Errorf("helix v7.3 compact invalid server pad %d", srvPad)
	}

	srvPlainLen := 32 + srvPad
	srvRest := make([]byte, srvPlainLen+32)
	if _, err := io.ReadFull(raw, srvRest); err != nil {
		return nil, fmt.Errorf("helix v7.3 compact read server hello: %w", err)
	}
	maskedSrvBody := srvRest[:srvPlainLen]
	srvConfirm := srvRest[srvPlainLen:]

	s2cMask := blake3XOF(pskKey[:], srvPlainLen, []byte("helix-obfukem-s2c-hlc9"), cliNonce[:], srvNonce)
	srvBody := make([]byte, srvPlainLen)
	defer wipe(srvBody)
	xorBytes(srvBody, maskedSrvBody, s2cMask)

	srvPubX, err := ecdh.X25519().NewPublicKey(srvBody[:32])
	if err != nil {
		return nil, fmt.Errorf("helix v7.3 compact invalid server x25519: %w", err)
	}
	ssEE, err := cliX.ECDH(srvPubX)
	if err != nil {
		return nil, fmt.Errorf("helix v7.3 compact x25519 ecdh: %w", err)
	}
	defer wipe(ssEE)

	master, c2sKey, s2cKey, resSecret, wantConfirm, kerr := deriveCompactSessionKeys(
		true, pskKey, cb, ssEE, ssES,
		cliPubXBytes, srvPubX.Bytes(), srvStaticPubBytes, cliMsg, srvHdr[:], maskedSrvBody,
	)
	if kerr != nil {
		return nil, kerr
	}
	if subtle.ConstantTimeCompare(srvConfirm, wantConfirm[:]) != 1 {
		wipe(master[:])
		wipe(c2sKey[:])
		wipe(s2cKey[:])
		wipe(resSecret[:])
		return nil, errors.New("helix v7.3 compact server confirm/CMT-4 mismatch (possible MITM!)")
	}

	var peerPayload []byte
	if hasAppData {
		if srvPad < 2 {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, errors.New("helix v7.3 compact truncated server handshake payload")
		}
		srvPadBuf := srvBody[32:]
		appLen := int(binary.BigEndian.Uint16(srvPadBuf[:2]))
		if appLen > srvPad-2 || appLen > maxHandshakePayload {
			wipe(master[:])
			wipe(c2sKey[:])
			wipe(s2cKey[:])
			wipe(resSecret[:])
			return nil, fmt.Errorf("helix v7.3 compact invalid server handshake payload len %d (srvPad=%d)", appLen, srvPad)
		}
		if appLen > 0 {
			peerPayload = append([]byte(nil), srvPadBuf[2:2+appLen]...)
		}
	}

	pqAlgo := "Helix-v7.6(HLC9/HLC8-Compact:Canonical-Outer-MLKEM768-EKM+X25519-EE+ES+SPQR)"
	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, true, cipherID, c2sKey, s2cKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   true,
		StealthProfile: string(profile),
	})
	if err != nil {
		wipe(master[:])
		return nil, err
	}
	st.setSessionMaster(master)
	st.setChannelBinding(cb)
	st.peerHSPayload = peerPayload
	return st, nil
}

func serverHandshakeV7Compact(
	raw io.ReadWriteCloser,
	pskKey [32]byte,
	srvStaticKey *ecdh.PrivateKey,
	rc *fep.ReplayCache,
	cb []byte,
	outerPQ bool,
	prefix [47]byte,
	prePlain [15]byte,
	hsPad int,
	opts Options,
	t0 time.Time,
) (*Stream, [16]byte, bool, error) {
	// FAIL-CLOSED (M-06 / OC-03): NEVER accept compact HLC8 without BOTH:
	//   1. >=32B RFC 5705 EKM binding from outer TLS 1.3, AND
	//   2. Verified PQ outer TLS key exchange (outerPQ == true, e.g. X25519MLKEM768) && !DisableCompactInit!
	if len(cb) < 32 {
		return nil, [16]byte{}, false, ErrCompactRequiresEKM
	}
	if !outerPQ || opts.DisableCompactInit {
		return nil, [16]byte{}, false, ErrCompactRequiresOuterPQ
	}
	cliNonce := prefix[:32]
	hasAppData := (prePlain[14] & flagHSAppData) != 0
	cipherID := prePlain[14] & cipherIDMask
	if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherXChaCha20 {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact invalid cipherID 0x%x", cipherID)
	}

	plainLen := 4 + 8 + 2 + 1 + 32 + hsPad
	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[:47], prefix[:])
	if _, err := io.ReadFull(raw, cliMsg[47:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact server read hello body: %w", err)
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce)
	plainBody := make([]byte, plainLen)
	defer wipe(plainBody)
	xorBytes(plainBody, cliMsg[32:32+plainLen], c2sMask)

	cliPubXBytes := plainBody[15:47]
	cliAuth := cliMsg[32+plainLen:]
	srvStaticPubBytes := srvStaticKey.PublicKey().Bytes()

	cliPubX, err := ecdh.X25519().NewPublicKey(cliPubXBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact invalid client x25519: %w", err)
	}
	ssES, err := srvStaticKey.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssES)

	wantAuth := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-hlc9", ssES, cliPubXBytes, srvStaticPubBytes, plainBody, cliNonce, cb)
	if subtle.ConstantTimeCompare(cliAuth, wantAuth[:]) != 1 {
		// §7.6: During zero-reissue server key rotation grace window, also try PrevServerStaticSeed.
		matchedPrev := false
		if len(opts.PrevServerStaticSeed) >= 32 {
			if prevKey, perr := DeriveServerStaticKeyFromSeed(opts.PrevServerStaticSeed); perr == nil {
				if prevSS, eerr := prevKey.ECDH(cliPubX); eerr == nil {
					prevPub := prevKey.PublicKey().Bytes()
					prevWant := blake3KeyedLenPrefixed(pskKey[:], "helix-cli-auth-hlc9", prevSS, cliPubXBytes, prevPub, plainBody, cliNonce, cb)
					if subtle.ConstantTimeCompare(cliAuth, prevWant[:]) == 1 {
						copy(ssES, prevSS)
						srvStaticPubBytes = prevPub
						matchedPrev = true
					}
					wipe(prevSS)
				}
			}
		}
		if !matchedPrev {
			return nil, [16]byte{}, false, errors.New("helix v7.3 compact client auth failed")
		}
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], cliNonce[:16])
		tsSec := int64(binary.BigEndian.Uint64(prePlain[4:12]))
		if !rc.CheckAndAddScoped(pskReplayScopeKey(pskKey), rkey, tsSec) {
			return nil, [16]byte{}, false, errors.New("helix v7.3 compact replay rejected")
		}
	}

	var cliPayload []byte
	var srvAppPayload []byte
	if hasAppData {
		if hsPad < 2 {
			return nil, [16]byte{}, false, errors.New("helix v7.3 compact truncated client handshake payload")
		}
		padBuf := plainBody[47:]
		appLen := int(binary.BigEndian.Uint16(padBuf[:2]))
		if appLen > hsPad-2 || appLen > maxHandshakePayload {
			return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact invalid client handshake payload len %d", appLen)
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
				return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact server handshake payload %d exceeds max %d", len(srvAppPayload), maxHandshakePayload)
			}
		}
	}

	srvX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	ssEE, err := srvX.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssEE)

	var srvNonce [32]byte
	if _, err := rand.Read(srvNonce[:]); err != nil {
		return nil, [16]byte{}, false, err
	}

	profile := morph.NormalizeProfile(opts.StealthProfile)
	var morpher *morph.StreamMorpher
	const baseSrvMsgLen = 34 + 32 + 32 // 98B
	minSrvPad := 0
	if hasAppData {
		minSrvPad = 2 + len(srvAppPayload)
	}
	srvPad := randRange(max(24, minSrvPad), max(128, minSrvPad+48))
	var srvSplits []int
	if !opts.DisableCellQuantize {
		morpher = morph.NewStreamMorpherWithProfile(false, profile)
		srvPad, srvSplits = morpher.HandshakeRecordPlanCompact(false, baseSrvMsgLen, minSrvPad)
	}

	var srvHdr [34]byte
	copy(srvHdr[:32], srvNonce[:])
	var rawPadLen [2]byte
	binary.BigEndian.PutUint16(rawPadLen[:], uint16(srvPad))
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce, srvNonce[:])
	xorBytes(srvHdr[32:34], rawPadLen[:], padLenMask)

	srvPlain := make([]byte, 32+srvPad)
	defer wipe(srvPlain)
	srvPubXBytes := srvX.PublicKey().Bytes()
	copy(srvPlain[:32], srvPubXBytes)
	srvPadOff := 32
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
	s2cMask := blake3XOF(pskKey[:], len(srvPlain), []byte("helix-obfukem-s2c-hlc9"), cliNonce, srvNonce[:])
	maskedSrvBody := make([]byte, len(srvPlain))
	xorBytes(maskedSrvBody, srvPlain, s2cMask)

	master, c2sKey, s2cKey, resSecret, confirm, kerr := deriveCompactSessionKeys(
		true, pskKey, cb, ssEE, ssES,
		cliPubXBytes, srvPubXBytes, srvStaticPubBytes, cliMsg, srvHdr[:], maskedSrvBody,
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
		return nil, [16]byte{}, false, fmt.Errorf("helix v7.3 compact server write hello: %w", err)
	}

	pqAlgo := "Helix-v7.6(HLC9/HLC8-Compact:Canonical-Outer-MLKEM768-EKM+X25519-EE+ES+SPQR)"
	if !opts.DisableCellQuantize && morpher != nil {
		opts.initialMorpher = morpher
	}
	st, err := newStream(raw, false, cipherID, s2cKey, c2sKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-ZeroAlloc-InPlace-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   true,
		StealthProfile: string(profile),
	})
	if err != nil {
		wipe(master[:])
		return nil, [16]byte{}, false, err
	}
	st.setSessionMaster(master)
	st.setChannelBinding(cb)
	st.peerHSPayload = cliPayload
	return st, [16]byte{}, false, nil
}

// clientHandshakeV6 dispatches connections to canonical "HLC9"/"HLX9", and fails closed
// with ErrPDKDisabled if retired Classic McEliece PDK ("HLX7") is requested.
// pskReplayScopeKey derives an opaque per-PSK/per-user ReplayCache scope key for HLX9/HLC9
// without exposing raw PSK or pskKey bytes (CR-08).
func pskReplayScopeKey(pskKey [32]byte) string {
	tag := blake3Keyed(pskKey[:], []byte("helix-rc-scope-v83"))
	return "hlx:" + hex.EncodeToString(tag[:8])
}

func clientHandshakeV6(raw io.ReadWriteCloser, psk string, opts Options) (*Stream, error) {
	if opts.McElieceServerPub != nil {
		return nil, ErrPDKDisabled
	}
	return clientHandshakeV7XWing(raw, psk, opts)
}
