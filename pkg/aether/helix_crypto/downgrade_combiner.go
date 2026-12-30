package helix_crypto

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// =============================================================================
// Helix v8.1 P1.4:
//   1. Transcript-Bound Downgrade-Resilient Multi-KEM Combiner (arXiv:2609.21273)
//      Locally binds the full offered KEM policy bitmask, chosen suite ID, mode flags,
//      public keys, ciphertexts, and channel binding into the canonical BLAKE3 X-Wing
//      KDF with ZERO extra wire overhead — making silent PQ or suite downgrade
//      mathematically impossible!
//   2. Anonymous Authenticated KEM (AKEM) Multi-User Key-Privacy Tagging
//      (Auerbach, Riepel, Rösler et al., IACR ePrint 2026/1926, Asiacrypt 2026)
//      Derives unlinkable key-private multi-user authentication tags strictly bound
//      to (ephemeral DH, server static pub, masked UID) so compromising one user
//      leaks zero linkability about any other user's handshakes.
// =============================================================================

// KEMPolicyMask is a bitmask advertising all KEM suites permitted by local policy.
type KEMPolicyMask uint32

const (
	KEMBitMLKEM768           KEMPolicyMask = 1 << 0
	KEMBitMLKEM1024          KEMPolicyMask = 1 << 1
	KEMBitHQC128             KEMPolicyMask = 1 << 2
	KEMBitHybrid768MLKEM1024 KEMPolicyMask = 1 << 3
	KEMBitHybrid768HQC128    KEMPolicyMask = 1 << 4
	KEMBitCompactOuterPQEKM  KEMPolicyMask = 1 << 5

	// DefaultKEMPolicyMask reflects all built-in constant-time stdlib suites in Helix v8.1.
	DefaultKEMPolicyMask = KEMBitMLKEM768 | KEMBitMLKEM1024 | KEMBitHybrid768MLKEM1024
)

// ErrDowngradeDetected is returned when a peer negotiates a suite disallowed by local policy
// or inconsistent with the transcript-bound KEM commitment.
var ErrDowngradeDetected = errors.New("helix_crypto: KEM policy downgrade rejected (arXiv:2609.21273)")

// SuiteBit maps a KEMSuiteID into its canonical bitmask flag.
func SuiteBit(id KEMSuiteID) KEMPolicyMask {
	switch id {
	case KEMSuiteDefault, KEMSuiteMLKEM768:
		return KEMBitMLKEM768
	case KEMSuiteMLKEM1024:
		return KEMBitMLKEM1024
	case KEMSuiteHQC128:
		return KEMBitHQC128
	case KEMSuiteHybridMLKEM768MLKEM1024:
		return KEMBitHybrid768MLKEM1024
	case KEMSuiteHybridMLKEM768HQC128:
		return KEMBitHybrid768HQC128
	default:
		return 0
	}
}

// TranscriptBoundCombinerInput holds all cryptographic inputs to the arXiv:2609.21273
// downgrade-resilient hybrid combiner (0 extra bytes transmitted on wire!).
type TranscriptBoundCombinerInput struct {
	PSKKey       [32]byte
	OfferedMask  KEMPolicyMask // Local offered/accepted KEM suite bitmask
	ChosenSuite  KEMSuiteID    // Negotiated PQ KEM suite
	ModeFlags    uint16        // Handshake mode bits (e.g., compact/full/multiuser)
	SSPQ         []byte        // Post-quantum KEM shared secret (32B)
	SSEE         []byte        // Classical ephemeral-ephemeral X25519 secret (32B)
	SSES         []byte        // Classical ephemeral-static X25519 secret (32B)
	CTPQ         []byte        // PQ KEM ciphertext
	EKPQ         []byte        // PQ KEM encapsulation key
	CliPubX      []byte        // Client ephemeral X25519 pubkey
	SrvPubX      []byte        // Server ephemeral X25519 pubkey
	SrvStaticPub []byte        // Server static X25519 pubkey
	ChannelBind  []byte        // Optional RFC 5705 TLS 1.3 EKM channel binding
	Transcript   []byte        // Handshake transcript hash
}

// CombineTranscriptBoundXWing derives (master, c2sKey, s2cKey, confirm) with strict
// local downgrade resilience (arXiv:2609.21273) and full PQLint explicit binding:
//   - Rejects all-zero shared secrets in constant time.
//   - Rejects any chosenSuite not permitted by offeredMask (fail-closed!).
//   - Binds [offeredMask(4B) || chosenSuite(1B) || modeFlags(2B)] explicitly into
//     length-prefixed BLAKE3-256 alongside (ssPQ, ssEE, ssES, ctPQ, ekPQ, cliPubX, srvPubX, srvStaticPub, cb, th).
//
// Scope note (CR-13): This is a standalone v9.0 multi-KEM-negotiation primitive verified by
// unit tests and docs/formal/helix_v81_akem_manifest.vp. Production v8.x wire handshakes
// (HLX9/HLC9/HLXA/HLXB) negotiate fixed ML-KEM-768 via deriveXWingSessionKeys /
// deriveHLXBSessionKeys / deriveCompactSessionKeys without KEM policy negotiation.
func CombineTranscriptBoundXWing(in TranscriptBoundCombinerInput) (master, c2sKey, s2cKey, confirm [32]byte, err error) {
	if isAllZeroConstantTime(in.SSPQ) || isAllZeroConstantTime(in.SSEE) || isAllZeroConstantTime(in.SSES) {
		return master, c2sKey, s2cKey, confirm, ErrZeroSharedSecret
	}
	bit := SuiteBit(in.ChosenSuite)
	if bit == 0 || (in.OfferedMask&bit) == 0 {
		return master, c2sKey, s2cKey, confirm, ErrDowngradeDetected
	}
	var policyHdr [7]byte
	binary.BigEndian.PutUint32(policyHdr[0:4], uint32(in.OfferedMask))
	policyHdr[4] = byte(in.ChosenSuite)
	binary.BigEndian.PutUint16(policyHdr[5:7], in.ModeFlags)

	master = blake3KeyedLenPrefixed(
		in.PSKKey[:], "helix-tb-xwing-v81",
		policyHdr[:], in.SSPQ, in.SSEE, in.SSES,
		in.CTPQ, in.EKPQ, in.CliPubX, in.SrvPubX, in.SrvStaticPub,
		in.ChannelBind, in.Transcript,
	)
	c2sKey = blake3KeyedLenPrefixed(master[:], "helix-tb-c2s-v81", policyHdr[:], in.Transcript)
	s2cKey = blake3KeyedLenPrefixed(master[:], "helix-tb-s2c-v81", policyHdr[:], in.Transcript)
	confirm = blake3KeyedLenPrefixed(master[:], "helix-tb-cmt4-v81", policyHdr[:], c2sKey[:], s2cKey[:], in.Transcript)
	return master, c2sKey, s2cKey, confirm, nil
}

// SealAnonymousAKEMIdentity produces a sender-masked 8-byte UserID and 16-byte MAC tag
// inspired by Anonymous AKEM (Auerbach et al., IACR ePrint 2026/1926):
//   - Wire construction: XOR stream mask derived from fresh ephemeral-static X25519 DH +
//     client nonce + serverStaticPub, authenticated by a separate Encrypt-then-MAC tag
//     bound to userSecret.
//   - Security boundary (explicitly documented in docs/spec/THREAT_MODEL.md):
//     Protects sender identity against an active network attacker and compromise of any
//     other user's credentials (Phase 0). Because the mask uses classical X25519(e_c, spub)
//     without a PQ KEM, historical maskedUIDs are NOT protected against server static key
//     (sk_s) compromise or a future CRQC (unlike session payloads, which ARE PQ-protected).
func SealAnonymousAKEMIdentity(
	userID [8]byte,
	userSecret []byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	clientNonce []byte,
) (maskedUID [8]byte, authTag [16]byte, err error) {
	if isAllZeroConstantTime(ephemSS) || len(userSecret) == 0 || len(ephemPub) < 32 || len(srvStaticPub) < 32 {
		return maskedUID, authTag, ErrZeroSharedSecret
	}
	maskFull := blake3KeyedLenPrefixed(ephemSS, "helix-akem-uid-mask-v81", ephemPub, srvStaticPub, clientNonce)
	defer wipe(maskFull[:])
	for i := 0; i < 8; i++ {
		maskedUID[i] = userID[i] ^ maskFull[i]
	}
	tagKey := blake3KeyedLenPrefixed(userSecret, "helix-akem-tag-key-v81", ephemSS, userID[:], clientNonce)
	defer wipe(tagKey[:])
	tagFull := blake3KeyedLenPrefixed(tagKey[:], "helix-akem-tag-v81", maskedUID[:], ephemPub, srvStaticPub, clientNonce)
	copy(authTag[:], tagFull[:16])
	wipe(tagFull[:])
	return maskedUID, authTag, nil
}

// OpenAnonymousAKEMIdentity recovers UserID in O(1) via ephemSS, looks up the independent
// userSecret, and verifies the 16-byte AKEM tag in constant time (ePrint 2026/1926).
func OpenAnonymousAKEMIdentity(
	maskedUID [8]byte,
	authTag [16]byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	clientNonce []byte,
	lookup func(uid [8]byte) ([]byte, bool),
) (userID [8]byte, ok bool) {
	if lookup == nil || isAllZeroConstantTime(ephemSS) || len(ephemPub) < 32 || len(srvStaticPub) < 32 {
		return userID, false
	}
	maskFull := blake3KeyedLenPrefixed(ephemSS, "helix-akem-uid-mask-v81", ephemPub, srvStaticPub, clientNonce)
	defer wipe(maskFull[:])
	for i := 0; i < 8; i++ {
		userID[i] = maskedUID[i] ^ maskFull[i]
	}
	// CR-07: Execute identical BLAKE3-LP + constant-time compare work on unknown/empty lookup.
	sec, found := lookup(userID)
	validLookup := 1
	if !found || len(sec) == 0 {
		sec = akemDummySecret[:]
		validLookup = 0
	}
	tagKey := blake3KeyedLenPrefixed(sec, "helix-akem-tag-key-v81", ephemSS, userID[:], clientNonce)
	defer wipe(tagKey[:])
	tagFull := blake3KeyedLenPrefixed(tagKey[:], "helix-akem-tag-v81", maskedUID[:], ephemPub, srvStaticPub, clientNonce)
	defer wipe(tagFull[:])
	macOK := subtle.ConstantTimeCompare(authTag[:], tagFull[:16])
	if (macOK & validLookup) != 1 {
		return [8]byte{}, false
	}
	return userID, true
}
