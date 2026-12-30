package helix_crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// SpecTestVectors holds deterministic, hex-encoded cryptographic test vectors for
// independent implementations verifying bit-for-bit compliance with docs/spec/WIRE_FORMAT.md.
type SpecTestVectors struct {
	SpecVersion string `json:"spec_version"`

	PSKDerivation struct {
		PSKUTF8   string `json:"psk_utf8"`
		PSKKeyHex string `json:"psk_key_hex"`
	} `json:"psk_derivation"`

	BLAKE3LenPrefixed struct {
		KeyHex    string   `json:"key_hex"`
		Domain    string   `json:"domain"`
		PartsHex  []string `json:"parts_hex"`
		OutputHex string   `json:"output_hex"`
	} `json:"blake3_len_prefixed"`

	HLX9KeySchedule struct {
		PSKKeyHex        string `json:"psk_key_hex"`
		SSPQHex          string `json:"ss_pq_hex"`
		SSEEHex          string `json:"ss_ee_hex"`
		SSESHex          string `json:"ss_es_hex"`
		CTPQHex          string `json:"ct_pq_hex"`
		EKBytesHex       string `json:"ek_bytes_hex"`
		CliPubXHex       string `json:"cli_pub_x_hex"`
		SrvPubXHex       string `json:"srv_pub_x_hex"`
		SrvStaticPubHex  string `json:"srv_static_pub_hex"`
		ChannelBindHex   string `json:"channel_bind_hex"`
		CliMsgHex        string `json:"cli_msg_hex"`
		SrvHdrHex        string `json:"srv_hdr_hex"`
		MaskedSrvBodyHex string `json:"masked_srv_body_hex"`
		MasterHex        string `json:"master_hex"`
		C2SKeyHex        string `json:"c2s_key_hex"`
		S2CKeyHex        string `json:"s2c_key_hex"`
		ResSecretHex     string `json:"res_secret_hex"`
		SrvConfirmHex    string `json:"srv_confirm_hex"`
	} `json:"hlx9_key_schedule"`

	HLC9KeySchedule struct {
		PSKKeyHex        string `json:"psk_key_hex"`
		ChannelBindHex   string `json:"channel_bind_hex"`
		SSEEHex          string `json:"ss_ee_hex"`
		SSESHex          string `json:"ss_es_hex"`
		CliPubXHex       string `json:"cli_pub_x_hex"`
		SrvPubXHex       string `json:"srv_pub_x_hex"`
		SrvStaticPubHex  string `json:"srv_static_pub_hex"`
		CliMsgHex        string `json:"cli_msg_hex"`
		SrvHdrHex        string `json:"srv_hdr_hex"`
		MaskedSrvBodyHex string `json:"masked_srv_body_hex"`
		MasterHex        string `json:"master_hex"`
		C2SKeyHex        string `json:"c2s_key_hex"`
		S2CKeyHex        string `json:"s2c_key_hex"`
		ResSecretHex     string `json:"res_secret_hex"`
		SrvConfirmHex    string `json:"srv_confirm_hex"`
	} `json:"hlc9_key_schedule"`

	ConfluxAttachTag struct {
		SessionMasterHex string `json:"session_master_hex"`
		SessionIDHex     string `json:"session_id_hex"`
		NonceHex         string `json:"nonce_hex"`
		ChannelBindHex   string `json:"channel_bind_hex"`
		AttachTagHex     string `json:"attach_tag_hex"`
	} `json:"conflux_attach_tag"`

	SPQRRatchet struct {
		CurrentKeyHex string `json:"current_key_hex"`
		Epoch         uint32 `json:"epoch"`
		PQMixHex      string `json:"pq_mix_hex"`
		EpochMACHex   string `json:"epoch_mac_hex"`
		NextKeyHex    string `json:"next_key_hex"`
	} `json:"spqr_ratchet"`

	AKEMMaskedUID struct {
		UserIDHex       string `json:"user_id_hex"`
		UserSecretHex   string `json:"user_secret_hex"`
		EphemSSHex      string `json:"ephem_ss_hex"`
		EphemPubHex     string `json:"ephem_pub_hex"`
		SrvStaticPubHex string `json:"srv_static_pub_hex"`
		ClientNonceHex  string `json:"client_nonce_hex"`
		MaskedUIDHex    string `json:"masked_uid_hex"`
		AuthTagHex      string `json:"auth_tag_hex"`
	} `json:"akem_masked_uid"`

	AKEMMaskedUIDPQ struct {
		AnonPQEpoch     uint64 `json:"anon_pq_epoch"`
		UserIDHex       string `json:"user_id_hex"`
		UserSecretHex   string `json:"user_secret_hex"`
		SSPQHex         string `json:"ss_pq_hex"`
		CTPQHex         string `json:"ct_pq_hex"`
		AnonPQEKHex     string `json:"anon_pq_ek_hex"`
		EphemSSHex      string `json:"ephem_ss_hex"`
		EphemPubHex     string `json:"ephem_pub_hex"`
		SrvStaticPubHex string `json:"srv_static_pub_hex"`
		ClientNonceHex  string `json:"client_nonce_hex"`
		MaskedUIDHex    string `json:"masked_uid_hex"`
		AuthTagHex      string `json:"auth_tag_hex"`
	} `json:"akem_masked_uid_pq"`

	SignedManifest struct {
		ServerSeedHex string `json:"server_seed_hex"`
		PubKeyHex     string `json:"ed25519_pub_hex"`
		Epoch         uint64 `json:"epoch"`
		IssuedAtUnix  int64  `json:"issued_at_unix"`
		ExpiresAtUnix int64  `json:"expires_at_unix"`
		PayloadHex    string `json:"signed_payload_hex"`
		PayloadHash   string `json:"payload_hash_hex"`
	} `json:"signed_manifest"`

	SignedManifestChain struct {
		Epoch          uint64 `json:"epoch"`
		PrevHashHex    string `json:"prev_manifest_hash_hex"`
		WitnessSeedHex string `json:"witness_seed_hex"`
		WitnessPubHex  string `json:"witness_pub_hex"`
		PayloadHex     string `json:"signed_payload_hex"`
		PayloadHash    string `json:"payload_hash_hex"`
	} `json:"signed_manifest_chain"`

	H14WireFrames []struct {
		Name       string `json:"name"`
		CipherID   byte   `json:"cipher_id"`
		KeyHex     string `json:"stream_key_hex"`
		Epoch      uint32 `json:"epoch"`
		Seq        uint64 `json:"seq"`
		Flags      byte   `json:"flags"`
		PadLen     int    `json:"pad_len"`
		PayloadUTF string `json:"payload_utf8"`
		WireHex    string `json:"wire_hex"`
	} `json:"h14_wire_frames"`

	StatelessCMT4 struct {
		KeyHex     string `json:"key_hex"`
		NonceHex   string `json:"nonce_hex"`
		AADHex     string `json:"aad_hex"`
		PlainUTF8  string `json:"plain_utf8"`
		WireHex    string `json:"wire_hex"`
		CMT4TagHex string `json:"cmt4_tag_hex"`
	} `json:"stateless_cmt4"`

	// Crypto Hygiene (IACR ePrint 2026/3388): deterministic ACVP ML-KEM-768 negative mutation vectors.
	ACVPMLKEM768Negative struct {
		EKCoeffEqQ3329Hex  string `json:"ek_coeff_eq_q_3329_hex"`
		EKCoeffMax4095Hex  string `json:"ek_coeff_max_4095_hex"`
		EKTruncatedLen     int    `json:"ek_truncated_len"`
		CTTruncatedLen     int    `json:"ct_truncated_len"`
		ModulusQ           int    `json:"modulus_q"`
		ExpectedRejectAll  bool   `json:"expected_reject_all"`
	} `json:"acvp_mlkem768_negative"`
}

func computeSpecTestVectors(t *testing.T) SpecTestVectors {
	t.Helper()
	var v SpecTestVectors
	v.SpecVersion = "Aether-Helix-v8.2.7"

	// 1. PSK derivation
	const pskStr = "aether-helix-spec-vector-psk-2026"
	pskKey := derivePSKKey(pskStr)
	v.PSKDerivation.PSKUTF8 = pskStr
	v.PSKDerivation.PSKKeyHex = hex.EncodeToString(pskKey[:])

	// 2. Unambiguous length-prefixed BLAKE3
	lpKey := bytes.Repeat([]byte{0x42}, 32)
	p1 := []byte("alpha")
	p2 := []byte{0x00, 0x01, 0x02, 0x03}
	lpOut := blake3KeyedLenPrefixed(lpKey, "helix-spec-lp-domain", p1, p2)
	v.BLAKE3LenPrefixed.KeyHex = hex.EncodeToString(lpKey)
	v.BLAKE3LenPrefixed.Domain = "helix-spec-lp-domain"
	v.BLAKE3LenPrefixed.PartsHex = []string{hex.EncodeToString(p1), hex.EncodeToString(p2)}
	v.BLAKE3LenPrefixed.OutputHex = hex.EncodeToString(lpOut[:])

	// Shared deterministic handshake ingredients
	ssPQ := bytes.Repeat([]byte{0x11}, 32)
	ssEE := bytes.Repeat([]byte{0x22}, 32)
	ssES := bytes.Repeat([]byte{0x33}, 32)
	ctPQ := bytes.Repeat([]byte{0x44}, 64)
	ekBytes := bytes.Repeat([]byte{0x55}, 64)
	cliPubX := bytes.Repeat([]byte{0x66}, 32)
	srvPubX := bytes.Repeat([]byte{0x77}, 32)
	srvStaticPub := bytes.Repeat([]byte{0x88}, 32)
	cb := bytes.Repeat([]byte{0x99}, 32)
	cliMsg := []byte("spec-vector-cli-msg-01")
	srvHdr := []byte("spec-vector-srv-hdr-02")
	maskedSrv := []byte("spec-vector-masked-srv-body-03")

	// 3. Canonical HLX9 key schedule
	m9, c2s9, s2c9, res9, conf9, err := deriveXWingSessionKeys(
		true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekBytes,
		cliPubX, srvPubX, srvStaticPub, cb, cliMsg, srvHdr, maskedSrv,
	)
	if err != nil {
		t.Fatalf("deriveXWingSessionKeys: %v", err)
	}
	v.HLX9KeySchedule.PSKKeyHex = hex.EncodeToString(pskKey[:])
	v.HLX9KeySchedule.SSPQHex = hex.EncodeToString(ssPQ)
	v.HLX9KeySchedule.SSEEHex = hex.EncodeToString(ssEE)
	v.HLX9KeySchedule.SSESHex = hex.EncodeToString(ssES)
	v.HLX9KeySchedule.CTPQHex = hex.EncodeToString(ctPQ)
	v.HLX9KeySchedule.EKBytesHex = hex.EncodeToString(ekBytes)
	v.HLX9KeySchedule.CliPubXHex = hex.EncodeToString(cliPubX)
	v.HLX9KeySchedule.SrvPubXHex = hex.EncodeToString(srvPubX)
	v.HLX9KeySchedule.SrvStaticPubHex = hex.EncodeToString(srvStaticPub)
	v.HLX9KeySchedule.ChannelBindHex = hex.EncodeToString(cb)
	v.HLX9KeySchedule.CliMsgHex = hex.EncodeToString(cliMsg)
	v.HLX9KeySchedule.SrvHdrHex = hex.EncodeToString(srvHdr)
	v.HLX9KeySchedule.MaskedSrvBodyHex = hex.EncodeToString(maskedSrv)
	v.HLX9KeySchedule.MasterHex = hex.EncodeToString(m9[:])
	v.HLX9KeySchedule.C2SKeyHex = hex.EncodeToString(c2s9[:])
	v.HLX9KeySchedule.S2CKeyHex = hex.EncodeToString(s2c9[:])
	v.HLX9KeySchedule.ResSecretHex = hex.EncodeToString(res9[:])
	v.HLX9KeySchedule.SrvConfirmHex = hex.EncodeToString(conf9[:])

	// 4. Canonical HLC9 key schedule
	mc, c2sc, s2cc, resc, confc, err := deriveCompactSessionKeys(
		true, pskKey, cb, ssEE, ssES,
		cliPubX, srvPubX, srvStaticPub, cliMsg, srvHdr, maskedSrv,
	)
	if err != nil {
		t.Fatalf("deriveCompactSessionKeys: %v", err)
	}
	v.HLC9KeySchedule.PSKKeyHex = hex.EncodeToString(pskKey[:])
	v.HLC9KeySchedule.ChannelBindHex = hex.EncodeToString(cb)
	v.HLC9KeySchedule.SSEEHex = hex.EncodeToString(ssEE)
	v.HLC9KeySchedule.SSESHex = hex.EncodeToString(ssES)
	v.HLC9KeySchedule.CliPubXHex = hex.EncodeToString(cliPubX)
	v.HLC9KeySchedule.SrvPubXHex = hex.EncodeToString(srvPubX)
	v.HLC9KeySchedule.SrvStaticPubHex = hex.EncodeToString(srvStaticPub)
	v.HLC9KeySchedule.CliMsgHex = hex.EncodeToString(cliMsg)
	v.HLC9KeySchedule.SrvHdrHex = hex.EncodeToString(srvHdr)
	v.HLC9KeySchedule.MaskedSrvBodyHex = hex.EncodeToString(maskedSrv)
	v.HLC9KeySchedule.MasterHex = hex.EncodeToString(mc[:])
	v.HLC9KeySchedule.C2SKeyHex = hex.EncodeToString(c2sc[:])
	v.HLC9KeySchedule.S2CKeyHex = hex.EncodeToString(s2cc[:])
	v.HLC9KeySchedule.ResSecretHex = hex.EncodeToString(resc[:])
	v.HLC9KeySchedule.SrvConfirmHex = hex.EncodeToString(confc[:])

	// 5. Conflux attach tag
	var sid [16]byte
	for i := range sid {
		sid[i] = byte(0xA0 + i)
	}
	attNonce := bytes.Repeat([]byte{0x5A}, 16)
	attTag := ComputeAttachTag(m9, sid, attNonce, cb)
	v.ConfluxAttachTag.SessionMasterHex = hex.EncodeToString(m9[:])
	v.ConfluxAttachTag.SessionIDHex = hex.EncodeToString(sid[:])
	v.ConfluxAttachTag.NonceHex = hex.EncodeToString(attNonce)
	v.ConfluxAttachTag.ChannelBindHex = hex.EncodeToString(cb)
	v.ConfluxAttachTag.AttachTagHex = hex.EncodeToString(attTag[:])

	// 6. SPQR v2 ratchet key with chained epochMAC
	pqMix := bytes.Repeat([]byte{0xC1}, 32)
	epMAC := bytes.Repeat([]byte{0xD2}, 32)
	nextK := ratchetKeyWithMAC(c2s9, 1, pqMix, epMAC)
	v.SPQRRatchet.CurrentKeyHex = hex.EncodeToString(c2s9[:])
	v.SPQRRatchet.Epoch = 1
	v.SPQRRatchet.PQMixHex = hex.EncodeToString(pqMix)
	v.SPQRRatchet.EpochMACHex = hex.EncodeToString(epMAC)
	v.SPQRRatchet.NextKeyHex = hex.EncodeToString(nextK[:])

	// 7. AKEM-inspired masked UserID
	uid := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	userSec := bytes.Repeat([]byte{0x3E}, 32)
	cliNonce := bytes.Repeat([]byte{0x7C}, 32)
	maskedUID, akemTag, err := SealAnonymousAKEMIdentity(uid, userSec, ssES, cliPubX, srvStaticPub, cliNonce)
	if err != nil {
		t.Fatalf("SealAnonymousAKEMIdentity: %v", err)
	}
	v.AKEMMaskedUID.UserIDHex = hex.EncodeToString(uid[:])
	v.AKEMMaskedUID.UserSecretHex = hex.EncodeToString(userSec)
	v.AKEMMaskedUID.EphemSSHex = hex.EncodeToString(ssES)
	v.AKEMMaskedUID.EphemPubHex = hex.EncodeToString(cliPubX)
	v.AKEMMaskedUID.SrvStaticPubHex = hex.EncodeToString(srvStaticPub)
	v.AKEMMaskedUID.ClientNonceHex = hex.EncodeToString(cliNonce)
	v.AKEMMaskedUID.MaskedUIDHex = hex.EncodeToString(maskedUID[:])
	v.AKEMMaskedUID.AuthTagHex = hex.EncodeToString(akemTag[:])

	// 7b. R4 PQ Forward-Secret Anonymous AKEM Masked-UserID (PQLint hybrid combiner)
	const pqAnonEp uint64 = 1
	pqMasked, err := sealAnonymousAKEMIdentityPQWithKEM(
		uid, userSec, ssPQ, ctPQ, ssES, cliPubX, srvStaticPub, pqAnonEp, ekBytes, cliNonce,
	)
	if err != nil {
		t.Fatalf("sealAnonymousAKEMIdentityPQWithKEM: %v", err)
	}
	gotPQUID, pqOK := openAnonymousAKEMIdentityPQWithSS(
		pqMasked, ssPQ, ekBytes, ssES, cliPubX, srvStaticPub, cliNonce,
		func(u [8]byte) ([]byte, bool) { return userSec, u == uid },
	)
	if !pqOK || gotPQUID != uid {
		t.Fatalf("openAnonymousAKEMIdentityPQWithSS round-trip failed: uid=%x ok=%v", gotPQUID, pqOK)
	}
	v.AKEMMaskedUIDPQ.AnonPQEpoch = pqAnonEp
	v.AKEMMaskedUIDPQ.UserIDHex = hex.EncodeToString(uid[:])
	v.AKEMMaskedUIDPQ.UserSecretHex = hex.EncodeToString(userSec)
	v.AKEMMaskedUIDPQ.SSPQHex = hex.EncodeToString(ssPQ)
	v.AKEMMaskedUIDPQ.CTPQHex = hex.EncodeToString(ctPQ)
	v.AKEMMaskedUIDPQ.AnonPQEKHex = hex.EncodeToString(ekBytes)
	v.AKEMMaskedUIDPQ.EphemSSHex = hex.EncodeToString(ssES)
	v.AKEMMaskedUIDPQ.EphemPubHex = hex.EncodeToString(cliPubX)
	v.AKEMMaskedUIDPQ.SrvStaticPubHex = hex.EncodeToString(srvStaticPub)
	v.AKEMMaskedUIDPQ.ClientNonceHex = hex.EncodeToString(cliNonce)
	v.AKEMMaskedUIDPQ.MaskedUIDHex = hex.EncodeToString(pqMasked.MaskedUID[:])
	v.AKEMMaskedUIDPQ.AuthTagHex = hex.EncodeToString(pqMasked.AuthTag[:])

	// 8. Ed25519 Signed Server Statement Manifest
	srvSeed := bytes.Repeat([]byte{0x29}, 32)
	pubM, privM, err := DeriveManifestSigningKey(srvSeed)
	if err != nil {
		t.Fatalf("DeriveManifestSigningKey: %v", err)
	}
	mf := ServerManifest{
		Version:         ManifestVersion,
		Epoch:           1,
		IssuedAt:        1766102400,
		ExpiresAt:       1766707200,
		ServerStaticPub: srvStaticPub,
		AltSNIs:         []string{"github.com", "www.figma.com"},
	}
	stmt, err := SignServerManifest(privM, mf)
	if err != nil {
		t.Fatalf("SignServerManifest: %v", err)
	}
	signedWire, err := stmt.Marshal()
	if err != nil {
		t.Fatalf("stmt.Marshal: %v", err)
	}
	parsedStmt, err := UnmarshalSignedStatement(signedWire)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement: %v", err)
	}
	if _, err := VerifySignedManifest(parsedStmt, ed25519.PublicKey(pubM), srvStaticPub, 0, 1766200000); err != nil {
		t.Fatalf("VerifySignedManifest: %v", err)
	}
	m1Hash := ManifestPayloadHash(stmt.Payload)
	v.SignedManifest.ServerSeedHex = hex.EncodeToString(srvSeed)
	v.SignedManifest.PubKeyHex = hex.EncodeToString(pubM)
	v.SignedManifest.Epoch = mf.Epoch
	v.SignedManifest.IssuedAtUnix = mf.IssuedAt
	v.SignedManifest.ExpiresAtUnix = mf.ExpiresAt
	v.SignedManifest.PayloadHex = hex.EncodeToString(signedWire)
	v.SignedManifest.PayloadHash = hex.EncodeToString(m1Hash[:])

	// 8b. R5 Hash-Chained + Witness Co-Signed Manifest (Epoch 2 -> PrevManifestHash = m1Hash)
	witSeed := bytes.Repeat([]byte{0x57}, 32)
	witPriv := ed25519.NewKeyFromSeed(witSeed)
	witPub := witPriv.Public().(ed25519.PublicKey)
	mf2 := ServerManifest{
		Version:          ManifestVersion,
		Epoch:            2,
		IssuedAt:         1766200000,
		ExpiresAt:        1766804800,
		ServerStaticPub:  srvStaticPub,
		AltSNIs:          []string{"github.com", "www.figma.com", "en.wikipedia.org"},
		Capabilities:     []string{"akem-pq-wire", "manifest-chain"},
		PrevManifestHash: m1Hash[:],
	}
	stmt2, err := SignServerManifest(privM, mf2)
	if err != nil {
		t.Fatalf("SignServerManifest ep2: %v", err)
	}
	ws, err := CoSignManifestWitness(witPriv, stmt2)
	if err != nil {
		t.Fatalf("CoSignManifestWitness: %v", err)
	}
	stmt2.WitnessSigs = []WitnessSignature{ws}
	signedWire2, err := stmt2.Marshal()
	if err != nil {
		t.Fatalf("stmt2.Marshal: %v", err)
	}
	parsedStmt2, err := UnmarshalSignedStatement(signedWire2)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement ep2: %v", err)
	}
	_, m2Hash, err := VerifySignedManifestChain(parsedStmt2, ManifestVerifyOptions{
		ExpectedSignerPub:       ed25519.PublicKey(pubM),
		ExpectedServerStaticPub: srvStaticPub,
		LastEpoch:               1,
		LastPayloadHash:         m1Hash,
		HasLastHash:             true,
		RequireHashChain:        true,
		WitnessPubs:             []ed25519.PublicKey{witPub},
		MinWitnessQuorum:        1,
		NowUnix:                 1766250000,
	})
	if err != nil {
		t.Fatalf("VerifySignedManifestChain ep2: %v", err)
	}
	v.SignedManifestChain.Epoch = mf2.Epoch
	v.SignedManifestChain.PrevHashHex = hex.EncodeToString(m1Hash[:])
	v.SignedManifestChain.WitnessSeedHex = hex.EncodeToString(witSeed)
	v.SignedManifestChain.WitnessPubHex = hex.EncodeToString(witPub)
	v.SignedManifestChain.PayloadHex = hex.EncodeToString(signedWire2)
	v.SignedManifestChain.PayloadHash = hex.EncodeToString(m2Hash[:])

	// 9. H14 Wire Frames (AES-256-GCM & ChaCha20-Poly1305)
	var frameKey [32]byte
	for i := range frameKey {
		frameKey[i] = byte(0x10 + i)
	}
	const framePayload = "aether-helix-v81-vector"
	for _, tc := range []struct {
		name string
		cid  byte
	}{
		{"aes256gcm_ep0_seq0", cipherAES256GCM},
		{"chacha20poly1305_ep0_seq0", cipherChaCha20Poly1305},
	} {
		var buf bytes.Buffer
		st, err := newStream(&nopWriteCloser{&buf}, true, tc.cid, frameKey, frameKey, m9, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		if err != nil {
			t.Fatalf("newStream(%s): %v", tc.name, err)
		}
		st.wMu.Lock()
		if err := st.writeFrameLocked(flagData, []byte(framePayload), 16); err != nil {
			st.wMu.Unlock()
			t.Fatalf("writeFrameLocked(%s): %v", tc.name, err)
		}
		st.wMu.Unlock()
		wireBytes := append([]byte(nil), buf.Bytes()...)

		// Verify round-trip decode matches exact plaintext
		rxSt, err := newStream(&nopReadCloser{bytes.NewReader(wireBytes)}, false, tc.cid, frameKey, frameKey, m9, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		if err != nil {
			t.Fatalf("rx newStream(%s): %v", tc.name, err)
		}
		got := make([]byte, len(framePayload))
		if n, err := rxSt.Read(got); err != nil || n != len(framePayload) || string(got) != framePayload {
			t.Fatalf("H14 vector decode(%s): n=%d err=%v got=%q", tc.name, n, err, string(got))
		}
		_ = st.Close()
		_ = rxSt.Close()

		v.H14WireFrames = append(v.H14WireFrames, struct {
			Name       string `json:"name"`
			CipherID   byte   `json:"cipher_id"`
			KeyHex     string `json:"stream_key_hex"`
			Epoch      uint32 `json:"epoch"`
			Seq        uint64 `json:"seq"`
			Flags      byte   `json:"flags"`
			PadLen     int    `json:"pad_len"`
			PayloadUTF string `json:"payload_utf8"`
			WireHex    string `json:"wire_hex"`
		}{
			Name:       tc.name,
			CipherID:   tc.cid,
			KeyHex:     hex.EncodeToString(frameKey[:]),
			Epoch:      0,
			Seq:        0,
			Flags:      flagData,
			PadLen:     16,
			PayloadUTF: framePayload,
			WireHex:    hex.EncodeToString(wireBytes),
		})
	}

	// 10. Stateless XChaCha20-Poly1305 + 256-bit Bellare-Hoang CTX/CMT-4 vector (deterministic nonce)
	var slKey [32]byte
	for i := range slKey {
		slKey[i] = byte(0x80 + i)
	}
	slNonce := bytes.Repeat([]byte{0x3F}, StatelessNonceSize)
	slAAD := []byte("helix-stateless-aad")
	const slPlain = "stateless-cmt4-payload"
	aead, err := chacha20poly1305.NewX(slKey[:])
	if err != nil {
		t.Fatalf("chacha20poly1305.NewX: %v", err)
	}
	hdrLen := StatelessNonceSize + StatelessCMTSize
	slWire := make([]byte, hdrLen, hdrLen+len(slPlain)+StatelessTagSize)
	copy(slWire[:StatelessNonceSize], slNonce)
	slWire = aead.Seal(slWire, slNonce, []byte(slPlain), slAAD)
	slTag := slWire[len(slWire)-StatelessTagSize:]
	slCMT := computeStatelessCommit(slKey, slNonce, slAAD, slTag)
	copy(slWire[StatelessNonceSize:hdrLen], slCMT[:])
	decSL, err := OpenStatelessPacket(slKey, slWire, slAAD)
	if err != nil || string(decSL) != slPlain {
		t.Fatalf("OpenStatelessPacket vector verify: err=%v dec=%q", err, string(decSL))
	}
	v.StatelessCMT4.KeyHex = hex.EncodeToString(slKey[:])
	v.StatelessCMT4.NonceHex = hex.EncodeToString(slNonce)
	v.StatelessCMT4.AADHex = hex.EncodeToString(slAAD)
	v.StatelessCMT4.PlainUTF8 = slPlain
	v.StatelessCMT4.WireHex = hex.EncodeToString(slWire)
	v.StatelessCMT4.CMT4TagHex = hex.EncodeToString(slCMT[:])

	// 11. ACVP ML-KEM-768 negative mutation vectors (IACR ePrint 2026/3388):
	//     Verify modulus-check rejection (coeff = q=3329 and 4095) and invalid lengths fail closed.
	ekBadQ := buildMutatedMLKEM768EK(t, 0, 3329, 0)
	ekBadMax := buildMutatedMLKEM768EK(t, 0, 4095, 4095)
	if _, err := mlkem.NewEncapsulationKey768(ekBadQ); err == nil {
		t.Fatal("ACVP negative vector ekBadQ (coeff=3329) unexpectedly accepted")
	}
	if _, err := mlkem.NewEncapsulationKey768(ekBadMax); err == nil {
		t.Fatal("ACVP negative vector ekBadMax (coeff=4095) unexpectedly accepted")
	}
	if _, err := mlkem.NewEncapsulationKey768(ekBadQ[:mlkem.EncapsulationKeySize768-1]); err == nil {
		t.Fatal("ACVP negative vector truncated EK (1183B) unexpectedly accepted")
	}
	v.ACVPMLKEM768Negative.EKCoeffEqQ3329Hex = hex.EncodeToString(ekBadQ)
	v.ACVPMLKEM768Negative.EKCoeffMax4095Hex = hex.EncodeToString(ekBadMax)
	v.ACVPMLKEM768Negative.EKTruncatedLen = mlkem.EncapsulationKeySize768 - 1
	v.ACVPMLKEM768Negative.CTTruncatedLen = mlkem.CiphertextSize768 - 1
	v.ACVPMLKEM768Negative.ModulusQ = 3329
	v.ACVPMLKEM768Negative.ExpectedRejectAll = true

	return v
}

// TestSpecGoldenVectors verifies exact bit-for-bit compliance with docs/spec/test_vectors.json.
// Set AETHER_UPDATE_VECTORS=1 to regenerate the golden JSON after an intentional spec bump.
func TestSpecGoldenVectors(t *testing.T) {
	got := computeSpecTestVectors(t)
	gotJSON, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("marshal vectors: %v", err)
	}
	gotJSON = append(gotJSON, '\n')

	vecPath := filepath.Join("..", "..", "..", "docs", "spec", "test_vectors.json")
	if os.Getenv("AETHER_UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(vecPath, gotJSON, 0644); err != nil {
			t.Fatalf("write golden vectors: %v", err)
		}
		t.Logf("Updated golden spec test vectors -> %s (%d bytes)", vecPath, len(gotJSON))
		return
	}

	wantJSON, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read golden vectors %s (run with AETHER_UPDATE_VECTORS=1 to generate): %v", vecPath, err)
	}
	wantJSON = bytes.ReplaceAll(wantJSON, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(bytes.TrimSpace(gotJSON), bytes.TrimSpace(wantJSON)) {
		t.Fatalf("SPEC VECTOR DRIFT: implementation output no longer matches %s!", vecPath)
	}
}
