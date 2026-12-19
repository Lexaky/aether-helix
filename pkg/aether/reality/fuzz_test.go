package reality

import (
	"crypto/ecdh"
	"testing"
	"time"
)

func FuzzParseClientHello(f *testing.F) {
	if rawCH, err := buildProbeClientHello("en.wikipedia.org"); err == nil && len(rawCH) > 5 {
		f.Add(rawCH[5:])
		f.Add(rawCH)
	}
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractClientHelloSessionID(data)
		_, _ = extractClientHelloSessionIDFromHS(data)
		_, _ = extractClientHelloRandomFromHS(data)
		_, _ = extractClientHelloSNI(data)
		_, _ = extractClientHelloX25519KeyShare(data)
		_, _ = extractClientHelloX25519KeyShares(data)
		_, _ = zeroClientHelloSID(data)
		_ = validateClientHelloStructureAndKeyShares(data)
	})
}

func FuzzVerifySessionID(f *testing.F) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	srvPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		f.Fatal(err)
	}
	cliPriv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		f.Fatal(err)
	}
	ss, err := cliPriv.ECDH(srvPriv.PublicKey())
	if err != nil {
		f.Fatal(err)
	}
	var chRand [32]byte
	for i := range chRand {
		chRand[i] = byte(0xA0 + i)
	}
	aad := make([]byte, 96)
	aad[0] = 0x01
	aad[38] = 32
	now := time.Now().Unix()
	const psk = "fuzz-verify-session-id-v75-psk-secret"
	var sid8 [8]byte
	sid8[0] = 0x11
	validSID, err := SealECDHBoundSessionID(psk, ss, chRand[:], sid8, AuthDirect, aad, now)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(validSID[:], ss, chRand[:], aad, sid8[:])
	f.Add(make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 71), make([]byte, 8))
	f.Add([]byte{1, 2, 3}, []byte{4, 5}, []byte{6}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, sid, fuzzSS, fuzzRand, fuzzAAD, shortIDBytes []byte) {
		var allow [][8]byte
		if len(shortIDBytes) >= 8 {
			var s8 [8]byte
			copy(s8[:], shortIDBytes[:8])
			allow = [][8]byte{s8}
		}
		_ = VerifySessionIDMode(sid, psk, nil)
		_, _, _ = VerifyECDHBoundSessionID(sid, psk, fuzzSS, fuzzRand, fuzzAAD, allow, nil, now)
	})
}
