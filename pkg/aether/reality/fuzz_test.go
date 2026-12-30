package reality

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type sliceReadConn struct {
	r *bytes.Reader
}

func (c *sliceReadConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *sliceReadConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *sliceReadConn) Close() error                       { return nil }
func (c *sliceReadConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *sliceReadConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *sliceReadConn) SetDeadline(_ time.Time) error      { return nil }
func (c *sliceReadConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *sliceReadConn) SetWriteDeadline(_ time.Time) error { return nil }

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

func FuzzVerifyO1UserSessionID(f *testing.F) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 7)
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
		chRand[i] = byte(0x55 + i)
	}
	aad := make([]byte, 96)
	aad[0] = 0x01
	aad[38] = 32
	now := time.Now().Unix()
	uid := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	const userSecret = "fuzz-o1-user-secret-256bit-key-material"

	validDirect, err := SealO1UserSessionID(userSecret, ss, chRand[:], uid, AuthDirect, aad, now)
	if err != nil {
		f.Fatal(err)
	}
	validBridge, err := sealO1UserSessionIDWithFlags(userSecret, ss, chRand[:], uid, AuthDirect, FlagBridgeRelay, aad, now)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(validDirect[:], ss, chRand[:], aad)
	f.Add(validBridge[:], ss, chRand[:], aad)
	f.Add(make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 71))
	f.Add([]byte{1, 2, 3}, []byte{4}, []byte{}, []byte{})

	lookup := func(id [8]byte) (string, bool) {
		if id == uid {
			return userSecret, true
		}
		return "", false
	}

	f.Fuzz(func(t *testing.T, sid, fuzzSS, fuzzRand, fuzzAAD []byte) {
		_, _, _, _ = VerifyO1UserSessionID(sid, fuzzSS, fuzzRand, fuzzAAD, lookup, nil, now)
		_, _, _, _, _ = verifyO1UserSessionIDWithFlags(sid, fuzzSS, fuzzRand, fuzzAAD, lookup, nil, now)
	})
}

func FuzzReadClientHelloRecords(f *testing.F) {
	if rawCH, err := buildProbeClientHello("github.com"); err == nil && len(rawCH) > 5 {
		f.Add(rawCH)
		if r1, r2, _, ok := SplitTLSClientHelloRecord(rawCH); ok {
			f.Add(append(append([]byte(nil), r1...), r2...))
		}
		if recs, ok := SplitTLSClientHelloSoft(rawCH); ok {
			var joined []byte
			for _, r := range recs {
				joined = append(joined, r...)
			}
			f.Add(joined)
		}
	}
	f.Add([]byte{})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: github.com\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x01, 0x40, 0x01, 0x01, 0x00, 0x00, 0x04})

	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 32768 {
			wire = wire[:32768]
		}
		conn := &sliceReadConn{r: bytes.NewReader(wire)}
		raw, hs, isCH, _ := readClientHelloRecordsWithTimeout(conn, 5*time.Millisecond)
		if isCH && (len(hs) < 4 || len(raw) == 0) {
			t.Fatalf("isCH=true with invalid buffers: raw=%d hs=%d", len(raw), len(hs))
		}
	})
}

func FuzzParseServerHelloRecord(f *testing.F) {
	// Seed a synthetic RFC 8446 TLS 1.3 ServerHello record with supported_versions + key_share.
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32))
	body.WriteByte(32)
	body.Write(make([]byte, 32))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	body.WriteByte(0x00)
	exts := []byte{
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
		0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share: X25519
	}
	exts = append(exts, make([]byte, 32)...)
	_ = binary.Write(&body, binary.BigEndian, uint16(len(exts)))
	body.Write(exts)

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x02
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	f.Add(rec)
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x03, 0x00, 0x2a, 0x02})
	f.Add(bytes.Repeat([]byte{0x16, 0x03, 0x03, 0x00, 0x40}, 4))

	f.Fuzz(func(t *testing.T, data []byte) {
		info, ok := ParseServerHelloRecord(data)
		if ok {
			_ = ComputeJA4S(info)
			_ = IsGoTLSServerParityCompatible(info, 4)
		}
	})
}

var _ io.Reader = (*bytes.Reader)(nil)
