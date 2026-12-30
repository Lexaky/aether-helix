package reality

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/netutil"
)

// buildMinimalValidTLS13ClientHelloHS constructs a minimal RFC 8446 compliant TLS 1.3
// ClientHello handshake message (without 5B TLS record header) for controlled TLSident mutations.
func buildMinimalValidTLS13ClientHelloHS(t *testing.T, sni string, extraExts []byte, legacyVer uint16, ciphers []uint16, compMethods []byte) []byte {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()

	var exts bytes.Buffer
	// 1. server_name (0x0000)
	if sni != "" {
		var sniExt bytes.Buffer
		sniListLen := 1 + 2 + len(sni)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(sniListLen))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)))
		sniExt.WriteString(sni)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
		exts.Write(sniExt.Bytes())
	}
	// 2. supported_versions (0x002b) = [0x0304]
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	// 3. key_share (0x0033) = [X25519]
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(4+len(pub)))
	_ = binary.Write(&ks, binary.BigEndian, uint16(tls.X25519))
	_ = binary.Write(&ks, binary.BigEndian, uint16(len(pub)))
	ks.Write(pub)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ks.Len()))
	exts.Write(ks.Bytes())
	// Optional mutated extensions appended
	exts.Write(extraExts)

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, legacyVer)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	body.WriteByte(32)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.Write(sid)
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, cs := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, cs)
	}
	body.WriteByte(byte(len(compMethods)))
	body.Write(compMethods)
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())
	return hs
}

func wrapTLSRecord(verMajor, verMinor byte, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = 0x16
	rec[1] = verMajor
	rec[2] = verMinor
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func TestV76TLSidentPreParserRejectsRFC8446EdgeViolations(t *testing.T) {
	// Baseline valid TLS 1.3 ClientHello MUST pass structural validator
	validHS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	if !validateClientHelloStructureAndKeyShares(validHS) {
		t.Fatalf("baseline valid TLS 1.3 ClientHello unexpectedly rejected")
	}

	// 1. Legacy version != 0x0303 (TLS 1.0 = 0x0301)
	badVer := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS10, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	if validateClientHelloStructureAndKeyShares(badVer) {
		t.Fatalf("TLSident violation: legacy_version 0x0301 must be rejected to fallback")
	}

	// 2. Non-null legacy_compression_methods ([0x00, 0x01])
	badComp := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00, 0x01})
	if validateClientHelloStructureAndKeyShares(badComp) {
		t.Fatalf("TLSident violation: non-null compression_methods must be rejected to fallback")
	}

	// 3. No TLS 1.3 cipher suite (TLS 1.2 RSA cipher only)
	noTLS13CS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS12, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, []byte{0x00})
	if validateClientHelloStructureAndKeyShares(noTLS13CS) {
		t.Fatalf("TLSident violation: ClientHello without TLS 1.3 cipher suite must be rejected to fallback")
	}

	// 4. Duplicate extension (second server_name 0x0000)
	dupSNI := []byte{0x00, 0x00, 0x00, 0x00}
	hsDupExt := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", dupSNI, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	if validateClientHelloStructureAndKeyShares(hsDupExt) {
		t.Fatalf("TLSident violation: duplicate extension must be rejected to fallback")
	}

	// 5. pre_shared_key (0x0029) NOT last extension (followed by padding 0x0015)
	pskNotLast := []byte{
		0x00, 0x29, 0x00, 0x02, 0x00, 0x00, // pre_shared_key
		0x00, 0x15, 0x00, 0x02, 0x00, 0x00, // trailing padding extension
	}
	hsPSKNotLast := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", pskNotLast, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	if validateClientHelloStructureAndKeyShares(hsPSKNotLast) {
		t.Fatalf("TLSident violation: non-last pre_shared_key extension must be rejected to fallback")
	}

	// 6. Duplicate X25519 group inside key_share
	priv1, _ := ecdh.X25519().GenerateKey(rand.Reader)
	priv2, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var dupKS bytes.Buffer
	_ = binary.Write(&dupKS, binary.BigEndian, uint16(2*(4+32)))
	_ = binary.Write(&dupKS, binary.BigEndian, uint16(tls.X25519))
	_ = binary.Write(&dupKS, binary.BigEndian, uint16(32))
	dupKS.Write(priv1.PublicKey().Bytes())
	_ = binary.Write(&dupKS, binary.BigEndian, uint16(tls.X25519))
	_ = binary.Write(&dupKS, binary.BigEndian, uint16(32))
	dupKS.Write(priv2.PublicKey().Bytes())

	// Build raw HS with duplicate key_share groups
	var exts bytes.Buffer
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(dupKS.Len()))
	exts.Write(dupKS.Bytes())
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(tls.VersionTLS12))
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(tls.TLS_AES_128_GCM_SHA256))
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())
	hsDupGroup := make([]byte, 4+body.Len())
	hsDupGroup[0] = 0x01
	hsDupGroup[1] = byte(body.Len() >> 16)
	hsDupGroup[2] = byte(body.Len() >> 8)
	hsDupGroup[3] = byte(body.Len())
	copy(hsDupGroup[4:], body.Bytes())
	if validateClientHelloStructureAndKeyShares(hsDupGroup) {
		t.Fatalf("TLSident violation: duplicate key_share group must be rejected to fallback")
	}
}

// TestV76TLSidentEndToEndDonorByteParity proves 100% byte-for-byte response parity between
// a direct non-Go donor (simulated OpenSSL/BoringSSL emitting library-specific alerts) and
// our Aether-Reality Listener across 12 TLSident active-probing vectors (arXiv:2612.18289).
func TestV76TLSidentEndToEndDonorByteParity(t *testing.T) {
	// Start a deterministic mock non-Go donor that returns a distinct signature response
	// (simulating OpenSSL-specific alert codes & HTTP errors) based on exact wire input!
	donorLn, err := netutil.ListenTCPNoMPTCP(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()

	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 20000)
				n, _ := conn.Read(buf)
				in := buf[:n]
				// Emit deterministic mock-OpenSSL alert/response fingerprinting exact input
				var resp []byte
				if len(in) >= 4 && string(in[:4]) == "GET " {
					resp = []byte("HTTP/1.1 400 Bad Request\r\nServer: mock-openssl-nginx\r\nConnection: close\r\n\r\n")
				} else if len(in) >= 5 && in[0] == 0x16 {
					// TLS alert record carrying OpenSSL-style tag + exact input length echo
					resp = []byte{0x15, 0x03, 0x03, 0x00, 0x04, 0x02, 0x2f, byte(len(in) >> 8), byte(len(in))}
				} else {
					resp = []byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46}
				}
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	// Start Aether-Reality Listener backed by this mock donor
	rlRawLn, err := netutil.ListenTCPNoMPTCP(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{0x42}, 32)
	cert, err := GenerateParityCert("en.wikipedia.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "tlsident-parity-psk-2026", donorLn.Addr().String(), nil, ListenerOptions{
		ServerStaticSeed:         seed,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()
	go func() {
		for {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Build 12 TLSident edge-case active probes
	validHS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	dupExtHS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", []byte{0x00, 0x00, 0x00, 0x00}, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	badCompHS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", nil, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00, 0x01})
	pskMidHS := buildMinimalValidTLS13ClientHelloHS(t, "en.wikipedia.org", []byte{0x00, 0x29, 0x00, 0x02, 0x00, 0x00, 0x00, 0x15, 0x00, 0x02, 0x00, 0x00}, tls.VersionTLS12, []uint16{tls.TLS_AES_128_GCM_SHA256}, []byte{0x00})
	trailingRec := append(wrapTLSRecord(0x03, 0x01, validHS), []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}...)

	probes := []struct {
		name      string
		wire      []byte
		halfClose bool
	}{
		{"01_http_get_non_tls", []byte("GET / HTTP/1.1\r\nHost: en.wikipedia.org\r\n\r\n"), false},
		{"02_ssh_banner_non_tls", []byte("SSH-2.0-OpenSSH_9.9\r\n"), false},
		{"03_sslv3_record_version", wrapTLSRecord(0x03, 0x00, validHS), false},
		{"04_invalid_record_ver_0305", wrapTLSRecord(0x03, 0x05, validHS), false},
		{"05_zero_len_tls_record", []byte{0x16, 0x03, 0x01, 0x00, 0x00}, false},
		{"06_oversized_record_header", append([]byte{0x16, 0x03, 0x01, 0x40, 0x01}, bytes.Repeat([]byte{0xAA}, 32)...), true},
		{"07_non_clienthello_hs_type", wrapTLSRecord(0x03, 0x03, []byte{0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00}), false},
		{"08_clienthello_trailing_ccs", trailingRec, false},
		{"09_duplicate_extension", wrapTLSRecord(0x03, 0x01, dupExtHS), false},
		{"10_non_null_compression", wrapTLSRecord(0x03, 0x01, badCompHS), false},
		{"11_psk_not_last_extension", wrapTLSRecord(0x03, 0x01, pskMidHS), false},
		{"12_truncated_ch_halfclose", []byte{0x16, 0x03, 0x01, 0x00, 0x90, 0x01, 0x00, 0x00, 0x8c, 0x03, 0x03, 0xde, 0xad}, true},
	}

	runProbe := func(addr string, wire []byte, halfClose bool) []byte {
		c, err := netutil.NewNoMPTCPDialer(2*time.Second).DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(wire); err != nil {
			t.Fatalf("write %s: %v", addr, err)
		}
		if halfClose {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}
		resp, _ := io.ReadAll(c)
		return resp
	}

	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			wantDonor := runProbe(donorLn.Addr().String(), p.wire, p.halfClose)
			gotReality := runProbe(rl.Addr().String(), p.wire, p.halfClose)
			if len(wantDonor) == 0 {
				t.Fatalf("mock donor returned empty response for %s", p.name)
			}
			if !bytes.Equal(gotReality, wantDonor) {
				t.Fatalf("TLSident PARITY BREAK on %s!\n  donor  : %x\n  reality: %x", p.name, wantDonor, gotReality)
			}
		})
	}
	if rl.AuthedCount.Load() != 0 {
		t.Fatalf("TLSident probes must NEVER authenticate (got AuthedCount=%d)", rl.AuthedCount.Load())
	}
	if rl.FallbackCount.Load() < int64(len(probes)) {
		t.Fatalf("expected all %d TLSident probes to splice to donor, got FallbackCount=%d", len(probes), rl.FallbackCount.Load())
	}
}
