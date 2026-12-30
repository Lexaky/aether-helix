package reality

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
)

func TestRealityAuthAndUnauthDonorFallback(t *testing.T) {
	const psk = "reality-unit-test-secret-2026"

	donorCert, err := common.GenerateSelfSignedCert("real-donor.example")
	if err != nil {
		t.Fatalf("donor cert: %v", err)
	}
	donorLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{donorCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	defer donorLn.Close()
	donorMux := http.NewServeMux()
	donorMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("REAL-DONOR-WEBSITE"))
	})
	donorSrv := &http.Server{Handler: donorMux}
	go func() { _ = donorSrv.Serve(donorLn) }()
	defer donorSrv.Close()

	aetherCert, err := common.GenerateSelfSignedCert("internal-aether.local")
	if err != nil {
		t.Fatalf("aether cert: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	rl := NewListenerWithOptions(rawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{AllowPrivateDonorForTest: true})
	defer rl.Close()

	aetherMux := http.NewServeMux()
	aetherMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AETHER-AUTHED-BACKEND"))
	})
	aetherSrv := &http.Server{Handler: aetherMux}
	_ = http2.ConfigureServer(aetherSrv, &http2.Server{})
	go func() { _ = aetherSrv.Serve(rl) }()
	defer aetherSrv.Close()

	// Test A: Unauthenticated active probe -> MUST receive donor's cert & "REAL-DONOR-WEBSITE"!
	probeConn, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
		ServerName:         "real-donor.example",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("unauth probe dial: %v", err)
	}
	probeCN := probeConn.ConnectionState().PeerCertificates[0].Subject.CommonName
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: real-donor.example\r\nConnection: close\r\n\r\n"))
	probeResp, _ := io.ReadAll(probeConn)
	_ = probeConn.Close()
	if probeCN != "real-donor.example" {
		t.Fatalf("SECURITY LEAK: unauth prober saw cert CN=%q instead of donor!", probeCN)
	}
	if !bytes.HasSuffix(probeResp, []byte("REAL-DONOR-WEBSITE")) {
		t.Fatalf("unauth prober did not receive donor website: %q", string(probeResp))
	}

	// Test B: Authenticated DialRealityUTLS (Chrome 133 + Reality peer cert proof) -> MUST reach AETHER-AUTHED-BACKEND!
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return DialRealityUTLS(ctx, rawLn.Addr().String(), "real-donor.example", psk)
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := cli.Get("https://real-donor.example/")
	if err != nil {
		t.Fatalf("authed reality GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "AETHER-AUTHED-BACKEND" {
		t.Fatalf("authed client got %q, want AETHER-AUTHED-BACKEND", string(body))
	}

	// Test C: Replay attack check on VerifySessionID
	sid := GenerateSessionID(psk)
	if !VerifySessionID(sid[:], psk, rl.rc) {
		t.Fatal("first use of fresh SessionID must verify")
	}
	if VerifySessionID(sid[:], psk, rl.rc) {
		t.Fatal("REPLAY LEAK: second use of identical SessionID must be rejected!")
	}
}

func TestRealityV2HandshakeRecordParity(t *testing.T) {
	cases := []struct {
		name string
		prof *DonorProfile
	}{
		{"Apple-RSA2048-3263B", &DonorProfile{SNI: "www.apple.com", TargetCertRecLen: 3263, CertVerifyRecLen: 281, IsRSA: true, SendTickets: false}},
		{"Edge-ECDSA-2765B", &DonorProfile{SNI: "www.microsoft.com", TargetCertRecLen: 2765, CertVerifyRecLen: 96, IsRSA: false, SendTickets: false}},
	}
	for _, tc := range cases {
		cert, err := GenerateParityCert(tc.prof.SNI, tc.prof)
		if err != nil {
			t.Fatalf("%s GenerateParityCert: %v", tc.name, err)
		}
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		tlsCfg := &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			NextProtos:             []string{"h2", "http/1.1"},
		}
		go func() {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			sc := tls.Server(c, tlsCfg)
			_ = sc.Handshake()
			_ = sc.Close()
		}()
		got, err := ProbeDonorProfileAllowPrivate(rawLn.Addr().String(), tc.prof.SNI, true)
		_ = rawLn.Close()
		if err != nil {
			t.Fatalf("%s ProbeDonorProfile: %v", tc.name, err)
		}
		if got.TargetCertRecLen != tc.prof.TargetCertRecLen {
			t.Fatalf("%s Cert record len=%d, want EXACT %d (all=%v)", tc.name, got.TargetCertRecLen, tc.prof.TargetCertRecLen, got.RecordLens)
		}
		if got.IsRSA != tc.prof.IsRSA {
			t.Fatalf("%s IsRSA=%v, want %v", tc.name, got.IsRSA, tc.prof.IsRSA)
		}
		if got.SendTickets {
			t.Fatalf("%s leaked unexpected NewSessionTicket record! recs=%v", tc.name, got.RecordLens)
		}
		if len(got.RecordLens) != 6 {
			t.Fatalf("%s expected 6 records, got %d (%v)", tc.name, len(got.RecordLens), got.RecordLens)
		}
		if !got.NegotiatedPQ || got.SelectedGroup != tls.X25519MLKEM768 {
			t.Fatalf("%s expected PQ X25519MLKEM768 probe negotiation, got group=0x%04x", tc.name, uint16(got.SelectedGroup))
		}
	}
}

func TestRealityDirectRawTLSAndAndroidProfile(t *testing.T) {
	const psk = "reality-direct-v4-test-2026"
	cert, _ := common.GenerateSelfSignedCert("www.microsoft.com")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{SkipInitialProbe: true})
	defer rl.Close()

	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	for _, tc := range []struct {
		name string
		fn   func(context.Context) (net.Conn, error)
	}{
		{"Desktop-Chrome133-Direct", func(ctx context.Context) (net.Conn, error) {
			return DialRealityWithOptions(ctx, rawLn.Addr().String(), "www.microsoft.com", psk, true, DialOptions{OSProfile: OSProfileDesktop})
		}},
		{"Android-Chrome133-Direct", func(ctx context.Context) (net.Conn, error) {
			return DialRealityWithOptions(ctx, rawLn.Addr().String(), "www.microsoft.com", psk, true, DialOptions{OSProfile: OSProfileAndroid})
		}},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := tc.fn(ctx)
		cancel()
		if err != nil {
			t.Fatalf("%s dial failed: %v", tc.name, err)
		}
		msg := []byte("HELIX-DIRECT-RAW-TLS13-" + tc.name)
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("%s write: %v", tc.name, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
			t.Fatalf("%s echo mismatch: got %q err=%v", tc.name, string(got), err)
		}
		_ = c.Close()
	}
	if rl.DirectCount.Load() != 2 {
		t.Fatalf("expected DirectCount=2, got %d", rl.DirectCount.Load())
	}
}

func TestAUD01RealityMITMRejectedBeforeInnerBytes(t *testing.T) {
	const psk = "aud01-mitm-secret-psk-2026"

	// 1. Active MITM server presenting an attacker-generated self-signed TLS 1.3 cert!
	mitmCert, err := common.GenerateSelfSignedCert("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	var mitmBytesReceived atomic.Int64
	mitmRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mitmRawLn.Close()
	mitmTLSLn := tls.NewListener(mitmRawLn, &tls.Config{
		Certificates: []tls.Certificate{mitmCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() {
		for {
			c, err := mitmTLSLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				if n > 0 {
					mitmBytesReceived.Add(int64(n))
				}
			}(c)
		}
	}()

	// Case A: Default DialRealityUTLS MUST reject active MITM during TLS handshake (0 inner bytes sent!)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := DialRealityUTLS(ctx, mitmRawLn.Addr().String(), "www.microsoft.com", psk)
	if err == nil {
		_ = conn.Close()
		t.Fatal("AUD-01 FAILURE: active MITM was accepted by DialRealityUTLS!")
	}
	if !errors.Is(err, ErrPeerVerificationFailed) {
		t.Fatalf("expected ErrPeerVerificationFailed against MITM, got: %v", err)
	}

	// Case B: ServerCertPin mismatch MUST reject active MITM!
	fakePin := "0000000000000000000000000000000000000000000000000000000000000000"
	conn, err = DialRealityWithOptions(ctx, mitmRawLn.Addr().String(), "www.microsoft.com", psk, false, DialOptions{
		ServerCertPin: fakePin,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("AUD-01 FAILURE: MITM bypassed ServerCertPin!")
	}

	time.Sleep(50 * time.Millisecond)
	if got := mitmBytesReceived.Load(); got != 0 {
		t.Fatalf("AUD-01 LEAK: MITM received %d inner bytes before rejection!", got)
	}

	// Case C: Insider MITM (knows PSK, runs rogue reality.Listener with DIFFERENT ServerStaticSeed!)
	// M-01: Client configured with real server's ServerStaticPub seals an ECDH-bound SessionID to realPub.
	// The rogue server CANNOT decrypt it -> falls back to donor (AuthedCount == 0), 0 inner bytes leaked!
	realSeed := make([]byte, 32)
	rogueSeed := make([]byte, 32)
	_, _ = rand.Read(realSeed)
	_, _ = rand.Read(rogueSeed)
	realKey, err := deriveServerStaticKeyFromSeed(realSeed)
	if err != nil {
		t.Fatal(err)
	}
	realPub := realKey.PublicKey().Bytes()

	rogueRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rogueCert, _ := common.GenerateSelfSignedCert("www.microsoft.com")
	rogueRL := NewListenerWithOptions(rogueRawLn, rogueCert, psk, "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed: rogueSeed,
		SkipInitialProbe: true,
	})
	defer rogueRL.Close()
	rogueRL.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 256)
		if n, _ := c.Read(buf); n > 0 {
			mitmBytesReceived.Add(int64(n))
		}
	})

	conn, err = DialRealityWithOptions(ctx, rogueRawLn.Addr().String(), "www.microsoft.com", psk, true, DialOptions{
		ServerStaticPub: realPub,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("AUD-01/AUD-08 FAILURE: PSK-only insider MITM bypassed ServerStaticPub verification!")
	}
	if rogueRL.AuthedCount.Load() != 0 {
		t.Fatalf("M-01 FAILURE: rogue server with wrong ServerStaticSeed authenticated ECDH-bound client! AuthedCount=%d", rogueRL.AuthedCount.Load())
	}
	if mitmBytesReceived.Load() != 0 {
		t.Fatalf("AUD-01/AUD-08 LEAK: rogue server received inner bytes!")
	}

	// Case C2: TLS-terminating active MITM that knows ONLY the PSK and presents a self-signed cert
	// MUST still be rejected with ErrPeerVerificationFailed when ServerStaticPub is set (NO PSK cert-proof fallback)!
	conn, err = DialRealityWithOptions(ctx, mitmRawLn.Addr().String(), "www.microsoft.com", psk, true, DialOptions{
		ServerStaticPub: realPub,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("M-18 FAILURE: active TLS MITM bypassed ServerStaticPub cert proof!")
	}
	if !errors.Is(err, ErrPeerVerificationFailed) {
		t.Fatalf("expected ErrPeerVerificationFailed vs TLS-terminating MITM, got: %v", err)
	}
	if mitmBytesReceived.Load() != 0 {
		t.Fatalf("AUD-01/M-18 LEAK: active TLS MITM received inner bytes!")
	}

	// Case D: Legitimate server with matching ServerStaticSeed AND ServerCertPin succeeds!
	goodRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goodCert, _ := common.GenerateSelfSignedCert("www.microsoft.com")
	goodRL := NewListenerWithOptions(goodRawLn, goodCert, psk, "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed: realSeed,
		SkipInitialProbe: true,
	})
	defer goodRL.Close()
	goodRL.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	goodConn, err := DialRealityWithOptions(ctx, goodRawLn.Addr().String(), "www.microsoft.com", psk, true, DialOptions{
		ServerStaticPub: realPub,
		ServerCertPin:   goodRL.CertPinSHA256(),
	})
	if err != nil {
		t.Fatalf("legitimate ServerStaticPub + ServerCertPin dial failed: %v", err)
	}
	defer goodConn.Close()
	if _, err := goodConn.Write([]byte("OK-VERIFIED")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("OK-VERIFIED"))
	if _, err := io.ReadFull(goodConn, got); err != nil || string(got) != "OK-VERIFIED" {
		t.Fatalf("echo failed: got=%q err=%v", got, err)
	}
}

func TestRealityExportKeyingMaterialParity(t *testing.T) {
	const psk = "ekm-test-psk-2026"
	cert, _ := common.GenerateSelfSignedCert("www.microsoft.com")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{SkipInitialProbe: true})
	defer rl.Close()

	srvEKMCh := make(chan []byte, 1)
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		ekm, err := ExportKeyingMaterial(c, DefaultEKMLabel, []byte("ctx-1"), 32)
		if err != nil {
			t.Errorf("server ExportKeyingMaterial: %v", err)
			return
		}
		srvEKMCh <- ekm
		_, _ = io.Copy(c, c)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cliConn, err := DialRealityDirectUTLS(ctx, rawLn.Addr().String(), "www.microsoft.com", psk)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cliConn.Close()

	cliEKM, err := ExportKeyingMaterial(cliConn, DefaultEKMLabel, []byte("ctx-1"), 32)
	if err != nil {
		t.Fatalf("client ExportKeyingMaterial: %v", err)
	}
	srvEKM := <-srvEKMCh
	if len(cliEKM) != 32 || !bytes.Equal(cliEKM, srvEKM) {
		t.Fatalf("EKM mismatch: client=%x server=%x", cliEKM, srvEKM)
	}

	// Verify WrapEKMConn implements HelixChannelBinding()
	wrapped := WrapEKMConn(cliConn)
	type cbProvider interface{ HelixChannelBinding() ([]byte, error) }
	cb, err := wrapped.(cbProvider).HelixChannelBinding()
	if err != nil || len(cb) != 32 {
		t.Fatalf("HelixChannelBinding failed: len=%d err=%v", len(cb), err)
	}
	if bytes.Equal(cb, cliEKM) {
		t.Fatal("different EKM context must produce distinct exporter output")
	}
}

func TestRealityChrome133ALPS17613AndDistinctOSProfiles(t *testing.T) {
	deskSpec, deskProf, err := ChooseClientHelloSpec(OSProfileDesktop)
	if err != nil || deskProf != OSProfileDesktop {
		t.Fatalf("desktop spec failed: prof=%s err=%v", deskProf, err)
	}
	andSpec, andProf, err := ChooseClientHelloSpec(OSProfileAndroid)
	if err != nil || andProf != OSProfileAndroid {
		t.Fatalf("android spec failed: prof=%s err=%v", andProf, err)
	}

	// Assert distinct cipher suites between Desktop and Android profiles
	if len(deskSpec.CipherSuites) == len(andSpec.CipherSuites) && deskSpec.CipherSuites[2] == andSpec.CipherSuites[2] {
		t.Fatal("Desktop and Android Chrome 133 specs must have distinct cipher profiles")
	}

	// Assert BOTH Desktop and Android specs emit ALPS 17613 (0x44CD) and PQ X25519MLKEM768 (0x11EC)
	for _, tc := range []struct {
		name string
		spec utls.ClientHelloSpec
	}{
		{"Desktop", deskSpec},
		{"Android", andSpec},
	} {
		cc := &captureConn{}
		uconn := utls.UClient(cc, &utls.Config{
			ServerName:         "www.microsoft.com",
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		}, utls.HelloCustom)
		if err := uconn.ApplyPreset(&tc.spec); err != nil {
			t.Fatalf("%s ApplyPreset: %v", tc.name, err)
		}
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatalf("%s BuildHandshakeState: %v", tc.name, err)
		}
		if err := uconn.MarshalClientHello(); err != nil {
			t.Fatalf("%s MarshalClientHello: %v", tc.name, err)
		}
		_ = uconn.Handshake()

		if len(cc.written) < 100 || cc.written[0] != 0x16 {
			t.Fatalf("%s failed to marshal ClientHello", tc.name)
		}
		exts := extractClientHelloExtensionIDs(cc.written[5:])
		hasALPS17613 := false
		hasOldALPS17513 := false
		for _, id := range exts {
			if id == 17613 {
				hasALPS17613 = true
			}
			if id == 17513 {
				hasOldALPS17513 = true
			}
		}
		if !hasALPS17613 || hasOldALPS17513 {
			t.Fatalf("%s ALPS mismatch: has17613=%v has17513=%v exts=%v", tc.name, hasALPS17613, hasOldALPS17513, exts)
		}
		ksPub, hasX25519 := extractClientHelloX25519KeyShare(cc.written[5:])
		if !hasX25519 || len(ksPub) != 32 {
			t.Fatalf("%s missing X25519 key_share", tc.name)
		}
	}
}

func extractClientHelloExtensionIDs(hs []byte) []uint16 {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil
	}
	pos := 4 + 2 + 32
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return nil
	}
	pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	if pos+1 > len(hs) {
		return nil
	}
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return nil
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	if end > len(hs) {
		end = len(hs)
	}
	var ids []uint16
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		ids = append(ids, extType)
		pos += 4 + extLen
	}
	return ids
}

func TestRealityClassicalDonorJA4SAndServerHelloLengthParity(t *testing.T) {
	const psk = "ja4s-parity-test-2026"

	// Mock donor that ONLY supports classical X25519 (no PQ X25519MLKEM768)
	donorCert, _ := common.GenerateSelfSignedCert("classical-donor.example")
	donorRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorRawLn.Close()
	donorTLSCfg := &tls.Config{
		Certificates:           []tls.Certificate{donorCert},
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519}, // classical ONLY!
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			c, err := donorRawLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := tls.Server(conn, donorTLSCfg)
				_ = sc.Handshake()
			}(c)
		}
	}()

	// Start Reality Listener calibrated against the classical donor
	aetherCert, _ := common.GenerateSelfSignedCert("classical-donor.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorRawLn.Addr().String(), nil, ListenerOptions{AllowPrivateDonorForTest: true})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) { _ = c.Close() })

	prof := rl.DonorProfile()
	if prof == nil {
		t.Fatal("expected calibrated DonorProfile")
	}
	if prof.NegotiatedPQ || prof.SelectedGroup != tls.X25519 {
		t.Fatalf("expected classical X25519 donor profile, got pq=%v group=0x%04x", prof.NegotiatedPQ, uint16(prof.SelectedGroup))
	}

	// Capture ServerHello from (1) unauthenticated fallback AND (2) authenticated Reality client!
	captureSH := func(injectAuth bool) ServerHelloInfo {
		spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
		if err != nil {
			t.Fatal(err)
		}
		cc := &captureConn{}
		uconn := utls.UClient(cc, &utls.Config{ServerName: "classical-donor.example", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, utls.HelloCustom)
		_ = uconn.ApplyPreset(&spec)
		_ = uconn.BuildHandshakeState()
		if injectAuth {
			sid := GenerateDirectSessionID(psk)
			uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
		}
		_ = uconn.MarshalClientHello()
		_ = uconn.Handshake()

		c, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(cc.written)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			t.Fatalf("read SH hdr (authed=%v): %v", injectAuth, err)
		}
		rlen := int(binary.BigEndian.Uint16(hdr[3:5]))
		rec := make([]byte, 5+rlen)
		copy(rec[:5], hdr)
		if _, err := io.ReadFull(c, rec[5:]); err != nil {
			t.Fatalf("read SH body (authed=%v): %v", injectAuth, err)
		}
		sh, ok := ParseServerHelloRecord(rec)
		if !ok {
			t.Fatalf("failed to parse ServerHello (authed=%v)", injectAuth)
		}
		return sh
	}

	fallbackSH := captureSH(false)
	authedSH := captureSH(true)

	if fallbackSH.SelectedGroup != tls.X25519 || authedSH.SelectedGroup != tls.X25519 {
		t.Fatalf("curve mismatch: fallback=0x%04x authed=0x%04x", uint16(fallbackSH.SelectedGroup), uint16(authedSH.SelectedGroup))
	}
	if fallbackSH.RecordLen != authedSH.RecordLen {
		t.Fatalf("ServerHello length divergence: fallback=%dB authed=%dB (want ±0B!)", fallbackSH.RecordLen, authedSH.RecordLen)
	}
	if ComputeJA4S(fallbackSH) != ComputeJA4S(authedSH) {
		t.Fatalf("JA4S mismatch: fallback=%s authed=%s", ComputeJA4S(fallbackSH), ComputeJA4S(authedSH))
	}
	t.Logf("PASS JA4S & ServerHello parity: JA4S=%s len=%dB (±0B), curve=X25519", ComputeJA4S(authedSH), authedSH.RecordLen)
}

func TestRealityZeroParseFallbackSpliceAndSemaphoreBounds(t *testing.T) {
	const psk = "zero-parse-splice-2026"

	// Raw TCP echo donor (NOT TLS!) to verify Zero-Parse L4 splice forwards arbitrary non-TLS/malformed
	// bytes verbatim with ZERO local TLS alerts!
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	rawProbe := []byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n")
	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
				var acc []byte
				tmp := make([]byte, 256)
				for len(acc) < len(rawProbe) {
					n, err := conn.Read(tmp)
					if n > 0 {
						acc = append(acc, tmp[:n]...)
						if bytes.HasPrefix(acc, []byte("HOLD-")) {
							// Hold open to test slowloris semaphore & idle deadline protection
							time.Sleep(500 * time.Millisecond)
							return
						}
					}
					if err != nil {
						break
					}
				}
				if len(acc) > 0 {
					_, _ = conn.Write(append([]byte("DONOR-GOT:"), acc...))
				}
			}(c)
		}
	}()

	cert, _ := common.GenerateSelfSignedCert("www.microsoft.com")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, psk, donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
		MaxConcurrentFallbacks:   2,
		FallbackIdleTimeout:      250 * time.Millisecond,
		FallbackMaxLifetime:      600 * time.Millisecond,
	})
	defer rl.Close()

	// 1. Plain HTTP / non-TLS probe MUST splice cleanly to donor with ZERO TLS alert bytes!
	c1, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write(rawProbe)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len("DONOR-GOT:")+len(rawProbe))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("Zero-Parse splice read failed: %v", err)
	}
	if !bytes.Equal(got, append([]byte("DONOR-GOT:"), rawProbe...)) {
		t.Fatalf("Zero-Parse splice mismatch: got %q", got)
	}
	_ = c1.Close()

	// 2. Semaphore DoS bound: saturate MaxConcurrentFallbacks=2, confirm 3rd excess fallback is dropped cleanly!
	hold1, _ := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	hold2, _ := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	defer hold1.Close()
	defer hold2.Close()
	_, _ = hold1.Write([]byte("HOLD-SLOT-1-NON-TLS"))
	_, _ = hold2.Write([]byte("HOLD-SLOT-2-NON-TLS"))
	time.Sleep(80 * time.Millisecond)

	c3, _ := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	_, _ = c3.Write([]byte("OVERFLOW-SLOT-3-NON-TLS"))
	_ = c3.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _ = io.ReadAll(c3)
	_ = c3.Close()

	if rl.FallbackDroppedCount.Load() < 1 {
		t.Fatalf("expected semaphore to drop excess fallback connection, FallbackDroppedCount=%d", rl.FallbackDroppedCount.Load())
	}
}

func TestRealityDesyncTLSRecSplitAndReassembly(t *testing.T) {
	const psk = "desync-tlsrec-test-2026"
	const sni = "www.microsoft.com"

	// 1. Unit-verify SplitTLSClientHelloRecord splits RIGHT INSIDE SNI across 2 valid 0x16 records!
	rawCH, err := buildProbeClientHello(sni)
	if err != nil {
		t.Fatalf("buildProbeClientHello: %v", err)
	}
	rec1, rec2, splitOff, ok := SplitTLSClientHelloRecord(rawCH)
	if !ok {
		t.Fatal("SplitTLSClientHelloRecord returned ok=false")
	}
	if rec1[0] != 0x16 || rec2[0] != 0x16 {
		t.Fatalf("both split records must be 0x16 TLS Handshake records: 0x%02x 0x%02x", rec1[0], rec2[0])
	}
	if bytes.Contains(rec1, []byte(sni)) || bytes.Contains(rec2, []byte(sni)) {
		t.Fatalf("SNI %q was NOT split across rec1 and rec2 (splitOff=%d)!", sni, splitOff)
	}
	reassembled := append(append([]byte(nil), rec1[5:]...), rec2[5:]...)
	if !bytes.Equal(reassembled, rawCH[5:]) {
		t.Fatal("reassembled 2-record handshake payload does not match original ClientHello byte-for-byte")
	}

	// 2. Full end-to-end handshake & echo across ALL userspace desync modes!
	cert, _ := common.GenerateSelfSignedCert(sni)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{SkipInitialProbe: true})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	for _, mode := range []string{DesyncTLSRec, DesyncTLSRecSplit, DesyncTCPSplit, DesyncTCPOOB} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, true, DialOptions{
			DesyncMode:       mode,
			DesyncSplitBytes: 2,
			DesyncSplitDelay: 1 * time.Millisecond,
		})
		cancel()
		if err != nil {
			t.Fatalf("desync mode %q dial failed: %v", mode, err)
		}
		payload := []byte("DESYNC-OK-" + mode)
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			t.Fatalf("desync mode %q write: %v", mode, err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
			_ = conn.Close()
			t.Fatalf("desync mode %q echo mismatch: got=%q err=%v", mode, got, err)
		}
		_ = conn.Close()
	}
}

func TestRealityDonorScannerTLS13H2(t *testing.T) {
	// Start 2 valid TLS 1.3 + H2 mock donors and 1 TLS 1.2-only mock server.
	startMock := func(minVer, maxVer uint16, alpn []string, cn string) net.Listener {
		cert, _ := common.GenerateSelfSignedCert(cn)
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   minVer,
			MaxVersion:   maxVer,
			NextProtos:   alpn,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.(*tls.Conn).Handshake()
				}(c)
			}
		}()
		return ln
	}

	good1 := startMock(tls.VersionTLS13, tls.VersionTLS13, []string{"h2", "http/1.1"}, "donor1.example.com")
	defer good1.Close()
	good2 := startMock(tls.VersionTLS13, tls.VersionTLS13, []string{"h2"}, "donor2.example.com")
	defer good2.Close()
	badTLS12 := startMock(tls.VersionTLS12, tls.VersionTLS12, []string{"http/1.1"}, "old.example.com")
	defer badTLS12.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := ScanNearbyDonors(ctx, "", ScanOptions{
		Candidates:            []string{good1.Addr().String(), badTLS12.Addr().String(), good2.Addr().String(), "127.0.0.1:1"},
		Timeout:               1500 * time.Millisecond,
		SkipCertVerifyForTest: true,
		AllowPrivateForTest:   true,
	})
	if len(results) != 2 {
		t.Fatalf("expected exactly 2 valid TLS1.3+H2 donors, got %d: %+v", len(results), results)
	}
	for _, r := range results {
		if r.TLSVersion != tls.VersionTLS13 || r.ALPN != "h2" || !r.Valid {
			t.Fatalf("invalid donor in filtered results: %+v", r)
		}
	}
	if results[0].LatencyMs > results[1].LatencyMs {
		t.Fatalf("results not sorted by ascending latency: %v > %v", results[0].LatencyMs, results[1].LatencyMs)
	}
}

func TestRealityTypedNilRSASignerNoPanic(t *testing.T) {
	// Bonus Panic regression: passing typed-nil (*rsa.PrivateKey)(nil) as crypto.Signer MUST NEVER panic!
	var nilRSA *rsa.PrivateKey
	prof := &DonorProfile{
		SNI:              "rsa-donor.example",
		TargetCertRecLen: 3200,
		CertVerifyRecLen: 281,
		IsRSA:            true,
	}
	mat, err := newParityMaterialWithKeys("rsa-donor.example", prof, tls.Certificate{}, nilRSA, nil)
	if err != nil {
		t.Fatalf("newParityMaterialWithKeys with typed-nil RSA failed: %v", err)
	}
	if !mat.isRSA || mat.priv == nil || mat.pub == nil || len(mat.spkiPinHex) != 64 {
		t.Fatalf("expected valid fallback RSA material, got isRSA=%v pin=%q", mat.isRSA, mat.spkiPinHex)
	}
	// Also test CertSPKIPinSHA256 with typed-nil signer
	if _, err := CertSPKIPinSHA256(tls.Certificate{PrivateKey: nilRSA}); err == nil {
		t.Fatal("expected error for typed-nil PrivateKey without leaf cert")
	}
}

func TestRealityParityRefreshPreservesCertPin(t *testing.T) {
	const psk = "parity-refresh-certpin-psk-2026"
	const sni = "refresh-donor.example"

	// Donor rotates between two different RSA cert sizes across probes to force needNewMat=true!
	certSmall, err := GenerateParityCert(sni, &DonorProfile{SNI: sni, TargetCertRecLen: 3100, IsRSA: true})
	if err != nil {
		t.Fatal(err)
	}
	certLarge, err := GenerateParityCert(sni, &DonorProfile{SNI: sni, TargetCertRecLen: 3500, IsRSA: true})
	if err != nil {
		t.Fatal(err)
	}
	var useLarge atomic.Bool
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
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
				cert := certSmall
				if useLarge.Load() {
					cert = certLarge
				}
				sc := tls.Server(conn, &tls.Config{
					Certificates:           []tls.Certificate{cert},
					MinVersion:             tls.VersionTLS13,
					SessionTicketsDisabled: true,
					NextProtos:             []string{"h2", "http/1.1"},
				})
				_ = sc.Handshake()
			}(c)
		}
	}()

	stableRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fallbackCert, _ := common.GenerateSelfSignedCert(sni)
	rl := NewListenerWithOptions(rawLn, fallbackCert, psk, donorLn.Addr().String(), nil, ListenerOptions{
		SigningKeyRSA:            stableRSA,
		ParityRefreshInterval:    50 * time.Millisecond,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	pinBefore := rl.CertPinSHA256()
	if len(pinBefore) != 64 {
		t.Fatalf("unexpected initial certpin: %q", pinBefore)
	}

	// Flip donor cert length from 3100B -> 3500B and wait for parityRefreshLoop to recalibrate!
	useLarge.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if prof := rl.DonorProfile(); prof != nil && prof.TargetCertRecLen == 3500 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if prof := rl.DonorProfile(); prof == nil || prof.TargetCertRecLen != 3500 {
		t.Fatalf("parityRefreshLoop did not refresh to 3500B cert: prof=%+v", prof)
	}

	pinAfter := rl.CertPinSHA256()
	if pinAfter != pinBefore {
		t.Fatalf("CODE-P0-5 REGRESSION: certpin mutated during parity refresh! before=%s after=%s", pinBefore, pinAfter)
	}

	// Verify pinned client still connects cleanly after refresh!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, true, DialOptions{
		ServerCertPin: pinBefore,
	})
	if err != nil {
		t.Fatalf("pinned client rejected after parity refresh: %v", err)
	}
	_ = c.Close()
}

func TestRealityProbePostCFNewSessionTicketsAndDeferParity(t *testing.T) {
	const psk = "reality-postcf-nst-test-2026"
	const sni = "ticket-donor.example"

	donorCert, err := common.GenerateSelfSignedCert(sni)
	if err != nil {
		t.Fatal(err)
	}
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()

	// Mock donor that sends a 282B NewSessionTicket STRICTLY AFTER ClientFinished (using parityConn!)
	const wantTicketRecLen = 282
	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				pc := &parityConn{Conn: conn, buf: bytes.NewReader(nil), deferTicket: true}
				cfg := &tls.Config{
					Certificates:           []tls.Certificate{donorCert},
					MinVersion:             tls.VersionTLS13,
					SessionTicketsDisabled: false,
					NextProtos:             []string{"h2", "http/1.1"},
				}
				configureTicketParity(cfg, &DonorProfile{
					SendTickets:      true,
					PostCFTicketLens: []int{wantTicketRecLen},
				})
				sc := tls.Server(pc, cfg)
				if err := sc.Handshake(); err == nil {
					time.Sleep(80 * time.Millisecond)
				}
			}(c)
		}
	}()

	prof, err := ProbeDonorProfileAllowPrivate(donorLn.Addr().String(), sni, true)
	if err != nil {
		t.Fatalf("ProbeDonorProfile: %v", err)
	}
	if !prof.SendTickets || !prof.DeferTicketsPostCF {
		t.Fatalf("expected post-CF NewSessionTicket detection: SendTickets=%v DeferPostCF=%v PostCFLens=%v",
			prof.SendTickets, prof.DeferTicketsPostCF, prof.PostCFTicketLens)
	}
	if len(prof.PostCFTicketLens) != 1 || prof.PostCFTicketLens[0] != wantTicketRecLen {
		t.Fatalf("expected exact %dB post-CF ticket len, got %v", wantTicketRecLen, prof.PostCFTicketLens)
	}
	if prof.CipherSuite != tls.TLS_AES_128_GCM_SHA256 || prof.FinishedRecLen != 53 {
		t.Fatalf("expected 0x1301/53B Finished, got 0x%04x/%dB", prof.CipherSuite, prof.FinishedRecLen)
	}

	// Now start Reality Listener against this donor and verify an authenticated handshake ALSO
	// sends 4 pre-CF 0x17 records + exact 282B post-CF NewSessionTicket!
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	aetherCert, _ := common.GenerateSelfSignedCert(sni)
	rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{AllowPrivateDonorForTest: true})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		time.Sleep(150 * time.Millisecond)
	})

	// Dial authenticated direct client via passive wire tap and verify pre-CF vs post-CF records!
	rawCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()
	tap := &probeWireTapConn{Conn: rawCli}
	tc := &probeTicketCounterCache{tap: tap}
	spec, _, _ := ChooseClientHelloSpec(OSProfileDesktop)
	uconn := utls.UClient(tap, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
		ClientSessionCache:          tc,
	}, utls.HelloCustom)
	_ = uconn.ApplyPreset(&spec)
	_ = uconn.BuildHandshakeState()
	sid := GenerateDirectSessionID(psk)
	uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
	_ = uconn.MarshalClientHello()
	if err := uconn.Handshake(); err != nil {
		t.Fatalf("authed handshake with post-CF NST failed: %v", err)
	}
	_ = rawCli.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, _ = uconn.Read(make([]byte, 64))

	tap.mu.Lock()
	var preCF, postCF []int
	for _, r := range tap.records {
		if r.recType == 0x17 {
			if r.postCF {
				if r.recLen >= 34 {
					postCF = append(postCF, r.recLen)
				}
			} else {
				preCF = append(preCF, r.recLen)
			}
		}
	}
	tap.mu.Unlock()
	if len(preCF) != 4 {
		t.Fatalf("expected 4 pre-CF 0x17 records, got %d (%v)", len(preCF), preCF)
	}
	if len(postCF) < 1 || postCF[0] != wantTicketRecLen {
		t.Fatalf("expected post-CF NST of %dB on authed Reality handshake, got %v", wantTicketRecLen, postCF)
	}
}

func TestRealityTimingOracleRemovedOver60ms(t *testing.T) {
	const psk = "timing-oracle-test-psk-2026"
	const sni = "slow-donor.example"
	const donorDelay = 110 * time.Millisecond // Strictly > 60ms (the old skip-bug threshold!)

	donorCert, _ := common.GenerateSelfSignedCert(sni)
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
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
				// Read ClientHello first byte, then sleep donorDelay to simulate WAN RTT > 60ms!
				var first [1]byte
				if _, err := io.ReadFull(conn, first[:]); err != nil {
					return
				}
				time.Sleep(donorDelay)
				pc := &parityConn{Conn: conn, buf: bytes.NewReader(first[:])}
				sc := tls.Server(pc, &tls.Config{
					Certificates:           []tls.Certificate{donorCert},
					MinVersion:             tls.VersionTLS13,
					SessionTicketsDisabled: true,
					NextProtos:             []string{"h2", "http/1.1"},
				})
				_ = sc.Handshake()
			}(c)
		}
	}()

	aetherCert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{AllowPrivateDonorForTest: true})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) { _ = c.Close() })

	prof := rl.DonorProfile()
	if prof == nil || prof.DonorTLSms < 90.0 {
		t.Fatalf("expected DonorTLSms >= 90ms, got %+v", prof)
	}

	// Measure authenticated handshake RTT (must emulate ~110ms donor RTT, NOT fast 2-4ms!)
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	c, err := DialRealityDirectUTLS(ctx, rlRawLn.Addr().String(), sni, psk)
	cancel()
	authDur := time.Since(t0)
	if err != nil {
		t.Fatalf("DialRealityDirectUTLS: %v", err)
	}
	_ = c.Close()

	if authDur < 75*time.Millisecond {
		t.Fatalf("DPI-P0-2 REGRESSION: authenticated handshake completed in %v vs donor RTT %.1fms (<=60ms skip bug!)",
			authDur, prof.DonorTLSms)
	}
	t.Logf("PASS timing parity: donor=%.1fms authed=%v (no 62x timing oracle!)", prof.DonorTLSms, authDur)
}

func TestRealityActiveProbes_SNI_RST_TruncatedCH_BadKeyShare(t *testing.T) {
	const psk = "active-probe-defense-psk-2026"
	const sni = "valid-donor.example"

	// Mock donor that:
	// - Sends TCP RST (SetLinger(0)) on "GET /rst"
	// - Times out cleanly in 180ms on truncated partial bytes
	// - Serves TLS 1.3 with CN="valid-donor.example" on TLS 0x16
	donorCert, _ := common.GenerateSelfSignedCert(sni)
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	var donorGotBadKS atomic.Int32
	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				buf := make([]byte, 4096)
				n, rerr := conn.Read(buf)
				if n == 0 || rerr != nil {
					_ = conn.Close()
					return
				}
				if bytes.HasPrefix(buf[:n], []byte("GET /rst")) {
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = conn.Close()
					return
				}
				if buf[0] == 0x16 && n < 20 {
					// Truncated ClientHello stub (P03/P08b): wait 180ms then close cleanly!
					time.Sleep(180 * time.Millisecond)
					_ = conn.Close()
					return
				}
				// Full TLS ClientHello: track if it reached donor and run tls.Server!
				donorGotBadKS.Add(1)
				_ = conn.SetReadDeadline(time.Time{})
				pc := &parityConn{Conn: conn, buf: bytes.NewReader(buf[:n])}
				sc := tls.Server(pc, &tls.Config{
					Certificates:           []tls.Certificate{donorCert},
					MinVersion:             tls.VersionTLS13,
					SessionTicketsDisabled: true,
					NextProtos:             []string{"h2", "http/1.1"},
				})
				_ = sc.Handshake()
				_ = sc.Close()
			}(c)
		}
	}()

	aetherCert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) { _ = c.Close() })

	// 1. P06: Valid SID + wrong SNI MUST fallback to donor (AuthedCount stays 0)!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	wrongConn, err := DialRealityDirectUTLS(ctx, rlRawLn.Addr().String(), "wrong-probe-host.invalid", psk)
	cancel()
	if err == nil {
		_ = wrongConn.Close()
		t.Fatal("P06 FAILURE: valid SID with mismatched SNI was authenticated instead of falling back!")
	}
	if rl.AuthedCount.Load() != 0 || rl.FallbackCount.Load() < 1 {
		t.Fatalf("P06 FAILURE: expected Authed=0 Fallback>=1, got Authed=%d Fallback=%d",
			rl.AuthedCount.Load(), rl.FallbackCount.Load())
	}

	// 2. P01/P07: Donor TCP RST MUST propagate as TCP RST (NOT converted to FIN io.EOF)!
	rstCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rstCli.Write([]byte("GET /rst HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = rstCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rerr := rstCli.Read(make([]byte, 64))
	_ = rstCli.Close()
	if !isTCPResetErr(rerr) {
		t.Fatalf("P01/P07 FAILURE: expected donor TCP RST propagation, got err=%v", rerr)
	}

	// 3. P03/P08b: 3-byte truncated TLS stub MUST splice fast (NO +5.0s amplification)!
	tStub := time.Now()
	stubCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stubCli.Write([]byte{0x16, 0x03, 0x01})
	_ = stubCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = stubCli.Read(make([]byte, 64))
	_ = stubCli.Close()
	stubDur := time.Since(tStub)
	if stubDur > 1800*time.Millisecond {
		t.Fatalf("P03/P08b FAILURE: 3B TLS stub blocked for %v (5s timeout amplification!)", stubDur)
	}

	// 4. P05a: Valid SID + all-zero X25519/MLKEM key_share MUST fallback to donor (AuthedCount stays 0)!
	rawCH, err := buildAuthedRawCH(sni, psk)
	if err != nil {
		t.Fatal(err)
	}
	corruptZero := zeroOutKeyShareForTest(rawCH)
	if validateClientHelloStructureAndKeyShares(corruptZero[5:]) {
		t.Fatal("P05a FAILURE: validator accepted all-zero key_share!")
	}
	c5a, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c5a.Write(corruptZero)
	_ = c5a.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(c5a)
	_ = c5a.Close()
	if rl.AuthedCount.Load() != 0 {
		t.Fatalf("P05a FAILURE: corrupted key_share authenticated locally! AuthedCount=%d", rl.AuthedCount.Load())
	}

	// 5. P05b: Valid SID + bad key_share length MUST fallback to donor (AuthedCount stays 0)!
	corruptLen := corruptKeyShareLenForTest(rawCH)
	if validateClientHelloStructureAndKeyShares(corruptLen[5:]) {
		t.Fatal("P05b FAILURE: validator accepted corrupted key_share length!")
	}
	c5b, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c5b.Write(corruptLen)
	_ = c5b.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(c5b)
	_ = c5b.Close()
	if rl.AuthedCount.Load() != 0 {
		t.Fatalf("P05b FAILURE: corrupted key_share len authenticated locally! AuthedCount=%d", rl.AuthedCount.Load())
	}
}

func buildAuthedRawCH(sni, psk string) ([]byte, error) {
	spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
	if err != nil {
		return nil, err
	}
	cc := &captureConn{}
	uconn := utls.UClient(cc, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, err
	}
	sid := GenerateDirectSessionID(psk)
	uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, err
	}
	_ = uconn.Handshake()
	return cc.written, nil
}

func zeroOutKeyShareForTest(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	hs := out[5:]
	pos := 4 + 2 + 32
	pos += 1 + int(hs[pos])
	pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	pos += 1 + int(hs[pos])
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(hs[pos : pos+2])
		el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		es := pos + 4
		ee := es + el
		if et == 0x0033 && el >= 2 {
			kl := int(binary.BigEndian.Uint16(hs[es : es+2]))
			kp := es + 2
			ke := kp + kl
			for kp+4 <= ke {
				g := binary.BigEndian.Uint16(hs[kp : kp+2])
				gl := int(binary.BigEndian.Uint16(hs[kp+2 : kp+4]))
				if (g == uint16(tls.X25519) && gl == 32) || (g == uint16(tls.X25519MLKEM768) && gl == 1216) {
					clear(hs[kp+4 : kp+4+gl])
				}
				kp += 4 + gl
			}
		}
		pos = ee
	}
	return out
}

func corruptKeyShareLenForTest(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	hs := out[5:]
	pos := 4 + 2 + 32
	pos += 1 + int(hs[pos])
	pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	pos += 1 + int(hs[pos])
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(hs[pos : pos+2])
		el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		es := pos + 4
		ee := es + el
		if et == 0x0033 && el >= 2 {
			binary.BigEndian.PutUint16(hs[es:es+2], uint16(el+77)) // corrupt inner list length!
		}
		pos = ee
	}
	return out
}

func TestRealitySlowlorisImmediateCleanupOnClose(t *testing.T) {
	// Hold-open donor
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	stopDonor := make(chan struct{})
	defer close(stopDonor)
	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-stopDonor
			}(c)
		}
	}()

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	cert, _ := common.GenerateSelfSignedCert("slowloris.example")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, "slowloris-psk", donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
		MaxConcurrentFallbacks:   64,
		FallbackIdleTimeout:      15 * time.Second,
		FallbackMaxLifetime:      30 * time.Second,
	})

	var cliMu sync.Mutex
	var cliConns []net.Conn
	defer func() {
		cliMu.Lock()
		for _, c := range cliConns {
			_ = c.Close()
		}
		cliMu.Unlock()
	}()

	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
			if err != nil {
				return
			}
			cliMu.Lock()
			cliConns = append(cliConns, c)
			cliMu.Unlock()
			if idx < 30 {
				_, _ = c.Write([]byte{0x16, 0x03}) // partial slowloris header
			} else {
				_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: slowloris.example\r\n\r\n"))
			}
		}(i)
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)

	// Close listener while ALL 60 client sockets remain open!
	if err := rl.Close(); err != nil {
		t.Fatalf("rl.Close: %v", err)
	}

	// Server goroutines MUST drain immediately (no 5-14s wedge)!
	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseG+6 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Note: donorLn test goroutines stay until stopDonor closes; close stopDonor? No, let's check only Reality goroutines
	// by verifying client sockets saw EOF/close immediately!
	for _, c := range cliConns {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, rerr := c.Read(make([]byte, 16))
		if rerr == nil {
			t.Fatal("expected slowloris/fallback socket to be closed by Listener.Close()")
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("MEM-P1-2 REGRESSION: slowloris/fallback client socket was NOT closed immediately by Listener.Close()!")
		}
	}
}

func TestRealityDesyncTLSRecSoftAndHighRTTSniffPromotion(t *testing.T) {
	const psk = "desync-tlsrec-soft-test-2026"
	const sni = "en.wikipedia.org"

	rawCH, err := buildProbeClientHello(sni)
	if err != nil {
		t.Fatalf("buildProbeClientHello: %v", err)
	}

	seen3, seen4 := false, false
	firstLens := make(map[int]struct{})
	for iter := 0; iter < 40; iter++ {
		recs, ok := SplitTLSClientHelloSoft(rawCH)
		if !ok {
			t.Fatalf("iter %d: SplitTLSClientHelloSoft returned ok=false", iter)
		}
		if len(recs) < 3 || len(recs) > 4 {
			t.Fatalf("iter %d: expected 3-4 fragments, got %d", iter, len(recs))
		}
		if len(recs) == 3 {
			seen3 = true
		}
		if len(recs) == 4 {
			seen4 = true
		}
		var reassembled []byte
		for idx, rec := range recs {
			if len(rec) < 5 || rec[0] != 0x16 || rec[1] != rawCH[1] || rec[2] != rawCH[2] {
				t.Fatalf("iter %d frag %d: invalid TLS record header %x", iter, idx, rec[:minInt(5, len(rec))])
			}
			fragLen := int(binary.BigEndian.Uint16(rec[3:5]))
			if fragLen != len(rec)-5 {
				t.Fatalf("iter %d frag %d: header len=%d != payload len=%d", iter, idx, fragLen, len(rec)-5)
			}
			// Strictly avoid 1-5B Xray finalmask micro-split fingerprints!
			if fragLen <= 5 || fragLen < 8 {
				t.Fatalf("iter %d frag %d: micro-split fingerprint len=%dB (must avoid 1-5B)", iter, idx, fragLen)
			}
			if bytes.Contains(rec[5:], []byte(sni)) {
				t.Fatalf("iter %d frag %d: SNI %q remained intact inside a single fragment!", iter, idx, sni)
			}
			reassembled = append(reassembled, rec[5:]...)
		}
		firstLens[len(recs[0])-5] = struct{}{}
		if !bytes.Equal(reassembled, rawCH[5:]) {
			t.Fatalf("iter %d: reassembled soft fragments do not match original ClientHello byte-for-byte", iter)
		}
	}
	if !seen3 || !seen4 {
		t.Fatalf("expected randomized mix of 3 and 4 fragments across 40 runs (seen3=%v seen4=%v)", seen3, seen4)
	}
	if len(firstLens) < 2 {
		t.Fatalf("expected randomized fragment lengths across runs, got constant %v", firstLens)
	}

	// End-to-end handshake with DesyncTLSRecSoft (Direct + HTTP/2, default 2-6ms jitter & fast delay)
	cert, _ := common.GenerateSelfSignedCert(sni)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{SkipInitialProbe: true})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	aetherMux := http.NewServeMux()
	aetherMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("SOFT-DESYNC-H2-OK"))
	})
	httpSrv := &http.Server{Handler: aetherMux}
	_ = http2.ConfigureServer(httpSrv, &http2.Server{})
	go func() { _ = httpSrv.Serve(rl) }()
	defer httpSrv.Close()

	// 1. Direct mode with default 2-6ms inter-fragment jitter (DesyncSplitDelay == 0)
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, true, DialOptions{
		DesyncMode: DesyncTLSRecSoft,
	})
	cancel()
	if err != nil {
		t.Fatalf("DesyncTLSRecSoft direct dial failed: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed < 3*time.Millisecond {
		t.Fatalf("expected tiny 2-6ms inter-fragment jitter on default DesyncTLSRecSoft, got %v", elapsed)
	}
	msg := []byte("TLSREC-SOFT-DIRECT-ECHO")
	if _, err := conn.Write(msg); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		_ = conn.Close()
		t.Fatalf("DesyncTLSRecSoft echo mismatch: got=%q err=%v", got, err)
	}
	_ = conn.Close()

	// 2. HTTP/2 mode with DesyncTLSRecSoft
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, false, DialOptions{
				DesyncMode:       DesyncTLSRecSoft,
				DesyncSplitDelay: 1 * time.Millisecond,
			})
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + sni + "/")
	if err != nil {
		t.Fatalf("DesyncTLSRecSoft HTTP/2 GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "SOFT-DESYNC-H2-OK" {
		t.Fatalf("DesyncTLSRecSoft H2 body=%q, want SOFT-DESYNC-H2-OK", string(body))
	}

	// 3. High-RTT WAN uniform sniff window (1000ms chunk / 2000ms total, ZERO PSK timing oracle)
	// reassembles 4-record split ClientHello cleanly when frag3+frag4 are delayed 400ms!
	authedCH, err := buildAuthedRawCH(sni, psk)
	if err != nil {
		t.Fatal(err)
	}
	payload := authedCH[5:]
	makeRec := func(b []byte) []byte {
		r := make([]byte, 5+len(b))
		r[0], r[1], r[2] = 0x16, authedCH[1], authedCH[2]
		binary.BigEndian.PutUint16(r[3:5], uint16(len(b)))
		copy(r[5:], b)
		return r
	}
	f1 := makeRec(payload[:30]) // < 71B
	f2 := makeRec(payload[30:100])
	f3 := makeRec(payload[100:400])
	f4 := makeRec(payload[400:])

	srvPipe, cliPipe := net.Pipe()
	defer srvPipe.Close()
	defer cliPipe.Close()
	go func() {
		_, _ = cliPipe.Write(f1)
		_, _ = cliPipe.Write(f2)
		time.Sleep(400 * time.Millisecond) // < uniform 1000ms chunk timeout
		_, _ = cliPipe.Write(f3)
		_, _ = cliPipe.Write(f4)
	}()
	_, reHS, isCH := readClientHelloRecords(srvPipe)
	if !isCH || !bytes.Equal(reHS, payload) {
		t.Fatalf("multi-record high-RTT ClientHello failed uniform sniff window: isCH=%v len=%d want=%d",
			isCH, len(reHS), len(payload))
	}
}

func TestIsClientHelloRSTOrEOF(t *testing.T) {
	trueCases := []struct {
		name string
		err  error
	}{
		{"io.EOF", io.EOF},
		{"wrapped io.EOF", fmt.Errorf("tls handshake: %w", io.EOF)},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF},
		{"syscall.ECONNRESET", syscall.ECONNRESET},
		{"syscall.ECONNABORTED", syscall.ECONNABORTED},
		{"syscall.EPIPE", syscall.EPIPE},
		{"windows WSAECONNRESET errno", &net.OpError{Op: "read", Net: "tcp", Err: syscall.Errno(10054)}},
		{"windows WSAECONNABORTED errno", &net.OpError{Op: "write", Net: "tcp", Err: syscall.Errno(10053)}},
		{"windows forcibly closed string", errors.New("read tcp 10.0.0.2:5555->1.2.3.4:443: wsarecv: An existing connection was forcibly closed by the remote host.")},
		{"broken pipe string", errors.New("write tcp: broken pipe")},
		{"connection reset string", errors.New("read tcp: connection reset by peer")},
		{"unexpected eof string", errors.New("tls: unexpected EOF")},
		{"suffix eof string", errors.New("handshake failed: EOF")},
	}
	for _, tc := range trueCases {
		if !IsClientHelloRSTOrEOF(tc.err) {
			t.Errorf("IsClientHelloRSTOrEOF(%s) = false, want true (err=%v)", tc.name, tc.err)
		}
	}

	falseCases := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"context.Canceled", context.Canceled},
		{"context.DeadlineExceeded", context.DeadlineExceeded},
		{"ErrPeerVerificationFailed", ErrPeerVerificationFailed},
		{"wrapped ErrPeerVerificationFailed", fmt.Errorf("%w: cert pin mismatch", ErrPeerVerificationFailed)},
		{"net.ErrClosed", net.ErrClosed},
		{"syscall.ECONNREFUSED", syscall.ECONNREFUSED},
		{"windows actively refused", errors.New("dial tcp 127.0.0.1:1: connectex: No connection could be made because the target machine actively refused it.")},
		{"net.DNSError", &net.DNSError{Err: "no such host", Name: "bad.invalid"}},
		{"io timeout OpError", &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}},
		{"tls first record error (contains 'rst' in 'first')", errors.New("tls: first record does not look like a TLS handshake")},
	}
	for _, tc := range falseCases {
		if IsClientHelloRSTOrEOF(tc.err) {
			t.Errorf("IsClientHelloRSTOrEOF(%s) = true, want false (err=%v)", tc.name, tc.err)
		}
	}

	// Live wire verification: mock DPI sends immediate TCP RST or abrupt FIN upon receiving ClientHello!
	for _, mode := range []string{"rst", "fin"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func(m string) {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_, _ = c.Read(make([]byte, 4096))
			if m == "rst" {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
			}
			_ = c.Close()
		}(mode)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, derr := DialRealityDirectUTLS(ctx, ln.Addr().String(), "en.wikipedia.org", "torst-psk")
		cancel()
		_ = ln.Close()
		if derr == nil {
			_ = conn.Close()
			t.Fatalf("mode=%s: expected dial failure on DPI %s", mode, mode)
		}
		if !IsClientHelloRSTOrEOF(derr) {
			t.Fatalf("mode=%s: IsClientHelloRSTOrEOF(%v) = false, want true", mode, derr)
		}
	}
}

// startMockParityDonor starts a local TLS 1.3 + H2 0x1301 ParityCompatible mock donor
// with exact targetCertRecLen and 0, 1, or 2 post-CF NewSessionTicket lengths.
func startMockParityDonor(t *testing.T, sni string, targetCertRecLen int, isRSA bool, postCFTicketLens []int) (addr string, stop func()) {
	t.Helper()
	cert, err := GenerateParityCert(sni, &DonorProfile{
		SNI:              sni,
		TargetCertRecLen: targetCertRecLen,
		IsRSA:            isRSA,
	})
	if err != nil {
		t.Fatalf("GenerateParityCert(%s): %v", sni, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock donor %s: %v", sni, err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				prof := &DonorProfile{
					SNI:                sni,
					SendTickets:        len(postCFTicketLens) > 0,
					TicketCount:        len(postCFTicketLens),
					PostCFTicketLens:   postCFTicketLens,
					DeferTicketsPostCF: len(postCFTicketLens) > 0,
				}
				cfg := &tls.Config{
					Certificates:           []tls.Certificate{cert},
					MinVersion:             tls.VersionTLS13,
					SessionTicketsDisabled: len(postCFTicketLens) == 0,
					NextProtos:             []string{"h2", "http/1.1"},
				}
				configureTicketParity(cfg, prof)
				want2 := len(postCFTicketLens) >= 2
				var keyLog *tls13KeyLogCapture
				if want2 {
					keyLog = &tls13KeyLogCapture{}
					cfg.KeyLogWriter = keyLog
					defer keyLog.Wipe()
				}
				pc := &parityConn{
					Conn:              raw,
					buf:               bytes.NewReader(nil),
					deferTicket:       len(postCFTicketLens) > 0,
					trackTickets:      len(postCFTicketLens) > 0,
					holdTicketForPair: want2,
				}
				sc := tls.Server(pc, cfg)
				_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
				if err := sc.Handshake(); err == nil {
					if want2 {
						_ = emitSecondSessionTicket(sc, pc, keyLog, postCFTicketLens[1])
					} else if len(postCFTicketLens) == 1 {
						_ = pc.flushDeferred()
					}
					time.Sleep(100 * time.Millisecond)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestRealityTwoPostCFNewSessionTicketsParity(t *testing.T) {
	const psk = "reality-two-nst-parity-test-2026"
	const sni = "wiki-donor.example"

	for _, tc := range []struct {
		name       string
		ticketLens []int
	}{
		{"Symmetric-2x282B-Wikipedia", []int{282, 282}},
		{"Asymmetric-298B-266B", []int{298, 266}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			donorAddr, stopDonor := startMockParityDonor(t, sni, 4157, false, tc.ticketLens)
			defer stopDonor()

			// 1. Verify ProbeDonorProfile detects TicketCount==2 and exact PostCFTicketLens!
			prof, err := ProbeDonorProfileAllowPrivate(donorAddr, sni, true)
			if err != nil {
				t.Fatalf("ProbeDonorProfile: %v", err)
			}
			if !prof.IsServerParityCompatible() {
				t.Fatalf("expected ParityCompatible mock donor, got %+v", prof)
			}
			if prof.TicketCount != 2 || !prof.SendTickets || !prof.DeferTicketsPostCF {
				t.Fatalf("expected TicketCount=2 DeferPostCF=true, got count=%d send=%v defer=%v lens=%v",
					prof.TicketCount, prof.SendTickets, prof.DeferTicketsPostCF, prof.PostCFTicketLens)
			}
			if len(prof.PostCFTicketLens) != 2 || prof.PostCFTicketLens[0] != tc.ticketLens[0] || prof.PostCFTicketLens[1] != tc.ticketLens[1] {
				t.Fatalf("PostCFTicketLens=%v, want exact %v", prof.PostCFTicketLens, tc.ticketLens)
			}

			// 2. Start Reality Listener calibrated against this 2-ticket donor!
			rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			aetherCert, _ := common.GenerateSelfSignedCert(sni)
			rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorAddr, nil, ListenerOptions{AllowPrivateDonorForTest: true})
			defer rl.Close()
			rl.SetDirectHandler(func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			})
			aetherMux := http.NewServeMux()
			aetherMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("TWO-TICKETS-H2-OK"))
			})
			httpSrv := &http.Server{Handler: aetherMux}
			_ = http2.ConfigureServer(httpSrv, &http2.Server{})
			go func() { _ = httpSrv.Serve(rl) }()
			defer httpSrv.Close()

			// 3. Verify AuthDirect client receives 4 pre-CF records + 2 exact post-CF NSTs AND echoes cleanly!
			rawCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer rawCli.Close()
			tap := &probeWireTapConn{Conn: rawCli}
			ticketCache := &probeTicketCounterCache{tap: tap}
			spec, _, _ := ChooseClientHelloSpec(OSProfileDesktop)
			uconn := utls.UClient(tap, &utls.Config{
				ServerName:                  sni,
				InsecureSkipVerify:          true,
				NextProtos:                  []string{"h2", "http/1.1"},
				DynamicRecordSizingDisabled: true,
				ClientSessionCache:          ticketCache,
			}, utls.HelloCustom)
			_ = uconn.ApplyPreset(&spec)
			_ = uconn.BuildHandshakeState()
			sid := GenerateDirectSessionID(psk)
			uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
			_ = uconn.MarshalClientHello()
			if err := uconn.Handshake(); err != nil {
				t.Fatalf("authed 2-ticket direct handshake failed: %v", err)
			}
			// Send application payload AFTER 2 tickets -> proves TLS 1.3 out.seq==2 stayed synchronized!
			payload := []byte("SEQ-2-SYNC-VERIFIED-PAYLOAD")
			if _, err := uconn.Write(payload); err != nil {
				t.Fatalf("write after 2 tickets failed: %v", err)
			}
			_ = rawCli.SetReadDeadline(time.Now().Add(2 * time.Second))
			echo := make([]byte, len(payload))
			if _, err := io.ReadFull(uconn, echo); err != nil || !bytes.Equal(echo, payload) {
				t.Fatalf("echo after 2 tickets failed: got=%q err=%v", echo, err)
			}

			ticketCache.mu.Lock()
			gotPostTickets := ticketCache.postCFCnt
			ticketCache.mu.Unlock()
			if gotPostTickets != 2 {
				t.Fatalf("expected uTLS ClientSessionCache to decrypt 2 post-CF NewSessionTickets, got %d", gotPostTickets)
			}

			tap.mu.Lock()
			var preCF, postCF []int
			for _, r := range tap.records {
				if r.recType == 0x17 {
					if r.postCF {
						if r.recLen >= 34 {
							postCF = append(postCF, r.recLen)
						}
					} else {
						preCF = append(preCF, r.recLen)
					}
				}
			}
			tap.mu.Unlock()
			if len(preCF) != 4 {
				t.Fatalf("expected 4 pre-CF 0x17 records, got %d (%v)", len(preCF), preCF)
			}
			if len(postCF) < 2 || postCF[0] != tc.ticketLens[0] || postCF[1] != tc.ticketLens[1] {
				t.Fatalf("expected exact post-CF NST lens %v, got %v", tc.ticketLens, postCF)
			}

			// 4. Verify AuthHTTP (HTTP/2) ALSO works cleanly with 2 post-CF tickets!
			tr := &http2.Transport{
				DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
					return DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, psk, false, DialOptions{
						ServerCertPin: rl.CertPinSHA256(),
					})
				},
			}
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + sni + "/")
			if err != nil {
				t.Fatalf("HTTP/2 GET with 2 post-CF tickets failed: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "TWO-TICKETS-H2-OK" {
				t.Fatalf("H2 body=%q, want TWO-TICKETS-H2-OK", string(body))
			}
		})
	}
}

func TestDonorPoolSelectionRotationFailoverAndCertPinInvariance(t *testing.T) {
	// Verify curated DefaultDonors invariants
	if len(DefaultDonors) < 5 || len(DefaultDonors) > 32 {
		t.Fatalf("expected 5-32 DefaultDonors, got %d (%v)", len(DefaultDonors), DefaultDonors)
	}
	if DefaultDonors[0] != DefaultDonor || DefaultDonor != "github.com:443" {
		t.Fatalf("expected DefaultDonors[0] == github.com:443, got %q", DefaultDonors[0])
	}

	const psk = "donor-pool-rotation-psk-2026"
	d1Addr, stop1 := startMockParityDonor(t, "donor1.example", 3100, false, []int{282, 282})
	defer stop1()
	d2Addr, stop2 := startMockParityDonor(t, "donor2.example", 3450, false, []int{74, 74})
	d3Addr, stop3 := startMockParityDonor(t, "donor3.example", 3800, false, []int{174})
	defer stop3()

	// Dead/unreachable candidate placed first to verify ProbeAndSelectInitial skips dead donors!
	deadAddr := "127.0.0.1:1"
	pool := NewDonorPool([]string{deadAddr, d1Addr, d2Addr, d3Addr}, DonorPoolOptions{
		CooldownBase:        5 * time.Second,
		CooldownMax:         30 * time.Second,
		FailureThreshold:    2,
		AllowPrivateForTest: true,
	})

	aetherCert, _ := common.GenerateSelfSignedCert("donor1.example")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, aetherCert, psk, "", nil, ListenerOptions{
		DonorPool:                pool,
		AllowedSNIs:              []string{"donor1.example", "donor2.example", "donor3.example"},
		ParityRefreshInterval:    10 * time.Second,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	// 1. Startup skipped deadAddr and selected healthy ParityCompatible d1Addr!
	if got := rl.ActiveDonor(); got != d1Addr {
		stop2()
		t.Fatalf("expected startup ActiveDonor=%s (skipping dead), got %s", d1Addr, got)
	}
	pinBefore := rl.CertPinSHA256()
	if len(pinBefore) != 64 {
		stop2()
		t.Fatalf("invalid initial certpin %q", pinBefore)
	}
	if prof := rl.DonorProfile(); prof == nil || prof.TargetCertRecLen != 3100 || prof.TicketCount != 2 {
		stop2()
		t.Fatalf("unexpected initial DonorProfile: %+v", prof)
	}

	assertPinnedDial := func(tag, dialSNI string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, derr := DialRealityWithOptions(ctx, rawLn.Addr().String(), dialSNI, psk, true, DialOptions{
			ServerCertPin: pinBefore,
		})
		if derr != nil {
			t.Fatalf("%s: pinned dial (SNI=%s) failed: %v", tag, dialSNI, derr)
		}
		defer c.Close()
		msg := []byte("PIN-OK-" + tag)
		_, _ = c.Write(msg)
		got := make([]byte, len(msg))
		if _, rerr := io.ReadFull(c, got); rerr != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s: echo mismatch: got=%q err=%v", tag, got, rerr)
		}
	}
	assertPinnedDial("initial-d1", "donor1.example")

	// 2. Manual rotation d1 -> d2 preserves certpin 100% and recalibrates TargetCertRecLen to 3450B!
	nextDonor, err := rl.RotateDonor()
	if err != nil {
		stop2()
		t.Fatalf("RotateDonor: %v", err)
	}
	if nextDonor != d2Addr {
		stop2()
		t.Fatalf("expected rotated donor=%s, got %s", d2Addr, nextDonor)
	}
	if rl.CertPinSHA256() != pinBefore {
		stop2()
		t.Fatalf("certpin mutated on rotation! before=%s after=%s", pinBefore, rl.CertPinSHA256())
	}
	if prof := rl.DonorProfile(); prof == nil || prof.TargetCertRecLen != 3450 {
		stop2()
		t.Fatalf("expected recalibrated TargetCertRecLen=3450 after rotation to d2, got %+v", prof)
	}
	// Existing client using original SNI (donor1.example) AND new SNI (donor2.example) BOTH succeed!
	assertPinnedDial("after-rot-old-sni", "donor1.example")
	assertPinnedDial("after-rot-new-sni", "donor2.example")

	// 3. Runtime failure / rate-limit failover: kill active donor d2 and report 2 failures -> auto-rotates to d3!
	stop2()
	rl.reportDonorFailure(d2Addr, errors.New("simulated donor rate-limit RST"))
	rl.reportDonorFailure(d2Addr, errors.New("simulated donor rate-limit RST"))

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rl.ActiveDonor() == d3Addr {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rl.ActiveDonor() != d3Addr {
		t.Fatalf("expected automatic failover to healthy d3 (%s), still on %s", d3Addr, rl.ActiveDonor())
	}
	if rl.CertPinSHA256() != pinBefore {
		t.Fatalf("certpin mutated on failover! before=%s after=%s", pinBefore, rl.CertPinSHA256())
	}
	if prof := rl.DonorProfile(); prof == nil || prof.TargetCertRecLen != 3800 || prof.TicketCount != 1 {
		t.Fatalf("expected d3 profile (3800B, 1 ticket), got %+v", prof)
	}
	assertPinnedDial("after-failover-d3", "donor1.example")
}

// =============================================================================
// Helix v7.5 Verification Tests (M-01, M-02, M-06, M-08)
// =============================================================================

// TestM01ECDHBoundSessionIDStrictAndReplayAttackRejected proves OC-01, OC-02, OC-16, and M-18:
//  1. Real Chrome 133 uTLS client with matching ServerStaticPub & ShortID authenticates cleanly (Direct + H2).
//  2. Captured valid ECDH-bound SID replayed with an attacker's own key_share falls back 100% to donor!
//  3. Mutating ONLY X25519MLKEM768 while keeping honest standalone X25519 falls back 100% to donor (full-CH AAD)!
//  4. Legacy static-PSK SID is rejected 100% when ServerStaticSeed is configured (NO weak fallback!).
//  5. Wrong ShortID falls back 100% to donor; hybrid-only X25519MLKEM768 key_share byte order works identically.
//  6. Custom DialOptions.DialContext hook is invoked for physical NIC binding.
func TestM01ECDHBoundSessionIDStrictAndReplayAttackRejected(t *testing.T) {
	const psk = "m01-ecdh-bound-sid-strict-psk-v75-2026"
	const sni = "donor-strict.example"

	donorCert, err := common.GenerateSelfSignedCert(sni)
	if err != nil {
		t.Fatal(err)
	}
	donorLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{donorCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	donorMux := http.NewServeMux()
	donorMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("REAL-DONOR-FALLBACK-M01"))
	})
	donorSrv := &http.Server{Handler: donorMux}
	go func() { _ = donorSrv.Serve(donorLn) }()
	defer donorSrv.Close()

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	srvStaticPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvStaticPub := srvStaticPriv.PublicKey().Bytes()
	allowedSID := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67}
	wrongSID := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x99}

	aetherCert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{
		ServerStaticSeed:         seed,
		AllowedShortIDs:          [][8]byte{allowedSID},
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	aetherMux := http.NewServeMux()
	aetherMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("AETHER-V75-ECDH-AUTHED"))
	})
	aetherSrv := &http.Server{Handler: aetherMux}
	_ = http2.ConfigureServer(aetherSrv, &http2.Server{})
	go func() { _ = aetherSrv.Serve(rl) }()
	defer aetherSrv.Close()

	// Helper: capture an honest Chrome 133 ClientHello with a valid ECDH-bound SessionID (unconsumed!).
	captureHonestECDHCH := func(shortID [8]byte) (rawCH []byte, sid [32]byte, chRand [32]byte) {
		spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
		if err != nil {
			t.Fatal(err)
		}
		cc := &captureConn{}
		uconn := utls.UClient(cc, &utls.Config{
			ServerName:                  sni,
			InsecureSkipVerify:          true,
			NextProtos:                  []string{"h2", "http/1.1"},
			DynamicRecordSizingDisabled: true,
		}, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			t.Fatal(err)
		}
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		copy(chRand[:], uconn.HandshakeState.Hello.Random)
		cliKey := selectClientX25519Key(uconn)
		if cliKey == nil {
			t.Fatal("missing client X25519 key in Chrome 133 ClientHello")
		}
		ss, err := cliKey.ECDH(srvStaticPriv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		aad, ok := zeroClientHelloSID(uconn.HandshakeState.Hello.Raw)
		if !ok {
			t.Fatal("zeroClientHelloSID failed")
		}
		sid, err = SealECDHBoundSessionID(psk, ss, chRand[:], shortID, AuthDirect, aad, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
		if err := uconn.MarshalClientHello(); err != nil {
			t.Fatal(err)
		}
		_ = uconn.Handshake()
		return cc.written, sid, chRand
	}

	// 1. OC-01 ACTIVE PROBE REPLAY WITH ATTACKER KEY_SHARE:
	//    Capture a fresh, unconsumed ECDH-bound SID from an honest Chrome 133 client, then replay
	//    it with the attacker's own ClientHello + key_share (even copying chRandom!).
	//    MUST fall back 100% to real donor (AuthedCount stays 0, attacker receives donor cert)!
	honestRaw, capturedSID, capturedRand := captureHonestECDHCH(allowedSID)
	{
		rawCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer rawCli.Close()
		spec, _, _ := ChooseClientHelloSpec(OSProfileDesktop)
		attackerUConn := utls.UClient(rawCli, &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		}, utls.HelloCustom)
		_ = attackerUConn.ApplyPreset(&spec)
		_ = attackerUConn.BuildHandshakeState()
		// Replay BOTH captured SID and captured Random with attacker's own fresh key_share!
		attackerUConn.HandshakeState.Hello.SessionId = append([]byte(nil), capturedSID[:]...)
		_ = attackerUConn.SetClientRandom(capturedRand[:])
		_ = attackerUConn.MarshalClientHello()
		if err := attackerUConn.Handshake(); err != nil {
			t.Fatalf("attacker replay fallback handshake to donor failed: %v", err)
		}
		_, _ = attackerUConn.Write([]byte("GET / HTTP/1.1\r\nHost: " + sni + "\r\nConnection: close\r\n\r\n"))
		resp, _ := io.ReadAll(attackerUConn)
		if !bytes.HasSuffix(resp, []byte("REAL-DONOR-FALLBACK-M01")) {
			t.Fatalf("M-01 SECURITY LEAK: replayed SID with attacker key_share did NOT fall back to donor! resp=%q", string(resp))
		}
		if rl.AuthedCount.Load() != 0 {
			t.Fatalf("M-01 SECURITY LEAK: replayed SID authenticated locally! AuthedCount=%d", rl.AuthedCount.Load())
		}
	}

	// 2. HYBRID KEY_SHARE TAMPERING (keep honest standalone X25519, flip 1 bit in X25519MLKEM768):
	//    Full-ClientHello AAD MUST reject it to donor!
	{
		tampered := append([]byte(nil), honestRaw...)
		// Flip 1 bit near the middle of the 1216B X25519MLKEM768 key_share inside the ClientHello
		hs := tampered[5:]
		pos := 4 + 2 + 32
		pos += 1 + int(hs[pos])
		pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
		pos += 1 + int(hs[pos])
		extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
		pos += 2
		end := pos + extsLen
		flipped := false
		for pos+4 <= end {
			et := binary.BigEndian.Uint16(hs[pos : pos+2])
			el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
			es := pos + 4
			if et == 0x0033 && el >= 2 {
				kl := int(binary.BigEndian.Uint16(hs[es : es+2]))
				kp := es + 2
				ke := kp + kl
				for kp+4 <= ke {
					g := binary.BigEndian.Uint16(hs[kp : kp+2])
					gl := int(binary.BigEndian.Uint16(hs[kp+2 : kp+4]))
					if g == uint16(tls.X25519MLKEM768) && gl == 1216 {
						hs[kp+4+1200] ^= 0x01 // flip 1 bit in hybrid X25519 tail!
						flipped = true
					}
					kp += 4 + gl
				}
			}
			pos = es + el
		}
		if !flipped {
			t.Fatal("failed to locate X25519MLKEM768 key_share in Chrome 133 ClientHello")
		}
		c, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(tampered)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Read(make([]byte, 256))
		_ = c.Close()
		if rl.AuthedCount.Load() != 0 {
			t.Fatalf("M-01 FAILURE: tampered X25519MLKEM768 key_share bypassed AAD! AuthedCount=%d", rl.AuthedCount.Load())
		}
	}

	// 3. LEGACY STATIC-PSK SID MUST BE REJECTED 100% when ServerStaticSeed is configured!
	{
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		legacyConn, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, psk, true, DialOptions{
			// No ServerStaticPub -> emits legacy static-PSK SID!
		})
		cancel()
		if err == nil {
			_ = legacyConn.Close()
			t.Fatal("M-01 FAILURE: legacy static-PSK SID was accepted by strict ServerStaticSeed listener!")
		}
		if rl.AuthedCount.Load() != 0 {
			t.Fatalf("M-01 FAILURE: legacy static-PSK SID authenticated locally! AuthedCount=%d", rl.AuthedCount.Load())
		}
	}

	// 4. WRONG SHORTID MUST FALL BACK TO DONOR!
	{
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		badSIDConn, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, psk, true, DialOptions{
			ServerStaticPub: srvStaticPub,
			ShortID:         wrongSID,
		})
		cancel()
		if err == nil {
			_ = badSIDConn.Close()
			t.Fatal("M-01 FAILURE: disallowed ShortID was accepted!")
		}
		if rl.AuthedCount.Load() != 0 {
			t.Fatalf("M-01 FAILURE: disallowed ShortID authenticated locally! AuthedCount=%d", rl.AuthedCount.Load())
		}
	}

	// 5. HONEST CHROME 133 CLIENT (Direct + Custom DialContext + HTTP/2) WITH MATCHING spub + ShortID SUCCEEDS!
	var customDialCalled atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dirConn, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, psk, true, DialOptions{
		ServerStaticPub: srvStaticPub,
		ServerCertPin:   rl.CertPinSHA256(),
		ShortID:         allowedSID,
		DesyncMode:      DesyncTLSRecSoft,
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			customDialCalled.Add(1)
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("honest ECDH-bound Direct dial failed: %v", err)
	}
	if customDialCalled.Load() != 1 {
		_ = dirConn.Close()
		t.Fatalf("expected DialOptions.DialContext to be called once, got %d", customDialCalled.Load())
	}
	msg := []byte("ECDH-BOUND-DIRECT-V75-OK")
	_, _ = dirConn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(dirConn, got); err != nil || !bytes.Equal(got, msg) {
		_ = dirConn.Close()
		t.Fatalf("ECDH direct echo failed: got=%q err=%v", got, err)
	}
	_ = dirConn.Close()

	// HTTP/2 mode
	tr := &http2.Transport{
		DialTLSContext: func(dctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return DialRealityWithOptions(dctx, rlRawLn.Addr().String(), sni, psk, false, DialOptions{
				ServerStaticPub: srvStaticPub,
				ServerCertPin:   rl.CertPinSHA256(),
				ShortID:         allowedSID,
			})
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + sni + "/")
	if err != nil {
		t.Fatalf("honest ECDH-bound H2 GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "AETHER-V75-ECDH-AUTHED" {
		t.Fatalf("H2 body=%q, want AETHER-V75-ECDH-AUTHED", string(body))
	}

	// 6. Verify exact RFC X25519MLKEM768 (0x11ec) byte order [1184B ML-KEM-768 EK || 32B X25519 pub]
	//    on a REAL Chrome 133 uTLS ClientHello, AND complete a full live TLS 1.3 handshake + echo
	//    where the SID is bound to MlkemEcdhe (hybrid 0x11ec X25519 key)!
	{
		rawCli, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer rawCli.Close()
		spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
		if err != nil {
			t.Fatal(err)
		}
		uconn := utls.UClient(rawCli, &utls.Config{
			ServerName:                  sni,
			InsecureSkipVerify:          true,
			NextProtos:                  []string{"h2", "http/1.1"},
			DynamicRecordSizingDisabled: true,
		}, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			t.Fatal(err)
		}
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		ksk := uconn.HandshakeState.State13.KeyShareKeys
		if ksk == nil || ksk.MlkemEcdhe == nil || ksk.Ecdhe == nil {
			t.Fatalf("expected Chrome 133 uTLS to populate both Ecdhe and MlkemEcdhe key shares")
		}
		standalonePub, hybridPub := extractClientHelloX25519KeyShares(uconn.HandshakeState.Hello.Raw)
		if !bytes.Equal(standalonePub, ksk.Ecdhe.PublicKey().Bytes()) {
			t.Fatalf("standalone X25519 (0x001d) key_share mismatch")
		}
		if !bytes.Equal(hybridPub, ksk.MlkemEcdhe.PublicKey().Bytes()) {
			t.Fatalf("hybrid X25519MLKEM768 (0x11ec) [1184:1216] X25519 tail mismatch!")
		}
		// Seal SID strictly with MlkemEcdhe (the hybrid 0x11ec key share's X25519 private key!)
		ssHybrid, err := ksk.MlkemEcdhe.ECDH(srvStaticPriv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		aad, ok := zeroClientHelloSID(uconn.HandshakeState.Hello.Raw)
		if !ok {
			t.Fatal("zeroClientHelloSID failed")
		}
		hybridSID, err := SealECDHBoundSessionID(psk, ssHybrid, uconn.HandshakeState.Hello.Random, allowedSID, AuthDirect, aad, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		uconn.HandshakeState.Hello.SessionId = append([]byte(nil), hybridSID[:]...)
		if err := uconn.MarshalClientHello(); err != nil {
			t.Fatal(err)
		}
		if err := uconn.HandshakeContext(ctx); err != nil {
			t.Fatalf("hybrid X25519MLKEM768-bound SID handshake failed: %v", err)
		}
		if _, err := uconn.Write(msg); err != nil {
			t.Fatal(err)
		}
		gotH := make([]byte, len(msg))
		if _, err := io.ReadFull(uconn, gotH); err != nil || !bytes.Equal(gotH, msg) {
			t.Fatalf("hybrid-bound SID echo failed: got=%q err=%v", gotH, err)
		}
	}
}

// TestM08ZeroTimingOracleAndSniffSemAndTrailingBytes proves M-08 (Code-F-03 + OC-10):
//  1. Truncated ClientHello with valid SID vs random SID produces identical sniff timeout (0 timing oracle!).
//  2. Trailing bytes inside or after a ClientHello record fail strictly to Zero-Parse Fallback Splice.
//  3. Pre-semaphore sniffSem + per-IP limiter drop excess slowloris connections BEFORE allocating buffers.
func TestM08ZeroTimingOracleAndSniffSemAndTrailingBytes(t *testing.T) {
	const psk = "m08-uniform-sniff-window-psk-2026"
	const sni = "timing-donor.example"

	// Fast mock donor that closes immediately upon receiving truncated/non-complete bytes.
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	go func() {
		for {
			c, aerr := donorLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				_, _ = conn.Read(make([]byte, 4096))
			}(c)
		}
	}()

	cert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, psk, donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
		MaxConcurrentSniffs:      8,
		MaxSniffsPerIP:           4,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) { _ = c.Close() })

	// 1. 0 timing oracle on truncated ClientHello (valid SID prefix vs random SID prefix)!
	validCH, err := buildAuthedRawCH(sni, psk)
	if err != nil {
		t.Fatal(err)
	}
	randomCH := append([]byte(nil), validCH...)
	_, _ = rand.Read(randomCH[5+39 : 5+71]) // randomize SID in randomCH

	measureTruncated := func(prefix []byte) time.Duration {
		t0 := time.Now()
		c, derr := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
		if derr != nil {
			t.Fatal(derr)
		}
		defer c.Close()
		_, _ = c.Write(prefix[:80]) // truncated mid-ClientHello, keep socket open!
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		_, _ = c.Read(make([]byte, 64))
		return time.Since(t0)
	}

	durValid := measureTruncated(validCH)
	durRandom := measureTruncated(randomCH)
	delta := durValid - durRandom
	if delta < 0 {
		delta = -delta
	}
	if delta > 300*time.Millisecond {
		t.Fatalf("M-08 TIMING ORACLE REGRESSION: validSID=%v vs randomSID=%v (delta=%v > 300ms; old 12x oracle was ~2750ms!)",
			durValid, durRandom, delta)
	}
	t.Logf("PASS M-08 0 timing oracle: validSID=%v randomSID=%v delta=%v", durValid, durRandom, delta)

	// 2. Trailing bytes inside the 0x16 ClientHello record MUST fail to Zero-Parse Fallback Splice!
	trailingInside := append([]byte(nil), validCH...)
	trailingInside = append(trailingInside, 0xAA, 0xBB, 0xCC, 0xDD)
	origRecLen := int(binary.BigEndian.Uint16(trailingInside[3:5]))
	binary.BigEndian.PutUint16(trailingInside[3:5], uint16(origRecLen+4))
	sPipe, cPipe := net.Pipe()
	go func() {
		_, _ = cPipe.Write(trailingInside)
		_ = cPipe.Close()
	}()
	_, _, isCH := readClientHelloRecords(sPipe)
	_ = sPipe.Close()
	if isCH {
		t.Fatal("M-08 REGRESSION: readClientHelloRecords accepted trailing bytes inside 0x16 ClientHello record!")
	}

	// Trailing bytes AFTER the 0x16 record in the same read MUST ALSO fail!
	trailingAfter := append(append([]byte(nil), validCH...), 0x17, 0x03, 0x03, 0x00, 0x01, 0x00)
	sPipe2, cPipe2 := net.Pipe()
	go func() {
		_, _ = cPipe2.Write(trailingAfter)
		_ = cPipe2.Close()
	}()
	_, _, isCH2 := readClientHelloRecords(sPipe2)
	_ = sPipe2.Close()
	if isCH2 {
		t.Fatal("M-08 REGRESSION: readClientHelloRecords accepted trailing wire bytes after ClientHello record!")
	}

	// 3. Pre-semaphore sniffSem + MaxSniffsPerIP(4) bounds slowloris flood!
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 16; i++ {
		c, derr := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
		if derr != nil {
			continue
		}
		_, _ = c.Write([]byte{0x16, 0x03}) // partial slowloris header
		held = append(held, c)
	}
	time.Sleep(80 * time.Millisecond)
	if dropped := rl.SniffDroppedCount.Load(); dropped < 8 {
		t.Fatalf("M-08 REGRESSION: expected per-IP/sniffSem to drop >=8 excess slowloris conns, got SniffDroppedCount=%d", dropped)
	}
}

// TestM02DonorPoolZeroRotationsOn100x0x16FINAndWarmRetry proves M-02 (Code-F-01):
//  1. 100x unauthenticated 0x16+FIN packets cause ZERO donor rotations (fixes 2-packet DoS!).
//  2. Stale warm-pool socket triggers 1 transparent cold-dial retry with 0 false failures.
//  3. defaultWarmPoolSize == 2 and defaultDonorFailureThreshold == 5.
func TestM02DonorPoolZeroRotationsOn100x0x16FINAndWarmRetry(t *testing.T) {
	if defaultWarmPoolSize != 2 {
		t.Fatalf("expected defaultWarmPoolSize=2, got %d", defaultWarmPoolSize)
	}
	if defaultDonorFailureThreshold < 5 {
		t.Fatalf("expected defaultDonorFailureThreshold>=5, got %d", defaultDonorFailureThreshold)
	}

	const psk = "m02-donor-pool-dos-immunity-psk-2026"
	d1Addr, stop1 := startMockParityDonor(t, "m02-d1.example", 3100, false, nil)
	defer stop1()
	d2Addr, stop2 := startMockParityDonor(t, "m02-d2.example", 3400, false, nil)
	defer stop2()

	pool := NewDonorPool([]string{d1Addr, d2Addr}, DonorPoolOptions{AllowPrivateForTest: true})
	cert, _ := common.GenerateSelfSignedCert("m02-d1.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, psk, "", nil, ListenerOptions{
		DonorPool:                pool,
		AllowPrivateDonorForTest: true,
		MaxConcurrentFallbacks:   64,
		FallbackIdleTimeout:      250 * time.Millisecond,
		FallbackMaxLifetime:      800 * time.Millisecond,
		ParityRefreshInterval:    10 * time.Minute,
	})
	defer rl.Close()

	if rl.ActiveDonor() != d1Addr {
		t.Fatalf("expected initial ActiveDonor=%s, got %s", d1Addr, rl.ActiveDonor())
	}

	// 1. Blast 100x unauthenticated 0x16 + FIN connections (the exact 2-packet DoS repro!).
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i := 0; i < 100; i++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, derr := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
			if derr != nil {
				return
			}
			if idx%2 == 0 {
				_, _ = c.Write([]byte{0x16})
			} else {
				_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01})
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			_, _ = c.Read(make([]byte, 32))
			_ = c.Close()
		}(i)
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)

	if rots := rl.DonorRotationCount.Load(); rots != 0 {
		t.Fatalf("M-02 REGRESSION: 100x 0x16+FIN caused %d donor rotations (active=%s, want %s)!",
			rots, rl.ActiveDonor(), d1Addr)
	}
	if rl.ActiveDonor() != d1Addr {
		t.Fatalf("M-02 REGRESSION: active donor rotated away from %s to %s!", d1Addr, rl.ActiveDonor())
	}

	// 2. Transparent cold-dial retry when a stale/closed warm-pool socket is popped!
	//    Drain live warm sockets and inject a pre-closed peer pipe into rl.donorPool.
	rl.drainDonorPool()
	staleA, staleB := net.Pipe()
	_ = staleB.Close() // peer already closed -> Read returns immediate io.EOF / Write returns ErrClosedPipe!
	rl.donorPool <- warmDonorConn{
		conn:      staleA,
		donorAddr: d1Addr,
		createdAt: time.Now(),
		expiresAt: time.Now().Add(20 * time.Second),
	}

	// Now send a real TLS 1.3 ClientHello unauthenticated fallback -> MUST transparently cold-dial d1!
	probeConn, err := tls.Dial("tcp", rlRawLn.Addr().String(), &tls.Config{
		ServerName:         "m02-d1.example",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("M-02 REGRESSION: stale warm-pool socket did NOT transparently cold-dial retry: %v", err)
	}
	_ = probeConn.Close()
	if rots := rl.DonorRotationCount.Load(); rots != 0 {
		t.Fatalf("M-02 REGRESSION: stale warm socket caused donor rotation (%d)!", rots)
	}

	// 3. ProbeActive() health probe prevents unnecessary failover rotation when active donor is healthy!
	for i := 0; i < defaultDonorFailureThreshold; i++ {
		rl.reportDonorFailure(d1Addr, errors.New("simulated transient error"))
	}
	time.Sleep(150 * time.Millisecond)
	if rl.ActiveDonor() != d1Addr || rl.DonorRotationCount.Load() != 0 {
		t.Fatalf("M-02 REGRESSION: ProbeActive() should keep healthy donor %s active, got %s (rotations=%d)",
			d1Addr, rl.ActiveDonor(), rl.DonorRotationCount.Load())
	}
}

// TestM06IsOuterPQConnDifferentiatesPQVsClassical proves M-06 (OC-03):
// IsOuterPQConn and *ekmWrappedConn.HelixOuterPQ() return true STRICTLY for X25519MLKEM768 (0x11ec)
// and false for classical X25519 on BOTH client (*utls.UConn) and server (*tls.Conn)!
func TestM06IsOuterPQConnDifferentiatesPQVsClassical(t *testing.T) {
	const psk = "m06-outer-pq-attestation-psk-2026"
	const sni = "pq-attest.example"

	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
		wantPQ bool
	}{
		{"PQ-X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}, true},
		{"Classical-X25519", []tls.CurveID{tls.X25519}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := common.GenerateSelfSignedCert(sni)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvPQCh := make(chan bool, 1)
			srvWrapPQCh := make(chan bool, 1)
			go func() {
				raw, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				defer raw.Close()
				sc := tls.Server(raw, &tls.Config{
					Certificates:     []tls.Certificate{cert},
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: tc.curves,
					NextProtos:       []string{"h2", "http/1.1"},
				})
				if herr := sc.Handshake(); herr != nil {
					return
				}
				srvPQCh <- IsOuterPQConn(sc)
				wrapped := WrapEKMConn(sc)
				srvWrapPQCh <- wrapped.(outerPQProvider).HelixOuterPQ()
				_, _ = io.Copy(sc, sc)
			}()

			rawCli, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer rawCli.Close()
			spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
			if err != nil {
				t.Fatal(err)
			}
			uconn := utls.UClient(rawCli, &utls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2", "http/1.1"},
			}, utls.HelloCustom)
			if err := uconn.ApplyPreset(&spec); err != nil {
				t.Fatal(err)
			}
			if err := uconn.Handshake(); err != nil {
				t.Fatalf("handshake failed: %v", err)
			}

			gotCliPQ := IsOuterPQConn(uconn)
			gotCliWrapPQ := WrapEKMConn(uconn).(outerPQProvider).HelixOuterPQ()
			gotSrvPQ := <-srvPQCh
			gotSrvWrapPQ := <-srvWrapPQCh

			if gotCliPQ != tc.wantPQ || gotCliWrapPQ != tc.wantPQ {
				t.Fatalf("%s client outer PQ mismatch: IsOuterPQConn=%v HelixOuterPQ=%v want=%v",
					tc.name, gotCliPQ, gotCliWrapPQ, tc.wantPQ)
			}
			if gotSrvPQ != tc.wantPQ || gotSrvWrapPQ != tc.wantPQ {
				t.Fatalf("%s server outer PQ mismatch: IsOuterPQConn=%v HelixOuterPQ=%v want=%v",
					tc.name, gotSrvPQ, gotSrvWrapPQ, tc.wantPQ)
			}
		})
	}
}

func TestDisableOuterPQSingleSegmentECDHHandshake(t *testing.T) {
	const (
		sni = "en.wikipedia.org"
		psk = "deadbeefcafebabe0123456789abcdef0123456789abcdef"
	)
	seed := []byte("0123456789abcdef0123456789abcdef")
	srvPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()

	// 1. Verify DisableOuterPQ produces a valid Chrome 133 single-segment ClientHello strictly < 1000 B
	// with standalone X25519 key_share and NO X25519MLKEM768 share (immune to 3-strike >1440B PQ TSPU filter).
	for _, prof := range []string{OSProfileDesktop, OSProfileAndroid} {
		spec, _, err := ChooseClientHelloSpecForMode(prof, true)
		if err != nil {
			t.Fatalf("profile %s: %v", prof, err)
		}
		cc := &captureConn{}
		uc := utls.UClient(cc, &utls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, utls.HelloCustom)
		if err := uc.ApplyPreset(&spec); err != nil {
			t.Fatalf("profile %s ApplyPreset: %v", prof, err)
		}
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatalf("profile %s BuildHandshakeState: %v", prof, err)
		}
		rawCH := uc.HandshakeState.Hello.Raw
		if len(rawCH) == 0 || len(rawCH) >= 1000 {
			t.Fatalf("profile %s single-segment ClientHello len=%d, want (0, 1000) strictly < 1440B MSS", prof, len(rawCH))
		}
		standalone, hybrid := extractClientHelloX25519KeyShares(rawCH)
		if len(standalone) != 32 || len(hybrid) != 0 {
			t.Fatalf("profile %s key_shares standalone=%d hybrid=%d, want 32 and 0", prof, len(standalone), len(hybrid))
		}
	}

	// 2. End-to-end ECDH-bound Reality v7.5 handshake against PQ-capable listener (X25519MLKEM768 + X25519):
	// must authenticate strictly via standalone X25519 ECDH SID + cert proof and report IsOuterPQConn=false
	// so helix_crypto M-06 automatically runs full inner HLX8 (ML-KEM-768 + SPQR v2).
	cert, err := common.GenerateSelfSignedCert(sni)
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed: seed,
		SkipInitialProbe: true,
	})
	defer rl.Close()

	srvPQCh := make(chan bool, 1)
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		srvPQCh <- IsOuterPQConn(c)
		_, _ = io.Copy(c, c)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliConn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, true, DialOptions{
		ServerStaticPub: srvPub,
		DisableOuterPQ:  true,
		OSProfile:       OSProfileDesktop,
	})
	if err != nil {
		t.Fatalf("DisableOuterPQ ECDH-bound Reality dial failed: %v", err)
	}
	defer cliConn.Close()

	if IsOuterPQConn(cliConn) {
		t.Fatal("expected IsOuterPQConn=false for DisableOuterPQ client")
	}
	if srvPQ := <-srvPQCh; srvPQ {
		t.Fatal("expected IsOuterPQConn=false on server for DisableOuterPQ client")
	}
	msg := []byte("CLASSIC-OUTER-HLX8-INNER-PQ")
	if _, err := cliConn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cliConn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got=%q err=%v", got, err)
	}
}
