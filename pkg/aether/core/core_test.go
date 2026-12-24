package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/version"
	"proto-lab/pkg/fep"
)

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startLocalEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestConfigURIRoundTrip(t *testing.T) {
	orig := DefaultConfig("2.26.137.58", "test-psk-v72-secret")
	if orig.TCPPort != 443 {
		t.Fatalf("expected default TCPPort=443, got %d", orig.TCPPort)
	}
	orig.TCPPort = 8443 // Explicit port override must still work cleanly
	orig.SNI = "www.microsoft.com"
	orig.ServerStaticPub = EncodeKey32(bytes.Repeat([]byte{0x42}, 32))
	orig.ServerCertPin = EncodeKey32(bytes.Repeat([]byte{0x99}, 32))
	orig.StealthProfile = StealthDAITAMax
	orig.DonorAuto = true

	uri := orig.ToURI()
	if !strings.Contains(uri, "spub=") || !strings.Contains(uri, "certpin=") || !strings.Contains(uri, "stealth=daita-max") {
		t.Fatalf("ToURI missing expected query params: %s", uri)
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if parsed.ServerHost != orig.ServerHost ||
		parsed.PSK != orig.PSK ||
		parsed.TCPPort != 8443 ||
		parsed.ServerStaticPub != orig.ServerStaticPub ||
		parsed.ServerCertPin != orig.ServerCertPin ||
		parsed.StealthProfile != StealthDAITAMax ||
		!parsed.DonorAuto {
		t.Fatalf("URI mismatch: got=%+v want=%+v", parsed, orig)
	}

	// URL-style aether://psk@host:port?spub=...&certpin=...&stealth=...
	urlStyle := "aether://mypsk@1.2.3.4:443?sni=example.org&spub=" + orig.ServerStaticPub + "&certpin=" + orig.ServerCertPin + "&stealth=balanced"
	p2, err := ParseURI(urlStyle)
	if err != nil {
		t.Fatalf("ParseURI url-style failed: %v", err)
	}
	if p2.ServerHost != "1.2.3.4" || p2.PSK != "mypsk" || p2.TCPPort != 443 || p2.SNI != "example.org" || p2.ServerStaticPub != orig.ServerStaticPub || p2.ServerCertPin != orig.ServerCertPin {
		t.Fatalf("URL-style parse mismatch: %+v", p2)
	}
}

func TestSSRFBlockedRangesAndDialerControl(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.0.0.53",
		"127.255.255.254",
		"::1",
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"10.0.0.1",
		"10.255.255.255",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.0.1",
		"192.168.255.254",
		"100.64.0.1",
		"100.100.100.200",
		"100.127.255.254",
		"fc00::1",
		"fd12:3456:789a::1",
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"224.0.0.1",
		"ff02::1",
		"255.255.255.255",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:172.16.1.1",
		"::ffff:192.168.1.1",
		"::ffff:100.64.0.1",
		"::ffff:0.0.0.0",
		"::ffff:1.1.1.1",
		"::ffff:0:127.0.0.1",
		"::ffff:0:1.1.1.1",
		"64:ff9b::127.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::1.1.1.1",
		"64:ff9b:1::1",
		"64:ff9b:1::127.0.0.1",
		"2002:7f00:0001::1",
		"2002:a9fe:a9fe::1",
		"2002:0101:0101::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
		"2001::1",
		"100::1",
		"2001:db8::1",
		"2001:db8:85a3::8a2e:370:7334",
		"::127.0.0.1",
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", s, err)
		}
		if !IsBlockedUpstreamIP(addr) {
			t.Errorf("expected %s to be BLOCKED by SSRF filter, but it was allowed", s)
		}
	}

	// Verify SafeDialControl directly blocks all new IPv6 transitional/NAT64/mapped/documentation addresses.
	ctrl := SafeDialControl(false)
	for _, hostPort := range []string{
		"[2002:7f00:1::1]:443",
		"[2001::1]:443",
		"[::ffff:1.1.1.1]:443",
		"[::ffff:0:127.0.0.1]:443",
		"[64:ff9b::1.1.1.1]:443",
		"[64:ff9b:1::1]:443",
		"[100::1]:443",
		"[2001:db8::1]:443",
	} {
		if err := ctrl("tcp6", hostPort, nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("SafeDialControl(%q): got %v, want ErrSSRFBlocked", hostPort, err)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", s, err)
		}
		if IsBlockedUpstreamIP(addr) {
			t.Errorf("expected public IP %s to be ALLOWED by SSRF filter, but it was blocked", s)
		}
	}

	// Verify post-DNS Dialer.Control actually blocks live loopback literal AND hostname "localhost"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Direct 127.0.0.1 must fail with ErrSSRFBlocked
	c, err := DialUpstreamContext(ctx, ln.Addr().String(), false)
	if err == nil {
		_ = c.Close()
		t.Fatal("expected DialUpstreamContext(127.0.0.1) to fail with ErrSSRFBlocked")
	}
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for 127.0.0.1, got: %v", err)
	}

	// 2. Hostname "localhost" resolves via DNS to 127.0.0.1/::1 and MUST be blocked inside Dialer.Control (DNS-rebinding proof!)
	c2, err := DialUpstreamContext(ctx, net.JoinHostPort("localhost", port), false)
	if err == nil {
		_ = c2.Close()
		t.Fatal("expected DialUpstreamContext(localhost) to be blocked post-DNS")
	}
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for localhost, got: %v", err)
	}

	// 3. Explicit AllowPrivateForTest=true allows local loopback test connection
	go func() {
		if ac, aerr := ln.Accept(); aerr == nil {
			_ = ac.Close()
		}
	}()
	c3, err := DialUpstreamContext(ctx, ln.Addr().String(), true)
	if err != nil {
		t.Fatalf("expected AllowPrivateForTest=true to allow loopback dial, got: %v", err)
	}
	_ = c3.Close()
}

func TestServerSSRFBlocksLoopbackByDefaultEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "ssrf-e2e-psk-v72"
	// Default AllowPrivateForTest is false -> server MUST block loopback proxy target!
	srv, err := StartServer(ServerConfig{
		TCPPort:      srvPort,
		PSK:          psk,
		SNI:          "localhost",
		RealityDonor: "127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err == nil {
		// 0-RTT Helix opens stream optimistically; server immediately closes it on SSRF block!
		if dl, ok := st.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Now().Add(2 * time.Second))
		}
		_, _ = st.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		buf := make([]byte, 32)
		n, rerr := st.Read(buf)
		_ = st.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("AUD-02 SSRF bypass: received %d bytes from blocked loopback target", n)
		}
	}

	// Confirm server diagnostics recorded ssrf_blocked event!
	snap := srv.Diag.Snapshot()
	foundSSRF := false
	for _, ev := range snap.RecentErrors {
		if ev.ErrClass == "ssrf_blocked" {
			foundSSRF = true
			break
		}
	}
	if !foundSSRF {
		t.Fatalf("expected server diag to record ssrf_blocked event, recent_errors=%+v", snap.RecentErrors)
	}
}

func TestMITMRejectionBeforeAnyHeaders(t *testing.T) {
	// Spin up an active rogue TLS 1.3 MITM listener with a forged self-signed certificate.
	// Record ANY inner application bytes sent by the client after the TLS handshake.
	rogueCert, err := generateSelfSignedCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	mitmRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mitmRawLn.Close()
	mitmPort := mitmRawLn.Addr().(*net.TCPAddr).Port

	var leakedBytes atomic.Int64
	var mitmWG sync.WaitGroup
	go func() {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{rogueCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		}
		for {
			raw, aerr := mitmRawLn.Accept()
			if aerr != nil {
				return
			}
			mitmWG.Add(1)
			go func(c net.Conn) {
				defer mitmWG.Done()
				defer c.Close()
				tc := tls.Server(c, tlsCfg)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				if herr := tc.Handshake(); herr != nil {
					return
				}
				// Even if client reaches post-handshake before alert, read to check if any HTTP/2 or token bytes leak!
				buf := make([]byte, 4096)
				n, _ := tc.Read(buf)
				if n > 0 {
					leakedBytes.Add(int64(n))
				}
			}(raw)
		}
	}()

	// Real server's pubkey/pin (completely unrelated to rogue MITM cert!)
	seed := bytes.Repeat([]byte{0x5A}, 32)
	realPub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", "mitm-test-psk-v72")
	cfg.TCPPort = mitmPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = EncodeKey32(realPub)
	cfg.ServerCertPin = EncodeKey32(bytes.Repeat([]byte{0x11}, 32))

	// 1. FetchServerDiag MUST fail TLS verification BEFORE sending X-Aether-Diag-HMAC or any H2 bytes!
	if _, err := eng.FetchServerDiag(cfg); err == nil {
		t.Fatal("AUD-01 violation: FetchServerDiag succeeded against rogue MITM server")
	}

	// 2. Direct Reality dial MUST fail TLS verification BEFORE sending any HLX8 bytes!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if conn, err := eng.dialRealityConn(ctx, cfg, fmt.Sprintf("127.0.0.1:%d", mitmPort), cfg.SNI, true); err == nil {
		_ = conn.Close()
		t.Fatal("AUD-01 violation: dialRealityConn succeeded against rogue MITM server")
	}

	// 3. AnyTLS pool MUST fail TLS verification BEFORE sending X-Stream-Auth / X-Stream-Auth-V2!
	rOpts, rerr := eng.buildRealityDialOptions(cfg)
	if rerr != nil {
		t.Fatalf("buildRealityDialOptions: %v", rerr)
	}
	pool := anytls_tcp.NewClientPoolWithOptions(fmt.Sprintf("127.0.0.1:%d", mitmPort), cfg.SNI, cfg.PSK, anytls_tcp.PoolOptions{
		RealityOpts: rOpts,
	})
	if st, err := pool.OpenStream(ctx); err == nil {
		_ = st.Close()
		pool.Close()
		t.Fatal("AUD-01 violation: AnyTLS OpenStream succeeded against rogue MITM server")
	}
	pool.Close()

	_ = mitmRawLn.Close()
	mitmWG.Wait()
	if leaked := leakedBytes.Load(); leaked > 0 {
		t.Fatalf("AUD-01 violation: %d inner bytes/headers leaked to rogue MITM before rejection!", leaked)
	}
}

func TestRFC5705EKMMismatchRejection(t *testing.T) {
	// Verify end-to-end that HLX8 rejects a leg whose RFC 5705 EKM channel binding mismatches the server's EKM!
	const psk = "ekm-mismatch-test-psk-v72"
	seed := bytes.Repeat([]byte{0x77}, 32)
	pub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	clientEKM := bytes.Repeat([]byte{0xAA}, 32)
	serverEKM := bytes.Repeat([]byte{0xBB}, 32) // Mismatched EKM (e.g. outer TLS MITM termination)

	wrappedClient := wrapWithEKM(cConn, clientEKM)
	wrappedServer := wrapWithEKM(sConn, serverEKM)

	rc := fep.NewReplayCache()
	srvErrCh := make(chan error, 1)
	go func() {
		defer sConn.Close()
		_, _, _, serr := helix_crypto.ServerHandshakeOrResume(wrappedServer, psk, rc, nil, helix_crypto.Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
		})
		srvErrCh <- serr
	}()

	_ = cConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, cliErr := helix_crypto.ClientHandshake(wrappedClient, psk, helix_crypto.Options{
		ServerStaticPub:          pub,
		RequireExplicitServerKey: true,
	})
	_ = cConn.Close()
	srvErr := <-srvErrCh

	if cliErr == nil && srvErr == nil {
		t.Fatal("Stage 2 RFC 5705 EKM violation: HLX8 handshake succeeded despite mismatched EKM!")
	}

	// Now prove identical EKM succeeds cleanly!
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	sharedEKM := bytes.Repeat([]byte{0xCC}, 32)
	srvOKCh := make(chan error, 1)
	go func() {
		st, _, _, serr := helix_crypto.ServerHandshakeOrResume(wrapWithEKM(s2, sharedEKM), psk, rc, nil, helix_crypto.Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
		})
		if st != nil {
			_ = st.Close()
		}
		srvOKCh <- serr
	}()
	cst, cliErr2 := helix_crypto.ClientHandshake(wrapWithEKM(c2, sharedEKM), psk, helix_crypto.Options{
		ServerStaticPub:          pub,
		RequireExplicitServerKey: true,
	})
	if cliErr2 != nil {
		t.Fatalf("matching EKM client handshake failed: %v", cliErr2)
	}
	_ = cst.Close()
	if serr2 := <-srvOKCh; serr2 != nil {
		t.Fatalf("matching EKM server handshake failed: %v", serr2)
	}
}

func TestServerDiagEKMAuthAndPDKDisabled(t *testing.T) {
	srvPort := getFreePort(t)
	const psk = "diag-pdk-test-psk-v72"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()

	// 1. EKM+nonce-bound FetchServerDiag MUST succeed
	snap, err := eng.FetchServerDiag(cfg)
	if err != nil {
		t.Fatalf("FetchServerDiag failed: %v", err)
	}
	if snap.Side != "server" || snap.TotalEvents == 0 {
		t.Fatalf("unexpected server diag snapshot: %+v", snap)
	}

	// 2. Legacy static X-Aether-Diag header MUST be rejected on /api/v1/diag (AUD-01),
	//    and /api/v1/pdk MUST NOT serve McEliece keys (AUD-10).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsConn, err := eng.dialRealityConn(ctx, cfg, fmt.Sprintf("127.0.0.1:%d", srvPort), cfg.SNI, false)
	if err != nil {
		t.Fatalf("dialRealityConn: %v", err)
	}
	defer tlsConn.Close()
	cc, err := (&http2.Transport{}).NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	defer cc.Close()

	// 2a. Legacy static X-Aether-Diag must NOT return diag JSON
	reqDiag, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/api/v1/diag", nil)
	reqDiag.Header.Set("X-Aether-Diag", diag.AuthToken(psk))
	respDiag, err := cc.RoundTrip(reqDiag)
	if err != nil {
		t.Fatalf("legacy diag RoundTrip: %v", err)
	}
	bodyDiag, _ := io.ReadAll(respDiag.Body)
	respDiag.Body.Close()
	if strings.Contains(string(bodyDiag), `"total_events"`) {
		t.Fatalf("AUD-01 violation: legacy static X-Aether-Diag still accepted by /api/v1/diag!")
	}

	// 2b. /api/v1/pdk must NOT return McEliece PDK headers/key (AUD-10)
	reqPDK, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/api/v1/pdk", nil)
	reqPDK.Header.Set("X-Aether-Diag", diag.AuthToken(psk))
	respPDK, err := cc.RoundTrip(reqPDK)
	if err != nil {
		t.Fatalf("pdk RoundTrip: %v", err)
	}
	_, _ = io.ReadAll(respPDK.Body)
	respPDK.Body.Close()
	if respPDK.Header.Get("X-Aether-PDK-Algo") != "" || respPDK.Header.Get("X-Aether-PDK-SHA256") != "" {
		t.Fatalf("AUD-10 violation: /api/v1/pdk is still serving McEliece PDK headers!")
	}
}

func TestAnyTLSV2ServerPushedPaddingSchemeEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "anytls-v2-padding-test-psk"
	customScheme := "stop=4\n0=120-260\n1=400-800,c,200-400\n2=100-300\n3=50-150"
	wantParsed, err := anytls_tcp.ParsePaddingScheme(customScheme)
	if err != nil {
		t.Fatalf("ParsePaddingScheme: %v", err)
	}

	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AnyTLSPaddingScheme: customScheme,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierAnyTLS // Explicitly configured AnyTLS v2
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget(AnyTLS v2): %v", err)
	}
	payload := []byte("ANYTLS-V2-SERVER-PUSHED-PADDING-TEST")
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if !bytes.Equal(payload, got) {
		t.Fatalf("AnyTLS v2 echo mismatch")
	}

	if gotMD5 := eng.ActiveAnyTLSPaddingMD5(); gotMD5 != wantParsed.MD5Hex() {
		t.Fatalf("AnyTLS v2 PaddingScheme push mismatch: got md5=%q want=%q", gotMD5, wantParsed.MD5Hex())
	}
}

func TestNoSilentDowngradeFromHelixToAnyTLS(t *testing.T) {
	if next, ok := nextFailoverCarrier(CarrierHelix); ok {
		t.Fatalf("AUD-01 violation: CarrierHelix must never failover automatically, got next=%q", next)
	}

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", "no-downgrade-test-psk")
	cfg.TCPPort = 1 // Unreachable port forces Helix warmup failure
	cfg.Carrier = CarrierAuto
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	st := eng.Status()
	if st.ActiveCarrier != CarrierHelix {
		t.Fatalf("AUD-01 violation: expected ActiveCarrier=%q after Helix warmup failure, got %q", CarrierHelix, st.ActiveCarrier)
	}
}

func TestClientEngineStartStopRace(t *testing.T) {
	// Use a live local server so Start()/Stop() exercises real Helix sessions without waiting for TCP SYN retries!
	srvPort := getFreePort(t)
	const psk = "race-test-psk-v72"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	defer eng.Stop()

	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				if (id+j)%2 == 0 {
					_ = eng.Start(cfg)
				} else {
					eng.Stop()
				}
				_ = eng.Status()
				eng.TriggerNetworkHandover()
			}
		}(i)
	}
	wg.Wait()
	eng.Stop()
	if eng.Status().Running {
		t.Fatal("engine should not be running after final Stop()")
	}
}

type noCloseWriteConn struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closed atomic.Bool
}

func newNoCloseWritePair() (*noCloseWriteConn, *noCloseWriteConn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &noCloseWriteConn{r: r1, w: w2}, &noCloseWriteConn{r: r2, w: w1}
}

func (c *noCloseWriteConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *noCloseWriteConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *noCloseWriteConn) Close() error {
	c.closed.Store(true)
	_ = c.r.Close()
	_ = c.w.Close()
	return nil
}

func TestPipeBidirectionalStatsHalfOpenNoLeak(t *testing.T) {
	origGrace := pipeHalfCloseGrace
	pipeHalfCloseGrace = 120 * time.Millisecond
	t.Cleanup(func() { pipeHalfCloseGrace = origGrace })

	// Pair A <-> Pipe <-> Pair B; neither side implements CloseWrite().
	clientEnd, a := newNoCloseWritePair()
	b, remoteEnd := newNoCloseWritePair()
	defer clientEnd.Close()
	defer remoteEnd.Close()

	done := make(chan struct{})
	go func() {
		_, _, _, _, _ = pipeBidirectionalStats(a, b, nil, nil)
		close(done)
	}()

	// Remote writes data then closes cleanly (EOF), while clientEnd holds its write side open.
	go func() {
		_, _ = remoteEnd.Write([]byte("HTTP/1.1 200 OK\r\n\r\nhello"))
		_ = remoteEnd.Close()
	}()
	buf := make([]byte, 64)
	n, _ := clientEnd.Read(buf)
	if !strings.Contains(string(buf[:n]), "hello") {
		t.Fatalf("unexpected read from pipe: %q", string(buf[:n]))
	}

	// pipeBidirectionalStats MUST NOT leak forever even though clientEnd never closed its write half!
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("AUD-20 leak: pipeBidirectionalStats hung on half-open stream without CloseWrite()")
	}
}

func TestStallBreakerEscalatesDesyncAndWorksEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "stall-desync-e2e-psk"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.AltSNIs = []string{"localhost", "alt.example.com"}
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("expected initial desync mode empty, got %q", eng.CurrentDesyncMode())
	}
	// v8.2.5 regression guard: mid-stream megabyte congestion stalls (curtain=false OR high wire-confirmed ACK/RX)
	// MUST NOT escalate desync mode or burn healthy SNIs!
	eng.handleStallEscalation(90, "direct", 945468, 900000, 1200000, false)
	eng.handleStallEscalation(91, "direct", 2394900, 128*1024, 256*1024, true)
	if eng.CurrentDesyncMode() != reality.DesyncNone || eng.Status().StallEscalations != 0 {
		t.Fatalf("mid-stream congestion stall must not escalate desync=%q escalations=%d",
			eng.CurrentDesyncMode(), eng.Status().StallEscalations)
	}
	// Trigger StallBreaker escalation on genuine early curtain (even when local SO_SNDBUF absorbed 410 KB
	// while wire-confirmed ACK/RX remained tiny, as observed on Android LTE IP curtains in v8.2.4)!
	eng.handleStallEscalation(1, "direct", 410000, 4096, 7061, true)
	if eng.CurrentDesyncMode() != reality.DesyncTLSRec {
		t.Fatalf("expected desync=tlsrec after early curtain stall, got %q", eng.CurrentDesyncMode())
	}

	// Force a fresh leg dial under tlsrec desync and verify full end-to-end echo!
	eng.sessMu.Lock()
	if eng.helixSess != nil {
		_ = eng.helixSess.Close()
		eng.helixSess = nil
	}
	eng.sessMu.Unlock()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget after StallBreaker tlsrec escalation failed: %v", err)
	}
	msg := []byte("TLSREC-DESYNC-POST-STALL-ECHO-OK!")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if !bytes.Equal(msg, got) {
		t.Fatal("tlsrec post-stall echo mismatch")
	}

	// Second stall escalates to level 3 and rotates AltSNIs
	eng.handleStallEscalation(2, "direct", 16384, 2048, 3674, true)
	if eng.Status().StallEscalations != 2 {
		t.Fatalf("expected StallEscalations=2, got %d", eng.Status().StallEscalations)
	}
	if sni := eng.currentDialSNI(cfg); sni != "alt.example.com" {
		t.Fatalf("expected rotated SNI alt.example.com, got %q", sni)
	}
	// v8.2.5 IP-curtain / mobile whitelist guard: 3rd rapid curtain (past 3s parallel debounce)
	// must hold current SNI instead of burning the entire pool during an IP-level block!
	eng.DialPolicy().mu.Lock()
	eng.DialPolicy().lastDesyncEscalate = time.Now().Add(-5 * time.Second)
	eng.DialPolicy().lastIPCurtainRotate = time.Now().Add(-5 * time.Second)
	eng.DialPolicy().mu.Unlock()
	eng.handleStallEscalation(3, "direct", 350000, 1530, 3674, true)
	if eng.Status().StallEscalations != 2 {
		t.Fatalf("expected IP-curtain throttle to hold StallEscalations=2, got %d", eng.Status().StallEscalations)
	}
	if sni := eng.currentDialSNI(cfg); sni != "alt.example.com" {
		t.Fatalf("expected IP-curtain throttle to hold SNI alt.example.com, got %q", sni)
	}
}

func TestEndToEndServerAndClientEngineHelixV7(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	for _, profile := range []string{StealthBalanced, StealthDAITAMax} {
		t.Run("profile="+profile, func(t *testing.T) {
			srvPort := getFreePort(t)
			const psk = "core-e2e-test-psk-v72-2026"
			srv, err := StartServer(ServerConfig{
				TCPPort:             srvPort,
				PSK:                 psk,
				SNI:                 "localhost",
				RealityDonor:        "127.0.0.1:1",
				StealthProfile:      profile,
				AllowPrivateForTest: true,
			})
			if err != nil {
				t.Fatalf("StartServer: %v", err)
			}
			defer srv.Close()

			if len(srv.ServerStaticPub()) != 32 {
				t.Fatalf("expected 32-byte ServerStaticPub, got %d", len(srv.ServerStaticPub()))
			}

			eng := NewClientEngine()
			cfg := DefaultConfig("127.0.0.1", psk)
			cfg.TCPPort = srvPort
			cfg.SNI = "localhost"
			cfg.ServerStaticPub = srv.ServerStaticPubB64()
			cfg.ServerCertPin = srv.CertPinB64()
			cfg.StealthProfile = profile
			cfg.Carrier = CarrierHelix
			cfg.SocksAddr = "127.0.0.1:0"
			cfg.HTTPAddr = "127.0.0.1:0"
			if err := eng.Start(cfg); err != nil {
				t.Fatalf("ClientEngine.Start: %v", err)
			}
			defer eng.Stop()

			st, err := eng.DialTarget(echoAddr)
			if err != nil {
				t.Fatalf("DialTarget: %v", err)
			}
			defer st.Close()

			msg := bytes.Repeat([]byte("AETHER-V72-FAST-PATH!"), 4096) // ~84 KB
			errCh := make(chan error, 1)
			go func() {
				_, werr := st.Write(msg)
				errCh <- werr
			}()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if werr := <-errCh; werr != nil {
				t.Fatalf("Write: %v", werr)
			}
			if !bytes.Equal(msg, got) {
				t.Fatal("echo payload mismatch")
			}

			// Verify TriggerNetworkHandover does not deadlock or panic
			eng.TriggerNetworkHandover()
			time.Sleep(80 * time.Millisecond)

			status := eng.Status()
			if !status.Running || status.Version != version.Version || status.StealthProfile != profile {
				t.Fatalf("unexpected status: %+v", status)
			}
		})
	}
}

func startLocalRSADonor(t *testing.T) (string, func()) {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatalf("CreateCertificate(RSA): %v", err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: rk}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen rsa donor: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				tc := tls.Server(raw, tlsCfg)
				_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
				_ = tc.Handshake()
				buf := make([]byte, 256)
				_, _ = tc.Read(buf)
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	// Use "localhost:<port>" so StartServer runs live initial donor probe (non-127.0.0.1 prefix!).
	return net.JoinHostPort("localhost", port), func() { _ = ln.Close() }
}

// Regression test for Bonus Server Panic: IdentityKeyPath=="" previously passed typed-nil
// (*rsa.PrivateKey)(nil) as crypto.Signer to reality.ListenerOptions, panicking on RSA donors!
func TestServerStartTypedNilRSADonorNoPanic(t *testing.T) {
	donorAddr, stopDonor := startLocalRSADonor(t)
	defer stopDonor()

	srvPort := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 "rsa-typed-nil-panic-regression-psk",
		SNI:                 "localhost",
		RealityDonor:        donorAddr,
		IdentityKeyPath:     "", // Forces loadOrCreateRSASigningKey("") -> (*rsa.PrivateKey)(nil)
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer with RSA donor and empty IdentityKeyPath failed: %v", err)
	}
	defer srv.Close()

	if srv.CertPinHex() == "" {
		t.Fatal("expected non-empty CertPinHex after RSA donor startup")
	}
}

// Regression test for MEM-P1-3 (Server.Close immediately tears down half-open proxy goroutines,
// zero 15s wedge) and MEM-P1-1 (abrupt H2 close releases serverConn/http.Server heap immediately,
// zero 30s IdleTimeout LIFO-defer pinning).
func TestServerCloseImmediateProxyTeardownAndZeroH2PinnedHeap(t *testing.T) {
	// Part A: MEM-P1-3 — half-open upstream target MUST tear down immediately on Server.Close().
	halfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var upstreamClosed atomic.Int32
	var halfMu sync.Mutex
	var halfConns []net.Conn
	defer func() {
		_ = halfLn.Close()
		halfMu.Lock()
		for _, c := range halfConns {
			_ = c.Close()
		}
		halfMu.Unlock()
	}()
	go func() {
		for {
			c, aerr := halfLn.Accept()
			if aerr != nil {
				return
			}
			halfMu.Lock()
			halfConns = append(halfConns, c)
			halfMu.Unlock()
			go func(nc net.Conn) {
				defer func() {
					upstreamClosed.Add(1)
					_ = nc.Close()
				}()
				buf := make([]byte, 32)
				if _, rerr := io.ReadFull(nc, buf); rerr != nil {
					return
				}
				_, _ = nc.Write(buf)
				// Drain until peer closes our socket (simulates silent half-open server).
				_, _ = io.Copy(io.Discard, nc)
			}(c)
		}
	}()

	srvPort := getFreePort(t)
	const psk = "shutdown-teardown-regression-psk"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		_ = srv.Close()
		t.Fatalf("Start: %v", err)
	}

	const nStreams = 8
	var clientStreams []io.ReadWriteCloser
	for i := 0; i < nStreams; i++ {
		st, derr := eng.DialTarget(halfLn.Addr().String())
		if derr != nil {
			_ = srv.Close()
			eng.Stop()
			t.Fatalf("DialTarget(%d): %v", i, derr)
		}
		msg := bytes.Repeat([]byte{byte('a' + i)}, 32)
		if _, werr := st.Write(msg); werr != nil {
			t.Fatalf("write: %v", werr)
		}
		got := make([]byte, 32)
		if _, rerr := io.ReadFull(st, got); rerr != nil {
			t.Fatalf("read: %v", rerr)
		}
		clientStreams = append(clientStreams, st)
	}

	// Close Server while all 8 streams are open to silent half-open upstream sockets!
	tClose := time.Now()
	_ = srv.Close()
	for _, st := range clientStreams {
		_ = st.Close()
	}
	eng.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if upstreamClosed.Load() >= nStreams {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := upstreamClosed.Load(); got < nStreams {
		t.Fatalf("MEM-P1-3 regression: only %d/%d upstream half-open sockets closed within %v after Server.Close()",
			got, nStreams, time.Since(tClose))
	}

	// Part B: MEM-P1-1 — abrupt H2 stream close MUST NOT pin http.Server for 30s!
	// Isolate each iteration in its own helper stack frame so -race compiler temporaries
	// do not keep the final iteration's *http.Server pointer alive on the test stack!
	const nH2 = 6
	var finalized atomic.Int32
	runOneH2Churn := func(i int) {
		p := getFreePort(t)
		s, serr := StartServer(ServerConfig{
			TCPPort:             p,
			PSK:                 psk,
			SNI:                 "localhost",
			RealityDonor:        "127.0.0.1:1",
			AllowPrivateForTest: true,
		})
		if serr != nil {
			t.Fatalf("StartServer(%d): %v", i, serr)
		}
		if s.httpSrv.IdleTimeout != 0 {
			_ = s.Close()
			t.Fatalf("MEM-P1-1 regression: expected http.Server.IdleTimeout==0, got %v", s.httpSrv.IdleTimeout)
		}
		runtime.AddCleanup(s.httpSrv, func(int) { finalized.Add(1) }, 1)

		cliCfg := DefaultConfig("127.0.0.1", psk)
		cliCfg.TCPPort = p
		cliCfg.SNI = "localhost"
		cliCfg.ServerStaticPub = s.ServerStaticPubB64()
		cliCfg.ServerCertPin = s.CertPinB64()

		ce := NewClientEngine()
		// Open an active H2 stream (/api/v1/stream) then abruptly close the server while open!
		dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
		tc, derr := ce.dialRealityConn(dctx, cliCfg, fmt.Sprintf("127.0.0.1:%d", p), "localhost", false)
		dcancel()
		if derr != nil {
			_ = s.Close()
			ce.Stop()
			t.Fatalf("dialRealityConn(%d): %v", i, derr)
		}
		cc, cerr := (&http2.Transport{}).NewClientConn(tc)
		if cerr != nil {
			_ = tc.Close()
			_ = s.Close()
			ce.Stop()
			t.Fatalf("NewClientConn(%d): %v", i, cerr)
		}
		pr, pw := io.Pipe()
		req, _ := http.NewRequest(http.MethodPost, "https://localhost/api/v1/stream", pr)
		rtDone := make(chan struct{})
		go func() {
			defer close(rtDone)
			resp, rerr := cc.RoundTrip(req)
			if rerr == nil && resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
		time.Sleep(25 * time.Millisecond)
		_ = s.Close()
		_ = pw.Close()
		_ = cc.Close()
		_ = tc.Close()
		<-rtDone
		ce.Stop()
		if ce.Diag != nil {
			ce.Diag.Close()
		}
	}
	for i := 0; i < nH2; i++ {
		runOneH2Churn(i)
	}

	gcDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(gcDeadline) {
		runtime.GC()
		if finalized.Load() >= nH2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if got := finalized.Load(); got < nH2 {
		t.Fatalf("MEM-P1-1 regression: only %d/%d closed http.Server graphs finalized within 3s (pinned by x/net/http2 IdleTimeout timer!)", got, nH2)
	}
}

// Regression test for CODE-P1-07: invalid ServerStaticPub (spub) or ServerCertPin MUST fail closed
// across buildRealityDialOptions, Start, FetchServerDiag, RunDiagnosticSelfTest, AND wrong valid
// spub MUST NOT downgrade to PSK-derived server key!
func TestInvalidSpubAndCertPinFailClosed(t *testing.T) {
	eng := NewClientEngine()
	defer eng.Stop()

	badSpubCfg := DefaultConfig("127.0.0.1", "fail-closed-psk")
	badSpubCfg.ServerStaticPub = "not-a-valid-32-byte-key!!!"
	badSpubCfg.SocksAddr = "127.0.0.1:0"
	badSpubCfg.HTTPAddr = "127.0.0.1:0"

	if _, err := eng.buildRealityDialOptions(badSpubCfg); err == nil {
		t.Fatal("CODE-P1-07: expected buildRealityDialOptions to reject invalid ServerStaticPub")
	}
	if err := eng.Start(badSpubCfg); err == nil {
		t.Fatal("CODE-P1-07: expected ClientEngine.Start to fail closed on invalid ServerStaticPub")
	}
	if _, err := eng.FetchServerDiag(badSpubCfg); err == nil {
		t.Fatal("CODE-P1-07: expected FetchServerDiag to fail closed on invalid ServerStaticPub")
	}
	stRes := eng.RunDiagnosticSelfTest(badSpubCfg)
	for _, r := range stRes {
		if r.ConnectOK || r.Error == "" {
			t.Fatalf("CODE-P1-07: RunDiagnosticSelfTest(%s) did not fail closed on invalid spub: %+v", r.Carrier, r)
		}
	}

	badPinCfg := DefaultConfig("127.0.0.1", "fail-closed-psk")
	badPinCfg.ServerCertPin = "too-short-pin"
	badPinCfg.SocksAddr = "127.0.0.1:0"
	badPinCfg.HTTPAddr = "127.0.0.1:0"
	if _, err := eng.buildRealityDialOptions(badPinCfg); err == nil {
		t.Fatal("CODE-P1-07: expected buildRealityDialOptions to reject invalid ServerCertPin")
	}
	if err := eng.Start(badPinCfg); err == nil {
		t.Fatal("CODE-P1-07: expected ClientEngine.Start to fail closed on invalid ServerCertPin")
	}

	// Enforce RequireExplicitServerKey: valid 32-byte WRONG spub MUST fail handshake (no PSK downgrade).
	srvPort := getFreePort(t)
	const psk = "spub-no-downgrade-psk"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	wrongSeed := bytes.Repeat([]byte{0xEE}, 32)
	wrongPub, _ := helix_crypto.DeriveServerStaticPubFromSeed(wrongSeed)
	wrongCfg := DefaultConfig("127.0.0.1", psk)
	wrongCfg.TCPPort = srvPort
	wrongCfg.SNI = "localhost"
	wrongCfg.ServerStaticPub = EncodeKey32(wrongPub)
	wrongCfg.ServerCertPin = srv.CertPinB64()
	wrongCfg.Carrier = CarrierHelix
	wrongCfg.SocksAddr = "127.0.0.1:0"
	wrongCfg.HTTPAddr = "127.0.0.1:0"

	eng2 := NewClientEngine()
	defer eng2.Stop()
	if err := eng2.Start(wrongCfg); err != nil {
		t.Fatalf("Start with syntactically valid spub: %v", err)
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	if st, derr := eng2.DialTargetContext(dctx, "127.0.0.1:1"); derr == nil {
		_ = st.Close()
		t.Fatal("CODE-P1-07: expected DialTarget with wrong spub to fail closed (no PSK downgrade)")
	}
}

// Regression test for DPI-P0-7 / DPI-P1-03: CarrierAuto Start() MUST NOT automatically fire a
// parallel Go-H2 Self-Probe connection, while explicit user-triggered RunSelfProbe() still works!
func TestCarrierAutoNoStartupSelfProbe(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "no-auto-selfprobe-psk"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierAuto
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start(CarrierAuto): %v", err)
	}
	time.Sleep(250 * time.Millisecond)

	// 1. Zero automatic Self-Probe on startup!
	if eng.Status().LastProbe != nil {
		t.Fatalf("DPI-P0-7 regression: CarrierAuto Start() automatically ran Self-Probe: %+v", eng.Status().LastProbe)
	}
	snap := srv.Diag.Snapshot()
	if m, ok := snap.Carriers["probe"]; ok && (m.SessionsStarted > 0 || m.StreamsOK > 0) {
		t.Fatalf("DPI-P0-7 regression: server received automatic probe event on CarrierAuto Start(): %+v", m)
	}

	// 2. CarrierAuto Helix data path works directly!
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget(CarrierAuto): %v", err)
	}
	msg := []byte("AUTO-NO-SELFPROBE-OK")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if !bytes.Equal(msg, got) {
		t.Fatal("echo mismatch")
	}

	// 3. Explicit user-triggered RunSelfProbe() still works cleanly!
	rep := eng.RunSelfProbe(cfg)
	if !rep.TCPProbeOK {
		t.Fatalf("explicit RunSelfProbe failed: %+v", rep)
	}
	if eng.Status().LastProbe == nil || !eng.Status().LastProbe.TCPProbeOK {
		t.Fatalf("expected Status().LastProbe to record explicit RunSelfProbe result")
	}

	// 4. MEM-P2-1: Stop() MUST cancel an in-flight RunSelfProbe against a blackhole port immediately!
	bhLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bhLn.Close()
	go func() {
		for {
			c, aerr := bhLn.Accept()
			if aerr != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(io.Discard, nc)
			}(c)
		}
	}()
	bhEng := NewClientEngine()
	bhCfg := DefaultConfig("127.0.0.1", psk)
	bhCfg.TCPPort = bhLn.Addr().(*net.TCPAddr).Port
	bhCfg.SNI = "localhost"
	probeDone := make(chan struct{})
	go func() {
		_ = bhEng.RunSelfProbe(bhCfg)
		close(probeDone)
	}()
	time.Sleep(80 * time.Millisecond)
	bhEng.Stop()
	select {
	case <-probeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("MEM-P2-1 regression: RunSelfProbe did not abort promptly on ClientEngine.Stop()")
	}
}

// Regression test for CODE-P0-06: Cronet external leg MUST NEVER fire against raw-IP Reality servers
// or self-signed cert_pin endpoints, and explicit CarrierCronet rejects raw IPs.
func TestCronetEligibilityAndHappyEyeballsGating(t *testing.T) {
	// Eligibility predicate unit checks.
	rawIP := DefaultConfig("2.26.137.58", "psk")
	if IsCronetEligible(rawIP) {
		t.Fatal("CODE-P0-06: raw IPv4 must NOT be Cronet-eligible")
	}
	rawIPv6 := DefaultConfig("2001:4860:4860::8888", "psk")
	if IsCronetEligible(rawIPv6) {
		t.Fatal("CODE-P0-06: raw IPv6 must NOT be Cronet-eligible")
	}
	localhostCfg := DefaultConfig("localhost", "psk")
	if IsCronetEligible(localhostCfg) {
		t.Fatal("CODE-P0-06: localhost must NOT be Cronet-eligible")
	}
	domainWithRealityPin := DefaultConfig("cdn.example.com", "psk")
	domainWithRealityPin.ServerCertPin = EncodeKey32(bytes.Repeat([]byte{0x42}, 32))
	if IsCronetEligible(domainWithRealityPin) {
		t.Fatal("CODE-P0-06: domain with self-signed Reality cert_pin must NOT be Cronet-eligible in auto mode")
	}
	domainClean := DefaultConfig("cdn.example.com", "psk")
	if !IsCronetEligible(domainClean) {
		t.Fatal("CODE-P0-06: clean WebPKI domain without cert_pin MUST be Cronet-eligible")
	}
	explicitCronet := domainWithRealityPin
	explicitCronet.Carrier = CarrierCronet
	if !IsCronetEligible(explicitCronet) {
		t.Fatal("CODE-P0-06: explicit CarrierCronet with WebPKI domain MUST be Cronet-eligible")
	}

	// Explicit CarrierCronet with raw IP MUST fail closed in Start().
	eng := NewClientEngine()
	defer eng.Stop()
	rawCronet := DefaultConfig("2.26.137.58", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	rawCronet.Carrier = CarrierCronet
	rawCronet.SocksAddr = "127.0.0.1:0"
	rawCronet.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(rawCronet); err == nil {
		t.Fatal("CODE-P0-06: expected CarrierCronet with raw IP to fail closed in Start()")
	}

	// Register mock "cronet" external dialer and verify it NEVER fires for raw-IP Reality servers!
	var cronetCalls atomic.Int32
	eng.SetExternalLegDialer("cronet", func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error) {
		cronetCalls.Add(1)
		return nil, errors.New("mock cronet failure")
	})

	srvPort := getFreePort(t)
	const psk = "cronet-gating-e2e-psk"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierAuto
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := eng.dialSingleHelixCarrier(context.Background(), cfg, "cronet"); err == nil {
		t.Fatal("CODE-P0-06: expected dialSingleHelixCarrier(cronet) to fail closed on raw IP")
	}
	if got := cronetCalls.Load(); got != 0 {
		t.Fatalf("CODE-P0-06: cronet external leg fired %d times against raw-IP Reality server!", got)
	}
}

// Regression test for DPI-P0-NEW-01: Happy Eyeballs stagger >= 1800ms must NOT launch a spurious
// 2nd TCP/TLS carrier when primary Reality+DAITA handshake takes ~450ms (emulated DonorTLSms),
// while immediate failure on leg 1 must still fail over promptly without waiting 1800ms.
func TestHappyEyeballsStaggerAvoidsSpuriousSecondDial(t *testing.T) {
	if happyEyeballsStagger < 1800*time.Millisecond {
		t.Fatalf("DPI-P0-NEW-01: expected happyEyeballsStagger >= 1800ms, got %v", happyEyeballsStagger)
	}

	// Case 1: Primary leg takes 450ms (simulating emulated DonorTLSms + DAITA pacing) -> 0 fallback dials!
	eng := NewClientEngine()
	defer eng.Stop()
	var fallbackCalls atomic.Int32
	eng.SetExternalLegDialer("direct", func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error) {
		select {
		case <-time.After(450 * time.Millisecond):
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	eng.SetExternalLegDialer("h2connect", func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error) {
		fallbackCalls.Add(1)
		return nil, errors.New("unexpected fallback dial")
	})

	cfg := DefaultConfig("127.0.0.1", "stagger-test-psk")
	conn, carrier, err := eng.dialHelixLeg(cfg, "direct")
	if err != nil {
		t.Fatalf("dialHelixLeg(450ms primary): %v", err)
	}
	_ = conn.Close()
	if carrier != "direct" {
		t.Fatalf("expected direct winner, got %q", carrier)
	}
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("DPI-P0-NEW-01 regression: spurious fallback leg fired %d times during 450ms primary handshake", got)
	}

	// Case 2: Primary leg fails immediately -> fallback leg fires immediately (< 300ms, not 1800ms)!
	eng2 := NewClientEngine()
	defer eng2.Stop()
	eng2.SetExternalLegDialer("direct", func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error) {
		return nil, errors.New("tcp connection refused")
	})
	eng2.SetExternalLegDialer("h2connect", func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	t0 := time.Now()
	conn2, carrier2, err2 := eng2.dialHelixLeg(cfg, "direct")
	dur := time.Since(t0)
	if err2 != nil {
		t.Fatalf("dialHelixLeg(immediate failover): %v", err2)
	}
	_ = conn2.Close()
	if carrier2 != "h2connect" {
		t.Fatalf("expected h2connect failover winner, got %q", carrier2)
	}
	if dur > 500*time.Millisecond {
		t.Fatalf("expected immediate failover on leg-1 error, took %v", dur)
	}
}

func TestShortIDURIRoundTripAndValidation(t *testing.T) {
	cfg := DefaultConfig("vpn.example.com", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.ShortID = "a1b2c3d4e5f60718"
	cfg.ServerStaticPub = EncodeKey32(bytes.Repeat([]byte{0x42}, 32))

	uri := cfg.ToURI()
	if !strings.Contains(uri, "shortid=a1b2c3d4e5f60718") {
		t.Fatalf("ToURI missing shortid query param: %s", uri)
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if parsed.ShortID != "a1b2c3d4e5f60718" {
		t.Fatalf("parsed ShortID=%q, want a1b2c3d4e5f60718", parsed.ShortID)
	}

	urlStyle := "aether://deadbeefcafebabe0123456789abcdef0123456789abcdef@1.2.3.4:443?shortid=0102030405060708"
	p2, err := ParseURI(urlStyle)
	if err != nil {
		t.Fatalf("ParseURI url-style: %v", err)
	}
	if p2.ShortID != "0102030405060708" {
		t.Fatalf("url-style ShortID=%q, want 0102030405060708", p2.ShortID)
	}

	sid, err := ParseShortID("0102030405060708")
	if err != nil || sid != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
		t.Fatalf("ParseShortID valid: sid=%x err=%v", sid, err)
	}
	emptySID, err := ParseShortID("")
	if err != nil || emptySID != ([8]byte{}) {
		t.Fatalf("ParseShortID empty: sid=%x err=%v", emptySID, err)
	}
	for _, bad := range []string{"abcd", "010203040506070809", "zzzzzzzzzzzzzzzz"} {
		if _, err := ParseShortID(bad); err == nil {
			t.Fatalf("expected ParseShortID(%q) to fail", bad)
		}
		badCfg := cfg
		badCfg.ShortID = bad
		if err := ValidateConfig(badCfg); err == nil {
			t.Fatalf("expected ValidateConfig to reject bad ShortID %q", bad)
		}
	}

	eng := NewClientEngine()
	defer eng.Stop()
	opts, err := eng.buildRealityDialOptions(cfg)
	if err != nil {
		t.Fatalf("buildRealityDialOptions valid ShortID: %v", err)
	}
	if opts.ShortID != [8]byte{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18} {
		t.Fatalf("Reality DialOptions.ShortID mismatch: %x", opts.ShortID)
	}
}

func TestValidatePSKEntropyAndValidateConfig(t *testing.T) {
	// Production 48-hex-char live PSK (192 bits) MUST pass.
	validPSKs := []string{
		"deadbeefcafebabe0123456789abcdef0123456789abcdef",
		"9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"X7!kP9@mQ2#rT5$vW8&zB3*nC6^fH1",
		"core-e2e-test-psk-v75-high-ent",
	}
	for _, psk := range validPSKs {
		if err := ValidatePSK(psk); err != nil {
			t.Errorf("ValidatePSK(%q) unexpectedly failed: %v", psk, err)
		}
		cfg := DefaultConfig("vpn.example.com", psk)
		if err := ValidateConfig(cfg); err != nil {
			t.Errorf("ValidateConfig(%q) unexpectedly failed: %v", psk, err)
		}
	}

	weakPSKs := []string{
		"",
		"   ",
		"short",
		"123456789012345",                  // 15 bytes < 16
		"0123456789abcdef",                 // 16 hex chars = 64 bits < 128 bits
		"00000000000000000000000000000000", // all-zero hex
		"aaaaaaaaaaaaaaaa",                 // 1 distinct char
		"abababababababababababababababab", // periodic 2-char
		"deadbeefdeadbeefdeadbeefdeadbeef", // periodic 8-char
		"0123456789abcdef0123456789abcdef", // periodic 16-char
		"abcdefghijklmnop",                 // sequential
		"123456789012345678901234567890",   // numeric < 39 digits
	}
	for _, psk := range weakPSKs {
		if err := ValidatePSK(psk); err == nil {
			t.Errorf("ValidatePSK(%q) should have rejected low-entropy/short PSK", psk)
		}
		cfg := DefaultConfig("vpn.example.com", psk)
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("ValidateConfig(%q) should have rejected weak PSK", psk)
		}
	}

	// Non-loopback ClientEngine.Start MUST reject weak PSKs fail-closed.
	eng := NewClientEngine()
	defer eng.Stop()
	weakProd := DefaultConfig("198.51.100.5", "weak-psk")
	weakProd.SocksAddr = "127.0.0.1:0"
	weakProd.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(weakProd); err == nil {
		t.Fatal("expected ClientEngine.Start to reject weak PSK for non-loopback host")
	}
}

func TestSetOuterDialerWiredIntoRealityDialOptions(t *testing.T) {
	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")

	opts0, err := eng.buildRealityDialOptions(cfg)
	if err != nil {
		t.Fatalf("buildRealityDialOptions: %v", err)
	}
	if opts0.DialContext != nil {
		t.Fatal("expected nil DialContext by default")
	}

	var called atomic.Int32
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		called.Add(1)
		return nil, errors.New("outer-dialer-sentinel")
	})

	opts1, err := eng.buildRealityDialOptions(cfg)
	if err != nil {
		t.Fatalf("buildRealityDialOptions with outer dialer: %v", err)
	}
	if opts1.DialContext == nil {
		t.Fatal("expected DialContext to be populated from SetOuterDialer")
	}
	_, derr := opts1.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if derr == nil || !strings.Contains(derr.Error(), "outer-dialer-sentinel") || called.Load() != 1 {
		t.Fatalf("outer dialer not invoked cleanly: called=%d err=%v", called.Load(), derr)
	}

	eng.SetOuterDialer(nil)
	opts2, err := eng.buildRealityDialOptions(cfg)
	if err != nil {
		t.Fatalf("buildRealityDialOptions after clear: %v", err)
	}
	if opts2.DialContext != nil {
		t.Fatal("expected DialContext to be cleared after SetOuterDialer(nil)")
	}
}

func TestSSRFBlocksTestNetAndLocalInterfaceIPs(t *testing.T) {
	for _, s := range []string{
		"192.0.2.1",
		"198.51.100.42",
		"203.0.113.99",
		"192.88.99.1",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"3fff::1",
	} {
		addr := netip.MustParseAddr(s)
		if !IsBlockedUpstreamIP(addr) {
			t.Errorf("expected TEST-NET/reserved IP %s to be blocked by IsBlockedUpstreamIP", s)
		}
	}

	// Verify server's own public interface IP is blocked via localIfIPs cache.
	synthPub := netip.MustParseAddr("198.41.0.4")
	if IsBlockedUpstreamIP(synthPub) {
		t.Skipf("host already uses %s", synthPub)
	}
	localIfIPs.mu.Lock()
	localIfIPs.extraTest = map[netip.Addr]struct{}{synthPub: {}}
	localIfIPs.mu.Unlock()
	t.Cleanup(func() {
		localIfIPs.mu.Lock()
		localIfIPs.extraTest = nil
		localIfIPs.mu.Unlock()
	})
	if !IsBlockedUpstreamIP(synthPub) {
		t.Fatalf("expected server local interface IP %s to be blocked by IsBlockedUpstreamIP", synthPub)
	}
}

func TestServerTCPConnectGlobalConcurrencyCap(t *testing.T) {
	origMax := maxServerTCPConnects
	maxServerTCPConnects = 2
	t.Cleanup(func() { maxServerTCPConnects = origMax })

	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	rec := diag.NewRecorder("tcp-cap", "")
	defer rec.Close()

	openHeld := func() (net.Conn, chan struct{}) {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleServerStreamFullWithOptions(c2, "helix", rec, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
			})
		}()
		if err := WriteConnectHeader(c1, echoAddr); err != nil {
			t.Fatalf("WriteConnectHeader: %v", err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatalf("ReadConnectReply: %v", err)
		}
		return c1, done
	}

	c1, d1 := openHeld()
	c2, d2 := openHeld()

	// 3rd concurrent CmdConnectTCP MUST be rejected with code 1 and tcp_limit_exceeded!
	c3, s3 := net.Pipe()
	d3 := make(chan struct{})
	go func() {
		defer close(d3)
		HandleServerStreamFullWithOptions(s3, "helix", rec, nil, ProxyOptions{
			AllowPrivateForTest: true,
			Context:             context.Background(),
		})
	}()
	if err := WriteConnectHeader(c3, echoAddr); err != nil {
		t.Fatalf("WriteConnectHeader(3): %v", err)
	}
	if err := ReadConnectReply(c3); err == nil {
		t.Fatal("expected 3rd concurrent CmdConnectTCP to be rejected at cap=2")
	}
	_ = c3.Close()
	<-d3

	// Release 1 held stream -> 4th stream succeeds cleanly.
	_ = c1.Close()
	<-d1
	c4, d4 := openHeld()
	_ = c4.Close()
	_ = c2.Close()
	<-d4
	<-d2

	snap := rec.Snapshot()
	found := false
	for _, ev := range snap.RecentErrors {
		if ev.ErrClass == "tcp_limit_exceeded" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected tcp_limit_exceeded diag event, got %+v", snap.RecentErrors)
	}
}
