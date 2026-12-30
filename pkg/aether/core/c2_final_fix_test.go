package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
)

func dialHTTP11RealityForTest(t *testing.T, addr, sni, psk string, serverStaticPub []byte) *utls.UConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	spec, _, err := reality.ChooseClientHelloSpecForMode(reality.OSProfileAuto, true)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("ChooseClientHelloSpecForMode: %v", err)
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	}, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uc.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if len(uc.HandshakeState.Hello.SessionId) != 32 || len(uc.HandshakeState.Hello.Raw) < 71 {
		uc.HandshakeState.Hello.SessionId = make([]byte, 32)
		if err := uc.MarshalClientHello(); err != nil {
			_ = raw.Close()
			t.Fatalf("MarshalClientHello: %v", err)
		}
	}
	srvPub, err := ecdh.X25519().NewPublicKey(serverStaticPub)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("NewPublicKey: %v", err)
	}
	cliPriv := uc.HandshakeState.State13.KeyShareKeys.Ecdhe
	if cliPriv == nil {
		_ = raw.Close()
		t.Fatal("missing client X25519 ephemeral key")
	}
	ss, err := cliPriv.ECDH(srvPub)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("X25519 ECDH: %v", err)
	}
	// Strip TLS handshake header (4B) + zero the 32B legacy_session_id for Reality AAD.
	rawCH := append([]byte(nil), uc.HandshakeState.Hello.Raw...)
	if len(rawCH) >= 71 && rawCH[38] == 32 {
		clear(rawCH[39:71])
	}
	sid, err := reality.SealECDHBoundSessionID(psk, ss, uc.HandshakeState.Hello.Random, [8]byte{}, reality.AuthHTTP, rawCH, time.Now().Unix())
	if err != nil {
		_ = raw.Close()
		t.Fatalf("SealECDHBoundSessionID: %v", err)
	}
	uc.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
	if err := uc.MarshalClientHello(); err != nil {
		_ = raw.Close()
		t.Fatalf("MarshalClientHello(sid): %v", err)
	}
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := uc.Handshake(); err != nil {
		_ = uc.Close()
		t.Fatalf("Reality HTTP/1.1 handshake: %v", err)
	}
	_ = uc.SetDeadline(time.Time{})
	return uc
}

func startLocalRSADonorForTest(t *testing.T, sni string) string {
	t.Helper()
	rsaCert, err := reality.GenerateParityCert(sni, &reality.DonorProfile{
		SNI:              sni,
		TargetCertRecLen: 3400,
		IsRSA:            true,
	})
	if err != nil {
		t.Fatalf("GenerateParityCert(RSA): %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("rsa donor listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tlsCfg := &tls.Config{
		Certificates:           []tls.Certificate{rsaCert},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				sc := tls.Server(raw, tlsCfg)
				_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
				_ = sc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestCO04HTTP1IdleKeepAliveDeadlineAndMEMP11Preserved verifies CO-04 & MEM-P1-1:
//   - httpSrv.IdleTimeout stays 0 (preserving MEM-P1-1 so x/net/http2 never pins closed H2 serverConns).
//   - HTTP/1.1 keep-alive connections remain usable across active requests (< idle timeout),
//     but are forcibly closed once idle past HTTP1IdleTimeout, freeing connStateBoundedListener slots.
//   - HTTP/2 connections are NOT killed by the HTTP/1.1 idle keep-alive deadline.
func TestCO04HTTP1IdleKeepAliveDeadlineAndMEMP11Preserved(t *testing.T) {
	const psk = "co04-http1-idle-keepalive-test-psk-0123456789"
	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
		HTTP1IdleTimeout:    220 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if srv.httpSrv.IdleTimeout != 0 {
		t.Fatalf("MEM-P1-1 VIOLATION: expected httpSrv.IdleTimeout==0, got %v", srv.httpSrv.IdleTimeout)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	uc := dialHTTP11RealityForTest(t, addr, "localhost", psk, srv.ServerStaticPub())
	defer uc.Close()
	if proto := uc.ConnectionState().NegotiatedProtocol; proto != "http/1.1" {
		t.Fatalf("expected negotiated ALPN http/1.1, got %q", proto)
	}

	br := bufio.NewReader(uc)
	sendGET := func() error {
		_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
		defer func() { _ = uc.SetDeadline(time.Time{}) }()
		if _, err := io.WriteString(uc, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected status %d", resp.StatusCode)
		}
		return nil
	}

	// 1. First request transitions conn to StateIdle.
	if err := sendGET(); err != nil {
		t.Fatalf("first HTTP/1.1 GET failed: %v", err)
	}
	// 2. Second request within HTTP1IdleTimeout proves StateActive clears the idle timer & deadline.
	time.Sleep(70 * time.Millisecond)
	if err := sendGET(); err != nil {
		t.Fatalf("keep-alive second HTTP/1.1 GET failed: %v", err)
	}

	// 3. Remaining silent past HTTP1IdleTimeout (220ms) MUST cause server to close the idle HTTP/1.1 socket.
	_ = uc.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
	t0 := time.Now()
	var b1 [1]byte
	if _, rerr := br.Read(b1[:]); rerr == nil {
		t.Fatal("CO-04 FAILURE: idle HTTP/1.1 keep-alive connection was not closed after HTTP1IdleTimeout")
	}
	if elapsed := time.Since(t0); elapsed < 120*time.Millisecond {
		t.Fatalf("CO-04: idle HTTP/1.1 connection closed unexpectedly early (%v)", elapsed)
	}

	// 4. Verify an HTTP/2 connection is NOT prematurely closed by HTTP1IdleTimeout.
	h2Conn, err := reality.DialRealityWithOptions(context.Background(), addr, "localhost", psk, false, reality.DialOptions{
		ServerStaticPub: srv.ServerStaticPub(),
		ServerCertPin:   srv.CertPinB64(),
		DisableOuterPQ:  true,
	})
	if err != nil {
		t.Fatalf("dial H2 Reality: %v", err)
	}
	defer h2Conn.Close()
	cc, err := (&http2.Transport{}).NewClientConn(h2Conn)
	if err != nil {
		t.Fatalf("http2.NewClientConn: %v", err)
	}
	defer cc.Close()
	time.Sleep(350 * time.Millisecond) // Longer than HTTP1IdleTimeout=220ms
	req, _ := http.NewRequest(http.MethodGet, "https://localhost/", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("H2 connection unexpectedly failed after HTTP1IdleTimeout: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

// TestCO07XVCO02DualPinSingleHandshake verifies CO-07 & XV-CO-02:
//   - buildRealityDialOptions passes the full comma-separated dual SPKI pin list directly into
//     reality.DialOptions.ServerCertPin (instead of slicing to pins[0]).
//   - Both direct and h2connect verify an RSA donor whose pin is SECOND in "ecdsaPin,rsaPin"
//     in a SINGLE TLS handshake (zero wasted rejected handshake retry!).
func TestCO07XVCO02DualPinSingleHandshake(t *testing.T) {
	idKey := filepath.Join(t.TempDir(), "identity.key")
	rsaDonor := startLocalRSADonorForTest(t, "rsa-single-hs.example")
	const psk = "co07-single-hs-dual-pin-psk-0123456789"

	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		IdentityKeyPath:     idKey,
		SNI:                 "rsa-single-hs.example",
		AllowedSNIs:         []string{"rsa-single-hs.example"},
		RealityDonor:        rsaDonor,
		DonorCandidates:     []string{rsaDonor},
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(RSA donor): %v", err)
	}
	defer srv.Close()

	dualPin := srv.CertPinDualB64()
	pins := strings.Split(dualPin, ",")
	if len(pins) != 2 {
		t.Fatalf("expected dual ECDSA,RSA SPKI pin, got %q", dualPin)
	}
	// Wait for RSA parity cert so the live server serves pins[1] (RSA SPKI)!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.CertPinB64() == pins[1] {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := srv.CertPinB64(); got != pins[1] {
		t.Fatalf("server did not switch to RSA SPKI pin: got %q want %q", got, pins[1])
	}

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = port
	cfg.SNI = "rsa-single-hs.example"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = dualPin
	cfg.OuterPQ = false

	// 1. Unit invariant: buildRealityDialOptions MUST preserve both comma-separated pins.
	rOpts, err := eng.buildRealityDialOptions(cfg)
	if err != nil {
		t.Fatalf("buildRealityDialOptions: %v", err)
	}
	if rOpts.ServerCertPin != dualPin {
		t.Fatalf("CO-07 FAILURE: buildRealityDialOptions sliced dual pin: got %q want %q", rOpts.ServerCertPin, dualPin)
	}

	// 2. Count exact raw TCP dials to prove SINGLE handshake for both direct and h2connect!
	var dialCount atomic.Int32
	eng.SetOuterDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCount.Add(1)
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
	})

	for _, carrier := range []string{"direct", "h2connect"} {
		dialCount.Store(0)
		dctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		conn, derr := eng.dialSingleHelixCarrier(dctx, cfg, carrier)
		cancel()
		if derr != nil {
			t.Fatalf("CO-07 FAILURE (%s on RSA donor with dual pin): %v", carrier, derr)
		}
		_ = conn.Close()
		if got := dialCount.Load(); got != 1 {
			t.Fatalf("CO-07 FAILURE (%s): expected exactly 1 handshake dial with dual pin, got %d", carrier, got)
		}
	}
}

// TestR2CR10NonOwnedUserStoreOnRevokeUnsubscribedOnServerClose verifies R2-CR-10:
//   - Stopping a Server backed by a non-owned ServerConfig.UserStore invokes the OnRevoke
//     unsubscribe handle, removing the Server's callback closure and stopping any auto-started
//     reaper goroutine while keeping the external UserStore open and usable.
func TestR2CR10NonOwnedUserStoreOnRevokeUnsubscribedOnServerClose(t *testing.T) {
	extStore, err := users.NewMemoryStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	defer extStore.Close()

	alice, err := extStore.AddUser("alice-r2cr10", 0, 0)
	if err != nil {
		t.Fatalf("AddUser: %v", err)
	}

	var finalized atomic.Int32
	startAndClose := func() {
		port := getFreePort(t)
		srv, serr := StartServer(ServerConfig{
			PublicIP:            "127.0.0.1",
			TCPPort:             port,
			UDPSidecarPort:      -1,
			UserStore:           extStore,
			DisableLegacyPSK:    true,
			SNI:                 "localhost",
			RealityDonor:        "127.0.0.1:1",
			AllowPrivateForTest: true,
		})
		if serr != nil {
			t.Fatalf("StartServer: %v", serr)
		}
		if srv.revokeUnsub == nil {
			_ = srv.Close()
			t.Fatal("R2-CR-10 FAILURE: Server.revokeUnsub was not captured from userStore.OnRevoke")
		}
		runtime.AddCleanup(srv, func(int) { finalized.Add(1) }, 1)
		if cerr := srv.Close(); cerr != nil {
			t.Fatalf("Server.Close: %v", cerr)
		}
		// Idempotent second Close must also succeed cleanly.
		_ = srv.Close()
	}

	const nServers = 3
	for i := 0; i < nServers; i++ {
		// Isolate each Server in its own short-lived goroutine so -race stack slots do not pin
		// the final iteration's *Server pointer after Server.Close() returns.
		done := make(chan struct{})
		go func() {
			defer close(done)
			startAndClose()
		}()
		<-done
	}

	// External store MUST remain usable and revoking alice MUST NOT panic or fire dead server hooks!
	if _, err := extStore.SetEnabled(alice.ID, false); err != nil {
		t.Fatalf("external UserStore should remain open and operational after Server.Close(): %v", err)
	}
	// Verify GC can collect the closed Server structs (proving OnRevoke closures were NOT leaked on extStore!).
	gcDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(gcDeadline) {
		runtime.GC()
		if finalized.Load() >= nServers {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if got := finalized.Load(); got < nServers {
		t.Fatalf("R2-CR-10 FAILURE: only %d/%d closed Servers GC-finalized (OnRevoke closure leaked on non-owned UserStore!)", got, nServers)
	}
}

// TestSeam2ManifestEndpointDirectHopPinPropagation verifies Seam #2 cleanup:
// ApplySignedManifest reads ManifestEndpoint.ServerStaticPub and ManifestEndpoint.ServerCertPin
// directly (no reflection shim) and propagates Hop-1 pins onto TierBridge and TierDirect endpoints.
func TestSeam2ManifestEndpointDirectHopPinPropagation(t *testing.T) {
	_, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exitPub := bytes.Repeat([]byte{0x21}, 32)
	bridgeSpub := EncodeKey32(bytes.Repeat([]byte{0x31}, 32))
	bridgePinA := EncodeKey32(bytes.Repeat([]byte{0x41}, 32))
	bridgePinB := EncodeKey32(bytes.Repeat([]byte{0x42}, 32))
	bridgeDualPin := bridgePinA + "," + bridgePinB
	directSpub := EncodeKey32(bytes.Repeat([]byte{0x51}, 32))
	directPin := EncodeKey32(bytes.Repeat([]byte{0x61}, 32))

	baseCfg := DefaultConfig("203.0.113.10", "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2")
	baseCfg.ServerStaticPub = EncodeKey32(exitPub)
	baseCfg.ServerCertPin = EncodeKey32(bytes.Repeat([]byte{0x11}, 32))
	baseCfg.ExitPSK = "Z8xQ2mK9vP4nL7wR3jT5cF1hB6yD0gN9"
	fm := NewFailoverManager(baseCfg)

	m := helix_crypto.ServerManifest{
		Epoch:           1,
		IssuedAt:        time.Now().Unix(),
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		ServerStaticPub: exitPub,
		Endpoints: []helix_crypto.ManifestEndpoint{
			{
				Name:            "ru-bridge-1",
				Tier:            string(TierBridge),
				Host:            "198.51.100.20",
				TCPPort:         443,
				SNI:             "vk.com",
				ServerStaticPub: "  " + bridgeSpub + "  ",
				ServerCertPin:   "  " + bridgeDualPin + "  ",
				ExitStaticPub:   EncodeKey32(exitPub),
			},
			{
				Name:            "eu-backup-1",
				Tier:            string(TierDirect),
				Host:            "203.0.113.20",
				TCPPort:         443,
				SNI:             "github.com",
				ServerStaticPub: directSpub,
				ServerCertPin:   directPin,
			},
		},
	}
	stmt, err := helix_crypto.SignServerManifest(privEd, m)
	if err != nil {
		t.Fatalf("SignServerManifest: %v", err)
	}
	applied, _, err := fm.ApplySignedManifest(stmt, exitPub)
	if err != nil || !applied {
		t.Fatalf("ApplySignedManifest: applied=%v err=%v", applied, err)
	}

	var gotBridge, gotDirect *EndpointConfig
	fm.mu.Lock()
	for _, n := range fm.nodes {
		switch n.ep.Name {
		case "ru-bridge-1":
			epCopy := n.ep
			gotBridge = &epCopy
		case "eu-backup-1":
			epCopy := n.ep
			gotDirect = &epCopy
		}
	}
	fm.mu.Unlock()

	if gotBridge == nil {
		t.Fatal("Seam #2: TierBridge endpoint was not materialized from signed manifest")
	}
	if gotBridge.ServerStaticPub != bridgeSpub || gotBridge.ServerCertPin != bridgeDualPin || gotBridge.ExitStaticPub != EncodeKey32(exitPub) {
		t.Fatalf("Seam #2: TierBridge Hop-1 pins mismatch: spub=%q certpin=%q exit=%q",
			gotBridge.ServerStaticPub, gotBridge.ServerCertPin, gotBridge.ExitStaticPub)
	}
	if gotDirect == nil {
		t.Fatal("Seam #2: TierDirect endpoint was not materialized from signed manifest")
	}
	if gotDirect.ServerStaticPub != directSpub || gotDirect.ServerCertPin != directPin {
		t.Fatalf("Seam #2: TierDirect pins mismatch: spub=%q certpin=%q",
			gotDirect.ServerStaticPub, gotDirect.ServerCertPin)
	}
}
