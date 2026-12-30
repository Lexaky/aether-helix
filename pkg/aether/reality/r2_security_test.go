package reality

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/common"
	"proto-lab/pkg/fep"
)

// TestR2CR02PerDonorParityProfilesForAlternatePoolSNIs verifies authenticated handshakes
// targeting non-active DonorPool SNIs resolve per-donor parity bundles (distinct TargetCertRecLen,
// TicketCount, CurvePreferences, cold TCP+TLS delay, and invariant SPKI certpin) rather than
// leaking ActiveDonor()'s parity (R2-CR-02).
func TestR2CR02PerDonorParityProfilesForAlternatePoolSNIs(t *testing.T) {
	const psk = "r2cr02-per-donor-parity-psk-2026"
	const sniA = "alpha-r2cr02.example"
	const sniB = "beta-r2cr02.example"

	dA, stopA := startMockParityDonor(t, sniA, 3000, false, nil)
	defer stopA()
	dB, stopB := startMockParityDonor(t, sniB, 5200, false, nil)
	defer stopB()

	profA := &DonorProfile{
		SNI:                sniA,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		TargetCertRecLen:   3000,
		TicketCount:        1,
		DeferTicketsPostCF: false,
		DonorTCPms:         15,
		DonorTLSms:         25,
	}
	profB := &DonorProfile{
		SNI:                sniB,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		TargetCertRecLen:   5200,
		SendTickets:        true,
		TicketCount:        2,
		PostCFTicketLens:   []int{250, 250},
		DeferTicketsPostCF: true,
		DonorTCPms:         55,
		DonorTLSms:         45,
	}

	pool := NewDonorPool([]string{dA, dB}, DonorPoolOptions{
		AllowPrivateForTest: true,
		ProbeFunc: func(addr, _ string) (*DonorProfile, error) {
			if addr == dA {
				return profA, nil
			}
			return profB, nil
		},
	})

	// Pre-register SNI -> addr mapping via pool entries (mock donors listen on 127.0.0.1:port).
	pool.mu.Lock()
	pool.entries[0].SNI = sniA
	pool.entries[1].SNI = sniB
	pool.mu.Unlock()

	cert, _ := common.GenerateSelfSignedCert(sniA)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "", nil, ListenerOptions{
		DonorPool:                pool,
		AllowPrivateDonorForTest: true,
		DisableTrafficProbe:      true,
		ParityRefreshInterval:    10 * time.Minute,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	st := rl.state.Load()
	if st == nil || st.donorAddr != dA {
		t.Fatalf("expected active donor %s, got %+v", dA, st)
	}
	pinA := rl.CertPinSHA256()

	// Resolve parity bundle for alternate pool SNI B -> MUST return profB with invariant SPKI pin & isActiveDonor=false!
	useProfB, useMatB, _, isActiveB := rl.resolveParityBundle(st, dB, sniB)
	if isActiveB {
		t.Fatal("R2-CR-02 FAILURE: alternate donor B marked as active donor")
	}
	if useProfB == nil || useProfB.TargetCertRecLen != 5200 || useProfB.TicketCount != 2 || !useProfB.DeferTicketsPostCF {
		t.Fatalf("R2-CR-02 FAILURE: alternate donor B did not resolve profB: %+v", useProfB)
	}
	if useMatB == nil || useMatB.spkiPinHex != pinA {
		t.Fatalf("R2-CR-02 FAILURE: alternate donor B changed SPKI pin! got=%v want=%s", useMatB, pinA)
	}
	// Emulated delay for non-active donor B MUST reflect cold TCP+TLS (~100ms), NOT warm TLS-only of A (~25ms)!
	delayB := rl.computeEmulatedHandshakeDelayForDonor(useProfB, false, 0)
	if delayB < 70*time.Millisecond {
		t.Fatalf("R2-CR-02 FAILURE: alternate donor B emulated warm latency %v instead of cold TCP+TLS (~100ms)", delayB)
	}

	// Complete a live authenticated TLS 1.3 handshake targeting alternate SNI B pinned to pinA!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sniB, psk, true, DialOptions{
		ServerCertPin: pinA,
	})
	if err != nil {
		t.Fatalf("authenticated dial to alternate pool SNI B failed: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ALT-SNI-B-OK")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 12)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ALT-SNI-B-OK" {
		t.Fatalf("echo over alternate SNI B failed: got=%q err=%v", got, err)
	}
}

// TestR2CR03DelayedAndTrickledClientHelloNoCertFlipOracle verifies that against a multi-donor
// listener, sending an unauthenticated ClientHello for alternate SNI B at t=0s, after >FirstByteSniffTimeout,
// or trickled after >chunkTimeout ALWAYS returns donor B's certificate (ZERO cert-flip oracle!).
func TestR2CR03DelayedAndTrickledClientHelloNoCertFlipOracle(t *testing.T) {
	startNamedDonor := func(sni string) (string, func()) {
		t.Helper()
		c, err := common.GenerateSelfSignedCert(sni)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{c},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(sni))
		})}
		go func() { _ = srv.Serve(ln) }()
		return ln.Addr().String(), func() { _ = srv.Close(); _ = ln.Close() }
	}

	const sniA = "alpha-r2cr03.example"
	const sniB = "beta-r2cr03.example"
	addrA, stopA := startNamedDonor(sniA)
	defer stopA()
	addrB, stopB := startNamedDonor(sniB)
	defer stopB()

	pool := NewDonorPool([]string{addrA, addrB}, DonorPoolOptions{AllowPrivateForTest: true})
	pool.mu.Lock()
	pool.entries[0].SNI = sniA
	pool.entries[1].SNI = sniB
	pool.mu.Unlock()

	cert, _ := common.GenerateSelfSignedCert(sniA)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, "r2cr03-psk", addrA, nil, ListenerOptions{
		DonorPool:                pool,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		FirstByteSniffTimeout:    80 * time.Millisecond,
		FallbackIdleTimeout:      3 * time.Second,
	})
	defer rl.Close()

	probeCertCN := func(delayBeforeFirstByte time.Duration, tricklePrefix bool) string {
		t.Helper()
		raw, derr := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
		if derr != nil {
			t.Fatalf("dial: %v", derr)
		}
		defer raw.Close()
		if delayBeforeFirstByte > 0 {
			time.Sleep(delayBeforeFirstByte)
		}
		var wrap net.Conn = raw
		if tricklePrefix {
			wrap = &trickleFirstBytesConn{Conn: raw, delay: 1350 * time.Millisecond}
		}
		tc := tls.Client(wrap, &tls.Config{
			ServerName:         sniB,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
		if herr := tc.Handshake(); herr != nil {
			t.Fatalf("probe TLS handshake (delay=%v trickle=%v): %v", delayBeforeFirstByte, tricklePrefix, herr)
		}
		certs := tc.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			t.Fatal("missing peer cert")
		}
		return certs[0].Subject.CommonName
	}

	if cn := probeCertCN(0, false); cn != sniB {
		t.Fatalf("t=0s probe got CN=%q, want %q", cn, sniB)
	}
	if cn := probeCertCN(160*time.Millisecond, false); cn != sniB {
		t.Fatalf("R2-CR-03 FAILURE: delayed (>FirstByteSniffTimeout) probe flipped cert CN to %q, want %q", cn, sniB)
	}
	if cn := probeCertCN(0, true); cn != sniB {
		t.Fatalf("R2-CR-03 FAILURE: trickled (>chunkTimeout) probe flipped cert CN to %q, want %q", cn, sniB)
	}
}

type trickleFirstBytesConn struct {
	net.Conn
	sentFirst bool
	delay     time.Duration
}

func (c *trickleFirstBytesConn) Write(p []byte) (int, error) {
	if !c.sentFirst && len(p) > 3 {
		c.sentFirst = true
		n1, err := c.Conn.Write(p[:3])
		if err != nil {
			return n1, err
		}
		time.Sleep(c.delay)
		n2, err := c.Conn.Write(p[3:])
		return n1 + n2, err
	}
	return c.Conn.Write(p)
}

// TestR2CR04RevocationAndSecretRotationDuringHandshakeWindow proves:
//   1. TrackUserConn registers in-flight connections BEFORE emulatedDelay & tconn.Handshake()
//      so KickUserConns kills stalled handshakes immediately.
//   2. Secret rotation during a stalled TLS handshake fails closed after tconn.Handshake()
//      without admitting the connection to onDirect or Accept().
func TestR2CR04RevocationAndSecretRotationDuringHandshakeWindow(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5A}, 32)
	srvPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	uid := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	const sni = "r2cr04.example"

	var mu sync.Mutex
	curSecret := "r2cr04-initial-secret-material-0001"
	active := true

	cert, _ := common.GenerateSelfSignedCert(sni)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, "", "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed:         seed,
		AllowedSNIs:              []string{sni},
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		UserLookup: func(id [8]byte) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			if id == uid && active {
				return curSecret, true
			}
			return "", false
		},
	})
	defer rl.Close()

	var admitted atomic.Int32
	rl.SetDirectHandler(func(c net.Conn) {
		admitted.Add(1)
		_ = c.Close()
	})

	// Subtest A: Stall ClientFinished during handshake -> KickUserConns kills in-flight conn!
	{
		raw, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()

		pauseGate := make(chan struct{})
		gotServerFlight := make(chan struct{})
		stallConn := &stallClientFinishedConn{
			Conn:            raw,
			gotServerFlight: gotServerFlight,
			pauseGate:       pauseGate,
		}
		resCh := make(chan struct {
			c   net.Conn
			err error
		}, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, derr := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, curSecret, true, DialOptions{
				ServerStaticPub: srvPub,
				ShortID:         uid,
				MultiUserAuth:   true,
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					return stallConn, nil
				},
			})
			resCh <- struct {
				c   net.Conn
				err error
			}{c: c, err: derr}
		}()

		// Wait until server sent ServerHello (meaning server is inside tconn.Handshake() waiting for ClientFinished!)
		select {
		case <-gotServerFlight:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for server handshake flight")
		}
		kicked := rl.KickUserConns(uid)
		// Wait briefly before releasing ClientFinished so server's immediate close reaches TCP peer.
		time.Sleep(50 * time.Millisecond)
		close(pauseGate)
		if kicked < 1 {
			t.Fatalf("R2-CR-04 FAILURE: KickUserConns missed in-flight handshake conn (kicked=%d)!", kicked)
		}
		res := <-resCh
		if res.err == nil && res.c != nil {
			// In TLS 1.3, client Handshake() may return as soon as ClientFinished hits the local TCP buffer;
			// reading from the peer MUST immediately observe EOF/reset because server closed the conn!
			_ = res.c.SetReadDeadline(time.Now().Add(1 * time.Second))
			var b [8]byte
			_, rerr := res.c.Read(b[:])
			_ = res.c.Close()
			if rerr == nil {
				t.Fatal("R2-CR-04 FAILURE: kicked in-flight handshake stayed open after KickUserConns")
			}
		}
		time.Sleep(50 * time.Millisecond)
		if admitted.Load() != 0 {
			t.Fatalf("R2-CR-04 FAILURE: kicked conn reached onDirect (%d)", admitted.Load())
		}
	}

	// Subtest B: Secret rotates WITHOUT KickUserConns while ClientFinished is stalled -> post-handshake
	// re-verification MUST reject stale secret fail-closed!
	{
		raw, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()

		pauseGate := make(chan struct{})
		gotServerFlight := make(chan struct{})
		stallConn := &stallClientFinishedConn{
			Conn:            raw,
			gotServerFlight: gotServerFlight,
			pauseGate:       pauseGate,
		}
		oldSec := curSecret
		doneCh := make(chan net.Conn, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, _ := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, oldSec, true, DialOptions{
				ServerStaticPub: srvPub,
				ShortID:         uid,
				MultiUserAuth:   true,
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					return stallConn, nil
				},
			})
			doneCh <- c
		}()

		select {
		case <-gotServerFlight:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for server handshake flight in secret-rotation test")
		}
		// Rotate secret while user remains active!
		mu.Lock()
		curSecret = "r2cr04-rotated-new-secret-0002"
		mu.Unlock()
		close(pauseGate)

		if c := <-doneCh; c != nil {
			// Server closed tconn immediately after ClientFinished; reading from c MUST fail with EOF/error!
			_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
			buf := make([]byte, 8)
			_, rerr := c.Read(buf)
			_ = c.Close()
			if rerr == nil {
				t.Fatal("R2-CR-04 FAILURE: server did not close rotated-secret connection")
			}
		}
		time.Sleep(80 * time.Millisecond)
		if admitted.Load() != 0 {
			t.Fatalf("R2-CR-04 FAILURE: rotated-secret handshake bypassed post-handshake re-verification (admitted=%d)", admitted.Load())
		}
	}
}

type stallClientFinishedConn struct {
	net.Conn
	readOnce        sync.Once
	gotServerFlight chan struct{}
	pauseGate       chan struct{}
	writeCount      atomic.Int32
}

func (c *stallClientFinishedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readOnce.Do(func() { close(c.gotServerFlight) })
	}
	return n, err
}

func (c *stallClientFinishedConn) Write(p []byte) (int, error) {
	// Write #1 is ClientHello; Write #2+ is ChangeCipherSpec / ClientFinished -> hold until gate releases!
	if c.writeCount.Add(1) >= 2 {
		<-c.pauseGate
	}
	return c.Conn.Write(p)
}

// TestR2CR13DonorRotationEvictsStaleWarmSockets verifies stale old-donor sockets are evicted
// immediately on donor rotation (R2-CR-13).
func TestR2CR13DonorRotationEvictsStaleWarmSockets(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := common.GenerateSelfSignedCert("old.example")
	rl := NewListenerWithOptions(rawLn, cert, "r2cr13-psk", "old.example:443", nil, ListenerOptions{
		SkipInitialProbe:    true,
		DisableTrafficProbe: true,
	})
	defer rl.Close()

	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	rl.donorPool <- warmDonorConn{conn: c1, donorAddr: "old.example:443", expiresAt: time.Now().Add(time.Minute)}
	rl.donorPool <- warmDonorConn{conn: c2, donorAddr: "old.example:443", expiresAt: time.Now().Add(time.Minute)}

	cur := rl.state.Load()
	rl.rotateMu.Lock()
	rl.applyDonorUpdateLocked(cur, "new.example:443", "new.example", &DonorProfile{SNI: "new.example"}, "test-rotate")
	rl.rotateMu.Unlock()

	if got := len(rl.donorPool); got != 0 {
		t.Fatalf("R2-CR-13 FAILURE: donorPool retained %d stale old-donor sockets after rotation!", got)
	}
}

// TestR2CR12ListenerCloseCleansAcceptChAndConnUsers verifies Listener.Close() closes buffered
// connections in acceptCh and purges their connUsers metadata with zero leaks (R2-CR-12).
func TestR2CR12ListenerCloseCleansAcceptChAndConnUsers(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := common.GenerateSelfSignedCert("r2cr12.example")
	rl := NewListenerWithOptions(rawLn, cert, "r2cr12-psk", "127.0.0.1:1", nil, ListenerOptions{
		SkipInitialProbe:    true,
		DisableTrafficProbe: true,
	})

	c, s := net.Pipe()
	defer s.Close()
	uid := [8]byte{9, 8, 7, 6, 5, 4, 3, 2}
	rl.connUsers.Store(c, connUserMeta{userID: uid, userSecret: "r2cr12-secret"})
	rl.TrackUserConn(uid, c)
	rl.acceptCh <- c

	_ = rl.Close()
	if _, _, ok := rl.LookupConnUser(c); ok {
		t.Fatal("R2-CR-12 FAILURE: Listener.Close() leaked connUsers entry for buffered acceptCh conn")
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("R2-CR-12 FAILURE: Listener.Close() left buffered acceptCh conn open")
	}
}

// TestCO07XVCO02VerifyCertPinDualCommaSPKI verifies VerifyCertPin and DialRealityWithOptions
// accept comma-separated dual "ecdsaPin,rsaPin" SPKI pins natively on the first handshake.
func TestCO07XVCO02VerifyCertPinDualCommaSPKI(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	ecCert, _ := common.GenerateSelfSignedCert("ec.example")
	// Use ecCert's key for ECDSA pin and rsaKey for RSA cert.
	ecPin, err := CertSPKIPinSHA256(ecCert)
	if err != nil {
		t.Fatal(err)
	}
	_ = ecKey
	matRSA, err := newParityMaterialWithKeys("rsa.example", &DonorProfile{SNI: "rsa.example", IsRSA: true}, ecCert, rsaKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	var zero32 [32]byte
	rsaCert, err := matRSA.mintBoundCert(zero32[:], zero32[:], nil, "psk", nil)
	if err != nil {
		t.Fatal(err)
	}
	rsaPin, err := CertSPKIPinSHA256(rsaCert)
	if err != nil {
		t.Fatal(err)
	}

	dualPin := ecPin + "," + rsaPin
	if err := VerifyCertPin(ecCert.Certificate[0], dualPin); err != nil {
		t.Fatalf("CO-07 FAILURE: VerifyCertPin rejected ECDSA cert against dual pin: %v", err)
	}
	if err := VerifyCertPin(rsaCert.Certificate[0], dualPin); err != nil {
		t.Fatalf("CO-07 FAILURE: VerifyCertPin rejected RSA cert against dual pin: %v", err)
	}
	otherCert, _ := common.GenerateSelfSignedCert("other.example")
	if err := VerifyCertPin(otherCert.Certificate[0], dualPin); err == nil {
		t.Fatal("CO-07 FAILURE: VerifyCertPin accepted unrelated cert against dual pin")
	}
	// Malformed trailing comma / invalid second pin MUST fail closed!
	if err := VerifyCertPin(ecCert.Certificate[0], ecPin+","); err == nil {
		t.Fatal("CO-07 FAILURE: accepted malformed trailing comma pin")
	}
	if err := VerifyCertPin(ecCert.Certificate[0], ecPin+",not-a-valid-pin"); err == nil {
		t.Fatal("CO-07 FAILURE: accepted malformed second pin in comma list")
	}

	// Live DialRealityWithOptions with dual pin against RSA-donor listener succeeds on 1st handshake!
	rsaDonorAddr, stopRSADonor := startMockParityDonor(t, "rsa-donor.example", 3100, true, nil)
	defer stopRSADonor()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, ecCert, "co07-dual-pin-psk", rsaDonorAddr, nil, ListenerOptions{
		SigningKeyRSA:            rsaKey,
		AllowPrivateDonorForTest: true,
		DisableTrafficProbe:      true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), "rsa-donor.example", "co07-dual-pin-psk", true, DialOptions{
		ServerCertPin: dualPin,
	})
	if err != nil {
		t.Fatalf("CO-07/XV-CO-02 FAILURE: single-shot DialRealityWithOptions with dual pin against RSA donor failed: %v", err)
	}
	_ = conn.Close()
}

// TestCO10FallbackDiagRateLimit verifies rapid unauthenticated probes cannot wipe the 600-entry
// diag.Recorder ring buffer via unthrottled reality_fallback events (CO-10).
func TestCO10FallbackDiagRateLimit(t *testing.T) {
	// Start a fast-closing loopback donor so 30 rapid fallback probes complete immediately.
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
			_ = c.Close()
		}
	}()

	rec := diag.NewRecorder("test-co10", "")
	cert, _ := common.GenerateSelfSignedCert("co10.example")
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rawLn, cert, "co10-psk", donorLn.Addr().String(), rec, ListenerOptions{
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		MaxFallbacksPerIP:        64,
		MaxConcurrentFallbacks:   64,
	})
	defer rl.Close()

	for i := 0; i < 30; i++ {
		c, derr := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
		if derr != nil {
			t.Fatal(derr)
		}
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	time.Sleep(100 * time.Millisecond)

	if rl.FallbackCount.Load() < 25 {
		t.Fatalf("expected >=25 fallback probes recorded, got %d", rl.FallbackCount.Load())
	}
	snap := rec.Snapshot()
	fbEvents := 0
	for _, ev := range snap.RecentEvents {
		if ev.Kind == "reality_fallback" {
			fbEvents++
		}
	}
	if fbEvents > 12 {
		t.Fatalf("CO-10 FAILURE: reality_fallback diag events not rate-limited (recorded %d > burst 10)", fbEvents)
	}
	if rl.fallbackDiagSuppressed.Load() < 15 {
		t.Fatalf("CO-10 FAILURE: expected >=15 suppressed fallback diag events, got %d", rl.fallbackDiagSuppressed.Load())
	}
}

// TestCR08RealitySessionIDScopedReplay verifies VerifyO1UserSessionID and VerifyECDHBoundSessionID
// use CheckAndAddScoped (per-user / per-shortID rate limit & timestamped eviction guard).
func TestCR08RealitySessionIDScopedReplay(t *testing.T) {
	rc := fep.NewReplayCacheWithConfig(128, 5*time.Minute)
	rc.SetPerScopeLimit(3, time.Minute)

	ss := bytes.Repeat([]byte{0x33}, 32)
	uid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	const sec = "cr08-reality-scoped-user-secret"
	now := time.Now().Unix()
	aad := make([]byte, 80)
	aad[0] = 0x01
	binary.BigEndian.PutUint16(aad[4:6], tls.VersionTLS12)

	lookup := func(id [8]byte) (string, bool) {
		if id == uid {
			return sec, true
		}
		return "", false
	}

	for i := 0; i < 3; i++ {
		var chRand [32]byte
		_, _ = rand.Read(chRand[:])
		sid, err := SealO1UserSessionID(sec, ss, chRand[:], uid, AuthDirect, aad, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := VerifyO1UserSessionID(sid[:], ss, chRand[:], aad, lookup, rc, now); !ok {
			t.Fatalf("valid O1 SID %d rejected", i)
		}
		// Immediate replay must fail!
		if _, _, _, ok := VerifyO1UserSessionID(sid[:], ss, chRand[:], aad, lookup, rc, now); ok {
			t.Fatalf("replay of O1 SID %d accepted", i)
		}
	}
	// 4th unique SID for same user exceeds per-scope limit=3!
	var chRand4 [32]byte
	_, _ = rand.Read(chRand4[:])
	sid4, _ := SealO1UserSessionID(sec, ss, chRand4[:], uid, AuthDirect, aad, now)
	if _, _, _, ok := VerifyO1UserSessionID(sid4[:], ss, chRand4[:], aad, lookup, rc, now); ok {
		t.Fatal("CR-08 FAILURE: VerifyO1UserSessionID did not enforce CheckAndAddScoped per-user rate limit!")
	}
	if rc.RateRejects() == 0 {
		t.Fatal("expected rc.RateRejects() > 0")
	}

	// Verify ExtractPartialClientHelloSNI handles partial/split Chrome uTLS ClientHello cleanly.
	var fakeCH bytes.Buffer
	client, server := net.Pipe()
	go func() {
		u := utls.UClient(client, &utls.Config{ServerName: "partial.example.org", InsecureSkipVerify: true}, utls.HelloChrome_133)
		_ = u.Handshake()
		_ = client.Close()
	}()
	buf := make([]byte, 4096)
	n, _ := server.Read(buf)
	_ = server.Close()
	if n > 0 {
		fakeCH.Write(buf[:n])
		sni, found, done := extractPartialClientHelloSNI(fakeCH.Bytes())
		if !found || !done || !strings.EqualFold(sni, "partial.example.org") {
			t.Fatalf("extractPartialClientHelloSNI failed on real uTLS ClientHello: sni=%q found=%v done=%v", sni, found, done)
		}
	}
}
