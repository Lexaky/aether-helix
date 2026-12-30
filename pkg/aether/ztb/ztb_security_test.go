package ztb

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

func startMockDonor(t *testing.T, sni string) string {
	t.Helper()
	cert, err := common.GenerateSelfSignedCert(sni)
	if err != nil {
		t.Fatalf("donor cert: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// TestZTBRejectsEmptyUpstreamPSKAndUnpinnedByDefault verifies CF-03 and CF-06/XV-NC-03 fail-closed startup checks.
func TestZTBRejectsEmptyUpstreamPSKAndUnpinnedByDefault(t *testing.T) {
	donorAddr := startMockDonor(t, "donor.example")

	// 1. CF-03: Empty UpstreamPSK when UpstreamAddr != "" MUST fail closed (never reuse BridgePSK!).
	if br, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		BridgeSNI:        "donor.example",
		BridgeDonor:      donorAddr,
		BridgePSK:        "bridge-hop1-psk",
		UpstreamAddr:     "127.0.0.1:443",
		UpstreamPSK:      "",
		UpstreamCertPin:  hex.EncodeToString(make([]byte, 32)),
		SkipInitialProbe: true,
	}); err == nil {
		_ = br.Close()
		t.Fatal("CF-03 FAILURE: ztb.Start accepted empty UpstreamPSK when UpstreamAddr was set")
	}

	// 2. CF-06 / XV-NC-03: Unpinned Hop-2 (no UpstreamStaticPub and no UpstreamCertPin) MUST fail closed by default.
	if br, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		BridgeSNI:        "donor.example",
		BridgeDonor:      donorAddr,
		BridgePSK:        "bridge-hop1-psk",
		UpstreamAddr:     "127.0.0.1:443",
		UpstreamPSK:      "distinct-hop2-psk",
		SkipInitialProbe: true,
	}); err == nil {
		_ = br.Close()
		t.Fatal("CF-06 FAILURE: ztb.Start accepted unpinned Hop-2 upstream by default")
	}

	// 3. Explicit AllowUnpinnedUpstream permits legacy testing when requested.
	br, err := Start(Config{
		ListenAddr:            "127.0.0.1:0",
		BridgeSNI:             "donor.example",
		BridgeDonor:           donorAddr,
		BridgePSK:             "bridge-hop1-psk",
		UpstreamAddr:          "127.0.0.1:443",
		UpstreamPSK:           "distinct-hop2-psk",
		AllowUnpinnedUpstream: true,
		SkipInitialProbe:      true,
	})
	if err != nil {
		t.Fatalf("ztb.Start with AllowUnpinnedUpstream: %v", err)
	}
	_ = br.Close()
}

// TestZTBHop2AnyTLSEnforcesPinningAndHop1EnforcesEKM verifies CF-06 and XV-NC-03:
// (a) Hop-2 AnyTLS ClientPool enforces UpstreamCertPin/UpstreamStaticPub (wrong pin fails!),
// (b) Hop-1 AnyTLS server enforces RequireEKMAuth:true (rejects legacy static X-Stream-Auth).
func TestZTBHop2AnyTLSEnforcesPinningAndHop1EnforcesEKM(t *testing.T) {
	const (
		bridgePSK   = "ztb-cf06-hop1-psk"
		upstreamPSK = "ztb-cf06-hop2-psk"
	)
	donorAddr := startMockDonor(t, "donor-cf06.example")

	// Start Exit server accepting HTTP/2 /api/v1/stream.
	var exitStreams atomic.Int32
	exitCert, _ := common.GenerateSelfSignedCert("exit-cf06.example")
	exitAny := anytls_tcp.NewServer(upstreamPSK, func(st io.ReadWriteCloser) {
		exitStreams.Add(1)
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	exitMux := http.NewServeMux()
	exitMux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		exitAny.HandleHTTP(w, r, nil)
	})
	exitHTTP := &http.Server{Handler: exitMux}
	_ = http2.ConfigureServer(exitHTTP, &http2.Server{})
	exitRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("exit listen: %v", err)
	}
	exitRL := reality.NewListenerWithOptions(exitRawLn, exitCert, upstreamPSK, donorAddr, nil, reality.ListenerOptions{
		SkipInitialProbe: true,
	})
	defer exitRL.Close()
	go func() { _ = exitHTTP.Serve(exitRL) }()
	defer exitHTTP.Close()

	// Configure Bridge with a deliberately WRONG UpstreamCertPin -> Hop-2 AnyTLS MUST reject Exit!
	wrongPin := hex.EncodeToString(bytes.Repeat([]byte{0xAA}, 32))
	br, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		BridgeSNI:        "donor-cf06.example",
		BridgeDonor:      donorAddr,
		BridgePSK:        bridgePSK,
		UpstreamAddr:     exitRawLn.Addr().String(),
		UpstreamSNI:      "exit-cf06.example",
		UpstreamPSK:      upstreamPSK,
		UpstreamCertPin:  wrongPin,
		MaxJitterMs:      -1,
		SkipInitialProbe: true,
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer br.Close()

	// (a) Valid EKM client hits Bridge /api/v1/stream; Bridge tries Hop-2 with wrongPin -> MUST fail to reach Exit!
	pool := anytls_tcp.NewClientPoolWithOptions(br.Addr().String(), "donor-cf06.example", bridgePSK, anytls_tcp.PoolOptions{
		RealityOpts: reality.DialOptions{ServerCertPin: br.CertPinHex()},
	})
	defer pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	st, err := pool.OpenStream(ctx)
	cancel()
	if err == nil {
		// Stream may open on Hop-1 then immediately close when Hop-2 dial fails pin check.
		_, _ = st.Write([]byte("ping"))
		buf := make([]byte, 16)
		_, rerr := st.Read(buf)
		_ = st.Close()
		if rerr == nil {
			t.Fatal("CF-06 FAILURE: Hop-2 AnyTLS succeeded despite wrong UpstreamCertPin!")
		}
	}
	if exitStreams.Load() != 0 {
		t.Fatalf("CF-06 FAILURE: Exit received %d AnyTLS streams despite wrong UpstreamCertPin", exitStreams.Load())
	}

	// (b) XV-NC-03: Raw HTTP/2 request carrying ONLY legacy static X-Stream-Auth (no EKM V2 header) MUST be rejected!
	h2Conn, err := reality.DialRealityWithOptions(context.Background(), br.Addr().String(), "donor-cf06.example", bridgePSK, false, reality.DialOptions{
		ServerCertPin: br.CertPinHex(),
	})
	if err != nil {
		t.Fatalf("dial hop1 reality: %v", err)
	}
	defer h2Conn.Close()
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return h2Conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodPost, "https://donor-cf06.example/api/v1/stream", bytes.NewReader([]byte("test")))
	req.Header.Set(anytls_tcp.HeaderStreamAuth, anytls_tcp.AuthToken(bridgePSK))
	beforeTotal := br.TotalStreams.Load()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("legacy static auth request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if br.TotalStreams.Load() != beforeTotal {
		t.Fatalf("XV-NC-03 FAILURE: Hop-1 AnyTLS accepted static X-Stream-Auth without EKM (totalStreams=%d -> %d, body=%q)",
			beforeTotal, br.TotalStreams.Load(), string(body))
	}
}

// TestZTBDirectCloseKickUserMaxStreamsAndIdleTimeout verifies CF-10 and XV-NC-03:
// MaxActiveStreams semaphore, per-user KickUser on direct conns, IdleTimeout teardown,
// and Bridge.Close() closing all active tracked direct connections immediately.
func TestZTBDirectCloseKickUserMaxStreamsAndIdleTimeout(t *testing.T) {
	const upstreamPSK = "ztb-cf10-hop2-psk"
	donorAddr := startMockDonor(t, "donor-cf10.example")

	exitSeed, _ := helix_crypto.GenerateServerStaticSeed()
	exitPub, _ := helix_crypto.DeriveServerStaticPubFromSeed(exitSeed)
	exitCert, _ := common.GenerateSelfSignedCert("exit-cf10.example")
	exitRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("exit listen: %v", err)
	}
	exitRL := reality.NewListenerWithOptions(exitRawLn, exitCert, upstreamPSK, donorAddr, nil, reality.ListenerOptions{
		ServerStaticSeed: exitSeed,
		SkipInitialProbe: true,
	})
	defer exitRL.Close()
	exitRL.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	go func() {
		for {
			c, aerr := exitRL.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	bridgeSeed, _ := helix_crypto.GenerateServerStaticSeed()
	uidA := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	uidB := [8]byte{9, 10, 11, 12, 13, 14, 15, 16}
	secA := "user-a-bridge-secret-0123456789"
	secB := "user-b-bridge-secret-0123456789"

	var usersMu sync.RWMutex
	userMap := map[[8]byte]string{uidA: secA, uidB: secB}
	lookup := func(uid [8]byte) (string, bool) {
		usersMu.RLock()
		sec, ok := userMap[uid]
		usersMu.RUnlock()
		return sec, ok
	}

	br, err := Start(Config{
		ListenAddr:        "127.0.0.1:0",
		BridgeSNI:         "donor-cf10.example",
		BridgeDonor:       donorAddr,
		BridgePSK:         "unused-bridge-fallback-psk",
		BridgeStaticSeed:  bridgeSeed,
		BridgeUserLookup:  lookup,
		UpstreamAddr:      exitRawLn.Addr().String(),
		UpstreamSNI:       "exit-cf10.example",
		UpstreamPSK:       upstreamPSK,
		UpstreamStaticPub: exitPub,
		UpstreamCertPin:   exitRL.CertPinSHA256(),
		MaxJitterMs:       -1,
		MaxActiveStreams:  2,
		IdleTimeout:       400 * time.Millisecond,
		SkipInitialProbe:  true,
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer br.Close()

	dialDirect := func(uid [8]byte, sec string) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, derr := reality.DialRealityWithOptions(ctx, br.Addr().String(), "donor-cf10.example", sec, true, reality.DialOptions{
			ServerStaticPub: br.BridgeStaticPub(),
			ServerCertPin:   br.CertPinHex(),
			ShortID:         uid,
			MultiUserAuth:   true,
			DisableOuterPQ:  true,
		})
		if derr != nil {
			t.Fatalf("dial direct %x: %v", uid[:4], derr)
		}
		return c
	}

	echoCheck := func(c net.Conn, msg string) error {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		defer func() { _ = c.SetDeadline(time.Time{}) }()
		if _, werr := c.Write([]byte(msg)); werr != nil {
			return werr
		}
		got := make([]byte, len(msg))
		if _, rerr := io.ReadFull(c, got); rerr != nil {
			return rerr
		}
		if string(got) != msg {
			t.Fatalf("echo mismatch: got %q want %q", got, msg)
		}
		return nil
	}

	// 1. Fill MaxActiveStreams = 2 (1 for uidA, 1 for uidB).
	cA := dialDirect(uidA, secA)
	defer cA.Close()
	if err := echoCheck(cA, "hello-A"); err != nil {
		t.Fatalf("echo cA: %v", err)
	}
	cB := dialDirect(uidB, secB)
	defer cB.Close()
	if err := echoCheck(cB, "hello-B"); err != nil {
		t.Fatalf("echo cB: %v", err)
	}

	// 2. 3rd concurrent direct stream MUST be rejected by MaxActiveStreams semaphore!
	cExcess := dialDirect(uidA, secA)
	defer cExcess.Close()
	_ = cExcess.SetReadDeadline(time.Now().Add(1 * time.Second))
	var b1 [1]byte
	if _, rerr := cExcess.Read(b1[:]); rerr == nil {
		t.Fatal("CF-10 FAILURE: 3rd stream was not rejected by MaxActiveStreams=2")
	}
	if br.RejectedStreams.Load() < 1 {
		t.Fatalf("expected RejectedStreams >= 1, got %d", br.RejectedStreams.Load())
	}

	// 3. KickUser(uidA) MUST terminate cA immediately while keeping cB alive!
	kicked := br.KickUser(uidA)
	if kicked < 1 {
		t.Fatalf("XV-NC-03 FAILURE: KickUser(uidA) returned %d, want >= 1", kicked)
	}
	_ = cA.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, rerr := cA.Read(b1[:]); rerr == nil {
		t.Fatal("XV-NC-03 FAILURE: cA stayed open after KickUser(uidA)")
	}
	if err := echoCheck(cB, "still-alive-B"); err != nil {
		t.Fatalf("cB should remain alive after KickUser(uidA): %v", err)
	}

	// 4. IdleTimeout (400ms) MUST close idle cB automatically.
	_ = cB.SetReadDeadline(time.Now().Add(2 * time.Second))
	t0 := time.Now()
	if _, rerr := cB.Read(b1[:]); rerr == nil {
		t.Fatal("CF-10 FAILURE: idle stream cB was not closed by IdleTimeout")
	}
	if elapsed := time.Since(t0); elapsed > 1800*time.Millisecond {
		t.Fatalf("CF-10: idle close took too long (%v)", elapsed)
	}

	// 5. Bridge.Close() MUST immediately close all active tracked direct connections!
	var tmp [8]byte
	_, _ = rand.Read(tmp[:])
	cClose := dialDirect(uidB, secB)
	defer cClose.Close()
	if err := echoCheck(cClose, "before-close"); err != nil {
		t.Fatalf("echo cClose: %v", err)
	}
	if err := br.Close(); err != nil {
		t.Fatalf("Bridge.Close: %v", err)
	}
	_ = cClose.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, rerr := cClose.Read(b1[:]); rerr == nil {
		t.Fatal("CF-10 FAILURE: active direct connection survived Bridge.Close()")
	}
}
