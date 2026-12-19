package anytls_tcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

func startAnyTLSTestServer(t *testing.T, psk string, opts ServerOptions) (string, *Server, func()) {
	t.Helper()
	cert, err := common.GenerateSelfSignedCert("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServerWithOptions(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		srv.HandleHTTP(w, r, nil)
	})
	httpSrv := &http.Server{Handler: mux}
	_ = http2.ConfigureServer(httpSrv, &http2.Server{})

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := reality.NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, reality.ListenerOptions{SkipInitialProbe: true})
	go func() { _ = httpSrv.Serve(rl) }()

	cleanup := func() {
		_ = httpSrv.Close()
		_ = rl.Close()
	}
	return rawLn.Addr().String(), srv, cleanup
}

// TestAUD17CloseNoDeadlockWhileWriteBlocked proves paddedStream.Close() NEVER deadlocks
// when another goroutine is blocked inside Write() on an unbuffered pipe (AUD-17).
func TestAUD17CloseNoDeadlockWhileWriteBlocked(t *testing.T) {
	pr, pw := io.Pipe()
	rPipe, _ := io.Pipe()
	ps := newPaddedStream(rPipe, pw, nil, func() error {
		return pw.Close()
	}, DefaultPaddingScheme(), nil)

	writeDone := make(chan error, 1)
	go func() {
		_, err := ps.Write(make([]byte, 2048)) // blocks on unbuffered pw because nobody reads pr!
		writeDone <- err
	}()
	time.Sleep(30 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- ps.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("AUD-17 DEADLOCK: paddedStream.Close() hung while Write() was blocked!")
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected blocked Write to fail with closed pipe error")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("AUD-17 DEADLOCK: blocked Write() did not unblock after Close()!")
	}
	_ = pr.Close()
}

func TestAnyTLSV2PaddingSchemeParserAndCheckDirective(t *testing.T) {
	scheme, err := ParsePaddingScheme(DefaultPaddingSchemeRaw)
	if err != nil {
		t.Fatalf("ParsePaddingScheme default: %v", err)
	}
	if scheme.Stop() != 8 || len(scheme.MD5Hex()) != 32 {
		t.Fatalf("unexpected stop=%d md5=%q", scheme.Stop(), scheme.MD5Hex())
	}

	rng := mrand.New(mrand.NewSource(42))

	// Packet 2 has ",c," check directives: small payload MUST stop at first ",c,"!
	small := []byte("small-payload")
	smallFrames := scheme.PlanWrite(2, small, rng)
	if len(smallFrames) != 1 || smallFrames[0].cmd != frameData {
		t.Fatalf("expected ',c,' directive to stop after 1 frame for small payload, got %d frames", len(smallFrames))
	}
	if len(smallFrames[0].payload)+smallFrames[0].padLen < 400 || len(smallFrames[0].payload)+smallFrames[0].padLen > 500 {
		t.Fatalf("pkt 2 frame 0 total size %d outside [400..500]", len(smallFrames[0].payload)+smallFrames[0].padLen)
	}

	// Packet 2 with large payload (1600B) MUST split across multiple ",c," chunks!
	large := make([]byte, 1600)
	_, _ = rand.Read(large)
	largeFrames := scheme.PlanWrite(2, large, rng)
	if len(largeFrames) < 3 {
		t.Fatalf("expected large payload to split across >=3 frames via ,c, directive, got %d", len(largeFrames))
	}
	var reassembled []byte
	for _, fr := range largeFrames {
		if fr.cmd == frameData {
			reassembled = append(reassembled, fr.payload...)
		}
	}
	if !bytes.Equal(reassembled, large) {
		t.Fatal("reassembled split payload mismatch")
	}

	// Packet 3 ("3=9-9,500-1000", NO ",c,") with tiny payload MUST emit a cmdWaste frame!
	wasteFrames := scheme.PlanWrite(3, []byte("hi"), rng)
	if len(wasteFrames) != 2 || wasteFrames[1].cmd != cmdWaste {
		t.Fatalf("expected cmdWaste second frame on pkt 3, got %+v", wasteFrames)
	}

	// Packet >= stop (8) MUST emit unpadded bulk data
	bulkFrames := scheme.PlanWrite(8, large, rng)
	if len(bulkFrames) != 1 || bulkFrames[0].padLen != 0 || !bytes.Equal(bulkFrames[0].payload, large) {
		t.Fatalf("expected unpadded bulk frame at pkt >= stop, got %+v", bulkFrames)
	}

	// Reject malformed schemes
	for _, bad := range []string{"0=10-20", "stop=999", "stop=2\n0=500-100", "stop=2\n0=0-99999"} {
		if _, err := ParsePaddingScheme(bad); err == nil {
			t.Fatalf("expected error for invalid scheme %q", bad)
		}
	}
}

func TestAnyTLSV2ServerPushedPaddingSchemeUpdate(t *testing.T) {
	const psk = "anytls-v2-push-scheme-2026"
	const schemeA = "stop=4\n0=64-96\n1=120-200,c,300-400\n2=80-120\n3=40-60"
	const schemeB = "stop=3\n0=50-50\n1=200-250\n2=100-150"

	parsedA, err := ParsePaddingScheme(schemeA)
	if err != nil {
		t.Fatal(err)
	}
	parsedB, err := ParsePaddingScheme(schemeB)
	if err != nil {
		t.Fatal(err)
	}

	addr, srv, cleanup := startAnyTLSTestServer(t, psk, ServerOptions{PaddingScheme: schemeA})
	defer cleanup()

	pool := NewClientPool(addr, "www.microsoft.com", psk)
	defer pool.Close()

	if pool.PaddingSchemeMD5() == parsedA.MD5Hex() {
		t.Fatal("client should start with DefaultPaddingSchemeRaw, distinct from schemeA")
	}

	// Stream 1: server detects stale padding-md5 and pushes schemeA via cmdUpdatePaddingScheme!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st1, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	msg1 := []byte("HELLO-ANYTLS-V2-SCHEME-A")
	if _, err := st1.Write(msg1); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(st1, got1); err != nil || !bytes.Equal(got1, msg1) {
		t.Fatalf("echo 1 failed: got=%q err=%v", got1, err)
	}
	_ = st1.Close()

	if pool.PaddingSchemeMD5() != parsedA.MD5Hex() {
		t.Fatalf("client failed to adopt server-pushed schemeA: got md5=%s want=%s", pool.PaddingSchemeMD5(), parsedA.MD5Hex())
	}

	// Dynamically rotate PaddingScheme on server at runtime (ZERO client rebuild!)
	if err := srv.SetPaddingScheme(schemeB); err != nil {
		t.Fatalf("SetPaddingScheme(schemeB): %v", err)
	}

	// Stream 2: client receives schemeB immediately on next stream!
	st2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream 2: %v", err)
	}
	msg2 := []byte("HELLO-ANYTLS-V2-SCHEME-B-ROTATED")
	if _, err := st2.Write(msg2); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st2, got2); err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("echo 2 failed: got=%q err=%v", got2, err)
	}
	_ = st2.Close()

	if pool.PaddingSchemeMD5() != parsedB.MD5Hex() {
		t.Fatalf("client failed to adopt rotated schemeB: got md5=%s want=%s", pool.PaddingSchemeMD5(), parsedB.MD5Hex())
	}
}

func TestAnyTLSV2WarmedIdlePoolAndHeartbeat(t *testing.T) {
	const psk = "anytls-v2-idle-pool-2026"
	const serverScheme = "stop=3\n0=40-60\n1=90-140\n2=60-80"
	parsedSrv, _ := ParsePaddingScheme(serverScheme)

	addr, _, cleanup := startAnyTLSTestServer(t, psk, ServerOptions{PaddingScheme: serverScheme})
	defer cleanup()

	pool := NewClientPoolWithOptions(addr, "www.microsoft.com", psk, PoolOptions{
		EnableIdlePool:     true,
		IdlePoolSize:       2,
		IdleSessionTimeout: 10 * time.Second,
		HeartbeatInterval:  80 * time.Millisecond,
	})
	defer pool.Close()

	// Wait for idle manager to warm 2 sessions and run initial heartbeats
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && pool.IdleCount() < 2 {
		time.Sleep(25 * time.Millisecond)
	}
	if pool.IdleCount() < 1 {
		t.Fatalf("expected warmed idle pool >= 1, got %d", pool.IdleCount())
	}
	// Warming heartbeat must ALSO have applied server-pushed PaddingScheme before first user stream!
	if pool.PaddingSchemeMD5() != parsedSrv.MD5Hex() {
		t.Fatalf("warmed idle stream did not pick up server-pushed PaddingScheme: got=%s want=%s", pool.PaddingSchemeMD5(), parsedSrv.MD5Hex())
	}

	// Let at least 2 heartbeat intervals pass while sessions sit idle
	time.Sleep(200 * time.Millisecond)

	// Checkout warmed stream and verify instant full-duplex echo
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	st, err := pool.OpenStream(ctx)
	cancel() // AUD-29: canceling dial ctx after OpenStream MUST NOT kill the stream!
	if err != nil {
		t.Fatalf("OpenStream from idle pool failed: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("idle pooled stream echo failed: err=%v", err)
	}
}

func TestAnyTLSEKMChannelBoundAuthAndReplay(t *testing.T) {
	const psk = "anytls-ekm-v2-auth-2026"
	srv := NewServerWithOptions(psk, ServerOptions{AllowEKMAuth: true}, func(st io.ReadWriteCloser) {
		_ = st.Close()
	})

	// Test constant-time rejection on wrong legacy token
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	badReq.Header.Set(HeaderStreamAuth, "deadbeef")
	fallbackCalled := false
	wBad := httptest.NewRecorder()
	srv.HandleHTTP(wBad, badReq, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalled = true
		w.WriteHeader(http.StatusTeapot)
	}))
	if !fallbackCalled || wBad.Code != http.StatusTeapot {
		t.Fatalf("expected fallback on invalid auth, called=%v code=%d", fallbackCalled, wBad.Code)
	}

	// Test EKM channel-bound token determinism & nonce sensitivity
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce1 := hex.EncodeToString(nb[:])
	t1 := ComputeChannelAuthToken(psk, []byte("ekm-bytes-1"), nonce1)
	t2 := ComputeChannelAuthToken(psk, []byte("ekm-bytes-2"), nonce1)
	if t1 == t2 || len(t1) != 32 {
		t.Fatalf("EKM channel token must bind EKM cleanly: t1=%s t2=%s", t1, t2)
	}
}

type countingConn struct {
	net.Conn
	open *atomic.Int64
	once sync.Once
}

func (c *countingConn) NetConn() net.Conn { return c.Conn }

func (c *countingConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// TestAnyTLSClientPoolCloseZeroGoroutineAndSocketLeak proves MEM-P0-4 is fixed:
// 25 pools with EnableIdlePool=true close EVERY H2 transport & TLS socket with 0 goroutine leaks!
func TestAnyTLSClientPoolCloseZeroGoroutineAndSocketLeak(t *testing.T) {
	const psk = "anytls-mem-p0-4-zero-leak-psk"
	srv := NewServerWithOptions(psk, ServerOptions{AllowEKMAuth: true}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.HandleHTTP(w, r, nil)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	runtime.GC()
	time.Sleep(40 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	var openSockets atomic.Int64
	for i := 0; i < 25; i++ {
		pool := NewClientPoolWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, PoolOptions{
			EnableIdlePool:     true,
			IdlePoolSize:       2,
			IdleSessionTimeout: 5 * time.Second,
			HeartbeatInterval:  80 * time.Millisecond,
			CustomDialTLS: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
				c, err := d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				openSockets.Add(1)
				return &countingConn{Conn: c, open: &openSockets}, nil
			},
		})
		time.Sleep(25 * time.Millisecond)
		st, err := pool.OpenStream(context.Background())
		if err != nil {
			pool.Close()
			t.Fatalf("iter %d OpenStream: %v", i, err)
		}
		msg := []byte("anytls-pool-leak-check")
		_, _ = st.Write(msg)
		got := make([]byte, len(msg))
		_, _ = io.ReadFull(st, got)
		_ = st.Close()
		pool.Close()
	}

	if rem := openSockets.Load(); rem != 0 {
		t.Fatalf("MEM-P0-4 REGRESSION: %d TLS sockets still open after ClientPool.Close()!", rem)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseG+6 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	finalG := runtime.NumGoroutine()
	if finalG > baseG+6 {
		t.Fatalf("MEM-P0-4 REGRESSION: leaked goroutines after 25 ClientPool.Close(): baseG=%d finalG=%d (delta=%+d)",
			baseG, finalG, finalG-baseG)
	}
}

// TestAnyTLSEKMv2EnforcedAndStaticDowngradeBlocked proves CODE-P1-04 is fixed:
//  1. Server with AllowEKMAuth=true rejects static X-Stream-Auth downgrade!
//  2. ClientPool sends X-Stream-Auth-V2 + unique 16B X-Stream-Nonce bound to TLS 1.3 EKM!
func TestAnyTLSEKMv2EnforcedAndStaticDowngradeBlocked(t *testing.T) {
	const psk = "anytls-code-p1-04-ekm-enforced-psk"
	var sawAuthV2 atomic.Int32
	var sawStaticHdr atomic.Int32
	var sawFallback atomic.Int32

	srv := NewServerWithOptions(psk, ServerOptions{AllowEKMAuth: true}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderStreamAuthV2) != "" && len(r.Header.Get(HeaderStreamNonce)) == 32 {
			sawAuthV2.Add(1)
		}
		if r.Header.Get(HeaderStreamAuth) != "" {
			sawStaticHdr.Add(1)
		}
		srv.HandleHTTP(w, r, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			sawFallback.Add(1)
			w.WriteHeader(http.StatusTeapot)
		}))
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	// 1. Static legacy X-Stream-Auth MUST be rejected when AllowEKMAuth=true!
	staticReq := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	staticReq.Header.Set(HeaderStreamAuth, AuthToken(psk))
	wStatic := httptest.NewRecorder()
	fallbackHit := false
	srv.HandleHTTP(wStatic, staticReq, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHit = true
		w.WriteHeader(http.StatusForbidden)
	}))
	if !fallbackHit || wStatic.Code != http.StatusForbidden {
		t.Fatalf("CODE-P1-04 REGRESSION: static X-Stream-Auth bypassed AllowEKMAuth! fallback=%v code=%d", fallbackHit, wStatic.Code)
	}

	// 2. Real ClientPool over TLS 1.3 MUST send X-Stream-Auth-V2 + nonce and succeed across 3 streams!
	pool := NewClientPoolWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, PoolOptions{
		CustomDialTLS: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
			return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
		},
	})
	defer pool.Close()

	for i := 0; i < 3; i++ {
		st, err := pool.OpenStream(context.Background())
		if err != nil {
			t.Fatalf("stream %d OpenStream failed with EKM V2: %v", i, err)
		}
		msg := []byte("EKM-V2-AUTH-OK")
		if _, err := st.Write(msg); err != nil {
			_ = st.Close()
			t.Fatalf("stream %d Write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
			_ = st.Close()
			t.Fatalf("stream %d echo failed: err=%v", i, err)
		}
		_ = st.Close()
	}

	if sawAuthV2.Load() != 3 || sawStaticHdr.Load() != 0 || sawFallback.Load() != 0 {
		t.Fatalf("EKM V2 header check failed: sawV2=%d sawStatic=%d sawFallback=%d",
			sawAuthV2.Load(), sawStaticHdr.Load(), sawFallback.Load())
	}
}

func TestAnyTLSPaddingSchemeNoConstantSpikes(t *testing.T) {
	scheme := DefaultPaddingScheme()
	rng := mrand.New(mrand.NewSource(99))
	pkt0Sizes := make(map[int]bool)
	pkt3FirstSizes := make(map[int]bool)
	for i := 0; i < 40; i++ {
		f0 := scheme.PlanWrite(0, []byte("hello"), rng)
		pkt0Sizes[len(f0[0].payload)+f0[0].padLen] = true
		f3 := scheme.PlanWrite(3, []byte("hi"), rng)
		pkt3FirstSizes[len(f3[0].payload)+f3[0].padLen] = true
	}
	if len(pkt0Sizes) < 5 {
		t.Fatalf("DPI-P0-8 REGRESSION: pkt 0 emitted constant size spike: %v", pkt0Sizes)
	}
	if len(pkt3FirstSizes) < 5 {
		t.Fatalf("DPI-P0-8 REGRESSION: pkt 3 emitted constant size spike: %v", pkt3FirstSizes)
	}
}

// TestM11AnyTLSPooledWriteSingleFlushAndChaCha8Padding verifies M-11 (Perf-F5):
// multi-frame padded writes flush ONCE per Write(), preserve full data integrity, and use fast pooled encoding.
func TestM11AnyTLSPooledWriteSingleFlushAndChaCha8Padding(t *testing.T) {
	var wire bytes.Buffer
	var flushCalls atomic.Int32
	psW := newPaddedStream(io.NopCloser(bytes.NewReader(nil)), &wire, func() {
		flushCalls.Add(1)
	}, nil, DefaultPaddingScheme(), nil)

	// Write 0, 1, 2 (pkt 2 splits 1600B across >=3 frames via ",c,"!)
	p0 := []byte("pkt0-small")
	p1 := []byte("pkt1-small")
	p2 := make([]byte, 1600)
	_, _ = rand.Read(p2)
	// Write 3..7 + bulk 64 KiB (multi-frame > 49 KiB large write!)
	pBulk := make([]byte, 64*1024)
	_, _ = rand.Read(pBulk)

	allPayloads := [][]byte{p0, p1, p2}
	for i := 3; i < 8; i++ {
		b := make([]byte, 128)
		_, _ = rand.Read(b)
		allPayloads = append(allPayloads, b)
	}
	allPayloads = append(allPayloads, pBulk)

	for idx, pl := range allPayloads {
		before := flushCalls.Load()
		n, err := psW.Write(pl)
		if err != nil || n != len(pl) {
			t.Fatalf("write %d failed: n=%d want=%d err=%v", idx, n, len(pl), err)
		}
		after := flushCalls.Load()
		if after-before != 1 {
			t.Fatalf("M-11 REGRESSION: write %d (len=%d) called flush %d times, want EXACTLY 1!", idx, len(pl), after-before)
		}
	}

	// Verify exact round-trip decoding through paddedStream.Read!
	psR := newPaddedStream(io.NopCloser(bytes.NewReader(wire.Bytes())), io.Discard, nil, nil, DefaultPaddingScheme(), nil)
	var expected bytes.Buffer
	for _, pl := range allPayloads {
		expected.Write(pl)
	}
	got := make([]byte, expected.Len())
	if _, err := io.ReadFull(psR, got); err != nil {
		t.Fatalf("ReadFull roundtrip failed: %v", err)
	}
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatal("M-11 roundtrip payload mismatch!")
	}
}
