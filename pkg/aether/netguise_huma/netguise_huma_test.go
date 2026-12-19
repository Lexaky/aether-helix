package netguise_huma

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

func TestHumaFullDuplexXChaCha20AndRealisticCoverAssets(t *testing.T) {
	const psk = "huma-v3-xchacha20-test-2026"
	cert, err := common.GenerateSelfSignedCert("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	humaSrv := NewServer(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer humaSrv.Close()

	httpSrv := &http.Server{Handler: humaSrv}
	_ = http2.ConfigureServer(httpSrv, &http2.Server{})
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := reality.NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, reality.ListenerOptions{SkipInitialProbe: true})
	defer rl.Close()
	go func() { _ = httpSrv.Serve(rl) }()
	defer httpSrv.Close()

	// 1. Verify ALL 5 CoverAssets serve authentic MIME types & realistic valid payloads (AUD-19)!
	for _, a := range CoverAssets {
		w := httptest.NewRecorder()
		humaSrv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, a.Path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("cover %s status=%d", a.Path, w.Code)
		}
		if w.Header().Get("Content-Type") != a.ContentType {
			t.Fatalf("cover %s Content-Type=%q, want %q", a.Path, w.Header().Get("Content-Type"), a.ContentType)
		}
		if w.Body.Len() != a.Size {
			t.Fatalf("cover %s size=%d, want exact %d", a.Path, w.Body.Len(), a.Size)
		}
		switch a.Path {
		case "/":
			if !strings.HasPrefix(w.Body.String(), "<!DOCTYPE html>") {
				t.Fatalf("cover / is not valid HTML")
			}
		case "/api/v1/feed.json":
			var parsed map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
				t.Fatalf("cover /api/v1/feed.json is not valid JSON: %v", err)
			}
		case "/media/hero.webp":
			b := w.Body.Bytes()
			if string(b[:4]) != "RIFF" || string(b[8:12]) != "WEBP" {
				t.Fatalf("cover /media/hero.webp missing RIFF/WEBP header")
			}
		}
	}

	// 2. Full-duplex ClientStream echo over Reality + XChaCha20-Poly1305 directional keys
	cli := Dial(rawLn.Addr().String(), "www.microsoft.com", psk)
	defer cli.Close()

	payload := make([]byte, 4096)
	_, _ = rand.Read(payload)
	if _, err := cli.Write(payload); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	got := make([]byte, len(payload))
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(cli, got)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("cli.ReadFull: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Huma full-duplex echo timed out")
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("Huma echo payload mismatch")
	}
}

// TestAUD04HumaReplayCacheStrictlyAfterAEADOpen mathematically proves ReplayCache.CheckAndAdd
// is NEVER touched before XChaCha20-Poly1305 decryption succeeds!
func TestAUD04HumaReplayCacheStrictlyAfterAEADOpen(t *testing.T) {
	const psk = "aud04-replay-after-aead-psk"
	var received []byte
	var recvMu sync.Mutex
	doneCh := make(chan struct{}, 1)

	srv := NewServer(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		buf := make([]byte, 128)
		n, _ := st.Read(buf)
		if n > 0 {
			recvMu.Lock()
			received = append([]byte(nil), buf[:n]...)
			recvMu.Unlock()
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}
	})
	defer srv.Close()

	// Build a valid authenticated Huma cookie with a known 24-byte XChaCha20 nonce and fresh timestamp.
	c2s, _ := deriveDirectionalAEADs(psk)
	nonce := make([]byte, xchachaNonceSize)
	_, _ = rand.Read(nonce)

	sidRaw := make([]byte, 8)
	_, _ = rand.Read(sidRaw)
	msg := []byte("AUTH-PROOF")
	plain := buildCookiePlaintext(sidRaw, 1, 0, time.Now().Unix(), msg, 64)

	validCT := c2s.Seal(append([]byte(nil), nonce...), nonce, plain, nil)

	// 1. Send a TAMPERED ciphertext reusing the EXACT SAME nonce!
	// If ReplayCache were checked before aead.Open (the AUD-04 bug!), this tampered request
	// would poison the ReplayCache and break the genuine request below!
	tampered := append([]byte(nil), validCT...)
	tampered[len(tampered)-1] ^= 0xFF
	wBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(tampered))
	srv.ServeHTTP(wBad, reqBad)
	if !strings.HasPrefix(wBad.Body.String(), "<!DOCTYPE html>") {
		t.Fatal("expected cover HTML for tampered ciphertext")
	}

	// 2. Send 300 random unauthenticated flood cookies (must all fail AEAD cleanly without touching ReplayCache!)
	for i := 0; i < 300; i++ {
		garbage := make([]byte, xchachaNonceSize+xchachaOverhead+32)
		_, _ = rand.Read(garbage)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(garbage))
		srv.ServeHTTP(w, req)
	}

	// 3. Now send the genuine ciphertext with that SAME nonce -> MUST SUCCEED because tampered request never poisoned ReplayCache!
	wGood := httptest.NewRecorder()
	reqGood := httptest.NewRequest(http.MethodGet, "/", nil)
	reqGood.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(validCT))
	srv.ServeHTTP(wGood, reqGood)
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("AUD-04 FAILURE: tampered request poisoned ReplayCache before aead.Open!")
	}
	recvMu.Lock()
	got := string(received)
	recvMu.Unlock()
	if got != "AUTH-PROOF" {
		t.Fatalf("expected AUTH-PROOF, got %q", got)
	}

	// 4. Replaying the exact same validCT a second time MUST be rejected by ReplayCache (serves plaintext cover HTML)!
	wReplay := httptest.NewRecorder()
	reqReplay := httptest.NewRequest(http.MethodGet, "/", nil)
	reqReplay.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(validCT))
	srv.ServeHTTP(wReplay, reqReplay)
	if !strings.HasPrefix(wReplay.Body.String(), "<!DOCTYPE html>") {
		t.Fatal("REPLAY LEAK: replayed valid Huma cookie was NOT served cover HTML!")
	}
}

// TestAUD19HumaRaceLastAtBoundedQueuesAndCleanClose tests concurrent pushUp + gcLoop + getOrCreate
// under -race, strict MaxSessions & MaxPendingPackets caps, and clean Close()!
func TestAUD19HumaRaceLastAtBoundedQueuesAndCleanClose(t *testing.T) {
	const psk = "aud19-race-and-bounds-psk"
	srv := NewServerWithOptions(psk, ServerOptions{
		MaxSessions:        3,
		MaxPendingPackets:  4,
		MaxDownBufBytes:    1024,
		SessionIdleTimeout: 120 * time.Millisecond,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer srv.Close()

	// Create up to MaxSessions=3; 4th session MUST be rejected (returns nil)!
	s1 := srv.getOrCreate("0101010101010101")
	s2 := srv.getOrCreate("0202020202020202")
	s3 := srv.getOrCreate("0303030303030303")
	s4 := srv.getOrCreate("0404040404040404")
	if s1 == nil || s2 == nil || s3 == nil {
		t.Fatal("expected first 3 sessions to succeed")
	}
	if s4 != nil {
		t.Fatal("AUD-19 FAILURE: MaxSessions=3 cap was exceeded!")
	}

	// Hammer pushUp concurrently with gcLoop + getOrCreate (would trigger data race on old lastAt!)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				_ = srv.getOrCreate("0101010101010101")
				// Out-of-order far-future seq must be bounded by MaxPendingPackets=4
				s1.pushUp(uint32(1000+i), []byte("bounded-ooo"))
				s1.pushUp(uint32(i), []byte("seq-data"))
				time.Sleep(time.Millisecond)
			}
		}(g)
	}
	wg.Wait()

	s1.inMu.Lock()
	pendingCount := len(s1.pending)
	s1.inMu.Unlock()
	if pendingCount > 4 {
		t.Fatalf("AUD-19 FAILURE: pending map exceeded MaxPendingPackets=4 (got %d)", pendingCount)
	}

	// Verify ClientStream.Write returns io.ErrClosedPipe after Close()!
	cs := DialWithOptions("127.0.0.1:1", "www.microsoft.com", psk, ClientOptions{MaxUpQueueBytes: 256})
	_ = cs.Close()
	if _, err := cs.Write([]byte("after-close")); err != io.ErrClosedPipe {
		t.Fatalf("expected io.ErrClosedPipe after Close(), got %v", err)
	}

	// Verify Server.Close() cleanly stops gcLoop and clears sessions.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close(): %v", err)
	}
	srv.mu.Lock()
	remaining := len(srv.sessions)
	srv.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining sessions after Server.Close(), got %d", remaining)
	}
}

type byteCountConn struct {
	net.Conn
	rxBytes *atomic.Int64
	txBytes *atomic.Int64
}

func (c *byteCountConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func (c *byteCountConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.txBytes.Add(int64(n))
	}
	return n, err
}

// TestHumaIdle5sNoStormAndLowBandwidth proves DPI-P0-6 is fixed:
// 5 seconds of idle opens < 5 TLS conns (1 persistent H2 conn!), uses < 50 KB total wire bytes
// (vs 469 KB/s storm before!), AND wakes up immediately (<250ms) when client calls Write()!
func TestHumaIdle5sNoStormAndLowBandwidth(t *testing.T) {
	const psk = "huma-idle-5s-no-storm-psk"
	humaSrv := NewServer(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer humaSrv.Close()

	ts := httptest.NewUnstartedServer(humaSrv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	var dialCount atomic.Int64
	var rxBytes atomic.Int64
	var txBytes atomic.Int64

	cli := DialWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, ClientOptions{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			dialCount.Add(1)
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
			c, err := d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &byteCountConn{Conn: c, rxBytes: &rxBytes, txBytes: &txBytes}, nil
		},
	})
	defer cli.Close()

	// Stay completely idle for 5 seconds!
	time.Sleep(5 * time.Second)

	conns := dialCount.Load()
	totalBytes := rxBytes.Load() + txBytes.Load()
	t.Logf("Huma 5s idle: conns=%d tx=%dB rx=%dB total=%dB", conns, txBytes.Load(), rxBytes.Load(), totalBytes)
	if conns >= 5 || conns == 0 {
		t.Fatalf("DPI-P0-6 REGRESSION: 5s idle opened %d TLS conns (want 1..4)", conns)
	}
	if totalBytes >= 50*1024 {
		t.Fatalf("DPI-P0-6 REGRESSION: 5s idle transferred %dB >= 50KB!", totalBytes)
	}

	// Verify instant event-driven wakeup from long idle backoff when Write() is called!
	wakeMsg := []byte("EVENT-DRIVEN-WAKEUP-OK")
	tWake := time.Now()
	if _, err := cli.Write(wakeMsg); err != nil {
		t.Fatalf("cli.Write after 5s idle: %v", err)
	}
	got := make([]byte, len(wakeMsg))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(cli, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil || !bytes.Equal(got, wakeMsg) {
			t.Fatalf("post-idle echo failed: got=%q err=%v", got, err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Write() did not wake browseLoop immediately from idle backoff!")
	}
	t.Logf("PASS post-idle event-driven wakeup echo in %v", time.Since(tWake))
}

// TestHumaExpiredCookieRejectedPost10m proves CODE-P1-05a is fixed:
// Valid AEAD Cookies older than ±120s (including post-10m replay window) are strictly rejected!
func TestHumaExpiredCookieRejectedPost10m(t *testing.T) {
	const psk = "huma-expired-cookie-replay-psk"
	var accepted atomic.Int32
	srv := NewServer(psk, func(st io.ReadWriteCloser) {
		accepted.Add(1)
		_ = st.Close()
	})
	defer srv.Close()

	c2s, _ := deriveDirectionalAEADs(psk)
	for _, skew := range []int64{-601, -180, +180, +601} {
		sidRaw := make([]byte, 8)
		_, _ = rand.Read(sidRaw)
		plain := buildCookiePlaintext(sidRaw, 1, 0, time.Now().Unix()+skew, []byte("STALE-REPLAY"), 64)
		nonce := make([]byte, xchachaNonceSize)
		_, _ = rand.Read(nonce)
		ct := c2s.Seal(nonce, nonce, plain, nil)

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
		srv.ServeHTTP(w, req)
		if !strings.HasPrefix(w.Body.String(), "<!DOCTYPE html>") {
			t.Fatalf("CODE-P1-05a REGRESSION: skew=%ds cookie was NOT served cover HTML!", skew)
		}
	}
	if accepted.Load() != 0 {
		t.Fatalf("CODE-P1-05a REGRESSION: %d expired cookies created server sessions!", accepted.Load())
	}
}

// TestHumaDownBufBoundedNoOOM proves CODE-P1-05b is fixed:
// Client enforces strict MaxDownBufBytes cap when reader is slow, then delivers 100% of bytes cleanly.
func TestHumaDownBufBoundedNoOOM(t *testing.T) {
	const psk = "huma-downbuf-bound-psk"
	const totalDown = 192 * 1024
	const capBytes = 32 * 1024

	srvData := make([]byte, totalDown)
	_, _ = rand.Read(srvData)

	humaSrv := NewServer(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		// Wait for 1 byte trigger from client, then blast 192 KiB downstream
		var b [1]byte
		if _, err := io.ReadFull(st, b[:]); err != nil {
			return
		}
		_, _ = st.Write(srvData)
	})
	defer humaSrv.Close()

	ts := httptest.NewUnstartedServer(humaSrv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	cli := DialWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, ClientOptions{
		MaxDownBufBytes: capBytes,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
			return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
		},
	})
	defer cli.Close()

	if _, err := cli.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	// Do NOT read yet for 250ms -> verify downBuf is bounded and never grows to 192 KiB!
	time.Sleep(250 * time.Millisecond)
	cli.downMu.Lock()
	buffered := len(cli.downBuf)
	cli.downMu.Unlock()
	// At most capBytes + 1 single cover response (<= 57 KiB) while paused!
	if buffered > capBytes+60*1024 {
		t.Fatalf("CODE-P1-05b REGRESSION: client downBuf grew unbounded to %dB (cap=%dB)!", buffered, capBytes)
	}

	// Now drain all 192 KiB and verify byte-for-byte integrity!
	got := make([]byte, totalDown)
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(cli, got)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil || !bytes.Equal(got, srvData) {
			t.Fatalf("bounded downBuf full read mismatch: err=%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("bounded downBuf read timed out")
	}
}

// TestHumaWriteUnblocksWhenBrowseLoopExits proves CODE-P1-05c is fixed:
// Blocked Write() waiting for upQueue space unblocks with io.ErrClosedPipe when browseLoop exits!
func TestHumaWriteUnblocksWhenBrowseLoopExits(t *testing.T) {
	const psk = "huma-write-unblock-psk"
	cli := DialWithOptions("127.0.0.1:1", "127.0.0.1", psk, ClientOptions{
		MaxUpQueueBytes: 64,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return nil, io.ErrUnexpectedEOF
		},
	})
	defer cli.Close()

	// Write > MaxUpQueueBytes so Write() blocks in upCond.Wait() until browseLoop fails 3 attempts and exits!
	writeDone := make(chan error, 1)
	go func() {
		_, err := cli.Write(make([]byte, 1024))
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		if err != io.ErrClosedPipe {
			t.Fatalf("expected io.ErrClosedPipe when browseLoop exits, got %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("CODE-P1-05c REGRESSION: Write() hung forever after browseLoop exited!")
	}
}
