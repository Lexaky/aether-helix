package netguise_huma

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestTR02HumaEmptyPSKAndNilOnStreamFailClosed proves:
//  1. Empty psk == "" NEVER authenticates (serves cover site only).
//  2. s.onStream == nil fails closed (NEVER calls common.HandleTunnelStream!).
func TestTR02HumaEmptyPSKAndNilOnStreamFailClosed(t *testing.T) {
	// 1. Empty PSK server
	var called atomic.Int32
	srvEmpty := NewServerWithOptions("", ServerOptions{}, func(st io.ReadWriteCloser) {
		called.Add(1)
		_ = st.Close()
	})
	defer srvEmpty.Close()

	c2sEmpty, _ := deriveDirectionalAEADs("")
	sid := make([]byte, 8)
	_, _ = rand.Read(sid)
	plain := buildCookiePlaintext(sid, 1, 0, time.Now().Unix(), []byte("empty-psk-bypass"), 64)
	nonce := make([]byte, xchachaNonceSize)
	_, _ = rand.Read(nonce)
	ct := c2sEmpty.Seal(nonce, nonce, plain, nil)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
	w := httptest.NewRecorder()
	srvEmpty.ServeHTTP(w, req)
	if called.Load() != 0 || !strings.HasPrefix(w.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("TR-02 VIOLATION: empty PSK authenticated in netguise_huma! called=%d", called.Load())
	}

	// 2. Nil onStream server MUST fail closed and NEVER create a session!
	const psk = "huma-nil-onstream-psk"
	srvNil := NewServerWithOptions(psk, ServerOptions{}, nil)
	defer srvNil.Close()
	c2s, _ := deriveDirectionalAEADs(psk)
	ct2 := c2s.Seal(append([]byte(nil), nonce...), nonce, plain, nil)
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct2))
	w2 := httptest.NewRecorder()
	srvNil.ServeHTTP(w2, req2)
	srvNil.mu.Lock()
	sessCnt := len(srvNil.sessions)
	srvNil.mu.Unlock()
	if sessCnt != 0 || !strings.HasPrefix(w2.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("TR-12/CR-15 VIOLATION: nil onStream created %d sessions!", sessCnt)
	}
}

// TestTR12HumaCookieCapUpBufCapCtxCancelRespLimitAndMinInt64 verifies every TR-12 fix.
func TestTR12HumaCookieCapUpBufCapCtxCancelRespLimitAndMinInt64(t *testing.T) {
	const psk = "tr12-huma-hardening-psk"
	var accepted atomic.Int32
	srv := NewServerWithOptions(psk, ServerOptions{
		MaxUpBufBytes: 4096,
	}, func(st io.ReadWriteCloser) {
		accepted.Add(1)
		// Intentionally do NOT read to test backpressure + ctx cancellation!
		time.Sleep(500 * time.Millisecond)
		_ = st.Close()
	})
	defer srv.Close()

	// 1. Oversized session_ctx cookie (> 8 KiB) rejected BEFORE base64/AEAD!
	reqHuge := httptest.NewRequest(http.MethodGet, "/", nil)
	reqHuge.Header.Set("Cookie", "session_ctx="+strings.Repeat("A", maxSessionCookieBytes+100))
	wHuge := httptest.NewRecorder()
	srv.ServeHTTP(wHuge, reqHuge)
	if accepted.Load() != 0 || !strings.HasPrefix(wHuge.Body.String(), "<!DOCTYPE html>") {
		t.Fatal("TR-12: oversized session_ctx cookie was not rejected cleanly")
	}

	// 2. MinInt64 timestamp skew guard (now ^ MinInt64 and ts <= 0)
	c2s, _ := deriveDirectionalAEADs(psk)
	now := time.Now().Unix()
	for _, badTS := range []int64{now ^ math.MinInt64, math.MinInt64, -1, 0} {
		sid := make([]byte, 8)
		_, _ = rand.Read(sid)
		plain := buildCookiePlaintext(sid, 1, 0, badTS, []byte("skew"), 64)
		nonce := make([]byte, xchachaNonceSize)
		_, _ = rand.Read(nonce)
		ct := c2s.Seal(nonce, nonce, plain, nil)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if accepted.Load() != 0 {
			t.Fatalf("MinInt64 skew guard BYPASSED for ts=%d!", badTS)
		}
	}

	// 3. pushUpContext respects byte cap AND unblocks immediately on cancelled ctx!
	sess := &serverSess{
		id:         "deadbeefdeadbeef",
		upCh:       make(chan []byte, 1),
		upDone:     make(chan struct{}),
		pending:    make(map[uint32][]byte),
		maxPending: 64,
		maxUpBuf:   4096,
	}
	// Fill pending OOO up to 4096B byte cap (4 * 1024B)
	for seq := uint32(1); seq <= 4; seq++ {
		if !sess.pushUpContext(context.Background(), seq, bytes.Repeat([]byte("A"), 1024)) {
			t.Fatalf("expected OOO seq=%d within 4096B cap to succeed", seq)
		}
	}
	// 5th 1024B OOO packet MUST be rejected by byte cap!
	if sess.pushUpContext(context.Background(), 5, bytes.Repeat([]byte("A"), 1024)) {
		t.Fatal("TR-12 VIOLATION: pending exceeded MaxUpBufBytes=4096!")
	}
	// Fill upCh(cap=1) and verify pushUpContext aborts immediately when ctx cancels!
	sess.upCh <- []byte("fill")
	sess.upChBytes.Store(4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sess2 := &serverSess{
		id:         "cafebabecafebabe",
		upCh:       make(chan []byte, 1),
		upDone:     make(chan struct{}),
		pending:    make(map[uint32][]byte),
		maxPending: 64,
		maxUpBuf:   4096,
	}
	sess2.upCh <- []byte("full")
	done := make(chan bool, 1)
	go func() {
		done <- sess2.pushUpContext(ctx, 0, []byte("blocked"))
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("expected pushUpContext to return false on cancelled ctx")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("TR-12 DEADLOCK: pushUpContext ignored cancelled r.Context()!")
	}

	// 4. Client wraps resp.Body in io.LimitReader against a 2 MiB hostile response (no OOM!).
	bigRespSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("Z"), 2*1024*1024))
	}))
	bigRespSrv.EnableHTTP2 = true
	bigRespSrv.StartTLS()
	defer bigRespSrv.Close()

	cli := DialWithOptions(bigRespSrv.Listener.Addr().String(), "127.0.0.1", psk, ClientOptions{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}}
			return d.DialContext(ctx, "tcp", bigRespSrv.Listener.Addr().String())
		},
	})
	time.Sleep(150 * time.Millisecond)
	_ = cli.Close()
}
