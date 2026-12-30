package h2connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/fep"
)

// TestTR08PreHeadersDataFrameDoesNotDeadlock proves that a malicious HTTP/2 server sending
// a DATA frame on Stream 1 BEFORE HEADERS is rejected immediately without wedging openChromeH2Stream,
// and that ctx cancellation unblocks header waiting promptly!
func TestTR08PreHeadersDataFrameDoesNotDeadlock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Malicious peer accepts TCP, reads client H2 preface + SETTINGS + WINDOW_UPDATE + HEADERS,
	// then immediately sends DATA before HEADERS!
	go func() {
		srvConn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer srvConn.Close()
		br := bufio.NewReader(srvConn)
		preface := make([]byte, len(http2.ClientPreface))
		if _, rerr := io.ReadFull(br, preface); rerr != nil {
			return
		}
		fr := http2.NewFramer(srvConn, br)
		for i := 0; i < 3; i++ {
			if _, rerr := fr.ReadFrame(); rerr != nil {
				return
			}
		}
		_ = fr.WriteSettings()
		_ = fr.WriteData(chromeStreamID, false, bytes.Repeat([]byte("X"), 1024))
		time.Sleep(100 * time.Millisecond)
	}()

	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hdrs := buildClientRequestHeaders("tr08-psk", DefaultDialOptions())
	done := make(chan error, 1)
	go func() {
		st, oerr := openChromeH2Stream(ctx, cliConn, "localhost", EndpointPath, hdrs, DefaultDialOptions())
		if st != nil {
			_ = st.Close()
		}
		done <- oerr
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "before headers") {
			t.Fatalf("TR-08: expected 'before headers' protocol error, got %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("TR-08 DEADLOCK: openChromeH2Stream hung on pre-HEADERS DATA frame!")
	}

	// Subtest 2: Server stalls after reading preface/HEADERS without ever sending HEADERS -> ctx cancel unblocks immediately!
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		c, aerr := ln2.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	}()
	cliConn2, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn2.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	st2, err2 := openChromeH2Stream(ctx2, cliConn2, "localhost", EndpointPath, hdrs, DefaultDialOptions())
	if st2 != nil {
		_ = st2.Close()
	}
	if err2 == nil {
		t.Fatal("TR-08: expected error when dial ctx cancels while waiting on headersCh")
	}
}

// TestTR13CoverUpstreamStripsDisguisedAuthAndNoXFF proves ReverseProxy.Rewrite strips
// Authorization, X-Request-Id, Cookie, X-Aether-*, request body, and does NOT emit X-Forwarded-For!
func TestTR13CoverUpstreamStripsDisguisedAuthAndNoXFF(t *testing.T) {
	var (
		mu       sync.Mutex
		gotHdrs  http.Header
		gotBody  []byte
		gotMeth  string
		received bool
	)
	coverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotHdrs = r.Header.Clone()
		gotBody = b
		gotMeth = r.Method
		received = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "cover-ok")
	}))
	defer coverSrv.Close()

	h := NewServerHandlerWithOptions("real-secret-psk", ServerOptions{
		CoverUpstream:       coverSrv.URL,
		AcceptLegacyHeaders: true,
	}, func(st io.ReadWriteCloser) {
		_ = st.Close()
	})

	// Send failed-auth disguised POST request with sensitive headers and body!
	req := httptest.NewRequest(http.MethodPost, EndpointPath, strings.NewReader("secret-tunnel-payload"))
	req.RemoteAddr = "203.0.113.55:54321"
	req.Header.Set("Authorization", "Bearer deadbeef-leaked-mac")
	req.Header.Set("X-Request-Id", "11111111-2222-3333-4444-555555555555")
	req.Header.Set("Cookie", "__Host-sid=1750000000.abcdef12; theme=light")
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set(HeaderAuthToken, "legacy-secret")

	w := httptest.NewRecorder()
	h(w, req)

	mu.Lock()
	defer mu.Unlock()
	if !received {
		t.Fatal("CoverUpstream was never invoked on failed auth")
	}
	for _, forbidden := range []string{"Authorization", "X-Request-Id", "Cookie", "X-Forwarded-For", "Forwarded", "X-Real-Ip", HeaderAuthToken} {
		if v := gotHdrs.Get(forbidden); v != "" {
			t.Fatalf("TR-13 LEAK: CoverUpstream received forbidden header %s=%q", forbidden, v)
		}
	}
	if len(gotBody) != 0 || gotMeth != http.MethodGet {
		t.Fatalf("TR-13 LEAK: CoverUpstream received method=%s bodyLen=%d (want GET, 0B)", gotMeth, len(gotBody))
	}
}

// TestH2ConnectMinInt64TimestampSkewGuard proves ts = now ^ MinInt64 and ts <= 0 are rejected!
func TestH2ConnectMinInt64TimestampSkewGuard(t *testing.T) {
	const psk = "minint64-h2connect-test-psk"
	now := time.Now().Unix()
	nonce := "0123456789abcdef0123456789abcdef"

	for _, badTS := range []int64{now ^ math.MinInt64, math.MinInt64, -1, 0} {
		tok := ComputeAuthTokenWithNonce(psk, badTS, nonce)
		req := httptest.NewRequest(http.MethodPost, EndpointPath, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-Request-Id", formatNonceUUID(nonce))
		req.Header.Set("Cookie", "__Host-sid="+strconv.FormatInt(badTS, 10)+".abcd1234")
		if VerifyRequest(req, psk) {
			t.Fatalf("MinInt64 skew guard BYPASSED for ts=%d!", badTS)
		}
	}
}

func FuzzH2ConnectAuth(f *testing.F) {
	const psk = "fuzz-h2connect-psk"
	rc := fep.NewReplayCache()
	now := time.Now().Unix()
	nonce := "0123456789abcdef0123456789abcdef"
	tok := ComputeAuthTokenWithNonce(psk, now, nonce)

	f.Add("Bearer "+tok, formatNonceUUID(nonce), "__Host-sid="+strconv.FormatInt(now, 10)+".tag", "", "", "")
	f.Add("", "", "", strconv.FormatInt(now^math.MinInt64, 10), nonce, tok)
	f.Add("Bearer bad", "not-a-uuid", "sid=abc", "", "", "")

	f.Fuzz(func(t *testing.T, auth, reqID, cookie, legTS, legNonce, legTok string) {
		req := httptest.NewRequest(http.MethodPost, EndpointPath, nil)
		req.Header.Set("Authorization", auth)
		req.Header.Set("X-Request-Id", reqID)
		req.Header.Set("Cookie", cookie)
		req.Header.Set(HeaderTimestamp, legTS)
		req.Header.Set(HeaderNonce, legNonce)
		req.Header.Set(HeaderAuthToken, legTok)
		_ = VerifyRequestWithReplay(req, psk, rc)
		_ = VerifyRequestWithReplay(req, "", rc)
	})
}

// Keep unused tls import check clean if needed
var _ = tls.VersionTLS13
var _ = http2.ClientPreface
