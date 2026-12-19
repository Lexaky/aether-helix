package h2connect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

func makeLocalTLSServer(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	srv := &http.Server{Handler: handler}
	_ = http2.ConfigureServer(srv, &http2.Server{})

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates:                []tls.Certificate{cert},
		MinVersion:                  tls.VersionTLS13,
		NextProtos:                  []string{"h2"},
		DynamicRecordSizingDisabled: true,
	})
	go func() { _ = srv.Serve(tlsLn) }()
	return rawLn.Addr().String(), func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	}
}

func TestN8H2ConnectDuplexWithHelixV6(t *testing.T) {
	const psk = "n8-h2connect-v6-test-psk"
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		ss, err := helix_crypto.ServerHandshake(st, psk, nil, helix_crypto.Options{})
		if err != nil {
			return
		}
		defer ss.Close()
		_, _ = io.Copy(ss, ss)
	}))

	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := DialWithTLS(ctx, "localhost", psk, func(dctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
		return tls.Dial("tcp", addr, &tls.Config{
			InsecureSkipVerify:          true,
			NextProtos:                  []string{"h2"},
			DynamicRecordSizingDisabled: true,
		})
	})
	if err != nil {
		t.Fatalf("DialWithTLS: %v", err)
	}
	defer st.Close()

	cs, err := helix_crypto.ClientHandshake(st, psk, helix_crypto.Options{})
	if err != nil {
		t.Fatalf("Helix v6 over N8 H2Connect handshake failed: %v", err)
	}
	defer cs.Close()

	payload := make([]byte, 96*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = cs.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cs, got); err != nil || !bytes.Equal(payload, got) {
		t.Fatalf("N8 H2Connect echo mismatch: err=%v", err)
	}
	t.Logf("PASS N8 RFC 8441 H2-Connect full-duplex carrying Helix (%s): 96KB echoed cleanly!", cs.Info().PQAlgo)
}

// TestAUD03DialCtxCancelDoesNotKillEstablishedStream proves Happy Eyeballs canceling
// its dial ctx immediately after h2connect wins does NOT kill the HTTP/2 stream!
func TestAUD03DialCtxCancelDoesNotKillEstablishedStream(t *testing.T) {
	const psk = "aud03-happy-eyeballs-psk"
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	dialCtx, dialCancel := context.WithCancel(context.Background())
	st, err := DialWithTLS(dialCtx, "localhost", psk, func(dctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
		return (&tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		}}).DialContext(dctx, "tcp", addr)
	})
	if err != nil {
		dialCancel()
		t.Fatalf("DialWithTLS: %v", err)
	}
	defer st.Close()

	// Exact Happy Eyeballs race pattern: cancel dialCtx IMMEDIATELY after winning!
	dialCancel()
	time.Sleep(40 * time.Millisecond)

	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("AUD-03 FAILURE: canceling dialCtx killed established H2Connect stream! err=%v", err)
	}
}

// TestS3H2ConnectReplayRejected verifies AUD-18 (mandatory nonce + ReplayCache) AND Stage 2 cover fallback!
func TestS3H2ConnectReplayRejected(t *testing.T) {
	const psk = "s3-replay-test-psk"
	var accepted atomic.Int32
	h := NewServerHandler(psk, func(st io.ReadWriteCloser) {
		accepted.Add(1)
		_ = st.Close()
	})
	nowSec := time.Now().Unix()
	ts := strconv.FormatInt(nowSec, 10)
	nonce := "0123456789abcdef0123456789abcdef"
	tok := ComputeAuthTokenWithNonce(psk, nowSec, nonce)

	// 1. AUD-18: Missing X-Aether-WT-Nonce MUST be rejected (even with valid empty-nonce token)!
	reqNoNonce := httptest.NewRequest(http.MethodPost, EndpointPath, nil)
	reqNoNonce.Header.Set(HeaderTimestamp, ts)
	reqNoNonce.Header.Set(HeaderAuthToken, ComputeAuthToken(psk, nowSec))
	wNoNonce := httptest.NewRecorder()
	h(wNoNonce, reqNoNonce)
	if accepted.Load() != 0 {
		t.Fatal("AUD-18 FAILURE: request without X-Aether-WT-Nonce was accepted!")
	}
	if !strings.Contains(wNoNonce.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected cover HTML on unauth request, got Content-Type=%q", wNoNonce.Header().Get("Content-Type"))
	}

	// 2. Valid request with 16B nonce MUST succeed once
	makeReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, EndpointPath, nil)
		r.Header.Set(HeaderTimestamp, ts)
		r.Header.Set(HeaderNonce, nonce)
		r.Header.Set(HeaderAuthToken, tok)
		return r
	}
	w1 := httptest.NewRecorder()
	h(w1, makeReq())
	if w1.Code != http.StatusOK || accepted.Load() != 1 {
		t.Fatalf("expected first valid request accepted (200), got code=%d accepted=%d", w1.Code, accepted.Load())
	}

	// 3. Replayed identical request MUST be rejected and served realistic cover HTML (NOT 404 Go NotFound!)
	w2 := httptest.NewRecorder()
	h(w2, makeReq())
	if accepted.Load() != 1 {
		t.Fatal("S3/AUD-18 FAILURE: replayed /wt/v6 request was accepted a second time!")
	}
	if !strings.Contains(w2.Header().Get("Content-Type"), "text/html") || strings.Contains(w2.Body.String(), "404 page not found") {
		t.Fatalf("expected realistic cover HTML instead of http.NotFound, got status=%d ct=%q body=%q", w2.Code, w2.Header().Get("Content-Type"), w2.Body.String())
	}
}

func TestV72CoverSiteProxyAndDisguisedVsLegacyHeaders(t *testing.T) {
	const psk = "v72-cover-proxy-psk"

	// Mock realistic cover upstream website
	coverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Cover-Origin", "realistic-edge")
		_, _ = io.WriteString(w, "<html><body>REAL-COVER-SITE</body></html>")
	}))
	defer coverSrv.Close()

	var streamCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandlerWithOptions(psk, ServerOptions{
		CoverUpstream:       coverSrv.URL,
		AcceptLegacyHeaders: true,
	}, func(st io.ReadWriteCloser) {
		streamCount.Add(1)
		defer st.Close()
		_, _ = io.Copy(st, st)
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	// 1. Unauthorized probe to /wt/v6 proxies seamlessly to CoverUpstream!
	h2Tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		},
	}
	defer h2Tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: h2Tr, Timeout: 4 * time.Second}).Get("https://localhost" + EndpointPath)
	if err != nil {
		t.Fatalf("unauth GET /wt/v6: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Cover-Origin") != "realistic-edge" || !strings.Contains(string(body), "REAL-COVER-SITE") {
		t.Fatalf("expected proxied cover site, got header=%q body=%q", resp.Header.Get("X-Cover-Origin"), string(body))
	}
	if streamCount.Load() != 0 {
		t.Fatal("unauth probe must never invoke onStream")
	}

	// 2. Both Disguised headers (default) AND Legacy X-Aether-WT-* headers authenticate cleanly!
	for _, disguise := range []bool{true, false} {
		opts := DefaultDialOptions()
		opts.DisguiseHeaders = disguise
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		st, err := DialWithOptions(ctx, "localhost", psk, opts, func(dctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		})
		cancel()
		if err != nil {
			t.Fatalf("dial (disguise=%v) failed: %v", disguise, err)
		}
		msg := []byte("HEADER-MODE-OK")
		_, _ = st.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
			_ = st.Close()
			t.Fatalf("echo (disguise=%v) failed: err=%v", disguise, err)
		}
		_ = st.Close()
	}
}

type tapConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
}

func (c *tapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		c.written.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *tapConn) NetConn() net.Conn { return c.Conn }

func (c *tapConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.written.Bytes()...)
}

// TestV72ChromeDesktopH2FingerprintAndNativeDataPadding inspects the EXACT raw HTTP/2 frames
// transmitted by our client and proves:
//  1. SETTINGS match Chrome Desktop (1:65536; 2:0; 4:6291456; 6:262144) — ZERO Go defaults!
//  2. Stream 0 WINDOW_UPDATE is EXACTLY 15663105 (NOT Go's 1073741824!).
//  3. Pseudo-header order is m,a,s,p (:method, :authority, :scheme, :path) with ZERO X-Aether-* headers!
//  4. Native RFC 7540 HTTP/2 DATA padding (FlagsDataPadded = 0x08) is set on transmitted DATA frames!
//  5. Client and server streams export identical RFC 5705 EKM via HelixChannelBinding().
func TestV72ChromeDesktopH2FingerprintAndNativeDataPadding(t *testing.T) {
	const psk = "chrome-h2-fingerprint-test"
	srvEKMCh := make(chan []byte, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		type cbProvider interface{ HelixChannelBinding() ([]byte, error) }
		if p, ok := st.(cbProvider); ok {
			if ekm, err := p.HelixChannelBinding(); err == nil {
				srvEKMCh <- ekm
			}
		}
		_, _ = io.Copy(st, st)
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	var tap *tapConn
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := DialWithTLS(ctx, "localhost", psk, func(dctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}})
		if err != nil {
			return nil, err
		}
		tap = &tapConn{Conn: c}
		return tap, nil
	})
	if err != nil {
		t.Fatalf("DialWithTLS: %v", err)
	}

	// Verify RFC 5705 EKM parity between client and server H2Connect streams!
	cliEKM, err := reality.ExportKeyingMaterial(st.(interface{ NetConn() net.Conn }).NetConn(), reality.DefaultEKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("client EKM: %v", err)
	}
	srvEKM := <-srvEKMCh
	if !bytes.Equal(cliEKM, srvEKM) {
		t.Fatalf("H2Connect EKM mismatch: client=%x server=%x", cliEKM, srvEKM)
	}

	// Send several messages to generate native padded DATA frames
	msg := []byte("VERIFY-NATIVE-H2-DATA-PADDING-ON-WIRE")
	for i := 0; i < 3; i++ {
		if _, err := st.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("echo %d mismatch: err=%v", i, err)
		}
	}
	_ = st.Close()

	// Parse raw client HTTP/2 wire bytes!
	wire := tap.Bytes()
	if !bytes.HasPrefix(wire, []byte(http2.ClientPreface)) {
		t.Fatal("missing HTTP/2 client preface")
	}
	fr := http2.NewFramer(io.Discard, bytes.NewReader(wire[len(http2.ClientPreface):]))
	fr.ReadMetaHeaders = hpack.NewDecoder(ChromeHeaderTableSize, nil)

	var (
		gotSettings   []http2.Setting
		gotConnWinUpd uint32
		pseudoOrder   []string
		sawAetherHdr  bool
		paddedDataCnt int
	)

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() && len(gotSettings) == 0 {
				_ = v.ForeachSetting(func(s http2.Setting) error {
					gotSettings = append(gotSettings, s)
					return nil
				})
			}
		case *http2.WindowUpdateFrame:
			if v.StreamID == 0 && gotConnWinUpd == 0 {
				gotConnWinUpd = v.Increment
			}
		case *http2.MetaHeadersFrame:
			for _, hf := range v.Fields {
				if strings.HasPrefix(hf.Name, ":") {
					pseudoOrder = append(pseudoOrder, hf.Name)
				}
				if strings.HasPrefix(hf.Name, "x-aether-") {
					sawAetherHdr = true
				}
			}
		case *http2.DataFrame:
			if v.Header().Flags.Has(http2.FlagDataPadded) && int(v.Header().Length) > len(v.Data()) {
				paddedDataCnt++
			}
		}
	}

	wantSettings := []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: 65536},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingInitialWindowSize, Val: 6291456},
		{ID: http2.SettingMaxHeaderListSize, Val: 262144},
	}
	if len(gotSettings) != len(wantSettings) {
		t.Fatalf("SETTINGS mismatch: got=%+v want=%+v", gotSettings, wantSettings)
	}
	for i := range wantSettings {
		if gotSettings[i] != wantSettings[i] {
			t.Fatalf("SETTINGS[%d] mismatch: got=%+v want=%+v", i, gotSettings[i], wantSettings[i])
		}
	}
	if gotConnWinUpd != 15663105 {
		t.Fatalf("WINDOW_UPDATE mismatch: got=%d, want Chrome desktop 15663105!", gotConnWinUpd)
	}
	wantPseudo := []string{":method", ":authority", ":scheme", ":path"}
	if strings.Join(pseudoOrder, ",") != strings.Join(wantPseudo, ",") {
		t.Fatalf("pseudo-header order mismatch: got=%v want=%v", pseudoOrder, wantPseudo)
	}
	if sawAetherHdr {
		t.Fatal("disguised mode leaked an X-Aether-* header on the wire!")
	}
	if paddedDataCnt == 0 {
		t.Fatal("expected native HTTP/2 DATA frames with FlagDataPadded (0x08) set!")
	}
	t.Logf("PASS Chrome H2 parity verified: SETTINGS=1:65536;2:0;4:6291456;6:262144 WINDOW_UPDATE=%d pseudo=%v paddedDataFrames=%d",
		gotConnWinUpd, pseudoOrder, paddedDataCnt)
}

type blackholeWriteConn struct {
	net.Conn
	bh     atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (c *blackholeWriteConn) Write(p []byte) (int, error) {
	if c.bh.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *blackholeWriteConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestH2ConnectCloseNoDeadlockUnderBlockedWrite proves MEM-P0-3 is fixed:
// Close() closes s.conn BEFORE any writer lock so it NEVER deadlocks while Write() is blocked in Flush().
func TestH2ConnectCloseNoDeadlockUnderBlockedWrite(t *testing.T) {
	const psk = "h2-close-deadlock-fix-psk"
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	var bh *blackholeWriteConn
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := DialWithTLS(ctx, "localhost", psk, func(dctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		raw, derr := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if derr != nil {
			return nil, derr
		}
		bh = &blackholeWriteConn{Conn: raw, closed: make(chan struct{})}
		return bh, nil
	})
	if err != nil {
		t.Fatalf("DialWithTLS: %v", err)
	}

	bh.bh.Store(true)
	writeStarted := make(chan struct{})
	writeDone := make(chan error, 1)
	go func() {
		close(writeStarted)
		_, werr := st.Write(bytes.Repeat([]byte("Z"), 2048))
		writeDone <- werr
	}()
	<-writeStarted
	time.Sleep(30 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = st.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(500 * time.Millisecond):
		_ = bh.Close()
		t.Fatal("MEM-P0-3 REGRESSION: chromeH2Stream.Close() deadlocked while Write() held s.wMu!")
	}
	select {
	case werr := <-writeDone:
		if werr == nil {
			t.Fatal("expected blocked Write() to return error after Close()")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked Write() did not unblock after Close()")
	}
}

// TestH2ConnectFullDuplexOver6MiBNoDeadlock proves CODE-P0-4 is fixed:
// Simultaneously sending and receiving >6 MiB (7 MiB) with delayed reading NEVER deadlocks!
func TestH2ConnectFullDuplexOver6MiBNoDeadlock(t *testing.T) {
	const psk = "h2-fullduplex-7mib-psk"
	const totalBytes = 7 * 1024 * 1024

	srvPayload := make([]byte, totalBytes)
	cliPayload := make([]byte, totalBytes)
	for i := range srvPayload {
		srvPayload[i] = byte((i*31 + 7) & 0xFF)
		cliPayload[i] = byte((i*17 + 3) & 0xFF)
	}

	srvReadErr := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Server pushes all 7 MiB immediately (testing >2 MiB and >6 MiB flow control!)
			for off := 0; off < len(srvPayload); {
				end := off + 32*1024
				if end > len(srvPayload) {
					end = len(srvPayload)
				}
				if _, err := st.Write(srvPayload[off:end]); err != nil {
					return
				}
				off = end
			}
		}()
		got := make([]byte, len(cliPayload))
		_, rerr := io.ReadFull(st, got)
		if rerr == nil && !bytes.Equal(got, cliPayload) {
			rerr = io.ErrUnexpectedEOF
		}
		srvReadErr <- rerr
		wg.Wait()
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := DialWithTLS(ctx, "localhost", psk, func(dctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	})
	if err != nil {
		t.Fatalf("DialWithTLS: %v", err)
	}
	defer st.Close()

	// Client writes ALL 7 MiB first while holding off Read for 100ms so >2 MiB piles up in rxPipe!
	cliWriteErr := make(chan error, 1)
	go func() {
		for off := 0; off < len(cliPayload); {
			end := off + 32*1024
			if end > len(cliPayload) {
				end = len(cliPayload)
			}
			if _, werr := st.Write(cliPayload[off:end]); werr != nil {
				cliWriteErr <- werr
				return
			}
			off = end
		}
		cliWriteErr <- nil
	}()

	time.Sleep(100 * time.Millisecond)

	cliReadErr := make(chan error, 1)
	go func() {
		got := make([]byte, len(srvPayload))
		_, rerr := io.ReadFull(st, got)
		if rerr == nil && !bytes.Equal(got, srvPayload) {
			rerr = io.ErrUnexpectedEOF
		}
		cliReadErr <- rerr
	}()

	timeout := time.After(12 * time.Second)
	for i := 0; i < 3; i++ {
		select {
		case err := <-cliWriteErr:
			if err != nil {
				t.Fatalf("client write 7MiB failed: %v", err)
			}
			cliWriteErr = nil
		case err := <-cliReadErr:
			if err != nil {
				t.Fatalf("client read 7MiB failed: %v", err)
			}
			cliReadErr = nil
		case err := <-srvReadErr:
			if err != nil {
				t.Fatalf("server read 7MiB failed: %v", err)
			}
			srvReadErr = nil
		case <-timeout:
			t.Fatal("CODE-P0-4 DEADLOCK: full-duplex 7 MiB H2Connect transfer timed out!")
		}
	}
}

// TestH2ConnectBufferedPipePostCloseDeadlineNoLeak proves MEM-P1-4 is fixed:
// SetWriteDeadline after Close() creates ZERO timers and pins ZERO memory.
func TestH2ConnectBufferedPipePostCloseDeadlineNoLeak(t *testing.T) {
	for i := 0; i < 500; i++ {
		bp := newBufferedPipe(64 * 1024)
		_, _ = bp.Write([]byte("hello"))
		_ = bp.Close()
		bp.SetWriteDeadline(time.Now().Add(time.Hour))
		bp.mu.Lock()
		hasTimer := bp.timer != nil
		bp.mu.Unlock()
		if hasTimer {
			t.Fatal("MEM-P1-4 REGRESSION: bufferedPipe.SetWriteDeadline armed a timer after Close()!")
		}
	}
	runtime.GC()
}

type writeSplitTapConn struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (c *writeSplitTapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		c.writes = append(c.writes, n)
		c.mu.Unlock()
	}
	return n, err
}

// TestH2ConnectInitialPrefaceSplit87B proves DPI-P0-8 is fixed:
// Client flushes Preface+SETTINGS+WINDOW_UPDATE (70B plaintext -> 87B TLS 1.3 record)
// SEPARATELY from Stream 1 HEADERS (eliminating the monolithic 398B c2s[0] spike!).
func TestH2ConnectInitialPrefaceSplit87B(t *testing.T) {
	const psk = "h2-preface-split-87b-psk"
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, NewServerHandler(psk, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	}))
	addr, cleanup := makeLocalTLSServer(t, mux)
	defer cleanup()

	var splitTap *writeSplitTapConn
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := DialWithTLS(ctx, "localhost", psk, func(dctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		c, derr := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if derr != nil {
			return nil, derr
		}
		splitTap = &writeSplitTapConn{Conn: c}
		return splitTap, nil
	})
	if err != nil {
		t.Fatalf("DialWithTLS: %v", err)
	}
	_ = st.Close()

	splitTap.mu.Lock()
	writes := append([]int(nil), splitTap.writes...)
	splitTap.mu.Unlock()
	if len(writes) < 2 {
		t.Fatalf("DPI-P0-8 REGRESSION: expected separate Preface and HEADERS writes, got %v", writes)
	}
	// Preface (24) + SETTINGS (9+24=33) + WINDOW_UPDATE (13) = 70B plaintext (+17B TLS 1.3 = 87B on wire!)
	if writes[0] != 70 {
		t.Fatalf("DPI-P0-8 REGRESSION: first H2 write = %dB (expected exact 70B -> 87B TLS record; all=%v)", writes[0], writes)
	}
}
