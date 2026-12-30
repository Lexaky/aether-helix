package anytls_tcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/reality"
)

// TestR2NC13ZeroWindowPaddedStreamCloseDoesNotDeadlock verifies R2-NC-13:
// When a hostile HTTP/2 client sets SETTINGS_INITIAL_WINDOW_SIZE = 0 and never sends
// WINDOW_UPDATE, blocking server paddedStream.Write, calling paddedStream.Close() MUST
// immediately unblock Write via ResponseController.SetWriteDeadline(past) so HandleHTTP
// and ztb.Bridge streamSem slots never lock up!
func TestR2NC13ZeroWindowPaddedStreamCloseDoesNotDeadlock(t *testing.T) {
	const psk = "r2-nc-13-anytls-zero-window-psk"

	streamCh := make(chan io.ReadWriteCloser, 1)
	handlerDone := make(chan struct{})

	srv := NewServerWithOptions(psk, ServerOptions{}, func(st io.ReadWriteCloser) {
		streamCh <- st
	})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		srv.HandleHTTP(w, r, nil)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	rawTLS, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer rawTLS.Close()

	cs := rawTLS.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(reality.DefaultEKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("ExportKeyingMaterial: %v", err)
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	nonceHex := hex.EncodeToString(nonce[:])
	tokV2 := ComputeChannelAuthToken(psk, ekm, nonceHex)

	if _, err := io.WriteString(rawTLS, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(rawTLS, bufio.NewReader(rawTLS))
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		f, rerr := fr.ReadFrame()
		if rerr != nil {
			t.Fatalf("read server settings: %v", rerr)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			_ = fr.WriteSettingsAck()
			break
		}
	}

	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	for _, h := range [][2]string{
		{":method", "POST"},
		{":scheme", "https"},
		{":authority", "localhost"},
		{":path", "/api/v1/stream"},
		{strings.ToLower(HeaderStreamAuthV2), tokV2},
		{strings.ToLower(HeaderStreamNonce), nonceHex},
		{strings.ToLower(HeaderAnyTLSVersion), "2"},
		{strings.ToLower(HeaderPaddingMD5), DefaultPaddingScheme().MD5Hex()},
	} {
		_ = henc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		t.Fatalf("WriteHeaders: %v", err)
	}

	var st io.ReadWriteCloser
	select {
	case st = <-streamCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for anytls_tcp server paddedStream")
	}

	writeDone := make(chan error, 1)
	go func() {
		_, werr := st.Write(bytes.Repeat([]byte("P"), 128*1024))
		writeDone <- werr
	}()

	time.Sleep(80 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- st.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-13 DEADLOCK: paddedStream.Close() deadlocked!")
	}
	select {
	case werr := <-writeDone:
		if werr == nil {
			t.Fatal("expected blocked zero-window Write to return error after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-13 DEADLOCK: zero-window paddedStream.Write did not unblock after Close()!")
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-13 DEADLOCK: HandleHTTP did not exit after Close()!")
	}
}

// TestR2NC14PoolScalesH2ConnsAndCtxCancelPreservesLiveStreams verifies R2-NC-14:
//  1. Canceling one OpenStream(ctx) does NOT detach/kill existing active H2 streams.
//  2. Calling MarkDead / opening an additional H2 conn lets active streams on the previous
//     H2 conn keep echoing cleanly instead of hard-closing the old TLS connection!
func TestR2NC14PoolScalesH2ConnsAndCtxCancelPreservesLiveStreams(t *testing.T) {
	const psk = "r2-nc-14-pool-h2-scaling-psk-01"

	srv := NewServerWithOptions(psk, ServerOptions{}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.HandleHTTP(w, r, nil)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	var dialCount atomic.Int32
	pool := NewClientPoolWithOptions(ts.Listener.Addr().String(), "localhost", psk, PoolOptions{
		CustomDialTLS: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			dialCount.Add(1)
			d := &tls.Dialer{
				Config: &tls.Config{
					InsecureSkipVerify: true,
					NextProtos:         []string{"h2"},
				},
			}
			return d.DialContext(ctx, network, ts.Listener.Addr().String())
		},
	})
	defer pool.Close()

	// Open live Stream 1 on H2 conn #1 and verify echo.
	st1, err := pool.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	defer st1.Close()

	if _, err := st1.Write([]byte("ping-1")); err != nil {
		t.Fatalf("st1 write: %v", err)
	}
	buf1 := make([]byte, 6)
	if _, err := io.ReadFull(st1, buf1); err != nil || string(buf1) != "ping-1" {
		t.Fatalf("st1 echo 1 failed: got=%q err=%v", buf1, err)
	}

	// 1. Pre-cancelled OpenStream(ctx) MUST NOT tear down H2 conn #1 or kill st1!
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if badSt, oerr := pool.OpenStream(cctx); oerr == nil {
		_ = badSt.Close()
		t.Fatal("expected cancelled OpenStream to fail")
	}

	// 2. Detach H2 conn #1 (simulating GOAWAY / MarkDead) and open Stream 2 on a fresh H2 conn #2:
	//    Stream 1 on old H2 conn #1 MUST STILL echo cleanly while Stream 2 works on conn #2!
	pool.ccMu.Lock()
	var oldCC *http2.ClientConn
	if len(pool.h2Conns) > 0 {
		oldCC = pool.h2Conns[0].cc
	}
	pool.ccMu.Unlock()
	if oldCC == nil {
		t.Fatal("expected active h2Conn in pool")
	}
	pool.detachH2Conn(oldCC)

	st2, err := pool.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("OpenStream 2 after detach: %v", err)
	}
	defer st2.Close()

	if dialCount.Load() < 2 {
		t.Fatalf("R2-NC-14: expected second H2 conn dialed, dialCount=%d", dialCount.Load())
	}

	// Stream 2 echoes cleanly on H2 conn #2...
	if _, err := st2.Write([]byte("ping-2")); err != nil {
		t.Fatalf("st2 write: %v", err)
	}
	buf2 := make([]byte, 6)
	if _, err := io.ReadFull(st2, buf2); err != nil || string(buf2) != "ping-2" {
		t.Fatalf("st2 echo failed: got=%q err=%v", buf2, err)
	}

	// ...AND Stream 1 MUST STILL be alive on draining H2 conn #1!
	if _, err := st1.Write([]byte("still1")); err != nil {
		t.Fatalf("R2-NC-14 VIOLATION: st1 write failed after H2 conn #2 opened: %v", err)
	}
	buf1b := make([]byte, 6)
	if _, err := io.ReadFull(st1, buf1b); err != nil || string(buf1b) != "still1" {
		t.Fatalf("R2-NC-14 VIOLATION: st1 died after H2 conn #2 opened: got=%q err=%v", buf1b, err)
	}
}

// TestR2NC26OversizedAuthHeaderHexRejected verifies R2-NC-26:
// Oversized X-Stream-Nonce or invalid-length X-Stream-Auth-V2 is rejected before hex.DecodeString.
func TestR2NC26OversizedAuthHeaderHexRejected(t *testing.T) {
	srv := NewServerWithOptions("r2-nc-26-psk", ServerOptions{}, func(st io.ReadWriteCloser) { _ = st.Close() })

	req := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set(HeaderStreamAuthV2, strings.Repeat("a", 32))
	req.Header.Set(HeaderStreamNonce, strings.Repeat("b", 1024*1024)) // 1 MiB nonce!
	if srv.verifyAuth(req) {
		t.Fatal("R2-NC-26 VIOLATION: accepted 1 MiB X-Stream-Nonce!")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	req2.TLS = &tls.ConnectionState{}
	req2.Header.Set(HeaderStreamAuthV2, strings.Repeat("a", 64)) // wrong length != 32!
	req2.Header.Set(HeaderStreamNonce, strings.Repeat("b", 32))
	if srv.verifyAuth(req2) {
		t.Fatal("R2-NC-26 VIOLATION: accepted non-32-byte X-Stream-Auth-V2!")
	}
}
