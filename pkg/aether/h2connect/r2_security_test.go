package h2connect

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// TestR2NC12ZeroWindowServerStreamCloseDoesNotDeadlock verifies R2-NC-12:
// When a hostile HTTP/2 client sets SETTINGS_INITIAL_WINDOW_SIZE = 0 and never sends
// WINDOW_UPDATE, blocking serverStream.Write, calling serverStream.Close() MUST unblock
// Write and ServeHTTP immediately via ResponseController.SetWriteDeadline(past) with ZERO deadlock!
func TestR2NC12ZeroWindowServerStreamCloseDoesNotDeadlock(t *testing.T) {
	const psk = "r2-nc-12-h2connect-zero-win-psk"

	streamCh := make(chan io.ReadWriteCloser, 1)
	handlerDone := make(chan struct{})

	h2Srv := NewServerHandler(psk, func(st io.ReadWriteCloser) {
		streamCh <- st
	})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		h2Srv(w, r)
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

	// Send HTTP/2 client preface + SETTINGS_INITIAL_WINDOW_SIZE = 0 (never grant send window!).
	if _, err := io.WriteString(rawTLS, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(rawTLS, bufio.NewReader(rawTLS))
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
		t.Fatal(err)
	}
	// Read server initial SETTINGS and ACK it.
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

	// Build authenticated POST /wt/v6 HEADERS frame.
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	nonceHex := hex.EncodeToString(nonce[:])
	tsSec := time.Now().Unix()
	tok := ComputeAuthTokenWithNonce(psk, tsSec, nonceHex)

	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	hdrs := [][2]string{
		{":method", "POST"},
		{":scheme", "https"},
		{":authority", "localhost"},
		{":path", EndpointPath},
		{"authorization", "Bearer " + tok},
		{"x-request-id", formatNonceUUID(nonceHex)},
		{"cookie", "__Host-sid=" + strconv.FormatInt(tsSec, 10) + ".deadbeef"},
	}
	for _, h := range hdrs {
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

	var srvStream io.ReadWriteCloser
	select {
	case srvStream = <-streamCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for h2connect server stream")
	}

	// Write 128 KiB on srvStream -> MUST block inside http2 ResponseWriter due to 0 send window!
	writeDone := make(chan error, 1)
	go func() {
		_, werr := srvStream.Write(bytes.Repeat([]byte("Z"), 128*1024))
		writeDone <- werr
	}()

	// Give Write a moment to enter blocked zero-window wait, then call srvStream.Close()!
	time.Sleep(80 * time.Millisecond)
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- srvStream.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-12 DEADLOCK: serverStream.Close() deadlocked against zero-window Write!")
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected blocked zero-window Write to return error after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-12 DEADLOCK: zero-window serverStream.Write did not unblock after Close()!")
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-12 DEADLOCK: ServeHTTP defer did not exit after Close()!")
	}
}
