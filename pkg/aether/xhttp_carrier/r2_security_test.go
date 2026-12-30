package xhttp_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// TestR2NC11ZeroWindowCloseDoesNotDeadlock verifies R2-NC-11:
// When an HTTP/2 client sets SETTINGS_INITIAL_WINDOW_SIZE = 0 on the downlink GET /d/<sid>
// and never sends WINDOW_UPDATE (blocking serverSession.Write inside downWriter.Write/Flush),
// calling srv.Close() MUST unblock downWriter via ResponseController.SetWriteDeadline(past)
// BEFORE acquiring downMu — ZERO deadlock of gcLoop/KickUser/Server.Close!
func TestR2NC11ZeroWindowCloseDoesNotDeadlock(t *testing.T) {
	const psk = "r2-nc-11-xhttp-zero-window-psk-01"
	streamCh := make(chan io.ReadWriteCloser, 1)
	handlerDone := make(chan struct{})

	srv := NewServer(psk, ServerOptions{
		BasePath: DefaultBasePath,
	}, func(st io.ReadWriteCloser) {
		streamCh <- st
	})
	defer srv.Close()

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		srv.ServeHTTP(w, r)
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

	if _, err := io.WriteString(rawTLS, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(rawTLS, bufio.NewReader(rawTLS))
	// Zero initial stream send window -> server's first downlink Write blocks!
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

	var sidRaw [16]byte
	_, _ = rand.Read(sidRaw[:])
	sidHex := hex.EncodeToString(sidRaw[:])

	hdrs := make(http.Header)
	buildAuthHeadersForAction(hdrs, "GET:s", sidHex, psk, [8]byte{}, false, nil, 0, nil)

	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	_ = henc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	_ = henc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
	_ = henc.WriteField(hpack.HeaderField{Name: ":authority", Value: "localhost"})
	_ = henc.WriteField(hpack.HeaderField{Name: ":path", Value: DefaultBasePath + "/s/" + sidHex})
	for k, vals := range hdrs {
		for _, v := range vals {
			_ = henc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v})
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     true,
	}); err != nil {
		t.Fatalf("WriteHeaders: %v", err)
	}

	var st io.ReadWriteCloser
	select {
	case st = <-streamCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for xhttp serverSession")
	}

	// Trigger blocked Write inside zero-window HTTP/2 downlink!
	writeDone := make(chan error, 1)
	go func() {
		_, werr := st.Write(bytes.Repeat([]byte("X"), 128*1024))
		writeDone <- werr
	}()

	time.Sleep(80 * time.Millisecond)

	// Calling srv.Close() MUST unblock st.Write and return cleanly (no downMu deadlock!).
	closeDone := make(chan struct{})
	go func() {
		srv.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-11 DEADLOCK: srv.Close() deadlocked against zero-window downlink Write!")
	}
	select {
	case werr := <-writeDone:
		if werr == nil {
			t.Fatal("expected blocked zero-window Write to return error after srv.Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-11 DEADLOCK: zero-window Write did not unblock after srv.Close()!")
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-11 DEADLOCK: GET /d/ handler did not exit after srv.Close()!")
	}
}

// TestR2NC20PostConcurrencyCapAndR2NC21ContentTypeAndAnonPQProvider verifies R2-NC-20 & R2-NC-21:
//  1. R2-NC-20: Global & per-user concurrent POST /u/ slots enforce strict caps cleanly.
//  2. R2-NC-21: Client Dial & Write reject 200 OK cover HTML (wrong Content-Type).
//  3. R2-NC-21: resolveAnonPQ returns (0, nil) when AnonPQProvider returns ok=false instead of
//     falling back to stale static AnonPQEpoch/AnonPQEK!
func TestR2NC20PostConcurrencyCapAndR2NC21ContentTypeAndAnonPQProvider(t *testing.T) {
	// 1. R2-NC-21: resolveAnonPQ MUST NOT fall back to stale static AnonPQEpoch/EK when provider returns ok=false!
	opts := DialOptions{
		AnonPQEpoch: 999,
		AnonPQEK:    bytes.Repeat([]byte{0xAB}, 32),
		AnonPQProvider: func() (uint64, []byte, bool) {
			return 0, nil, false
		},
	}
	if ep, ek := resolveAnonPQ(opts); ep != 0 || ek != nil {
		t.Fatalf("R2-NC-21 VIOLATION: resolveAnonPQ fell back to stale static epoch=%d len(ek)=%d when provider returned ok=false!", ep, len(ek))
	}

	// 2. R2-NC-21: Client Dial MUST reject 200 OK text/html cover page!
	coverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>Cover Site</body></html>")
	}))
	defer coverSrv.Close()

	coverHost := strings.TrimPrefix(coverSrv.URL, "http://")
	st, err := Dial(context.Background(), DialOptions{
		UploadHost:   coverHost,
		DownloadHost: coverHost,
		PSK:          "r2-nc-21-wrong-psk",
		UsePlainHTTP: true,
	})
	if err == nil {
		_ = st.Close()
		t.Fatal("R2-NC-21 VIOLATION: xhttp.Dial accepted 200 OK text/html cover page as open downlink!")
	}

	// 3. R2-NC-20: acquireInFlightPost / releaseInFlightPost enforces per-user cap cleanly!
	srv := NewServer("r2-nc-20-psk", ServerOptions{}, func(st io.ReadWriteCloser) { _ = st.Close() })
	defer srv.Close()
	uid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	for i := 0; i < maxInFlightPostsUser; i++ {
		if !srv.acquireInFlightPost(uid, true) {
			t.Fatalf("slot %d unexpectedly denied", i)
		}
	}
	if srv.acquireInFlightPost(uid, true) {
		t.Fatalf("R2-NC-20 VIOLATION: exceeded per-user POST cap (%d)!", maxInFlightPostsUser)
	}
	for i := 0; i < maxInFlightPostsUser; i++ {
		srv.releaseInFlightPost(uid, true)
	}
	if got := len(srv.postSem); got != 0 {
		t.Fatalf("R2-NC-20: leaked global postSem slot: %d", got)
	}
}
