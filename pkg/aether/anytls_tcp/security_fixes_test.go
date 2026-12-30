package anytls_tcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestTR02EmptyPSKRejected verifies that NewServerWithOptions("", ...) fails closed
// even if an attacker computes AuthToken("") or ComputeChannelAuthToken("", ekm, nonce)!
func TestTR02EmptyPSKRejected(t *testing.T) {
	var streams atomic.Int32
	srv := NewServerWithOptions("", ServerOptions{AllowInsecureLegacyStaticAuth: true}, func(st io.ReadWriteCloser) {
		streams.Add(1)
		_ = st.Close()
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	req.Header.Set(HeaderStreamAuth, AuthToken(""))
	w := httptest.NewRecorder()
	fallbackHit := false
	srv.HandleHTTP(w, req, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHit = true
		w.WriteHeader(http.StatusNotFound)
	}))
	if !fallbackHit || streams.Load() != 0 {
		t.Fatalf("TR-02 VIOLATION: empty PSK authenticated! fallback=%v streams=%d", fallbackHit, streams.Load())
	}

	// ClientPool with empty PSK must also refuse to open streams!
	pool := NewClientPool("127.0.0.1:1", "localhost", "")
	defer pool.Close()
	if _, err := pool.OpenStream(context.Background()); err == nil {
		t.Fatal("TR-02: ClientPool with empty PSK unexpectedly succeeded")
	}
}

// TestTR16ServerEKMDefaultPaddingCapAndClientEKMFailClosed verifies every TR-16 requirement.
func TestTR16ServerEKMDefaultPaddingCapAndClientEKMFailClosed(t *testing.T) {
	const psk = "tr16-anytls-hardening-psk"

	// 1. Default ServerOptions{} MUST enforce EKM V2 auth (rejecting static X-Stream-Auth)!
	srvDefault := NewServerWithOptions(psk, ServerOptions{}, func(st io.ReadWriteCloser) {
		_ = st.Close()
	})
	reqStatic := httptest.NewRequest(http.MethodPost, "/api/v1/stream", nil)
	reqStatic.Header.Set(HeaderStreamAuth, AuthToken(psk))
	if srvDefault.verifyAuth(reqStatic) {
		t.Fatal("TR-16 VIOLATION: ServerOptions{} accepted static X-Stream-Auth instead of defaulting enforceEKM=true!")
	}

	// Explicit opt-out AllowInsecureLegacyStaticAuth=true preserves legacy test opt-out!
	srvLegacy := NewServerWithOptions(psk, ServerOptions{AllowInsecureLegacyStaticAuth: true}, func(st io.ReadWriteCloser) {
		_ = st.Close()
	})
	if !srvLegacy.verifyAuth(reqStatic) {
		t.Fatal("expected AllowInsecureLegacyStaticAuth=true opt-out to accept legacy static token")
	}

	// 2. ParsePaddingScheme caps total worst-case waste padding (<= 256 KiB)!
	var huge strings.Builder
	huge.WriteString("stop=32\n")
	for i := 0; i < 32; i++ {
		huge.WriteString("0=16384-16384,16384-16384,16384-16384\n")
	}
	if _, err := ParsePaddingScheme(huge.String()); err == nil {
		t.Fatal("TR-16 VIOLATION: excessive waste padding scheme was not rejected!")
	}

	// 3. Server paddedStream MUST ignore client-sent cmdUpdatePaddingScheme AND rate-limit cmdHeartRequest!
	var c2sBuf, s2cBuf bytes.Buffer
	clientPs := newPaddedStream(io.NopCloser(bytes.NewReader(nil)), &c2sBuf, nil, nil, DefaultPaddingScheme(), nil)
	evilScheme := "stop=3\n0=50-50\n1=50-50\n2=50-50"
	_ = clientPs.writeRawFrame(cmdUpdatePaddingScheme, []byte(evilScheme), 0)
	// Flood 30 cmdHeartRequest frames rapidly
	for i := 0; i < 30; i++ {
		_ = clientPs.writeRawFrame(cmdHeartRequest, nil, 0)
	}
	_ = clientPs.writeRawFrame(frameData, []byte("OK"), 0)

	origScheme := DefaultPaddingScheme()
	srvPs := newPaddedStream(io.NopCloser(bytes.NewReader(c2sBuf.Bytes())), &s2cBuf, nil, nil, origScheme, nil)
	srvPs.isServer = true

	got := make([]byte, 2)
	if _, err := io.ReadFull(srvPs, got); err != nil || string(got) != "OK" {
		t.Fatalf("server read failed: got=%q err=%v", got, err)
	}
	if srvPs.scheme.Load().MD5Hex() != origScheme.MD5Hex() {
		t.Fatal("TR-16 VIOLATION: server accepted client-pushed cmdUpdatePaddingScheme!")
	}
	// Count how many cmdHeartResponse frames server emitted out of 30 rapid requests (must be capped <= heartRateBurst=4!)
	respCount := 0
	r := bytes.NewReader(s2cBuf.Bytes())
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			break
		}
		dlen := int(hdr[1])<<8 | int(hdr[2])
		plen := int(hdr[3])<<8 | int(hdr[4])
		_, _ = io.CopyN(io.Discard, r, int64(dlen+plen))
		if hdr[0] == cmdHeartResponse {
			respCount++
		}
	}
	if respCount > heartRateBurst+1 {
		t.Fatalf("TR-16 VIOLATION: cmdHeartRequest flood was not rate-limited (got %d replies for 30 rapid pings)", respCount)
	}

	// 4. Client MUST fail closed when ExportKeyingMaterial fails instead of downgrading to static X-Stream-Auth!
	pool := NewClientPoolWithOptions("127.0.0.1:1", "localhost", psk, PoolOptions{
		CustomDialTLS: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			// Return a plain net.Pipe (non-TLS -> ExportKeyingMaterial fails!)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})
	defer pool.Close()
	if _, err := pool.OpenStream(context.Background()); err == nil || !strings.Contains(err.Error(), "EKM") {
		t.Fatalf("TR-16 VIOLATION: client did not fail closed on ExportKeyingMaterial error (got err=%v)", err)
	}
}
