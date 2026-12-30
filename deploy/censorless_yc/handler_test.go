package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const testBridgeToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func certLeafPinHex(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	if len(srv.TLS.Certificates) == 0 || len(srv.TLS.Certificates[0].Certificate) == 0 {
		t.Fatal("missing TLS certificate on test server")
	}
	sum := sha256.Sum256(srv.TLS.Certificates[0].Certificate[0])
	return hex.EncodeToString(sum[:])
}

func certSPKIPinHex(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func withLoopbackAllowed(t *testing.T) {
	t.Helper()
	prev := allowLoopbackUpstream
	allowLoopbackUpstream = true
	t.Cleanup(func() {
		allowLoopbackUpstream = prev
		upstreamCache.mu.Lock()
		upstreamCache.client = nil
		upstreamCache.mu.Unlock()
	})
}

func TestHandlerFailClosedConfig(t *testing.T) {
	t.Run("missing_bridge_token", func(t *testing.T) {
		t.Setenv("BRIDGE_TOKEN", "")
		t.Setenv("UPSTREAM_URL", "https://203.0.113.10:443/api/v2/xhttp")
		t.Setenv("UPSTREAM_CERT_SHA256", "")
		res, err := Handler(context.Background(), ycRequest{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.StatusCode != 500 {
			t.Fatalf("expected 500 when BRIDGE_TOKEN empty, got %d", res.StatusCode)
		}
	})

	t.Run("short_bridge_token", func(t *testing.T) {
		t.Setenv("BRIDGE_TOKEN", "too-short")
		t.Setenv("UPSTREAM_URL", "https://203.0.113.10:443/api/v2/xhttp")
		t.Setenv("UPSTREAM_CERT_SHA256", "")
		res, _ := Handler(context.Background(), ycRequest{})
		if res.StatusCode != 500 {
			t.Fatalf("expected 500 when BRIDGE_TOKEN < 32 chars, got %d", res.StatusCode)
		}
	})

	t.Run("missing_or_http_upstream_url", func(t *testing.T) {
		t.Setenv("BRIDGE_TOKEN", testBridgeToken)
		t.Setenv("UPSTREAM_CERT_SHA256", "")
		for _, u := range []string{
			"",
			"http://203.0.113.10:80/api/v2/xhttp",
			"https://127.0.0.1:8443/api/v2/xhttp",
			"https://169.254.169.254/latest/meta-data",
			"https://10.0.0.1/internal",
			"https://user:pass@203.0.113.10/api/v2/xhttp",
		} {
			t.Setenv("UPSTREAM_URL", u)
			res, _ := Handler(context.Background(), ycRequest{
				Headers: map[string]string{"x-censorless-token": testBridgeToken},
			})
			if res.StatusCode != 500 {
				t.Fatalf("expected 500 for invalid UPSTREAM_URL=%q, got %d", u, res.StatusCode)
			}
		}
	})

	t.Run("malformed_cert_pin_fails_closed", func(t *testing.T) {
		t.Setenv("BRIDGE_TOKEN", testBridgeToken)
		t.Setenv("UPSTREAM_URL", "https://203.0.113.10:443/api/v2/xhttp")
		for _, badPin := range []string{"not-hex", "deadbeef", strings.Repeat("zz", 32)} {
			t.Setenv("UPSTREAM_CERT_SHA256", badPin)
			res, _ := Handler(context.Background(), ycRequest{
				Headers: map[string]string{"X-Censorless-Token": testBridgeToken},
			})
			if res.StatusCode != 500 {
				t.Fatalf("expected 500 for malformed UPSTREAM_CERT_SHA256=%q, got %d", badPin, res.StatusCode)
			}
		}
	})
}

func TestHandlerAuthCaseInsensitiveAndPinning(t *testing.T) {
	withLoopbackAllowed(t)

	var gotSession, gotConnID string
	var gotBody []byte
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSession = r.Header.Get("X-CensorLess-Session")
		gotConnID = r.Header.Get("X-YC-Conn-ID")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("opaque-reply"))
	}))
	defer up.Close()

	t.Setenv("BRIDGE_TOKEN", testBridgeToken)
	t.Setenv("UPSTREAM_URL", up.URL+"/api/v2/xhttp")

	// 1. Missing / wrong token -> 404
	t.Setenv("UPSTREAM_CERT_SHA256", certLeafPinHex(t, up))
	res, _ := Handler(context.Background(), ycRequest{
		Headers: map[string]string{"x-censorless-token": "wrong-token"},
	})
	if res.StatusCode != 404 {
		t.Fatalf("expected 404 for wrong token, got %d", res.StatusCode)
	}

	// 2. Client target override header -> 400 (anti-SSRF)
	res, _ = Handler(context.Background(), ycRequest{
		Headers: map[string]string{
			"x-censorless-token": testBridgeToken,
			"x-aether-target":    "https://evil.example/",
		},
	})
	if res.StatusCode != 400 {
		t.Fatalf("expected 400 for X-Aether-Target override, got %d", res.StatusCode)
	}

	// 3. Lowercase headers + valid leaf DER pin -> 200
	req := ycRequest{
		HTTPMethod: "POST",
		Headers: map[string]string{
			"x-censorless-token":   testBridgeToken,
			"x-censorless-session": "sess-123",
		},
		Body:            base64.StdEncoding.EncodeToString([]byte("hello-helix")),
		IsBase64Encoded: true,
	}
	req.RequestContext.ConnectionID = "conn-456"
	res, err := Handler(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("expected 200, got %d (body=%q)", res.StatusCode, res.Body)
	}
	if gotSession != "sess-123" || gotConnID != "conn-456" || string(gotBody) != "hello-helix" {
		t.Fatalf("upstream received session=%q conn=%q body=%q", gotSession, gotConnID, string(gotBody))
	}
	dec, err := base64.StdEncoding.DecodeString(res.Body)
	if err != nil || string(dec) != "opaque-reply" {
		t.Fatalf("unexpected response body: %q (err=%v)", res.Body, err)
	}

	// 4. SPKI pin with sha256: prefix and colons -> 200
	spki := certSPKIPinHex(t, up)
	t.Setenv("UPSTREAM_CERT_SHA256", "sha256:"+spki[:32]+":"+spki[32:])
	res, _ = Handler(context.Background(), req)
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 with formatted SPKI pin, got %d", res.StatusCode)
	}

	// 5. Wrong valid-length pin -> 502 (TLS pin mismatch)
	t.Setenv("UPSTREAM_CERT_SHA256", strings.Repeat("aa", 32))
	res, _ = Handler(context.Background(), req)
	if res.StatusCode != 502 {
		t.Fatalf("expected 502 on pin mismatch, got %d", res.StatusCode)
	}
}

func TestHandlerNoRedirectsAndSizeBounds(t *testing.T) {
	withLoopbackAllowed(t)

	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/oversized" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, maxBodyBytes+1024))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	t.Setenv("BRIDGE_TOKEN", testBridgeToken)
	t.Setenv("UPSTREAM_CERT_SHA256", certLeafPinHex(t, up))

	// Redirect must NOT be followed and returns 502.
	t.Setenv("UPSTREAM_URL", up.URL+"/redirect")
	res, _ := Handler(context.Background(), ycRequest{
		Headers: map[string]string{"x-censorless-token": testBridgeToken},
		Body:    "ping",
	})
	if res.StatusCode != 502 || redirected {
		t.Fatalf("expected 502 and no redirect follow, got status=%d redirected=%v", res.StatusCode, redirected)
	}

	// Oversized request body (> 4 MiB) -> 413 before dialing upstream.
	res, _ = Handler(context.Background(), ycRequest{
		Headers: map[string]string{"x-censorless-token": testBridgeToken},
		Body:    strings.Repeat("A", maxBodyBytes+1),
	})
	if res.StatusCode != 413 {
		t.Fatalf("expected 413 for oversized body, got %d", res.StatusCode)
	}

	// Oversized response body (> 4 MiB) -> 502.
	t.Setenv("UPSTREAM_URL", up.URL+"/oversized")
	res, _ = Handler(context.Background(), ycRequest{
		Headers: map[string]string{"x-censorless-token": testBridgeToken},
		Body:    "ping",
	})
	if res.StatusCode != 502 {
		t.Fatalf("expected 502 for oversized upstream response, got %d", res.StatusCode)
	}
}

func TestCycle2PureHTTPSPostOnlyNoBrokenWebSocketRoute(t *testing.T) {
	// R2-CO-14: Verify apigw-spec.yaml exposes POST /sync only (no broken /ws WebSocket route)
	// and Handler fails closed (404) on WebSocket lifecycle EventTypes.
	spec, err := os.ReadFile("apigw-spec.yaml")
	if err != nil {
		t.Fatalf("read apigw-spec.yaml: %v", err)
	}
	specText := string(spec)
	if strings.Contains(specText, "/ws:") || strings.Contains(specText, "websocket-message") {
		t.Fatal("R2-CO-14 regression: apigw-spec.yaml still defines broken /ws WebSocket route")
	}
	if !strings.Contains(specText, "/sync:") {
		t.Fatal("apigw-spec.yaml missing /sync HTTPS POST route")
	}

	t.Setenv("BRIDGE_TOKEN", testBridgeToken)
	t.Setenv("UPSTREAM_URL", "https://203.0.113.10:443/api/v2/xhttp")
	t.Setenv("UPSTREAM_CERT_SHA256", "")
	for _, ev := range []string{"CONNECT", "MESSAGE", "DISCONNECT"} {
		req := ycRequest{
			Headers: map[string]string{"X-Censorless-Token": testBridgeToken},
		}
		req.RequestContext.EventType = ev
		res, herr := Handler(context.Background(), req)
		if herr != nil || res.StatusCode != 404 {
			t.Fatalf("expected 404 for unsupported WebSocket EventType=%q, got status=%d err=%v", ev, res.StatusCode, herr)
		}
	}
}
