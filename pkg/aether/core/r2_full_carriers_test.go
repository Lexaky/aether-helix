//go:build full_carriers

package core

import (
	"net"
	"strings"
	"testing"
)

type stubAddrConn struct {
	net.Conn
	remote net.Addr
}

func (s *stubAddrConn) RemoteAddr() net.Addr { return s.remote }

// TestR2NC35LegacyAnyTLSHumaNonEmptyTenantKey verifies R2-NC-35:
// Full-carrier legacy AnyTLS and Huma streams always receive a non-empty per-tenant SessionKey
// so per-tenant TCP/UDP concurrency limits are enforced instead of bypassed.
func TestR2NC35LegacyAnyTLSHumaNonEmptyTenantKey(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	base := ProxyOptions{AllowPrivateForTest: true}

	// 1. With TCP remote addr -> includes carrier and peer IP.
	withIP := &stubAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.42"), Port: 54321}}
	anyOpts := legacyCarrierTenantOpts(base, "anytls", withIP)
	if anyOpts.SessionKey != "legacy:anytls:198.51.100.42" {
		t.Fatalf("R2-NC-35 FAILURE: unexpected anytls SessionKey=%q", anyOpts.SessionKey)
	}
	humaOpts := legacyCarrierTenantOpts(base, "huma", withIP)
	if humaOpts.SessionKey != "legacy:huma:198.51.100.42" {
		t.Fatalf("R2-NC-35 FAILURE: unexpected huma SessionKey=%q", humaOpts.SessionKey)
	}

	// 2. With nil RemoteAddr -> still falls back to non-empty carrier tenant key.
	noAddr := &stubAddrConn{Conn: c1, remote: nil}
	fallbackOpts := legacyCarrierTenantOpts(base, "anytls", noAddr)
	if !strings.HasPrefix(fallbackOpts.SessionKey, "legacy:anytls") {
		t.Fatalf("R2-NC-35 FAILURE: nil RemoteAddr produced empty/invalid SessionKey=%q", fallbackOpts.SessionKey)
	}

	// 3. proxyTenantKey also guarantees non-empty tenant key for any stream.
	if got := proxyTenantKey(nil, "huma", ProxyOptions{}); got != "legacy:huma" {
		t.Fatalf("R2-NC-35 FAILURE: proxyTenantKey empty fallback got %q", got)
	}
}
