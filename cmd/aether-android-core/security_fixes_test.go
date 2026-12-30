package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/netutil"
)

func TestControlAPIAndroidCL06CL10AndTR11(t *testing.T) {
	// 1. CL-06: applyAndroidConfigDefaults MUST NOT populate 127.0.0.1:10808 / 10809 when empty.
	cfg := core.Config{}
	applyAndroidConfigDefaults(&cfg)
	if cfg.SocksAddr != "" || cfg.HTTPAddr != "" {
		t.Fatalf("CL-06 regression: applyAndroidConfigDefaults populated proxy addrs socks=%q http=%q", cfg.SocksAddr, cfg.HTTPAddr)
	}

	engine := core.NewClientEngine()
	defer engine.Stop()
	fakeTun := &fakeMailTunController{}
	mux := newControlMuxWithDialer(engine, fakeTun, nil, newAndroidOuterDialer())

	// 2. TR-11 & CL-06: Reject non-loopback test flags and non-loopback proxy addrs across /api/start, /api/probe, /api/mail-probe.
	badPayloads := []struct {
		endpoint string
		body     map[string]any
	}{
		{"/api/start", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "xhttp_insecure_test": true}},
		{"/api/probe", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "xhttp_insecure_test": true}},
		{"/api/start", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "endpoints": []map[string]any{{"host": "cdn.example.com", "xhttp_insecure_test": true}}}},
		{"/api/probe", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "endpoints": []map[string]any{{"host": "cdn.example.com", "xhttp_insecure_test": true}}}},
		{"/api/mail-probe", map[string]any{"carrier": "mail", "mail_provider": "yandex", "mail_plain_test": true}},
		{"/api/start", map[string]any{"carrier": "mail", "mail_provider": "custom", "mail_imap_addr": "203.0.113.10:143", "mail_plain_test": true}},
		{"/api/start", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "socks_addr": "0.0.0.0:10808"}},
		{"/api/probe", map[string]any{"host": "203.0.113.10", "psk": "0123456789abcdef0123456789abcdef", "http_addr": "198.51.100.1:10809"}},
	}
	for _, tc := range badPayloads {
		raw, _ := json.Marshal(tc.body)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, tc.endpoint, bytes.NewReader(raw)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400 for %s payload %s, got %d (%s)", tc.endpoint, string(raw), rr.Code, rr.Body.String())
		}
	}

	// 3. CL-10: POST /api/tun-config updates ipv6_disabled on tunController.
	rrCfg := httptest.NewRecorder()
	mux.ServeHTTP(rrCfg, httptest.NewRequest(http.MethodPost, "/api/tun-config", strings.NewReader(`{"ipv6_disabled":true}`)))
	if rrCfg.Code != http.StatusOK || !fakeTun.ipv6Disabled.Load() {
		t.Fatalf("POST /api/tun-config failed: code=%d ipv6Disabled=%v", rrCfg.Code, fakeTun.ipv6Disabled.Load())
	}

	// 4. CL-10: POST /api/start calls tunMgr.StopTun() before starting engine.
	startBody, _ := json.Marshal(map[string]any{
		"host":        "127.0.0.1",
		"tcp_port":    1,
		"psk":         "0123456789abcdef0123456789abcdef",
		"socks_addr":  "127.0.0.1:0",
		"http_addr":   "127.0.0.1:0",
		"ipv6_disabled": false,
	})
	rrStart := httptest.NewRecorder()
	mux.ServeHTTP(rrStart, httptest.NewRequest(http.MethodPost, "/api/start", bytes.NewReader(startBody)))
	if rrStart.Code != http.StatusOK {
		t.Fatalf("POST /api/start status=%d body=%s", rrStart.Code, rrStart.Body.String())
	}
	if fakeTun.stopCalls.Load() < 1 {
		t.Fatal("CL-10 regression: /api/start did not call tunMgr.StopTun()")
	}
	if fakeTun.ipv6Disabled.Load() {
		t.Fatal("expected /api/start ipv6_disabled=false to clear ipv6Disabled flag")
	}
}

func TestAndroidOuterDialerCL12EncryptedFirstNoYandexForeignAndBogonFilter(t *testing.T) {
	// 1. Non-RU foreign hostname queries ForeignSecureDNSUpstreams FIRST without touching sysDNS or Yandex!
	d := newAndroidOuterDialer()
	d.SetSystemDNS([]string{"8.8.8.8"})
	var secureCalled, udpCalled int
	d.secureLookupFn = func(_ context.Context, host string, upstreams []netutil.SecureDNSUpstream) ([]netip.Addr, error) {
		secureCalled++
		if len(upstreams) == 0 || upstreams[0].Addr != netutil.ForeignSecureDNSUpstreams[0].Addr {
			t.Fatalf("expected ForeignSecureDNSUpstreams for %q, got %+v", host, upstreams)
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	d.udpLookupFn = func(_ context.Context, _ string, _ []string) []netip.Addr {
		udpCalled++
		return nil
	}
	ips, err := d.resolveHost(context.Background(), "vpn.foreign-cdn.example")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("foreign resolve failed: ips=%v err=%v", ips, err)
	}
	if secureCalled != 1 || udpCalled != 0 {
		t.Fatalf("CL-12 regression: expected encrypted-first (secure=%d udp=%d)", secureCalled, udpCalled)
	}

	// 2. When ForeignSecureDNS fails for non-RU hostname, Yandex plaintext 77.88.8.8:53 MUST NEVER be queried!
	d2 := newAndroidOuterDialer()
	d2.SetSystemDNS([]string{"1.0.0.1"})
	d2.secureLookupFn = func(_ context.Context, _ string, _ []netutil.SecureDNSUpstream) ([]netip.Addr, error) {
		return nil, errors.New("doh blocked")
	}
	d2.udpLookupFn = func(_ context.Context, _ string, servers []string) []netip.Addr {
		for _, s := range servers {
			if strings.HasPrefix(s, "77.88.") {
				t.Fatalf("CL-12 regression: foreign hostname fell back to Yandex plaintext DNS %q", s)
			}
		}
		return []netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.5")}
	}
	if _, err := d2.resolveHost(context.Background(), "poisoned.foreign.invalid"); !errors.Is(err, errOuterDNSBogonOnly) {
		t.Fatalf("CL-12 regression: expected errOuterDNSBogonOnly for bogon/loopback/RFC1918 answers, got %v", err)
	}
	// DialContext MUST fail closed on errOuterDNSBogonOnly instead of falling back to system dialer.
	if _, err := d2.DialContext(context.Background(), "tcp", "poisoned.foreign.invalid:443"); !errors.Is(err, errOuterDNSBogonOnly) {
		t.Fatalf("CL-12 regression: DialContext did not fail closed on bogon-only DNS answer: %v", err)
	}
}

func TestAndroidSplitTunCL04AndCL10DNSIPv6Filtering(t *testing.T) {
	// 1. CL-04: directIPTable rejects foreign/bogon IPs and accepts domestic RU IPs.
	tbl := newDirectIPTable()
	sr := core.NewSplitRouter(core.Config{SplitTunnel: true})
	ruIP := netip.MustParseAddr("77.88.55.80")
	foreignIP := netip.MustParseAddr("1.1.1.1")
	privIP := netip.MustParseAddr("10.0.0.1")
	tbl.MarkDirect([]netip.Addr{ruIP, foreignIP, privIP}, 60*time.Second, sr)
	if !tbl.Contains(ruIP) || tbl.Contains(foreignIP) || tbl.Contains(privIP) {
		t.Fatalf("CL-04 MarkDirect mismatch: ru=%v foreign=%v priv=%v", tbl.Contains(ruIP), tbl.Contains(foreignIP), tbl.Contains(privIP))
	}

	// 2. CL-04: Blocked direct UDP ports (QUIC 443 + STUN/TURN).
	for _, p := range []uint16{443, 3478, 3479, 5349, 19302, 19309} {
		if !isBlockedDirectUDPPort(p) {
			t.Fatalf("expected UDP port %d blocked from direct split bypass", p)
		}
	}
	if isBlockedDirectUDPPort(5000) {
		t.Fatal("UDP port 5000 should not be blocked")
	}

	// 3. CL-10: AAAA / SVCB / HTTPS query detection & NODATA builder.
	qAAAA := buildTestDNSQuery(0x1111, "example.com", 28)
	qSVCB := buildTestDNSQuery(0x2222, "example.com", 64)
	qHTTPS := buildTestDNSQuery(0x3333, "example.com", 65)
	if !isDNSAAAAQuery(qAAAA) || !isDNSSVCBOrHTTPSQuery(qSVCB) || !isDNSSVCBOrHTTPSQuery(qHTTPS) {
		t.Fatal("failed to detect AAAA/SVCB/HTTPS query types")
	}
	nodata := buildEmptyDNSNoErrorResponse(qHTTPS)
	if len(nodata) < 12 || binary.BigEndian.Uint16(nodata[0:2]) != 0x3333 || nodata[2]&0x80 == 0 || binary.BigEndian.Uint16(nodata[6:8]) != 0 {
		t.Fatalf("invalid NODATA response: %x", nodata)
	}

	// 4. CL-10: stripDNSIPv6Records removes AAAA while preserving A, and strips HTTPS ipv6hint while preserving alpn/ipv4hint.
	qA := buildTestDNSQuery(0x4444, "example.com", 1)
	mixed := buildTestDNSResponseWithIPs(qA, []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("2606:2800:220:1::1"),
	}, 60)
	cleaned := stripDNSIPv6Records(mixed)
	addrs, _ := extractDNSAnswerIPs(cleaned)
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("expected only IPv4 after stripDNSIPv6Records, got %v", addrs)
	}

	// 5. CL-04: dnsCache preserves authDirect flag.
	cache := newDNSCache()
	cache.putWithMeta(qA, buildTestDNSResponse(qA, 0, false, []uint32{60}), false)
	if _, auth, hit := cache.getWithMeta(qA); !hit || auth {
		t.Fatalf("expected cached unauthenticated entry with authDirect=false, got hit=%v auth=%v", hit, auth)
	}
	cache.putWithMeta(qA, buildTestDNSResponse(qA, 0, false, []uint32{60}), true)
	if _, auth, hit := cache.getWithMeta(qA); !hit || !auth {
		t.Fatalf("expected cached authenticated entry with authDirect=true, got hit=%v auth=%v", hit, auth)
	}
}
