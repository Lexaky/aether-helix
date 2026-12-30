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

	"golang.org/x/net/dns/dnsmessage"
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

func TestCycle2AndroidStrictModeOuterDialerAndControlAPI(t *testing.T) {
	// R2-CO-03: applyAndroidConfigDefaults forces SplitTunnel=false when StrictMode=true.
	cfg := core.Config{StrictMode: true, SplitTunnel: true}
	applyAndroidConfigDefaults(&cfg)
	if cfg.SplitTunnel {
		t.Fatal("R2-CO-03 regression: StrictMode=true must force SplitTunnel=false")
	}

	// R2-CO-03: /api/start propagates strict_mode to androidOuterDialer.
	engine := core.NewClientEngine()
	defer engine.Stop()
	fakeTun := &fakeMailTunController{}
	outer := newAndroidOuterDialer()
	mux := newControlMuxWithDialer(engine, fakeTun, nil, outer)

	startBody, _ := json.Marshal(map[string]any{
		"host":         "127.0.0.1",
		"tcp_port":     1,
		"psk":          "0123456789abcdef0123456789abcdef",
		"strict_mode":  true,
		"split_tunnel": true,
	})
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/start", bytes.NewReader(startBody)))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/start strict_mode failed: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !outer.isStrictMode() {
		t.Fatal("R2-CO-03 regression: /api/start did not enable strictMode on androidOuterDialer")
	}

	// R2-CO-03: Under strictMode=true, when encrypted DoH/DoT fails, NEVER fall back to plaintext
	// ISP UDP/53 (sysDNS), domestic UDP/53, or net.DefaultResolver!
	outer.SetSystemDNS([]string{"198.51.100.53"})
	outer.secureLookupFn = func(_ context.Context, _ string, _ []netutil.SecureDNSUpstream) ([]netip.Addr, error) {
		return nil, errors.New("encrypted dns timeout")
	}
	outer.udpLookupFn = func(_ context.Context, host string, servers []string) []netip.Addr {
		t.Fatalf("R2-CO-03 regression: plaintext UDP/53 fallback invoked under strict_mode for %q -> %v", host, servers)
		return nil
	}
	for _, host := range []string{"vpn.foreign.invalid", "imap.yandex.ru"} {
		if _, err := outer.resolveHost(context.Background(), host); !errors.Is(err, errOuterDNSStrictModeFailed) {
			t.Fatalf("R2-CO-03 regression: expected errOuterDNSStrictModeFailed for %q, got %v", host, err)
		}
		if _, err := outer.DialContext(context.Background(), "tcp", host+":443"); !errors.Is(err, errOuterDNSStrictModeFailed) {
			t.Fatalf("R2-CO-03 regression: DialContext did not fail closed under strict_mode for %q: %v", host, err)
		}
	}
}

func TestCycle2StripDNSIPv6RecordsPreservesCompressedPointers(t *testing.T) {
	// R2-CO-09: Build a multi-RR compressed DNS response where:
	//   - Answer 1: CNAME www.example.com (0xC00C) -> edge.cdn.example.com (compressed tail -> example.com)
	//   - Answer 2: AAAA with a NEW uncompressed owner name "v6only.edge.cdn.example.com" (REMOVED!)
	//   - Answer 3: HTTPS with owner pointer into Answer 1's RDATA + ipv6hint (SHRUNK!)
	//   - Answer 4: A with owner pointer pointing DIRECTLY at Answer 2's removed owner name!
	//   - Additional 1: AAAA with new uncompressed owner "glue.cdn.example.com" (REMOVED!)
	//   - Additional 2: A with owner pointer pointing DIRECTLY into Additional 1's removed owner name!
	var msg []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0xCAFE)
	hdr[2] = 0x81 // QR=1, RD=1
	hdr[3] = 0x80 // RA=1, NOERROR
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], 4) // ANCOUNT=4 (CNAME, AAAA, HTTPS, A)
	binary.BigEndian.PutUint16(hdr[8:10], 0)
	binary.BigEndian.PutUint16(hdr[10:12], 2) // ARCOUNT=2 (AAAA glue, A glue)
	msg = append(msg, hdr...)

	// Question at offset 12: "www.example.com"
	// "www" is at offset 12 (4 bytes); "example.com" starts at offset 16!
	msg = append(msg, 3, 'w', 'w', 'w')
	exampleOff := len(msg) // 16
	msg = append(msg, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	msg = binary.BigEndian.AppendUint16(msg, 1) // QTYPE=A
	msg = binary.BigEndian.AppendUint16(msg, 1) // QCLASS=IN

	putPtr := func(off int) []byte {
		return []byte{byte(0xC0 | ((off >> 8) & 0x3F)), byte(off & 0xFF)}
	}
	appendRRHeader := func(rrType, rrClass uint16, ttl uint32, rdLen uint16) {
		msg = binary.BigEndian.AppendUint16(msg, rrType)
		msg = binary.BigEndian.AppendUint16(msg, rrClass)
		msg = binary.BigEndian.AppendUint32(msg, ttl)
		msg = binary.BigEndian.AppendUint16(msg, rdLen)
	}

	// Answer 1: CNAME www.example.com (ptr 12) -> edge.cdn.<ptr exampleOff>
	msg = append(msg, putPtr(12)...)
	cnameRData := append([]byte{4, 'e', 'd', 'g', 'e', 3, 'c', 'd', 'n'}, putPtr(exampleOff)...)
	appendRRHeader(5, 1, 120, uint16(len(cnameRData)))
	edgeOff := len(msg) // offset of "edge.cdn.example.com"
	msg = append(msg, cnameRData...)

	// Answer 2 (TO BE REMOVED): AAAA for "v6only.<ptr edgeOff>" -> 2606:2800:220:1::1
	v6OwnerOff := len(msg)
	msg = append(msg, 6, 'v', '6', 'o', 'n', 'l', 'y')
	msg = append(msg, putPtr(edgeOff)...)
	v6a := netip.MustParseAddr("2606:2800:220:1::1").As16()
	appendRRHeader(28, 1, 60, 16)
	msg = append(msg, v6a[:]...)

	// Answer 3 (TO BE SHRUNK): HTTPS for <ptr edgeOff> with target=<ptr edgeOff>, alpn="h2", ipv4hint, ipv6hint
	msg = append(msg, putPtr(edgeOff)...)
	var httpsRData []byte
	httpsRData = binary.BigEndian.AppendUint16(httpsRData, 1) // priority=1
	httpsRData = append(httpsRData, putPtr(edgeOff)...)       // compressed TargetName!
	httpsRData = append(httpsRData, 0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2')
	httpsRData = append(httpsRData, 0x00, 0x04, 0x00, 0x04, 93, 184, 216, 34)
	v6b := netip.MustParseAddr("2606:2800:220:1::2").As16()
	httpsRData = append(httpsRData, 0x00, 0x06, 0x00, 0x10)
	httpsRData = append(httpsRData, v6b[:]...)
	appendRRHeader(65, 1, 120, uint16(len(httpsRData)))
	msg = append(msg, httpsRData...)

	// Answer 4: A whose owner name points DIRECTLY into Answer 2's removed owner name (v6OwnerOff)!
	msg = append(msg, putPtr(v6OwnerOff)...)
	appendRRHeader(1, 1, 90, 4)
	msg = append(msg, 93, 184, 216, 34)

	// Additional 1 (TO BE REMOVED): AAAA glue for "glue.cdn.<ptr exampleOff>"
	glueOwnerOff := len(msg)
	msg = append(msg, 4, 'g', 'l', 'u', 'e', 3, 'c', 'd', 'n')
	msg = append(msg, putPtr(exampleOff)...)
	v6c := netip.MustParseAddr("2606:2800:220:1::3").As16()
	appendRRHeader(28, 1, 60, 16)
	msg = append(msg, v6c[:]...)

	// Additional 2: A glue whose owner name points DIRECTLY into Additional 1's removed owner name!
	msg = append(msg, putPtr(glueOwnerOff)...)
	appendRRHeader(1, 1, 60, 4)
	msg = append(msg, 93, 184, 216, 35)

	stripped := stripDNSIPv6Records(msg)

	// Ensure NO IPv6 bytes remain anywhere in stripped wire packet!
	for _, rawV6 := range [][16]byte{v6a, v6b, v6c} {
		if bytes.Contains(stripped, rawV6[:]) {
			t.Fatalf("R2-CO-09 regression: IPv6 bytes still present after stripDNSIPv6Records")
		}
	}

	// Strictly parse the ENTIRE rewritten DNS packet with RFC 1035 dnsmessage.Parser!
	var p dnsmessage.Parser
	hdrParsed, err := p.Start(stripped)
	if err != nil {
		t.Fatalf("R2-CO-09 regression: stripped DNS packet failed dnsmessage.Parser.Start: %v", err)
	}
	if hdrParsed.ID != 0xCAFE || !hdrParsed.Response {
		t.Fatalf("unexpected header: %+v", hdrParsed)
	}
	q, err := p.Question()
	if err != nil || q.Name.String() != "www.example.com." {
		t.Fatalf("Question parse failed: q=%+v err=%v", q, err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions: %v", err)
	}

	var gotCNAME, gotA, gotHTTPS bool
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("R2-CO-09 regression: AnswerHeader failed (corrupted compression pointer!): %v", err)
		}
		switch rh.Type {
		case dnsmessage.TypeAAAA:
			t.Fatalf("R2-CO-09 regression: AAAA record survived in Answer section: %+v", rh)
		case dnsmessage.TypeCNAME:
			cn, err := p.CNAMEResource()
			if err != nil {
				t.Fatalf("CNAMEResource failed: %v", err)
			}
			if rh.Name.String() != "www.example.com." || cn.CNAME.String() != "edge.cdn.example.com." {
				t.Fatalf("unexpected CNAME: %s -> %s", rh.Name, cn.CNAME)
			}
			gotCNAME = true
		case dnsmessage.TypeA:
			ar, err := p.AResource()
			if err != nil {
				t.Fatalf("AResource failed: %v", err)
			}
			if rh.Name.String() != "v6only.edge.cdn.example.com." || ar.A != [4]byte{93, 184, 216, 34} {
				t.Fatalf("unexpected Answer A: %s -> %v", rh.Name, ar.A)
			}
			gotA = true
		case dnsmessage.Type(65): // HTTPS
			if rh.Name.String() != "edge.cdn.example.com." {
				t.Fatalf("unexpected HTTPS owner: %s", rh.Name)
			}
			ur, err := p.UnknownResource()
			if err != nil {
				t.Fatalf("HTTPS UnknownResource failed: %v", err)
			}
			if !bytes.Contains(ur.Data, []byte{0x02, 'h', '2'}) || !bytes.Contains(ur.Data, []byte{93, 184, 216, 34}) {
				t.Fatalf("HTTPS alpn/ipv4hint lost after ipv6hint strip: %x", ur.Data)
			}
			gotHTTPS = true
		default:
			t.Fatalf("unexpected Answer RR type: %v", rh.Type)
		}
	}
	if !gotCNAME || !gotA || !gotHTTPS {
		t.Fatalf("missing expected Answer records: cname=%v a=%v https=%v", gotCNAME, gotA, gotHTTPS)
	}
	if err := p.SkipAllAuthorities(); err != nil {
		t.Fatalf("SkipAllAuthorities: %v", err)
	}
	var gotGlueA bool
	for {
		rh, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("R2-CO-09 regression: AdditionalHeader failed (corrupted compression pointer!): %v", err)
		}
		if rh.Type == dnsmessage.TypeAAAA {
			t.Fatalf("R2-CO-09 regression: AAAA glue survived in Additional section: %+v", rh)
		}
		ar, err := p.AResource()
		if err != nil {
			t.Fatalf("Additional AResource failed: %v", err)
		}
		if rh.Name.String() != "glue.cdn.example.com." || ar.A != [4]byte{93, 184, 216, 35} {
			t.Fatalf("unexpected Additional A glue: %s -> %v", rh.Name, ar.A)
		}
		gotGlueA = true
	}
	if !gotGlueA {
		t.Fatal("missing expected Additional A glue record")
	}
}
