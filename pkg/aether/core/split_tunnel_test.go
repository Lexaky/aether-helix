package core

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSplitRouterRulesAndOverrides(t *testing.T) {
	// 1. Disabled router always proxies everything.
	off := NewSplitRouter(Config{SplitTunnel: false})
	if off.Enabled() {
		t.Fatalf("expected disabled router")
	}
	for _, target := range []string{"gosuslugi.ru:443", "vk.com:443", "192.168.1.1:80", "127.0.0.1:8080"} {
		if got := off.MatchTarget(target); got != RouteProxy {
			t.Fatalf("disabled router MatchTarget(%q) = %s, want proxy", target, got)
		}
	}

	// 2. Enabled router with custom DirectDomains and ProxyDomains.
	r := NewSplitRouter(Config{
		SplitTunnel: true,
		DirectDomains: []string{
			"custom-direct.example",
			"203.0.113.42",
			"198.51.100.0/24",
		},
		ProxyDomains: []string{
			"force-vpn.ru",
			"sberbank.com", // override built-in direct domain
			"192.168.99.5", // override LAN IP
		},
	})
	if !r.Enabled() {
		t.Fatalf("expected enabled router")
	}

	directCases := []string{
		"gosuslugi.ru:443",
		"www.sberbank.ru:443",
		"ONLINE.SBERBANK.RU.:443",
		"sub.site.su:443",
		"xn--80ajghjnbf1ag.xn--p1ai:443", // .рф punycode
		"госуслуги.рф:443",
		"mos.moscow:443",
		"portal.tatar:443",
		"cloud.yandex:443",
		"vk.com:443",
		"api.vk.com:443",
		"tbank.com:443",
		"tinkoff.com:443",
		"ozon.com:443",
		"basket-01.wbcontent.net:443",
		"2gis.com:443",
		"habr.com:443",
		"yastatic.net:443",
		"localhost:8080",
		"router:80",
		"127.0.0.1:8080",
		"10.0.0.1:443",
		"100.64.1.2:443",
		"172.16.5.4:80",
		"192.168.1.1:80",
		"[::1]:8080",
		"[fc00::1]:443",
		"[fe80::1]:443",
		"sub.custom-direct.example:443",
		"203.0.113.42:443",
		"198.51.100.77:443",
	}
	for _, tc := range directCases {
		if got := r.MatchTarget(tc); got != RouteDirect {
			t.Errorf("MatchTarget(%q) = %s, want direct", tc, got)
		}
	}

	proxyCases := []string{
		"instagram.com:443",
		"www.youtube.com:443",
		"api.ipify.org:443",
		"ifconfig.me:443",
		"evil-vk.com:443",
		"notru.com:443",
		"t.me:443",
		"web.telegram.org:443",
		"cdn-telegram.org:443",
		"149.154.167.50:443",
		"91.108.56.130:443",
		"1.1.1.1:443",
		"8.8.8.8:53",
		// Explicit ProxyDomains overrides
		"force-vpn.ru:443",
		"api.force-vpn.ru:443",
		"sberbank.com:443",
		"192.168.99.5:443",
	}
	for _, tc := range proxyCases {
		if got := r.MatchTarget(tc); got != RouteProxy {
			t.Errorf("MatchTarget(%q) = %s, want proxy", tc, got)
		}
	}

	if !r.IsForceProxyIP(netip.MustParseAddr("149.154.167.50")) {
		t.Fatalf("expected Telegram IP to be force-proxy")
	}
	if r.IsForceProxyIP(netip.MustParseAddr("192.168.1.1")) {
		t.Fatalf("did not expect 192.168.1.1 to be force-proxy")
	}
}

func TestConfigSplitTunnelURIRoundTrip(t *testing.T) {
	cfg := DefaultConfig("203.0.113.10", "test-psk-1234567890")
	cfg.SplitTunnel = true
	cfg.DirectDomains = []string{"custom.test"}
	cfg.ProxyDomains = []string{"override.ru"}

	uri := cfg.ToURI()
	if !strings.Contains(uri, "split=1") {
		t.Fatalf("expected split=1 in URI, got %s", uri)
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if !parsed.SplitTunnel {
		t.Fatalf("expected parsed SplitTunnel=true")
	}
	if len(parsed.DirectDomains) != 1 || parsed.DirectDomains[0] != "custom.test" {
		t.Fatalf("DirectDomains mismatch: %+v", parsed.DirectDomains)
	}
	if len(parsed.ProxyDomains) != 1 || parsed.ProxyDomains[0] != "override.ru" {
		t.Fatalf("ProxyDomains mismatch: %+v", parsed.ProxyDomains)
	}

	// Explicit query ?split=0 overrides JSON field.
	disabledURI := strings.Replace(uri, "split=1", "split=0", 1)
	parsedOff, err := ParseURI(disabledURI)
	if err != nil {
		t.Fatalf("ParseURI split=0: %v", err)
	}
	if parsedOff.SplitTunnel {
		t.Fatalf("expected split=0 query to disable SplitTunnel")
	}
}

func TestClientEngineSplitTunnelDirectBypassSOCKS5AndHTTP(t *testing.T) {
	// CL-06 blocks loopback targets on local SOCKS5/HTTP proxies by default; opt in explicitly
	// for this loopback echo split-tunnel bypass test.
	prevPriv := AllowPrivateForTest.Swap(true)
	defer AllowPrivateForTest.Store(prevPriv)

	// Start a local TCP echo server (loopback IP -> matched as Direct when SplitTunnel=true).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Point ClientEngine at an unreachable server port so ANY tunneled attempt fails fast,
	// proving that SplitTunnel bypasses the Helix tunnel completely!
	eng := NewClientEngine()
	defer eng.Stop()
	if eng.Diag != nil {
		defer eng.Diag.Close()
	}

	cfg := DefaultConfig("127.0.0.1", "test-psk-split-tunnel-000000")
	cfg.TCPPort = 1
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	eng.mu.Lock()
	socksAddr := eng.socksLn.Addr().String()
	httpAddr := eng.httpLn.Addr().String()
	eng.mu.Unlock()

	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	// 1. Test SOCKS5 CONNECT to local loopback target -> Direct bypass succeeds!
	sc, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(sc, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v %x", err, authRep)
	}
	ip4 := net.ParseIP(echoHost).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(echoPort))
	_, _ = sc.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(sc, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 direct bypass connect failed: %v rep=%x", err, rep)
	}
	msg := "hello-split-socks5"
	_, _ = sc.Write([]byte(msg))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil || string(got) != msg {
		t.Fatalf("socks5 echo mismatch: got=%q err=%v", string(got), err)
	}
	_ = sc.Close()

	// 2. Test HTTP CONNECT to local loopback target -> Direct bypass succeeds!
	hc, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	defer hc.Close()
	_ = hc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(hc, "CONNECT "+echoLn.Addr().String()+" HTTP/1.1\r\nHost: "+echoLn.Addr().String()+"\r\n\r\n")
	br := bufio.NewReader(hc)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("http CONNECT direct bypass failed: line=%q err=%v", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	msg2 := "hello-split-http"
	_, _ = hc.Write([]byte(msg2))
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(br, got2); err != nil || string(got2) != msg2 {
		t.Fatalf("http echo mismatch: got=%q err=%v", string(got2), err)
	}
	_ = hc.Close()

	st := eng.Status()
	if !st.SplitTunnel || st.DirectConns < 2 {
		t.Fatalf("expected SplitTunnel=true and DirectConns>=2, got %+v", st)
	}
}

func TestSplitRouterNormalizationEdgeCasesDotsZonesCyrillic(t *testing.T) {
	r := NewSplitRouter(Config{SplitTunnel: true})

	// 1. Multiple trailing dots must NOT bypass ForceProxy or Direct domain matching (M-24 / F-15).
	for _, fp := range []string{"telegram.org..", "telegram.org...", "web.telegram.org..:443", "t.me....:443"} {
		if !r.IsForceProxyDomain(fp) {
			t.Errorf("IsForceProxyDomain(%q) = false, want true", fp)
		}
		if got := r.MatchTarget(fp); got != RouteProxy {
			t.Errorf("MatchTarget(%q) = %s, want proxy", fp, got)
		}
	}
	for _, dir := range []string{"vk.com..", "api.vk.com...:443", "gosuslugi.ru..:443", "ONLINE.SBERBANK.RU..."} {
		if got := r.MatchTarget(dir); got != RouteDirect {
			t.Errorf("MatchTarget(%q) = %s, want direct", dir, got)
		}
	}

	// 2. IPv6 zone IDs (fe80::1%eth0) must be stripped before prefix checks (M-24 / F-15).
	zonedLinkLocal := netip.MustParseAddr("fe80::1%eth0")
	if got := r.MatchIP(zonedLinkLocal); got != RouteDirect {
		t.Errorf("MatchIP(fe80::1%%eth0) = %s, want direct", got)
	}
	for _, z := range []string{"fe80::1%eth0", "[fe80::1%eth0]:443", "[fe80::abcd%wlan0]:80", "fc00::1%lo"} {
		if got := r.MatchTarget(z); got != RouteDirect {
			t.Errorf("MatchTarget(%q) = %s, want direct", z, got)
		}
	}

	// 3. UTF-8 Cyrillic TLDs must match alongside punycode equivalents (M-24 / F-15).
	for _, cyr := range []string{
		"mos.москва:443",
		"ПОРТАЛ.МОСКВА:443",
		"сайт.рус:443",
		"портал.дети:443",
		"магазин.онлайн:443",
		"госуслуги.рф:443",
		"mos.xn--80adxhks:443",
		"site.xn--p1acf:443",
		"kids.xn--d1acj3b:443",
		"shop.xn--80asehdb:443",
	} {
		if got := r.MatchTarget(cyr); got != RouteDirect {
			t.Errorf("MatchTarget(%q) = %s, want direct", cyr, got)
		}
	}
}
