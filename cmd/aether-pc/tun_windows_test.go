//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"proto-lab/pkg/aether/core"
)

func anyPrefixContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func TestBuildTunRouteExclusionsServerIPLiteralAndZeroLoop(t *testing.T) {
	// 1. SplitTunnel enabled: server IP + LAN + loopback + custom direct CIDR must be excluded
	cfg := core.DefaultConfig("203.0.113.10", "test-psk")
	cfg.SplitTunnel = true
	cfg.DirectDomains = []string{"198.51.100.0/24", "149.154.167.50"} // Telegram IP must NOT be excluded!

	excl, err := buildTunRouteExclusions(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("buildTunRouteExclusions: %v", err)
	}
	if len(excl.ServerAddrs) != 1 || excl.ServerAddrs[0] != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("unexpected ServerAddrs: %v", excl.ServerAddrs)
	}

	// Verify against sing-tun's real BuildAutoRouteRanges(false) without touching host routes.
	tunOpts := tun.Options{
		AutoRoute:                true,
		Inet4Address:             []netip.Prefix{tunIPv4Prefix},
		Inet6Address:             []netip.Prefix{tunIPv6Prefix},
		Inet4RouteExcludeAddress: excl.Inet4,
		Inet6RouteExcludeAddress: excl.Inet6,
	}
	ranges, err := tunOpts.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatalf("BuildAutoRouteRanges: %v", err)
	}

	mustExclude := []string{
		"203.0.113.10",   // VPS server IP (CRITICAL: zero routing loop)
		"127.0.0.1",     // loopback (Web UI, SOCKS5, HTTP)
		"169.254.10.20", // APIPA link-local
		"224.0.0.251",   // mDNS multicast
		"10.0.0.1",      // RFC1918 LAN
		"172.16.12.34",  // RFC1918 LAN
		"192.168.1.1",   // RFC1918 LAN
		"100.64.5.5",    // CGNAT
		"198.51.100.42", // custom DirectDomains CIDR
		"::1",           // IPv6 loopback
		"fe80::1",       // IPv6 link-local
		"fd12:3456::1",  // IPv6 ULA LAN
	}
	for _, s := range mustExclude {
		ip := netip.MustParseAddr(s)
		if anyPrefixContains(ranges, ip) {
			t.Errorf("TUN auto-routes MUST exclude %s, but it matched a TUN route", s)
		}
		if !excl.Contains(ip) {
			t.Errorf("excl.Contains(%s) = false, want true", s)
		}
	}

	mustTunnel := []string{
		"1.1.1.1",
		"8.8.8.8",
		"149.154.167.50", // Telegram ForceProxy IP (must stay tunneled even if listed in DirectDomains!)
		"2606:4700:4700::1111",
	}
	for _, s := range mustTunnel {
		ip := netip.MustParseAddr(s)
		if !anyPrefixContains(ranges, ip) {
			t.Errorf("TUN auto-routes MUST cover %s, but it was excluded", s)
		}
	}

	// 2. SplitTunnel disabled: VPS IP & loopback still excluded, LAN routed through TUN
	cfgNoSplit := core.DefaultConfig("203.0.113.10", "test-psk")
	cfgNoSplit.SplitTunnel = false
	exclNoSplit, err := buildTunRouteExclusions(context.Background(), cfgNoSplit, nil)
	if err != nil {
		t.Fatalf("buildTunRouteExclusions (no split): %v", err)
	}
	tunOptsNoSplit := tun.Options{
		AutoRoute:                true,
		Inet4Address:             []netip.Prefix{tunIPv4Prefix},
		Inet4RouteExcludeAddress: exclNoSplit.Inet4,
	}
	rangesNoSplit, err := tunOptsNoSplit.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatalf("BuildAutoRouteRanges (no split): %v", err)
	}
	if anyPrefixContains(rangesNoSplit, netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("VPS IP leaked into TUN routes when SplitTunnel=false")
	}
	if anyPrefixContains(rangesNoSplit, netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("loopback leaked into TUN routes when SplitTunnel=false")
	}
	if !anyPrefixContains(rangesNoSplit, netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("expected 192.168.1.1 to be covered when SplitTunnel=false")
	}

	// 3. Whitelist Mail Drafts mode: IMAP server IP must be excluded so outer IMAP never loops into TUN.
	cfgMail := core.DefaultConfig("", "test-psk")
	cfgMail.Carrier = core.CarrierMail
	cfgMail.MailProvider = "yandex"
	exclMail, err := buildTunRouteExclusions(context.Background(), cfgMail, func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "imap.yandex.ru" {
			return nil, fmt.Errorf("expected imap.yandex.ru, got %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("77.88.21.125")}, nil
	})
	if err != nil {
		t.Fatalf("buildTunRouteExclusions (mail): %v", err)
	}
	if !exclMail.Contains(netip.MustParseAddr("77.88.21.125")) {
		t.Fatal("mail IMAP server IP 77.88.21.125 must be excluded from WinTun routes")
	}
}

func TestBuildTunRouteExclusionsHostnameResolutionAndErrors(t *testing.T) {
	cfg := core.DefaultConfig("vpn.example.net", "test-psk")
	cfg.SplitTunnel = true

	mockResolver := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "vpn.example.net" {
			return nil, errors.New("unexpected host")
		}
		return []netip.Addr{
			netip.MustParseAddr("203.0.113.10"),
			netip.MustParseAddr("203.0.113.11"),
			netip.MustParseAddr("2001:db8:1::42"),
		}, nil
	}
	excl, err := buildTunRouteExclusions(context.Background(), cfg, mockResolver)
	if err != nil {
		t.Fatalf("buildTunRouteExclusions hostname: %v", err)
	}
	if len(excl.ServerAddrs) != 3 {
		t.Fatalf("expected 3 resolved server addrs, got %v", excl.ServerAddrs)
	}
	tunOpts := tun.Options{
		AutoRoute:                true,
		Inet4Address:             []netip.Prefix{tunIPv4Prefix},
		Inet6Address:             []netip.Prefix{tunIPv6Prefix},
		Inet4RouteExcludeAddress: excl.Inet4,
		Inet6RouteExcludeAddress: excl.Inet6,
	}
	ranges, err := tunOpts.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatalf("BuildAutoRouteRanges: %v", err)
	}
	for _, s := range []string{"203.0.113.10", "203.0.113.11", "2001:db8:1::42"} {
		if anyPrefixContains(ranges, netip.MustParseAddr(s)) {
			t.Errorf("resolved server IP %s must be excluded from TUN routes", s)
		}
	}

	// Empty host -> error
	if _, err := buildTunRouteExclusions(context.Background(), core.Config{}, mockResolver); err == nil {
		t.Fatal("expected error for empty ServerHost")
	}

	// Resolver error -> error (refuse to start TUN without excluding server IP!)
	failResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return nil, errors.New("dns offline")
	}
	if _, err := buildTunRouteExclusions(context.Background(), cfg, failResolver); err == nil {
		t.Fatal("expected error when ServerHost DNS resolution fails")
	}

	// Empty resolved IP list -> error
	emptyResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return nil, nil
	}
	if _, err := buildTunRouteExclusions(context.Background(), cfg, emptyResolver); err == nil {
		t.Fatal("expected error when ServerHost resolves to zero IPs")
	}
}

func TestDecideFlowActionAndRoutingHelpers(t *testing.T) {
	// UDP/53 -> always HijackDNS
	if got := decideFlowAction(uint8(header.UDPProtocolNumber), 53, true); got != tun.ActionHijackDNS {
		t.Fatalf("UDP/53 (relay=true): got %v, want ActionHijackDNS", got)
	}
	if got := decideFlowAction(uint8(header.UDPProtocolNumber), 53, false); got != tun.ActionHijackDNS {
		t.Fatalf("UDP/53 (relay=false): got %v, want ActionHijackDNS", got)
	}
	// UDP/443 (QUIC) -> ALWAYS Reject (ICMP Port Unreachable for fast browser TCP fallback)
	if got := decideFlowAction(uint8(header.UDPProtocolNumber), 443, true); got != tun.ActionReject {
		t.Fatalf("UDP/443 QUIC (relay=true): got %v, want ActionReject", got)
	}
	if got := decideFlowAction(uint8(header.UDPProtocolNumber), 443, false); got != tun.ActionReject {
		t.Fatalf("UDP/443 QUIC (relay=false): got %v, want ActionReject", got)
	}
	// Non-443/non-53 UDP -> Accept when UDP relay enabled, Reject when disabled
	for _, port := range []uint16{3478, 50000, 596, 19302} {
		if got := decideFlowAction(uint8(header.UDPProtocolNumber), port, true); got != tun.ActionAccept {
			t.Errorf("UDP/%d (relay=true): got %v, want ActionAccept", port, got)
		}
		if got := decideFlowAction(uint8(header.UDPProtocolNumber), port, false); got != tun.ActionReject {
			t.Errorf("UDP/%d (relay=false): got %v, want ActionReject", port, got)
		}
	}
	// TCP + ICMP -> Accept
	if got := decideFlowAction(uint8(header.TCPProtocolNumber), 443, false); got != tun.ActionAccept {
		t.Fatalf("TCP/443: got %v, want ActionAccept", got)
	}
	if got := decideFlowAction(uint8(header.ICMPv4ProtocolNumber), 0, false); got != tun.ActionAccept {
		t.Fatalf("ICMPv4: got %v, want ActionAccept", got)
	}
	if got := decideFlowAction(uint8(header.ICMPv6ProtocolNumber), 0, false); got != tun.ActionAccept {
		t.Fatalf("ICMPv6: got %v, want ActionAccept", got)
	}

	// TCP & UDP split-tunnel routing decisions
	cfg := core.DefaultConfig("203.0.113.10", "psk")
	cfg.SplitTunnel = true
	sr := core.NewSplitRouter(cfg)
	directIPs := newDirectIPTable()
	ruIP := netip.MustParseAddr("87.240.132.72")
	tgIP := netip.MustParseAddr("149.154.167.50")
	lanIP := netip.MustParseAddr("192.168.1.50")
	directIPs.MarkDirect([]netip.Addr{ruIP, tgIP}, 60*time.Second, sr)

	if directIPs.Contains(tgIP) {
		t.Fatal("ForceProxy Telegram IP must NEVER be added to directIPTable")
	}
	if !directIPs.Contains(ruIP) {
		t.Fatal("expected RU IP to be stored in directIPTable")
	}
	if got := decideTCPRoute(sr, directIPs, lanIP, ""); got != core.RouteDirect {
		t.Errorf("LAN TCP route: got %v, want direct", got)
	}
	if got := decideTCPRoute(sr, directIPs, tgIP, "vk.com"); got != core.RouteProxy {
		t.Errorf("Telegram IP TCP route must always be proxy even with RU SNI, got %v", got)
	}
	if got := decideTCPRoute(sr, directIPs, netip.MustParseAddr("1.1.1.1"), "online.sberbank.ru"); got != core.RouteDirect {
		t.Errorf("sberbank.ru SNI route: got %v, want direct", got)
	}
	if got := decideTCPRoute(sr, directIPs, netip.MustParseAddr("1.1.1.1"), "www.instagram.com"); got != core.RouteProxy {
		t.Errorf("instagram.com SNI route: got %v, want proxy", got)
	}
	if got := decideTCPRoute(sr, directIPs, ruIP, ""); got != core.RouteDirect {
		t.Errorf("DNS-learned RU IP without SNI: got %v, want direct", got)
	}
	if got := decideUDPRoute(sr, directIPs, lanIP); got != core.RouteDirect {
		t.Errorf("LAN UDP route: got %v, want direct", got)
	}
	if got := decideUDPRoute(sr, directIPs, tgIP); got != core.RouteProxy {
		t.Errorf("Telegram UDP route: got %v, want proxy", got)
	}

	directIPs.Unmark([]netip.Addr{ruIP})
	if got := decideTCPRoute(sr, directIPs, ruIP, ""); got != core.RouteProxy {
		t.Errorf("unmarked RU IP without SNI: got %v, want proxy", got)
	}
}

func buildTestDNSQuery(txid uint16, qname string, qtype uint16) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, txid)
	b = append(b, 0x01, 0x00) // RD=1
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	for _, lbl := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		b = append(b, byte(len(lbl)))
		b = append(b, lbl...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	return b
}

func buildTestDNSResponse(query []byte, ip4 [4]byte, ttl uint32, truncated bool) []byte {
	resp := append([]byte(nil), query...)
	resp[2] = 0x81 // QR=1, RD=1
	if truncated {
		resp[2] |= 0x02 // TC=1
	}
	resp[3] = 0x80                           // RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	// Answer: pointer to offset 12, TYPE=A, CLASS=IN, TTL, RDLEN=4, RDATA
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, ttl)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, ip4[:]...)
	return resp
}

func TestDNSWireParsingCacheAndDirectQuery(t *testing.T) {
	q1 := buildTestDNSQuery(0x1234, "Online.SberBank.RU", 1)
	if got := parseDNSQuestionName(q1); got != "online.sberbank.ru" {
		t.Fatalf("parseDNSQuestionName: got %q, want %q", got, "online.sberbank.ru")
	}
	r1 := buildTestDNSResponse(q1, [4]byte{194, 54, 14, 131}, 120, false)
	ips, ttl := extractDNSAnswerIPs(r1)
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("194.54.14.131") || ttl != 120*time.Second {
		t.Fatalf("extractDNSAnswerIPs: got ips=%v ttl=%v", ips, ttl)
	}

	// Cache normalizes case & rewrites TXID; rejects truncated TC=1 responses
	cache := newDNSCache()
	rTrunc := buildTestDNSResponse(q1, [4]byte{194, 54, 14, 131}, 120, true)
	cache.put(q1, rTrunc)
	if _, hit := cache.get(q1); hit {
		t.Fatal("dnsCache must NOT cache truncated (TC=1) responses")
	}

	cache.put(q1, r1)
	q2 := buildTestDNSQuery(0xABCD, "online.sberbank.ru", 1)
	cached, hit := cache.get(q2)
	if !hit {
		t.Fatal("expected dnsCache hit for case-normalized QNAME")
	}
	if binary.BigEndian.Uint16(cached[:2]) != 0xABCD {
		t.Fatalf("dnsCache TXID mismatch: got 0x%04x, want 0xABCD", binary.BigEndian.Uint16(cached[:2]))
	}

	// Local mock UDP DNS server to verify directUDPDNSQueryWithDialer
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		reply := buildTestDNSResponse(buf[:n], [4]byte{77, 88, 55, 66}, 60, false)
		_, _ = pc.WriteTo(reply, addr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gotResp, err := directUDPDNSQueryWithDialer(ctx, q2, []string{pc.LocalAddr().String()}, nil)
	if err != nil {
		t.Fatalf("directUDPDNSQueryWithDialer: %v", err)
	}
	gotIPs, _ := extractDNSAnswerIPs(gotResp)
	if len(gotIPs) != 1 || gotIPs[0] != netip.MustParseAddr("77.88.55.66") {
		t.Fatalf("unexpected direct UDP DNS answer: %v", gotIPs)
	}

	// Persistent DNS-over-TCP mux over in-memory net.Pipe + instant Reset
	tunnel := newPersistentDNSTunnel(func(_ context.Context, _ string) (io.ReadWriteCloser, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var hdr [2]byte
			for {
				if _, err := io.ReadFull(c2, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				rep := buildTestDNSResponse(req, [4]byte{93, 184, 216, 34}, 90, false)
				frame := make([]byte, 2+len(rep))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(rep)))
				copy(frame[2:], rep)
				if _, err := c2.Write(frame); err != nil {
					return
				}
			}
		}()
		return c1, nil
	}, []string{"1.1.1.1:53"}, 2*time.Second)
	defer tunnel.Reset()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			q := buildTestDNSQuery(0x3000+id, "example.com", 1)
			resp, err := tunnel.QueryContext(context.Background(), q)
			if err != nil {
				t.Errorf("QueryContext(%d): %v", id, err)
				return
			}
			if binary.BigEndian.Uint16(resp[:2]) != 0x3000+id {
				t.Errorf("TXID mismatch for %d", id)
			}
		}(uint16(i))
	}
	wg.Wait()
}

func buildTestTLSClientHello(sni string) []byte {
	var ext []byte
	if sni != "" {
		// server_name extension (0x0000)
		nameBytes := []byte(sni)
		listLen := 3 + len(nameBytes)
		extBody := make([]byte, 0, 2+listLen)
		extBody = binary.BigEndian.AppendUint16(extBody, uint16(listLen))
		extBody = append(extBody, 0x00) // host_name
		extBody = binary.BigEndian.AppendUint16(extBody, uint16(len(nameBytes)))
		extBody = append(extBody, nameBytes...)

		ext = binary.BigEndian.AppendUint16(ext, 0x0000)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(extBody)))
		ext = append(ext, extBody...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)          // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session_id len 0
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, 0x1301) // cipher suite
	body = append(body, 0x01, 0x00)                    // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestPeekClientHelloSNIAndReplay(t *testing.T) {
	ch := buildTestTLSClientHello("Online.Sberbank.RU")
	trailing := []byte("EXTRA_PAYLOAD_AFTER_CH")
	full := append(append([]byte(nil), ch...), trailing...)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Write in 2 chunks to exercise partial-read accumulation
		_, _ = c2.Write(full[:7])
		_, _ = c2.Write(full[7:])
		_ = c2.Close()
	}()

	sni, wrapped, err := peekClientHelloSNI(c1, time.Second)
	if err != nil {
		t.Fatalf("peekClientHelloSNI: %v", err)
	}
	if sni != "online.sberbank.ru" {
		t.Fatalf("got SNI %q, want %q", sni, "online.sberbank.ru")
	}
	gotAll, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatalf("ReadAll(wrapped): %v", err)
	}
	if !bytes.Equal(gotAll, full) {
		t.Fatalf("replayed bytes mismatch: got %d bytes, want %d bytes", len(gotAll), len(full))
	}

	// Non-TLS plaintext must stop peeking immediately and replay all bytes cleanly.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	plain := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	go func() {
		_, _ = p2.Write(plain)
		_ = p2.Close()
	}()
	sni2, wrapped2, err := peekClientHelloSNI(p1, time.Second)
	if err != nil {
		t.Fatalf("peekClientHelloSNI plaintext: %v", err)
	}
	if sni2 != "" {
		t.Fatalf("expected empty SNI for HTTP plaintext, got %q", sni2)
	}
	gotPlain, err := io.ReadAll(wrapped2)
	if err != nil || !bytes.Equal(gotPlain, plain) {
		t.Fatalf("plaintext replay mismatch: err=%v got=%q", err, string(gotPlain))
	}
}

func TestWindowsTunNoAdminErrorAndWintunDLLLookup(t *testing.T) {
	orig := isElevatedFn
	isElevatedFn = func() bool { return false }
	t.Cleanup(func() { isElevatedFn = orig })

	eng := core.NewClientEngine()
	t.Cleanup(func() {
		eng.Stop()
		if eng.Diag != nil {
			eng.Diag.Close()
		}
	})
	tm := newTunManager(eng)
	cfg := core.DefaultConfig("203.0.113.10", "test-psk")

	err := tm.Start(cfg)
	if err == nil {
		t.Fatal("expected error when starting Windows TUN without Administrator privileges")
	}
	if !strings.Contains(err.Error(), "Администратора") || !strings.Contains(err.Error(), "wintun.dll") {
		t.Fatalf("expected helpful Russian admin + wintun.dll error, got: %q", err.Error())
	}
	if tm.Active() {
		t.Fatal("TUN must NOT be active after failed privilege check")
	}
	// Stop must be safe and idempotent even when never started.
	tm.Stop()
	tm.Stop()

	// Verify external wintun.dll discovery helper (exe dir prioritized over System32).
	dirExe := t.TempDir()
	dirSys := t.TempDir()
	if got := findWintunDLL(dirExe, dirSys); got != "" {
		t.Fatalf("expected empty when missing, got %q", got)
	}
	sysDLL := filepath.Join(dirSys, "wintun.dll")
	if err := os.WriteFile(sysDLL, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := findWintunDLL(dirExe, dirSys); got != sysDLL {
		t.Fatalf("expected System32 wintun.dll %q, got %q", sysDLL, got)
	}
	exeDLL := filepath.Join(dirExe, "wintun.dll")
	if err := os.WriteFile(exeDLL, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := findWintunDLL(dirExe, dirSys); got != exeDLL {
		t.Fatalf("expected exe-dir wintun.dll %q to take precedence, got %q", exeDLL, got)
	}
}

type mockSingPacketConn struct {
	mu          sync.Mutex
	readAdvance int // simulate sing-tun leaving non-zero b.Start() before payload
	inPkts      []struct {
		data []byte
		dst  M.Socksaddr
	}
	outPkts []struct {
		data     []byte
		src      M.Socksaddr
		headroom int
	}
	closed bool
}

var _ N.PacketConn = (*mockSingPacketConn)(nil)

func (m *mockSingPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || len(m.inPkts) == 0 {
		return M.Socksaddr{}, io.EOF
	}
	p := m.inPkts[0]
	m.inPkts = m.inPkts[1:]
	if m.readAdvance > 0 {
		b.Advance(m.readAdvance)
	}
	_, err := b.Write(p.data)
	return p.dst, err
}

func (m *mockSingPacketConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return io.ErrClosedPipe
	}
	m.outPkts = append(m.outPkts, struct {
		data     []byte
		src      M.Socksaddr
		headroom int
	}{data: append([]byte(nil), b.Bytes()...), src: dst, headroom: b.Start()})
	return nil
}

func (m *mockSingPacketConn) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func (m *mockSingPacketConn) LocalAddr() net.Addr              { return nil }
func (m *mockSingPacketConn) RemoteAddr() net.Addr             { return nil }
func (m *mockSingPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockSingPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockSingPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSingPacketRelayAdapter(t *testing.T) {
	mc := &mockSingPacketConn{}
	mc.inPkts = append(mc.inPkts, struct {
		data []byte
		dst  M.Socksaddr
	}{
		data: []byte("ping-udp"),
		dst:  M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:3478")),
	})

	relay := &singPacketRelay{conn: mc}
	var readBuf [64]byte
	n, dst, err := relay.ReadPacket(readBuf[:])
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if string(readBuf[:n]) != "ping-udp" {
		t.Fatalf("unexpected payload %q", string(readBuf[:n]))
	}
	if ap, ok := dst.AddrPort(); !ok || ap != netip.MustParseAddrPort("1.1.1.1:3478") {
		t.Fatalf("unexpected dst %+v", dst)
	}

	replySrc := core.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:3478"))
	if err := relay.WritePacket([]byte("pong-udp"), replySrc); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	if len(mc.outPkts) != 1 || string(mc.outPkts[0].data) != "pong-udp" || mc.outPkts[0].src.AddrPort() != netip.MustParseAddrPort("1.1.1.1:3478") {
		t.Fatalf("unexpected outPkts: %+v", mc.outPkts)
	}
	if err := relay.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestAppStateTunWindowsElevationHandling(t *testing.T) {
	origElev := isElevatedFn
	isElevatedFn = func() bool { return false }
	t.Cleanup(func() { isElevatedFn = origElev })

	app := newTestPCApp(t)

	// 1. ToggleTUN(true) without Administrator privileges -> helpful Russian admin+wintun error (no host route touch!)
	err := app.ToggleTUN(true)
	if err == nil {
		t.Fatalf("ToggleTUN(true) without admin succeeded unexpectedly")
	}
	if !strings.Contains(err.Error(), "Администратора") || !strings.Contains(err.Error(), "wintun.dll") {
		t.Fatalf("expected Russian admin+wintun error message, got: %q", err.Error())
	}

	// 2. ToggleTUN(true) when elevated but engine stopped -> clear error (does NOT touch host routes!)
	isElevatedFn = func() bool { return true }
	err = app.ToggleTUN(true)
	if err == nil {
		t.Fatalf("ToggleTUN(true) while engine stopped succeeded unexpectedly")
	}
	if !strings.Contains(err.Error(), "подключитесь") {
		t.Fatalf("expected connect-first Russian error, got: %q", err.Error())
	}
	if app.tun().Active() {
		t.Fatalf("TUN must remain inactive after rejected start")
	}
}

// ---- v7.5 Windows PC Tests (M-11, M-12, M-13, M-23, M-24) ----

type mockSysProxyStore struct {
	mu          sync.Mutex
	state       sysProxyRegState
	notifyCount int
}

func (m *mockSysProxyStore) Read() (sysProxyRegState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}

func (m *mockSysProxyStore) Write(state sysProxyRegState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = state
	return nil
}

func (m *mockSysProxyStore) Notify() {
	m.mu.Lock()
	m.notifyCount++
	m.mu.Unlock()
}

func TestSysProxyOverrideFullRFC1918Coverage(t *testing.T) {
	required := []string{"localhost", "127.*", "10.*", "192.168.*", "<local>"}
	for oct := 16; oct <= 31; oct++ {
		required = append(required, fmt.Sprintf("172.%d.*", oct))
	}
	parts := make(map[string]bool)
	for _, p := range strings.Split(defaultSysProxyOverride, ";") {
		parts[strings.TrimSpace(p)] = true
	}
	for _, want := range required {
		if !parts[want] {
			t.Errorf("defaultSysProxyOverride missing required RFC1918/local bypass %q (got %q)", want, defaultSysProxyOverride)
		}
	}
}

func TestSysProxyBackupRestoreAndCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	backupPath := filepath.Join(dir, "sysproxy_backup.json")

	// 1. Pre-existing corporate proxy is backed up, replaced, preserved across re-enable, and restored on disable.
	origCorp := sysProxyRegState{
		ProxyEnable:      1,
		HasProxyEnable:   true,
		ProxyServer:      "corp-proxy.internal:8080",
		HasProxyServer:   true,
		ProxyOverride:    "*.corp.internal;localhost",
		HasProxyOverride: true,
	}
	store := &mockSysProxyStore{state: origCorp}

	if err := setSystemProxyWithStore(store, true, "127.0.0.1:10809", backupPath); err != nil {
		t.Fatalf("enable sysproxy: %v", err)
	}
	if store.state.ProxyEnable != 1 || store.state.ProxyServer != "127.0.0.1:10809" || store.state.ProxyOverride != defaultSysProxyOverride {
		t.Fatalf("unexpected enabled state: %+v", store.state)
	}
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected sysproxy_backup.json to exist: %v", err)
	}

	// Re-enabling with a different port must NOT clobber Original corporate proxy in backup.
	if err := setSystemProxyWithStore(store, true, "127.0.0.1:10819", backupPath); err != nil {
		t.Fatalf("re-enable sysproxy: %v", err)
	}
	if store.state.ProxyServer != "127.0.0.1:10819" {
		t.Fatalf("expected updated ProxyServer 127.0.0.1:10819, got %q", store.state.ProxyServer)
	}

	// Clean disable restores original corporate proxy and deletes backup file.
	if err := setSystemProxyWithStore(store, false, "", backupPath); err != nil {
		t.Fatalf("disable sysproxy: %v", err)
	}
	if store.state != origCorp {
		t.Fatalf("restored state mismatch: got %+v, want %+v", store.state, origCorp)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected sysproxy_backup.json removed on disable, stat err=%v", err)
	}

	// 2. Unclean crash with backup file present -> RecoverStaleSystemProxy restores original settings.
	origEmpty := sysProxyRegState{
		ProxyEnable:    0,
		HasProxyEnable: true,
	}
	store2 := &mockSysProxyStore{state: origEmpty}
	if err := setSystemProxyWithStore(store2, true, "127.0.0.1:10809", backupPath); err != nil {
		t.Fatalf("enable before crash: %v", err)
	}
	// Simulate process kill (no disable call!) -> next startup runs recovery.
	recovered, detail, err := recoverStaleSystemProxyWithStore(store2, backupPath, "127.0.0.1:10809")
	if err != nil || !recovered || detail == "" {
		t.Fatalf("expected crash recovery from backup: recovered=%v detail=%q err=%v", recovered, detail, err)
	}
	if store2.state != origEmpty {
		t.Fatalf("expected original empty proxy restored after crash, got %+v", store2.state)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after recovery")
	}

	// 3. Unclean crash WITHOUT backup file (e.g. legacy v7.4 crash) pointing at Aether loopback -> disables stale proxy.
	store3 := &mockSysProxyStore{
		state: sysProxyRegState{
			ProxyEnable:    1,
			HasProxyEnable: true,
			ProxyServer:    "127.0.0.1:10809",
			HasProxyServer: true,
		},
	}
	recovered, _, err = recoverStaleSystemProxyWithStore(store3, backupPath, "127.0.0.1:10809")
	if err != nil || !recovered {
		t.Fatalf("expected stale loopback proxy recovery without backup: recovered=%v err=%v", recovered, err)
	}
	if store3.state.ProxyEnable != 0 {
		t.Fatalf("expected ProxyEnable=0 after stale recovery, got %d", store3.state.ProxyEnable)
	}

	// 4. Unrelated third-party local proxy (e.g. 127.0.0.1:7890) without backup MUST NOT be touched!
	store4 := &mockSysProxyStore{
		state: sysProxyRegState{
			ProxyEnable:    1,
			HasProxyEnable: true,
			ProxyServer:    "127.0.0.1:7890",
			HasProxyServer: true,
		},
	}
	recovered, _, err = recoverStaleSystemProxyWithStore(store4, backupPath, "127.0.0.1:10809")
	if err != nil || recovered {
		t.Fatalf("unrelated proxy must NOT be modified: recovered=%v err=%v", recovered, err)
	}
	if store4.state.ProxyEnable != 1 || store4.state.ProxyServer != "127.0.0.1:7890" {
		t.Fatalf("unrelated proxy was clobbered: %+v", store4.state)
	}
}

func buildTestMixedDNSResponse(query []byte, ip4 [4]byte, ip6 [16]byte, ttl uint32) []byte {
	resp := append([]byte(nil), query...)
	resp[2] = 0x81                           // QR=1, RD=1
	resp[3] = 0x80                           // RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 2) // ANCOUNT=2 (A + AAAA)

	// Answer 1: A record with compression pointer to question name at offset 12
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, 1) // A
	resp = binary.BigEndian.AppendUint16(resp, 1) // IN
	resp = binary.BigEndian.AppendUint32(resp, ttl)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, ip4[:]...)

	// Answer 2: AAAA record with compression pointer to offset 12
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, 28) // AAAA
	resp = binary.BigEndian.AppendUint16(resp, 1)  // IN
	resp = binary.BigEndian.AppendUint32(resp, ttl)
	resp = binary.BigEndian.AppendUint16(resp, 16)
	resp = append(resp, ip6[:]...)
	return resp
}

func TestDNSAAAAFilteringWhenIPv6TunDisabled(t *testing.T) {
	// 1. Direct QTYPE=AAAA query -> synthesized NODATA (NOERROR, ANCOUNT=0) preserving TXID.
	qAAAA := buildTestDNSQuery(0x55AA, "dualstack.example.com", 28)
	if !isDNSAAAAQuery(qAAAA) {
		t.Fatal("expected isDNSAAAAQuery=true for QTYPE=28")
	}
	qA := buildTestDNSQuery(0x55AA, "dualstack.example.com", 1)
	if isDNSAAAAQuery(qA) {
		t.Fatal("expected isDNSAAAAQuery=false for QTYPE=1")
	}

	// End-to-end handleDNSPacket when ipv6Disabled=true MUST immediately reply with empty NOERROR
	// using a pooled buffer with FrontHeadroom >= tunPacketHeadroom.
	tm := newTunManager(nil)
	tm.ipv6Disabled.Store(true)
	mc := &mockSingPacketConn{}
	dst := M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53"))
	tm.handleDNSPacket(qAAAA, dst, mc)
	if len(mc.outPkts) != 1 {
		t.Fatalf("expected 1 synthesized NODATA DNS reply, got %d", len(mc.outPkts))
	}
	if mc.outPkts[0].headroom < tunPacketHeadroom {
		t.Fatalf("expected pooled DNS response headroom >= %d, got %d", tunPacketHeadroom, mc.outPkts[0].headroom)
	}
	reply := mc.outPkts[0].data
	if len(reply) < 12 || binary.BigEndian.Uint16(reply[:2]) != 0x55AA {
		t.Fatalf("TXID mismatch in synthesized AAAA NODATA reply")
	}
	if reply[2]&0x80 == 0 || reply[3]&0x0F != 0 {
		t.Fatalf("expected QR=1 NOERROR, got flags %02x %02x", reply[2], reply[3])
	}
	if an := binary.BigEndian.Uint16(reply[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0 in AAAA NODATA reply, got %d", an)
	}

	// 2. Mixed response containing BOTH A and AAAA -> stripDNSAAAARecords strips ONLY AAAA, preserving A!
	ip6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
	mixed := buildTestMixedDNSResponse(qA, [4]byte{1, 1, 1, 1}, ip6, 60)
	filtered, changed := stripDNSAAAARecords(mixed)
	if !changed {
		t.Fatal("expected stripDNSAAAARecords to report changed=true for mixed A+AAAA response")
	}
	if an := binary.BigEndian.Uint16(filtered[6:8]); an != 1 {
		t.Fatalf("expected ANCOUNT=1 after stripping AAAA, got %d", an)
	}
	ips, _ := extractDNSAnswerIPs(filtered)
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected only IPv4 1.1.1.1 after AAAA strip, got %v", ips)
	}

	// 3. Cached mixed A+AAAA response served via handleDNSPacket while ipv6Disabled=true also strips AAAA!
	tm.dns.put(qA, mixed)
	mc2 := &mockSingPacketConn{}
	tm.handleDNSPacket(qA, dst, mc2)
	if len(mc2.outPkts) != 1 {
		t.Fatalf("expected 1 cached DNS reply, got %d", len(mc2.outPkts))
	}
	gotIPs, _ := extractDNSAnswerIPs(mc2.outPkts[0].data)
	if len(gotIPs) != 1 || !gotIPs[0].Is4() || gotIPs[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("cached handleDNSPacket leaked AAAA record: got %v", gotIPs)
	}
}

func TestSingPacketRelayOffsetHeadroomFamilyAndJumboDrop(t *testing.T) {
	// 1. ReadPacket handles non-zero b.Start() (buffer offset advancement by sing-tun).
	mc := &mockSingPacketConn{readAdvance: 32}
	mc.inPkts = append(mc.inPkts, struct {
		data []byte
		dst  M.Socksaddr
	}{
		data: []byte("offset-payload-ok"),
		dst:  M.SocksaddrFromNetIP(netip.MustParseAddrPort("8.8.8.8:5353")),
	})
	relay4 := newSingPacketRelay(mc, 4, int(winTunMTU))
	readBuf := make([]byte, 256)
	n, dst, err := relay4.ReadPacket(readBuf)
	if err != nil {
		t.Fatalf("ReadPacket with b.Start()!=0: %v", err)
	}
	if string(readBuf[:n]) != "offset-payload-ok" || dst.Addr != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("offset ReadPacket corrupted payload=%q dst=%+v", string(readBuf[:n]), dst)
	}

	// 2. WritePacket reserves FrontHeadroom >= tunPacketHeadroom via pooled buf.NewSize.
	src4 := core.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.8.8:5353"))
	if err := relay4.WritePacket([]byte("hello-v4"), src4); err != nil {
		t.Fatalf("WritePacket v4: %v", err)
	}
	if len(mc.outPkts) != 1 || mc.outPkts[0].headroom < tunPacketHeadroom || string(mc.outPkts[0].data) != "hello-v4" {
		t.Fatalf("unexpected v4 outPkt: %+v", mc.outPkts)
	}

	// 3. Family mismatch: IPv6 reply on IPv4 flow MUST be dropped cleanly (nil error, 0 packets written).
	src6 := core.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700:4700::1111]:5353"))
	if err := relay4.WritePacket([]byte("bad-v6-on-v4"), src6); err != nil {
		t.Fatalf("IPv6 on IPv4 flow must drop cleanly with nil error, got %v", err)
	}
	if len(mc.outPkts) != 1 {
		t.Fatalf("IPv6 reply leaked into IPv4 TUN PacketConn!")
	}
	// Non-IP FQDN reply must also drop cleanly (nil error).
	if err := relay4.WritePacket([]byte("fqdn"), core.UDPAddrFromHostPort("example.com", 5353)); err != nil {
		t.Fatalf("FQDN reply must drop cleanly with nil error, got %v", err)
	}
	if len(mc.outPkts) != 1 {
		t.Fatalf("FQDN reply leaked into TUN PacketConn!")
	}

	// IPv4 reply on IPv6 flow MUST be dropped cleanly; IPv6 reply succeeds.
	mc6 := &mockSingPacketConn{}
	relay6 := newSingPacketRelay(mc6, 6, int(winTunMTU))
	if err := relay6.WritePacket([]byte("bad-v4-on-v6"), src4); err != nil {
		t.Fatalf("IPv4 on IPv6 flow must drop cleanly, got %v", err)
	}
	if len(mc6.outPkts) != 0 {
		t.Fatalf("IPv4 reply leaked into IPv6 TUN PacketConn!")
	}
	if err := relay6.WritePacket([]byte("good-v6"), src6); err != nil {
		t.Fatalf("WritePacket v6: %v", err)
	}
	if len(mc6.outPkts) != 1 || string(mc6.outPkts[0].data) != "good-v6" {
		t.Fatalf("expected valid IPv6 packet written, got %+v", mc6.outPkts)
	}

	// 4. Jumbo UDP payload > MTU-28 (IPv4) or > MTU-48 (IPv6) drops ONLY that single packet with nil error
	//    (never kills the UDP session via bridgeCancel), and subsequent packets continue normally!
	jumbo4 := make([]byte, int(winTunMTU)-27) // 8973 > 8972
	if err := relay4.WritePacket(jumbo4, src4); err != nil {
		t.Fatalf("jumbo IPv4 UDP must drop cleanly (nil error), got %v", err)
	}
	if len(mc.outPkts) != 1 {
		t.Fatalf("jumbo IPv4 UDP packet should have been dropped, got %d packets", len(mc.outPkts))
	}
	if err := relay4.WritePacket([]byte("still-alive-after-jumbo"), src4); err != nil {
		t.Fatalf("subsequent normal UDP packet failed after jumbo drop: %v", err)
	}
	if len(mc.outPkts) != 2 || string(mc.outPkts[1].data) != "still-alive-after-jumbo" {
		t.Fatalf("session did not survive jumbo drop: %+v", mc.outPkts)
	}

	jumbo6 := make([]byte, int(winTunMTU)-47) // 8953 > 8952
	if err := relay6.WritePacket(jumbo6, src6); err != nil {
		t.Fatalf("jumbo IPv6 UDP must drop cleanly (nil error), got %v", err)
	}
	if len(mc6.outPkts) != 1 {
		t.Fatalf("jumbo IPv6 UDP packet should have been dropped")
	}
}

type mockTunDevice struct {
	startErr error
	closed   atomic.Bool
}

func (m *mockTunDevice) Read([]byte) (int, error)  { return 0, io.EOF }
func (m *mockTunDevice) Write([]byte) (int, error) { return 0, io.EOF }
func (m *mockTunDevice) Close() error              { m.closed.Store(true); return nil }
func (m *mockTunDevice) Name() (string, error)     { return winTunName, nil }
func (m *mockTunDevice) Start() error              { return m.startErr }
func (m *mockTunDevice) UpdateRouteOptions(tun.Options) error {
	return nil
}

type mockTunStack struct {
	startErr error
	closed   atomic.Bool
}

func (m *mockTunStack) Start() error  { return m.startErr }
func (m *mockTunStack) Close() error  { m.closed.Store(true); return nil }
func (m *mockTunStack) ResetNetwork() {}

func TestWinTunStartIPv6AndWFPFallbacksAndWarnings(t *testing.T) {
	baseOpts := tun.Options{
		Name:         winTunName,
		MTU:          winTunMTU,
		Inet4Address: []netip.Prefix{tunIPv4Prefix},
		Inet6Address: []netip.Prefix{tunIPv6Prefix},
		AutoRoute:    true,
		StrictRoute:  true,
	}

	// Case 1: rawTun.Start() fails with an IPv6 error -> cleanly closes failed device/stack and retries IPv4-only!
	var firstDev *mockTunDevice
	var firstStack *mockTunStack
	calls := 0
	factoryIPv6StartFail := winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			calls++
			dev := &mockTunDevice{}
			if len(opts.Inet6Address) > 0 {
				dev.startErr = errors.New("apply route failed: AF_INET6 unavailable on host")
				firstDev = dev
			}
			return dev, nil
		},
		newStack: func(_ string, _ tun.StackOptions) (tun.Stack, error) {
			st := &mockTunStack{}
			if firstStack == nil {
				firstStack = st
			}
			return st, nil
		},
	}
	raw, st, eff, err := startWinTunWithFallbacks(context.Background(), baseOpts, nil, nil, "", factoryIPv6StartFail, nil)
	if err != nil {
		t.Fatalf("expected IPv6 Start() fallback to succeed, got: %v", err)
	}
	defer func() { _ = st.Close(); _ = raw.Close() }()
	if calls != 2 || len(eff.Inet6Address) != 0 || !eff.StrictRoute {
		t.Fatalf("expected 2 attempts -> IPv4-only + StrictRoute=true, got calls=%d ipv6=%d strict=%v", calls, len(eff.Inet6Address), eff.StrictRoute)
	}
	if !firstDev.closed.Load() || !firstStack.closed.Load() {
		t.Fatal("failed first TUN/stack must be closed on IPv6 Start() retry")
	}
	if w := formatTunWarning(!eff.StrictRoute, len(eff.Inet6Address) == 0); !strings.Contains(w, "IPv4-only") || !strings.Contains(w, "AAAA") {
		t.Fatalf("unexpected IPv4-only warning: %q", w)
	}

	// Case 2: Combined WFP StrictRoute failure + IPv6 Start() failure -> StrictRoute=false + IPv4-only + combined warning.
	factoryBoth := winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			dev := &mockTunDevice{}
			if opts.StrictRoute {
				dev.startErr = errors.New("FwpmEngineOpen0: BFE service stopped")
			} else if len(opts.Inet6Address) > 0 {
				dev.startErr = errors.New("IPv6 protocol disabled")
			}
			return dev, nil
		},
		newStack: func(_ string, _ tun.StackOptions) (tun.Stack, error) {
			return &mockTunStack{}, nil
		},
	}
	raw2, st2, eff2, err := startWinTunWithFallbacks(context.Background(), baseOpts, nil, nil, "", factoryBoth, nil)
	if err != nil {
		t.Fatalf("expected combined WFP+IPv6 fallback to succeed, got: %v", err)
	}
	defer func() { _ = st2.Close(); _ = raw2.Close() }()
	if eff2.StrictRoute || len(eff2.Inet6Address) != 0 {
		t.Fatalf("expected StrictRoute=false & IPv4-only, got strict=%v ipv6=%d", eff2.StrictRoute, len(eff2.Inet6Address))
	}
	w2 := formatTunWarning(!eff2.StrictRoute, len(eff2.Inet6Address) == 0)
	if !strings.Contains(w2, "SMHNR") || !strings.Contains(w2, "AAAA") {
		t.Fatalf("expected combined SMHNR + AAAA warning, got %q", w2)
	}
}

type halfCloseMockConn struct {
	net.Conn
	closeWriteCalled atomic.Bool
}

func (h *halfCloseMockConn) CloseWrite() error {
	h.closeWriteCalled.Store(true)
	return nil
}

func TestPipeConnsContextHalfCloseGracePreventsLeak(t *testing.T) {
	origGrace := directTCPHalfCloseGrace
	directTCPHalfCloseGrace = 120 * time.Millisecond
	t.Cleanup(func() { directTCPHalfCloseGrace = origGrace })

	// Create two independent pipe pairs to simulate a half-open peer that never sends FIN back.
	aClient, aPipe := net.Pipe()
	bPipe, bServer := net.Pipe()
	defer aClient.Close()
	defer bServer.Close()

	aWrapped := &halfCloseMockConn{Conn: aPipe}
	bWrapped := &halfCloseMockConn{Conn: bPipe}

	done := make(chan struct{})
	go func() {
		pipeConnsContext(context.Background(), aWrapped, bWrapped)
		close(done)
	}()

	// Client sends payload then closes (sending EOF to a->b), while bServer reads and hangs open forever.
	go func() {
		_, _ = aClient.Write([]byte("ping"))
		_ = aClient.Close()
	}()
	buf4 := make([]byte, 4)
	if _, err := io.ReadFull(bServer, buf4); err != nil {
		t.Fatalf("bServer read: %v", err)
	}

	// pipeConnsContext MUST unblock after ~120ms half-close grace (NOT leak forever!).
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeConnsContext leaked goroutines on half-closed peer without timeout!")
	}
	if !bWrapped.closeWriteCalled.Load() {
		t.Fatal("expected CloseWrite() to be propagated on half-close")
	}
}

func TestDNSCacheKeyLengthCapAndMultiRecordSNI(t *testing.T) {
	// Huge >255B QNAME must be rejected by dnsCacheKey (F-19 hygiene).
	var hugeQ []byte
	hugeQ = append(hugeQ, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
	for i := 0; i < 10; i++ {
		hugeQ = append(hugeQ, 40)
		hugeQ = append(hugeQ, bytes.Repeat([]byte{'a'}, 40)...)
	}
	hugeQ = append(hugeQ, 0, 0, 1, 0, 1)
	if k := dnsCacheKey(hugeQ); k != "" {
		t.Fatalf("expected dnsCacheKey to reject >255B QNAME, got len=%d", len(k))
	}

	// Segmented 2-record TLS ClientHello must still extract SNI cleanly.
	single := buildTestTLSClientHello("api.vk.com")
	hs := single[5:]
	splitAt := 20
	var twoRec []byte
	twoRec = append(twoRec, 0x16, 0x03, 0x01)
	twoRec = binary.BigEndian.AppendUint16(twoRec, uint16(splitAt))
	twoRec = append(twoRec, hs[:splitAt]...)
	twoRec = append(twoRec, 0x16, 0x03, 0x01)
	twoRec = binary.BigEndian.AppendUint16(twoRec, uint16(len(hs)-splitAt))
	twoRec = append(twoRec, hs[splitAt:]...)

	if got := extractClientHelloSNI(twoRec); got != "api.vk.com" {
		t.Fatalf("multi-record extractClientHelloSNI: got %q, want %q", got, "api.vk.com")
	}
}

func TestWindowsPhysicalInterfaceFallbackAndCache(t *testing.T) {
	st := &winPhysicalIfState{}
	// Must ignore WinTun adapter and invalid indices.
	st.remember(winTunName, 7)
	st.remember("Wi-Fi", 0)
	if name, idx := st.last(); name != "" || idx != 0 {
		t.Fatalf("expected invalid/WinTun interfaces ignored, got (%q, %d)", name, idx)
	}
	st.remember("Wi-Fi", 12)
	if name, idx := st.last(); name != "Wi-Fi" || idx != 12 {
		t.Fatalf("expected cached (Wi-Fi, 12), got (%q, %d)", name, idx)
	}
	// Subsequent WinTun noise must NOT overwrite cached physical NIC.
	st.remember(winTunName, 99)
	if name, idx := st.last(); name != "Wi-Fi" || idx != 12 {
		t.Fatalf("WinTun overwrote cached physical NIC: got (%q, %d)", name, idx)
	}

	// isUsablePhysicalInterface filters out WinTun, loopback, down, link-local, and TUN subnet.
	badCases := []control.Interface{
		{Index: 5, Name: winTunName, Flags: net.FlagUp, Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}},
		{Index: 1, Name: "Loopback", Flags: net.FlagUp | net.FlagLoopback, Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{Index: 6, Name: "Ethernet", Flags: 0, Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}},
		{Index: 7, Name: "APIPA", Flags: net.FlagUp, Addresses: []netip.Prefix{netip.MustParsePrefix("169.254.10.2/16")}},
		{Index: 8, Name: "TunSubnet", Flags: net.FlagUp, Addresses: []netip.Prefix{tunIPv4Prefix}},
	}
	for _, tc := range badCases {
		if isUsablePhysicalInterface(tc) {
			t.Fatalf("expected isUsablePhysicalInterface=false for %+v", tc)
		}
	}
	good := control.Interface{
		Index:     12,
		Name:      "Wi-Fi",
		Flags:     net.FlagUp | net.FlagBroadcast,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.42/24")},
	}
	if !isUsablePhysicalInterface(good) {
		t.Fatalf("expected isUsablePhysicalInterface=true for %+v", good)
	}

	// When TUN is inactive (physIf==nil, active==false), dialOuterBypassTUN must fall back to
	// normal dialing instead of failing with "physical default interface unavailable for outer TUN dial".
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	tm := newTunManager(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := tm.dialOuterBypassTUN(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("inactive TUN dialOuterBypassTUN failed: %v", err)
	}
	_ = c.Close()
}

func TestMailCarrierDNSTimeoutAndRouteExclusion(t *testing.T) {
	// 1. Mail carrier route exclusions must exclude BOTH the IMAP server IP and literal VPS IP,
	// while keeping ServerAddrs strictly IMAP IPs (never attempting IMAP connect to the VPS IP).
	cfg := core.DefaultConfig("203.0.113.58", "psk-test-1234567890abcdef")
	cfg.Carrier = core.CarrierMail
	cfg.MailProvider = "yandex"
	imapIP := netip.MustParseAddr("77.88.21.125")
	excl, err := buildTunRouteExclusions(context.Background(), cfg, func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "imap.yandex.ru" {
			t.Fatalf("expected IMAP host lookup, got %q", host)
		}
		return []netip.Addr{imapIP}, nil
	})
	if err != nil {
		t.Fatalf("buildTunRouteExclusions mail: %v", err)
	}
	if len(excl.ServerAddrs) != 1 || excl.ServerAddrs[0] != imapIP {
		t.Fatalf("expected ServerAddrs=[%s], got %v", imapIP, excl.ServerAddrs)
	}
	if !excl.Contains(imapIP) || !excl.Contains(netip.MustParseAddr("203.0.113.58")) {
		t.Fatalf("expected both IMAP IP and literal VPS IP excluded from WinTun routes")
	}

	// 2. persistentDNSTunnel.SetTimeout(mailCarrierDNSTimeout) updates query timeout cleanly.
	p := newPersistentDNSTunnel(nil, nil, defaultDNSTimeout)
	if got := p.currentTimeout(); got != defaultDNSTimeout {
		t.Fatalf("initial timeout=%v, want %v", got, defaultDNSTimeout)
	}
	p.SetTimeout(mailCarrierDNSTimeout)
	if got := p.currentTimeout(); got != mailCarrierDNSTimeout {
		t.Fatalf("updated timeout=%v, want %v", got, mailCarrierDNSTimeout)
	}
}

type fakeWinTun struct {
	tun.Tun
	startErr error
	closed   atomic.Bool
}

func (f *fakeWinTun) Name() (string, error)       { return winTunName, nil }
func (f *fakeWinTun) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f *fakeWinTun) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeWinTun) Close() error                { f.closed.Store(true); return nil }
func (f *fakeWinTun) Start() error                { return f.startErr }

type fakeWinStack struct {
	startErr error
	closed   atomic.Bool
}

func (f *fakeWinStack) Start() error        { return f.startErr }
func (f *fakeWinStack) Close() error        { f.closed.Store(true); return nil }
func (f *fakeWinStack) ResetNetwork()       {}
func (f *fakeWinStack) UpdateRouteOptions(tun.Options) error { return nil }

func TestStartWinTunWithPolicyStrictModeKillSwitch(t *testing.T) {
	baseOpts := tun.Options{
		Name:         winTunName,
		AutoRoute:    true,
		StrictRoute:  true,
		Inet4Address: []netip.Prefix{tunIPv4Prefix},
	}
	wfpErr := errors.New("FwpmEngineOpen0 failed: BFE service unavailable")

	// 1. strictMode=false: gracefully falls back to StrictRoute=false (reduced protection).
	var callsNonStrict []bool
	fac1 := winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			callsNonStrict = append(callsNonStrict, opts.StrictRoute)
			if opts.StrictRoute {
				return &fakeWinTun{startErr: wfpErr}, nil
			}
			return &fakeWinTun{}, nil
		},
		newStack: func(string, tun.StackOptions) (tun.Stack, error) {
			return &fakeWinStack{}, nil
		},
	}
	raw1, st1, eff1, err := startWinTunWithPolicy(context.Background(), baseOpts, false, nil, nil, "", fac1, nil)
	if err != nil {
		t.Fatalf("non-strict fallback unexpectedly failed: %v", err)
	}
	_ = st1.Close()
	_ = raw1.Close()
	if eff1.StrictRoute {
		t.Fatal("expected StrictRoute=false after WFP fallback in non-strict mode")
	}
	if len(callsNonStrict) != 2 || !callsNonStrict[0] || callsNonStrict[1] {
		t.Fatalf("unexpected non-strict call sequence: %v", callsNonStrict)
	}

	// 2. strictMode=true (E2 Kill Switch): MUST FAIL CLOSED on WFP error and NEVER retry StrictRoute=false!
	var callsStrict []bool
	fac2 := winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			callsStrict = append(callsStrict, opts.StrictRoute)
			if opts.StrictRoute {
				return &fakeWinTun{startErr: wfpErr}, nil
			}
			return &fakeWinTun{}, nil
		},
		newStack: func(string, tun.StackOptions) (tun.Stack, error) {
			return &fakeWinStack{}, nil
		},
	}
	_, _, _, err = startWinTunWithPolicy(context.Background(), baseOpts, true, nil, nil, "", fac2, nil)
	if !errors.Is(err, ErrStrictModeWFPFailed) {
		t.Fatalf("strictMode=true MUST fail closed with ErrStrictModeWFPFailed, got: %v", err)
	}
	if len(callsStrict) != 1 || !callsStrict[0] {
		t.Fatalf("strictMode=true illegally attempted non-strict fallback! calls=%v", callsStrict)
	}

	// 3. strictMode=true succeeds cleanly when WFP StrictRoute works!
	fac3 := winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			if !opts.StrictRoute {
				return nil, errors.New("StrictRoute must remain true")
			}
			return &fakeWinTun{}, nil
		},
		newStack: func(string, tun.StackOptions) (tun.Stack, error) {
			return &fakeWinStack{}, nil
		},
	}
	raw3, st3, eff3, err := startWinTunWithPolicy(context.Background(), baseOpts, true, nil, nil, "", fac3, nil)
	if err != nil {
		t.Fatalf("strictMode=true with healthy WFP failed: %v", err)
	}
	_ = st3.Close()
	_ = raw3.Close()
	if !eff3.StrictRoute {
		t.Fatal("expected eff3.StrictRoute=true")
	}
}

func TestWinTunExternalDLLDiagnosticsAndErrorFormatting(t *testing.T) {
	// 1. Missing external wintun.dll emits an actionable non-fatal deprecation warning.
	warnMissing := formatWintunEmbeddedDeprecationWarning("")
	for _, needle := range []string{"wintun.dll", "aether-pc.exe", "memmod", "sing-tun > v0.9.6", "Defender/EDR"} {
		if !strings.Contains(warnMissing, needle) {
			t.Fatalf("expected deprecation warning to mention %q, got: %q", needle, warnMissing)
		}
	}
	if warnFound := formatWintunEmbeddedDeprecationWarning(`C:\Aether\wintun.dll`); warnFound != "" {
		t.Fatalf("expected empty warning when external wintun.dll is present, got: %q", warnFound)
	}

	// 2. formatWinTunStartError guides placing signed wintun.dll beside aether-pc.exe when missing,
	//    preserves error wrapping, and reports the discovered path when present.
	cause := errors.New("CreateAdapter failed: access denied")
	errMissing := formatWinTunStartError("create wintun adapter", cause, "")
	if !errors.Is(errMissing, cause) {
		t.Fatalf("formatWinTunStartError lost wrapped error: %v", errMissing)
	}
	for _, needle := range []string{"Администратора", "подписанный wintun.dll", "aether-pc.exe", "sing-tun > v0.9.6", "memmod"} {
		if !strings.Contains(errMissing.Error(), needle) {
			t.Fatalf("expected missing-DLL start error to contain %q, got: %q", needle, errMissing.Error())
		}
	}
	errFound := formatWinTunStartError("create wintun adapter", cause, `C:\Aether\wintun.dll`)
	if !errors.Is(errFound, cause) {
		t.Fatalf("formatWinTunStartError (found) lost wrapped error: %v", errFound)
	}
	if !strings.Contains(errFound.Error(), `wintun.dll найден: C:\Aether\wintun.dll`) {
		t.Fatalf("expected found-DLL path in start error, got: %q", errFound.Error())
	}

	// 3. startWinTunWithPolicy logs the non-fatal deprecation warning only when dllPath == "".
	baseOpts := tun.Options{
		Name:         winTunName,
		AutoRoute:    true,
		StrictRoute:  true,
		Inet4Address: []netip.Prefix{tunIPv4Prefix},
	}
	okFactory := winTunFactory{
		newTun:   func(tun.Options) (tun.Tun, error) { return &fakeWinTun{}, nil },
		newStack: func(string, tun.StackOptions) (tun.Stack, error) { return &fakeWinStack{}, nil },
	}

	var logsMissing []string
	raw1, st1, _, err := startWinTunWithPolicy(
		context.Background(), baseOpts, false, nil, nil, "", okFactory,
		func(format string, args ...any) { logsMissing = append(logsMissing, fmt.Sprintf(format, args...)) },
	)
	if err != nil {
		t.Fatalf("startWinTunWithPolicy with empty dllPath failed: %v", err)
	}
	_ = st1.Close()
	_ = raw1.Close()
	if len(logsMissing) != 1 || !strings.Contains(logsMissing[0], "memmod") || !strings.Contains(logsMissing[0], "wintun.dll") {
		t.Fatalf("expected 1 non-fatal memmod deprecation warning log, got: %v", logsMissing)
	}

	var logsPresent []string
	raw2, st2, _, err := startWinTunWithPolicy(
		context.Background(), baseOpts, false, nil, nil, `C:\Aether\wintun.dll`, okFactory,
		func(format string, args ...any) { logsPresent = append(logsPresent, fmt.Sprintf(format, args...)) },
	)
	if err != nil {
		t.Fatalf("startWinTunWithPolicy with external dllPath failed: %v", err)
	}
	_ = st2.Close()
	_ = raw2.Close()
	if len(logsPresent) != 0 {
		t.Fatalf("expected zero deprecation warnings when external wintun.dll is present, got: %v", logsPresent)
	}
}
