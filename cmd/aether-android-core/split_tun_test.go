package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
)

func buildTestDNSResponseWithIPs(query []byte, ips []netip.Addr, ttl uint32) []byte {
	resp := append([]byte(nil), query...)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // NOERROR
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(ips)))
	for _, ip := range ips {
		ip = ip.Unmap()
		var hdr [12]byte
		hdr[0] = 0xC0
		hdr[1] = 0x0C
		binary.BigEndian.PutUint16(hdr[4:6], 1) // IN
		binary.BigEndian.PutUint32(hdr[6:10], ttl)
		if ip.Is4() {
			binary.BigEndian.PutUint16(hdr[2:4], 1) // A
			binary.BigEndian.PutUint16(hdr[10:12], 4)
			b := ip.As4()
			resp = append(resp, hdr[:]...)
			resp = append(resp, b[:]...)
		} else {
			binary.BigEndian.PutUint16(hdr[2:4], 28) // AAAA
			binary.BigEndian.PutUint16(hdr[10:12], 16)
			b := ip.As16()
			resp = append(resp, hdr[:]...)
			resp = append(resp, b[:]...)
		}
	}
	return resp
}

func TestParseDNSQuestionNameAndExtractIPs(t *testing.T) {
	q := buildTestDNSQuery(0x4242, "Api.GoSuSlUgI.Ru", 1)
	if got := parseDNSQuestionName(q); got != "api.gosuslugi.ru" {
		t.Fatalf("parseDNSQuestionName = %q, want api.gosuslugi.ru", got)
	}
	if got := parseDNSQuestionName([]byte{1, 2, 3}); got != "" {
		t.Fatalf("expected empty for truncated query, got %q", got)
	}

	// Self-referencing pointer loop must fail cleanly without hanging.
	loopMsg := make([]byte, 16)
	binary.BigEndian.PutUint16(loopMsg[4:6], 1)
	loopMsg[12] = 0xC0
	loopMsg[13] = 0x0C
	if got := parseDNSQuestionName(loopMsg); got != "" {
		t.Fatalf("expected empty for pointer loop, got %q", got)
	}

	ip4 := netip.MustParseAddr("195.208.131.1")
	ip6 := netip.MustParseAddr("2a02:6b8::2:242")
	resp := buildTestDNSResponseWithIPs(q, []netip.Addr{ip4, ip6}, 120)
	addrs, ttl := extractDNSAnswerIPs(resp)
	if len(addrs) != 2 || addrs[0] != ip4 || addrs[1] != ip6 {
		t.Fatalf("extractDNSAnswerIPs = %v, want [%v %v]", addrs, ip4, ip6)
	}
	if ttl != 120*time.Second {
		t.Fatalf("ttl = %v, want 120s", ttl)
	}

	// TC=1 truncated responses must yield no IPs.
	resp[2] |= 0x02
	if addrs, _ := extractDNSAnswerIPs(resp); len(addrs) != 0 {
		t.Fatalf("expected no IPs for TC=1 response, got %v", addrs)
	}
}

func TestDirectIPTableTTLAndForceProxyProtection(t *testing.T) {
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	tbl := newDirectIPTable()
	tbl.nowFn = func() time.Time { return now }

	router := core.NewSplitRouter(core.Config{SplitTunnel: true})
	ruIP := netip.MustParseAddr("77.88.55.80")
	tgIP := netip.MustParseAddr("149.154.167.50") // Telegram force-proxy CIDR

	tbl.MarkDirect([]netip.Addr{ruIP, tgIP}, 60*time.Second, router)
	if !tbl.Contains(ruIP) {
		t.Fatalf("expected ruIP in directIPTable")
	}
	if tbl.Contains(tgIP) {
		t.Fatalf("Telegram force-proxy IP must NEVER enter directIPTable")
	}

	// Unmark simulates a proxied domain resolving to a shared CDN IP.
	tbl.Unmark([]netip.Addr{ruIP})
	if tbl.Contains(ruIP) {
		t.Fatalf("expected ruIP removed after Unmark")
	}

	// TTL expiry test.
	tbl.MarkDirect([]netip.Addr{ruIP}, 45*time.Second, router)
	now = now.Add(44 * time.Second)
	if !tbl.Contains(ruIP) {
		t.Fatalf("expected ruIP valid at +44s")
	}
	now = now.Add(2 * time.Second)
	if tbl.Contains(ruIP) {
		t.Fatalf("expected ruIP expired at +46s")
	}

	// Concurrent -race safety.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.AddrFrom4([4]byte{77, 88, 55, byte(id + 1)})
			for j := 0; j < 50; j++ {
				tbl.MarkDirect([]netip.Addr{ip}, 60*time.Second, router)
				_ = tbl.Contains(ip)
				if j%10 == 0 {
					tbl.Unmark([]netip.Addr{ip})
				}
			}
		}(i)
	}
	wg.Wait()
	tbl.Clear()
	if tbl.Contains(netip.MustParseAddr("77.88.55.1")) {
		t.Fatalf("expected empty table after Clear")
	}
}

func TestDirectUDPDNSQuery(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	ruIP := netip.MustParseAddr("77.88.55.242")
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildTestDNSResponseWithIPs(buf[:n], []netip.Addr{ruIP}, 90)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	q := buildTestDNSQuery(0xABCD, "ya.ru", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := directUDPDNSQuery(ctx, q, []string{pc.LocalAddr().String()})
	if err != nil {
		t.Fatalf("directUDPDNSQuery: %v", err)
	}
	addrs, _ := extractDNSAnswerIPs(resp)
	if len(addrs) != 1 || addrs[0] != ruIP {
		t.Fatalf("unexpected direct DNS answers: %v", addrs)
	}
}

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	gotCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := c2.Read(buf)
		gotCh <- append([]byte(nil), buf[:n]...)
		_ = c2.Close()
	}()

	tc := tls.Client(c1, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	_ = tc.Handshake()
	return <-gotCh
}

func TestPeekClientHelloSNIAndZeroByteLoss(t *testing.T) {
	rawCH := captureClientHello(t, "online.sberbank.ru")
	if len(rawCH) < 50 {
		t.Fatalf("unexpected short ClientHello: %d", len(rawCH))
	}

	// 1. Real TLS ClientHello (including PQ key_share in Go 1.26!) -> SNI extracted + 100% bytes replayed.
	c1, c2 := net.Pipe()
	go func() {
		// Split across 2 writes to verify record reassembly!
		_, _ = c1.Write(rawCH[:17])
		_, _ = c1.Write(rawCH[17:])
		_, _ = c1.Write([]byte("TRAILING-DATA"))
		_ = c1.Close()
	}()
	sni, wrapped, err := peekClientHelloSNI(c2, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("peekClientHelloSNI: %v", err)
	}
	if sni != "online.sberbank.ru" {
		t.Fatalf("sni = %q, want online.sberbank.ru", sni)
	}
	all, err := io.ReadAll(wrapped)
	_ = wrapped.Close()
	if err != nil {
		t.Fatalf("ReadAll wrapped: %v", err)
	}
	want := append(append([]byte(nil), rawCH...), []byte("TRAILING-DATA")...)
	if !bytes.Equal(all, want) {
		t.Fatalf("replayed bytes mismatch: got %dB, want %dB", len(all), len(want))
	}

	// 2. Non-TLS plaintext -> returns immediately with "" SNI and replays verbatim.
	p1, p2 := net.Pipe()
	plain := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	go func() {
		_, _ = p1.Write(plain)
		_ = p1.Close()
	}()
	t0 := time.Now()
	sni2, wrapped2, err := peekClientHelloSNI(p2, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("peek plain: %v", err)
	}
	if sni2 != "" {
		t.Fatalf("expected empty SNI for plaintext HTTP, got %q", sni2)
	}
	if time.Since(t0) > 250*time.Millisecond {
		t.Fatalf("non-TLS peek stalled too long: %v", time.Since(t0))
	}
	replayed, _ := io.ReadAll(wrapped2)
	_ = wrapped2.Close()
	if !bytes.Equal(replayed, plain) {
		t.Fatalf("plaintext replay mismatch: %q", string(replayed))
	}

	// 3. Server-speaks-first silent client -> times out gracefully with ("", conn, nil).
	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	sni3, wrapped3, err := peekClientHelloSNI(s2, 40*time.Millisecond)
	if err != nil || sni3 != "" || wrapped3 == nil {
		t.Fatalf("silent client peek: sni=%q wrapped=%v err=%v", sni3, wrapped3 != nil, err)
	}

	// 4. M-24 / F-16: Multi-record segmented ClientHello (split across 3 TLS 0x16 records) -> SNI extracted + 100% verbatim replay!
	rawPayload := rawCH[5:] // strip single TLS record header to re-segment across 3 records
	cut1 := len(rawPayload) / 3
	cut2 := (2 * len(rawPayload)) / 3
	makeRec := func(frag []byte) []byte {
		r := make([]byte, 5+len(frag))
		r[0] = 0x16
		r[1] = 0x03
		r[2] = 0x01
		binary.BigEndian.PutUint16(r[3:5], uint16(len(frag)))
		copy(r[5:], frag)
		return r
	}
	multiRec := append(makeRec(rawPayload[:cut1]), makeRec(rawPayload[cut1:cut2])...)
	multiRec = append(multiRec, makeRec(rawPayload[cut2:])...)
	if got := extractClientHelloSNI(multiRec); got != "online.sberbank.ru" {
		t.Fatalf("extractClientHelloSNI multi-record = %q, want online.sberbank.ru", got)
	}

	m1, m2 := net.Pipe()
	go func() {
		_, _ = m1.Write(multiRec[:cut1+5])
		_, _ = m1.Write(multiRec[cut1+5:])
		_, _ = m1.Write([]byte("POST-MULTI-TAIL"))
		_ = m1.Close()
	}()
	sni4, wrapped4, err := peekClientHelloSNI(m2, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("peekClientHelloSNI multi-record: %v", err)
	}
	if sni4 != "online.sberbank.ru" {
		t.Fatalf("peekClientHelloSNI multi-record sni = %q, want online.sberbank.ru", sni4)
	}
	replayed4, err := io.ReadAll(wrapped4)
	_ = wrapped4.Close()
	if err != nil {
		t.Fatalf("ReadAll multi-record wrapped: %v", err)
	}
	want4 := append(append([]byte(nil), multiRec...), []byte("POST-MULTI-TAIL")...)
	if !bytes.Equal(replayed4, want4) {
		t.Fatalf("multi-record replayed bytes mismatch: got %dB want %dB", len(replayed4), len(want4))
	}
}
