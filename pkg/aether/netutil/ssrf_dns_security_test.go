package netutil

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestRL06SafeDialControlAndIsBlockedUpstreamIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"100.64.0.1",
		"0.0.0.0",
		"::",
		"::ffff:127.0.0.1",
		"::ffff:1.1.1.1",
		"224.0.0.1",
		"ff02::1",
		"fe80::1%eth0",
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if !IsBlockedUpstreamIP(addr) {
			t.Errorf("RL-06 FAILURE: IsBlockedUpstreamIP(%q) = false, want true", s)
		}
	}
	if !IsBlockedUpstreamIP(netip.Addr{}) {
		t.Errorf("RL-06 FAILURE: invalid netip.Addr{} must be blocked")
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if IsBlockedUpstreamIP(addr) {
			t.Errorf("IsBlockedUpstreamIP(%q) = true, want false for public IP", s)
		}
	}

	// Ensure AllowPrivateForTest defaults to false and blocks loopback dial!
	prev := AllowPrivateForTest.Swap(false)
	defer AllowPrivateForTest.Store(prev)

	ctrl := SafeDialControl(false)
	for _, target := range []string{
		"127.0.0.1:443",
		"[::1]:443",
		"169.254.169.254:80",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"[fc00::1]:443",
		"0.0.0.0:443",
		"[::ffff:127.0.0.1]:443",
	} {
		err := ctrl("tcp", target, nil)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("SafeDialControl(false) for %q returned %v, want ErrSSRFBlocked", target, err)
		}
	}
	if err := ctrl("tcp", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("SafeDialControl(false) blocked public IP 1.1.1.1:443: %v", err)
	}
	if err := SafeDialControl(true)("tcp", "127.0.0.1:443", nil); err != nil {
		t.Fatalf("SafeDialControl(true) rejected loopback: %v", err)
	}

	// Live loopback TCP dialer test: NewSafeNoMPTCPDialer(..., false) MUST block 127.0.0.1.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dBlocked := NewSafeNoMPTCPDialer(2*time.Second, false)
	if c, derr := dBlocked.DialContext(context.Background(), "tcp", ln.Addr().String()); derr == nil {
		_ = c.Close()
		t.Fatal("RL-06 FAILURE: NewSafeNoMPTCPDialer(..., false) dialed loopback listener")
	} else if !errors.Is(derr, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked from dialer, got: %v", derr)
	}

	dAllowed := NewSafeNoMPTCPDialer(2*time.Second, true)
	c, derr := dAllowed.DialContext(context.Background(), "tcp", ln.Addr().String())
	if derr != nil {
		t.Fatalf("NewSafeNoMPTCPDialer(..., true) failed on loopback: %v", derr)
	}
	_ = c.Close()
}

func buildLocalDNSAnswerMulti(q []byte, aIPs [][4]byte, aaaaIPs [][16]byte) []byte {
	qEnd := 12
	for qEnd < len(q) && q[qEnd] != 0 {
		qEnd += int(q[qEnd]) + 1
	}
	if qEnd+5 > len(q) {
		return nil
	}
	qEnd += 5
	resp := make([]byte, 0, qEnd+len(aIPs)*16+len(aaaaIPs)*28)
	resp = append(resp, q[:qEnd]...)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	anCount := len(aIPs) + len(aaaaIPs)
	binary.BigEndian.PutUint16(resp[6:8], uint16(anCount))
	resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
	for _, ip4 := range aIPs {
		resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
		resp = append(resp, ip4[:]...)
	}
	for _, ip6 := range aaaaIPs {
		resp = append(resp, 0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10)
		resp = append(resp, ip6[:]...)
	}
	return resp
}

func TestRL12SecureDNSIPv4FilterRedirectBlockAndTruncatedFailClosed(t *testing.T) {
	// 1. ResolveHostIPv4Secure MUST reject IPv6 literals instead of returning them!
	for _, v6 := range []string{"::1", "2001:db8::1", "[2606:4700:4700::1111]"} {
		if ips, err := ResolveHostIPv4Secure(context.Background(), v6, nil, nil); err == nil {
			t.Fatalf("RL-12 FAILURE: ResolveHostIPv4Secure(%q) leaked IPv6 literal: %v", v6, ips)
		}
	}
	// IPv4 literal still succeeds.
	if ips, err := ResolveHostIPv4Secure(context.Background(), "203.0.113.7", nil, nil); err != nil || len(ips) != 1 || !ips[0].Is4() {
		t.Fatalf("expected IPv4 literal to succeed, got ips=%v err=%v", ips, err)
	}

	cert, roots := makeSelfSignedCertForDNS(t, "doh.rl12.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	var redirectTargetHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://doh.rl12.test/after-redirect", http.StatusFound)
	})
	mux.HandleFunc("/after-redirect", func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Add(1)
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSAnswer(q, [4]byte{1, 2, 3, 4}))
	})
	mux.HandleFunc("/aaaa-only", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		v6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSAnswerMulti(q, nil, [][16]byte{v6}))
	})
	mux.HandleFunc("/dual-stack", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		v6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSAnswerMulti(q, [][4]byte{{198, 51, 100, 77}}, [][16]byte{v6}))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close(); _ = tlsLn.Close() }()

	// 2. queryOneDoH MUST block HTTP redirects (ErrUseLastResponse -> non-200 error, never follow!).
	_, err = resolveHostIPv4SecureWithRoots(context.Background(), "example.org", []SecureDNSUpstream{
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.rl12.test", Path: "/redirect"},
	}, nil, roots)
	if err == nil {
		t.Fatal("RL-12 FAILURE: DoH followed 302 redirect instead of rejecting it")
	}
	if redirectTargetHit.Load() != 0 {
		t.Fatalf("RL-12 FAILURE: DoH redirect target was hit %d times!", redirectTargetHit.Load())
	}

	// 3. ResolveHostIPv4Secure MUST NOT leak AAAA records!
	if ips, err := resolveHostIPv4SecureWithRoots(context.Background(), "example.org", []SecureDNSUpstream{
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.rl12.test", Path: "/aaaa-only"},
	}, nil, roots); !errors.Is(err, ErrSecureDNSNoAnswers) {
		t.Fatalf("RL-12 FAILURE: expected ErrSecureDNSNoAnswers on AAAA-only response, got ips=%v err=%v", ips, err)
	}
	ips, err := resolveHostIPv4SecureWithRoots(context.Background(), "example.org", []SecureDNSUpstream{
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.rl12.test", Path: "/dual-stack"},
	}, nil, roots)
	if err != nil || len(ips) != 1 || !ips[0].Is4() || ips[0].String() != "198.51.100.77" {
		t.Fatalf("RL-12 FAILURE: dual-stack ResolveHostIPv4Secure expected only [198.51.100.77], got ips=%v err=%v", ips, err)
	}

	// 4. ParseDNSResponseIPs MUST fail closed on truncated answer records (not return partial IPs!).
	q, err := BuildDNSQuery("example.org", 1)
	if err != nil {
		t.Fatal(err)
	}
	twoAnswers := buildLocalDNSAnswerMulti(q, [][4]byte{{1, 1, 1, 1}, {8, 8, 8, 8}}, nil)
	// Truncate inside 2nd RR's RDATA:
	truncRData := append([]byte(nil), twoAnswers[:len(twoAnswers)-2]...)
	if got, perr := ParseDNSResponseIPs(truncRData); !errors.Is(perr, ErrSecureDNSBadResponse) {
		t.Fatalf("RL-12 FAILURE: truncated RDATA returned ips=%v err=%v, want ErrSecureDNSBadResponse", got, perr)
	}
	// Truncate inside 2nd RR's header:
	truncHdr := append([]byte(nil), twoAnswers[:len(twoAnswers)-10]...)
	if got, perr := ParseDNSResponseIPs(truncHdr); !errors.Is(perr, ErrSecureDNSBadResponse) {
		t.Fatalf("RL-12 FAILURE: truncated RR header returned ips=%v err=%v, want ErrSecureDNSBadResponse", got, perr)
	}

	// 5. ValidateWireDNSResponse MUST verify TXID and Question section match!
	goodResp := buildLocalDNSAnswer(q, [4]byte{1, 1, 1, 1})
	if err := ValidateWireDNSResponse(q, goodResp); err != nil {
		t.Fatalf("ValidateWireDNSResponse rejected valid answer: %v", err)
	}
	otherQ, _ := BuildDNSQuery("evil.example", 1)
	otherResp := buildLocalDNSAnswer(otherQ, [4]byte{9, 9, 9, 9})
	// Forge matching TXID while keeping wrong Question name:
	otherResp[0], otherResp[1] = q[0], q[1]
	if err := ValidateWireDNSResponse(q, otherResp); !errors.Is(err, ErrSecureDNSBadResponse) {
		t.Fatalf("RL-12 FAILURE: ValidateWireDNSResponse accepted mismatched Question name: %v", err)
	}
}

func buildLocalDNSRCODEResp(q []byte, rcode byte) []byte {
	resp := buildLocalDNSAnswerMulti(q, nil, nil)
	resp[3] = (resp[3] & 0xF0) | (rcode & 0x0F)
	return resp
}

// TestR2CR14SecureDNSFailoverOnRCODEAndStrictValidation verifies:
//   1. QueryWireSecureDNS & ResolveHostIPv4Secure fail over across SERVFAIL/REFUSED/FORMERR
//      to a subsequent healthy upstream instead of aborting early.
//   2. When all upstreams return SERVFAIL, QueryWireSecureDNS returns the last wire response.
//   3. ValidateWireDNSResponse enforces rQD == qQD and slice-by-slice label equality (no dot conflation).
//   4. ParseDNSResponseIPs ignores AAAA answers on a Type A query.
func TestR2CR14SecureDNSFailoverOnRCODEAndStrictValidation(t *testing.T) {
	cert, roots := makeSelfSignedCertForDNS(t, "doh.r2cr14.test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	mux := http.NewServeMux()
	mux.HandleFunc("/servfail", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSRCODEResp(q, 2)) // SERVFAIL
	})
	mux.HandleFunc("/refused", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSRCODEResp(q, 5)) // REFUSED
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildLocalDNSAnswer(q, [4]byte{93, 184, 216, 34}))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close(); _ = tlsLn.Close() }()

	upstreams := []SecureDNSUpstream{
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.r2cr14.test", Path: "/servfail"},
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.r2cr14.test", Path: "/refused"},
		{Mode: "doh", Addr: ln.Addr().String(), ServerName: "doh.r2cr14.test", Path: "/ok"},
	}
	ips, err := resolveHostIPv4SecureWithRoots(context.Background(), "example.com", upstreams, nil, roots)
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("R2-CR-14 FAILURE: expected failover across SERVFAIL/REFUSED to 93.184.216.34, got ips=%v err=%v", ips, err)
	}

	// If ALL upstreams return SERVFAIL, QueryWireSecureDNS retains the last SERVFAIL wire response.
	q, _ := BuildDNSQuery("example.com", 1)
	failResp, err := queryWireSecureDNSWithRoots(context.Background(), q, upstreams[:2], nil, roots)
	if err != nil || len(failResp) < 12 || (failResp[3]&0x0F) != 5 {
		t.Fatalf("expected retained REFUSED wire response when all upstreams return error RCODEs, got len=%d err=%v", len(failResp), err)
	}

	// ValidateWireDNSResponse rejects rQD != qQD!
	badQD := buildLocalDNSAnswer(q, [4]byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(badQD[4:6], 2) // rQD=2 != qQD=1
	if err := ValidateWireDNSResponse(q, badQD); !errors.Is(err, ErrSecureDNSBadResponse) {
		t.Fatalf("R2-CR-14 FAILURE: ValidateWireDNSResponse accepted rQD=2 != qQD=1: %v", err)
	}

	// ValidateWireDNSResponse rejects label-dot conflation: ["a.b", "com"] vs ["a", "b", "com"]!
	qNormal, _ := BuildDNSQuery("a.b.com", 1)
	respConflated := make([]byte, 12)
	copy(respConflated[:2], qNormal[:2])
	respConflated[2] = 0x81
	respConflated[3] = 0x80
	respConflated[5] = 0x01 // QDCOUNT=1
	respConflated = append(respConflated, 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01)
	if err := ValidateWireDNSResponse(qNormal, respConflated); !errors.Is(err, ErrSecureDNSBadResponse) {
		t.Fatalf("R2-CR-14 FAILURE: ValidateWireDNSResponse conflated literal dot inside label: %v", err)
	}

	// ParseDNSResponseIPs ignores AAAA answers on a Type A (qtype=1) query!
	v6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
	aaaaOnTypeA := buildLocalDNSAnswerMulti(q, nil, [][16]byte{v6})
	if got, perr := ParseDNSResponseIPs(aaaaOnTypeA); !errors.Is(perr, ErrSecureDNSNoAnswers) {
		t.Fatalf("R2-CR-14 FAILURE: ParseDNSResponseIPs accepted AAAA on Type A query: got=%v err=%v", got, perr)
	}
}

func TestSSRFExplicitEndpointAllowlistStrict(t *testing.T) {
	defer func() { _ = SetAllowedEndpoints("") }()
	if err := SetAllowedEndpoints("127.0.0.1:9443"); err != nil {
		t.Fatalf("SetAllowedEndpoints failed: %v", err)
	}
	ctrl := SafeDialControl(false)
	if err := ctrl("tcp4", "127.0.0.1:9443", nil); err != nil {
		t.Fatalf("expected explicit allowlisted endpoint to pass, got: %v", err)
	}
	for _, blocked := range []string{
		"127.0.0.1:22",
		"127.0.0.1:8080",
		"169.254.169.254:80",
		"[::ffff:127.0.0.1]:9443",
		"[::1]:9443",
	} {
		if err := ctrl("tcp", blocked, nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected %s to remain SSRF-blocked, got err=%v", blocked, err)
		}
	}
}
