package common

import (
	"crypto/x509"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestCR12GenerateSelfSignedCertNoHardcodedFingerprint(t *testing.T) {
	cert, err := GenerateSelfSignedCert("bridge.example.org")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if parsed.SerialNumber == nil || parsed.SerialNumber.Sign() <= 0 {
		t.Fatalf("expected positive serial number, got %v", parsed.SerialNumber)
	}
	if len(parsed.Subject.Organization) != 0 {
		t.Fatalf("CR-12 FAILURE: unexpected hardcoded Organization=%v", parsed.Subject.Organization)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "bridge.example.org" {
		t.Fatalf("CR-12 FAILURE: unexpected DNSNames=%v", parsed.DNSNames)
	}
	if len(parsed.IPAddresses) != 0 {
		t.Fatalf("CR-12 FAILURE: unexpected hardcoded IPAddresses=%v", parsed.IPAddresses)
	}

	// Literal RFC 5737 TEST-NET-3 IP host populates IPAddresses only
	ipCert, err := GenerateSelfSignedCert("203.0.113.10")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert(IP): %v", err)
	}
	parsedIP, err := x509.ParseCertificate(ipCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate(IP): %v", err)
	}
	if len(parsedIP.DNSNames) != 0 || len(parsedIP.IPAddresses) != 1 || !parsedIP.IPAddresses[0].Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("unexpected IP cert SANs: dns=%v ips=%v", parsedIP.DNSNames, parsedIP.IPAddresses)
	}
}

func TestCR15HandleTunnelStreamBlocksSSRFAndBoundsDelay(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.0.1.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "::", "fe80::1", "fc00::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "240.0.0.1", "224.0.0.1",
	}
	for _, s := range blocked {
		if !IsBlockedTunnelIP(net.ParseIP(s)) {
			t.Fatalf("CR-15 FAILURE: %s was NOT blocked by IsBlockedTunnelIP", s)
		}
	}
	allowed := []string{"203.0.113.10", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if IsBlockedTunnelIP(net.ParseIP(s)) {
			t.Fatalf("public IP %s was falsely blocked", s)
		}
	}

	// Live loopback listener MUST NEVER be dialed by HandleTunnelStream (ModeDialTCP or ModeDelayDial)!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	for _, tc := range []struct {
		mode   byte
		target string
	}{
		{ModeDialTCP, ln.Addr().String()},
		{ModeDelayDial, "99999999|" + ln.Addr().String()}, // huge delay + loopback -> blocked immediately!
	} {
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleTunnelStream(s)
		}()
		t0 := time.Now()
		if err := WriteProxyHeader(c, tc.mode, tc.target); err != nil {
			t.Fatalf("WriteProxyHeader: %v", err)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("CR-15 FAILURE: HandleTunnelStream hung on mode=%d target=%q", tc.mode, tc.target)
		}
		_ = c.Close()
		if time.Since(t0) > 1*time.Second {
			t.Fatalf("CR-15 FAILURE: loopback SSRF request took too long (%v)", time.Since(t0))
		}
	}
	if accepted.Load() != 0 {
		t.Fatalf("CR-15 FAILURE: HandleTunnelStream dialed blocked loopback listener %d times!", accepted.Load())
	}
}
