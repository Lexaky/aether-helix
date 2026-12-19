package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/reality"
)

func TestParseDonorPoolFlag(t *testing.T) {
	if got := parseDonorPoolFlag("   "); got != nil {
		t.Fatalf("expected nil for blank input, got %v", got)
	}
	got := parseDonorPoolFlag(" en.wikipedia.org:443 , github.com:443, ,www.yahoo.com:443 ")
	want := []string{"en.wikipedia.org:443", "github.com:443", "www.yahoo.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseDonorPoolFlag=%v, want %v", got, want)
	}
}

func TestParseShortIDsFlag(t *testing.T) {
	if got, err := parseShortIDsFlag("  "); err != nil || got != nil {
		t.Fatalf("expected nil for blank short IDs, got %v err=%v", got, err)
	}
	got, err := parseShortIDsFlag("0102030405060708, deadbeefcafebabe ")
	if err != nil || len(got) != 2 {
		t.Fatalf("parseShortIDsFlag failed: got=%v err=%v", got, err)
	}
	want0 := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	want1 := [8]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}
	if got[0] != want0 || got[1] != want1 {
		t.Fatalf("parsed short IDs mismatch: got=%x", got)
	}
	if _, err := parseShortIDsFlag("zzzz"); err == nil {
		t.Fatal("expected error for invalid short ID hex")
	}
}

func startLocalMockDonor(t *testing.T, sni string, targetCertRecLen int) (string, func()) {
	t.Helper()
	cert, err := reality.GenerateParityCert(sni, &reality.DonorProfile{
		SNI:              sni,
		TargetCertRecLen: targetCertRecLen,
		IsRSA:            false,
	})
	if err != nil {
		t.Fatalf("GenerateParityCert: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				sc := tls.Server(raw, cfg)
				_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
				_ = sc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestServerDonorPoolRotationPreservesPersistentKeysAndCertPin(t *testing.T) {
	d1, stop1 := startLocalMockDonor(t, "pool-d1.example", 3200)
	defer stop1()
	d2, stop2 := startLocalMockDonor(t, "pool-d2.example", 3600)
	defer stop2()

	tmpDir := t.TempDir()
	idKeyPath := filepath.Join(tmpDir, "server_identity.key")
	port := getFreeTCPPort(t)
	const psk = "server-donor-pool-certpin-test-2026"

	srv, err := core.StartServer(core.ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		PSK:                 psk,
		IdentityKeyPath:     idKeyPath,
		SNI:                 "pool-d1.example",
		DonorCandidates:     []string{d1, d2},
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if srv.DonorPool() == nil || srv.DonorPool().Len() != 2 {
		t.Fatalf("expected 2-donor pool, got %v", srv.DonorPool())
	}
	if got := srv.RealityDonor(); got != d1 {
		t.Fatalf("expected initial RealityDonor=%s, got %s", d1, got)
	}
	pinBefore := srv.CertPinHex()
	if len(pinBefore) != 64 {
		t.Fatalf("unexpected CertPinHex: %q", pinBefore)
	}

	tlsKeyBefore, err := os.ReadFile(idKeyPath + ".tls")
	if err != nil || len(tlsKeyBefore) == 0 {
		t.Fatalf("expected persistent .tls key file: err=%v", err)
	}
	rsaKeyBefore, err := os.ReadFile(idKeyPath + ".rsa")
	if err != nil || len(rsaKeyBefore) == 0 {
		t.Fatalf("expected persistent .rsa key file: err=%v", err)
	}

	// Rotate donor d1 -> d2 and confirm certpin + on-disk ECDSA/RSA keys are 100% untouched!
	rotatedTo, err := srv.RotateRealityDonor()
	if err != nil {
		t.Fatalf("RotateRealityDonor: %v", err)
	}
	if rotatedTo != d2 || srv.RealityDonor() != d2 {
		t.Fatalf("expected rotated donor=%s, got ret=%s active=%s", d2, rotatedTo, srv.RealityDonor())
	}
	if srv.CertPinHex() != pinBefore {
		t.Fatalf("certpin changed after server donor rotation! before=%s after=%s", pinBefore, srv.CertPinHex())
	}

	tlsKeyAfter, _ := os.ReadFile(idKeyPath + ".tls")
	rsaKeyAfter, _ := os.ReadFile(idKeyPath + ".rsa")
	if !bytes.Equal(tlsKeyBefore, tlsKeyAfter) || !bytes.Equal(rsaKeyBefore, rsaKeyAfter) {
		t.Fatal("persistent .tls or .rsa signing key file was mutated during donor rotation!")
	}

	// Verify pinned Reality client connects cleanly AFTER rotation using original pin & SNI!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := reality.DialRealityWithOptions(ctx, net.JoinHostPort("127.0.0.1", itoaPort(port)), "pool-d1.example", psk, false, reality.DialOptions{
		ServerCertPin:   pinBefore,
		ServerStaticPub: srv.ServerStaticPub(),
		DesyncMode:      reality.DesyncTLSRecSoft,
	})
	if err != nil {
		t.Fatalf("pinned client dial after server donor rotation failed: %v", err)
	}
	_, _ = io.WriteString(c, "")
	_ = c.Close()
}

func itoaPort(p int) string {
	const digits = "0123456789"
	if p == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for p > 0 {
		i--
		b[i] = digits[p%10]
		p /= 10
	}
	return string(b[i:])
}
