package netutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func buildLocalDNSAnswer(q []byte, ip4 [4]byte) []byte {
	qEnd := 12
	for qEnd < len(q) && q[qEnd] != 0 {
		qEnd += int(q[qEnd]) + 1
	}
	if qEnd+5 > len(q) {
		return nil
	}
	qEnd += 5
	resp := make([]byte, 0, qEnd+16)
	resp = append(resp, q[:qEnd]...)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	resp[6], resp[7] = 0x00, 0x01
	resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, ip4[0], ip4[1], ip4[2], ip4[3])
	return resp
}

func makeSelfSignedCertForDNS(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestSecureDNSDoHAndDoTAndFallback(t *testing.T) {
	cert, roots := makeSelfSignedCertForDNS(t, "doh.local.test")

	// 1. Local DoH RFC 8484 server
	dohLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("doh listen: %v", err)
	}
	dohTLS := tls.NewListener(dohLn, &tls.Config{Certificates: []tls.Certificate{cert}})
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		ans := buildLocalDNSAnswer(q, [4]byte{203, 0, 113, 42})
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(ans)
	})
	dohSrv := &http.Server{Handler: mux}
	go func() { _ = dohSrv.Serve(dohTLS) }()
	defer func() { _ = dohSrv.Close(); _ = dohTLS.Close() }()

	// 2. Local DoT RFC 7858 server
	dotLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dot listen: %v", err)
	}
	dotTLS := tls.NewListener(dotLn, &tls.Config{Certificates: []tls.Certificate{cert}})
	go func() {
		for {
			c, aerr := dotTLS.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, rerr := io.ReadFull(conn, lb[:]); rerr != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, rerr := io.ReadFull(conn, q); rerr != nil {
					return
				}
				ans := buildLocalDNSAnswer(q, [4]byte{198, 51, 100, 99})
				out := make([]byte, 2+len(ans))
				binary.BigEndian.PutUint16(out[:2], uint16(len(ans)))
				copy(out[2:], ans)
				_, _ = conn.Write(out)
			}(c)
		}
	}()
	defer dotTLS.Close()

	// Test DoH resolve
	ips, err := resolveHostIPv4SecureWithRoots(context.Background(), "example.org", []SecureDNSUpstream{
		{Mode: "doh", Addr: dohLn.Addr().String(), ServerName: "doh.local.test", Path: "/dns-query"},
	}, nil, roots)
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.42" {
		t.Fatalf("DoH resolve failed: ips=%v err=%v", ips, err)
	}

	// Test DoT resolve with dead primary DoH -> automatic fallback to DoT!
	ips2, err := resolveHostIPv4SecureWithRoots(context.Background(), "yandex.ru", []SecureDNSUpstream{
		{Mode: "doh", Addr: "127.0.0.1:1", ServerName: "doh.local.test", Path: "/dns-query"},
		{Mode: "dot", Addr: dotLn.Addr().String(), ServerName: "doh.local.test"},
	}, nil, roots)
	if err != nil || len(ips2) != 1 || ips2[0].String() != "198.51.100.99" {
		t.Fatalf("DoT fallback failed: ips=%v err=%v", ips2, err)
	}

	// Verify strict TLS hostname verification rejects MITM / mismatched cert
	_, err = resolveHostIPv4SecureWithRoots(context.Background(), "example.org", []SecureDNSUpstream{
		{Mode: "doh", Addr: dohLn.Addr().String(), ServerName: "wrong.host.test", Path: "/dns-query"},
	}, nil, roots)
	if err == nil {
		t.Fatal("expected TLS ServerName mismatch error, got nil")
	}

	if !IsDomesticRUDomain("www.sberbank.ru") || !IsDomesticRUDomain("vk.com") || IsDomesticRUDomain("youtube.com") {
		t.Fatal("IsDomesticRUDomain classification mismatch")
	}
}
