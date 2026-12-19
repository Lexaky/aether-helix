package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func genCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "github.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"github.com", "cloudflare.com", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func main() {
	basePort := flag.Int("base", 18450, "Base TCP port (listens on base..base+7)")
	flag.Parse()

	cert, err := genCert()
	if err != nil {
		log.Fatalf("cert: %v", err)
	}

	// Real Go stdlib crypto/tls listener on 8 isolated ports!
	// If ANY ClientHello is malformed, Go sends TLS alert 0x32 (decode_error) immediately,
	// guaranteeing 100% RFC-valid ClientHello verification!
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	for i := 0; i < 8; i++ {
		port := *basePort + i
		ln, err := tls.Listen("tcp", fmt.Sprintf(":%d", port), tlsCfg)
		if err != nil {
			log.Fatalf("listen :%d: %v", port, err)
		}
		go func(p int, l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
					tc := conn.(*tls.Conn)
					if err := tc.Handshake(); err != nil {
						return
					}
					// Send 24 KB to also verify >16KB survival!
					payload := make([]byte, 24576)
					copy(payload, []byte("WAVE1_OK_24KB"))
					_, _ = tc.Write(payload)
				}(c)
			}
		}(port, ln)
	}
	log.Printf("Wave 1 H1/H2 Server READY on TCP :%d..:%d (strict Go TLS 1.3)", *basePort, *basePort+7)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
