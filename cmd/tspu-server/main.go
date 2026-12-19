package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"proto-lab/pkg/common"
)

// Lightweight two-sided TSPU test server deployed on 2.26.137.58.
// Listens on :443/tcp+udp and :14450-:14460 (ZERO overlap with existing containers on 22/3001/8080/8081).
func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	cert, err := common.GenerateSelfSignedCert("cdn.example.net")
	if err != nil {
		log.Fatalf("cert: %v", err)
	}

	// TLS 1.3 HTTPS listeners on :443 AND :14450-:14455 AND :14460 (ECH test)
	tlsPorts := []int{443, 14450, 14451, 14452, 14453, 14454, 14455, 14460}
	for _, p := range tlsPorts {
		startTLSHTTP(p, cert)
	}

	// Plain HTTP/1.1 listener on :14461 (for HTTP Host: instagram.com two-sided DPI test)
	startPlainHTTP(14461)

	// :14456/tcp — Raw random stream sink/echo (tests 16KB cutoff on unrecognizable high-entropy TCP!)
	startRaw64KEcho(14456, "raw-random-64k")

	// :14457/tcp — UPGen (USENIX'25) structured unknown protocol sink/echo (64KB test)
	startRaw64KEcho(14457, "upgen-64k")

	// :14458/udp — WireGuard vs AmneziaWG UDP handshake responder
	startUDPEcho(14458, "wg-vs-awg")

	// :14459/udp + :14459/tcp — OpenVPN handshake signature responder
	startUDPEcho(14459, "openvpn-udp")
	startRaw64KEcho(14459, "openvpn-tcp")

	// :443/udp + :14453/udp — QUIC v1 servers (for SNI instagram.com vs cdn.example.net vs ya.ru)
	startQUIC(443, cert)
	startQUIC(14453, cert)

	log.Println("=== TSPU TWO-SIDED TEST SERVER READY ===")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func startTLSHTTP(port int, cert tls.Certificate) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		// Return 24KB payload when ?bulk=1 so we can also check 16KB server->client cutoff!
		if r.URL.Query().Get("bulk") == "1" {
			buf := make([]byte, 32768)
			for i := range buf {
				buf[i] = 'A' + byte(i%26)
			}
			_, _ = w.Write(buf)
			return
		}
		_, _ = fmt.Fprintf(w, "OK port=%d host=%s sni=%s\n", port, r.Host, r.TLS.ServerName)
	})
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp", fmt.Sprintf(":%d", port), tlsCfg)
	if err != nil {
		log.Fatalf("tls :%d: %v", port, err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 6 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	log.Printf("[OK] :%d/tcp TLS-HTTP", port)
}

func startPlainHTTP(port int) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "PLAIN-HTTP-OK host=%s\n", r.Host)
	})
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("http :%d: %v", port, err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	log.Printf("[OK] :%d/tcp Plain-HTTP", port)
}

func startRaw64KEcho(port int, label string) {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("raw :%d: %v", port, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						// Echo back same size so both directions cross 16KB, 32KB, 64KB!
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil && err != io.EOF {
						return
					}
					if err == io.EOF {
						return
					}
				}
			}(c)
		}
	}()
	log.Printf("[OK] :%d/tcp %s", port, label)
}

func startUDPEcho(port int, label string) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		log.Fatalf("udp :%d: %v", port, err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	log.Printf("[OK] :%d/udp %s", port, label)
}

func startQUIC(port int, cert tls.Certificate) {
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}
	ln, err := quic.ListenAddr(fmt.Sprintf(":%d", port), tlsCfg, &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       15 * time.Second,
	})
	if err != nil {
		log.Fatalf("quic :%d: %v", port, err)
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(qc *quic.Conn) {
				st, err := qc.AcceptStream(qc.Context())
				if err != nil {
					return
				}
				buf := make([]byte, 256)
				_, _ = st.Read(buf)
				_, _ = fmt.Fprintf(st, "QUIC-OK port=%d sni=%s\n", port, qc.ConnectionState().TLS.ServerName)
				_ = st.Close()
			}(c)
		}
	}()
	log.Printf("[OK] :%d/udp QUIC-v1", port)
}
