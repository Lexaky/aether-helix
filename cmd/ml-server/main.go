package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/fep"
	"proto-lab/pkg/ml_evasion"
)

// Step 3 Next-Gen ML-Resistance Lab Server (ports 14470-14474)
func main() {
	publicIP := flag.String("public-ip", "2.26.137.58", "Public IP for WebRTC ICE")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	cert, err := common.GenerateSelfSignedCert("cdn.example.net")
	if err != nil {
		log.Fatalf("cert: %v", err)
	}

	// :14470/tcp — Benign Cover HTTPS/HTTP2 Web Server (control for M1 & M3)
	startCover(":14470", cert)

	// :14471/tcp — Prototype M1: NetGuise-Huma (GET-only Target-Conditioned Deferred HTTPS)
	if _, err := ml_evasion.ListenNetGuiseHuma(":14471", cert, fep.DefaultPSK); err != nil {
		log.Fatalf("netguise-huma: %v", err)
	}
	log.Println("[OK] :14471/tcp netguise-huma (Prototype M1)")

	// :14472/tcp — Prototype M3: Ephemeral Cover-Matched Maybenot (PoPETs 2026) over TLS+HTTP/2
	startGRPCWithEphemeral(":14472", cert, true)
	log.Println("[OK] :14472/tcp maybenot-ephemeral (Prototype M3, PoPETs 2026)")

	// :14473/tcp — Clean unshaped TLS+HTTP/2 gRPC control on identical port block
	startGRPCWithEphemeral(":14473", cert, false)
	log.Println("[OK] :14473/tcp tls-grpc-control")

	// :14474/tcp+udp — Benign VBR WebRTC (/rtc/benign) & Prototype M2: Obscura v2 (/rtc/obscura2)
	if _, err := ml_evasion.ListenObscuraV2(":14474", *publicIP, 14474, cert); err != nil {
		log.Fatalf("obscura-v2: %v", err)
	}
	log.Println("[OK] :14474/tcp+udp benign-webrtc + obscura-v2 (Prototype M2)")

	log.Println("=== ML-EVASION V2 LAB SERVER READY ===")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func startCover(addr string, cert tls.Certificate) {
	blobs := make(map[string][]byte)
	for _, a := range ml_evasion.TargetCoverAssets {
		b := make([]byte, a.Size)
		for i := range b {
			b[i] = 'a' + byte((i*13+7)%26)
		}
		blobs[a.Path] = b
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, ok := blobs[r.URL.Path]
		if !ok {
			b = blobs["/"]
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})
	srv := &http.Server{Handler: mux}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		log.Fatalf("cover %s: %v", addr, err)
	}
	go func() { _ = srv.Serve(ln) }()
	log.Printf("[OK] %s/tcp benign-cover-v2", addr)
}

func startGRPCWithEphemeral(addr string, cert tls.Certificate, useEphemeral bool) {
	mux := http.NewServeMux()
	mux.HandleFunc("/grpc.tunnel.v1.ProxyService/Stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Lab-Auth") != "proto-lab-grpc" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		base := &safeH2Conn{body: r.Body, w: w, flusher: flusher, done: make(chan struct{})}
		if useEphemeral {
			ep := ml_evasion.NewEphemeralMaybenot(base, true)
			common.HandleTunnelStream(ep)
		} else {
			common.HandleTunnelStream(base)
		}
		<-base.done
	})
	srv := &http.Server{Handler: mux}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		log.Fatalf("grpc %s: %v", addr, err)
	}
	go func() { _ = srv.Serve(ln) }()
}

type safeH2Conn struct {
	body    interface{ Read([]byte) (int, error); Close() error }
	w       http.ResponseWriter
	flusher http.Flusher
	wmu     sync.Mutex
	closed  bool
	done    chan struct{}
	once    sync.Once
}

func (s *safeH2Conn) Read(p []byte) (int, error) { return s.body.Read(p) }
func (s *safeH2Conn) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	n, err := s.w.Write(p)
	if err == nil {
		s.flusher.Flush()
	}
	return n, err
}
func (s *safeH2Conn) Close() error {
	s.wmu.Lock()
	s.closed = true
	s.wmu.Unlock()
	s.once.Do(func() { close(s.done) })
	return s.body.Close()
}
func (s *safeH2Conn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (s *safeH2Conn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (s *safeH2Conn) SetDeadline(t time.Time) error      { return nil }
func (s *safeH2Conn) SetReadDeadline(t time.Time) error  { return nil }
func (s *safeH2Conn) SetWriteDeadline(t time.Time) error { return nil }
