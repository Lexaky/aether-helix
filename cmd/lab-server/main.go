package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/fep"
	"proto-lab/pkg/huma"
	"proto-lab/pkg/masque"
	"proto-lab/pkg/maybenot"
	"proto-lab/pkg/tlsgrpc"
	"proto-lab/pkg/water"
	"proto-lab/pkg/webrtc_obscura"
	"proto-lab/pkg/xhttp"
)

func main() {
	publicIP := flag.String("public-ip", "2.26.137.58", "Public IP for WebRTC ICE 1:1 NAT")
	watmDir := flag.String("watm-dir", "/opt/proto-lab/watm", "Directory containing .wasm WATM modules")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	cert, err := common.GenerateSelfSignedCert("cdn.example.net")
	if err != nil {
		log.Fatalf("cert gen failed: %v", err)
	}

	ctx := context.Background()

	// :14430 — Benign Cover HTTPS/HTTP2 Web Server (control dataset + active-probe fallback target)
	startCoverWeb(":14430", cert)

	// :14431 — Baseline A: fep-naive
	startFEPNaive(":14431")

	// :14432 — Baseline B: tls-grpc (uTLS + HTTP/2 gRPC)
	if _, _, err := tlsgrpc.ListenAndServe(":14432", cert, maybenot.ProfileOff); err != nil {
		log.Fatalf("tls-grpc :14432: %v", err)
	}
	log.Println("[OK] :14432/tcp tls-grpc (Baseline B)")

	// :14433, :14434, :14435 — Baseline C (xhttp-1path) & Direction 5 (xhttp-3path TrafficSliver)
	if _, _, err := xhttp.ListenMulti([]string{":14433", ":14434", ":14435"}, cert); err != nil {
		log.Fatalf("xhttp :14433-14435: %v", err)
	}
	log.Println("[OK] :14433-14435/tcp xhttp-split & TrafficSliver multi-path (Dir 5)")

	// :14436 — Direction 1: Huma (NDSS 2026 Deferred Traffic Replacement)
	if _, _, err := huma.ListenAndServe(":14436", cert, fep.DefaultPSK); err != nil {
		log.Fatalf("huma :14436: %v", err)
	}
	log.Println("[OK] :14436/tcp huma-deferred (Dir 1, NDSS 2026)")

	// :14437 — Direction 2a: WATER + Proteus WATM #1 (morph_tls.wasm)
	startWATER(ctx, ":14437", filepath.Join(*watmDir, "morph_tls.wasm"))

	// :14438 — Direction 2b: WATER + Proteus WATM #2 (morph_http.wasm, hot-swapped runtime module!)
	startWATER(ctx, ":14438", filepath.Join(*watmDir, "morph_http.wasm"))

	// :14439 — Direction 3a: Maybenot PFSM (DAITA profile) over TLS+gRPC
	if _, _, err := tlsgrpc.ListenAndServe(":14439", cert, maybenot.ProfileDAITA); err != nil {
		log.Fatalf("maybenot-daita :14439: %v", err)
	}
	log.Println("[OK] :14439/tcp maybenot-daita (Dir 3, WPES 2023 / DAITA)")

	// :14440 — Direction 3b: Maybenot PFSM (Low early-window profile)
	if _, _, err := tlsgrpc.ListenAndServe(":14440", cert, maybenot.ProfileLow); err != nil {
		log.Fatalf("maybenot-low :14440: %v", err)
	}
	log.Println("[OK] :14440/tcp maybenot-low (Dir 3, early-window)")

	// :14441 — Direction 3c: Maybenot Constant-Rate (CBR upper-bound defense)
	if _, _, err := tlsgrpc.ListenAndServe(":14441", cert, maybenot.ProfileConstant); err != nil {
		log.Fatalf("maybenot-cbr :14441: %v", err)
	}
	log.Println("[OK] :14441/tcp maybenot-cbr (Dir 3, constant-rate)")

	// :14442 — Direction 7: Formal FEP (ACM CCS 2024 + USENIX 2023 Exemption + Transparent Fallback to :14430)
	startFEPFormal(":14442", "127.0.0.1:14430")

	// :14443/udp — Direction 6: HTTP/3 MASQUE + QUICstep (clean link)
	if _, err := masque.ListenAndServe(":14443", cert, 0, 0); err != nil {
		log.Fatalf("masque :14443: %v", err)
	}
	log.Println("[OK] :14443/udp masque-quic + QUICstep (Dir 6)")

	// :14444/udp — Direction 6 (degraded 4% loss + 25ms jitter for Differential Degradation benchmark)
	if _, err := masque.ListenAndServe(":14444", cert, 0.04, 25); err != nil {
		log.Fatalf("masque-lossy :14444: %v", err)
	}
	log.Println("[OK] :14444/udp masque-quic-lossy (4% loss, 25ms jitter)")

	// :14445/tcp + :14445/udp — Direction 4: Obscura WebRTC DTLS-SRTP media + DataChannel tunnel
	if _, err := webrtc_obscura.ListenAndServe(":14445", *publicIP, 14445, cert); err != nil {
		log.Fatalf("webrtc-obscura :14445: %v", err)
	}
	log.Println("[OK] :14445/tcp+udp webrtc-obscura (Dir 4, PoPETs 2026)")

	log.Println("=== ALL 14 PROTO-LAB ENDPOINTS READY ===")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("Shutting down lab-server cleanly.")
}

func startCoverWeb(addr string, cert tls.Certificate) {
	rng := rand.New(rand.NewSource(1337))
	makeBlob := func(n int) []byte {
		b := make([]byte, n)
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \n;{}()=.,-_"
		for i := range b {
			b[i] = chars[rng.Intn(len(chars))]
		}
		return b
	}
	assets := map[string][]byte{
		"/":                     makeBlob(6144),
		"/assets/app.bundle.js": makeBlob(36864),
		"/assets/styles.css":    makeBlob(10240),
		"/api/v1/feed.json":     makeBlob(14336),
		"/media/hero.webp":      makeBlob(57344),
		"/bulk":                 makeBlob(524288),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, ok := assets[r.URL.Path]
		if !ok {
			body = assets["/"]
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	srv := &http.Server{Handler: mux}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		log.Fatalf("cover web %s: %v", addr, err)
	}
	go func() { _ = srv.Serve(ln) }()
	log.Printf("[OK] %s/tcp benign-cover HTTPS/HTTP2", addr)
}

func startFEPNaive(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("fep-naive %s: %v", addr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				fc, err := fep.AcceptNaive(raw, fep.DefaultPSK)
				if err != nil {
					return
				}
				common.HandleTunnelStream(fc)
			}(c)
		}
	}()
	log.Printf("[OK] %s/tcp fep-naive (Baseline A)", addr)
}

func startFEPFormal(addr, fallbackAddr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("fep-ccs2024 %s: %v", addr, err)
	}
	rc := fep.NewReplayCache()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				fc, fellBack, err := fep.AcceptFormal(raw, fep.DefaultPSK, rc, fallbackAddr)
				if err != nil || fellBack || fc == nil {
					return
				}
				common.HandleTunnelStream(fc)
			}(c)
		}
	}()
	log.Printf("[OK] %s/tcp fep-ccs2024 (Dir 7, fallback -> %s)", addr, fallbackAddr)
}

func startWATER(ctx context.Context, addr, wasmPath string) {
	rt, err := water.LoadWATM(ctx, wasmPath)
	if err != nil {
		log.Fatalf("water load %s: %v", wasmPath, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("water listen %s: %v", addr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				wc, err := rt.Wrap(raw)
				if err != nil {
					raw.Close()
					return
				}
				common.HandleTunnelStream(wc)
			}(c)
		}
	}()
	log.Printf("[OK] %s/tcp water-wasm (%s) (Dir 2, FOCI 2024)", addr, filepath.Base(wasmPath))
}

var _ fmt.Stringer = nil
