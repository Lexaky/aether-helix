package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/whitelist"
)

func main() {
	mode := flag.String("mode", "probe", "mode: probe | speedtest | presets | home-bridge | turn-server | dns-server")
	vps := flag.String("vps", "2.26.137.58:8443", "direct NL VPS address")
	psk := flag.String("psk", "", "Aether PSK for speedtest mode")
	sni := flag.String("sni", "github.com", "Aether SNI for speedtest mode")
	dlBytes := flag.Int("bytes", 5*1024*1024, "download size per stream in speedtest mode")
	streams := flag.Int("streams", 2, "parallel download streams in speedtest mode")
	dnsSrv := flag.String("dns", "", "explicit DNS server (e.g. 77.88.8.8:53 for Android CGO=0)")
	listen := flag.String("listen", "127.0.0.1:3478", "listen address for server modes")
	domain := flag.String("domain", "t.helix.org", "base zone for Slipstream DNS server")
	user := flag.String("user", "helix", "TURN username")
	pass := flag.String("pass", "helix-pass", "TURN password")
	timeout := flag.Duration("timeout", 4*time.Second, "per-target probe timeout")
	jsonOut := flag.Bool("json", false, "output JSON")
	flag.Parse()

	switch *mode {
	case "probe":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		targets := whitelist.DefaultRussianWhitelistTargets(*vps)
		results := whitelist.RunProbeMatrixWithDNS(ctx, targets, *timeout, *dnsSrv)
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"checked_at": time.Now().Format(time.RFC3339),
				"summary":    whitelist.RankProbeCategories(results),
				"results":    results,
			})
			return
		}
		fmt.Print(whitelist.FormatProbeTable(results))
		fmt.Println("\nCategory Summary:")
		for cat, st := range whitelist.RankProbeCategories(results) {
			fmt.Printf("  %-11s : %d/%d PASS (fastest=%.1f ms)\n", cat, st.Passed, st.Total, st.MinRTTMs)
		}

	case "speedtest":
		if *psk == "" {
			fmt.Fprintln(os.Stderr, "speedtest requires -psk")
			os.Exit(2)
		}
		host, portStr, err := net.SplitHostPort(*vps)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid -vps: %v\n", err)
			os.Exit(2)
		}
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)
		cfg := core.DefaultConfig(host, *psk)
		cfg.TCPPort = port
		cfg.QUICPort = port
		cfg.SNI = *sni
		cfg.QUICSNI = *sni
		cfg.Carrier = core.CarrierHelix
		cfg.SocksAddr = "127.0.0.1:0"
		cfg.HTTPAddr = "127.0.0.1:0"

		eng := core.NewClientEngine()
		tConn := time.Now()
		if err := eng.Start(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "engine start failed: %v\n", err)
			os.Exit(1)
		}
		defer eng.Stop()
		connMs := float64(time.Since(tConn).Milliseconds())
		time.Sleep(800 * time.Millisecond) // allow multi-leg warmup
		st0 := eng.Status()
		fmt.Printf("[SpeedTest] Engine ready in %.0fms | carrier=%s legs=%d\n", connMs, st0.HelixCarrier, st0.HelixLegs)

		httpCli := &http.Client{
			Timeout: 35 * time.Second,
			Transport: &http.Transport{
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
					rwc, derr := eng.DialTarget(addr)
					if derr != nil {
						return nil, derr
					}
					if nc, ok := rwc.(net.Conn); ok {
						return nc, nil
					}
					return nil, fmt.Errorf("stream is not net.Conn")
				},
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
		}

		// 1. Measure 3x HTTPS TTFB to blocked instagram.com + cloudflare
		for _, targetURL := range []string{"https://www.instagram.com/", "https://1.1.1.1/cdn-cgi/trace"} {
			t0 := time.Now()
			resp, rerr := httpCli.Get(targetURL)
			if rerr != nil {
				fmt.Printf("  TTFB %-34s : FAIL (%v)\n", targetURL, rerr)
				continue
			}
			var one [64]byte
			_, _ = resp.Body.Read(one[:])
			ttfb := float64(time.Since(t0).Milliseconds())
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			fmt.Printf("  TTFB %-34s : HTTP %d | %.0f ms\n", targetURL, resp.StatusCode, ttfb)
		}

		// 2. Measure single-stream download throughput (Cloudflare speed endpoint)
		dlURL := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", *dlBytes)
		t1 := time.Now()
		resp1, err := httpCli.Get(dlURL)
		if err != nil {
			fmt.Printf("  Single-Stream (%d MB): FAIL (%v)\n", *dlBytes/(1024*1024), err)
		} else {
			n1, _ := io.Copy(io.Discard, resp1.Body)
			_ = resp1.Body.Close()
			dt1 := time.Since(t1)
			mbps1 := float64(n1*8) / (dt1.Seconds() * 1e6)
			fmt.Printf("  Single-Stream  %.2f MB in %v -> %.2f Mbps\n", float64(n1)/1e6, dt1.Round(time.Millisecond), mbps1)
		}

		// 3. Measure parallel multi-stream aggregate throughput
		var totBytes atomic.Int64
		t2 := time.Now()
		var wg sync.WaitGroup
		for i := 0; i < *streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, e := httpCli.Get(dlURL)
				if e != nil {
					return
				}
				n, _ := io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				totBytes.Add(n)
			}()
		}
		wg.Wait()
		dt2 := time.Since(t2)
		tot := totBytes.Load()
		mbpsM := float64(tot*8) / (dt2.Seconds() * 1e6)
		st1 := eng.Status()
		fmt.Printf("  Multi-Stream(%dx) %.2f MB in %v -> %.2f Mbps | legs=%d carrier=%s rot=%d zeroRTT=%d\n",
			*streams, float64(tot)/1e6, dt2.Round(time.Millisecond), mbpsM, st1.HelixLegs, st1.HelixCarrier, st1.HelixRotations, st1.HelixZeroRTT)

	case "presets":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(whitelist.RussianVKSPresets())

	case "turn-server":
		srv, err := whitelist.StartEmbeddedTURNServer(*listen, "127.0.0.1", "helix.turn.local", *user, *pass)
		if err != nil {
			fmt.Fprintf(os.Stderr, "turn server failed: %v\n", err)
			os.Exit(1)
		}
		defer srv.Close()
		fmt.Printf("[Helix-TURN Server] listening on %s (user=%s)\n", srv.Addr, *user)
		select {}

	case "dns-server":
		srv, err := whitelist.StartAuthoritativeDNSServer(*listen, *domain, func(c net.Conn) {
			defer c.Close()
			fmt.Printf("[Helix-Slipstream] accepted DNS tunnel session from %s\n", c.RemoteAddr())
			buf := make([]byte, 4096)
			for {
				n, rerr := c.Read(buf)
				if n > 0 {
					_, _ = c.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "dns server failed: %v\n", err)
			os.Exit(1)
		}
		defer srv.Close()
		fmt.Printf("[Helix-Slipstream DNS] listening on %s (zone=%s)\n", srv.Addr(), *domain)
		select {}

	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}
