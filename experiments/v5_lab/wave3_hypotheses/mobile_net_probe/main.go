package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

type NetProbeReport struct {
	Timestamp        string             `json:"timestamp"`
	PureSynRTTMs     map[string]float64 `json:"n10_pure_tcp_syn_rtt_ms"`
	H2Port8080Check  string             `json:"h2_port8080_scope_check"`
	CFDirectErr      string             `json:"cloudflare_direct_status"`
	H16AutoTuneMbps  float64            `json:"h16_autotune_mbps"`
	H16Pinned1MBMbps float64            `json:"h16_pinned_1mb_mbps"`
	H15Direct1Str    float64            `json:"h15_direct_1stream_mbps"`
	H15Direct2Str    float64            `json:"h15_direct_2stream_mbps"`
	H15Direct4Str    float64            `json:"h15_direct_4stream_mbps"`
	H15Target        string             `json:"h15_target"`
}

func initDNS() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			for _, ns := range []string{"77.88.8.8:53", "8.8.8.8:53"} {
				if c, err := d.DialContext(ctx, "udp", ns); err == nil {
					return c, nil
				}
			}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}
}

func dlURL(targetURL string, maxBytes int64, streams int, pin1MB bool) (float64, string) {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tr := &http.Transport{
		MaxIdleConnsPerHost: streams + 2,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err == nil && pin1MB {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetReadBuffer(1 << 20)
					_ = tc.SetWriteBuffer(1 << 20)
				}
			}
			return c, err
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 18 * time.Second}
	t0 := time.Now()
	var wg sync.WaitGroup
	var tot int64
	var mu sync.Mutex
	var lastErr string
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", targetURL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := cli.Do(req)
			if err != nil {
				mu.Lock()
				lastErr = err.Error()
				mu.Unlock()
				return
			}
			n, rerr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
			resp.Body.Close()
			mu.Lock()
			tot += n
			if rerr != nil && n == 0 {
				lastErr = rerr.Error()
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	dur := time.Since(t0).Seconds()
	if dur <= 0 || tot == 0 {
		return 0, lastErr
	}
	return float64(tot*8) / (dur * 1e6), fmt.Sprintf("OK(%dB)", tot)
}

func main() {
	initDNS()
	rep := NetProbeReport{
		Timestamp:    time.Now().Format(time.RFC3339),
		PureSynRTTMs: make(map[string]float64),
	}

	fmt.Println("=== [1] N10 PURE TCP-SYN RTT (PRE-RESOLVED IP, NO DNS IN TIMER!) ===")
	targets := []struct{ name, host, port string }{
		{"ya.ru", "ya.ru", "443"},
		{"vk.com", "vk.com", "443"},
		{"www.apple.com", "www.apple.com", "443"},
		{"www.cloudflare.com", "www.cloudflare.com", "443"},
		{"github.com", "github.com", "443"},
		{"nl.wikipedia.org", "nl.wikipedia.org", "443"},
		{"vps_2.26.137.58:8080", "2.26.137.58", "8080"},
	}
	for _, tgt := range targets {
		ip := tgt.host
		if net.ParseIP(ip) == nil {
			ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", tgt.host)
			if err != nil || len(ips) == 0 {
				fmt.Printf("  %-22s -> DNS_FAIL(%v)\n", tgt.name, err)
				continue
			}
			ip = ips[0].String()
		}
		var rtts []float64
		for i := 0; i < 5; i++ {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, tgt.port), 4*time.Second)
			if err == nil {
				rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
				_ = c.Close()
			}
		}
		if len(rtts) > 0 {
			sort.Float64s(rtts)
			med := rtts[len(rtts)/2]
			rep.PureSynRTTMs[tgt.name] = float64(int(med*10)) / 10
			fmt.Printf("  %-22s (%-15s) -> pure SYN med=%.1f ms (min=%.1f max=%.1f)\n", tgt.name, ip, med, rtts[0], rtts[len(rtts)-1])
		}
	}

	fmt.Println("=== [2] H2 PORT-SCOPE CHECK ON VPS 2.26.137.58:8080 (WHILE :8443 IN 3-STRIKE BAN!) ===")
	c8080, err := net.DialTimeout("tcp", "2.26.137.58:8080", 4*time.Second)
	if err != nil {
		rep.H2Port8080Check = "DIAL_ERR:" + err.Error()
	} else {
		_ = c8080.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = c8080.Write([]byte("GET / HTTP/1.0\r\nHost: 2.26.137.58\r\n\r\n"))
		buf := make([]byte, 128)
		n, rerr := c8080.Read(buf)
		c8080.Close()
		if n > 0 {
			rep.H2Port8080Check = fmt.Sprintf("PASS_HTTP_REPLY(%dB)", n)
		} else {
			rep.H2Port8080Check = fmt.Sprintf("NO_REPLY(%v)", rerr)
		}
	}
	fmt.Printf("  2.26.137.58:8080 -> %s\n", rep.H2Port8080Check)

	fmt.Println("=== [3] H16 + H15 DIRECT LTE DOWNLOAD (CLOUDFLARE CHECK + MIRROR/GITHUB) ===")
	cfMbps, cfSt := dlURL("https://speed.cloudflare.com/__down?bytes=2097152", 2*1024*1024, 1, false)
	rep.CFDirectErr = fmt.Sprintf("%.2f Mbps (%s)", cfMbps, cfSt)
	fmt.Printf("  speed.cloudflare.com -> %s\n", rep.CFDirectErr)

	// Test direct fast HTTPS mirror on YOTA LTE (Russian/EU CDN without TLS block)
	candidates := []struct{ name, url string }{
		{"mirror.yandex.ru", "https://mirror.yandex.ru/ubuntu/ls-lR.gz"},
		{"github_release", "https://github.com/torvalds/linux/archive/refs/tags/v6.1.tar.gz"},
	}
	for _, cand := range candidates {
		m1, st1 := dlURL(cand.url, 3*1024*1024, 1, false)
		if m1 > 0.5 {
			rep.H15Target = cand.name
			rep.H16AutoTuneMbps = m1
			rep.H15Direct1Str = m1
			mPin, _ := dlURL(cand.url, 3*1024*1024, 1, true)
			rep.H16Pinned1MBMbps = mPin
			m2, _ := dlURL(cand.url, 2*1024*1024, 2, false)
			rep.H15Direct2Str = m2
			m4, _ := dlURL(cand.url, 2*1024*1024, 4, false)
			rep.H15Direct4Str = m4
			fmt.Printf("  [%s] H16 AutoTune=%.2f Mbps | Pinned1MB=%.2f Mbps | H15 1str=%.2f | 2str=%.2f | 4str=%.2f Mbps (%s)\n",
				cand.name, m1, mPin, m1, m2, m4, st1)
			break
		}
		fmt.Printf("  [%s] skipped (%.2f Mbps, %s)\n", cand.name, m1, st1)
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile("/data/local/tmp/mobile_net_probe.json", b, 0644)
	fmt.Println("NET PROBE COMPLETE")
}
