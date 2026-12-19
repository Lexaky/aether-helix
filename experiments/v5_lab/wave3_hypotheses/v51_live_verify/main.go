package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/water"
)

type LiveV51Report struct {
	Timestamp     string  `json:"timestamp"`
	Platform      string  `json:"platform"`
	H2Port8443OK  bool    `json:"h2_port8443_ready_after_cooldown"`
	WaterV2OK     bool    `json:"water_v2_952b_ed25519_ok"`
	Version       string  `json:"engine_version"`
	Carrier       string  `json:"helix_carrier"`
	Legs          int     `json:"helix_legs"`
	ZeroRTT       int64   `json:"helix_zero_rtt"`
	ConnectMs     int64   `json:"connect_ms"`
	InstaStatus   string  `json:"instagram_via_v51"`
	OneStreamMbps float64 `json:"speed_1stream_mbps"`
	FourStrMbps   float64 `json:"speed_4stream_mbps"`
	SPQREpochs    uint32  `json:"spqr_epochs"`
	SlidingRLCRec int64   `json:"sliding_rlc_recovered"`
	STORMP0       int64   `json:"storm_p0_mirrored"`
	Logs          []string `json:"engine_logs"`
}

func initAndroidDNS() {
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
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
}

func main() {
	initAndroidDNS()
	outPath := "experiments/v5_lab/wave3_hypotheses/live_v51_verify.json"
	if len(os.Args) > 1 {
		outPath = os.Args[1]
	}

	const uri = "aether://eyJuYW1lIjoiQWV0aGVyIFNlcnZlciIsImhvc3QiOiIyLjI2LjEzNy41OCIsInRjcF9wb3J0Ijo4NDQzLCJxdWljX3BvcnQiOjg0NDMsInJ0Y19wb3J0Ijo4NDQ0LCJwc2siOiIxZDI0MzU0MzgxNjM2YjQwOWFhYjVlNzQzMzFlYmVhNjQzMGUwYTI4YzA5OWQ4ZjciLCJzbmkiOiJnaXRodWIuY29tIiwicXVpY19zbmkiOiJnaXRodWIuY29tIiwiY2FycmllciI6ImF1dG8iLCJzb2Nrc19hZGRyIjoiMTI3LjAuMC4xOjE5OTI4IiwiaHR0cF9hZGRyIjoiMTI3LjAuMC4xOjE5OTI5IiwidmlkZW9fcHBmIjo1fQ"
	cfg, _ := core.ParseURI(uri)
	rep := LiveV51Report{
		Timestamp: time.Now().Format(time.RFC3339),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}

	// 1. Check :8443 Chrome_131 readiness (confirms H2 ban recovery on YOTA LTE!)
	if raw, err := net.DialTimeout("tcp", "2.26.137.58:8443", 4*time.Second); err == nil {
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
		uc := utls.UClient(raw, &utls.Config{ServerName: "github.com", InsecureSkipVerify: true}, utls.HelloChrome_131)
		if uc.Handshake() == nil {
			rep.H2Port8443OK = true
		}
		_ = raw.Close()
	}
	fmt.Printf("[%s] :8443 Chrome_131 ready = %v\n", rep.Platform, rep.H2Port8443OK)

	// 2. Verify WATER v2 952B micro-WASM fetch + Ed25519 signature
	trW := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return reality.DialRealityUTLS(ctx, "2.26.137.58:8443", "github.com", cfg.PSK)
		},
	}
	cliW := &http.Client{Transport: trW, Timeout: 8 * time.Second}
	reqW, _ := http.NewRequest("GET", "https://github.com/api/v1/watm", nil)
	reqW.Header.Set("X-Aether-Diag", diag.AuthToken(cfg.PSK))
	if resp, err := cliW.Do(reqW); err == nil {
		var b water.SignedBundle
		_ = json.NewDecoder(resp.Body).Decode(&b)
		resp.Body.Close()
		pub, _ := water.DeriveBundleSigningKey(cfg.PSK)
		if mr, err := water.NewMicroRuntimeFromBundle(context.Background(), &b, pub); err == nil {
			if _, rerr := mr.RoundTripVerify([]byte("HELIX-V51-LIVE-VERIFY")); rerr == nil {
				rep.WaterV2OK = true
			}
			_ = mr.Close()
		}
	}
	trW.CloseIdleConnections()

	// 3. Start full Aether-Helix v5.1.0 engine (Kemeleon + AES-256-GCM + RFC9001 AES-HP + Sliding RLC + N19!)
	eng := core.NewClientEngine()
	tConn := time.Now()
	if err := eng.Start(cfg); err != nil {
		fmt.Printf("[%s] ENGINE START ERR: %v\n", rep.Platform, err)
		b, _ := json.MarshalIndent(rep, "", "  ")
		_ = os.WriteFile(outPath, b, 0644)
		return
	}
	defer eng.Stop()
	rep.ConnectMs = time.Since(tConn).Milliseconds()
	time.Sleep(2500 * time.Millisecond)

	st := eng.Status()
	rep.Version = st.Version
	rep.Carrier = st.HelixCarrier
	rep.Legs = st.HelixLegs
	rep.ZeroRTT = st.HelixZeroRTT
	fmt.Printf("[%s] Aether v%s READY (%dms): carrier=[%s] legs=%d 0rtt=%d waterV2=%v\n",
		rep.Platform, st.Version, rep.ConnectMs, st.HelixCarrier, st.HelixLegs, st.HelixZeroRTT, rep.WaterV2OK)

	pURL, _ := url.Parse("http://" + cfg.HTTPAddr)
	pTr := &http.Transport{
		Proxy:               http.ProxyURL(pURL),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 8,
	}
	defer pTr.CloseIdleConnections()
	pCli := &http.Client{Transport: pTr, Timeout: 25 * time.Second}

	// 4. Fetch blocked instagram.com over v5.1.0!
	tI := time.Now()
	reqI, _ := http.NewRequest("GET", "https://www.instagram.com/", nil)
	reqI.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 16; RMX5000) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36")
	if r, err := pCli.Do(reqI); err == nil {
		nb, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 256*1024))
		r.Body.Close()
		rep.InstaStatus = fmt.Sprintf("HTTP_%d_%dB_%dms", r.StatusCode, nb, time.Since(tI).Milliseconds())
	} else {
		rep.InstaStatus = "ERR:" + err.Error()
	}
	fmt.Printf("[%s] INSTAGRAM VIA HELIX v5.1 -> %s\n", rep.Platform, rep.InstaStatus)

	// 5. Measure 1-stream and 4-stream throughput through v5.1.0!
	dl := func(sz int) int64 {
		r, err := pCli.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", sz))
		if err != nil {
			return 0
		}
		n, _ := io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return n
	}
	t1 := time.Now()
	n1 := dl(4 * 1024 * 1024)
	if d1 := time.Since(t1).Seconds(); d1 > 0 && n1 > 0 {
		rep.OneStreamMbps = float64(n1*8) / (d1 * 1e6)
	}
	t4 := time.Now()
	var wg sync.WaitGroup
	var tot4 int64
	var mu sync.Mutex
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := dl(2 * 1024 * 1024)
			mu.Lock()
			tot4 += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if d4 := time.Since(t4).Seconds(); d4 > 0 && tot4 > 0 {
		rep.FourStrMbps = float64(tot4*8) / (d4 * 1e6)
	}

	st2 := eng.Status()
	rep.Carrier = st2.HelixCarrier
	rep.Legs = st2.HelixLegs
	rep.ZeroRTT = st2.HelixZeroRTT
	rep.SPQREpochs = st2.HelixSPQREpochs
	rep.SlidingRLCRec = st2.HelixRLNCRec
	rep.STORMP0 = st2.HelixSTORMP0
	rep.Logs = st2.Logs
	fmt.Printf("[%s] SPEED v5.1: 1-str=%.2f Mbps | 4-str=%.2f Mbps | carrier=[%s] legs=%d spqr=%d slidingRLC=%d stormP0=%d\n",
		rep.Platform, rep.OneStreamMbps, rep.FourStrMbps, rep.Carrier, rep.Legs, rep.SPQREpochs, rep.SlidingRLCRec, rep.STORMP0)

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(outPath, b, 0644)
}
