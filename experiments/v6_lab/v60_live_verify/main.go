package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

type LiveV60Report struct {
	Timestamp     string  `json:"timestamp"`
	Platform      string  `json:"platform"`
	N2PDKBytes    int     `json:"n2_pdk_pk_bytes"`
	N2PDKPinMatch bool    `json:"n2_pdk_sha256_pin_match"`
	N8H2ConnectOK bool    `json:"n8_h2connect_live_helix_v6_ok"`
	N8H2LatencyMs int64   `json:"n8_h2connect_hs_ms"`
	Version       string  `json:"engine_version"`
	Carrier       string  `json:"helix_carrier"`
	Legs          int     `json:"helix_legs"`
	ZeroRTT       int64   `json:"helix_zero_rtt"`
	InstaStatus   string  `json:"instagram_via_v60"`
	OneStreamMbps float64 `json:"speed_1stream_mbps"`
	FourStrMbps   float64 `json:"speed_4stream_mbps"`
	SPQREpochs    uint32  `json:"spqr_epochs"`
	SlidingRLCRec int64   `json:"sliding_rlc_recovered"`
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
	outPath := "experiments/v6_lab/live_v60_pc.json"
	if len(os.Args) > 1 {
		outPath = os.Args[1]
	}

	const uri = "aether://eyJuYW1lIjoiQWV0aGVyIFNlcnZlciIsImhvc3QiOiIyLjI2LjEzNy41OCIsInRjcF9wb3J0Ijo4NDQzLCJxdWljX3BvcnQiOjg0NDMsInJ0Y19wb3J0Ijo4NDQ0LCJwc2siOiIxZDI0MzU0MzgxNjM2YjQwOWFhYjVlNzQzMzFlYmVhNjQzMGUwYTI4YzA5OWQ4ZjciLCJzbmkiOiJnaXRodWIuY29tIiwicXVpY19zbmkiOiJnaXRodWIuY29tIiwiY2FycmllciI6ImF1dG8iLCJzb2Nrc19hZGRyIjoiMTI3LjAuMC4xOjE5OTM4IiwiaHR0cF9hZGRyIjoiMTI3LjAuMC4xOjE5OTM5IiwidmlkZW9fcHBmIjo1fQ"
	cfg, _ := core.ParseURI(uri)
	rep := LiveV60Report{
		Timestamp: time.Now().Format(time.RFC3339),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}

	// 1. Verify live N2 /api/v1/pdk download (261,120B Classic McEliece mceliece348864 PK + SHA-256 pin!)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return reality.DialRealityUTLS(ctx, "2.26.137.58:8443", "github.com", cfg.PSK)
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	reqP, _ := http.NewRequest("GET", "https://github.com/api/v1/pdk", nil)
	reqP.Header.Set("X-Aether-Diag", diag.AuthToken(cfg.PSK))
	if resp, err := cli.Do(reqP); err == nil {
		pkRaw, _ := io.ReadAll(resp.Body)
		hdrHash := resp.Header.Get("X-Aether-PDK-SHA256")
		resp.Body.Close()
		rep.N2PDKBytes = len(pkRaw)
		sum := sha256.Sum256(pkRaw)
		if len(pkRaw) == helix_crypto.McEliecePKSize && hex.EncodeToString(sum[:]) == hdrHash {
			rep.N2PDKPinMatch = true
		}
	}
	tr.CloseIdleConnections()
	fmt.Printf("[%s] N2 /api/v1/pdk: %dB pinMatch=%v\n", rep.Platform, rep.N2PDKBytes, rep.N2PDKPinMatch)

	// 2. Verify live N8 /wt/v6 HTTP/2 Extended CONNECT carrying Helix v6.0!
	tH2 := time.Now()
	ctx8, cancel8 := context.WithTimeout(context.Background(), 10*time.Second)
	if st8, err := h2connect.DialReality(ctx8, "2.26.137.58:8443", "github.com", cfg.PSK); err == nil {
		if hs8, err := helix_crypto.ClientHandshake(st8, cfg.PSK, helix_crypto.Options{}); err == nil {
			rep.N8H2ConnectOK = true
			rep.N8H2LatencyMs = time.Since(tH2).Milliseconds()
			_ = hs8.Close()
		} else {
			_ = st8.Close()
		}
	}
	cancel8()
	fmt.Printf("[%s] N8 /wt/v6 H2-Connect + Helix v6.0 HS: ok=%v (%dms)\n", rep.Platform, rep.N8H2ConnectOK, rep.N8H2LatencyMs)

	// 3. Verify full Aether-Helix v6.0.0 ClientEngine live!
	eng := core.NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		fmt.Printf("[%s] ENGINE ERR: %v\n", rep.Platform, err)
	} else {
		defer eng.Stop()
		time.Sleep(2200 * time.Millisecond)
		st := eng.Status()
		rep.Version = st.Version
		rep.Carrier = st.HelixCarrier
		rep.Legs = st.HelixLegs
		rep.ZeroRTT = st.HelixZeroRTT

		pURL, _ := url.Parse("http://" + cfg.HTTPAddr)
		pTr := &http.Transport{Proxy: http.ProxyURL(pURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxIdleConnsPerHost: 8}
		defer pTr.CloseIdleConnections()
		pCli := &http.Client{Transport: pTr, Timeout: 25 * time.Second}

		tI := time.Now()
		if r, err := pCli.Get("https://www.instagram.com/"); err == nil {
			nb, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 256*1024))
			r.Body.Close()
			rep.InstaStatus = fmt.Sprintf("HTTP_%d_%dB_%dms", r.StatusCode, nb, time.Since(tI).Milliseconds())
		} else {
			rep.InstaStatus = "ERR:" + err.Error()
		}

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
		if n1 := dl(4 * 1024 * 1024); n1 > 0 {
			rep.OneStreamMbps = float64(n1*8) / (time.Since(t1).Seconds() * 1e6)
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
		if tot4 > 0 {
			rep.FourStrMbps = float64(tot4*8) / (time.Since(t4).Seconds() * 1e6)
		}
		st2 := eng.Status()
		rep.Carrier = st2.HelixCarrier
		rep.Legs = st2.HelixLegs
		rep.SPQREpochs = st2.HelixSPQREpochs
		rep.SlidingRLCRec = st2.HelixRLNCRec
		fmt.Printf("[%s] LIVE v%s: 1str=%.2f Mbps | 4str=%.2f Mbps | carrier=[%s] legs=%d spqr=%d slidingRLC=%d insta=%s\n",
			rep.Platform, rep.Version, rep.OneStreamMbps, rep.FourStrMbps, rep.Carrier, rep.Legs, rep.SPQREpochs, rep.SlidingRLCRec, rep.InstaStatus)
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(outPath, b, 0644)
}
