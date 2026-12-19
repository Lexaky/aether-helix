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
	"sync"
	"time"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/water"
)
func main() {
	const uri = "aether://eyJuYW1lIjoiQWV0aGVyIFNlcnZlciIsImhvc3QiOiIyLjI2LjEzNy41OCIsInRjcF9wb3J0Ijo4NDQzLCJxdWljX3BvcnQiOjg0NDMsInJ0Y19wb3J0Ijo4NDQ0LCJwc2siOiIxZDI0MzU0MzgxNjM2YjQwOWFhYjVlNzQzMzFlYmVhNjQzMGUwYTI4YzA5OWQ4ZjciLCJzbmkiOiJnaXRodWIuY29tIiwicXVpY19zbmkiOiJnaXRodWIuY29tIiwiY2FycmllciI6ImF1dG8iLCJzb2Nrc19hZGRyIjoiMTI3LjAuMC4xOjE5ODA4IiwiaHR0cF9hZGRyIjoiMTI3LjAuMC4xOjE5ODA5IiwidmlkZW9fcHBmIjo1fQ"
	cfg, err := core.ParseURI(uri)
	if err != nil { panic(err) }

	// 1. Unauthenticated Active-Prober check -> must receive real GitHub CA cert!
	uconn, uerr := tls.DialWithDialer(&net.Dialer{Timeout: 6 * time.Second}, "tcp", "2.26.137.58:8443", &tls.Config{ServerName: "github.com"})
	if uerr == nil {
		st := uconn.ConnectionState()
		cn := ""
		issuer := ""
		if len(st.PeerCertificates) > 0 {
			cn = st.PeerCertificates[0].Subject.CommonName
			issuer = st.PeerCertificates[0].Issuer.Organization[0]
		}
		fmt.Printf("[1] UNAUTH PROBER -> VERIFIED CA CERT OK! CN=%s Issuer=%s\n", cn, issuer)
		_ = uconn.Close()
	} else {
		fmt.Printf("[1] UNAUTH PROBER ERR: %v\n", uerr)
	}

	// 2. Fetch & Ed25519-verify live WATER v2 <1KB micro-WASM bundle from /api/v1/watm!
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
		mr, merr := water.NewMicroRuntimeFromBundle(context.Background(), &b, pub)
		if merr == nil {
			encLen, rerr := mr.RoundTripVerify([]byte("LIVE-VPS-WATER-V2-VERIFY"))
			fmt.Printf("[2] WATER v2 LIVE FETCH -> name=%s raw=%dB gzip=%dB Ed25519=OK roundtrip=%v (%dB)\n",
				b.Manifest.Name, b.Manifest.RawSize, len(b.GzipWasm), rerr == nil, encLen)
			_ = mr.Close()
		} else {
			fmt.Printf("[2] WATER v2 VERIFY ERR: %v\n", merr)
		}
	} else {
		fmt.Printf("[2] WATER v2 FETCH ERR: %v\n", err)
	}
	trW.CloseIdleConnections()

	// 3. Start full ClientEngine v5.0!
	eng := core.NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		fmt.Printf("[3] ENGINE START ERR: %v\n", err)
		return
	}
	defer eng.Stop()
	// Give Leg #2 (Helix-QUICstep UDP) ~2.5s to complete Two-Channel migration & attach!
	time.Sleep(2500 * time.Millisecond)
	st := eng.Status()
	fmt.Printf("[3] ENGINE v%s READY -> carrier=%s helixCarrier=[%s] legs=%d 0rtt=%d\n",
		st.Version, st.ActiveCarrier, st.HelixCarrier, st.HelixLegs, st.HelixZeroRTT)

	pURL, _ := url.Parse("http://" + cfg.HTTPAddr)
	pCli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		Timeout:   25 * time.Second,
	}

	// 4. Test real blocked https://www.instagram.com/ through Aether-Helix v5.0!
	t0 := time.Now()
	resp, err := pCli.Get("https://www.instagram.com/")
	if err != nil {
		fmt.Printf("[4] INSTAGRAM ERR: %v\n", err)
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		fmt.Printf("[4] INSTAGRAM LIVE -> HTTP %d | %d bytes in %.0f ms\n",
			resp.StatusCode, len(body), float64(time.Since(t0).Milliseconds()))
	}

	// 5. Live 1-stream & 4-stream throughput over Aether-Helix v5.0 (Cloudflare speed test 5MB)!
	dl := func(bytes int) (int64, float64, error) {
		ts := time.Now()
		r, err := pCli.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytes))
		if err != nil { return 0, 0, err }
		n, err := io.Copy(io.Discard, r.Body)
		r.Body.Close()
		dur := time.Since(ts).Seconds()
		return n, float64(n*8) / (dur * 1e6), err
	}
	n1, mbps1, err1 := dl(5 * 1024 * 1024)
	fmt.Printf("[5a] 1-STREAM 5MB -> %.2f MB @ %.2f Mbps (err=%v)\n", float64(n1)/(1024*1024), mbps1, err1)

	t4 := time.Now()
	var wg sync.WaitGroup
	var tot4 int64
	var mu sync.Mutex
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, _, _ := dl(3 * 1024 * 1024)
			mu.Lock(); tot4 += n; mu.Unlock()
		}()
	}
	wg.Wait()
	mbps4 := float64(tot4*8) / (time.Since(t4).Seconds() * 1e6)
	fmt.Printf("[5b] 4-STREAM 12MB -> %.2f MB @ %.2f Mbps\n", float64(tot4)/(1024*1024), mbps4)

	st2 := eng.Status()
	fmt.Printf("[6] FINAL TELEMETRY -> helixCarrier=[%s] legs=%d 0rtt=%d rot=%d cover=%d pqEp=%d spqrEp=%d rlncRec=%d stormP0=%d tx=%.2fMB rx=%.2fMB\n",
		st2.HelixCarrier, st2.HelixLegs, st2.HelixZeroRTT, st2.HelixRotations, st2.HelixCover,
		st2.HelixPQEpochs, st2.HelixSPQREpochs, st2.HelixRLNCRec, st2.HelixSTORMP0,
		float64(st2.TxBytes)/(1024*1024), float64(st2.RxBytes)/(1024*1024))
}
