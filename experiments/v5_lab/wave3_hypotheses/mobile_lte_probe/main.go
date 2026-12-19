package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/water"
)

type MobileReport struct {
	Timestamp          string             `json:"timestamp"`
	CarrierInfo        string             `json:"carrier_info"`
	N10RTTs            map[string]float64 `json:"n10_mobile_lte_rtt_ms"`
	DirectInsta        string             `json:"direct_instagram_plain"`
	TLO07Insta         string             `json:"tlo07_instagram_mobile_tspu"`
	TLO11Insta         string             `json:"tlo11_instagram_mobile_tspu"`
	H1RecordedEarlier  string             `json:"h1_mobile_recorded_earlier"`
	H2BanClearedCheck  string             `json:"h2_ban_cleared_check"`
	H16AutoTune        float64            `json:"h16_autotune_mbps"`
	H16Pinned1MB       float64            `json:"h16_pinned_1mb_mbps"`
	H15DirectCF1Stream float64            `json:"h15_direct_cf_1stream_mbps"`
	H15DirectCF4Stream float64            `json:"h15_direct_cf_4stream_mbps"`
	WaterV2OK          bool               `json:"water_v2_952b_ok"`
	HelixCarrier       string             `json:"helix_v5_carrier"`
	HelixLegs          int                `json:"helix_v5_legs"`
	Helix0RTT          int64              `json:"helix_v5_0rtt"`
	InstaViaV5         string             `json:"instagram_via_helix_v5"`
	V5OneStream        float64            `json:"helix_v5_1stream_mbps"`
	V5TwoStream        float64            `json:"helix_v5_2stream_mbps"`
	V5FourStream       float64            `json:"helix_v5_4stream_mbps"`
	V5DirectOnly1Str   float64            `json:"helix_v5_direct_tcp_only_1stream_mbps"`
	V5DirectOnly4Str   float64            `json:"helix_v5_direct_tcp_only_4stream_mbps"`
	V5QuicOnly1Str     float64            `json:"helix_v5_quicstep_only_1stream_mbps"`
	V5SPQREpochs       uint32             `json:"helix_v5_spqr_epochs"`
	V5RLNCRec          int64              `json:"helix_v5_rlnc_recovered"`
	V5STORMP0          int64              `json:"helix_v5_storm_p0"`
}

func initAndroidDNS() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			for _, ns := range []string{"77.88.8.8:53", "8.8.8.8:53", "1.1.1.1:53"} {
				c, err := d.DialContext(ctx, "udp", ns)
				if err == nil {
					return c, nil
				}
			}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}
}

func makeTLSRec(t byte, ver uint16, p []byte) []byte {
	o := make([]byte, 5+len(p))
	o[0], o[1], o[2] = t, byte(ver>>8), byte(ver)
	binary.BigEndian.PutUint16(o[3:5], uint16(len(p)))
	copy(o[5:], p)
	return o
}

func buildInstaClientHello() ([]byte, int) {
	sni := "instagram.com"
	var exts []byte
	addE := func(et uint16, d []byte) {
		exts = append(exts, byte(et>>8), byte(et), byte(len(d)>>8), byte(len(d)))
		exts = append(exts, d...)
	}
	sb := []byte(sni)
	var sd []byte
	sd = append(sd, byte((len(sb)+3)>>8), byte(len(sb)+3), 0, byte(len(sb)>>8), byte(len(sb)))
	sd = append(sd, sb...)
	sniRel := len(exts) + 9
	addE(0x0000, sd)
	addE(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	addE(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	xk := make([]byte, 32)
	_, _ = rand.Read(xk)
	addE(0x0033, append([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}, xk...))
	addE(0x000d, []byte{0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03})
	addE(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	var body []byte
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	body = append(body, 32)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, sid...)
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x01, 0x00)
	extStart := len(body) + 2
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1], hs[2], hs[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hs[4:], body)
	return hs, 4 + extStart + sniRel
}

func testInstaMode(mode string) string {
	conn, err := net.DialTimeout("tcp", "instagram.com:443", 5*time.Second)
	if err != nil {
		return "dial:" + err.Error()
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	hs, sniOff := buildInstaClientHello()
	mid := sniOff + 5
	switch mode {
	case "plain":
		_, _ = conn.Write(makeTLSRec(0x16, 0x0301, hs))
	case "tlo07":
		r1 := makeTLSRec(0x16, 0x0300, hs[:mid])
		r2 := makeTLSRec(0x16, 0x0300, hs[mid:])
		_, _ = conn.Write(append(r1, r2...))
	case "tlo11":
		ccs := makeTLSRec(0x14, 0x0303, []byte{0x01})
		r1 := makeTLSRec(0x16, 0x0301, hs[:mid])
		r2 := makeTLSRec(0x16, 0x0301, hs[mid:])
		_, _ = conn.Write(append(ccs, r1...))
		time.Sleep(15 * time.Millisecond)
		_, _ = conn.Write(r2)
	}
	buf := make([]byte, 4096)
	n, rerr := conn.Read(buf)
	if n >= 6 && buf[0] == 0x16 && buf[5] == 0x02 {
		return fmt.Sprintf("ServerHello_OK(%dB)", n)
	}
	if rerr != nil {
		return "BLOCKED(" + rerr.Error() + ")"
	}
	return fmt.Sprintf("UNEXP(0x%02x,%dB)", buf[0], n)
}

func directCFDownload(bytesN int, streams int, pin1MB bool) float64 {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tr := &http.Transport{
		MaxIdleConnsPerHost: streams + 2,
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
	cli := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	defer tr.CloseIdleConnections()
	t0 := time.Now()
	var wg sync.WaitGroup
	var tot int64
	var mu sync.Mutex
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := cli.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytesN))
			if err != nil {
				return
			}
			n, _ := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			mu.Lock()
			tot += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	dur := time.Since(t0).Seconds()
	if dur <= 0 || tot == 0 {
		return 0
	}
	return float64(tot*8) / (dur * 1e6)
}

func check8443Ready() bool {
	raw, err := net.DialTimeout("tcp", "2.26.137.58:8443", 3*time.Second)
	if err != nil {
		return false
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	uc := utls.UClient(raw, &utls.Config{ServerName: "github.com", InsecureSkipVerify: true}, utls.HelloChrome_131)
	return uc.Handshake() == nil
}

func benchViaProxy(proxyAddr string, bytesPerStream int, streams int) float64 {
	pURL, _ := url.Parse("http://" + proxyAddr)
	tr := &http.Transport{Proxy: http.ProxyURL(pURL), MaxIdleConnsPerHost: streams + 2}
	defer tr.CloseIdleConnections()
	pCli := &http.Client{Transport: tr, Timeout: 25 * time.Second}
	t0 := time.Now()
	var wg sync.WaitGroup
	var tot int64
	var mu sync.Mutex
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := pCli.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytesPerStream))
			if err != nil {
				return
			}
			n, _ := io.Copy(io.Discard, r.Body)
			r.Body.Close()
			mu.Lock()
			tot += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	dur := time.Since(t0).Seconds()
	if dur <= 0 || tot == 0 {
		return 0
	}
	return float64(tot*8) / (dur * 1e6)
}

func main() {
	initAndroidDNS()
	const uri = "aether://eyJuYW1lIjoiQWV0aGVyIFNlcnZlciIsImhvc3QiOiIyLjI2LjEzNy41OCIsInRjcF9wb3J0Ijo4NDQzLCJxdWljX3BvcnQiOjg0NDMsInJ0Y19wb3J0Ijo4NDQ0LCJwc2siOiIxZDI0MzU0MzgxNjM2YjQwOWFhYjVlNzQzMzFlYmVhNjQzMGUwYTI4YzA5OWQ4ZjciLCJzbmkiOiJnaXRodWIuY29tIiwicXVpY19zbmkiOiJnaXRodWIuY29tIiwiY2FycmllciI6ImF1dG8iLCJzb2Nrc19hZGRyIjoiMTI3LjAuMC4xOjE5OTA4IiwiaHR0cF9hZGRyIjoiMTI3LjAuMC4xOjE5OTA5IiwidmlkZW9fcHBmIjo1fQ"
	cfg, _ := core.ParseURI(uri)

	rep := MobileReport{
		Timestamp:         time.Now().Format(time.RFC3339),
		CarrierInfo:       "RMX5000RU Android 16 MediaTek mt6878 YOTA LTE (wlan0 DOWN)",
		N10RTTs:           make(map[string]float64),
		H1RecordedEarlier: "Chrome_120=[PPPPP] | Chrome_131=[PPPPP] | Chrome_Auto=[PPPFF]",
	}

	fmt.Println("=== [M1] N10 MOBILE LTE TCP-SYN RTT CONSISTENCY ===")
	for _, h := range []struct{ host, port string }{
		{"ya.ru", "443"},
		{"www.apple.com", "443"},
		{"www.cloudflare.com", "443"},
		{"github.com", "443"},
		{"nl.wikipedia.org", "443"},
		{"2.26.137.58", "8443"},
	} {
		var rtts []float64
		for i := 0; i < 4; i++ {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", h.host+":"+h.port, 4*time.Second)
			if err == nil {
				rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
				_ = c.Close()
			}
		}
		if len(rtts) > 0 {
			sort.Float64s(rtts)
			med := rtts[len(rtts)/2]
			rep.N10RTTs[h.host] = float64(int(med*10)) / 10
			fmt.Printf("  %-20s -> med=%.1f ms\n", h.host, med)
		} else {
			fmt.Printf("  %-20s -> FAIL\n", h.host)
		}
	}

	fmt.Println("=== [M2] MOBILE CARRIER YOTA TSPU: PLAIN vs TLO-07 vs TLO-11 (instagram.com:443) ===")
	rep.DirectInsta = testInstaMode("plain")
	rep.TLO07Insta = testInstaMode("tlo07")
	rep.TLO11Insta = testInstaMode("tlo11")
	fmt.Printf("  Plain=%s | TLO-07=%s | TLO-11=%s\n", rep.DirectInsta, rep.TLO07Insta, rep.TLO11Insta)

	fmt.Println("=== [M3] H16 MOBILE AUTO-TUNING vs 1MB SO_RCVBUF + H15 DIRECT 1 vs 4 STREAMS ===")
	rep.H16AutoTune = directCFDownload(3*1024*1024, 1, false)
	rep.H16Pinned1MB = directCFDownload(3*1024*1024, 1, true)
	rep.H15DirectCF1Stream = rep.H16AutoTune
	rep.H15DirectCF4Stream = directCFDownload(2*1024*1024, 4, false)
	fmt.Printf("  H16 AutoTune=%.2f Mbps | Pinned1MB=%.2f Mbps | DirectCF 4-stream=%.2f Mbps\n",
		rep.H16AutoTune, rep.H16Pinned1MB, rep.H15DirectCF4Stream)

	fmt.Println("=== [M4] H2 CHECK: DID YOTA 3-STRIKE BAN ON :8443 EXPIRE? ===")
	if check8443Ready() {
		rep.H2BanClearedCheck = "CLEARED (~120s after Chrome_Auto 3-strike)"
	} else {
		rep.H2BanClearedCheck = "STILL_BLOCKED_AT_120s"
	}
	fmt.Printf("  :8443 ready -> %s\n", rep.H2BanClearedCheck)

	fmt.Println("=== [M5] LIVE AETHER-HELIX v5.0 FULL E2E ON REAL ANDROID YOTA LTE ===")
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
			if _, rerr := mr.RoundTripVerify([]byte("MOBILE-LTE-WATER-V2")); rerr == nil {
				rep.WaterV2OK = true
			}
			_ = mr.Close()
		}
	}
	trW.CloseIdleConnections()

	// 5A: Auto hybrid carrier [direct+quicstep]
	eng := core.NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		fmt.Printf("  ENGINE ERR: %v\n", err)
	} else {
		time.Sleep(2500 * time.Millisecond)
		st := eng.Status()
		rep.HelixCarrier = st.HelixCarrier
		rep.HelixLegs = st.HelixLegs
		rep.Helix0RTT = st.HelixZeroRTT
		fmt.Printf("  AUTO READY: carrier=[%s] legs=%d 0rtt=%d waterV2=%v\n", st.HelixCarrier, st.HelixLegs, st.HelixZeroRTT, rep.WaterV2OK)

		pURL, _ := url.Parse("http://" + cfg.HTTPAddr)
		pCli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}, Timeout: 20 * time.Second}
		t0 := time.Now()
		if r, err := pCli.Get("https://www.instagram.com/"); err == nil {
			nb, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 256*1024))
			r.Body.Close()
			rep.InstaViaV5 = fmt.Sprintf("HTTP_%d_%dB_%dms", r.StatusCode, nb, time.Since(t0).Milliseconds())
		} else {
			rep.InstaViaV5 = "ERR:" + err.Error()
		}
		fmt.Printf("  INSTAGRAM VIA HELIX v5 ON YOTA LTE -> %s\n", rep.InstaViaV5)

		rep.V5OneStream = benchViaProxy(cfg.HTTPAddr, 3*1024*1024, 1)
		rep.V5TwoStream = benchViaProxy(cfg.HTTPAddr, 2*1024*1024, 2)
		rep.V5FourStream = benchViaProxy(cfg.HTTPAddr, 2*1024*1024, 4)
		st2 := eng.Status()
		rep.V5SPQREpochs = st2.HelixSPQREpochs
		rep.V5RLNCRec = st2.HelixRLNCRec
		rep.V5STORMP0 = st2.HelixSTORMP0
		rep.HelixCarrier = st2.HelixCarrier
		rep.HelixLegs = st2.HelixLegs
		fmt.Printf("  AUTO HYBRID SPEED: 1str=%.2f | 2str=%.2f | 4str=%.2f Mbps | carrier=[%s] legs=%d spqr=%d rlnc=%d\n",
			rep.V5OneStream, rep.V5TwoStream, rep.V5FourStream, st2.HelixCarrier, st2.HelixLegs, st2.HelixSPQREpochs, st2.HelixRLNCRec)
		eng.Stop()
	}

	// 5B: H15 Carrier comparison on YOTA LTE: direct TCP-only vs quicstep UDP-only!
	cfgDirect := cfg
	cfgDirect.Carrier = "direct"
	cfgDirect.SocksAddr = "127.0.0.1:19918"
	cfgDirect.HTTPAddr = "127.0.0.1:19919"
	engD := core.NewClientEngine()
	if err := engD.Start(cfgDirect); err == nil {
		time.Sleep(2000 * time.Millisecond)
		rep.V5DirectOnly1Str = benchViaProxy(cfgDirect.HTTPAddr, 3*1024*1024, 1)
		rep.V5DirectOnly4Str = benchViaProxy(cfgDirect.HTTPAddr, 2*1024*1024, 4)
		fmt.Printf("  H15 DIRECT-TCP-ONLY: 1str=%.2f | 4str=%.2f Mbps\n", rep.V5DirectOnly1Str, rep.V5DirectOnly4Str)
		engD.Stop()
	}

	cfgQuic := cfg
	cfgQuic.Carrier = "quicstep"
	cfgQuic.SocksAddr = "127.0.0.1:19928"
	cfgQuic.HTTPAddr = "127.0.0.1:19929"
	engQ := core.NewClientEngine()
	if err := engQ.Start(cfgQuic); err == nil {
		time.Sleep(2000 * time.Millisecond)
		rep.V5QuicOnly1Str = benchViaProxy(cfgQuic.HTTPAddr, 3*1024*1024, 1)
		fmt.Printf("  H15 QUICSTEP-UDP-ONLY: 1str=%.2f Mbps\n", rep.V5QuicOnly1Str)
		engQ.Stop()
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile("/data/local/tmp/mobile_lte_results.json", b, 0644)
	fmt.Println("MOBILE LTE PROBE COMPLETE")
}
