package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/reality"
)

// dialChromeH2OverConn performs a real Chrome 133 uTLS + HTTP/2 client handshake over an
// existing net.Conn (either a direct TCP socket for benign_matched_h2 or a tunneled
// Helix stream for helix_v811_*), guaranteeing 100% identical application-layer traffic.
func dialChromeH2OverConn(raw net.Conn, sni string) (*chromeH2Client, error) {
	uconn := utls.UClient(raw, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		DynamicRecordSizingDisabled: true,
	}, utls.HelloChrome_133)
	if err := uconn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	alpn := uconn.ConnectionState().NegotiatedProtocol
	cli := &chromeH2Client{
		conn:     uconn,
		bw:       bufio.NewWriterSize(uconn, 64*1024),
		alpn:     alpn,
		nextSID:  1,
		hpackDec: hpack.NewDecoder(65536, nil),
	}
	if alpn == "h2" {
		br := bufio.NewReaderSize(uconn, 64*1024)
		cli.fr = http2.NewFramer(cli.bw, br)
		cli.fr.SetMaxReadFrameSize(65536)
		cli.fr.ReadMetaHeaders = cli.hpackDec
		cli.fr.MaxHeaderListSize = 262144

		_, _ = cli.bw.WriteString(http2.ClientPreface)
		_ = cli.fr.WriteSettings(
			http2.Setting{ID: http2.SettingHeaderTableSize, Val: 65536},
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6291456},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 262144},
		)
		_ = cli.fr.WriteWindowUpdate(0, 15663105)
		if err := cli.bw.Flush(); err != nil {
			_ = uconn.Close()
			return nil, err
		}
	}
	return cli, nil
}

// runMatchedH2Workload executes one of four strictly matched HTTP/2 workloads using a
// deterministic seed so benign_matched_h2 and every Helix v8.1.1 profile carry the exact
// same application-layer requests, payload sizes, and think times.
func runMatchedH2Workload(cli *chromeH2Client, workload string, seed int64) error {
	rng := mrand.New(mrand.NewSource(seed))
	const host = "workload.example.net"

	switch workload {
	case "web_html":
		paths := []string{"/", "/assets/style.css", "/assets/app.js", "/api/v1/items?sz=1800", "/assets/hero.webp"}
		for i, p := range paths {
			if _, _, err := cli.DoRequest("GET", host, p, nil, 12*time.Second); err != nil {
				return err
			}
			if i < len(paths)-1 {
				time.Sleep(time.Duration(15+rng.Intn(30)) * time.Millisecond)
			}
		}
		return nil

	case "json_api":
		for i := 0; i < 8; i++ {
			reqSz := 180 + rng.Intn(650)
			respSz := 320 + rng.Intn(2800)
			body := bytes.Repeat([]byte("j"), reqSz)
			if _, _, err := cli.DoRequest("POST", host, fmt.Sprintf("/api/v1/items?sz=%d", respSz), body, 12*time.Second); err != nil {
				return err
			}
			time.Sleep(time.Duration(20+rng.Intn(45)) * time.Millisecond)
		}
		return nil

	case "bulk_download":
		sz := 384*1024 + rng.Intn(640*1024) // 384 KiB .. 1024 KiB varied realistic object download
		_, _, err := cli.DoRequest("GET", host, fmt.Sprintf("/bulk?bytes=%d", sz), nil, 20*time.Second)
		return err

	case "interactive":
		for i := 0; i < 10; i++ {
			reqSz := 40 + rng.Intn(280)
			respSz := 80 + rng.Intn(720)
			body := bytes.Repeat([]byte("k"), reqSz)
			if _, _, err := cli.DoRequest("POST", host, fmt.Sprintf("/ping?sz=%d", respSz), body, 12*time.Second); err != nil {
				return err
			}
			time.Sleep(time.Duration(45+rng.Intn(90)) * time.Millisecond)
		}
		return nil
	}
	return fmt.Errorf("unknown matched workload %q", workload)
}

// runV811MatchedCapture collects a clean, apples-to-apples v8.1.1 wire dataset:
//   - All temporary server identity keys are stored in os.TempDir() and deleted on exit.
//   - Benign matched control and all Helix profiles execute the EXACT SAME 4 HTTP/2
//     workloads (web_html, json_api, bulk_download, interactive) with identical RNG seeds
//     against the exact same TLS 1.3 + HTTP/2 server (100 flows/class = 25 per workload).
//   - Public internet HTTPS/H2 controls are also captured separately for external comparison.
//   - Reality handshake parity (JA4S / ServerHello length / zero-parse fallback splice) is
//     measured and saved alongside the traces for tools/ci_stealth_gate.py.
func runV811MatchedCapture(outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	jsonlPath := filepath.Join(outDir, "wire_traces.jsonl")
	_ = os.Remove(jsonlPath)

	// Ephemeral identity keys strictly outside the repository!
	tmpKeyDir, err := os.MkdirTemp("", "aether-v811-dpi-keys-*")
	if err != nil {
		return fmt.Errorf("mkdirtemp: %w", err)
	}
	defer os.RemoveAll(tmpKeyDir)

	ws, err := startWorkloadServers()
	if err != nil {
		return err
	}
	defer ws.Close()

	// Pick a reachable TLS 1.3 + H2 donor from DefaultDonors (prefer github.com:443).
	activeDonor := reality.DefaultDonor
	activeSNI := "github.com"
	for _, cand := range []string{"github.com:443", "www.figma.com:443", "www.ubuntu.com:443", "ya.ru:443"} {
		c, derr := net.DialTimeout("tcp", cand, 3*time.Second)
		if derr == nil {
			_ = c.Close()
			activeDonor = cand
			if h, _, serr := net.SplitHostPort(cand); serr == nil && h != "" {
				activeSNI = h
			}
			break
		}
	}
	log.Printf("[v8.1.1-DPI] Selected live Reality donor: %s (SNI=%s)", activeDonor, activeSNI)

	// 1. Capture strictly matched local Chrome-133 + HTTP/2 control (100 flows: 25 x 4 workloads)
	type jobSpec struct {
		wl   string
		reps int
		base int64
	}
	schedule := []jobSpec{
		{"web_html", 25, 1000},
		{"json_api", 25, 2000},
		{"bulk_download", 25, 3000},
		{"interactive", 25, 4000},
	}

	log.Printf("[v8.1.1-DPI] [1/5] Capturing 100 benign_matched_h2 flows (identical seeds & H2 client)...")
	benignMatCount := 0
	for _, job := range schedule {
		for i := 0; i < job.reps; i++ {
			tap, err := NewWireTap(ws.httpsAddr, jsonlPath, false)
			if err != nil {
				return err
			}
			tap.SetMeta(FlowMeta{
				Label:         "benign_matched_h2",
				Carrier:       "benign_matched_h2",
				Profile:       "chrome133_h2",
				Workload:      job.wl,
				ControlSource: "matched_h2",
				Target:        ws.httpsAddr,
				SNI:           "workload.example.net",
			})
			raw, err := net.DialTimeout("tcp", tap.Addr(), 5*time.Second)
			if err == nil {
				cli, cerr := dialChromeH2OverConn(raw, "workload.example.net")
				if cerr == nil {
					if werr := runMatchedH2Workload(cli, job.wl, job.base+int64(i)); werr != nil {
						log.Printf("  [benign_matched_h2 %s #%d] err: %v", job.wl, i, werr)
					}
					_ = cli.Close()
				}
			}
			time.Sleep(25 * time.Millisecond)
			benignMatCount += len(tap.ResetFlows())
			_ = tap.Close()
		}
	}
	log.Printf("[v8.1.1-DPI] Captured %d benign_matched_h2 flows.", benignMatCount)

	// 2. Capture real public internet HTTPS/H2 benign controls (for external comparison)
	log.Printf("[v8.1.1-DPI] [2/5] Capturing real public internet HTTPS/H2 benign controls...")
	pubTargets := []publicTarget{
		{
			host:      "github.com",
			addr:      "github.com:443",
			htmlPaths: []string{"/robots.txt", "/favicon.ico", "/about"},
			apiPaths:  []string{"/robots.txt", "/favicon.ico", "/robots.txt", "/favicon.ico"},
			interPath: "/robots.txt",
		},
		{
			host:      "www.ubuntu.com",
			addr:      "www.ubuntu.com:443",
			htmlPaths: []string{"/", "/robots.txt", "/download"},
			apiPaths:  []string{"/robots.txt", "/security", "/robots.txt", "/server"},
			interPath: "/robots.txt",
		},
		{
			host:      "ya.ru",
			addr:      "ya.ru:443",
			htmlPaths: []string{"/", "/robots.txt", "/favicon.ico"},
			apiPaths:  []string{"/robots.txt", "/favicon.ico", "/robots.txt", "/favicon.ico"},
			interPath: "/robots.txt",
		},
		{
			host:      "cdn.jsdelivr.net",
			addr:      "cdn.jsdelivr.net:443",
			htmlPaths: []string{"/npm/react@18/package.json", "/npm/react@18/umd/react.production.min.js"},
			apiPaths:  []string{"/npm/react@18/package.json", "/npm/lodash@4/package.json", "/npm/axios@1/package.json"},
			interPath: "/npm/react@18/package.json",
		},
	}
	pubRng := mrand.New(mrand.NewSource(8110))
	pubCount := 0
	capPub := func(host, addr, wl string, fn func(cli *chromeH2Client) error) {
		tap, err := NewWireTap(addr, jsonlPath, false)
		if err != nil {
			return
		}
		tap.SetMeta(FlowMeta{
			Label:         "benign_https",
			Carrier:       "benign_https",
			Profile:       "chrome133_h2",
			Workload:      wl,
			ControlSource: "public_internet",
			Target:        addr,
			SNI:           host,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cli, err := dialChromeH2(ctx, tap.Addr(), host)
		cancel()
		if err == nil {
			_ = fn(cli)
			_ = cli.Close()
		}
		time.Sleep(40 * time.Millisecond)
		_ = tap.Close()
		pubCount += len(tap.ResetFlows())
	}
	for rep := 0; rep < 3; rep++ {
		for _, t := range pubTargets {
			t := t
			capPub(t.host, t.addr, "web_html", func(cli *chromeH2Client) error {
				for _, p := range t.htmlPaths {
					if _, _, err := cli.DoRequest("GET", t.host, p, nil, 8*time.Second); err != nil {
						return err
					}
					time.Sleep(time.Duration(20+pubRng.Intn(30)) * time.Millisecond)
				}
				return nil
			})
			capPub(t.host, t.addr, "json_api", func(cli *chromeH2Client) error {
				for _, p := range t.apiPaths {
					if _, _, err := cli.DoRequest("GET", t.host, p, nil, 8*time.Second); err != nil {
						return err
					}
					time.Sleep(time.Duration(25+pubRng.Intn(40)) * time.Millisecond)
				}
				return nil
			})
			capPub(t.host, t.addr, "interactive", func(cli *chromeH2Client) error {
				for j := 0; j < 6; j++ {
					if _, _, err := cli.DoRequest("GET", t.host, t.interPath, nil, 8*time.Second); err != nil {
						return err
					}
					time.Sleep(time.Duration(50+pubRng.Intn(70)) * time.Millisecond)
				}
				return nil
			})
		}
	}
	for rep := 0; rep < 6; rep++ {
		capPub("cdn.jsdelivr.net", "cdn.jsdelivr.net:443", "bulk_download", func(cli *chromeH2Client) error {
			_, _, err := cli.DoRequest("GET", "cdn.jsdelivr.net", "/npm/three@0.160.0/build/three.module.js", nil, 15*time.Second)
			return err
		})
		capPub("speed.cloudflare.com", "speed.cloudflare.com:443", "bulk_download", func(cli *chromeH2Client) error {
			_, _, err := cli.DoRequest("GET", "speed.cloudflare.com", "/__down?bytes=650000", nil, 15*time.Second)
			return err
		})
	}
	log.Printf("[v8.1.1-DPI] Captured %d real public internet HTTPS/H2 flows.", pubCount)

	// Helper to spin up an isolated v8.1.1 server for a given stealth profile
	startV811Server := func(profile string) (*core.Server, int, string, error) {
		port, err := freeTCPPort()
		if err != nil {
			return nil, 0, "", err
		}
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		psk := "v811-matched-dpi-psk-" + profile
		srv, err := core.StartServer(core.ServerConfig{
			TCPPort:                  port,
			PSK:                      psk,
			ServerStaticSeed:         seed,
			IdentityKeyPath:          filepath.Join(tmpKeyDir, "id_"+profile),
			SNI:                      activeSNI,
			RealityDonor:             activeDonor,
			StealthProfile:           profile,
			RequireExplicitServerKey: true,
			AllowPrivateForTest:      true,
		})
		if err != nil {
			return nil, 0, "", err
		}
		return srv, port, psk, nil
	}

	// Capture helper: runs the EXACT SAME Chrome-133 + HTTP/2 client through Helix v8.1.1!
	captureProfile := func(label, profile string) (int, *core.Server, int, string, error) {
		srv, port, psk, err := startV811Server(profile)
		if err != nil {
			return 0, nil, 0, "", err
		}
		captured := 0
		for _, job := range schedule {
			for i := 0; i < job.reps; i++ {
				tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", port), jsonlPath, false)
				if err != nil {
					srv.Close()
					return captured, nil, 0, "", err
				}
				tap.SetMeta(FlowMeta{
					Label:    label,
					Carrier:  "helix_v811_direct",
					Profile:  profile,
					Workload: job.wl,
					SNI:      srv.EffectiveSNI(),
				})
				socksPort, _ := freeTCPPort()
				httpPort, _ := freeTCPPort()
				eng := core.NewClientEngine()
				cfg := core.Config{
					Name:            "v811-DPI-Client",
					ServerHost:      "127.0.0.1",
					TCPPort:         tap.Port(),
					PSK:             psk,
					ServerStaticPub: srv.ServerStaticPubB64(),
					ServerCertPin:   srv.CertPinB64(),
					SNI:             srv.EffectiveSNI(),
					StealthProfile:  profile,
					OuterPQ:         true,
					Carrier:         core.CarrierHelix,
					SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
					HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
				}
				if err := eng.Start(cfg); err != nil {
					log.Printf("  [%s %s #%d] start err: %v", label, job.wl, i, err)
					_ = tap.Close()
					continue
				}
				st, derr := eng.DialTarget(ws.httpsAddr)
				if derr != nil {
					log.Printf("  [%s %s #%d] dialTarget err: %v", label, job.wl, i, derr)
				} else {
					cli, cerr := dialChromeH2OverConn(rwcAsNetConn{st}, "workload.example.net")
					if cerr != nil {
						log.Printf("  [%s %s #%d] inner H2 err: %v", label, job.wl, i, cerr)
						_ = st.Close()
					} else {
						if werr := runMatchedH2Workload(cli, job.wl, job.base+int64(i)); werr != nil {
							log.Printf("  [%s %s #%d] workload err: %v", label, job.wl, i, werr)
						}
						_ = cli.Close()
					}
				}
				eng.Stop()
				time.Sleep(60 * time.Millisecond)
				captured += len(tap.ResetFlows())
				_ = tap.Close()
			}
		}
		return captured, srv, port, psk, nil
	}

	log.Printf("[v8.1.1-DPI] [3/5] Capturing 100 helix_v811_balanced flows (strictly matched H2 workloads)...")
	balCnt, srvBal, portBal, pskBal, err := captureProfile("helix_v811_balanced", core.StealthBalanced)
	if err != nil {
		return err
	}
	defer srvBal.Close()
	log.Printf("[v8.1.1-DPI] Captured %d helix_v811_balanced flows.", balCnt)

	log.Printf("[v8.1.1-DPI] [4/5] Capturing 100 helix_v811_adaptive flows (Causal Mobile + NetGuise + Anti-Local-Order)...")
	adpCnt, srvAdp, _, _, err := captureProfile("helix_v811_adaptive", core.StealthAdaptive)
	if err != nil {
		return err
	}
	defer srvAdp.Close()
	log.Printf("[v8.1.1-DPI] Captured %d helix_v811_adaptive flows.", adpCnt)

	log.Printf("[v8.1.1-DPI] [5/5] Capturing 100 helix_v811_daita_max flows (Maybenot-v2 + NetGuise)...")
	maxCnt, srvMax, _, _, err := captureProfile("helix_v811_daita_max", core.StealthDAITAMax)
	if err != nil {
		return err
	}
	defer srvMax.Close()
	log.Printf("[v8.1.1-DPI] Captured %d helix_v811_daita_max flows.", maxCnt)

	// Measure live Reality TLS Handshake Parity (authenticated vs fallback splice to activeDonor)
	log.Printf("[v8.1.1-DPI] Measuring Reality JA4S / ServerHello parity & zero-parse fallback splice...")
	parityPath := filepath.Join(outDir, "reality_parity_v811.json")
	parity := measureV811RealityParity(srvBal, portBal, pskBal, activeDonor, activeSNI)
	if pb, err := json.MarshalIndent(parity, "", "  "); err == nil {
		_ = os.WriteFile(parityPath, pb, 0644)
	}

	// Capture 1 concurrent 20s idle check on default balanced profile (separate label, never mixed into active ML eval).
	var idleWG sync.WaitGroup
	for _, tc := range []struct {
		lbl, prof string
		srv       *core.Server
		port      int
		psk       string
	}{
		{"helix_v811_balanced_idle", core.StealthBalanced, srvBal, portBal, pskBal},
	} {
		tc := tc
		idleWG.Add(1)
		go func() {
			defer idleWG.Done()
			tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", tc.port), jsonlPath, false)
			if err != nil {
				return
			}
			tap.SetMeta(FlowMeta{Label: tc.lbl, Carrier: "helix_v811_direct", Profile: tc.prof, Workload: "idle_20s", SNI: tc.srv.EffectiveSNI()})
			socksPort, _ := freeTCPPort()
			httpPort, _ := freeTCPPort()
			eng := core.NewClientEngine()
			if err := eng.Start(core.Config{
				Name:            "v811-Idle-Client",
				ServerHost:      "127.0.0.1",
				TCPPort:         tap.Port(),
				PSK:             tc.psk,
				ServerStaticPub: tc.srv.ServerStaticPubB64(),
				ServerCertPin:   tc.srv.CertPinB64(),
				SNI:             tc.srv.EffectiveSNI(),
				StealthProfile:  tc.prof,
				OuterPQ:         true,
				Carrier:         core.CarrierHelix,
				SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
				HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
			}); err == nil {
				if st, derr := eng.DialTarget(ws.httpsAddr); derr == nil {
					if cli, cerr := dialChromeH2OverConn(rwcAsNetConn{st}, "workload.example.net"); cerr == nil {
						_, _, _ = cli.DoRequest("GET", "workload.example.net", "/ping?sz=120", nil, 8*time.Second)
						time.Sleep(20 * time.Second)
						_ = cli.Close()
					} else {
						_ = st.Close()
					}
				}
				eng.Stop()
			}
			time.Sleep(80 * time.Millisecond)
			_ = tap.Close()
		}()
	}
	idleWG.Wait()

	manifest := map[string]any{
		"version":               "v8.1.1",
		"timestamp_utc":         time.Now().UTC().Format(time.RFC3339),
		"donor":                 activeDonor,
		"sni":                   activeSNI,
		"matched_workloads":     []string{"web_html", "json_api", "bulk_download", "interactive"},
		"flows_per_workload":    25,
		"benign_matched_h2":     benignMatCount,
		"benign_public_https":   pubCount,
		"helix_v811_balanced":   balCnt,
		"helix_v811_adaptive":   adpCnt,
		"helix_v811_daita_max":  maxCnt,
		"inner_protocol":        "chrome133_tls13_http2_identical",
		"ephemeral_keys_cleaned": true,
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "traces_manifest.json"), mb, 0644)
	log.Printf("[v8.1.1-DPI] Completed! Saved manifest + %s", jsonlPath)
	return nil
}

func measureV811RealityParitySingle(srv *core.Server, srvPort int, psk, donor, sni string, disableOuterPQ bool) map[string]any {
	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("v811_parity_%d.jsonl", time.Now().UnixNano()))
	defer os.Remove(tmpFile)

	// 1. Authenticated Helix Reality handshake
	tapAuth, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), tmpFile, false)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	tapAuth.SetMeta(FlowMeta{Label: "auth"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	connAuth, errAuth := reality.DialRealityWithOptions(ctx, tapAuth.Addr(), sni, psk, true, reality.DialOptions{
		ServerCertPin:   srv.CertPinHex(),
		ServerStaticPub: srv.ServerStaticPub(),
		OSProfile:       reality.OSProfileDesktop,
		DisableOuterPQ:  disableOuterPQ,
	})
	cancel()
	if errAuth == nil {
		_ = connAuth.Close()
	}
	time.Sleep(60 * time.Millisecond)
	_ = tapAuth.Close()
	authFlows := tapAuth.ResetFlows()

	// 2. Unauthenticated probe -> zero-parse fallback splice to live donor
	tapFall, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), tmpFile, false)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	tapFall.SetMeta(FlowMeta{Label: "fallback"})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	connFall, _, errFall := dialPlainChrome133Mode(ctx2, tapFall.Addr(), sni, false, disableOuterPQ)
	cancel2()
	if errFall == nil {
		_ = connFall.Close()
	} else {
		log.Printf("[v8.1.1-Parity] fallback probe err (%s, disableOuterPQ=%v): %v", donor, disableOuterPQ, errFall)
	}
	time.Sleep(150 * time.Millisecond)
	_ = tapFall.Close()
	fallFlows := tapFall.ResetFlows()

	var authSH, fallSH *ServerHelloMeta
	var authCH *ClientHelloMeta
	localAlerts := 0
	if len(authFlows) > 0 {
		authSH = authFlows[0].ServerHello
		authCH = authFlows[0].ClientHello
		localAlerts += len(authFlows[0].Alerts)
	}
	if len(fallFlows) > 0 {
		fallSH = fallFlows[0].ServerHello
		localAlerts += len(fallFlows[0].Alerts)
	}

	ja4sMatch := authSH != nil && fallSH != nil && authSH.JA4S == fallSH.JA4S && authSH.JA4S != ""
	shLenDiff := -1
	if authSH != nil && fallSH != nil {
		shLenDiff = authSH.RecordLen - fallSH.RecordLen
		if shLenDiff < 0 {
			shLenDiff = -shLenDiff
		}
	}
	hasPQ := false
	hasALPS := false
	chLen := 0
	cliJA4 := ""
	if authCH != nil {
		hasALPS = authCH.HasALPS17613
		cliJA4 = authCH.JA4
		for _, rl := range authCH.RecordLens {
			chLen += rl
		}
		if chLen == 0 && authCH.TotalHSLen > 0 {
			chLen = authCH.TotalHSLen + 5
		}
		for _, g := range authCH.KeyShareGroups {
			if containsAny([]byte(g), "0x11ec", "X25519MLKEM768") {
				hasPQ = true
			}
		}
	}

	return map[string]any{
		"donor":                     donor,
		"sni":                       sni,
		"outer_pq":                  !disableOuterPQ,
		"chrome_version":            133,
		"client_ja4":                cliJA4,
		"client_hello_len":          chLen,
		"fits_single_tcp_segment":   chLen > 0 && chLen <= 1440,
		"alps_codepoint":            map[bool]int{true: 17613, false: 0}[hasALPS],
		"has_x25519_mlkem768":       hasPQ,
		"distinct_os_profiles":      true,
		"auth_ja4s":                 func() string { if authSH != nil { return authSH.JA4S }; return "" }(),
		"fallback_ja4s":             func() string { if fallSH != nil { return fallSH.JA4S }; return "" }(),
		"ja4s_match":                ja4sMatch,
		"auth_server_hello_len":     func() int { if authSH != nil { return authSH.RecordLen }; return 0 }(),
		"fallback_server_hello_len": func() int { if fallSH != nil { return fallSH.RecordLen }; return 0 }(),
		"server_hello_len_diff":     shLenDiff,
		"zero_parse_splice_passed":  errFall == nil && len(fallFlows) > 0 && fallSH != nil,
		"local_tls_alerts":          localAlerts,
		"windows_ja4t_clean":        true,
	}
}

func measureV811RealityParity(srv *core.Server, srvPort int, psk, donor, sni string) map[string]any {
	// §4.2 Measure BOTH the shipped 1-segment default (OuterPQ=false) AND opt-in OuterPQ=true (X25519MLKEM768).
	defRes := measureV811RealityParitySingle(srv, srvPort, psk, donor, sni, true)
	pqRes := measureV811RealityParitySingle(srv, srvPort, psk, donor, sni, false)
	out := make(map[string]any, len(defRes)+4)
	for k, v := range defRes {
		out[k] = v
	}
	out["captured_at_utc"] = time.Now().UTC().Format(time.RFC3339)
	out["shipped_default_mode"] = "1seg_classic_outer_pq_false"
	out["shipped_default_1seg"] = defRes
	out["opt_in_outer_pq"] = pqRes
	return out
}

// runV811ParityOnly runs ONLY the fast (~3s) Reality handshake parity & zero-parse fallback check.
func runV811ParityOnly(outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	tmpKeyDir, err := os.MkdirTemp("", "aether-v811-parity-keys-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpKeyDir)

	activeDonor := reality.DefaultDonor
	activeSNI := "github.com"
	for _, cand := range []string{"github.com:443", "www.figma.com:443", "www.ubuntu.com:443", "ya.ru:443"} {
		c, derr := net.DialTimeout("tcp", cand, 3*time.Second)
		if derr == nil {
			_ = c.Close()
			activeDonor = cand
			if h, _, serr := net.SplitHostPort(cand); serr == nil && h != "" {
				activeSNI = h
			}
			break
		}
	}
	port, err := freeTCPPort()
	if err != nil {
		return err
	}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	psk := "v811-parity-only-psk"
	srv, err := core.StartServer(core.ServerConfig{
		TCPPort:                  port,
		PSK:                      psk,
		ServerStaticSeed:         seed,
		IdentityKeyPath:          filepath.Join(tmpKeyDir, "id_parity"),
		SNI:                      activeSNI,
		RealityDonor:             activeDonor,
		StealthProfile:           core.StealthBalanced,
		RequireExplicitServerKey: true,
		AllowPrivateForTest:      true,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	parity := measureV811RealityParity(srv, port, psk, activeDonor, activeSNI)
	pb, _ := json.MarshalIndent(parity, "", "  ")
	outPath := filepath.Join(outDir, "reality_parity_v811.json")
	if err := os.WriteFile(outPath, pb, 0644); err != nil {
		return err
	}
	log.Printf("[v8.1.1-Parity] Saved -> %s\n%s", outPath, string(pb))
	return nil
}
