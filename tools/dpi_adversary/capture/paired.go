package main

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/core"
)

// dialChrome133ClassicH2 performs a Chrome 133 uTLS handshake with OuterPQ=false
// (matching Aether-Helix's shipped default OuterPQ=false ClientHello) against the
// exact same local TLS 1.3 + HTTP/2 server used as Helix's Reality donor (§A3.2-§A3.3),
// and stamps the exact TLS handshake boundary on tap immediately after Handshake() returns (§A3.6).
func dialChrome133ClassicH2(raw net.Conn, sni string, tap *WireTap) (*chromeH2Client, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	// Strip X25519MLKEM768 (0x11ec) to match shipped OuterPQ=false default.
	for _, ext := range spec.Extensions {
		if ks, ok := ext.(*utls.KeyShareExtension); ok {
			filtered := ks.KeyShares[:0]
			for _, k := range ks.KeyShares {
				if k.Group != utls.X25519MLKEM768 {
					filtered = append(filtered, k)
				}
			}
			ks.KeyShares = filtered
		}
		if sc, ok := ext.(*utls.SupportedCurvesExtension); ok {
			filtered := sc.Curves[:0]
			for _, c := range sc.Curves {
				if c != utls.X25519MLKEM768 {
					filtered = append(filtered, c)
				}
			}
			sc.Curves = filtered
		}
	}
	uconn := utls.UClient(raw, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		DynamicRecordSizingDisabled: true,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uconn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// §A3.6: Record exact TLS handshake boundary from the TLS state machine (no <=96B guessing!).
	if tap != nil {
		// Brief yield so WireTap goroutine finishes ingesting Client Finished before marking boundary.
		time.Sleep(2 * time.Millisecond)
		tap.MarkActiveHandshakeDone()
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

// runPairedCapture implements IMPROVEMENT_PLAN_V2 §A3 + §B1 + §B4 + §B2:
//   - Randomized interleaved paired capture (Direct vs Helix on identical workload & seed).
//   - Same external TLS 1.3 + HTTP/2 server (ws.httpsAddr) for BOTH Direct HTTPS and Reality donor.
//   - Shipped OuterPQ=false default.
//   - Exact TLS handshake boundary stamped from TLS state (`post_hs_record_idx`).
//   - Direct-vs-Direct A/A control captured in the identical harness (gate: 0.5 +/- 0.05).
//   - Under `-tags ablation`, runs every B1/B4/B2 component ablation arm.
func runPairedCapture(outDir string, pairsPerArm int) error {
	if pairsPerArm < 8 {
		pairsPerArm = 8
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	jsonlPath := filepath.Join(outDir, "paired_traces.jsonl")
	_ = os.Remove(jsonlPath)

	tmpKeyDir, err := os.MkdirTemp("", "aether-paired-keys-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpKeyDir)

	ws, err := startWorkloadServers()
	if err != nil {
		return err
	}
	defer ws.Close()

	const sni = "workload.example.net"
	workloads := []string{"web_html", "json_api", "bulk_download", "interactive"}
	orderRng := mrand.New(mrand.NewSource(2026))

	runDirectFlow := func(label, arm, pairID, order, wl string, seed int64) error {
		tap, err := NewWireTap(ws.httpsAddr, jsonlPath, false)
		if err != nil {
			return err
		}
		defer tap.Close()
		tap.SetMeta(FlowMeta{
			Label:         label,
			Carrier:       "direct_h2_classic",
			Profile:       "benign",
			Workload:      wl,
			ControlSource: "paired_same_tls_stack",
			SNI:           sni,
			PairID:        pairID,
			Arm:           arm,
			Order:         order,
		})
		raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tap.Port()), 5*time.Second)
		if err != nil {
			return err
		}
		cli, err := dialChrome133ClassicH2(raw, sni, tap)
		if err != nil {
			return err
		}
		werr := runMatchedH2Workload(cli, wl, seed)
		_ = cli.Close()
		time.Sleep(15 * time.Millisecond)
		return werr
	}

	// 1. Direct-vs-Direct A/A Control (MUST yield AUC in 0.5 +/- 0.05!)
	aaPairs := pairsPerArm
	if aaPairs < 60 {
		aaPairs = 60
	}
	log.Printf("[Paired-A3] [1/2] Capturing Direct-vs-Direct A/A control (%d pairs = %d flows)...", aaPairs, aaPairs*2)
	for i := 0; i < aaPairs; i++ {
		wl := workloads[i%len(workloads)]
		seed := int64(90000 + i)
		pid := fmt.Sprintf("aa_%04d", i)
		if orderRng.Intn(2) == 0 {
			_ = runDirectFlow("direct_aa_a", "direct_aa", pid, "A_first", wl, seed)
			_ = runDirectFlow("direct_aa_b", "direct_aa", pid, "B_second", wl, seed)
		} else {
			_ = runDirectFlow("direct_aa_b", "direct_aa", pid, "B_first", wl, seed)
			_ = runDirectFlow("direct_aa_a", "direct_aa", pid, "A_second", wl, seed)
		}
	}

	// 2. Paired Interleaved Capture for each B1/B4/B2 arm (same external TLS server ws.httpsAddr!)
	arms := pairedAblationArms()
	log.Printf("[Paired-A3] [2/2] Capturing %d arms x %d pairs (OuterPQ=false, same TLS stack)...", len(arms), pairsPerArm)
	for armIdx, arm := range arms {
		if !applyAblationArm(arm) {
			continue
		}
		port, err := freeTCPPort()
		if err != nil {
			return err
		}
		seedBytes := make([]byte, 32)
		_, _ = rand.Read(seedBytes)
		psk := "paired-a3-psk-" + arm
		srv, err := core.StartServer(core.ServerConfig{
			TCPPort:                  port,
			UDPSidecarPort:           -1,
			PSK:                      psk,
			ServerStaticSeed:         seedBytes,
			IdentityKeyPath:          filepath.Join(tmpKeyDir, "id_"+arm),
			SNI:                      sni,
			RealityDonor:             ws.httpsAddr, // EXACT SAME external TLS 1.3 server as direct control!
			StealthProfile:           core.StealthBalanced,
			RequireExplicitServerKey: true,
			AllowPrivateForTest:      true,
		})
		if err != nil {
			return fmt.Errorf("StartServer(%s): %w", arm, err)
		}

		runHelixFlow := func(pairID, order, wl string, seed int64) error {
			tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", port), jsonlPath, false)
			if err != nil {
				return err
			}
			defer tap.Close()
			tap.SetMeta(FlowMeta{
				Label:    "helix_" + arm,
				Carrier:  "helix_direct_classic",
				Profile:  arm,
				Workload: wl,
				SNI:      sni,
				PairID:   pairID,
				Arm:      arm,
				Order:    order,
			})
			socksPort, _ := freeTCPPort()
			httpPort, _ := freeTCPPort()
			eng := core.NewClientEngine()
			eng.DisableBenignSampler(true)
			cfg := core.Config{
				Name:            "Paired-A3-Client",
				ServerHost:      "127.0.0.1",
				TCPPort:         tap.Port(),
				PSK:             psk,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
				SNI:             sni,
				StealthProfile:  core.StealthBalanced,
				OuterPQ:         false, // Shipped default!
				Carrier:         core.CarrierHelix,
				SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
				HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
			}
			if err := eng.Start(cfg); err != nil {
				return err
			}
			st, derr := eng.DialTarget(ws.httpsAddr)
			if derr == nil {
				// Outer Reality handshake completed when DialTarget established the leg;
				// note outer WireTap marks handshake boundary right after Client Finished.
				cli, cerr := dialChromeH2OverConn(rwcAsNetConn{st}, sni)
				if cerr == nil {
					_ = runMatchedH2Workload(cli, wl, seed)
					_ = cli.Close()
				} else {
					_ = st.Close()
				}
			}
			eng.Stop()
			time.Sleep(25 * time.Millisecond)
			return derr
		}

		for i := 0; i < pairsPerArm; i++ {
			wl := workloads[i%len(workloads)]
			seed := int64(10000 + armIdx*1000 + i)
			pid := fmt.Sprintf("%s_p%04d", arm, i)
			if orderRng.Intn(2) == 0 {
				_ = runDirectFlow("benign_"+arm, arm, pid, "direct_first", wl, seed)
				_ = runHelixFlow(pid, "helix_second", wl, seed)
			} else {
				_ = runHelixFlow(pid, "helix_first", wl, seed)
				_ = runDirectFlow("benign_"+arm, arm, pid, "direct_second", wl, seed)
			}
		}
		_ = srv.Close()
		log.Printf("[Paired-A3] Completed arm %q (%d/%d, %d pairs)", arm, armIdx+1, len(arms), pairsPerArm)
	}
	return nil
}
