package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

type ProtoResult struct {
	Name              string        `json:"name"`
	Port              int           `json:"port"`
	Transport         string        `json:"transport"`
	FlowsSucceeded    int           `json:"flows_succeeded"`
	FlowsAttempted    int           `json:"flows_attempted"`
	HandshakeMsMed    float64       `json:"handshake_ms_med"`
	InnerTLSFetchMs   float64       `json:"inner_tls_fetch_ms_med"`
	EchoRTTMsMed      float64       `json:"echo_rtt_ms_med"`
	EchoRTTMsP95      float64       `json:"echo_rtt_ms_p95"`
	BulkGoodputKBps   float64       `json:"bulk_goodput_kbps"`
	BulkDurationMs    float64       `json:"bulk_duration_ms"`
	Notes             string        `json:"notes,omitempty"`
	Error             string        `json:"error,omitempty"`
}

type ProbeResult struct {
	TargetName     string  `json:"target_name"`
	Port           int     `json:"port"`
	ProbeType      string  `json:"probe_type"`
	RespBytes      int     `json:"resp_bytes"`
	RespPrefixHex  string  `json:"resp_prefix_hex"`
	CloseBehavior  string  `json:"close_behavior"` // "eof", "reset", "timeout", "data"
	LatencyMs      float64 `json:"latency_ms"`
}

type QUICStepResult struct {
	Success       bool    `json:"success"`
	OldLocalPort  int     `json:"old_local_port"`
	NewLocalPort  int     `json:"new_local_port"`
	PostMigFetch  bool    `json:"post_migration_tls_fetch_ok"`
	PostMigDgram  int     `json:"post_migration_datagrams_ok"`
	FetchMs       float64 `json:"post_migration_fetch_ms"`
	Error         string  `json:"error,omitempty"`
}

type DegradationResult struct {
	Name            string  `json:"name"`
	CleanGoodputKB  float64 `json:"clean_goodput_kbps"`
	LossyGoodputKB  float64 `json:"lossy_goodput_kbps"`
	DropRatioPct    float64 `json:"drop_ratio_pct"`
	CleanDgramPct   float64 `json:"clean_dgram_delivery_pct,omitempty"`
	LossyDgramPct   float64 `json:"lossy_dgram_delivery_pct,omitempty"`
	CleanRTTMs      float64 `json:"clean_rtt_ms"`
	LossyRTTMs      float64 `json:"lossy_rtt_ms"`
}

type FullReport struct {
	ServerIP    string              `json:"server_ip"`
	Timestamp   string              `json:"timestamp"`
	FlowsPerExp int                 `json:"flows_per_protocol"`
	Protocols   []ProtoResult       `json:"protocols"`
	Probes      []ProbeResult       `json:"active_probes"`
	QUICStep    QUICStepResult      `json:"quicstep"`
	Degradation []DegradationResult `json:"differential_degradation"`
}

func median(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	return cp[len(cp)/2]
}

func p95(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	idx := int(float64(len(cp)-1) * 0.95)
	return cp[idx]
}

// runInnerTLSFetch executes a REAL TLS 1.3 handshake + HTTPS GET inside any tunnel stream!
// This produces authentic Encapsulated TLS Handshakes (USENIX'24) and Cross-layer RTT (NDSS'25).
func runInnerTLSFetch(stream io.ReadWriteCloser, delayMs int, targetHost string) (float64, error) {
	t0 := time.Now()
	if delayMs > 0 {
		if err := common.WriteProxyHeader(stream, common.ModeDelayDial, fmt.Sprintf("%d|%s:443", delayMs, targetHost)); err != nil {
			return 0, err
		}
	} else {
		if err := common.WriteProxyHeader(stream, common.ModeDialTCP, targetHost+":443"); err != nil {
			return 0, err
		}
	}

	// Wrap stream into net.Conn adapter for real crypto/tls handshake inside tunnel!
	innerConn := &rwcConn{ReadWriteCloser: stream}
	tlsConn := tls.Client(innerConn, &tls.Config{
		ServerName:         targetHost,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := tlsConn.Handshake(); err != nil {
		return 0, fmt.Errorf("inner tls handshake (%s): %w", targetHost, err)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", targetHost)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return 0, err
	}
	br := bufio.NewReader(tlsConn)
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, fmt.Errorf("inner http read: %w", err)
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return 0, fmt.Errorf("unexpected inner status: %q", line)
	}
	// Read up to 16KB of response body to generate realistic downlink burst
	_, _ = io.CopyN(io.Discard, br, 16384)
	_ = tlsConn.Close()
	return float64(time.Since(t0).Milliseconds()), nil
}

func runEchoRTT(stream io.ReadWriteCloser, rounds int) ([]float64, error) {
	if err := common.WriteProxyHeader(stream, common.ModeEcho, "echo"); err != nil {
		return nil, err
	}
	var rtts []float64
	payload := make([]byte, 128)
	resp := make([]byte, 128)
	for i := 0; i < rounds; i++ {
		payload[0] = byte(i)
		t0 := time.Now()
		if _, err := stream.Write(payload); err != nil {
			return rtts, err
		}
		if _, err := io.ReadFull(stream, resp); err != nil {
			return rtts, err
		}
		rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
	}
	return rtts, nil
}

func runBulkDownload(stream io.ReadWriteCloser, bytesCount int64) (kbps float64, durMs float64, err error) {
	t0 := time.Now()
	if err := common.WriteProxyHeader(stream, common.ModeBulkDown, fmt.Sprintf("%d", bytesCount)); err != nil {
		return 0, 0, err
	}
	n, err := io.Copy(io.Discard, stream)
	dur := time.Since(t0)
	if err != nil && n < bytesCount/2 {
		return 0, float64(dur.Milliseconds()), err
	}
	secs := dur.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	return (float64(n) / 1024.0) / secs, float64(dur.Milliseconds()), nil
}

type rwcConn struct{ io.ReadWriteCloser }

func (r *rwcConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (r *rwcConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (r *rwcConn) SetDeadline(t time.Time) error      { return nil }
func (r *rwcConn) SetReadDeadline(t time.Time) error  { return nil }
func (r *rwcConn) SetWriteDeadline(t time.Time) error { return nil }

func main() {
	host := flag.String("host", "2.26.137.58", "Remote lab server IP")
	watmDir := flag.String("watm-dir", "watm", "Local directory with .wasm WATM modules")
	flows := flag.Int("flows", 8, "Number of independent TLS-in-TLS flows per protocol for ML dataset")
	outFile := flag.String("out", "results.json", "Output JSON report path")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	ctx := context.Background()

	report := FullReport{
		ServerIP:    *host,
		Timestamp:   time.Now().Format(time.RFC3339),
		FlowsPerExp: *flows,
	}

	// Targets cycled across flows to create realistic nearby + intercontinental Cross-layer RTTs!
	targets := []struct {
		host    string
		delayMs int
	}{
		{"example.com", 0},
		{"github.com", 0},
		{"example.com", 90},       // simulates ~90ms extra upstream hop (intercontinental target)
		{"www.wikipedia.org", 120}, // simulates ~120ms extra upstream hop
	}

	// =========================================================================
	// 0. BENIGN CONTROL TRAFFIC (Normal HTTPS/HTTP2 multi-resource browsing on :14430)
	// =========================================================================
	log.Println("=== [0/14] Generating Benign HTTPS/HTTP2 Control Dataset (:14430) ===")
	runBenignWebControl(*host, 14430, *flows*2)

	// Helper to benchmark any stream-dialer protocol cleanly
	evalProtocol := func(name string, port int, transport string, dialFn func() (io.ReadWriteCloser, error), bulkBytes int64, notes string) {
		log.Printf("=== Evaluating %s (:%d/%s) ===", name, port, transport)
		res := ProtoResult{
			Name:           name,
			Port:           port,
			Transport:      transport,
			FlowsAttempted: *flows,
			Notes:          notes,
		}
		var hsTimes, fetchTimes []float64

		// Run N independent inner TLS-in-TLS flows (for USENIX'24, NDSS'25, and ML dataset)
		for i := 0; i < *flows; i++ {
			t0 := time.Now()
			st, err := dialFn()
			if err != nil {
				log.Printf("  [%s] flow %d dial err: %v", name, i, err)
				res.Error = err.Error()
				continue
			}
			hsTimes = append(hsTimes, float64(time.Since(t0).Milliseconds()))
			tgt := targets[i%len(targets)]
			ft, err := runInnerTLSFetch(st, tgt.delayMs, tgt.host)
			_ = st.Close()
			if err != nil {
				log.Printf("  [%s] flow %d inner TLS err: %v", name, i, err)
				res.Error = err.Error()
				continue
			}
			fetchTimes = append(fetchTimes, ft)
			res.FlowsSucceeded++
			time.Sleep(150 * time.Millisecond)
		}

		// Interactive Echo RTT (6 rounds)
		if st, err := dialFn(); err == nil {
			if rtts, err := runEchoRTT(st, 6); err == nil && len(rtts) > 0 {
				res.EchoRTTMsMed = median(rtts)
				res.EchoRTTMsP95 = p95(rtts)
			}
			_ = st.Close()
		}

		// Bulk Goodput (e.g. 256KB-512KB)
		if bulkBytes > 0 {
			if st, err := dialFn(); err == nil {
				kbps, dms, err := runBulkDownload(st, bulkBytes)
				if err == nil {
					res.BulkGoodputKBps = kbps
					res.BulkDurationMs = dms
				}
				_ = st.Close()
			}
		}

		res.HandshakeMsMed = median(hsTimes)
		res.InnerTLSFetchMs = median(fetchTimes)
		log.Printf("  -> %s: %d/%d ok | hs=%.0fms | innerTLS=%.0fms | echo=%.1fms (p95=%.1fms) | bulk=%.1f KB/s",
			name, res.FlowsSucceeded, res.FlowsAttempted, res.HandshakeMsMed, res.InnerTLSFetchMs,
			res.EchoRTTMsMed, res.EchoRTTMsP95, res.BulkGoodputKBps)
		report.Protocols = append(report.Protocols, res)
	}

	// 1. Baseline A: fep-naive (:14431)
	evalProtocol("fep-naive", 14431, "tcp", func() (io.ReadWriteCloser, error) {
		return fep.DialNaive(fmt.Sprintf("%s:14431", *host), fep.DefaultPSK)
	}, 512*1024, "Baseline A: Raw ChaCha20-Poly1305 (no framing exemption, naive abort)")

	// 2. Baseline B: tls-grpc (:14432)
	evalProtocol("tls-grpc", 14432, "tcp", func() (io.ReadWriteCloser, error) {
		return tlsgrpc.DialStream(ctx, fmt.Sprintf("%s:14432", *host), "cdn.example.net", maybenot.ProfileOff)
	}, 512*1024, "Baseline B: uTLS Chrome + HTTP/2 gRPC bidirectional stream")

	// 3. Baseline C: xhttp-1path (:14433)
	evalProtocol("xhttp-1path", 14433, "tcp", func() (io.ReadWriteCloser, error) {
		return xhttp.DialClient(ctx, []string{fmt.Sprintf("%s:14433", *host)}, []string{"cdn.example.net"})
	}, 512*1024, "Baseline C: XHTTP SplitHTTP (1-path packet-up + stream-down)")

	// 4. Direction 5: xhttp-3path TrafficSliver (:14433, :14434, :14435)
	evalProtocol("xhttp-3path", 14434, "tcp", func() (io.ReadWriteCloser, error) {
		return xhttp.DialClient(ctx,
			[]string{fmt.Sprintf("%s:14433", *host), fmt.Sprintf("%s:14434", *host), fmt.Sprintf("%s:14435", *host)},
			[]string{"cdn.example.net", "static.example.net", "media.example.net"})
	}, 512*1024, "Direction 5: Multi-path TrafficSliver chunk splitting across 3 TLS+uTLS endpoints")

	// 5. Direction 1: Huma Deferred Traffic Replacement (:14436)
	evalProtocol("huma-deferred", 14436, "tcp", func() (io.ReadWriteCloser, error) {
		return huma.DialClient(fmt.Sprintf("https://%s:14436", *host), fep.DefaultPSK, &tls.Config{
			InsecureSkipVerify: true,
			CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		}), nil
	}, 192*1024, "Direction 1: Huma (NDSS 2026) Deferred Replacement inside real HTTPS cover site")

	// 6. Direction 2a: WATER WASM #1 morph_tls.wasm (:14437)
	rtTLS, err := water.LoadWATM(ctx, filepath.Join(*watmDir, "morph_tls.wasm"))
	if err != nil {
		log.Fatalf("load morph_tls.wasm: %v", err)
	}
	evalProtocol("water-wasm-tls", 14437, "tcp", func() (io.ReadWriteCloser, error) {
		raw, err := net.DialTimeout("tcp", fmt.Sprintf("%s:14437", *host), 10*time.Second)
		if err != nil {
			return nil, err
		}
		return rtTLS.Wrap(raw)
	}, 512*1024, "Direction 2a: WATER (FOCI 2024) WATM #1 TLS-record morpher in wazero")
	_ = rtTLS.Close()

	// 7. Direction 2b: WATER WASM #2 morph_http.wasm (:14438)
	rtHTTP, err := water.LoadWATM(ctx, filepath.Join(*watmDir, "morph_http.wasm"))
	if err != nil {
		log.Fatalf("load morph_http.wasm: %v", err)
	}
	evalProtocol("water-wasm-http", 14438, "tcp", func() (io.ReadWriteCloser, error) {
		raw, err := net.DialTimeout("tcp", fmt.Sprintf("%s:14438", *host), 10*time.Second)
		if err != nil {
			return nil, err
		}
		return rtHTTP.Wrap(raw)
	}, 256*1024, "Direction 2b: WATER (FOCI 2024) Hot-swapped WATM #2 printable HTTP morpher")
	_ = rtHTTP.Close()

	// 8. Direction 3a: Maybenot PFSM Low (:14440)
	evalProtocol("maybenot-low", 14440, "tcp", func() (io.ReadWriteCloser, error) {
		return tlsgrpc.DialStream(ctx, fmt.Sprintf("%s:14440", *host), "cdn.example.net", maybenot.ProfileLow)
	}, 512*1024, "Direction 3a: Maybenot PFSM Low (early-window padding/quantization)")

	// 9. Direction 3b: Maybenot PFSM DAITA (:14439)
	evalProtocol("maybenot-daita", 14439, "tcp", func() (io.ReadWriteCloser, error) {
		return tlsgrpc.DialStream(ctx, fmt.Sprintf("%s:14439", *host), "cdn.example.net", maybenot.ProfileDAITA)
	}, 384*1024, "Direction 3b: Maybenot PFSM DAITA (1280B uniform cells + micro-blocking + Poisson cover)")

	// 10. Direction 3c: Maybenot Constant-Rate CBR (:14441)
	evalProtocol("maybenot-cbr", 14441, "tcp", func() (io.ReadWriteCloser, error) {
		return tlsgrpc.DialStream(ctx, fmt.Sprintf("%s:14441", *host), "cdn.example.net", maybenot.ProfileConstant)
	}, 128*1024, "Direction 3c: Constant-Rate 1024B/15ms CBR pacer (upper-bound privacy baseline)")

	// 11. Direction 7: Formal FEP CCS 2024 (:14442)
	evalProtocol("fep-ccs2024", 14442, "tcp", func() (io.ReadWriteCloser, error) {
		return fep.DialFormal(fmt.Sprintf("%s:14442", *host), fep.DefaultPSK)
	}, 512*1024, "Direction 7: Formal FEP (CCS 2024) + USENIX'23 TLS exemption + probe fallback")

	// 12. Direction 6: HTTP/3 MASQUE QUIC (:14443/udp)
	evalProtocol("masque-quic", 14443, "udp", func() (io.ReadWriteCloser, error) {
		cli, err := masque.DialClient(ctx, fmt.Sprintf("%s:14443", *host), "cdn.example.net", false, 0, 0)
		if err != nil {
			return nil, err
		}
		st, err := cli.OpenTunnelStream(ctx)
		if err != nil {
			_ = cli.Close()
			return nil, err
		}
		return &closeBothRWC{ReadWriteCloser: st, extraClose: cli.Close}, nil
	}, 512*1024, "Direction 6: HTTP/3 MASQUE over QUIC (quic-go v0.66, RFC 9221 Datagrams)")

	// 13. Direction 4: Obscura WebRTC DTLS-SRTP (:14445/tcp+udp)
	evalProtocol("webrtc-obscura", 14445, "udp", func() (io.ReadWriteCloser, error) {
		cli, err := webrtc_obscura.DialClient(fmt.Sprintf("https://%s:14445/rtc/signal", *host))
		if err != nil {
			return nil, err
		}
		st, err := cli.OpenTunnelStream("tunnel")
		if err != nil {
			_ = cli.Close()
			return nil, err
		}
		return &closeBothRWC{ReadWriteCloser: st, extraClose: cli.Close}, nil
	}, 256*1024, "Direction 4: Obscura (PoPETs 2026) Pion WebRTC DTLS-SRTP VP8 cover + DataChannel")

	// =========================================================================
	// EXPERIMENT 3: QUICstep Connection Migration Proof (:14443/udp)
	// =========================================================================
	log.Println("=== Running QUICstep Connection Migration Experiment (:14443/udp) ===")
	report.QUICStep = runQUICStepExperiment(ctx, *host, 14443)
	log.Printf("  -> QUICstep: success=%v oldPort=%d -> newPort=%d fetchOk=%v dgrams=%d/5 (%.0fms)",
		report.QUICStep.Success, report.QUICStep.OldLocalPort, report.QUICStep.NewLocalPort,
		report.QUICStep.PostMigFetch, report.QUICStep.PostMigDgram, report.QUICStep.FetchMs)

	// =========================================================================
	// EXPERIMENT 4: Active Probing & Replay Audit across TCP endpoints
	// =========================================================================
	log.Println("=== Running Active Probing & Replay Audit ===")
	report.Probes = runActiveProbingSuite(*host)

	// =========================================================================
	// EXPERIMENT 5: Differential Degradation Benchmark (Clean vs 4% Loss + 25ms Jitter)
	// =========================================================================
	log.Println("=== Running Differential Degradation Stress Test ===")
	report.Degradation = runDifferentialDegradation(ctx, *host)

	data, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*outFile, data, 0644); err != nil {
		log.Fatalf("write %s: %v", *outFile, err)
	}
	log.Printf("=== ALL EXPERIMENTS COMPLETE. Saved %s ===", *outFile)
}

type closeBothRWC struct {
	io.ReadWriteCloser
	extraClose func() error
}

func (c *closeBothRWC) Close() error {
	e1 := c.ReadWriteCloser.Close()
	e2 := c.extraClose()
	if e1 != nil {
		return e1
	}
	return e2
}

func runBenignWebControl(host string, port int, sessions int) {
	paths := []string{"/", "/assets/styles.css", "/assets/app.bundle.js", "/api/v1/feed.json", "/media/hero.webp"}
	for s := 0; s < sessions; s++ {
		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				return tlsgrpc.DialUTLS(ctx, fmt.Sprintf("%s:%d", host, port), "cdn.example.net")
			},
		}
		cli := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		for _, p := range paths {
			resp, err := cli.Get(fmt.Sprintf("https://cdn.example.net%s", p))
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			time.Sleep(40 * time.Millisecond)
		}
		tr.CloseIdleConnections()
		time.Sleep(120 * time.Millisecond)
	}
}

func runQUICStepExperiment(ctx context.Context, host string, port int) QUICStepResult {
	res := QUICStepResult{}
	cli, err := masque.DialClient(ctx, fmt.Sprintf("%s:%d", host, port), "cdn.example.net", true, 0, 0)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer cli.Close()

	// Send 1 small echo datagram before migration so Initial + Handshake settle on sockA
	_ = cli.Conn.SendDatagram([]byte("pre-migration-ping"))
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, _ = cli.Conn.ReceiveDatagram(rctx)
	cancel()

	// MIGRATE! Switch underlying client UDP socket from sockA -> sockB (new 4-tuple!)
	oldP, newP := cli.MigPC.Migrate()
	res.OldLocalPort = oldP
	res.NewLocalPort = newP

	// Send 5 MASQUE RFC 9221 Datagrams over migrated 4-tuple
	for i := 0; i < 5; i++ {
		msg := fmt.Sprintf("post-mig-dgram-%d", i)
		if err := cli.Conn.SendDatagram([]byte(msg)); err != nil {
			continue
		}
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		got, err := cli.Conn.ReceiveDatagram(dctx)
		dcancel()
		if err == nil && string(got) == msg {
			res.PostMigDgram++
		}
	}

	// Open a new tunnel stream over the migrated 1-RTT connection and fetch real HTTPS!
	st, err := cli.OpenTunnelStream(ctx)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	ft, err := runInnerTLSFetch(st, 0, "example.com")
	_ = st.Close()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.PostMigFetch = true
	res.FetchMs = ft
	res.Success = res.PostMigFetch && res.PostMigDgram >= 3
	return res
}

func runActiveProbingSuite(host string) []ProbeResult {
	targets := []struct {
		name string
		port int
	}{
		{"benign-cover-ref", 14430},
		{"fep-naive", 14431},
		{"tls-grpc", 14432},
		{"xhttp-1path", 14433},
		{"huma-deferred", 14436},
		{"water-wasm-tls", 14437},
		{"water-wasm-http", 14438},
		{"fep-ccs2024", 14442},
	}

	randomGarbage := make([]byte, 64)
	_, _ = rand.Read(randomGarbage)

	// Capture a valid fep-ccs2024 ClientHello first to test genuine REPLAY probe!
	// We craft a real connection to :14442 via custom dialer or reuse a synthetic valid-format replay:
	probes := []struct {
		ptype string
		data  []byte
	}{
		{"http_get_plaintext", []byte("GET / HTTP/1.1\r\nHost: cdn.example.net\r\n\r\n")},
		{"random_64b_garbage", randomGarbage},
		{"truncated_tls_hello", []byte{0x16, 0x03, 0x01, 0x00, 0x30, 0x01, 0x00, 0x00, 0x2c, 0x03, 0x03, 0xaa, 0xbb, 0xcc}},
	}

	var results []ProbeResult
	for _, tgt := range targets {
		for _, pr := range probes {
			r := sendActiveProbe(fmt.Sprintf("%s:%d", host, tgt.port), tgt.name, tgt.port, pr.ptype, pr.data)
			results = append(results, r)
		}
	}

	// Genuine Replay Attack specifically against fep-ccs2024 (:14442) vs fep-naive (:14431):
	// First record the exact first packet of a legitimate fep-ccs2024 handshake, then replay it!
	if replayPkt := captureFirstFEPPacket(fmt.Sprintf("%s:14442", host)); len(replayPkt) > 0 {
		results = append(results, sendActiveProbe(fmt.Sprintf("%s:14442", host), "fep-ccs2024", 14442, "exact_replay_attack", replayPkt))
	}
	return results
}

func captureFirstFEPPacket(addr string) []byte {
	// Capture first outbound packet by connecting through a local intercepting pipe
	srv, cli := net.Pipe()
	var captured []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		n, _ := srv.Read(buf)
		captured = append([]byte(nil), buf[:n]...)
		// Forward captured packet to real server so server adds nonce to ReplayCache!
		if realConn, err := net.DialTimeout("tcp", addr, 5*time.Second); err == nil {
			_, _ = realConn.Write(captured)
			_ = realConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			tmp := make([]byte, 512)
			_, _ = realConn.Read(tmp)
			_ = realConn.Close()
		}
		_ = srv.Close()
	}()
	// Trigger DialFormal logic directly using a synthetic valid packet via DialFormal? Even simpler:
	// DialFormal uses net.DialTimeout internally, so let's connect normally once to warm ReplayCache
	// and construct a recorded copy via local TCP forwarder!
	_ = cli.Close()
	<-done

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil
	}
	defer ln.Close()
	capCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			capCh <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		first := append([]byte(nil), buf[:n]...)
		up, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil {
			_, _ = up.Write(first)
			_ = up.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp := make([]byte, 1024)
			m, _ := up.Read(resp)
			if m > 0 {
				_, _ = c.Write(resp[:m])
			}
			_ = up.Close()
		}
		capCh <- first
	}()
	if fc, err := fep.DialFormal(ln.Addr().String(), fep.DefaultPSK); err == nil {
		_ = fc.Close()
	}
	return <-capCh
}

func sendActiveProbe(addr, name string, port int, ptype string, payload []byte) ProbeResult {
	res := ProbeResult{TargetName: name, Port: port, ProbeType: ptype}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		res.CloseBehavior = "dial_err"
		return res
	}
	defer c.Close()
	_, _ = c.Write(payload)
	_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	res.LatencyMs = float64(time.Since(t0).Milliseconds())
	res.RespBytes = n
	if n > 0 {
		lim := n
		if lim > 12 {
			lim = 12
		}
		res.RespPrefixHex = fmt.Sprintf("%x", buf[:lim])
		res.CloseBehavior = "data"
	} else if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			res.CloseBehavior = "timeout"
		} else if strings.Contains(strings.ToLower(err.Error()), "reset") {
			res.CloseBehavior = "reset"
		} else {
			res.CloseBehavior = "eof"
		}
	}
	return res
}

func runDifferentialDegradation(ctx context.Context, host string) []DegradationResult {
	var out []DegradationResult

	// 1. MASQUE QUIC Streams: Clean (:14443) vs 4% Loss + 25ms Jitter (:14444)
	qStreamRes := DegradationResult{Name: "masque-quic-stream"}
	if cli, err := masque.DialClient(ctx, fmt.Sprintf("%s:14443", host), "cdn.example.net", false, 0, 0); err == nil {
		if st, err := cli.OpenTunnelStream(ctx); err == nil {
			qStreamRes.CleanGoodputKB, _, _ = runBulkDownload(st, 256*1024)
			_ = st.Close()
		}
		if st, err := cli.OpenTunnelStream(ctx); err == nil {
			rtts, _ := runEchoRTT(st, 6)
			qStreamRes.CleanRTTMs = median(rtts)
			_ = st.Close()
		}
		_ = cli.Close()
	}
	if cli, err := masque.DialClient(ctx, fmt.Sprintf("%s:14444", host), "cdn.example.net", false, 0.04, 25); err == nil {
		if st, err := cli.OpenTunnelStream(ctx); err == nil {
			qStreamRes.LossyGoodputKB, _, _ = runBulkDownload(st, 256*1024)
			_ = st.Close()
		}
		if st, err := cli.OpenTunnelStream(ctx); err == nil {
			rtts, _ := runEchoRTT(st, 6)
			qStreamRes.LossyRTTMs = median(rtts)
			_ = st.Close()
		}
		_ = cli.Close()
	}
	if qStreamRes.CleanGoodputKB > 0 {
		qStreamRes.DropRatioPct = (1.0 - qStreamRes.LossyGoodputKB/qStreamRes.CleanGoodputKB) * 100.0
	}
	out = append(out, qStreamRes)

	// 2. MASQUE RFC 9221 Unreliable Datagrams (zero Head-of-Line blocking!): Clean (:14443) vs Lossy (:14444)
	qDgramRes := DegradationResult{Name: "masque-quic-datagram"}
	benchDgrams := func(port int, loss float64, jitter int) (pct float64, medRTT float64) {
		cli, err := masque.DialClient(ctx, fmt.Sprintf("%s:%d", host, port), "cdn.example.net", false, loss, jitter)
		if err != nil {
			return 0, 0
		}
		defer cli.Close()
		var rtts []float64
		ok := 0
		for i := 0; i < 20; i++ {
			msg := fmt.Sprintf("dg-%03d-%s", i, strings.Repeat("x", 200))
			t0 := time.Now()
			_ = cli.Conn.SendDatagram([]byte(msg))
			dctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			got, err := cli.Conn.ReceiveDatagram(dctx)
			cancel()
			if err == nil && len(got) == len(msg) {
				ok++
				rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
			}
		}
		return float64(ok) / 20.0 * 100.0, median(rtts)
	}
	qDgramRes.CleanDgramPct, qDgramRes.CleanRTTMs = benchDgrams(14443, 0, 0)
	qDgramRes.LossyDgramPct, qDgramRes.LossyRTTMs = benchDgrams(14444, 0.04, 25)
	out = append(out, qDgramRes)

	return out
}
