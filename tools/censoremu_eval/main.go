// Command censoremu_eval is a deterministic local loopback DPI oracle (Roadmap §7 / R9)
// wrapping pkg/aether/censoremu and pkg/aether/reality for tools/dpi_adversary/circumvolve.py.
//
// Strictly binds and dials 127.0.0.1 only — never touches external networks.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"proto-lab/pkg/aether/censoremu"
	"proto-lab/pkg/aether/reality"
)

type evalScenario struct {
	Name        string
	Description string
	Rules       censoremu.Rules
	CheckBulk   bool // also verify 32 KB transfer succeeds (catches post-URG freeze)
}

type scenarioResult struct {
	Name       string  `json:"name"`
	Passed     bool    `json:"passed"`
	LatencyMs  float64 `json:"latency_ms"`
	Interfered int64   `json:"interfered"`
	Error      string  `json:"error,omitempty"`
}

type evalReport struct {
	Oracle       string           `json:"oracle"`
	DesyncMode   string           `json:"desync_mode"`
	OuterPQ      bool             `json:"outer_pq"`
	SNI          string           `json:"sni"`
	PassedCount  int              `json:"passed_count"`
	TotalCount   int              `json:"total_count"`
	PassRate     float64          `json:"pass_rate"`
	AvgLatencyMs float64          `json:"avg_latency_ms"`
	Scenarios    []scenarioResult `json:"scenarios"`
}

// buildSyntheticClientHello builds a standards-compliant TLS 1.3 ClientHello record carrying
// the exact SNI extension (and optionally ~1200B ML-KEM-768 key_share padding when outerPQ=true).
func buildSyntheticClientHello(sni string, outerPQ bool) []byte {
	// SNI extension (type 0x0000)
	sniBytes := []byte(sni)
	sniEntryLen := 1 + 2 + len(sniBytes)
	sniListLen := 2 + sniEntryLen
	extSNI := make([]byte, 4+sniListLen)
	binary.BigEndian.PutUint16(extSNI[0:2], 0x0000)
	binary.BigEndian.PutUint16(extSNI[2:4], uint16(sniListLen))
	binary.BigEndian.PutUint16(extSNI[4:6], uint16(sniEntryLen))
	extSNI[6] = 0x00 // host_name
	binary.BigEndian.PutUint16(extSNI[7:9], uint16(len(sniBytes)))
	copy(extSNI[9:], sniBytes)

	// Optional PQ key_share sizing (~1216B -> total ClientHello ~1720B > 1440B MSS)
	var extPad []byte
	padBodyLen := 320
	if outerPQ {
		padBodyLen = 1540
	}
	extPad = make([]byte, 4+padBodyLen)
	binary.BigEndian.PutUint16(extPad[0:2], 0x0033) // key_share
	binary.BigEndian.PutUint16(extPad[2:4], uint16(padBodyLen))
	_, _ = rand.Read(extPad[4:])

	// Handshake body: legacy_version(2) + random(32) + sid_len(1)+sid(32) + cs_len(2)+cs(6) + comp(2) + ext_len(2) + exts
	exts := append(extSNI, extPad...)
	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	body = append(body, 32)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, sid...)
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03) // TLS 1.3 cipher suites
	body = append(body, 0x01, 0x00)                                     // compression null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake header: type=0x01 (ClientHello) + 24-bit length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header: type=0x16, version=0x0301, len=len(hs)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func startEchoUpstream() (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	stopCh := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				// Drain complete TLS ClientHello across 1 or more 0x16 TLS records (supports none, tlsrec, tlsrec_soft, tcp_oob).
				wantHS := 0
				gotHS := 0
				for {
					var hdr [5]byte
					if _, err := io.ReadFull(conn, hdr[:]); err != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					if recLen <= 0 || recLen > 16384 {
						return
					}
					rec := make([]byte, recLen)
					if _, err := io.ReadFull(conn, rec); err != nil {
						return
					}
					if wantHS == 0 && len(rec) >= 4 && rec[0] == 0x01 {
						wantHS = 4 + (int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3]))
					}
					gotHS += len(rec)
					if wantHS > 0 && gotHS >= wantHS {
						break
					}
					if wantHS == 0 && gotHS >= 128 {
						break
					}
				}
				// Send back 32 KiB server response to test post-handshake flow freeze rules
				resp := make([]byte, 32*1024)
				copy(resp, []byte("AETHER-ORACLE-OK"))
				_, _ = conn.Write(resp)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		close(stopCh)
		_ = ln.Close()
	}, nil
}

func evalOne(upstream string, sc evalScenario, desyncMode string, outerPQ bool, sni string, timeout time.Duration) scenarioResult {
	proxy, err := censoremu.Start(upstream, sc.Rules, censoremu.Options{Seed: 20261226})
	if err != nil {
		return scenarioResult{Name: sc.Name, Passed: false, Error: err.Error()}
	}
	defer proxy.Close()

	t0 := time.Now()
	raw, err := net.DialTimeout("tcp", proxy.Addr(), timeout)
	if err != nil {
		return scenarioResult{Name: sc.Name, Passed: false, LatencyMs: float64(time.Since(t0).Milliseconds()), Interfered: proxy.Interfered(), Error: err.Error()}
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))

	conn := reality.NewDesyncConn(raw, desyncMode, 0, 0)
	ch := buildSyntheticClientHello(sni, outerPQ)
	if _, err := conn.Write(ch); err != nil {
		return scenarioResult{Name: sc.Name, Passed: false, LatencyMs: float64(time.Since(t0).Milliseconds()), Interfered: proxy.Interfered(), Error: err.Error()}
	}

	wantBytes := 16
	if sc.CheckBulk {
		wantBytes = 32 * 1024
	}
	resp := make([]byte, wantBytes)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return scenarioResult{Name: sc.Name, Passed: false, LatencyMs: float64(time.Since(t0).Milliseconds()), Interfered: proxy.Interfered(), Error: err.Error()}
	}
	if string(resp[:16]) != "AETHER-ORACLE-OK" {
		return scenarioResult{Name: sc.Name, Passed: false, LatencyMs: float64(time.Since(t0).Milliseconds()), Interfered: proxy.Interfered(), Error: "unexpected server reply"}
	}
	return scenarioResult{
		Name:       sc.Name,
		Passed:     true,
		LatencyMs:  float64(time.Since(t0).Microseconds()) / 1000.0,
		Interfered: proxy.Interfered(),
	}
}

func main() {
	desync := flag.String("desync", "", "Reality desync mode: \"\" (none), tlsrec_soft, tlsrec, tcp_oob")
	outerPQ := flag.Bool("outer-pq", false, "Simulate 2-segment ~1720B outer PQ ClientHello")
	sni := flag.String("sni", "github.com", "SNI hostname embedded in synthetic ClientHello")
	timeoutMs := flag.Int("timeout-ms", 450, "Per-scenario loopback deadline in milliseconds")
	flag.Parse()

	upstream, stopUpstream, err := startEchoUpstream()
	if err != nil {
		fmt.Fprintf(os.Stderr, "censoremu_eval: start upstream: %v\n", err)
		os.Exit(1)
	}
	defer stopUpstream()

	scenarios := []evalScenario{
		{
			Name:        "clean_pass",
			Description: "Uninterfered clean TCP/TLS path",
			Rules:       censoremu.Rules{},
			CheckBulk:   true,
		},
		{
			Name:        "rst_single_seg_ch",
			Description: "ISP torst RST on unfragmented 1-segment ClientHello",
			Rules:       censoremu.Rules{RSTSingleSegCH: true},
		},
		{
			Name:        "drop_multi_seg_ch",
			Description: "TSPU drop on multi-segment/fragmented ClientHello (2026-12 field rule)",
			Rules:       censoremu.Rules{DropMultiSegCH: true},
		},
		{
			Name:        "drop_second_ch_seg",
			Description: "Forward 1st segment, silently drop 2nd ClientHello segment",
			Rules:       censoremu.Rules{DropSecondCHSegment: true},
		},
		{
			Name:        "yota_lte_drop_no_urg",
			Description: "Yota LTE silent ClientHello DROP without TCP URG (2026-12-26 field rule)",
			Rules:       censoremu.Rules{DropCHWithoutURG: true},
		},
		{
			Name:        "yota_aws_freeze_urg",
			Description: "Yota LTE AWS-path freeze at ~20 KB after TCP URG (2026-12-26 field rule)",
			Rules:       censoremu.Rules{FreezeURGAfterBytes: 20 * 1024},
			CheckBulk:   true,
		},
	}

	timeout := time.Duration(*timeoutMs) * time.Millisecond
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}

	results := make([]scenarioResult, 0, len(scenarios))
	passed := 0
	var latSum float64
	for _, sc := range scenarios {
		res := evalOne(upstream, sc, *desync, *outerPQ, *sni, timeout)
		results = append(results, res)
		if res.Passed {
			passed++
			latSum += res.LatencyMs
		}
	}
	avgLat := 0.0
	if passed > 0 {
		avgLat = latSum / float64(passed)
	}
	rep := evalReport{
		Oracle:       "censoremu-v1",
		DesyncMode:   *desync,
		OuterPQ:      *outerPQ,
		SNI:          *sni,
		PassedCount:  passed,
		TotalCount:   len(scenarios),
		PassRate:     float64(passed) / float64(len(scenarios)),
		AvgLatencyMs: avgLat,
		Scenarios:    results,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}
