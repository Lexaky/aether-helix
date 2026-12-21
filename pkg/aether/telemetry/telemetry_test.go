package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func generateTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func readJSONLFiles(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	var lines []string
	for _, de := range entries {
		if de.IsDir() || !strings.HasPrefix(de.Name(), prefix) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("open %s: %v", de.Name(), err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				lines = append(lines, s)
			}
		}
		_ = f.Close()
	}
	return lines
}

func TestTapConnClientAndServerTLS13SchemaAndPrivacy(t *testing.T) {
	cliDir := t.TempDir()
	srvDir := t.TempDir()

	cliCol, err := NewCollector(Config{Dir: cliDir, HostRole: "pc", NetType: "wifi"})
	if err != nil {
		t.Fatalf("cli collector: %v", err)
	}
	srvCol, err := NewCollector(Config{Dir: srvDir, HostRole: "vps", NetType: "vps"})
	if err != nil {
		t.Fatalf("srv collector: %v", err)
	}

	cert := generateTestCert(t, "secret-private-bank.example")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		raw, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		tap := srvCol.WrapConn(raw, TapOptions{
			Meta: FlowMeta{
				Label:    "helix_vps_direct",
				Carrier:  "direct",
				Profile:  "balanced",
				AuthMode: "direct",
				PeerHash: srvCol.HashPeer("198.51.100.77"),
				SNI:      "github.com",
			},
			ServerSide: true,
			KeepSNI:    true,
		})
		tconn := tls.Server(tap, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
		})
		defer tconn.Close()
		if err := tconn.Handshake(); err != nil {
			return
		}
		buf := make([]byte, 4096)
		n, _ := tconn.Read(buf)
		if n > 0 {
			_, _ = tconn.Write(bytes.Repeat([]byte("R"), 2048))
			_, _ = tconn.Write(bytes.Repeat([]byte("S"), 1024))
		}
	}()

	rawCli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	// Privacy check: KeepSNI=false MUST completely strip the sensitive SNI!
	cliTap := cliCol.WrapConn(rawCli, TapOptions{
		Meta: FlowMeta{
			Label:    "benign_direct",
			Carrier:  "direct_tls",
			Workload: "real_direct",
			SNI:      "secret-private-bank.example",
		},
		ServerSide: false,
		KeepSNI:    false,
		DropNonTLS: true,
	})
	tcli := tls.Client(cliTap, &tls.Config{
		ServerName:         "secret-private-bank.example",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
	})
	if err := tcli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	secretPayload := "SUPER_SECRET_PASSWORD_DO_NOT_LEAK_123456"
	if _, err := tcli.Write([]byte(secretPayload)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	respBuf := make([]byte, 4096)
	_, _ = io.ReadAtLeast(tcli, respBuf, 2048)
	_ = tcli.Close()
	<-srvDone

	cliCol.Close()
	srvCol.Close()

	cliLines := readJSONLFiles(t, cliDir, "traces_")
	if len(cliLines) != 1 {
		t.Fatalf("expected 1 client trace, got %d", len(cliLines))
	}
	rawCliJSON := cliLines[0]
	// Privacy invariants: zero SNI, zero payload, zero raw IP!
	if strings.Contains(rawCliJSON, "secret-private-bank.example") {
		t.Fatalf("PRIVACY VIOLATION: KeepSNI=false leaked SNI in trace: %s", rawCliJSON)
	}
	if strings.Contains(rawCliJSON, secretPayload) {
		t.Fatalf("PRIVACY VIOLATION: payload leaked in trace")
	}

	var cliRec FlowRecord
	if err := json.Unmarshal([]byte(rawCliJSON), &cliRec); err != nil {
		t.Fatalf("unmarshal client trace: %v", err)
	}
	if cliRec.Meta.HostRole != "pc" || cliRec.Meta.NetType != "wifi" || cliRec.Meta.DayUTC == "" {
		t.Fatalf("unexpected client meta: %+v", cliRec.Meta)
	}
	if cliRec.ClientHello == nil || cliRec.ClientHello.SNI != "" || cliRec.ClientHello.TotalHSLen < 100 {
		t.Fatalf("unexpected client_hello: %+v", cliRec.ClientHello)
	}
	if cliRec.ServerHello == nil || cliRec.ServerHello.CipherSuite == "" || cliRec.ServerHello.SelectedGroup == "" {
		t.Fatalf("unexpected server_hello: %+v", cliRec.ServerHello)
	}
	if len(cliRec.TLSRecords) < 5 {
		t.Fatalf("expected >=5 TLS records on client, got %d", len(cliRec.TLSRecords))
	}
	if cliRec.ClientFinishedRecLen <= 0 || len(cliRec.ServerFlightAppLens) == 0 {
		t.Fatalf("expected handshake milestones: cf=%d sf=%v", cliRec.ClientFinishedRecLen, cliRec.ServerFlightAppLens)
	}

	srvLines := readJSONLFiles(t, srvDir, "traces_")
	if len(srvLines) != 1 {
		t.Fatalf("expected 1 server trace, got %d", len(srvLines))
	}
	if strings.Contains(srvLines[0], "198.51.100.77") {
		t.Fatalf("PRIVACY VIOLATION: raw peer IP leaked on server trace")
	}
	var srvRec FlowRecord
	if err := json.Unmarshal([]byte(srvLines[0]), &srvRec); err != nil {
		t.Fatalf("unmarshal server trace: %v", err)
	}
	if srvRec.Meta.HostRole != "vps" || len(srvRec.Meta.PeerHash) != 16 {
		t.Fatalf("unexpected server meta: %+v", srvRec.Meta)
	}
	// Canonical direction check: server Read must be logged as "c2s" and Write as "s2c"!
	if len(srvRec.TLSRecords) == 0 || srvRec.TLSRecords[0].Dir != "c2s" || srvRec.TLSRecords[0].TLSType != 0x16 {
		t.Fatalf("server first record must be c2s 0x16, got %+v", srvRec.TLSRecords)
	}
}

func TestTapConnDropNonTLSAndEarlySnapshot(t *testing.T) {
	dir := t.TempDir()
	col, err := NewCollector(Config{Dir: dir, HostRole: "pc", MaxRecordsPerFlow: 6})
	if err != nil {
		t.Fatalf("collector: %v", err)
	}

	// 1. Plain HTTP with DropNonTLS=true MUST be silently dropped
	c1, s1 := net.Pipe()
	tap1 := col.WrapConn(c1, TapOptions{
		Meta:       FlowMeta{Label: "benign_direct", Carrier: "direct_tls"},
		DropNonTLS: true,
	})
	go func() {
		buf := make([]byte, 128)
		_, _ = s1.Read(buf)
		_ = s1.Close()
	}()
	_, _ = tap1.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = tap1.Close()

	// 2. Long-lived flow exceeding MaxRecordsPerFlow=6 MUST flush early AND emit flow_close_summary on Close
	c2, s2 := net.Pipe()
	tap2 := col.WrapConn(c2, TapOptions{
		Meta: FlowMeta{Label: "helix_client", Carrier: "direct", SNI: "github.com"},
	})
	go func() {
		_, _ = io.Copy(io.Discard, s2)
		_ = s2.Close()
	}()
	rec := append([]byte{0x17, 0x03, 0x03, 0x00, 0x10}, make([]byte, 16)...)
	for i := 0; i < 10; i++ {
		if _, err := tap2.Write(rec); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if !tap2.captureDone.Load() || !tap2.flushed.Load() {
		t.Fatalf("expected early flush after hitting MaxRecordsPerFlow=6")
	}
	_ = tap2.Close()
	col.Close()

	traces := readJSONLFiles(t, dir, "traces_")
	if len(traces) != 1 {
		t.Fatalf("expected 1 trace (plain HTTP dropped, TLS early-flushed), got %d", len(traces))
	}
	var fr FlowRecord
	if err := json.Unmarshal([]byte(traces[0]), &fr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !fr.CloseInfo.SnapshotEarly || len(fr.TLSRecords) != 6 {
		t.Fatalf("expected SnapshotEarly=true and 6 records, got early=%v n=%d", fr.CloseInfo.SnapshotEarly, len(fr.TLSRecords))
	}

	events := readJSONLFiles(t, dir, "dpi_events_")
	if len(events) != 1 || !strings.Contains(events[0], "flow_close_summary") {
		t.Fatalf("expected 1 flow_close_summary event, got %v", events)
	}
}

func TestCollectorRotationAndHardDiskCap(t *testing.T) {
	dir := t.TempDir()
	col, err := NewCollector(Config{
		Dir:           dir,
		HostRole:      "android",
		NetType:       "cellular",
		MaxFileBytes:  1024,
		MaxTotalBytes: 4096,
		LowMemory:     true,
	})
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	for i := 0; i < 80; i++ {
		col.RecordEvent(DPIEvent{
			Kind:    "health_heartbeat",
			Carrier: "helix",
			Error:   "psk=supersecret123 aether://eyJwc2siOiJ4eXoifQ",
			Detail: map[string]any{
				"iter":   i,
				"secret": "must_be_redacted",
				"note":   strings.Repeat("x", 90),
			},
		})
	}
	col.Close()

	st := col.Stats()
	if st.DiskBytes > 6144 { // Active file + bounded rotated files under hard cap
		t.Fatalf("disk usage exceeded cap: got %d bytes", st.DiskBytes)
	}
	events := readJSONLFiles(t, dir, "dpi_events_")
	if len(events) == 0 {
		t.Fatalf("expected retained events")
	}
	for _, line := range events {
		if strings.Contains(line, "supersecret123") || strings.Contains(line, "must_be_redacted") || strings.Contains(line, "eyJwc2siOiJ4eXoifQ") {
			t.Fatalf("REDACTION FAILURE: secret leaked in dpi_events: %s", line)
		}
	}
}

func TestBenignSamplerLocalH2AndZeroGoroutineLeak(t *testing.T) {
	dir := t.TempDir()
	col, err := NewCollector(Config{Dir: dir, HostRole: "pc", NetType: "wifi"})
	if err != nil {
		t.Fatalf("collector: %v", err)
	}

	cert := generateTestCert(t, "localhost")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nPath: " + r.URL.Path + "\n" + strings.Repeat("a", 2048)))
	})
	srv := &http.Server{Handler: mux}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatalf("h2 config: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	}()

	baseG := runtime.NumGoroutine()
	sampler := StartBenignSampler(context.Background(), BenignSamplerConfig{
		Collector: col,
		Targets: []BenignTarget{
			{
				Host:     "localhost",
				Addr:     rawLn.Addr().String(),
				Paths:    []string{"/robots.txt", "/p1", "/p2", "/p3", "/p4", "/p5", "/p6", "/p7"},
				Workload: "web_h2_session",
				MaxBytes: 16 << 10,
			},
		},
		InitialDelay:       10 * time.Millisecond,
		Interval:           10 * time.Minute,
		TargetsPerBurst:    1,
		PerTargetTimeout:   8 * time.Second,
		InsecureSkipVerify: true,
	})
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if col.Stats().BenignProbeFlows >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	sampler.Stop()
	col.Close()

	if got := col.Stats().BenignProbeFlows; got < 1 {
		t.Fatalf("expected >=1 benign_open_world flow captured, got %d (events=%d)", got, col.Stats().EventsWritten)
	}
	traces := readJSONLFiles(t, dir, "traces_")
	if len(traces) < 1 {
		t.Fatalf("expected >=1 trace on disk, got 0")
	}
	var fr FlowRecord
	if err := json.Unmarshal([]byte(traces[0]), &fr); err != nil {
		t.Fatalf("unmarshal benign trace: %v", err)
	}
	if fr.Meta.Label != "benign_open_world" || fr.Meta.Carrier != "benign_h2" || len(fr.TLSRecords) < 16 {
		t.Fatalf("expected multi-request H2 benign trace (>=16 TLS records), got meta=%+v recs=%d", fr.Meta, len(fr.TLSRecords))
	}

	time.Sleep(80 * time.Millisecond)
	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > baseG+4 {
		t.Fatalf("goroutine leak in BenignSampler: base=%d after=%d", baseG, afterG)
	}
}

func TestBenignSamplerPureGoDNSFallback(t *testing.T) {
	// Start a tiny local UDP DNS responder that replies 127.0.0.1 to any A query (simulates Android pure-Go DNS).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp dns listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Build minimal valid DNS A response echoing question + 127.0.0.1 answer pointer (0xc00c)
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			if qEnd+5 > n {
				continue
			}
			qEnd += 5
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[:qEnd]...)
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // RA=1, RCODE=0
			resp[6], resp[7] = 0x00, 0x01 // ANCOUNT=1
			resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
			// Answer: NAME=0xc00c, TYPE=A(1), CLASS=IN(1), TTL=60, RDLENGTH=4, RDATA=127.0.0.1
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	dir := t.TempDir()
	col, err := NewCollector(Config{Dir: dir, HostRole: "android", NetType: "cellular", LowMemory: true})
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer col.Close()

	s := &BenignSampler{
		cfg: BenignSamplerConfig{
			Collector:  col,
			DNSServers: []string{pc.LocalAddr().String()},
		},
		dnsCache: make(map[string]dnsCacheEntry),
	}
	got, err := s.resolveDialAddr(context.Background(), "android-dns-test.invalid:443")
	if err != nil {
		t.Fatalf("resolveDialAddr failed: %v", err)
	}
	if got != "127.0.0.1:443" {
		t.Fatalf("expected 127.0.0.1:443, got %q", got)
	}
	// Second call must hit 10-minute cache even after closing DNS server!
	_ = pc.Close()
	got2, err := s.resolveDialAddr(context.Background(), "android-dns-test.invalid:443")
	if err != nil || got2 != "127.0.0.1:443" {
		t.Fatalf("expected cached 127.0.0.1:443, got %q err=%v", got2, err)
	}
}

func FuzzTelemetryTLSParser(f *testing.F) {
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd})
	f.Add([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))

	col, _ := NewCollector(Config{HostRole: "vps"})
	defer col.Close()

	f.Fuzz(func(t *testing.T, data []byte) {
		c1, c2 := net.Pipe()
		tap := col.WrapConn(c1, TapOptions{
			Meta:       FlowMeta{Label: "fuzz"},
			ServerSide: true,
			KeepSNI:    true,
			MaxRecords: 16,
		})
		_ = c2.Close()
		// Exercise incremental parser directly in both directions without touching network I/O.
		if len(data) > 0 {
			mid := len(data) / 2
			tap.observe("c2s", data[:mid])
			tap.observe("c2s", data[mid:])
			tap.observe("s2c", data)
		}
		_ = tap.Close()
	})
}
