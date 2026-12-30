package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCO08CO10CO13TelemetrySecurityHardening verifies recursive redaction (CO-08), SNI cap/sanitization (CO-10),
// dayUTC path-traversal sanitization (CO-13), and BenignSampler randomized defaults (CO-09).
func TestCO08CO10CO13TelemetrySecurityHardening(t *testing.T) {
	dir := t.TempDir()
	col, err := NewCollector(Config{Dir: dir, HostRole: "vps"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Deep nested secret redaction (CO-08) + dayUTC path traversal defense (CO-13).
	col.RecordEvent(DPIEvent{
		DayUTC:  "../../escape",
		Kind:    "test_ev",
		Carrier: "helix",
		SNI:     strings.Repeat("a", 300) + "\r\n\x00evil",
		Detail: map[string]any{
			"nested": map[string]any{
				"admin_psk": "NestedAdminSecret99",
				"proxy_url": "socks5://u:NestedProxyPass88@127.0.0.1:1080",
			},
			"list": []string{"AETHER://ListUpperLeak77"},
		},
	})
	col.Close()

	// Ensure no file escaped dir.
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "dpi_events_escape.jsonl")); err == nil {
		t.Fatal("CO-13 FAILURE: dayUTC path traversal wrote outside telemetry dir!")
	}
	lines := readJSONLFiles(t, dir, "dpi_events_")
	if len(lines) != 1 {
		t.Fatalf("expected 1 dpi event line, got %d", len(lines))
	}
	for _, secret := range []string{"NestedAdminSecret99", "NestedProxyPass88", "ListUpperLeak77", "\r", "\n"} {
		if strings.Contains(lines[0], secret) {
			t.Fatalf("CO-08/CO-10 FAILURE: telemetry event leaked %q in %s", secret, lines[0])
		}
	}

	// 2. Wiretap ClientHello SNI sanitization: >253B + control chars clamped cleanly (CO-10).
	longSNI := strings.Repeat("b", 260) + "\x00\n<script>"
	// Build minimal ClientHello containing SNI extension with longSNI.
	sniExt := make([]byte, 5+len(longSNI))
	binary.BigEndian.PutUint16(sniExt[0:2], uint16(3+len(longSNI)))
	sniExt[2] = 0x00
	binary.BigEndian.PutUint16(sniExt[3:5], uint16(len(longSNI)))
	copy(sniExt[5:], longSNI)

	extWrap := make([]byte, 4+len(sniExt))
	binary.BigEndian.PutUint16(extWrap[0:2], 0x0000)
	binary.BigEndian.PutUint16(extWrap[2:4], uint16(len(sniExt)))
	copy(extWrap[4:], sniExt)

	body := make([]byte, 0, 64+len(extWrap))
	body = append(body, 0x03, 0x03)              // legacy_version
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // sidLen=0
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // csLen=2, TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)              // compLen=1
	body = binary.BigEndian.AppendUint16(body, uint16(len(extWrap)))
	body = append(body, extWrap...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	sum := tryParseClientHelloSummary(hs, []int{len(hs)}, nil, true)
	if sum == nil {
		t.Fatal("expected parsed ClientHelloSummary")
	}
	if len(sum.SNI) > 253 || strings.ContainsAny(sum.SNI, "\x00\n<>") {
		t.Fatalf("CO-10 FAILURE: ClientHello SNI not capped/sanitized: len=%d sni=%q", len(sum.SNI), sum.SNI)
	}

	// 3. BenignSampler defaults (CO-09): randomized InitialDelay in [2m, 8m], TargetsPerBurst == 1, OuterPQ == false.
	col2, _ := NewCollector(Config{Dir: t.TempDir(), HostRole: "pc"})
	defer col2.Close()
	sampler := StartBenignSampler(context.Background(), BenignSamplerConfig{Collector: col2})
	defer sampler.Stop()
	if sampler.cfg.TargetsPerBurst != 1 {
		t.Fatalf("CO-09 FAILURE: expected default TargetsPerBurst=1, got %d", sampler.cfg.TargetsPerBurst)
	}
	if sampler.cfg.InitialDelay < 2*time.Minute || sampler.cfg.InitialDelay > 8*time.Minute {
		t.Fatalf("CO-09 FAILURE: expected default InitialDelay in [2m, 8m], got %v", sampler.cfg.InitialDelay)
	}
	if sampler.cfg.OuterPQ {
		t.Fatal("CO-09 FAILURE: expected default BenignSampler OuterPQ=false matching Helix")
	}
}

type failingConn struct {
	net.Conn
	readErr  error
	writeErr error
}

func (f *failingConn) Read(p []byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	return f.Conn.Read(p)
}

func (f *failingConn) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.Conn.Write(p)
}

// TestR2NC29R2NC33CO10WiretapSanitizationCapsAndProbeRateLimit verifies:
//   - R2-NC-29: TapConn sanitizes *net.OpError raw IPs out of CloseInfo.C2SErr / S2CErr and DPIEvent.Error.
//   - R2-NC-33: ClientHello ALPN (max 8 entries, <=32 printable ASCII) & key_share groups (max 8) are capped/sanitized.
//   - CO-10: Fallback probe FlowRecords are rate-limited in Collector.RecordFlow, TapConn.Suppress() drops flow emission,
//     and authentic VPN flows are never dropped by probe rate-limiting.
func TestR2NC29R2NC33CO10WiretapSanitizationCapsAndProbeRateLimit(t *testing.T) {
	// 1. R2-NC-29: TapConn sanitizes raw client/target IPs from *net.OpError in CloseInfo.C2SErr/S2CErr.
	dir1 := t.TempDir()
	col1, err := NewCollector(Config{Dir: dir1, HostRole: "vps"})
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	fc := &failingConn{
		Conn: c1,
		readErr: &net.OpError{
			Op:     "read",
			Net:    "tcp",
			Source: &net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 443},
			Addr:   &net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 51234},
			Err:    errors.New("connection reset by peer"),
		},
		writeErr: &net.OpError{
			Op:     "write",
			Net:    "tcp",
			Source: &net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 443},
			Addr:   &net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 51234},
			Err:    errors.New("broken pipe"),
		},
	}
	tap := col1.WrapConn(fc, TapOptions{
		Meta:       FlowMeta{Label: "helix_vps_direct", Carrier: "direct"},
		ServerSide: true,
	})
	var buf [8]byte
	_, _ = tap.Read(buf[:])
	_, _ = tap.Write([]byte("hi"))
	_ = tap.Close()

	col1.RecordEvent(DPIEvent{
		Kind:  "test_err",
		Error: "dial tcp 198.51.100.11:443->203.0.113.99:5555: i/o timeout",
	})
	col1.Close()

	traces := readJSONLFiles(t, dir1, "traces_")
	events := readJSONLFiles(t, dir1, "dpi_events_")
	combined := strings.Join(traces, "\n") + "\n" + strings.Join(events, "\n")
	for _, leak := range []string{"198.51.100.11", "203.0.113.99"} {
		if strings.Contains(combined, leak) {
			t.Fatalf("R2-NC-29 FAILURE: telemetry leaked raw IP %q in %s", leak, combined)
		}
	}

	// 2. R2-NC-33: ClientHello ALPN & key_share caps and printable-ASCII sanitization.
	var alpnList []byte
	for i := 0; i < 20; i++ {
		entry := strings.Repeat("x", 48) + "\r\n\x00"
		alpnList = append(alpnList, byte(len(entry)))
		alpnList = append(alpnList, entry...)
	}
	alpnData := make([]byte, 2+len(alpnList))
	binary.BigEndian.PutUint16(alpnData[0:2], uint16(len(alpnList)))
	copy(alpnData[2:], alpnList)
	alpnExt := make([]byte, 4+len(alpnData))
	binary.BigEndian.PutUint16(alpnExt[0:2], 0x0010)
	binary.BigEndian.PutUint16(alpnExt[2:4], uint16(len(alpnData)))
	copy(alpnExt[4:], alpnData)

	var ksList []byte
	for i := 0; i < 20; i++ {
		ksList = binary.BigEndian.AppendUint16(ksList, uint16(0x001d+i))
		ksList = binary.BigEndian.AppendUint16(ksList, 4)
		ksList = append(ksList, 1, 2, 3, 4)
	}
	ksData := make([]byte, 2+len(ksList))
	binary.BigEndian.PutUint16(ksData[0:2], uint16(len(ksList)))
	copy(ksData[2:], ksList)
	ksExt := make([]byte, 4+len(ksData))
	binary.BigEndian.PutUint16(ksExt[0:2], 0x0033)
	binary.BigEndian.PutUint16(ksExt[2:4], uint16(len(ksData)))
	copy(ksExt[4:], ksData)

	allExts := append(alpnExt, ksExt...)
	body := make([]byte, 0, 64+len(allExts))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(allExts)))
	body = append(body, allExts...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	sum := tryParseClientHelloSummary(hs, []int{len(hs)}, nil, true)
	if sum == nil {
		t.Fatal("expected parsed ClientHelloSummary")
	}
	if len(sum.ALPN) > maxALPNEntries {
		t.Fatalf("R2-NC-33 FAILURE: ALPN count=%d exceeds cap %d", len(sum.ALPN), maxALPNEntries)
	}
	for _, a := range sum.ALPN {
		if len(a) > maxALPNLen || strings.ContainsAny(a, "\r\n\x00 ") {
			t.Fatalf("R2-NC-33 FAILURE: unsanitized/oversized ALPN entry %q (len=%d)", a, len(a))
		}
	}
	if len(sum.KeyShareGroups) > maxKeyShareGroups {
		t.Fatalf("R2-NC-33 FAILURE: KeyShareGroups count=%d exceeds cap %d", len(sum.KeyShareGroups), maxKeyShareGroups)
	}

	// 3. CO-10: Probe FlowRecord flood rate-limited while authentic VPN flows are preserved,
	//    and TapConn.Suppress() prevents suppressed fallback flows from being emitted.
	dir2 := t.TempDir()
	col2, err := NewCollector(Config{Dir: dir2, HostRole: "vps"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		col2.RecordFlow(FlowRecord{
			Meta: FlowMeta{Label: "vps_probe_fallback", Carrier: "fallback"},
		})
	}
	for i := 0; i < 5; i++ {
		col2.RecordFlow(FlowRecord{
			Meta: FlowMeta{Label: "helix_vps_direct", Carrier: "direct"},
		})
	}
	sc1, sc2 := net.Pipe()
	defer sc2.Close()
	supTap := col2.WrapConn(sc1, TapOptions{
		Meta:       FlowMeta{Label: "suppressed_probe_sentinel", Carrier: "fallback"},
		ServerSide: true,
	})
	supTap.Suppress()
	_ = supTap.Close()
	col2.Close()

	lines2 := readJSONLFiles(t, dir2, "traces_")
	probeCount, vpnCount := 0, 0
	for _, ln := range lines2 {
		if strings.Contains(ln, "suppressed_probe_sentinel") {
			t.Fatalf("CO-10 FAILURE: TapConn.Suppress() still emitted flow record: %s", ln)
		}
		if strings.Contains(ln, "vps_probe_fallback") {
			probeCount++
		}
		if strings.Contains(ln, "helix_vps_direct") {
			vpnCount++
		}
	}
	if probeCount > 12 {
		t.Fatalf("CO-10 FAILURE: expected fallback probe flows rate-limited (<=12), got %d", probeCount)
	}
	if vpnCount != 5 {
		t.Fatalf("CO-10 FAILURE: authentic VPN flows must not be rate-limited: got %d want 5", vpnCount)
	}
}
