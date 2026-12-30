package telemetry

import (
	"context"
	"encoding/binary"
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
