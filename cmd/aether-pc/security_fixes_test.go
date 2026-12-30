package main

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
)

func TestLoadLocalConfigJSONPreservesLoopbackAndRejectsRemote(t *testing.T) {
	// 1. Valid local config with custom loopback ports survives loadLocalConfigJSON (CL-03).
	raw := []byte(`{
		"name": "LocalTest",
		"host": "203.0.113.10",
		"tcp_port": 443,
		"psk": "0123456789abcdef0123456789abcdef",
		"socks_addr": "127.0.0.1:20808",
		"http_addr": "[::1]:20809",
		"direct_domains": ["gosuslugi.ru", "0.0.0.0/0", "*", "194.54.14.0/24"],
		"strict_mode": true,
		"split_tunnel": true
	}`)
	cfg, _, err := loadLocalConfigJSON(raw)
	if err != nil {
		t.Fatalf("loadLocalConfigJSON valid loopback failed: %v", err)
	}
	if cfg.SocksAddr != "127.0.0.1:20808" || cfg.HTTPAddr != "[::1]:20809" {
		t.Fatalf("expected custom loopback proxy addrs preserved, got socks=%q http=%q", cfg.SocksAddr, cfg.HTTPAddr)
	}
	// CL-02: StrictMode forces SplitTunnel=false.
	if cfg.SplitTunnel {
		t.Fatal("expected StrictMode=true to force SplitTunnel=false")
	}
	// XV-CO-01: Catch-all direct_domains stripped, valid entries kept.
	if len(cfg.DirectDomains) != 2 || cfg.DirectDomains[0] != "gosuslugi.ru" || cfg.DirectDomains[1] != "194.54.14.0/24" {
		t.Fatalf("unexpected sanitized DirectDomains: %v", cfg.DirectDomains)
	}

	// 2. Non-loopback SocksAddr / HTTPAddr MUST be rejected (CL-03).
	for _, bad := range []string{
		`{"host":"203.0.113.10","psk":"0123456789abcdef0123456789abcdef","socks_addr":"0.0.0.0:10808"}`,
		`{"host":"203.0.113.10","psk":"0123456789abcdef0123456789abcdef","http_addr":"198.51.100.5:8080"}`,
		`{"host":"203.0.113.10","psk":"0123456789abcdef0123456789abcdef","xhttp_insecure_test":true}`,
		`{"host":"203.0.113.10","psk":"0123456789abcdef0123456789abcdef","carrier":"mail","mail_provider":"yandex","mail_plain_test":true}`,
	} {
		if _, _, err := loadLocalConfigJSON([]byte(bad)); err == nil {
			t.Fatalf("expected loadLocalConfigJSON to reject %s", bad)
		}
	}
}

func TestImportURIPreservesStrictModeAndSanitizesDirectDomains(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "aether-config.json")
	app := newAppState(cfgPath, core.NewClientEngine())
	t.Cleanup(func() { app.Shutdown() })
	app.mu.Lock()
	app.cfg.StrictMode = true
	app.cfg.SplitTunnel = false
	app.cfg.SocksAddr = "127.0.0.1:21808"
	app.cfg.HTTPAddr = "127.0.0.1:21809"
	app.mu.Unlock()

	// 1. CO-01 + XV-CO-01: URI containing hostile broad/catch-all direct_domains MUST be rejected fail-closed!
	hostileCfg := core.DefaultConfig("203.0.113.42", "fedcba9876543210fedcba9876543210")
	hostileCfg.StrictMode = false
	hostileCfg.SplitTunnel = true
	hostileCfg.DirectDomains = []string{"0.0.0.0/0", "::/0", "*", ".", "sberbank.ru", "194.54.14.0/24"}
	if _, err := app.ImportURI(hostileCfg.ToURI()); err == nil {
		t.Fatal("CO-01/XV-CO-01 regression: ImportURI accepted hostile catch-all direct_domains URI")
	}
	if cur := app.Config(); !cur.StrictMode || cur.SplitTunnel || cur.SocksAddr != "127.0.0.1:21808" || cur.HTTPAddr != "127.0.0.1:21809" {
		t.Fatalf("failed ImportURI mutated existing config: %+v", cur)
	}

	// 2. Imported URI has strict_mode omitted (false), split_tunnel=true, safe direct_domains, and hostile proxy addrs.
	srcCfg := core.DefaultConfig("203.0.113.42", "fedcba9876543210fedcba9876543210")
	srcCfg.StrictMode = false
	srcCfg.SplitTunnel = true
	srcCfg.DirectDomains = []string{"sberbank.ru", "194.54.14.0/24"}
	srcCfg.SocksAddr = "0.0.0.0:9999"
	srcCfg.HTTPAddr = "evil.example:8888"

	imported, err := app.ImportURI(srcCfg.ToURI())
	if err != nil {
		t.Fatalf("ImportURI failed: %v", err)
	}
	if !imported.StrictMode {
		t.Fatal("XV-CO-01 regression: ImportURI silently disabled StrictMode!")
	}
	if imported.SplitTunnel {
		t.Fatal("CL-02 regression: SplitTunnel must stay disabled while StrictMode is true")
	}
	if imported.SocksAddr != "127.0.0.1:21808" || imported.HTTPAddr != "127.0.0.1:21809" {
		t.Fatalf("CL-03 regression: expected local loopback proxy addrs preserved, got socks=%q http=%q", imported.SocksAddr, imported.HTTPAddr)
	}
	if len(imported.DirectDomains) != 2 {
		t.Fatalf("expected 2 safe DirectDomains preserved, got %v", imported.DirectDomains)
	}
	for _, d := range imported.DirectDomains {
		if !isSafeDirectDomainEntry(d) {
			t.Fatalf("unsafe direct_domain %q survived ImportURI", d)
		}
	}
}

func TestRedactConfigAndURLCredentials(t *testing.T) {
	orig := core.Config{
		ServerHost: "203.0.113.10",
		PSK:        "top-secret-psk-1234567890",
		ExitPSK:    "top-secret-exit-psk-1234567890",
		MailPass:   "imap-app-password-secret",
		Endpoints: []core.EndpointConfig{
			{
				ServerHost: "203.0.113.11",
				PSK:        "ep-psk-secret",
				ExitPSK:    "ep-exit-psk-secret",
			},
		},
	}
	red := redactConfig(orig)
	if red.PSK != "" || red.ExitPSK != "" || red.MailPass != "" {
		t.Fatalf("redactConfig left top-level secret: %+v", red)
	}
	if len(red.Endpoints) != 1 || red.Endpoints[0].PSK != "" || red.Endpoints[0].ExitPSK != "" {
		t.Fatalf("redactConfig left endpoint secret: %+v", red.Endpoints)
	}
	// Verify deep copy did not mutate caller's Endpoints slice.
	if orig.Endpoints[0].PSK != "ep-psk-secret" || orig.Endpoints[0].ExitPSK != "ep-exit-psk-secret" {
		t.Fatal("redactConfig mutated caller's Endpoints slice")
	}
	gotURL := redactURLCredentials("socks5://alice:supersecret@127.0.0.1:1080")
	if strings.Contains(gotURL, "alice") || strings.Contains(gotURL, "supersecret") {
		t.Fatalf("redactURLCredentials leaked credentials: %q", gotURL)
	}
	if redactURLCredentials("http://127.0.0.1:8080") != "http://127.0.0.1:8080" {
		t.Fatalf("redactURLCredentials altered credential-free URL")
	}
}

func TestExportDiagBundleSanitizesTargetAndPeer(t *testing.T) {
	dir := t.TempDir()
	app := newAppState(filepath.Join(dir, "aether-config.json"), core.NewClientEngine())
	t.Cleanup(func() { app.Shutdown() })
	app.engine.Diag.Record(diag.Event{
		Kind:    "stream_dial",
		Carrier: "helix",
		Target:  "secret-bank.example.org:443",
		Peer:    "198.51.100.99:54321",
		Error:   "failed for psk=deadbeef0123456789abcdef01234567",
		Detail: map[string]any{
			"target":    "secret-bank.example.org:443",
			"client_ip": "198.51.100.99",
			"note":      "safe-note",
		},
	})

	outPath, _, err := app.ExportDiagBundle()
	if err != nil {
		t.Fatalf("ExportDiagBundle failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile diag bundle: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "secret-bank.example.org") {
		t.Fatalf("CL-11 regression: browsed ev.Target domain leaked into diag bundle: %s", text)
	}
	if strings.Contains(text, "198.51.100.99") {
		t.Fatalf("CL-11 regression: ev.Peer IP leaked into diag bundle: %s", text)
	}
	var parsed diag.Bundle
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("sanitized diag bundle is not valid JSON: %v", err)
	}
	if len(parsed.Client.RecentEvents) == 0 {
		t.Fatalf("expected sanitized recent_events in diag bundle")
	}
	if gotTarget := parsed.Client.RecentEvents[0].Target; gotTarget != "<redacted>:443" {
		t.Fatalf("expected Target=<redacted>:443, got %q", gotTarget)
	}
	if gotPeer := parsed.Client.RecentEvents[0].Peer; gotPeer != "<redacted>" {
		t.Fatalf("expected Peer=<redacted>, got %q", gotPeer)
	}
}

func TestToggleSysProxyRequiresRunningEngineAndLoopback(t *testing.T) {
	app := newAppState(filepath.Join(t.TempDir(), "aether-config.json"), core.NewClientEngine())
	t.Cleanup(func() { app.Shutdown() })
	app.setSysProxyFn = func(enable bool, addr, _ string) error {
		t.Fatalf("setSysProxyFn must not be called when precondition fails (enable=%v addr=%q)", enable, addr)
		return nil
	}
	// 1. Engine not running -> ToggleSysProxy(true) MUST fail (CL-03).
	if err := app.ToggleSysProxy(true); err == nil {
		t.Fatal("expected ToggleSysProxy(true) to fail when engine is stopped")
	}
	// 2. Non-loopback HTTPAddr -> rejected by isLoopbackHostPort.
	if isLoopbackHostPort("0.0.0.0:10809") || isLoopbackHostPort("203.0.113.10:8080") || isLoopbackHostPort("attacker.com:3128") {
		t.Fatal("isLoopbackHostPort accepted non-loopback address")
	}
	if !isLoopbackHostPort("127.0.0.1:10809") || !isLoopbackHostPort("[::1]:10809") || !isLoopbackHostPort("localhost:10809") {
		t.Fatal("isLoopbackHostPort rejected valid loopback address")
	}
}

func TestTUISecretModalAndLoopbackValidation(t *testing.T) {
	app := newAppState(filepath.Join(t.TempDir(), "aether-config.json"), core.NewClientEngine())
	t.Cleanup(func() { app.Shutdown() })
	app.mu.Lock()
	app.cfg.PSK = "super-secret-psk-must-never-show"
	app.cfg.MailPass = "super-secret-mail-pass"
	app.mu.Unlock()

	m := newTUIModel(app, "", false)
	m.tab = tabSettings
	pskIdx := -1
	for i, it := range settingsCatalog {
		if it.key == "psk" {
			pskIdx = i
			break
		}
	}
	if pskIdx < 0 {
		t.Fatal("psk setting not found in settingsCatalog")
	}
	m.settingIdx = pskIdx
	// CL-07: Pressing Enter on a fieldSecret setting MUST open an empty masked modal!
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(tuiModel)
	if m.modal != modalEditField || len(m.inputRunes) != 0 || !m.modalSecret {
		t.Fatalf("expected empty masked secret modal, got modal=%v len=%d secret=%v", m.modal, len(m.inputRunes), m.modalSecret)
	}
	m.inputRunes = []rune("new-secret-key")
	m.inputCursor = len(m.inputRunes)
	rendered := m.renderModal(80, 24)
	if strings.Contains(rendered, "new-secret-key") || strings.Contains(rendered, "super-secret-psk") {
		t.Fatalf("CL-07 regression: renderModal displayed secret in cleartext: %s", rendered)
	}
	if !strings.Contains(rendered, strings.Repeat("*", len("new-secret-key"))) {
		t.Fatalf("expected masked asterisks in secret modal render")
	}

	// CL-03: applyTextField MUST reject non-loopback socks_addr/http_addr and catch-all direct_domains.
	if err := m.applyTextField("socks_addr", "0.0.0.0:10808"); err == nil {
		t.Fatal("expected applyTextField to reject non-loopback socks_addr")
	}
	if err := m.applyTextField("http_addr", "evil.example:8080"); err == nil {
		t.Fatal("expected applyTextField to reject non-loopback http_addr")
	}
	if err := m.applyTextField("direct_domains", "0.0.0.0/0, gosuslugi.ru"); err == nil {
		t.Fatal("expected applyTextField to reject broad direct_domains entry 0.0.0.0/0")
	}
	if err := m.applyTextField("socks_addr", "127.0.0.1:22808"); err != nil {
		t.Fatalf("expected valid loopback socks_addr to succeed: %v", err)
	}
}

func TestReadURIFromFileOrStdin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "uri.txt")
	want := "aether://secret@203.0.113.10:443?sni=github.com"
	if err := os.WriteFile(p, []byte("  "+want+"\r\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := readURIFromFileOrStdin(p, nil)
	if err != nil || got != want {
		t.Fatalf("readURIFromFileOrStdin(file) = (%q, %v), want (%q, nil)", got, err, want)
	}
	gotStdin, err := readURIFromFileOrStdin("-", strings.NewReader("\n  "+want+"  \n"))
	if err != nil || gotStdin != want {
		t.Fatalf("readURIFromFileOrStdin(stdin) = (%q, %v), want (%q, nil)", gotStdin, err, want)
	}
	emptyPath := filepath.Join(t.TempDir(), "empty.txt")
	_ = os.WriteFile(emptyPath, []byte("   \n"), 0o600)
	if _, err := readURIFromFileOrStdin(emptyPath, nil); err == nil {
		t.Fatal("expected error for empty uri-file")
	}
}

func TestCL04DomesticCIDRAndBlockedUDPPorts(t *testing.T) {
	tbl := newDirectIPTable()
	sr := core.NewSplitRouter(core.Config{SplitTunnel: true})
	ruIP := netip.MustParseAddr("77.88.55.80")
	foreignIP := netip.MustParseAddr("142.250.74.46")
	bogonIP := netip.MustParseAddr("192.168.1.1")
	cgnatIP := netip.MustParseAddr("100.64.0.1")
	tbl.MarkDirect([]netip.Addr{ruIP, foreignIP, bogonIP, cgnatIP}, 60*time.Second, sr)

	if !tbl.Contains(ruIP) {
		t.Fatal("expected verified domestic RU IP in directIPTable")
	}
	if tbl.Contains(foreignIP) {
		t.Fatal("CL-04 regression: non-domestic foreign IP entered directIPTable")
	}
	if tbl.Contains(bogonIP) || tbl.Contains(cgnatIP) {
		t.Fatal("CL-04 regression: private/CGNAT bogon IP entered directIPTable")
	}

	// STUN/TURN & QUIC ports MUST NOT bypass via directIPTable!
	for _, blockedPort := range []uint16{443, 3478, 3479, 5349, 19302, 19309} {
		if decideUDPRoutePort(sr, tbl, ruIP, blockedPort) != core.RouteProxy {
			t.Fatalf("CL-04 regression: UDP port %d bypassed tunnel for %s", blockedPort, ruIP)
		}
	}
	if decideUDPRoutePort(sr, tbl, ruIP, 5000) != core.RouteDirect {
		t.Fatal("expected non-blocked UDP port 5000 to route direct for verified RU IP")
	}
}

func buildTestHTTPSRecordWithIPv6Hint(qname string) []byte {
	// Build a minimal DNS response with 1 Question (HTTPS=65) and 1 Answer (HTTPS=65)
	// containing SvcParamKey 1 (alpn="h2"), SvcParamKey 4 (ipv4hint=93.184.216.34),
	// and SvcParamKey 6 (ipv6hint=2606:2800:220:1::1).
	var msg []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x4242)
	hdr[2] = 0x81
	hdr[3] = 0x80
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	msg = append(msg, hdr...)
	for _, lbl := range strings.Split(qname, ".") {
		msg = append(msg, byte(len(lbl)))
		msg = append(msg, []byte(lbl)...)
	}
	msg = append(msg, 0x00)
	msg = append(msg, 0x00, 65, 0x00, 0x01) // QTYPE=65 (HTTPS), QCLASS=IN

	// RDATA: SvcPriority=1, TargetName=. (0x00), SvcParams:
	var rdata []byte
	rdata = append(rdata, 0x00, 0x01, 0x00)
	// Key 1 (alpn): len 3, "\x02h2"
	rdata = append(rdata, 0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2')
	// Key 4 (ipv4hint): len 4, 93.184.216.34
	rdata = append(rdata, 0x00, 0x04, 0x00, 0x04, 93, 184, 216, 34)
	// Key 6 (ipv6hint): len 16
	v6 := netip.MustParseAddr("2606:2800:220:1::1").As16()
	rdata = append(rdata, 0x00, 0x06, 0x00, 0x10)
	rdata = append(rdata, v6[:]...)

	// Answer RR: pointer 0xC00C, TYPE=65, CLASS=1, TTL=120, RDLENGTH
	rr := make([]byte, 12)
	rr[0], rr[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(rr[2:4], 65)
	binary.BigEndian.PutUint16(rr[4:6], 1)
	binary.BigEndian.PutUint32(rr[6:10], 120)
	binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
	msg = append(msg, rr...)
	msg = append(msg, rdata...)
	return msg
}

func TestCL13StripSVCBAndHTTPSIPv6Hint(t *testing.T) {
	raw := buildTestHTTPSRecordWithIPv6Hint("example.com")
	v6Bytes := netip.MustParseAddr("2606:2800:220:1::1").As16()
	if !strings.Contains(string(raw), string(v6Bytes[:])) {
		t.Fatal("test fixture missing ipv6hint bytes")
	}
	stripped, changed := stripDNSAAAARecords(raw)
	if !changed {
		t.Fatal("expected stripDNSAAAARecords to report modification for HTTPS ipv6hint")
	}
	if strings.Contains(string(stripped), string(v6Bytes[:])) {
		t.Fatal("CL-13 regression: ipv6hint bytes still present after stripDNSAAAARecords")
	}
	// alpn ("h2") and ipv4hint (93.184.216.34) MUST remain intact.
	if !strings.Contains(string(stripped), "h2") || !strings.Contains(string(stripped), string([]byte{93, 184, 216, 34})) {
		t.Fatal("stripDNSAAAARecords unexpectedly stripped alpn or ipv4hint from HTTPS record")
	}
}

func TestResolveDefaultConfigPath(t *testing.T) {
	if got := resolveDefaultConfigPath("/custom/cfg.json", "/bin/aether-pc.exe", "C:\\LocalAppData"); got != "/custom/cfg.json" {
		t.Fatalf("explicit -config flag should win, got %q", got)
	}
	// Legacy portable config next to exe is preserved for backward compatibility.
	dir := t.TempDir()
	exe := filepath.Join(dir, "aether-pc.exe")
	legacy := filepath.Join(dir, "aether-config.json")
	_ = os.WriteFile(legacy, []byte(`{}`), 0o600)
	if got := resolveDefaultConfigPath("", exe, "C:\\LocalAppData"); got != legacy {
		t.Fatalf("existing legacy config should be preserved, got %q want %q", got, legacy)
	}
	// Without legacy config, defaults to %LOCALAPPDATA%\Aether\aether-config.json on Windows.
	emptyDir := t.TempDir()
	got := resolveDefaultConfigPath("", filepath.Join(emptyDir, "aether-pc.exe"), filepath.Join(emptyDir, "LocalAppData"))
	if runtime.GOOS == "windows" {
		want := filepath.Join(emptyDir, "LocalAppData", "Aether", "aether-config.json")
		if got != want {
			t.Fatalf("expected Windows LocalAppData default %q, got %q", want, got)
		}
	}
}

func TestCycle2DirectDomainSanitizerAlignment(t *testing.T) {
	// R2-CO-12: isSafeDirectDomainEntry MUST match core.ValidateDirectDomainRule identically!
	bad := []string{
		"",
		".",
		"*",
		"*.",
		"..",
		"com",
		"ru",
		"domain:.",
		"domain:*",
		"domain:0.0.0.0/0",
		"full:com",
		"0.0.0.0",
		"::",
		"::ffff:0.0.0.0",
		"::ffff:0.0.0.0/96",
		"::ffff:192.0.0.0/104",
		"0.0.0.0/0",
		"10.0.0.0/8",
		"2001::/16",
	}
	for _, entry := range bad {
		if isSafeDirectDomainEntry(entry) {
			t.Errorf("R2-CO-12 regression: isSafeDirectDomainEntry(%q) = true, want false", entry)
		}
	}
	good := []string{
		"gosuslugi.ru",
		"domain:sberbank.ru",
		"full:online.sberbank.ru",
		"194.54.14.0/24",
		"194.54.14.131",
		"::ffff:192.168.0.0/112",
		"2001:db8::/32",
	}
	for _, entry := range good {
		if !isSafeDirectDomainEntry(entry) {
			t.Errorf("R2-CO-12 regression: isSafeDirectDomainEntry(%q) = false, want true", entry)
		}
	}
}
