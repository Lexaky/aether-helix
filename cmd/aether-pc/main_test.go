package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/version"
)

func newTestPCApp(t *testing.T) *AppState {
	t.Helper()
	eng := core.NewClientEngine()
	cfgPath := filepath.Join(t.TempDir(), "aether-config.json")
	cfg := core.DefaultConfig("198.51.100.10", "super-secret-psk-value-do-not-leak")
	cfg.ServerStaticPub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cfg.ServerCertPin = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	cfg.StealthProfile = core.StealthBalanced
	cfg.SplitTunnel = true
	cfg.UDPRelay = true
	app := newAppState(cfgPath, eng)
	app.cfg = cfg
	t.Cleanup(func() {
		app.Shutdown()
	})
	return app
}

func TestAppStateImportExportAndPersistence(t *testing.T) {
	app := newTestPCApp(t)

	uri, err := app.ExportURI()
	if err != nil {
		t.Fatalf("ExportURI: %v", err)
	}
	if !strings.HasPrefix(uri, "aether://") || !strings.Contains(uri, "split=1") || !strings.Contains(uri, "udp=1") {
		t.Fatalf("unexpected exported URI: %s", uri)
	}

	// Import URI without split param preserves local SplitTunnel=true preference.
	fresh := core.DefaultConfig("1.2.3.4", "imported-psk-1234567890")
	fresh.SNI = "github.com"
	fresh.SplitTunnel = false
	fresh.DesyncMode = core.DesyncPresetTLSRecSoft
	imported, err := app.ImportURI(fresh.ToURI())
	if err != nil {
		t.Fatalf("ImportURI: %v", err)
	}
	if imported.ServerHost != "1.2.3.4" || imported.SNI != "github.com" {
		t.Fatalf("imported host/sni mismatch: %+v", imported)
	}
	if !imported.SplitTunnel {
		t.Fatalf("expected existing local SplitTunnel=true to be preserved when URI omits split")
	}
	if imported.DesyncMode != core.DesyncPresetTLSRecSoft {
		t.Fatalf("expected desync_mode=%q, got %q", core.DesyncPresetTLSRecSoft, imported.DesyncMode)
	}

	// Verify saved file exists and reloads cleanly.
	if _, err := os.Stat(app.cfgPath); err != nil {
		t.Fatalf("config file not persisted: %v", err)
	}
	app2 := &AppState{cfgPath: app.cfgPath, engine: app.engine}
	app2.loadConfig()
	got := app2.Config()
	if got.ServerHost != "1.2.3.4" || got.PSK != "imported-psk-1234567890" {
		t.Fatalf("reloaded config mismatch: %+v", got)
	}

	// Redact helper strips PSK cleanly.
	if red := redactConfig(got); red.PSK != "" {
		t.Fatalf("redactConfig leaked PSK")
	}
}

func TestMergeSubmittedConfigPreservesFields(t *testing.T) {
	prev := core.DefaultConfig("203.0.113.10", "kept-psk")
	prev.AltSNIs = []string{"github.com", "www.yahoo.com"}
	prev.DirectDomains = []string{"bank.local"}
	prev.ProxyDomains = []string{"override.ru"}
	prev.SocksAddr = "127.0.0.1:20808"
	prev.HTTPAddr = "127.0.0.1:20809"

	incoming := core.Config{
		ServerHost:     "203.0.113.10",
		StealthProfile: "daita-max",
		DesyncMode:     "tlsrec_soft",
		SplitTunnel:    true,
		UDPRelay:       false,
	}
	merged := mergeSubmittedConfig(prev, incoming)
	if merged.PSK != "kept-psk" {
		t.Fatalf("expected PSK preserved")
	}
	if len(merged.AltSNIs) != 2 || len(merged.DirectDomains) != 1 || len(merged.ProxyDomains) != 1 {
		t.Fatalf("expected slice fields preserved: %+v", merged)
	}
	if merged.SocksAddr != "127.0.0.1:20808" || merged.HTTPAddr != "127.0.0.1:20809" {
		t.Fatalf("expected proxy addrs preserved: %s / %s", merged.SocksAddr, merged.HTTPAddr)
	}
	if merged.DesyncMode != core.DesyncPresetTLSRecSoft || merged.StealthProfile != core.StealthDAITAMax {
		t.Fatalf("expected normalized desync/stealth: %+v", merged)
	}
}

func TestTUIModelNavigationRenderingAndSettings(t *testing.T) {
	app := newTestPCApp(t)
	m := newTUIModel(app, "Готово к работе", false)

	// Resize to wide and narrow layouts and render every tab without panics or leaking PSK.
	for _, sz := range []tea.WindowSizeMsg{{Width: 120, Height: 38}, {Width: 74, Height: 22}} {
		next, _ := m.Update(sz)
		m = next.(tuiModel)
		for _, tabKey := range []string{"1", "2", "3"} {
			next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tabKey)})
			m = next.(tuiModel)
			view := m.View()
			if !strings.Contains(view, "AETHER-HELIX v"+version.Version) {
				t.Fatalf("tab %s missing title header", tabKey)
			}
			if strings.Contains(view, "super-secret-psk-value-do-not-leak") {
				t.Fatalf("tab %s leaked plaintext PSK in View()!", tabKey)
			}
		}
	}

	// Switch to Overview (1) and test Russian keyboard layout hotkey 'ы' (= 's', Split Tunneling toggle).
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("1")})
	m = next.(tuiModel)
	if !app.Config().SplitTunnel {
		t.Fatalf("expected initial SplitTunnel=true")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ы")})
	m = next.(tuiModel)
	if app.Config().SplitTunnel {
		t.Fatalf("expected Russian hotkey 'ы' to toggle SplitTunnel -> false")
	}

	// Test Russian hotkey 'г' (= 'u', UDP-over-Helix toggle).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("г")})
	m = next.(tuiModel)
	if app.Config().UDPRelay {
		t.Fatalf("expected Russian hotkey 'г' to toggle UDPRelay -> false")
	}

	// Switch to Settings (2), move to StrictMode (index 4) and toggle it, then Desync (index 5) -> tlsrec_soft.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("2")})
	m = next.(tuiModel)
	for i := 0; i < 4; i++ {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = next.(tuiModel)
	}
	if settingsCatalog[m.settingIdx].key != "strict_mode" {
		t.Fatalf("expected cursor on strict_mode, got %s", settingsCatalog[m.settingIdx].key)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if !app.Config().StrictMode {
		t.Fatalf("expected strict_mode toggled to true")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if app.Config().StrictMode {
		t.Fatalf("expected strict_mode toggled back to false")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(tuiModel)
	if settingsCatalog[m.settingIdx].key != "desync" {
		t.Fatalf("expected cursor on desync, got %s", settingsCatalog[m.settingIdx].key)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRight})
	m = next.(tuiModel)
	if app.Config().DesyncMode != core.DesyncPresetTLSRecSoft {
		t.Fatalf("expected desync cycled to tlsrec_soft, got %q", app.Config().DesyncMode)
	}

	// Open inline text modal on SNI (index 6), edit value, press Enter -> persisted!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if m.modal != modalEditField || m.modalFieldKey != "sni" {
		t.Fatalf("expected modalEditField for sni, got modal=%v key=%q", m.modal, m.modalFieldKey)
	}
	if !strings.Contains(m.View(), "Изменить:") {
		t.Fatalf("modal view missing title")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("github.com")})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if m.modal != modalNone || app.Config().SNI != "github.com" {
		t.Fatalf("expected SNI updated to github.com, got modal=%v sni=%q", m.modal, app.Config().SNI)
	}

	// Open Import URI modal via 'i', type valid URI, press Enter.
	targetCfg := core.DefaultConfig("9.9.9.9", "new-psk-999999999999")
	targetCfg.SNI = "www.yahoo.com"
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("i")})
	m = next.(tuiModel)
	if m.modal != modalImportURI {
		t.Fatalf("expected modalImportURI")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(targetCfg.ToURI())})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if m.modal != modalNone || app.Config().ServerHost != "9.9.9.9" || app.Config().SNI != "www.yahoo.com" {
		t.Fatalf("import URI modal failed: modal=%v cfg=%+v notice=%q", m.modal, app.Config(), m.notice)
	}

	// Quit via Russian 'й' (= 'q') emits tea.Quit and cancels app background context.
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("й")})
	if cmd == nil {
		t.Fatalf("expected quit cmd on 'й'")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg, got %T", cmd())
	}
	select {
	case <-app.Context().Done():
	default:
		t.Fatalf("expected quitting TUI to cancel app background context")
	}
}

func TestDefaultConfigEmptyHostAndAtomicSaveErrorReporting(t *testing.T) {
	eng := core.NewClientEngine()
	t.Cleanup(func() { eng.Stop() })

	missingPath := filepath.Join(t.TempDir(), "does-not-exist.json")
	app := newAppState(missingPath, eng)
	app.loadConfig()
	if got := app.Config().ServerHost; got != "" {
		t.Fatalf("expected empty default ServerHost when config file is absent, got %q", got)
	}

	// Atomic config save leaves no leftover temporary files.
	cfg := app.Config()
	cfg.ServerHost = "203.0.113.55"
	if err := app.saveConfig(cfg); err != nil {
		t.Fatalf("saveConfig atomic: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(missingPath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".aether-tmp-") {
			t.Fatalf("unexpected leftover temp file %q after atomic save", e.Name())
		}
	}

	// Unwritable path (parent is a regular file) must fail saveConfig AND report error visibly in TUI.
	blockerFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	appBad := newAppState(filepath.Join(blockerFile, "aether-config.json"), eng)
	appBad.cfg = core.DefaultConfig("198.51.100.1", "test-psk-0123456789abcdef")
	m := newTUIModel(appBad, "", false)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	m = next.(tuiModel)
	if !m.noticeErr || !strings.Contains(m.notice, "Ошибка сохранения конфига") {
		t.Fatalf("expected visible TUI error notice on config save failure, got err=%v notice=%q", m.noticeErr, m.notice)
	}

	// Busy guard prevents Split/UDP toggle mutation while another async op is running.
	mBusy := newTUIModel(app, "", false)
	mBusy.busyLabel = "Подключение..."
	beforeSplit := app.Config().SplitTunnel
	beforeUDP := app.Config().UDPRelay
	next, _ = mBusy.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	mBusy = next.(tuiModel)
	next, _ = mBusy.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("u")})
	_ = next.(tuiModel)
	if app.Config().SplitTunnel != beforeSplit || app.Config().UDPRelay != beforeUDP {
		t.Fatalf("expected busyLabel to block Split/UDP toggles from mutating config")
	}
}

func TestAppStateLifecycleMuShutdownRace(t *testing.T) {
	// Exercise concurrent ToggleSysProxy(true) vs Shutdown() with mock proxy store (zero host registry touch!).
	for iter := 0; iter < 30; iter++ {
		eng := core.NewClientEngine()
		app := newAppState(filepath.Join(t.TempDir(), "aether-config.json"), eng)
		app.cfg = core.DefaultConfig("198.51.100.10", "psk-value-1234567890")

		var proxyMu sync.Mutex
		proxyEnabled := false
		app.setSysProxyFn = func(enable bool, _ string, _ string) error {
			time.Sleep(time.Millisecond)
			proxyMu.Lock()
			proxyEnabled = enable
			proxyMu.Unlock()
			return nil
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = app.ToggleSysProxy(true)
		}()
		go func() {
			defer wg.Done()
			app.Shutdown()
		}()
		wg.Wait()

		proxyMu.Lock()
		leaked := proxyEnabled
		proxyMu.Unlock()
		if leaked {
			t.Fatalf("iter %d: System Proxy remained enabled after Shutdown() raced with ToggleSysProxy(true)!", iter)
		}
		if app.SysProxyEnabled() {
			t.Fatalf("iter %d: AppState.sysProxyOn remained true after Shutdown()", iter)
		}
		if err := app.ToggleSysProxy(true); !errors.Is(err, errAppShuttingDown) {
			t.Fatalf("iter %d: expected errAppShuttingDown after Shutdown, got %v", iter, err)
		}
		if err := app.Connect(); !errors.Is(err, errAppShuttingDown) {
			t.Fatalf("iter %d: expected Connect to fail with errAppShuttingDown, got %v", iter, err)
		}
		if err := app.ToggleTUN(true); !errors.Is(err, errAppShuttingDown) {
			t.Fatalf("iter %d: expected ToggleTUN(true) to fail with errAppShuttingDown, got %v", iter, err)
		}
		select {
		case <-app.Context().Done():
		default:
			t.Fatalf("iter %d: expected appCtx cancelled after Shutdown()", iter)
		}
	}
}

func TestTUICtrlVPasteCap4096Runes(t *testing.T) {
	origRead := readClipboardFn
	t.Cleanup(func() { readClipboardFn = origRead })

	// Construct a >10,000-rune payload with embedded CRLF and Cyrillic characters.
	huge := strings.Repeat("АБВ12345\r\n", 1500) // 12,000 non-CRLF runes
	readClipboardFn = func() (string, error) {
		return huge, nil
	}

	app := newTestPCApp(t)
	m := newTUIModel(app, "", false)

	// Open Import URI modal via 'i' and press Ctrl+V.
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("i")})
	m = next.(tuiModel)
	if m.modal != modalImportURI {
		t.Fatalf("expected modalImportURI")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlV})
	m = next.(tuiModel)

	if len(m.inputRunes) != maxModalPasteRunes {
		t.Fatalf("expected Ctrl+V paste capped at %d runes, got %d", maxModalPasteRunes, len(m.inputRunes))
	}
	for _, r := range m.inputRunes {
		if r == '\r' || r == '\n' {
			t.Fatalf("pasted modal runes must strip CR/LF")
		}
	}
	if !strings.Contains(m.notice, fmt.Sprintf("%d", maxModalPasteRunes)) {
		t.Fatalf("expected truncation notice mentioning %d, got %q", maxModalPasteRunes, m.notice)
	}

	// Pressing Ctrl+V a second time must NOT exceed 4096 runes.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlV})
	m = next.(tuiModel)
	if len(m.inputRunes) != maxModalPasteRunes {
		t.Fatalf("repeated Ctrl+V exceeded %d rune cap: got %d", maxModalPasteRunes, len(m.inputRunes))
	}
}

func TestTUIOverviewDisplaysTunWarningBanner(t *testing.T) {
	app := newTestPCApp(t)
	m := newTUIModel(app, "", false)
	m.width = 120
	m.height = 36
	m.tunActive = true
	m.tunWarning = formatTunWarning(true, true)

	view := m.View()
	if !strings.Contains(view, "TUN:ON(!)") {
		t.Fatalf("expected header TUN warning badge TUN:ON(!) when tunWarning is active")
	}
	if !strings.Contains(view, "SMHNR") || !strings.Contains(view, "AAAA") {
		t.Fatalf("expected Overview tab to visibly display SMHNR & AAAA warning, got:\n%s", view)
	}
}

func TestTUIWhitelistMailModeAndSecretRedaction(t *testing.T) {
	app := newTestPCApp(t)
	cfg := app.Config()
	cfg.MailProvider = "yandex"
	cfg.MailUser = "secretbox@yandex.ru"
	cfg.MailPass = "ultra-secret-app-password-987654"
	if err := app.saveConfig(cfg); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	if red := redactConfig(app.Config()); red.MailPass != "" || red.PSK != "" {
		t.Fatalf("redactConfig leaked MailPass or PSK: %+v", red)
	}

	m := newTUIModel(app, "", false)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(tuiModel)

	// Toggle Whitelist Mail mode via Russian hotkey 'ц' (= 'w').
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ц")})
	m = next.(tuiModel)
	if app.Config().Carrier != core.CarrierMail {
		t.Fatalf("expected Russian hotkey 'ц' to switch carrier -> mail, got %q", app.Config().Carrier)
	}

	// Render every tab and verify MailPass is NEVER leaked in View() and IMAP target is shown.
	for _, tabKey := range []string{"1", "2", "3"} {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tabKey)})
		m = next.(tuiModel)
		v := m.View()
		if strings.Contains(v, "ultra-secret-app-password-987654") {
			t.Fatalf("tab %s leaked plaintext MailPass in View()!", tabKey)
		}
		if tabKey == "1" && !strings.Contains(v, "imap.yandex.ru:993") {
			t.Fatalf("tab 1 did not show active IMAP target imap.yandex.ru:993")
		}
	}

	// Toggle back via 'w' -> CarrierAuto.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("1")})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("w")})
	_ = next.(tuiModel)
	if app.Config().Carrier != core.CarrierAuto {
		t.Fatalf("expected 'w' to toggle carrier back to auto, got %q", app.Config().Carrier)
	}

	// Verify Windows console NUL (\x00) and BOM (\uFEFF) are stripped from modal input and paste.
	rs, _ := sanitizeAndCapPaste("\x00\uFEFFuser@ya.ru\r\n", 128)
	if string(rs) != "user@ya.ru" {
		t.Fatalf("sanitizeAndCapPaste failed to strip NUL/BOM: %q", string(rs))
	}
	m.modal = modalEditField
	m.modalFieldKey = "mail_user"
	m.inputRunes = nil
	m.inputCursor = 0
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\x00clean@ya.ru")})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	_ = next.(tuiModel)
	if got := app.Config().MailUser; got != "clean@ya.ru" {
		t.Fatalf("modal KeyRunes did not strip NUL byte: got %q", got)
	}
}
