package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/version"
)

var errAppShuttingDown = errors.New("приложение завершает работу")

// AppState owns the client engine, configuration persistence, Windows TUN lifecycle,
// and Windows System Proxy state. All methods are goroutine-safe.
type AppState struct {
	lifecycleMu  sync.Mutex
	shuttingDown atomic.Bool

	ctxMu     sync.Mutex
	appCtx    context.Context
	appCancel context.CancelFunc

	mu         sync.Mutex
	cfg        core.Config
	cfgPath    string
	engine     *core.ClientEngine
	tunMgr     *tunManager
	sysProxyOn bool

	// setSysProxyFn is overridable in unit tests so lifecycle races are verified without
	// mutating the host Windows registry.
	setSysProxyFn func(enable bool, httpProxyAddr, backupPath string) error
}

func newAppState(cfgPath string, eng *core.ClientEngine) *AppState {
	ctx, cancel := context.WithCancel(context.Background())
	return &AppState{
		appCtx:    ctx,
		appCancel: cancel,
		cfgPath:   cfgPath,
		engine:    eng,
		tunMgr:    newTunManager(eng),
	}
}

// Context returns the cancellable application lifetime context for diagnostics and background probes.
func (a *AppState) Context() context.Context {
	a.ctxMu.Lock()
	defer a.ctxMu.Unlock()
	if a.appCtx == nil {
		a.appCtx, a.appCancel = context.WithCancel(context.Background())
	}
	return a.appCtx
}

// CancelBackground cancels the application context so in-flight diagnostics abort cleanly on quit.
func (a *AppState) CancelBackground() {
	a.ctxMu.Lock()
	cancel := a.appCancel
	a.ctxMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func sysProxyBackupPath(cfgPath string) string {
	if strings.TrimSpace(cfgPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfgPath), "sysproxy_backup.json")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".aether-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func (a *AppState) applySystemProxy(enable bool, httpProxyAddr string) error {
	a.mu.Lock()
	fn := a.setSysProxyFn
	backupPath := sysProxyBackupPath(a.cfgPath)
	a.mu.Unlock()
	if fn == nil {
		fn = SetSystemProxyWithBackup
	}
	return fn(enable, httpProxyAddr, backupPath)
}

func (a *AppState) tun() *tunManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tunMgr == nil {
		a.tunMgr = newTunManager(a.engine)
	}
	return a.tunMgr
}

func (a *AppState) Config() core.Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.cfg
	if len(c.AltSNIs) > 0 {
		c.AltSNIs = append([]string(nil), c.AltSNIs...)
	}
	if len(c.DirectDomains) > 0 {
		c.DirectDomains = append([]string(nil), c.DirectDomains...)
	}
	if len(c.ProxyDomains) > 0 {
		c.ProxyDomains = append([]string(nil), c.ProxyDomains...)
	}
	return c
}

func (a *AppState) SysProxyEnabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sysProxyOn
}

func (a *AppState) loadConfig() {
	b, err := os.ReadFile(a.cfgPath)
	if err == nil {
		if c, err := core.ParseURI(string(b)); err == nil {
			a.mu.Lock()
			a.cfg = c
			a.mu.Unlock()
			return
		}
	}
	a.mu.Lock()
	a.cfg = core.DefaultConfig("", "")
	a.mu.Unlock()
}

func (a *AppState) saveConfig(c core.Config) error {
	c.StealthProfile = core.NormalizeStealthProfile(c.StealthProfile)
	c.DesyncMode = core.NormalizeDesyncMode(c.DesyncMode)
	a.mu.Lock()
	cfgPath := a.cfgPath
	a.mu.Unlock()

	if cfgPath != "" {
		b, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return fmt.Errorf("кодирование конфига: %w", err)
		}
		if err := writeFileAtomic(cfgPath, b, 0600); err != nil {
			return fmt.Errorf("запись %s: %w", cfgPath, err)
		}
	}

	a.mu.Lock()
	a.cfg = c
	a.mu.Unlock()
	return nil
}

// redactConfig strips raw secrets (PSK, MailPass) when displaying or exporting redacted views.
func redactConfig(c core.Config) core.Config {
	c.PSK = ""
	c.MailPass = ""
	return c
}

func mergeSubmittedConfig(prev, incoming core.Config) core.Config {
	if incoming.Name == "" {
		incoming.Name = prev.Name
	}
	if incoming.PSK == "" {
		incoming.PSK = prev.PSK
	}
	if incoming.MailProvider == "" {
		incoming.MailProvider = prev.MailProvider
	}
	if incoming.MailIMAPAddr == "" {
		incoming.MailIMAPAddr = prev.MailIMAPAddr
	}
	if incoming.MailUser == "" {
		incoming.MailUser = prev.MailUser
	}
	if incoming.MailPass == "" {
		incoming.MailPass = prev.MailPass
	}
	if incoming.MailFolder == "" {
		incoming.MailFolder = prev.MailFolder
	}
	if incoming.MailChannel == "" {
		incoming.MailChannel = prev.MailChannel
	}
	if incoming.MailWorkers == 0 {
		incoming.MailWorkers = prev.MailWorkers
	}
	if incoming.TCPPort == 0 {
		if prev.TCPPort > 0 {
			incoming.TCPPort = prev.TCPPort
		} else {
			incoming.TCPPort = core.DefaultTCPPort
		}
	}
	if incoming.QUICPort == 0 {
		incoming.QUICPort = incoming.TCPPort
	}
	if incoming.RTCPort == 0 {
		if prev.RTCPort > 0 {
			incoming.RTCPort = prev.RTCPort
		} else {
			incoming.RTCPort = 8444
		}
	}
	// Preserve previously imported AltSNIs / custom lists when omitted.
	if incoming.AltSNIs == nil && len(prev.AltSNIs) > 0 {
		incoming.AltSNIs = append([]string(nil), prev.AltSNIs...)
	}
	if incoming.DirectDomains == nil && len(prev.DirectDomains) > 0 {
		incoming.DirectDomains = append([]string(nil), prev.DirectDomains...)
	}
	if incoming.ProxyDomains == nil && len(prev.ProxyDomains) > 0 {
		incoming.ProxyDomains = append([]string(nil), prev.ProxyDomains...)
	}
	if incoming.SocksAddr == "" {
		if prev.SocksAddr != "" {
			incoming.SocksAddr = prev.SocksAddr
		} else {
			incoming.SocksAddr = "127.0.0.1:10808"
		}
	}
	if incoming.HTTPAddr == "" {
		if prev.HTTPAddr != "" {
			incoming.HTTPAddr = prev.HTTPAddr
		} else {
			incoming.HTTPAddr = "127.0.0.1:10809"
		}
	}
	if incoming.VideoFPSPkt <= 0 {
		if prev.VideoFPSPkt > 0 {
			incoming.VideoFPSPkt = prev.VideoFPSPkt
		} else {
			incoming.VideoFPSPkt = 5
		}
	}
	incoming.DesyncMode = core.NormalizeDesyncMode(incoming.DesyncMode)
	incoming.StealthProfile = core.NormalizeStealthProfile(incoming.StealthProfile)
	return incoming
}

// ImportURI parses an `aether://...` URI (or raw JSON), preserves local SplitTunnel preference
// when omitted from the URI, saves to disk (0600), and returns the normalized config.
func (a *AppState) ImportURI(raw string) (core.Config, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return core.Config{}, errors.New("пустая ссылка aether://")
	}
	cfg, err := core.ParseURI(raw)
	if err != nil {
		return core.Config{}, err
	}
	if !cfg.SplitTunnel && !strings.Contains(raw, "split=") && !strings.Contains(raw, "split_tunnel") {
		a.mu.Lock()
		cfg.SplitTunnel = a.cfg.SplitTunnel
		a.mu.Unlock()
	}
	if err := a.saveConfig(cfg); err != nil {
		return core.Config{}, err
	}
	a.engine.Logf("Импортирован конфиг %s:%d (carrier=%s, stealth=%s, split=%v, udp=%v)",
		cfg.ServerHost, cfg.TCPPort, cfg.Carrier, cfg.StealthProfile, cfg.SplitTunnel, cfg.UDPRelay)
	return cfg, nil
}

// ExportURI encodes the current configuration into a shareable `aether://...` URI.
func (a *AppState) ExportURI() (string, error) {
	c := a.Config()
	if strings.TrimSpace(c.PSK) == "" {
		return "", errors.New("не задан PSK для экспорта")
	}
	if c.Carrier != core.CarrierMail && strings.TrimSpace(c.ServerHost) == "" {
		return "", errors.New("не задан сервер (host) для экспорта")
	}
	return c.ToURI(), nil
}

// ProbeMail tests IMAP login, capabilities, folder setup, and a real draft write/read/delete round-trip.
func (a *AppState) ProbeMail() (*mail_carrier.ProbeResult, error) {
	return a.engine.ProbeMailCarrierContext(a.Context(), a.Config())
}

// Connect starts Aether-Helix with the current config, safely tearing down stale TUN routes first.
func (a *AppState) Connect() error {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.shuttingDown.Load() {
		return errAppShuttingDown
	}
	c := a.Config()
	if strings.TrimSpace(c.PSK) == "" {
		return errors.New("не указан PSK (нажмите [i] Импорт aether:// или задайте в [2] Настройки)")
	}
	if c.Carrier == core.CarrierMail {
		if strings.TrimSpace(c.MailUser) == "" || strings.TrimSpace(c.MailPass) == "" {
			return errors.New("для режима белых списков (Mail) задайте «Почта: логин» и «Почта: пароль прилож.» в [2] Настройки")
		}
	} else if strings.TrimSpace(c.ServerHost) == "" {
		return errors.New("не указан адрес сервера (нажмите [2] Настройки или [i] Импорт aether://)")
	}
	if a.tun().Active() {
		a.tun().Stop()
	}
	return a.engine.Start(c)
}

// Disconnect cleanly stops Windows TUN, restores Windows System Proxy, and stops ClientEngine.
func (a *AppState) Disconnect() {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	a.disconnectLocked()
}

func (a *AppState) disconnectLocked() {
	a.tun().Stop()
	a.mu.Lock()
	sp := a.sysProxyOn
	a.sysProxyOn = false
	a.mu.Unlock()
	if sp {
		_ = a.applySystemProxy(false, "")
	}
	if a.engine != nil {
		a.engine.Stop()
	}
}

// ToggleTUN enables or disables the optional Windows L3 TUN interface with admin/engine guards.
func (a *AppState) ToggleTUN(enable bool) error {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if enable && a.shuttingDown.Load() {
		return errAppShuttingDown
	}
	tm := a.tun()
	if !enable {
		tm.Stop()
		return nil
	}
	if err := tm.CheckPrereqs(); err != nil {
		return err
	}
	if !a.engine.Status().Running {
		return errors.New("сначала подключитесь к серверу ([Enter] / [c]), затем включите Windows TUN")
	}
	return tm.Start(a.Config())
}

// ToggleSysProxy enables or disables the Windows WinINET System Proxy.
func (a *AppState) ToggleSysProxy(enable bool) error {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if enable && a.shuttingDown.Load() {
		return errAppShuttingDown
	}
	c := a.Config()
	if err := a.applySystemProxy(enable, c.HTTPAddr); err != nil {
		return err
	}
	a.mu.Lock()
	a.sysProxyOn = enable
	a.mu.Unlock()
	if a.engine != nil {
		a.engine.Logf("Windows System Proxy -> %v (%s)", enable, c.HTTPAddr)
	}
	return nil
}

// ExportDiagBundle builds a correlated PC+Server diagnostic JSON bundle and writes it atomically next to config.
func (a *AppState) ExportDiagBundle() (string, diag.Bundle, error) {
	c := a.Config()
	bundle := a.engine.BuildDiagBundle(c)
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", bundle, fmt.Errorf("кодирование бандла: %w", err)
	}

	fname := fmt.Sprintf("aether-diag-bundle-%s.json", time.Now().Format("20060102-150405"))
	savedPath := ""
	a.mu.Lock()
	cfgPath := a.cfgPath
	a.mu.Unlock()
	if cfgPath != "" {
		savedPath = filepath.Join(filepath.Dir(cfgPath), fname)
		if err := writeFileAtomic(savedPath, data, 0600); err != nil {
			return "", bundle, fmt.Errorf("запись %s: %w", savedPath, err)
		}
		a.engine.Logf("Экспортирован диагностический бандл -> %s", savedPath)
	}
	return savedPath, bundle, nil
}

// Shutdown guarantees Windows TUN and Windows System Proxy are always restored on exit,
// serialized strictly against concurrent Connect/ToggleTUN/ToggleSysProxy calls (M-13).
func (a *AppState) Shutdown() {
	a.shuttingDown.Store(true)
	a.CancelBackground()
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	a.disconnectLocked()
	if a.engine != nil {
		a.engine.CloseDialLog()
		a.engine.CloseTelemetry()
		if a.engine.Diag != nil {
			a.engine.Diag.Close()
		}
	}
}

func main() {
	uriFlag := flag.String("uri", "", "Импортировать aether:// URI и сразу подключиться")
	cfgFile := flag.String("config", "", "Путь к aether-config.json (по умолчанию рядом с exe)")
	telemetryDirFlag := flag.String("telemetry-dir", "off", "Папка R0-сборщика полевых трасс ('off' = выкл по умолчанию, 'auto' = <dir>/telemetry)")
	diagLogFlag := flag.String("diag-log", "", "Опциональный JSONL-файл диагностики на диске (пусто = только в памяти, без записи на диск)")
	dialLogFlag := flag.String("dial-log", "", "Опциональный локальный JSONL-журнал решений дозвона C1 (пусто = выкл по умолчанию)")
	dialBanditFlag := flag.String("dial-bandit", "off", "Режим контекстного бандита C4: off (по умолчанию) | shadow | active")
	autoConnect := flag.Bool("connect", false, "Автоматически подключиться при старте")
	enableTun := flag.Bool("tun", false, "Включить Windows L3 TUN при старте (требуются права Администратора)")
	enableSysProxy := flag.Bool("sysproxy", false, "Включить Windows System Proxy при старте")
	headless := flag.Bool("headless", false, "Запуск без TUI (фоновый консольный режим)")
	flag.Parse()

	initWindowsConsole("Aether-Helix v" + version.Version + " — Stealth Client")

	exePath, _ := os.Executable()
	cfgPath := *cfgFile
	if cfgPath == "" {
		cfgPath = filepath.Join(filepath.Dir(exePath), "aether-config.json")
	}

	diagPath := strings.TrimSpace(*diagLogFlag)
	eng := core.NewClientEngineWithDiag(diagPath)
	// C2: Persist local salted per-network profiles across restarts (0600, never exported).
	_ = eng.AttachNetworkProfileStore(filepath.Join(filepath.Dir(cfgPath), "aether-net-profiles.json"))
	if dlp := strings.TrimSpace(*dialLogFlag); dlp != "" {
		if derr := eng.SetDialLogPath(dlp); derr != nil {
			eng.Logf("WARN: dial-log init failed (%s): %v", dlp, derr)
		}
	}
	eng.SetDialBanditMode(core.NormalizeDialBanditMode(*dialBanditFlag))
	telDir := strings.TrimSpace(*telemetryDirFlag)
	if strings.EqualFold(telDir, "auto") {
		telDir = filepath.Join(filepath.Dir(cfgPath), "telemetry")
	} else if strings.EqualFold(telDir, "off") || strings.EqualFold(telDir, "none") {
		telDir = ""
	}
	if telDir != "" {
		if terr := eng.SetTelemetryDir(telDir, "pc", false, false); terr != nil {
			eng.Logf("WARN: R0 telemetry init failed (%s): %v", telDir, terr)
		} else {
			eng.Logf("R0 полевой сборщик активен -> %s", telDir)
		}
	}
	app := newAppState(cfgPath, eng)
	defer app.Shutdown()
	app.loadConfig()

	var startupNotice string
	var startupIsErr bool

	// Recover any stale Windows System Proxy left enabled by a prior unclean crash (M-13).
	if recovered, detail, recErr := RecoverStaleSystemProxy(sysProxyBackupPath(cfgPath), app.Config().HTTPAddr); recErr != nil {
		app.engine.Logf("WARN: System Proxy recovery check failed: %v", recErr)
	} else if recovered {
		app.engine.Logf("WARN: %s", detail)
		startupNotice = detail
	}

	if *uriFlag != "" {
		if _, err := app.ImportURI(*uriFlag); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка импорта -uri: %v\n", err)
			os.Exit(1)
		}
		*autoConnect = true
	}

	shouldConnect := *autoConnect || *enableTun || *enableSysProxy
	if shouldConnect {
		if err := app.Connect(); err != nil {
			startupNotice = "Автоподключение: " + err.Error()
			startupIsErr = true
			app.engine.Logf("Auto-connect error: %v", err)
		} else {
			if *enableTun {
				if err := app.ToggleTUN(true); err != nil {
					startupNotice = "Windows TUN: " + err.Error()
					startupIsErr = true
					app.engine.Logf("Windows TUN error: %v", err)
				}
			}
			if *enableSysProxy {
				if err := app.ToggleSysProxy(true); err != nil {
					startupNotice = "Windows Proxy: " + err.Error()
					startupIsErr = true
				}
			}
		}
	}

	if *headless {
		log.SetFlags(log.LstdFlags)
		if startupNotice != "" {
			log.Println(startupNotice)
		}
		c := app.Config()
		log.Printf("Aether-Helix v%s headless | server=%s:%d | SOCKS5=%s | HTTP=%s | TUN=%v | Split=%v | UDP=%v",
			version.Version, c.ServerHost, c.TCPPort, c.SocksAddr, c.HTTPAddr, app.tun().Active(), c.SplitTunnel, c.UDPRelay)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Println("Aether PC exiting cleanly...")
		return
	}

	// Silence Go's standard logger during TUI so stray background logs never corrupt the alt-screen.
	log.SetOutput(io.Discard)

	model := newTUIModel(app, startupNotice, startupIsErr)
	p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion())

	// Forward OS termination signals cleanly into Bubble Tea so Shutdown() always restores TUN & Proxy.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	stopSig := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			p.Quit()
		case <-stopSig:
		}
	}()

	_, runErr := p.Run()
	signal.Stop(sigCh)
	close(stopSig)
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "TUI error: %v\n", runErr)
	}
}
