package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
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
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	tmp, err := createPrivateTempFile(dir, ".aether-tmp-")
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
	if err := setOwnerOnlyACL(tmpName); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	_ = setOwnerOnlyACL(path)
	return nil
}

func normalizeProxyAddr(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	return s
}

// isLoopbackHostPort reports whether addr is a valid loopback host:port (127.0.0.0/8, ::1, or localhost)
// with a numeric port in 1..65535 (or 0 for ephemeral test listeners) (CL-03).
func isLoopbackHostPort(addr string) bool {
	h, p, err := net.SplitHostPort(normalizeProxyAddr(addr))
	if err != nil || p == "" {
		return false
	}
	pn, perr := strconv.Atoi(p)
	if perr != nil || pn < 0 || pn > 65535 {
		return false
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Unmap().IsLoopback()
}

// isSafeDirectDomainEntry rejects catch-all domains (".", "*") and overly broad CIDRs
// (< /16 for IPv4, < /32 for IPv6) that could silently bypass the entire VPN tunnel (XV-CO-01).
func isSafeDirectDomainEntry(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "full:")
	s = strings.TrimPrefix(s, "domain:")
	s = strings.TrimPrefix(s, ".")
	if s == "" || s == "*" || strings.HasPrefix(s, "*.") {
		return false
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		pfx = pfx.Masked()
		if pfx.Addr().Is4() {
			return pfx.Bits() >= 16
		}
		if pfx.Addr().Is6() {
			return pfx.Bits() >= 32
		}
		return false
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.IsValid() && !ip.IsUnspecified()
	}
	// Reject single-label bare TLDs (e.g. "com", "org", "ru") without a dot to prevent wildcard bypass.
	return strings.Contains(s, ".") && !strings.HasSuffix(s, ".")
}

func sanitizeDirectDomains(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, entry := range in {
		if isSafeDirectDomainEntry(entry) {
			out = append(out, strings.TrimSpace(entry))
		}
	}
	return out
}

// resolveDefaultConfigPath prefers an explicit -config flag, preserves backward compatibility
// when a legacy portable aether-config.json already exists next to the executable, and otherwise
// defaults to %LOCALAPPDATA%\Aether\aether-config.json on Windows (or UserConfigDir elsewhere) (CL-05).
func resolveDefaultConfigPath(flagCfg, exePath, localAppData string) string {
	if s := strings.TrimSpace(flagCfg); s != "" {
		return s
	}
	legacy := ""
	if exePath != "" {
		legacy = filepath.Join(filepath.Dir(exePath), "aether-config.json")
		if info, err := os.Stat(legacy); err == nil && !info.IsDir() {
			return legacy
		}
	}
	if runtime.GOOS == "windows" {
		if lad := strings.TrimSpace(localAppData); lad != "" {
			return filepath.Join(lad, "Aether", "aether-config.json")
		}
	}
	if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Join(dir, "Aether", "aether-config.json")
	}
	if legacy != "" {
		return legacy
	}
	return "aether-config.json"
}

func sealConfigSecrets(c core.Config) (core.Config, error) {
	var err error
	if c.PSK, err = sealSecretAtRest(c.PSK); err != nil {
		return c, fmt.Errorf("seal PSK: %w", err)
	}
	if c.ExitPSK, err = sealSecretAtRest(c.ExitPSK); err != nil {
		return c, fmt.Errorf("seal ExitPSK: %w", err)
	}
	if c.MailPass, err = sealSecretAtRest(c.MailPass); err != nil {
		return c, fmt.Errorf("seal MailPass: %w", err)
	}
	if len(c.Endpoints) > 0 {
		eps := make([]core.EndpointConfig, len(c.Endpoints))
		copy(eps, c.Endpoints)
		for i := range eps {
			if eps[i].PSK, err = sealSecretAtRest(eps[i].PSK); err != nil {
				return c, fmt.Errorf("seal endpoints[%d].PSK: %w", i, err)
			}
			if eps[i].ExitPSK, err = sealSecretAtRest(eps[i].ExitPSK); err != nil {
				return c, fmt.Errorf("seal endpoints[%d].ExitPSK: %w", i, err)
			}
		}
		c.Endpoints = eps
	}
	return c, nil
}

func unsealConfigSecrets(c core.Config) (core.Config, bool, error) {
	var (
		err           error
		migratedPlain bool
		wasPlain      bool
	)
	if c.PSK, wasPlain, err = unsealSecretAtRest(c.PSK); err != nil {
		return c, false, fmt.Errorf("unseal PSK: %w", err)
	}
	migratedPlain = migratedPlain || wasPlain
	if c.ExitPSK, wasPlain, err = unsealSecretAtRest(c.ExitPSK); err != nil {
		return c, false, fmt.Errorf("unseal ExitPSK: %w", err)
	}
	migratedPlain = migratedPlain || wasPlain
	if c.MailPass, wasPlain, err = unsealSecretAtRest(c.MailPass); err != nil {
		return c, false, fmt.Errorf("unseal MailPass: %w", err)
	}
	migratedPlain = migratedPlain || wasPlain
	if len(c.Endpoints) > 0 {
		eps := make([]core.EndpointConfig, len(c.Endpoints))
		copy(eps, c.Endpoints)
		for i := range eps {
			if eps[i].PSK, wasPlain, err = unsealSecretAtRest(eps[i].PSK); err != nil {
				return c, false, fmt.Errorf("unseal endpoints[%d].PSK: %w", i, err)
			}
			migratedPlain = migratedPlain || wasPlain
			if eps[i].ExitPSK, wasPlain, err = unsealSecretAtRest(eps[i].ExitPSK); err != nil {
				return c, false, fmt.Errorf("unseal endpoints[%d].ExitPSK: %w", i, err)
			}
			migratedPlain = migratedPlain || wasPlain
		}
		c.Endpoints = eps
	}
	return c, migratedPlain, nil
}

// loadLocalConfigJSON parses a local aether-config.json file independently of core.ParseURI
// so local customized loopback SocksAddr/HTTPAddr ports survive ParseURI stripping proxy fields,
// while enforcing strict loopback validation and unsealing DPAPI secrets (CL-03 / CL-05).
func loadLocalConfigJSON(raw []byte) (core.Config, bool, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	if trimmed == "" {
		return core.Config{}, false, errors.New("empty local config json")
	}
	cfg := core.Config{UDPRelay: true}
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return core.Config{}, false, fmt.Errorf("parse local config json: %w", err)
	}
	cfg, hadPlainSecrets, err := unsealConfigSecrets(cfg)
	if err != nil {
		return core.Config{}, false, err
	}
	// Reject test-only downgrade flags in local configs unless targeting loopback.
	if cfg.XHTTPInsecureSkipVerify && !isLoopbackHostOnly(cfg.ServerHost) {
		return core.Config{}, false, fmt.Errorf("%w: xhttp_insecure_test forbidden for non-loopback host", core.ErrTestOnlyConfigRejected)
	}
	if cfg.MailInsecurePlainTCP && !isLoopbackHostOnly(cfg.EffectiveMailIMAPHost()) {
		return core.Config{}, false, fmt.Errorf("%w: mail_plain_test forbidden for non-loopback IMAP host", core.ErrTestOnlyConfigRejected)
	}
	for i, ep := range cfg.Endpoints {
		if ep.XHTTPInsecureSkipVerify && !isLoopbackHostOnly(ep.ServerHost) {
			return core.Config{}, false, fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test forbidden", core.ErrTestOnlyConfigRejected, i)
		}
	}

	// Normalize ports, SNI, profiles, and carrier.
	if cfg.TCPPort == 0 {
		cfg.TCPPort = core.DefaultTCPPort
	}
	if cfg.QUICPort == 0 {
		cfg.QUICPort = cfg.TCPPort
	}
	if cfg.RTCPort == 0 {
		if cfg.TCPPort == core.DefaultTCPPort {
			cfg.RTCPort = 8444
		} else {
			cfg.RTCPort = cfg.TCPPort + 1
		}
	}
	if cfg.SNI == "" {
		cfg.SNI = core.DefaultConfig("", "").SNI
	}
	if cfg.QUICSNI == "" {
		cfg.QUICSNI = cfg.SNI
	}
	cfg.StealthProfile = core.NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = core.NormalizeDesyncMode(cfg.DesyncMode)
	if cfg.Carrier == "" {
		cfg.Carrier = core.CarrierAuto
	}
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}

	// Strict loopback enforcement on local proxy bind addresses (CL-03).
	if strings.TrimSpace(cfg.SocksAddr) == "" {
		cfg.SocksAddr = "127.0.0.1:10808"
	} else if !isLoopbackHostPort(cfg.SocksAddr) {
		return core.Config{}, false, fmt.Errorf("local socks_addr %q must be loopback", cfg.SocksAddr)
	}
	if strings.TrimSpace(cfg.HTTPAddr) == "" {
		cfg.HTTPAddr = "127.0.0.1:10809"
	} else if !isLoopbackHostPort(cfg.HTTPAddr) {
		return core.Config{}, false, fmt.Errorf("local http_addr %q must be loopback", cfg.HTTPAddr)
	}

	cfg.DirectDomains = sanitizeDirectDomains(cfg.DirectDomains)
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}
	return cfg, hadPlainSecrets, nil
}

func isLoopbackHostOnly(host string) bool {
	h := strings.TrimSpace(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Unmap().IsLoopback()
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
	if len(c.Endpoints) > 0 {
		c.Endpoints = append([]core.EndpointConfig(nil), c.Endpoints...)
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
		if c, hadPlainSecrets, lerr := loadLocalConfigJSON(b); lerr == nil {
			a.mu.Lock()
			a.cfg = c
			a.mu.Unlock()
			// Transparently migrate legacy plaintext secrets -> DPAPI + NTFS PROTECTED_DACL (CL-05).
			if hadPlainSecrets && runtime.GOOS == "windows" {
				if serr := a.saveConfig(c); serr != nil && a.engine != nil {
					a.engine.Logf("WARN: DPAPI config migration warning: %v", serr)
				}
			} else {
				_ = setOwnerOnlyACL(a.cfgPath)
			}
			return
		} else if a.engine != nil {
			a.engine.Logf("WARN: failed to load %s (%v); using defaults", a.cfgPath, lerr)
		}
	}
	a.mu.Lock()
	a.cfg = core.DefaultConfig("", "")
	a.mu.Unlock()
}

func (a *AppState) saveConfig(c core.Config) error {
	c.StealthProfile = core.NormalizeStealthProfile(c.StealthProfile)
	c.DesyncMode = core.NormalizeDesyncMode(c.DesyncMode)
	if strings.TrimSpace(c.SocksAddr) == "" {
		c.SocksAddr = "127.0.0.1:10808"
	} else if !isLoopbackHostPort(c.SocksAddr) {
		return fmt.Errorf("socks_addr %q должен быть loopback (127.0.0.1 / [::1] / localhost)", c.SocksAddr)
	}
	if strings.TrimSpace(c.HTTPAddr) == "" {
		c.HTTPAddr = "127.0.0.1:10809"
	} else if !isLoopbackHostPort(c.HTTPAddr) {
		return fmt.Errorf("http_addr %q должен быть loopback (127.0.0.1 / [::1] / localhost)", c.HTTPAddr)
	}
	if c.StrictMode {
		c.SplitTunnel = false
	}
	a.mu.Lock()
	cfgPath := a.cfgPath
	a.mu.Unlock()

	if cfgPath != "" {
		sealed, serr := sealConfigSecrets(c)
		if serr != nil {
			return fmt.Errorf("шифрование секретов конфига: %w", serr)
		}
		b, err := json.MarshalIndent(sealed, "", "  ")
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

// redactURLCredentials strips user:pass@ credentials from proxy/service URLs (XV-NC-06).
func redactURLCredentials(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	u.User = url.UserPassword("<redacted>", "<redacted>")
	return u.String()
}

// redactConfig strips all raw secrets (PSK, ExitPSK, MailPass, and per-endpoint PSK/ExitPSK)
// without mutating the caller's slice when displaying or exporting redacted views (XV-NC-06).
func redactConfig(c core.Config) core.Config {
	c.PSK = ""
	c.ExitPSK = ""
	c.MailPass = ""
	if len(c.Endpoints) > 0 {
		eps := make([]core.EndpointConfig, len(c.Endpoints))
		copy(eps, c.Endpoints)
		for i := range eps {
			eps[i].PSK = ""
			eps[i].ExitPSK = ""
		}
		c.Endpoints = eps
	}
	return c
}

func mergeSubmittedConfig(prev, incoming core.Config) core.Config {
	if incoming.Name == "" {
		incoming.Name = prev.Name
	}
	if incoming.PSK == "" {
		incoming.PSK = prev.PSK
	}
	mailServerChanged := (incoming.MailIMAPAddr != "" && !strings.EqualFold(strings.TrimSpace(incoming.MailIMAPAddr), strings.TrimSpace(prev.MailIMAPAddr))) ||
		(incoming.MailProvider != "" && !strings.EqualFold(strings.TrimSpace(incoming.MailProvider), strings.TrimSpace(prev.MailProvider)))
	if incoming.MailProvider == "" {
		incoming.MailProvider = prev.MailProvider
	}
	if incoming.MailIMAPAddr == "" {
		incoming.MailIMAPAddr = prev.MailIMAPAddr
	}
	if incoming.MailUser == "" && !mailServerChanged {
		incoming.MailUser = prev.MailUser
	}
	if incoming.MailPass == "" && !mailServerChanged {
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

// ImportURI parses an `aether://...` URI (or raw JSON), preserves local SplitTunnel, StrictMode,
// and local loopback proxy preferences, strips catch-all direct_domains, saves sealed to disk,
// and returns the normalized config (CL-03 / XV-CO-01 / CL-02).
func (a *AppState) ImportURI(raw string) (core.Config, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return core.Config{}, errors.New("пустая ссылка aether://")
	}
	cfg, err := core.ParseURI(raw)
	if err != nil {
		return core.Config{}, err
	}

	a.mu.Lock()
	prevSplit := a.cfg.SplitTunnel
	prevStrict := a.cfg.StrictMode
	prevSocks := a.cfg.SocksAddr
	prevHTTP := a.cfg.HTTPAddr
	a.mu.Unlock()

	// CL-03: Never accept attacker-controlled socks_addr / http_addr from imported aether:// URIs!
	if isLoopbackHostPort(prevSocks) {
		cfg.SocksAddr = prevSocks
	} else {
		cfg.SocksAddr = "127.0.0.1:10808"
	}
	if isLoopbackHostPort(prevHTTP) {
		cfg.HTTPAddr = prevHTTP
	} else {
		cfg.HTTPAddr = "127.0.0.1:10809"
	}

	// XV-CO-01: Never let an imported URI silently disable StrictMode (WFP Kill Switch)!
	if prevStrict {
		cfg.StrictMode = true
	}
	if !cfg.SplitTunnel && !strings.Contains(raw, "split=") && !strings.Contains(raw, "split_tunnel") {
		cfg.SplitTunnel = prevSplit
	}
	// CL-02: StrictMode forces SplitTunnel=false.
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}
	// XV-CO-01: Drop catch-all / overly broad CIDRs from imported direct_domains.
	cfg.DirectDomains = sanitizeDirectDomains(cfg.DirectDomains)

	if err := a.saveConfig(cfg); err != nil {
		return core.Config{}, err
	}
	a.engine.Logf("Импортирован конфиг %s:%d (carrier=%s, stealth=%s, strict=%v, split=%v, udp=%v)",
		cfg.ServerHost, cfg.TCPPort, cfg.Carrier, cfg.StealthProfile, cfg.StrictMode, cfg.SplitTunnel, cfg.UDPRelay)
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
// When StrictMode is enabled and a WFP kill-switch is armed, the kill-switch stays active across reconnect (CL-02).
func (a *AppState) Connect() error {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	return a.connectLocked(false)
}

// Reconnect restarts the engine (and optionally WinTun) while keeping the StrictMode WFP
// kill-switch sublayer continuously armed across the entire reconnect window (CL-02).
func (a *AppState) Reconnect(keepTun bool) error {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if err := a.connectLocked(keepTun); err != nil {
		return err
	}
	if keepTun {
		if err := a.tun().CheckPrereqs(); err != nil {
			return err
		}
		if err := a.tun().Start(a.Config()); err != nil {
			return err
		}
	}
	return nil
}

func (a *AppState) connectLocked(preserveKillSwitch bool) error {
	if a.shuttingDown.Load() {
		return errAppShuttingDown
	}
	c := a.Config()
	if c.StrictMode {
		c.SplitTunnel = false
	}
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
	if !isLoopbackHostPort(c.SocksAddr) || !isLoopbackHostPort(c.HTTPAddr) {
		return errors.New("локальные прокси socks_addr/http_addr должны быть loopback (127.0.0.1 / [::1])")
	}
	if a.tun().Active() {
		if preserveKillSwitch || c.StrictMode {
			a.tun().StopForReconnect(c)
		} else {
			a.tun().Stop()
		}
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
	if enable {
		if a.engine == nil || !a.engine.Status().Running {
			return errors.New("сначала подключитесь к серверу ([Enter] / [c]), затем включите Windows Proxy")
		}
		if !isLoopbackHostPort(c.HTTPAddr) {
			return fmt.Errorf("недопустимый не-loopback адрес HTTP Proxy: %q", c.HTTPAddr)
		}
	}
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

// redactDiagTarget masks browsed destination hostnames/IPs while retaining the destination port (CL-11).
func redactDiagTarget(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if _, port, err := net.SplitHostPort(t); err == nil && port != "" {
		return "<redacted>:" + port
	}
	// CO-08 diag.Recorder.Record pre-hashes targets to "h:<12hex>:<port>" (two colons),
	// which net.SplitHostPort rejects; preserve the numeric port while stripping the hash.
	if strings.HasPrefix(t, "h:") {
		if idx := strings.LastIndexByte(t, ':'); idx > 2 && idx+1 < len(t) {
			port := t[idx+1:]
			allDigits := true
			for i := 0; i < len(port); i++ {
				if port[i] < '0' || port[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return "<redacted>:" + port
			}
		}
	}
	return "<redacted>"
}

// sanitizeDiagEvents returns a sanitized copy of diagnostic events stripping browsing history
// (ev.Target) and client/peer IP addresses (ev.Peer) and redacting secrets (CL-11).
func sanitizeDiagEvents(in []diag.Event) []diag.Event {
	if len(in) == 0 {
		return nil
	}
	out := make([]diag.Event, len(in))
	for i, ev := range in {
		ev.Target = redactDiagTarget(ev.Target)
		if strings.TrimSpace(ev.Peer) != "" {
			ev.Peer = "<redacted>"
		}
		ev.Error = diag.RedactSecrets(ev.Error)
		if len(ev.Detail) > 0 {
			cleanDetail := make(map[string]any, len(ev.Detail))
			for k, v := range ev.Detail {
				lk := strings.ToLower(k)
				if lk == "target" || lk == "peer" || lk == "client_ip" || lk == "remote_addr" {
					cleanDetail[k] = "<redacted>"
					continue
				}
				if s, ok := v.(string); ok {
					cleanDetail[k] = diag.RedactSecrets(s)
				} else {
					cleanDetail[k] = v
				}
			}
			ev.Detail = cleanDetail
		}
		out[i] = ev
	}
	return out
}

func sanitizeDiagSnapshot(s *diag.Snapshot) {
	if s == nil {
		return
	}
	s.RecentEvents = sanitizeDiagEvents(s.RecentEvents)
	s.RecentErrors = sanitizeDiagEvents(s.RecentErrors)
	for k, cm := range s.Carriers {
		cm.LastError = diag.RedactSecrets(cm.LastError)
		s.Carriers[k] = cm
	}
}

func sanitizeDiagBundle(b *diag.Bundle) {
	if b == nil {
		return
	}
	sanitizeDiagSnapshot(&b.Client)
	if b.Server != nil {
		srvCopy := *b.Server
		sanitizeDiagSnapshot(&srvCopy)
		b.Server = &srvCopy
	}
	b.ServerFetchErr = diag.RedactSecrets(b.ServerFetchErr)
}

// ExportDiagBundle builds a correlated PC+Server diagnostic JSON bundle, redacts browsed targets
// and peer IPs (CL-11), and writes it atomically with owner-only NTFS ACLs (CL-05).
func (a *AppState) ExportDiagBundle() (string, diag.Bundle, error) {
	c := a.Config()
	bundle := a.engine.BuildDiagBundle(c)
	sanitizeDiagBundle(&bundle)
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

// readURIFromFileOrStdin reads an aether:// URI from a file path or stdin ("-") without
// exposing secrets in OS process command-line arguments (CL-07).
func readURIFromFileOrStdin(path string, stdin io.Reader) (string, error) {
	const maxURIFileBytes = 1 << 20
	var r io.Reader
	if strings.TrimSpace(path) == "-" {
		if stdin == nil {
			return "", errors.New("stdin недоступен")
		}
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxURIFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxURIFileBytes {
		return "", errors.New("файл URI превышает лимит 1 МБ")
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF"))
	if s == "" {
		return "", errors.New("файл/stdin не содержит URI")
	}
	return s, nil
}

func main() {
	uriFlag := flag.String("uri", "", "Импортировать aether:// URI (устаревший способ; предпочтите -uri-file чтобы скрыть PSK из cmdline)")
	uriFileFlag := flag.String("uri-file", "", "Импортировать aether:// URI из файла (или '-' для чтения из stdin) и сразу подключиться")
	cfgFile := flag.String("config", "", "Путь к aether-config.json (по умолчанию %LOCALAPPDATA%\\Aether\\aether-config.json или рядом с exe если уже существует)")
	telemetryDirFlag := flag.String("telemetry-dir", "off", "Папка R0-сборщика полевых трасс ('off' = выкл по умолчанию, 'auto' = <dir>/telemetry)")
	diagLogFlag := flag.String("diag-log", "", "Опциональный JSONL-файл диагностики на диске (пусто = только в памяти, без записи на диск)")
	dialLogFlag := flag.String("dial-log", "", "Опциональный локальный JSONL-журнал решений дозвона C1 (пусто = выкл по умолчанию)")
	dialBanditFlag := flag.String("dial-bandit", "off", "Режим контекстного бандита C4: off (по умолчанию) | shadow | active")
	autoConnect := flag.Bool("connect", false, "Автоматически подключиться при старте")
	enableTun := flag.Bool("tun", false, "Включить Windows L3 TUN при старте (требуются права Администратора)")
	enableSysProxy := flag.Bool("sysproxy", false, "Включить Windows System Proxy при старте")
	persistentKS := flag.Bool("persistent-killswitch", false, "Опциональный persistent WFP Kill Switch (выживает после сбоя; сброс через -clear-killswitch)")
	clearKS := flag.Bool("clear-killswitch", false, "Удалить все постоянные WFP-фильтры Aether Kill Switch и выйти")
	headless := flag.Bool("headless", false, "Запуск без TUI (фоновый консольный режим)")
	flag.Parse()

	if *clearKS {
		if err := ClearPersistentWFPKillSwitch(); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка очистки WFP Kill Switch: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Aether WFP Kill Switch очищен.")
		return
	}

	initWindowsConsole("Aether-Helix v" + version.Version + " — Stealth Client")

	exePath, _ := os.Executable()
	cfgPath := resolveDefaultConfigPath(*cfgFile, exePath, os.Getenv("LOCALAPPDATA"))
	_ = ensurePrivateDir(filepath.Dir(cfgPath))

	diagPath := strings.TrimSpace(*diagLogFlag)
	eng := core.NewClientEngineWithDiag(diagPath)
	// C2: Persist local salted per-network profiles across restarts (0600 + NTFS PROTECTED_DACL, never exported).
	netProfilesPath := filepath.Join(filepath.Dir(cfgPath), "aether-net-profiles.json")
	_ = eng.AttachNetworkProfileStore(netProfilesPath)
	if _, serr := os.Stat(netProfilesPath); serr == nil {
		_ = setOwnerOnlyACL(netProfilesPath)
	}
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
	app.tun().SetPersistentKillSwitch(*persistentKS)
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

	if *uriFileFlag != "" {
		rawURI, rerr := readURIFromFileOrStdin(*uriFileFlag, os.Stdin)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "Ошибка чтения -uri-file: %v\n", rerr)
			os.Exit(1)
		}
		if _, err := app.ImportURI(rawURI); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка импорта -uri-file: %v\n", err)
			os.Exit(1)
		}
		*autoConnect = true
	} else if *uriFlag != "" {
		fmt.Fprintln(os.Stderr, "WARN: флаг -uri виден в командной строке процесса; используйте -uri-file <путь> или -uri-file - (stdin)")
		if _, err := app.ImportURI(*uriFlag); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка импорта -uri: %v\n", err)
			os.Exit(1)
		}
		*autoConnect = true
	}

	shouldConnect := *autoConnect || *enableTun || *enableSysProxy
	var headlessTunFailErr error
	if shouldConnect {
		if err := app.Connect(); err != nil {
			startupNotice = "Автоподключение: " + err.Error()
			startupIsErr = true
			app.engine.Logf("Auto-connect error: %v", err)
			if *headless && *enableTun && app.Config().StrictMode {
				headlessTunFailErr = err
			}
		} else {
			if *enableTun {
				if err := app.ToggleTUN(true); err != nil {
					startupNotice = "Windows TUN: " + err.Error()
					startupIsErr = true
					app.engine.Logf("Windows TUN error: %v", err)
					if *headless && app.Config().StrictMode {
						headlessTunFailErr = err
					}
				}
			}
			if *enableSysProxy && headlessTunFailErr == nil {
				if err := app.ToggleSysProxy(true); err != nil {
					startupNotice = "Windows Proxy: " + err.Error()
					startupIsErr = true
				}
			}
		}
	}

	// CL-02: Fail closed in -headless -tun mode when StrictMode is enabled and TUN/WFP startup failed!
	if headlessTunFailErr != nil {
		fmt.Fprintf(os.Stderr, "FATAL [StrictMode fail-closed]: Windows TUN/WFP не запущен (%v) — аварийный выход\n", headlessTunFailErr)
		app.Shutdown()
		os.Exit(1)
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
