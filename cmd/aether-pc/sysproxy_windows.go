//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

var (
	wininet           = syscall.NewLazyDLL("wininet.dll")
	internetSetOption = wininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	winInetRegKeyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	// Full RFC 1918 (10/8, 172.16/12 -> 172.16..172.31, 192.168/16) + IPv4/IPv6 loopback
	// + APIPA link-local (169.254.*) + local bypasses (M-13 / CL-16).
	defaultSysProxyOverride = "localhost;127.*;[::1];169.254.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

// sysProxyRegState captures the WinINET Internet Settings registry values managed by Aether,
// including PAC (AutoConfigURL) and WPAD (AutoDetect) settings (CL-16).
type sysProxyRegState struct {
	ProxyEnable      uint32 `json:"proxy_enable"`
	HasProxyEnable   bool   `json:"has_proxy_enable"`
	ProxyServer      string `json:"proxy_server"`
	HasProxyServer   bool   `json:"has_proxy_server"`
	ProxyOverride    string `json:"proxy_override"`
	HasProxyOverride bool   `json:"has_proxy_override"`
	AutoConfigURL    string `json:"auto_config_url,omitempty"`
	HasAutoConfigURL bool   `json:"has_auto_config_url,omitempty"`
	AutoDetect       uint32 `json:"auto_detect,omitempty"`
	HasAutoDetect    bool   `json:"has_auto_detect,omitempty"`
}

// sysProxyBackupFile is persisted atomically as a DPAPI-sealed envelope in sysproxy_backup.json
// before enabling Aether's Windows System Proxy so disable/shutdown or crash-recovery restores
// only settings authenticated by the current Windows user SID (M-13 / CL-03 / R2-CO-08).
type sysProxyBackupFile struct {
	AppliedProxyServer string           `json:"applied_proxy_server"`
	Original           sysProxyRegState `json:"original"`
}

const (
	sysProxyBackupEnvelopeVersion = 2
	maxSysProxyBackupBytes        = 64 << 10
)

type sealedSysProxyBackupFile struct {
	Version int    `json:"version"`
	Sealed  string `json:"sealed"`
}

func saveSysProxyBackup(backupPath string, backup sysProxyBackupFile) error {
	raw, err := json.Marshal(backup)
	if err != nil {
		return fmt.Errorf("marshal system proxy backup: %w", err)
	}
	sealed, err := sealSysProxyBackupBytes(raw)
	for i := range raw {
		raw[i] = 0
	}
	if err != nil {
		return fmt.Errorf("seal system proxy backup: %w", err)
	}
	envBytes, err := json.MarshalIndent(sealedSysProxyBackupFile{
		Version: sysProxyBackupEnvelopeVersion,
		Sealed:  sealed,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sealed system proxy backup: %w", err)
	}
	if err := writeFileAtomic(backupPath, envBytes, 0600); err != nil {
		return fmt.Errorf("save system proxy backup %s: %w", backupPath, err)
	}
	return nil
}

// loadSysProxyBackup verifies NTFS ownership, rejects symlinks/oversized files, verifies per-user
// Windows DPAPI integrity sealing, and validates all restored WinINET fields (R2-CO-08).
func loadSysProxyBackup(backupPath string) (sysProxyBackupFile, error) {
	fi, err := os.Lstat(backupPath)
	if err != nil {
		return sysProxyBackupFile{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return sysProxyBackupFile{}, errors.New("system proxy backup is not a regular file")
	}
	if fi.Size() <= 0 || fi.Size() > maxSysProxyBackupBytes {
		return sysProxyBackupFile{}, errors.New("system proxy backup size out of bounds")
	}
	if !isOwnedByCurrentUserOrSystem(backupPath) {
		return sysProxyBackupFile{}, errors.New("system proxy backup is not owned by current user")
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return sysProxyBackupFile{}, err
	}
	var env sealedSysProxyBackupFile
	if err := json.Unmarshal(raw, &env); err != nil {
		return sysProxyBackupFile{}, fmt.Errorf("parse sealed system proxy backup: %w", err)
	}
	if env.Version != sysProxyBackupEnvelopeVersion || !strings.HasPrefix(env.Sealed, dpapiSecretPrefix) {
		return sysProxyBackupFile{}, errors.New("unsealed or unsupported system proxy backup rejected")
	}
	pt, err := unsealSysProxyBackupBytes(env.Sealed)
	if err != nil {
		return sysProxyBackupFile{}, fmt.Errorf("verify DPAPI system proxy backup: %w", err)
	}
	defer func() {
		for i := range pt {
			pt[i] = 0
		}
	}()
	var backup sysProxyBackupFile
	if err := json.Unmarshal(pt, &backup); err != nil {
		return sysProxyBackupFile{}, fmt.Errorf("parse system proxy backup payload: %w", err)
	}
	if err := validateRestorableProxyState(backup); err != nil {
		return sysProxyBackupFile{}, err
	}
	return backup, nil
}

type sysProxyRegistry interface {
	Read() (sysProxyRegState, error)
	Write(state sysProxyRegState) error
	Notify()
}

type winRegistryProxyStore struct{}

func (winRegistryProxyStore) Read() (sysProxyRegState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winInetRegKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return sysProxyRegState{}, nil
		}
		return sysProxyRegState{}, fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer k.Close()

	var st sysProxyRegState
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		st.ProxyEnable = uint32(v)
		st.HasProxyEnable = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return st, fmt.Errorf("read ProxyEnable: %w", err)
	}
	if s, _, err := k.GetStringValue("ProxyServer"); err == nil {
		st.ProxyServer = s
		st.HasProxyServer = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return st, fmt.Errorf("read ProxyServer: %w", err)
	}
	if s, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		st.ProxyOverride = s
		st.HasProxyOverride = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return st, fmt.Errorf("read ProxyOverride: %w", err)
	}
	if s, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		st.AutoConfigURL = s
		st.HasAutoConfigURL = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return st, fmt.Errorf("read AutoConfigURL: %w", err)
	}
	if v, _, err := k.GetIntegerValue("AutoDetect"); err == nil {
		st.AutoDetect = uint32(v)
		st.HasAutoDetect = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return st, fmt.Errorf("read AutoDetect: %w", err)
	}
	return st, nil
}

func (winRegistryProxyStore) Write(state sysProxyRegState) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winInetRegKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer k.Close()

	if state.HasProxyServer {
		if err := k.SetStringValue("ProxyServer", state.ProxyServer); err != nil {
			return fmt.Errorf("set ProxyServer: %w", err)
		}
	} else {
		if err := k.DeleteValue("ProxyServer"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("delete ProxyServer: %w", err)
		}
	}

	if state.HasProxyOverride {
		if err := k.SetStringValue("ProxyOverride", state.ProxyOverride); err != nil {
			return fmt.Errorf("set ProxyOverride: %w", err)
		}
	} else {
		if err := k.DeleteValue("ProxyOverride"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("delete ProxyOverride: %w", err)
		}
	}

	if state.HasAutoConfigURL {
		if err := k.SetStringValue("AutoConfigURL", state.AutoConfigURL); err != nil {
			return fmt.Errorf("set AutoConfigURL: %w", err)
		}
	} else {
		if err := k.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("delete AutoConfigURL: %w", err)
		}
	}

	if state.HasAutoDetect {
		if err := k.SetDWordValue("AutoDetect", state.AutoDetect); err != nil {
			return fmt.Errorf("set AutoDetect: %w", err)
		}
	} else {
		if err := k.DeleteValue("AutoDetect"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("delete AutoDetect: %w", err)
		}
	}

	enableVal := uint32(0)
	if state.HasProxyEnable {
		enableVal = state.ProxyEnable
	}
	if err := k.SetDWordValue("ProxyEnable", enableVal); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	return nil
}

func (winRegistryProxyStore) Notify() {
	notifyWinInet()
}

func notifyWinInet() {
	_, _, _ = internetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = internetSetOption.Call(0, internetOptionRefresh, 0, 0)
}

func matchesProxyServer(regVal, target string) bool {
	t := normalizeProxyAddr(target)
	if t == "" {
		return false
	}
	r := normalizeProxyAddr(regVal)
	if r == t {
		return true
	}
	// Handle WinINET per-scheme syntax such as "http=127.0.0.1:10809;https=127.0.0.1:10809".
	for _, part := range strings.Split(r, ";") {
		part = strings.TrimSpace(part)
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			part = strings.TrimSpace(part[idx+1:])
		}
		if normalizeProxyAddr(part) == t {
			return true
		}
	}
	return false
}

// isStaleAetherProxyServer reports whether regProxyServer points to Aether's local HTTP proxy
// (either the configured loopback HTTPAddr or Aether's default 127.0.0.1:10809).
func isStaleAetherProxyServer(regProxyServer, configuredHTTPAddr string) bool {
	if configuredHTTPAddr != "" && isLoopbackHostPort(configuredHTTPAddr) && matchesProxyServer(regProxyServer, configuredHTTPAddr) {
		return true
	}
	return matchesProxyServer(regProxyServer, "127.0.0.1:10809")
}

func hasControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// validateRestorableProxyState validates a deserialized sysProxyBackupFile before writing
// backup.Original back into the Windows WinINET registry (CL-03).
func validateRestorableProxyState(backup sysProxyBackupFile) error {
	if !isLoopbackHostPort(backup.AppliedProxyServer) {
		return errors.New("backup applied_proxy_server is not a valid loopback host:port")
	}
	orig := backup.Original
	if orig.ProxyEnable > 1 {
		return fmt.Errorf("invalid original proxy_enable value %d", orig.ProxyEnable)
	}
	if orig.AutoDetect > 1 {
		return fmt.Errorf("invalid original auto_detect value %d", orig.AutoDetect)
	}
	if orig.HasProxyServer && orig.ProxyServer != "" {
		if len(orig.ProxyServer) > 512 || hasControlOrNewline(orig.ProxyServer) {
			return errors.New("invalid original proxy_server characters or length")
		}
		for _, part := range strings.Split(orig.ProxyServer, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				scheme := strings.ToLower(strings.TrimSpace(part[:eq]))
				switch scheme {
				case "http", "https", "socks", "ftp":
				default:
					return fmt.Errorf("invalid proxy_server scheme %q", scheme)
				}
				part = strings.TrimSpace(part[eq+1:])
			}
			part = normalizeProxyAddr(part)
			h, p, err := net.SplitHostPort(part)
			if err != nil || strings.TrimSpace(h) == "" || strings.ContainsAny(h, " \t/\\@") {
				return fmt.Errorf("invalid original proxy_server entry %q", part)
			}
			pn, perr := strconv.Atoi(p)
			if perr != nil || pn < 1 || pn > 65535 {
				return fmt.Errorf("invalid original proxy_server port %q", p)
			}
		}
	}
	if orig.HasProxyOverride {
		if len(orig.ProxyOverride) > 4096 || hasControlOrNewline(orig.ProxyOverride) {
			return errors.New("invalid original proxy_override characters or length")
		}
	}
	if orig.HasAutoConfigURL && orig.AutoConfigURL != "" {
		if len(orig.AutoConfigURL) > 2048 || hasControlOrNewline(orig.AutoConfigURL) {
			return errors.New("invalid original auto_config_url characters or length")
		}
		u, err := url.Parse(orig.AutoConfigURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("invalid original auto_config_url scheme or host")
		}
	}
	return nil
}

func setSystemProxyWithStore(store sysProxyRegistry, enable bool, httpProxyAddr, backupPath string) error {
	if enable {
		httpProxyAddr = strings.TrimSpace(httpProxyAddr)
		if httpProxyAddr == "" {
			return errors.New("http proxy address is empty")
		}
		// CL-03: Never write a non-loopback proxy address into Windows WinINET ProxyServer!
		if !isLoopbackHostPort(httpProxyAddr) {
			return fmt.Errorf("http proxy address %q must be a valid loopback host:port (127.0.0.1 / [::1] / localhost)", httpProxyAddr)
		}
		if backupPath != "" {
			var backup sysProxyBackupFile
			if existing, err := loadSysProxyBackup(backupPath); err == nil {
				// Preserve original pre-Aether settings if already backed up and DPAPI-verified.
				backup = existing
				backup.AppliedProxyServer = httpProxyAddr
			}
			if backup.AppliedProxyServer == "" {
				orig, err := store.Read()
				if err != nil {
					return fmt.Errorf("backup pre-existing system proxy: %w", err)
				}
				backup = sysProxyBackupFile{
					AppliedProxyServer: httpProxyAddr,
					Original:           orig,
				}
			}
			if err := saveSysProxyBackup(backupPath, backup); err != nil {
				return err
			}
		}

		// CL-16: Clear AutoConfigURL (PAC) and disable AutoDetect (WPAD) while Aether proxy is active
		// so WinINET cannot silently bypass ProxyServer via a pre-existing PAC script.
		applied := sysProxyRegState{
			ProxyEnable:      1,
			HasProxyEnable:   true,
			ProxyServer:      httpProxyAddr,
			HasProxyServer:   true,
			ProxyOverride:    defaultSysProxyOverride,
			HasProxyOverride: true,
			HasAutoConfigURL: false,
			AutoDetect:       0,
			HasAutoDetect:    true,
		}
		if err := store.Write(applied); err != nil {
			return err
		}
		store.Notify()
		return nil
	}

	// Disable: restore original backed-up settings when available and DPAPI-verified, then remove backup file.
	if backupPath != "" {
		if backup, err := loadSysProxyBackup(backupPath); err == nil {
			if err := store.Write(backup.Original); err != nil {
				return fmt.Errorf("restore system proxy backup: %w", err)
			}
			store.Notify()
			_ = os.Remove(backupPath)
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(backupPath)
		}
	}

	cur, err := store.Read()
	if err != nil {
		cur = sysProxyRegState{}
	}
	cur.ProxyEnable = 0
	cur.HasProxyEnable = true
	if err := store.Write(cur); err != nil {
		return err
	}
	store.Notify()
	return nil
}

// recoverStaleSystemProxyWithStore checks on startup for a leftover backup file from an unclean
// crash or a stale ProxyEnable=1 pointing at Aether's loopback HTTP proxy, and restores cleanly.
func recoverStaleSystemProxyWithStore(store sysProxyRegistry, backupPath, configuredHTTPAddr string) (bool, string, error) {
	cur, err := store.Read()
	if err != nil {
		return false, "", err
	}

	if backupPath != "" {
		if backup, lerr := loadSysProxyBackup(backupPath); lerr == nil {
			// If user explicitly switched to an unrelated active proxy server after a crash,
			// do not clobber their new active proxy — only clean up our stale backup file.
			if cur.HasProxyEnable && cur.ProxyEnable == 1 &&
				cur.ProxyServer != "" &&
				!matchesProxyServer(cur.ProxyServer, backup.AppliedProxyServer) &&
				!isStaleAetherProxyServer(cur.ProxyServer, configuredHTTPAddr) {
				_ = os.Remove(backupPath)
				return false, "", nil
			}
			if werr := store.Write(backup.Original); werr != nil {
				return false, "", fmt.Errorf("restore stale system proxy backup: %w", werr)
			}
			store.Notify()
			_ = os.Remove(backupPath)
			return true, "Восстановлены настройки Windows System Proxy после предыдущего аварийного завершения", nil
		} else if !errors.Is(lerr, os.ErrNotExist) {
			// Unsealed, wrong-owner, tampered, or malformed backup file: discard safely without restoring untrusted state (CL-03 / R2-CO-08).
			_ = os.Remove(backupPath)
		}
	}

	// No valid backup file: still recover if Windows is stuck pointing at Aether's stale loopback proxy.
	if cur.HasProxyEnable && cur.ProxyEnable == 1 && isStaleAetherProxyServer(cur.ProxyServer, configuredHTTPAddr) {
		stale := cur.ProxyServer
		cur.ProxyEnable = 0
		cur.HasProxyEnable = true
		if werr := store.Write(cur); werr != nil {
			return false, "", fmt.Errorf("disable stale system proxy: %w", werr)
		}
		store.Notify()
		return true, fmt.Sprintf("Отключён зависший Windows System Proxy (%s) после предыдущего запуска", stale), nil
	}

	return false, "", nil
}

// SetSystemProxy enables or disables the Windows WinINET HTTP proxy without a backup path.
func SetSystemProxy(enable bool, httpProxyAddr string) error {
	return setSystemProxyWithStore(winRegistryProxyStore{}, enable, httpProxyAddr, "")
}

// SetSystemProxyWithBackup enables or disables the Windows WinINET HTTP proxy, saving and
// restoring the user's pre-existing registry settings via backupPath (M-13 / Code-F-06 / CL-03 / CL-16).
func SetSystemProxyWithBackup(enable bool, httpProxyAddr, backupPath string) error {
	return setSystemProxyWithStore(winRegistryProxyStore{}, enable, httpProxyAddr, backupPath)
}

// RecoverStaleSystemProxy restores Windows System Proxy settings left behind by a prior crash.
func RecoverStaleSystemProxy(backupPath, configuredHTTPAddr string) (bool, string, error) {
	return recoverStaleSystemProxyWithStore(winRegistryProxyStore{}, backupPath, configuredHTTPAddr)
}
