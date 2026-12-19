//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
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

	// Full RFC 1918 (10/8, 172.16/12 -> 172.16..172.31, 192.168/16) + loopback + local bypasses (M-13).
	defaultSysProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

// sysProxyRegState captures the WinINET Internet Settings registry values managed by Aether.
type sysProxyRegState struct {
	ProxyEnable      uint32 `json:"proxy_enable"`
	HasProxyEnable   bool   `json:"has_proxy_enable"`
	ProxyServer      string `json:"proxy_server"`
	HasProxyServer   bool   `json:"has_proxy_server"`
	ProxyOverride    string `json:"proxy_override"`
	HasProxyOverride bool   `json:"has_proxy_override"`
}

// sysProxyBackupFile is persisted atomically as sysproxy_backup.json before enabling Aether's
// Windows System Proxy so disable/shutdown or crash-recovery restores the user's prior settings.
type sysProxyBackupFile struct {
	AppliedProxyServer string           `json:"applied_proxy_server"`
	Original           sysProxyRegState `json:"original"`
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

func normalizeProxyAddr(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	return s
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

func isLoopbackHostPort(addr string) bool {
	h, p, err := net.SplitHostPort(normalizeProxyAddr(addr))
	if err != nil || p == "" {
		return false
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Unmap().IsLoopback()
}

// isStaleAetherProxyServer reports whether regProxyServer points to Aether's local HTTP proxy
// (either the configured loopback HTTPAddr or Aether's default 127.0.0.1:10809).
func isStaleAetherProxyServer(regProxyServer, configuredHTTPAddr string) bool {
	if configuredHTTPAddr != "" && isLoopbackHostPort(configuredHTTPAddr) && matchesProxyServer(regProxyServer, configuredHTTPAddr) {
		return true
	}
	return matchesProxyServer(regProxyServer, "127.0.0.1:10809")
}

func setSystemProxyWithStore(store sysProxyRegistry, enable bool, httpProxyAddr, backupPath string) error {
	if enable {
		if strings.TrimSpace(httpProxyAddr) == "" {
			return errors.New("http proxy address is empty")
		}
		if backupPath != "" {
			var backup sysProxyBackupFile
			if raw, err := os.ReadFile(backupPath); err == nil {
				if json.Unmarshal(raw, &backup) == nil {
					// Preserve original pre-Aether settings if already backed up.
					backup.AppliedProxyServer = httpProxyAddr
				} else {
					backup = sysProxyBackupFile{}
				}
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
			b, err := json.MarshalIndent(backup, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal system proxy backup: %w", err)
			}
			if err := writeFileAtomic(backupPath, b, 0600); err != nil {
				return fmt.Errorf("save system proxy backup %s: %w", backupPath, err)
			}
		}

		applied := sysProxyRegState{
			ProxyEnable:      1,
			HasProxyEnable:   true,
			ProxyServer:      httpProxyAddr,
			HasProxyServer:   true,
			ProxyOverride:    defaultSysProxyOverride,
			HasProxyOverride: true,
		}
		if err := store.Write(applied); err != nil {
			return err
		}
		store.Notify()
		return nil
	}

	// Disable: restore original backed-up settings when available and remove backup file.
	if backupPath != "" {
		if raw, err := os.ReadFile(backupPath); err == nil {
			var backup sysProxyBackupFile
			if json.Unmarshal(raw, &backup) == nil {
				if err := store.Write(backup.Original); err != nil {
					return fmt.Errorf("restore system proxy backup: %w", err)
				}
				store.Notify()
				_ = os.Remove(backupPath)
				return nil
			}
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
		if raw, rerr := os.ReadFile(backupPath); rerr == nil {
			var backup sysProxyBackupFile
			if json.Unmarshal(raw, &backup) == nil {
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
			}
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
// restoring the user's pre-existing registry settings via backupPath (M-13 / Code-F-06).
func SetSystemProxyWithBackup(enable bool, httpProxyAddr, backupPath string) error {
	return setSystemProxyWithStore(winRegistryProxyStore{}, enable, httpProxyAddr, backupPath)
}

// RecoverStaleSystemProxy restores Windows System Proxy settings left behind by a prior crash.
func RecoverStaleSystemProxy(backupPath, configuredHTTPAddr string) (bool, string, error) {
	return recoverStaleSystemProxyWithStore(winRegistryProxyStore{}, backupPath, configuredHTTPAddr)
}
