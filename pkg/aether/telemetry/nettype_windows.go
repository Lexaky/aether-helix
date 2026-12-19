//go:build windows

package telemetry

import (
	"net"
	"strings"
)

// DetectLocalNetType performs a lightweight, non-blocking inspection of active Windows network interfaces
// to distinguish Wi-Fi vs Ethernet for Stage-3 cross-network tagging (zero external commands).
func DetectLocalNetType() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "unknown"
	}
	hasWifi := false
	hasEth := false
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		nl := strings.ToLower(iface.Name)
		if strings.Contains(nl, "wintun") || strings.Contains(nl, "aether") ||
			strings.Contains(nl, "vethernet") || strings.Contains(nl, "wsl") ||
			strings.Contains(nl, "hyper-v") || strings.Contains(nl, "vmware") ||
			strings.Contains(nl, "virtualbox") || strings.Contains(nl, "tailscale") ||
			strings.Contains(nl, "wireguard") || strings.Contains(nl, "loopback") ||
			strings.Contains(nl, "bluetooth") {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil || len(addrs) == 0 {
			continue
		}
		hasGlobal := false
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() && !ipNet.IP.IsUnspecified() {
				hasGlobal = true
				break
			}
		}
		if !hasGlobal {
			continue
		}
		if strings.Contains(nl, "wi-fi") || strings.Contains(nl, "wifi") ||
			strings.Contains(nl, "wlan") || strings.Contains(nl, "wireless") ||
			strings.Contains(nl, "беспровод") {
			hasWifi = true
		} else if strings.Contains(nl, "ethernet") || strings.Contains(nl, "eth") ||
			strings.Contains(nl, "local area") || strings.Contains(nl, "en0") {
			hasEth = true
		}
	}
	if hasWifi && !hasEth {
		return "wifi"
	}
	if hasEth {
		return "ethernet"
	}
	if hasWifi {
		return "wifi"
	}
	return "unknown"
}
