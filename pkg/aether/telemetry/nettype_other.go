//go:build !windows

package telemetry

import (
	"net"
	"strings"
)

// DetectLocalNetType inspects active non-loopback interfaces on Unix/Linux/Android hosts.
// On Android, AetherVpnService overrides this explicitly via ConnectivityManager NetworkCapabilities.
func DetectLocalNetType() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "unknown"
	}
	hasWifi := false
	hasCell := false
	hasEth := false
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		nl := strings.ToLower(iface.Name)
		if strings.HasPrefix(nl, "tun") || strings.HasPrefix(nl, "docker") ||
			strings.HasPrefix(nl, "br-") || strings.HasPrefix(nl, "veth") ||
			strings.HasPrefix(nl, "virbr") || strings.HasPrefix(nl, "wg") {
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
		switch {
		case strings.HasPrefix(nl, "wlan") || strings.HasPrefix(nl, "wlp") || strings.HasPrefix(nl, "wifi"):
			hasWifi = true
		case strings.HasPrefix(nl, "rmnet") || strings.HasPrefix(nl, "ccmni") || strings.HasPrefix(nl, "wwan"):
			hasCell = true
		case strings.HasPrefix(nl, "eth") || strings.HasPrefix(nl, "enp") || strings.HasPrefix(nl, "eno") || strings.HasPrefix(nl, "ens"):
			hasEth = true
		}
	}
	if hasWifi {
		return "wifi"
	}
	if hasCell {
		return "cellular"
	}
	if hasEth {
		return "ethernet"
	}
	return "unknown"
}
