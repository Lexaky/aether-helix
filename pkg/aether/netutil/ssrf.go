package netutil

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrSSRFBlocked is returned when SafeDialControl blocks an outbound dial to a loopback,
// private (RFC 1918 / ULA), link-local, cloud metadata (169.254.169.254), CGNAT, multicast,
// unspecified, IPv4-mapped IPv6, or local host interface IP address (RL-06).
var ErrSSRFBlocked = errors.New("ssrf: upstream dial to private/internal IP blocked")

// AllowPrivateForTest disables the SSRF IP filter ONLY when explicitly enabled by local
// loopback unit tests. Default is false (strict post-DNS SSRF protection enforced).
var AllowPrivateForTest atomic.Bool

var blockedUpstreamPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / Shared Address Space / Alibaba metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 3068 6to4 Relay Anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved + 255.255.255.255 broadcast
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
	netip.MustParsePrefix("::ffff:0:0/96"),   // RFC 4291 IPv4-mapped IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 SIIT IPv4-translated IPv6
	netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 Well-Known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:2::/48"),     // RFC 5180 IPv6 Benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // RFC 4843 ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // RFC 7343 ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 IPv4-encapsulating prefix
	netip.MustParsePrefix("3fff::/20"),       // RFC 9637 IPv6 Documentation
	netip.MustParsePrefix("fec0::/10"),       // Deprecated IPv6 site-local
}

const localIfIPRefreshInterval = 60 * time.Second

var localIfIPs = struct {
	mu        sync.RWMutex
	ips       map[netip.Addr]struct{}
	updatedAt time.Time
}{}

func snapshotLocalInterfaceIPs() map[netip.Addr]struct{} {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		var rawIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			rawIP = v.IP
		case *net.IPAddr:
			rawIP = v.IP
		}
		if rawIP == nil {
			continue
		}
		if ip, ok := netip.AddrFromSlice(rawIP); ok {
			out[ip.WithZone("").Unmap()] = struct{}{}
		}
	}
	return out
}

func isLocalInterfaceIP(addr netip.Addr) bool {
	clean := addr.WithZone("").Unmap()
	now := time.Now()
	localIfIPs.mu.RLock()
	fresh := localIfIPs.ips != nil && now.Sub(localIfIPs.updatedAt) < localIfIPRefreshInterval
	if fresh {
		_, hit := localIfIPs.ips[clean]
		localIfIPs.mu.RUnlock()
		return hit
	}
	localIfIPs.mu.RUnlock()

	refreshed := snapshotLocalInterfaceIPs()
	localIfIPs.mu.Lock()
	if refreshed != nil {
		localIfIPs.ips = refreshed
		localIfIPs.updatedAt = now
	}
	_, hit := localIfIPs.ips[clean]
	localIfIPs.mu.Unlock()
	return hit
}

// IsBlockedUpstreamIP returns true if addr resolves to a non-public, transitional,
// local host interface, or SSRF-sensitive IP range (loopback, RFC 1918, link-local,
// cloud metadata 169.254.169.254, ULA fc00::/7, CGNAT, multicast, unspecified, or
// IPv4-mapped IPv6 ::ffff:0:0/96).
func IsBlockedUpstreamIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Zone() != "" {
		return true
	}
	// Block all IPv4-mapped IPv6 (::ffff:0:0/96) prior to unmapping.
	if addr.Is4In6() {
		return true
	}
	for _, pfx := range blockedUpstreamPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	if isLocalInterfaceIP(addr) {
		return true
	}
	return false
}

var allowedUpstreamEndpoints = struct {
	mu  sync.RWMutex
	set map[netip.AddrPort]struct{}
}{}

// SetAllowedEndpoints configures an explicit comma-separated allowlist of exact ip:port
// endpoints (e.g. "203.0.113.10:9443") exempted from SSRF blocking while keeping all
// other local/private/metadata IPs and ports strictly blocked.
func SetAllowedEndpoints(csv string) error {
	raw := strings.TrimSpace(csv)
	if raw == "" {
		allowedUpstreamEndpoints.mu.Lock()
		allowedUpstreamEndpoints.set = nil
		allowedUpstreamEndpoints.mu.Unlock()
		return nil
	}
	next := make(map[netip.AddrPort]struct{})
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(p)
		if err != nil || !ap.IsValid() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Port() == 0 {
			return fmt.Errorf("invalid ssrf-allow-endpoint %q (expected exact ip:port)", p)
		}
		next[ap] = struct{}{}
	}
	allowedUpstreamEndpoints.mu.Lock()
	allowedUpstreamEndpoints.set = next
	allowedUpstreamEndpoints.mu.Unlock()
	return nil
}

// IsAllowedEndpoint reports whether exact addr:port is in the explicit SSRF allowlist.
func IsAllowedEndpoint(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
		return false
	}
	allowedUpstreamEndpoints.mu.RLock()
	_, ok := allowedUpstreamEndpoints.set[ap]
	allowedUpstreamEndpoints.mu.RUnlock()
	return ok
}

// SafeDialControl returns a net.Dialer.Control callback that validates the post-DNS
// resolved IP immediately prior to connect(2), blocking SSRF and DNS-rebinding attacks.
// When allowPrivate or AllowPrivateForTest is true, private/loopback IPs are permitted
// (intended strictly for local loopback unit tests).
func SafeDialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		if allowPrivate || AllowPrivateForTest.Load() {
			return nil
		}
		var addr netip.Addr
		if ap, err := netip.ParseAddrPort(address); err == nil {
			if IsAllowedEndpoint(ap) {
				return nil
			}
			addr = ap.Addr()
		} else {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
			}
			parsed, parseErr := netip.ParseAddr(host)
			if parseErr != nil {
				return fmt.Errorf("%w: invalid ip %q", ErrSSRFBlocked, host)
			}
			addr = parsed
		}
		if IsBlockedUpstreamIP(addr) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr.Unmap().String())
		}
		return nil
	}
}

// NewSafeNoMPTCPDialer returns a *net.Dialer with Multipath TCP explicitly disabled
// and post-DNS SafeDialControl attached (RL-06).
func NewSafeNoMPTCPDialer(timeout time.Duration, allowPrivate bool) *net.Dialer {
	d := &net.Dialer{
		Timeout: timeout,
		Control: SafeDialControl(allowPrivate),
	}
	d.SetMultipathTCP(false)
	return d
}
