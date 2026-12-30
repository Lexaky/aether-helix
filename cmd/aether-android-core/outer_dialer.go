package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/netutil"
)

var (
	errOuterDNSBogonOnly        = errors.New("outer dns returned only non-public/bogon addresses")
	errOuterDNSStrictModeFailed = errors.New("strict mode: encrypted outer dns failed and plaintext fallback is disabled")
)

const (
	outerDNSCacheTTL   = 60 * time.Second
	outerDNSMaxEntries = 128
)

type cachedOuterIPs struct {
	ips       []netip.Addr
	expiresAt time.Time
}

// androidOuterDialer resolves outer tunnel hostnames (such as imap.yandex.ru, imap.rambler.ru,
// imap.mail.ru, or CDN XHTTP domains) without relying on /etc/resolv.conf, which does not exist
// on Android under CGO_ENABLED=0.
//
// Resolution cascade (CL-12 hardened):
//   - Non-RU hostnames:
//     1. IP-pinned encrypted foreign DoH/DoT FIRST (never leaks VPN hostname to plaintext ISP UDP/53
//        or Yandex 77.88.8.8:53!)
//     2. Underlying Android LinkProperties system DNS fallback (if encrypted DoH/DoT is blocked)
//     3. Standard Go net.DefaultResolver fallback
//   - Domestic RU hostnames (e.g. imap.yandex.ru):
//     1. IP-pinned encrypted Yandex DoT (77.88.8.8:853) FIRST
//     2. Underlying Android LinkProperties system DNS
//     3. Domestic UDP fallback (77.88.8.8:53)
//     4. Standard Go net.DefaultResolver fallback
// All resolved IPs for non-localhost endpoints are filtered to reject loopback/RFC1918/bogon sinkholes.
type androidOuterDialer struct {
	mu             sync.RWMutex
	systemDNS      []string
	strictMode     bool
	cache          map[string]cachedOuterIPs
	secureLookupFn func(ctx context.Context, host string, upstreams []netutil.SecureDNSUpstream) ([]netip.Addr, error)
	udpLookupFn    func(ctx context.Context, host string, servers []string) []netip.Addr
}

func newAndroidOuterDialer() *androidOuterDialer {
	return &androidOuterDialer{
		cache: make(map[string]cachedOuterIPs, 16),
	}
}

// SetStrictMode toggles StrictMode on the Android outer dialer (R2-CO-03).
// When true, ALL plaintext ISP UDP/53 and net.DefaultResolver fallbacks are disabled fail-closed.
func (d *androidOuterDialer) SetStrictMode(enabled bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.strictMode != enabled {
		d.strictMode = enabled
		if enabled {
			clear(d.cache)
		}
	}
	d.mu.Unlock()
}

func (d *androidOuterDialer) isStrictMode() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	v := d.strictMode
	d.mu.RUnlock()
	return v
}

// SetSystemDNS updates the list of underlying Android network DNS servers (IPv4 or IPv6).
func (d *androidOuterDialer) SetSystemDNS(raw []string) {
	if d == nil {
		return
	}
	norm := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		var hostPort string
		if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			hostPort = net.JoinHostPort(ip.String(), "53")
		} else if h, p, err := net.SplitHostPort(s); err == nil {
			if ip, err2 := netip.ParseAddr(strings.Trim(h, "[]")); err2 == nil {
				ip = ip.Unmap()
				if ip.IsLoopback() || ip.IsUnspecified() {
					continue
				}
				if p == "" {
					p = "53"
				}
				hostPort = net.JoinHostPort(ip.String(), p)
			}
		}
		if hostPort == "" {
			continue
		}
		if _, dup := seen[hostPort]; dup {
			continue
		}
		seen[hostPort] = struct{}{}
		norm = append(norm, hostPort)
	}
	d.mu.Lock()
	changed := len(norm) != len(d.systemDNS)
	if !changed {
		for i := range norm {
			if norm[i] != d.systemDNS[i] {
				changed = true
				break
			}
		}
	}
	d.systemDNS = norm
	if changed {
		clear(d.cache)
	}
	d.mu.Unlock()
}

func (d *androidOuterDialer) ClearCache() {
	if d == nil {
		return
	}
	d.mu.Lock()
	clear(d.cache)
	d.mu.Unlock()
}

func (d *androidOuterDialer) getSystemDNS() []string {
	d.mu.RLock()
	out := append([]string(nil), d.systemDNS...)
	d.mu.RUnlock()
	return out
}

func (d *androidOuterDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return netutil.NewNoMPTCPDialer(12 * time.Second).DialContext(ctx, network, addr)
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if ip, perr := netip.ParseAddr(cleanHost); perr == nil {
		return netutil.NewNoMPTCPDialer(12*time.Second).DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}

	ips, rerr := d.resolveHost(ctx, cleanHost)
	if errors.Is(rerr, errOuterDNSBogonOnly) || errors.Is(rerr, errOuterDNSStrictModeFailed) {
		return nil, fmt.Errorf("outer dial %s rejected: %w", addr, rerr)
	}
	if rerr != nil || len(ips) == 0 {
		if d.isStrictMode() {
			return nil, fmt.Errorf("outer dial %s rejected under strict_mode: %w", addr, errOuterDNSStrictModeFailed)
		}
		// Last-resort fallback to standard Go dialer (covers /etc/hosts or standard Linux environments).
		return netutil.NewNoMPTCPDialer(12 * time.Second).DialContext(ctx, network, addr)
	}

	// Prefer IPv4 first on Android cellular/Wi-Fi, falling back cleanly to IPv6.
	ordered := orderIPsV4First(ips)
	if len(ordered) > 4 {
		ordered = ordered[:4]
	}
	var lastErr error
	for idx, ip := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(ordered) > 1 && idx < len(ordered)-1 {
			attemptCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		conn, derr := netutil.NewNoMPTCPDialer(10*time.Second).DialContext(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("outer dial %s: no reachable IP", addr)
	}
	return nil, lastErr
}

// filterPublicOuterIPs drops loopback, RFC1918, ULA, link-local, CGNAT, multicast, and bogon
// responses returned by hijacked/captive-portal resolvers for public VPN endpoints (CL-12).
func filterPublicOuterIPs(raw []netip.Addr) []netip.Addr {
	if len(raw) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	for _, a := range raw {
		a = a.Unmap()
		if isBogonOrNonPublicAddr(a) {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

func (d *androidOuterDialer) resolveSecure(ctx context.Context, host string, upstreams []netutil.SecureDNSUpstream) ([]netip.Addr, error) {
	if d.secureLookupFn != nil {
		return d.secureLookupFn(ctx, host, upstreams)
	}
	return netutil.ResolveHostIPv4Secure(ctx, host, upstreams, nil)
}

func (d *androidOuterDialer) resolveUDP(ctx context.Context, host string, servers []string) []netip.Addr {
	if d.udpLookupFn != nil {
		return d.udpLookupFn(ctx, host, servers)
	}
	return resolveHostViaUDPServers(ctx, host, servers)
}

func (d *androidOuterDialer) resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return nil, fmt.Errorf("empty host")
	}
	if key == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	now := time.Now()
	d.mu.RLock()
	if ent, ok := d.cache[key]; ok && now.Before(ent.expiresAt) && len(ent.ips) > 0 {
		ips := append([]netip.Addr(nil), ent.ips...)
		d.mu.RUnlock()
		return ips, nil
	}
	d.mu.RUnlock()

	var (
		ips          []netip.Addr
		sawBogonOnly bool
	)
	accept := func(raw []netip.Addr) bool {
		if len(raw) == 0 {
			return false
		}
		filtered := filterPublicOuterIPs(raw)
		if len(filtered) > 0 {
			ips = filtered
			return true
		}
		sawBogonOnly = true
		return false
	}

	strict := d.isStrictMode()
	sysDNS := d.getSystemDNS()
	if netutil.IsDomesticRUDomain(key) {
		// Domestic RU hostnames (e.g. imap.yandex.ru): encrypted Yandex DoT first, then sysDNS/domestic UDP
		// (R2-CO-03: plaintext UDP/53 fallback completely disabled under strict_mode).
		dctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		res, err := d.resolveSecure(dctx, key, netutil.DomesticSecureDNSUpstreams)
		cancel()
		if (err != nil || !accept(res)) && !strict {
			if len(sysDNS) > 0 {
				accept(d.resolveUDP(ctx, key, sysDNS))
			}
			if len(ips) == 0 {
				accept(d.resolveUDP(ctx, key, defaultDirectDNSUpstreams))
			}
		}
	} else {
		// CL-12 + R2-CO-03: Non-RU hostnames MUST query encrypted foreign DoH/DoT FIRST, NEVER fall back
		// to Yandex plaintext UDP/53, and under strict_mode NEVER fall back to plaintext ISP sysDNS.
		fctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		res, err := d.resolveSecure(fctx, key, netutil.ForeignSecureDNSUpstreams)
		cancel()
		if (err != nil || !accept(res)) && !strict {
			if len(sysDNS) > 0 {
				accept(d.resolveUDP(ctx, key, sysDNS))
			}
		}
	}

	if len(ips) == 0 && !strict {
		lctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		res, err := net.DefaultResolver.LookupNetIP(lctx, "ip", key)
		cancel()
		if err == nil && len(res) > 0 {
			accept(res)
		}
	}

	if len(ips) == 0 {
		if sawBogonOnly {
			return nil, fmt.Errorf("android outer dns lookup %s: %w", key, errOuterDNSBogonOnly)
		}
		if strict {
			return nil, fmt.Errorf("android outer dns lookup %s: %w", key, errOuterDNSStrictModeFailed)
		}
		return nil, fmt.Errorf("android outer dns lookup %s failed", key)
	}

	d.mu.Lock()
	if len(d.cache) >= outerDNSMaxEntries {
		clear(d.cache)
	}
	d.cache[key] = cachedOuterIPs{
		ips:       append([]netip.Addr(nil), ips...),
		expiresAt: time.Now().Add(outerDNSCacheTTL),
	}
	d.mu.Unlock()
	return ips, nil
}

func resolveHostViaUDPServers(ctx context.Context, host string, servers []string) []netip.Addr {
	if len(servers) == 0 {
		return nil
	}
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{}, 4)
	for _, qtype := range []uint16{1, 28} { // A first, then AAAA if A returned nothing
		if qtype == 28 && len(out) > 0 {
			break
		}
		q, err := netutil.BuildDNSQuery(host, qtype)
		if err != nil {
			continue
		}
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := directUDPDNSQuery(qctx, q, servers)
		cancel()
		if err != nil {
			continue
		}
		addrs, err := netutil.ParseDNSResponseIPs(resp)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			a = a.Unmap()
			if !a.IsValid() {
				continue
			}
			if _, dup := seen[a]; dup {
				continue
			}
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func orderIPsV4First(ips []netip.Addr) []netip.Addr {
	v4 := make([]netip.Addr, 0, len(ips))
	v6 := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}
