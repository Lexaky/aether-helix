package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/netutil"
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
// Resolution cascade:
//  1. Active Android underlying Wi-Fi/LTE operator DNS servers (passed from LinkProperties.getDnsServers())
//  2. IP-pinned encrypted Yandex DoT (77.88.8.8:853) + domestic UDP fallback (77.88.8.8:53)
//  3. IP-pinned encrypted foreign DoH/DoT (for non-RU domains)
//  4. Standard Go net.DefaultResolver fallback
type androidOuterDialer struct {
	mu        sync.RWMutex
	systemDNS []string
	cache     map[string]cachedOuterIPs
}

func newAndroidOuterDialer() *androidOuterDialer {
	return &androidOuterDialer{
		cache: make(map[string]cachedOuterIPs, 16),
	}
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
	if rerr != nil || len(ips) == 0 {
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

	var ips []netip.Addr
	sysDNS := d.getSystemDNS()
	if len(sysDNS) > 0 {
		ips = resolveHostViaUDPServers(ctx, key, sysDNS)
	}

	if len(ips) == 0 {
		if netutil.IsDomesticRUDomain(key) {
			dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if res, err := netutil.ResolveHostIPv4Secure(dctx, key, netutil.DomesticSecureDNSUpstreams, nil); err == nil && len(res) > 0 {
				ips = res
			}
			cancel()
			if len(ips) == 0 {
				ips = resolveHostViaUDPServers(ctx, key, defaultDirectDNSUpstreams)
			}
		} else {
			fctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if res, err := netutil.ResolveHostIPv4Secure(fctx, key, netutil.ForeignSecureDNSUpstreams, nil); err == nil && len(res) > 0 {
				ips = res
			}
			cancel()
			if len(ips) == 0 {
				dctx, cancel2 := context.WithTimeout(ctx, 3*time.Second)
				if res, err := netutil.ResolveHostIPv4Secure(dctx, key, netutil.DomesticSecureDNSUpstreams, nil); err == nil && len(res) > 0 {
					ips = res
				}
				cancel2()
			}
			if len(ips) == 0 {
				ips = resolveHostViaUDPServers(ctx, key, defaultDirectDNSUpstreams)
			}
		}
	}

	if len(ips) == 0 {
		lctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		res, err := net.DefaultResolver.LookupNetIP(lctx, "ip", key)
		cancel()
		if err == nil && len(res) > 0 {
			for _, a := range res {
				ips = append(ips, a.Unmap())
			}
		}
	}

	if len(ips) == 0 {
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
