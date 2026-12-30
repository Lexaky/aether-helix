package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/netutil"
)

const (
	winTunName                       = "AetherTUN"
	winTunMTU                 uint32 = 9000
	dnsMaxMsgSize                    = 9000
	defaultDNSTimeout                = 3 * time.Second
	mailCarrierDNSTimeout            = 18 * time.Second
	minDNSTTL                        = 15 * time.Second
	maxDNSTTL                        = 300 * time.Second
	maxDNSCacheItems                 = 4096
	dnsWriteTimeout                  = 2 * time.Second
	dnsIdleReadWindow                = 45 * time.Second
	dnsMaxConsecutiveTimeouts        = 3
	maxConcurrentDNS                 = 256

	maxDirectIPTableItems = 4096
	minDirectIPTTL        = 30 * time.Second
	maxDirectIPTTL        = 600 * time.Second
	maxClientHelloPeek    = 16384
	maxClientHelloRecords = 4
	sniPeekTimeout        = 200 * time.Millisecond
	udpSessionIdleTimeout = 30 * time.Second
)

// directTCPHalfCloseGrace bounds how long an idle half-closed direct TCP connection
// can linger after one direction sends FIN/EOF (M-24 / Code-F-14). Overridable in tests.
var directTCPHalfCloseGrace = 5 * time.Second

var directPipeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// formatTunWarning returns a user-visible warning when Windows TUN degraded to
// non-StrictRoute (SMHNR DNS leak risk) or IPv4-only mode (AAAA filtering active).
func formatTunWarning(strictRouteDisabled, ipv6Disabled bool) string {
	switch {
	case strictRouteDisabled && ipv6Disabled:
		return "ВНИМАНИЕ TUN: WFP StrictRoute недоступен (возможна утечка SMHNR DNS) и IPv6 отключён (IPv4-only, ответы AAAA фильтруются)"
	case strictRouteDisabled:
		return "ВНИМАНИЕ TUN: WFP StrictRoute недоступен — возможна утечка Windows SMHNR DNS через физический NIC"
	case ipv6Disabled:
		return "ВНИМАНИЕ TUN: IPv6 недоступен на хосте (режим IPv4-only, DNS-ответы AAAA фильтруются)"
	default:
		return ""
	}
}

var (
	// Use RFC 2544 benchmarking /30 for IPv4 so TUN never collides with RFC 1918 LAN subnets
	// (10/8, 172.16/12, 192.168/16) even on corporate networks.
	tunIPv4Prefix = netip.MustParsePrefix("198.18.0.1/30")
	tunIPv6Prefix = netip.MustParsePrefix("fdfe:dcba:9876::1/126")

	defaultDNSUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	// Domestic UDP fallback strictly for .ru/RU GeoDNS when encrypted Yandex DoT is unreachable.
	// Plaintext UDP/53 to 1.1.1.1/8.8.8.8 is removed to prevent MSK-IX UDP/53 hijacking (v8.2.4).
	defaultDirectDNSUpstreams = []string{"77.88.8.8:53", "77.88.8.1:53"}

	// Local/non-routable ranges always excluded so Windows loopback (Web UI, SOCKS5, HTTP),
	// link-local/APIPA, multicast, and broadcast never enter WinTun.
	alwaysExcludedIPv4 = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	alwaysExcludedIPv6 = []netip.Prefix{
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// Private / LAN / CGNAT / ULA ranges excluded from TUN routes when Split Tunneling is enabled.
	splitLANExcludedIPv4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	splitLANExcludedIPv6 = []netip.Prefix{
		netip.MustParsePrefix("fc00::/7"),
	}

	// Verified domestic RU IP prefixes permitted for DNS-learned Split-Tunnel MarkDirect (CL-04).
	// Prevents malicious .ru domains or spoofed DNS replies from poisoning directIPTable with
	// arbitrary foreign IPs, WebRTC STUN/TURN servers, or bogon/private ranges.
	domesticDirectPrefixes = []netip.Prefix{
		// Yandex (AS13238)
		netip.MustParsePrefix("5.255.192.0/18"),
		netip.MustParsePrefix("37.9.64.0/18"),
		netip.MustParsePrefix("37.140.128.0/18"),
		netip.MustParsePrefix("77.88.0.0/18"),
		netip.MustParsePrefix("87.250.224.0/19"),
		netip.MustParsePrefix("93.158.128.0/18"),
		netip.MustParsePrefix("95.108.128.0/17"),
		netip.MustParsePrefix("141.8.128.0/18"),
		netip.MustParsePrefix("178.154.128.0/17"),
		netip.MustParsePrefix("213.180.192.0/19"),
		netip.MustParsePrefix("2a02:6b8::/32"),
		// VK / Mail.ru (AS47541 / AS47764)
		netip.MustParsePrefix("79.137.128.0/17"),
		netip.MustParsePrefix("87.240.128.0/18"),
		netip.MustParsePrefix("94.100.176.0/20"),
		netip.MustParsePrefix("95.163.0.0/16"),
		netip.MustParsePrefix("95.213.0.0/16"),
		netip.MustParsePrefix("128.140.168.0/21"),
		netip.MustParsePrefix("185.16.148.0/22"),
		netip.MustParsePrefix("195.211.20.0/22"),
		netip.MustParsePrefix("217.20.144.0/20"),
		netip.MustParsePrefix("217.69.128.0/20"),
		netip.MustParsePrefix("2a00:1148::/32"),
		netip.MustParsePrefix("2a00:bdc0::/32"),
		// Sberbank / T-Bank / Alfa / VTB / NSPK
		netip.MustParsePrefix("194.54.14.0/24"),
		netip.MustParsePrefix("194.186.0.0/16"),
		netip.MustParsePrefix("91.194.226.0/23"),
		netip.MustParsePrefix("178.130.128.0/17"),
		netip.MustParsePrefix("185.71.76.0/22"),
		netip.MustParsePrefix("185.157.96.0/22"),
		netip.MustParsePrefix("193.200.10.0/24"),
		// Gosuslugi / Rostelecom / MSK-IX / RU Gov & Telecom
		netip.MustParsePrefix("195.208.0.0/16"),
		netip.MustParsePrefix("193.232.0.0/16"),
		netip.MustParsePrefix("213.59.0.0/16"),
		netip.MustParsePrefix("109.207.0.0/17"),
		netip.MustParsePrefix("188.254.0.0/16"),
		// Ozon / Wildberries / Avito / Selectel / Cloud.ru / Beget / Timeweb
		netip.MustParsePrefix("185.73.192.0/22"),
		netip.MustParsePrefix("185.119.56.0/22"),
		netip.MustParsePrefix("185.89.12.0/22"),
		netip.MustParsePrefix("185.177.92.0/22"),
		netip.MustParsePrefix("188.93.56.0/21"),
		netip.MustParsePrefix("91.226.136.0/22"),
		netip.MustParsePrefix("92.53.96.0/19"),
		netip.MustParsePrefix("5.101.152.0/21"),
		netip.MustParsePrefix("5.188.0.0/16"),
		netip.MustParsePrefix("45.130.212.0/22"),
		netip.MustParsePrefix("46.17.40.0/21"),
		netip.MustParsePrefix("81.177.0.0/16"),
		netip.MustParsePrefix("89.111.128.0/18"),
		netip.MustParsePrefix("90.156.128.0/17"),
		netip.MustParsePrefix("176.192.0.0/15"),
		netip.MustParsePrefix("178.248.232.0/21"),
		netip.MustParsePrefix("195.161.0.0/16"),
		netip.MustParsePrefix("212.193.0.0/16"),
		netip.MustParsePrefix("217.107.0.0/16"),
	}

	errDNSReset       = errors.New("dns tunnel reset")
	errDNSBadQuery    = errors.New("dns query malformed or too large")
	errDNSBadResponse = errors.New("dns response invalid or TXID mismatch")
)

const errMsgWinTunAdmin = "Для режима Windows TUN запустите aether-pc.exe от имени Администратора (и положите wintun.dll рядом с exe)"

// tunRouteExclusions holds the resolved server host routes and local/LAN exclusions
// computed BEFORE starting WinTun so outer Helix traffic never loops back into TUN.
type tunRouteExclusions struct {
	Inet4       []netip.Prefix
	Inet6       []netip.Prefix
	ServerAddrs []netip.Addr
}

// Contains reports whether addr falls inside any excluded IPv4 or IPv6 prefix.
func (e *tunRouteExclusions) Contains(addr netip.Addr) bool {
	if e == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		for _, pfx := range e.Inet4 {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, pfx := range e.Inet6 {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// buildTunRouteExclusions resolves cfg.ServerHost BEFORE enabling TUN and constructs
// Inet4RouteExcludeAddress / Inet6RouteExcludeAddress so outer Helix connections to the VPS
// and (when SplitTunnel is enabled) LAN/RFC1918 networks bypass WinTun cleanly.
func buildTunRouteExclusions(
	ctx context.Context,
	cfg core.Config,
	resolver func(ctx context.Context, host string) ([]netip.Addr, error),
) (*tunRouteExclusions, error) {
	host := strings.TrimSpace(cfg.ServerHost)
	if cfg.Carrier == core.CarrierMail {
		// In Whitelist Mail Drafts mode, all outer traffic goes strictly to the IMAP server
		// (e.g. imap.yandex.ru / imap.rambler.ru / imap.mail.ru), never to the foreign VPS IP.
		host = strings.TrimSpace(cfg.EffectiveMailIMAPHost())
	}
	if host == "" {
		return nil, errors.New("не указан адрес сервера (host / mail_imap_addr) — запуск Windows TUN отменён")
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")

	var resolved []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		resolved = []netip.Addr{ip.Unmap()}
	} else {
		if resolver == nil {
			resolver = func(rctx context.Context, h string) ([]netip.Addr, error) {
				if cfg.Carrier == core.CarrierMail {
					// Under Russian mobile whitelists, ISP system DNS resolves domestic mail servers
					// while foreign DoH (1.1.1.1/8.8.8.8) is blocked.
					if ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", h); err == nil && len(ips) > 0 {
						return ips, nil
					}
					return netutil.ResolveHostIPv4Secure(rctx, h, netutil.ForeignSecureDNSUpstreams, nil)
				}
				// Prefer IP-pinned encrypted DoH/DoT so MSK-IX UDP/53 hijacking cannot poison VPS/CDN hostnames!
				if ips, serr := netutil.ResolveHostIPv4Secure(rctx, h, netutil.ForeignSecureDNSUpstreams, nil); serr == nil && len(ips) > 0 {
					return ips, nil
				}
				return net.DefaultResolver.LookupNetIP(rctx, "ip", h)
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ips, err := resolver(rctx, host)
		if err != nil {
			return nil, fmt.Errorf("не удалось разрешить IP сервера %q до запуска TUN (защита от петли маршрутизации): %w", host, err)
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.IsValid() {
				resolved = append(resolved, ip)
			}
		}
	}
	// Compute ServerAddrs strictly from the outer carrier target (IMAP host in Mail mode, VPS host otherwise).
	out := &tunRouteExclusions{}
	seenAddr := make(map[netip.Addr]struct{}, len(resolved)+1)
	for _, ip := range resolved {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		if _, dup := seenAddr[ip]; dup {
			continue
		}
		seenAddr[ip] = struct{}{}
		out.ServerAddrs = append(out.ServerAddrs, ip)
		if ip.Is4() {
			out.Inet4 = append(out.Inet4, netip.PrefixFrom(ip, 32))
		} else {
			out.Inet6 = append(out.Inet6, netip.PrefixFrom(ip, 128))
		}
	}
	if len(out.ServerAddrs) == 0 {
		return nil, fmt.Errorf("сервер %q не вернул ни одного IP-адреса — запуск Windows TUN отменён во избежание петли маршрутизации", host)
	}
	// If Mail mode also has a literal VPS ServerHost configured, exclude it from WinTun routes too
	// (without adding it to ServerAddrs, which holds only IMAP server dial IPs).
	if cfg.Carrier == core.CarrierMail {
		if srvHost := strings.Trim(strings.TrimSpace(cfg.ServerHost), "[]"); srvHost != "" {
			if ip, err := netip.ParseAddr(srvHost); err == nil {
				ip = ip.Unmap()
				if ip.IsValid() {
					if _, dup := seenAddr[ip]; !dup {
						seenAddr[ip] = struct{}{}
						if ip.Is4() {
							out.Inet4 = append(out.Inet4, netip.PrefixFrom(ip, 32))
						} else {
							out.Inet6 = append(out.Inet6, netip.PrefixFrom(ip, 128))
						}
					}
				}
			}
		}
	}

	out.Inet4 = append(out.Inet4, alwaysExcludedIPv4...)
	out.Inet6 = append(out.Inet6, alwaysExcludedIPv6...)

	if cfg.SplitTunnel {
		out.Inet4 = append(out.Inet4, splitLANExcludedIPv4...)
		out.Inet6 = append(out.Inet6, splitLANExcludedIPv6...)

		// Also exclude user-specified literal DirectDomains IPs/CIDRs (bounded to /16+ for IPv4
		// and /32+ for IPv6, and never overriding ForceProxy CIDRs).
		sr := core.NewSplitRouter(cfg)
		for _, raw := range cfg.DirectDomains {
			s := strings.TrimSpace(strings.ToLower(raw))
			s = strings.TrimPrefix(s, "full:")
			s = strings.TrimPrefix(s, "domain:")
			if pfx, err := netip.ParsePrefix(s); err == nil {
				pfx = pfx.Masked()
				if pfx.Addr().Is4() && pfx.Bits() >= 16 && sr.MatchIP(pfx.Addr()) == core.RouteDirect {
					out.Inet4 = append(out.Inet4, pfx)
				} else if pfx.Addr().Is6() && pfx.Bits() >= 32 && sr.MatchIP(pfx.Addr()) == core.RouteDirect {
					out.Inet6 = append(out.Inet6, pfx)
				}
			} else if ip, err := netip.ParseAddr(s); err == nil {
				ip = ip.Unmap()
				if sr.MatchIP(ip) == core.RouteDirect {
					if ip.Is4() {
						out.Inet4 = append(out.Inet4, netip.PrefixFrom(ip, 32))
					} else {
						out.Inet6 = append(out.Inet6, netip.PrefixFrom(ip, 128))
					}
				}
			}
		}
	}

	out.Inet4 = dedupPrefixes(out.Inet4)
	out.Inet6 = dedupPrefixes(out.Inet6)
	return out, nil
}

func dedupPrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[netip.Prefix]struct{}, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		p = p.Masked()
		if !p.IsValid() {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// decideFlowAction implements packet-level flow judgment for Windows sing-tun:
//   - UDP/53 -> ActionHijackDNS (split-tunnel RU direct DNS + tunnel DNS-over-TCP)
//   - UDP/443 (QUIC) -> ActionReject (ICMP Port Unreachable -> <50ms browser TCP fallback)
//   - Other UDP -> ActionAccept when UDP relay is enabled, else ActionReject
//   - TCP, ICMPv4, ICMPv6 -> ActionAccept
func decideFlowAction(network uint8, dstPort uint16, udpRelayEnabled bool) tun.FlowAction {
	switch network {
	case uint8(header.UDPProtocolNumber):
		if dstPort == 53 {
			return tun.ActionHijackDNS
		}
		if dstPort == 443 {
			return tun.ActionReject
		}
		if udpRelayEnabled {
			return tun.ActionAccept
		}
		return tun.ActionReject
	case uint8(header.TCPProtocolNumber), uint8(header.ICMPv4ProtocolNumber), uint8(header.ICMPv6ProtocolNumber):
		return tun.ActionAccept
	default:
		return tun.ActionReject
	}
}

// decideTCPRoute evaluates Split Tunneling for an intercepted TUN TCP flow using
// ForceProxy IP checks, LAN/CIDR IP rules, optional TLS ClientHello SNI, and DNS-learned direct IPs.
func decideTCPRoute(sr *core.SplitRouter, directIPs *directIPTable, dstAddr netip.Addr, sni string) core.RouteAction {
	if sr == nil || !sr.Enabled() {
		return core.RouteProxy
	}
	dstAddr = dstAddr.Unmap()
	if sr.IsForceProxyIP(dstAddr) {
		return core.RouteProxy
	}
	if sr.MatchIP(dstAddr) == core.RouteDirect {
		return core.RouteDirect
	}
	if sni != "" {
		return sr.MatchDomain(sni)
	}
	if directIPs != nil && directIPs.Contains(dstAddr) {
		return core.RouteDirect
	}
	return core.RouteProxy
}

// isBogonOrNonPublicAddr reports whether addr is non-public (loopback, RFC1918, ULA, CGNAT,
// link-local, multicast, unspecified, or reserved) and must never enter DNS-learned directIPTable (CL-04).
func isBogonOrNonPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 0 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || (b[0] == 198 && (b[1] == 18 || b[1] == 19)) || b[0] >= 240 {
			return true
		}
	}
	return false
}

// isVerifiedDomesticDirectIP reports whether addr belongs to verified domestic RU prefixes
// (or an explicit user-configured public direct CIDR), blocking foreign/STUN/WebRTC poisoning (CL-04).
func isVerifiedDomesticDirectIP(addr netip.Addr, router *core.SplitRouter) bool {
	a := addr.Unmap()
	if isBogonOrNonPublicAddr(a) {
		return false
	}
	if router != nil && router.IsForceProxyIP(a) {
		return false
	}
	if router != nil && router.MatchIP(a) == core.RouteDirect {
		return true
	}
	for _, pfx := range domesticDirectPrefixes {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

// isBlockedDirectUDPPort rejects QUIC (443) and common STUN/TURN/WebRTC ports from bypassing
// the VPN via DNS-learned directIPTable entries (CL-04).
func isBlockedDirectUDPPort(port uint16) bool {
	if port == 443 || port == 3478 || port == 3479 || port == 5349 {
		return true
	}
	return port >= 19302 && port <= 19309
}

// decideUDPRoute evaluates Split Tunneling for a non-443/non-53 UDP destination.
func decideUDPRoute(sr *core.SplitRouter, directIPs *directIPTable, dstAddr netip.Addr) core.RouteAction {
	return decideUDPRoutePort(sr, directIPs, dstAddr, 0)
}

func decideUDPRoutePort(sr *core.SplitRouter, directIPs *directIPTable, dstAddr netip.Addr, dstPort uint16) core.RouteAction {
	if sr == nil || !sr.Enabled() || !dstAddr.IsValid() {
		return core.RouteProxy
	}
	dstAddr = dstAddr.Unmap()
	if sr.IsForceProxyIP(dstAddr) {
		return core.RouteProxy
	}
	if sr.MatchIP(dstAddr) == core.RouteDirect {
		return core.RouteDirect
	}
	if isBlockedDirectUDPPort(dstPort) {
		return core.RouteProxy
	}
	if directIPs != nil && directIPs.Contains(dstAddr) {
		return core.RouteDirect
	}
	return core.RouteProxy
}

// ---- DNS Cache & Wire Parsers ----

type dnsCacheEntry struct {
	resp       []byte
	expiresAt  time.Time
	authDirect bool // true only when resolved via authenticated encrypted direct DoT/DoH (CL-04)
}

type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	nowFn   func() time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[string]dnsCacheEntry, 512),
		nowFn:   time.Now,
	}
}

func (c *dnsCache) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func dnsCacheKey(q []byte) string {
	if len(q) <= 12 {
		return ""
	}
	i := 12
	var buf [280]byte
	out := buf[:0]
	steps := 0
	for i < len(q) {
		steps++
		if steps > 128 {
			return ""
		}
		l := int(q[i])
		if l == 0 {
			out = append(out, 0)
			i++
			break
		}
		if l&0xC0 == 0xC0 {
			if i+2 > len(q) || len(out)+2 > 255 {
				return ""
			}
			out = append(out, q[i], q[i+1])
			i += 2
			break
		}
		if l&0xC0 != 0 || l > 63 || i+1+l > len(q) || len(out)+1+l > 255 {
			return ""
		}
		out = append(out, byte(l))
		for j := 0; j < l; j++ {
			b := q[i+1+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			out = append(out, b)
		}
		i += 1 + l
	}
	if i+4 > len(q) {
		return ""
	}
	out = append(out, q[i:i+4]...)
	return string(out)
}

func skipDNSName(msg []byte, off int) (int, bool) {
	if off < 0 || off >= len(msg) {
		return 0, false
	}
	steps := 0
	for off < len(msg) {
		steps++
		if steps > 128 {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(msg) {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

func parseDNSMinTTL(resp []byte) (time.Duration, bool) {
	if len(resp) < 12 {
		return 0, false
	}
	if resp[2]&0x80 == 0 || resp[2]&0x02 != 0 || resp[3]&0x0F != 0 {
		return 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return 0, false
	}
	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return 0, false
		}
		off += 4
	}
	var minTTL uint32
	hasTTL := false
	for a := 0; a < anCount; a++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+10 > len(resp) {
			return 0, false
		}
		ttl := binary.BigEndian.Uint32(resp[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			return 0, false
		}
		off += rdLen
		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
	}
	if !hasTTL || minTTL == 0 {
		return 0, false
	}
	dur := time.Duration(minTTL) * time.Second
	if dur < minDNSTTL {
		dur = minDNSTTL
	}
	if dur > maxDNSTTL {
		dur = maxDNSTTL
	}
	return dur, true
}

func (c *dnsCache) get(query []byte) ([]byte, bool) {
	resp, _, hit := c.getWithMeta(query)
	return resp, hit
}

func (c *dnsCache) getWithMeta(query []byte) ([]byte, bool, bool) {
	k := dnsCacheKey(query)
	if k == "" {
		return nil, false, false
	}
	now := c.now()
	c.mu.RLock()
	ent, ok := c.entries[k]
	c.mu.RUnlock()
	if !ok || now.After(ent.expiresAt) || len(ent.resp) < 12 {
		return nil, false, false
	}
	out := append([]byte(nil), ent.resp...)
	out[0], out[1] = query[0], query[1]
	return out, ent.authDirect, true
}

func (c *dnsCache) put(query, resp []byte) {
	c.putWithMeta(query, resp, false)
}

func (c *dnsCache) putWithMeta(query, resp []byte, authDirect bool) {
	k := dnsCacheKey(query)
	if k == "" {
		return
	}
	ttl, ok := parseDNSMinTTL(resp)
	if !ok {
		return
	}
	now := c.now()
	c.mu.Lock()
	if len(c.entries) >= maxDNSCacheItems {
		for ek, ev := range c.entries {
			if now.After(ev.expiresAt) {
				delete(c.entries, ek)
			}
		}
		if len(c.entries) >= maxDNSCacheItems {
			for ek := range c.entries {
				delete(c.entries, ek)
				if len(c.entries) <= (maxDNSCacheItems*3)/4 {
					break
				}
			}
		}
	}
	c.entries[k] = dnsCacheEntry{
		resp:       append([]byte(nil), resp...),
		expiresAt:  now.Add(ttl),
		authDirect: authDirect,
	}
	c.mu.Unlock()
}

func (c *dnsCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func parseDNSQuestionName(msg []byte) string {
	if len(msg) <= 12 {
		return ""
	}
	if binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return ""
	}
	off := 12
	var b strings.Builder
	b.Grow(64)
	steps := 0
	for off < len(msg) {
		steps++
		if steps > 128 {
			return ""
		}
		l := int(msg[off])
		if l == 0 {
			return b.String()
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return ""
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if ptr < 12 || ptr >= len(msg) || ptr == off {
				return ""
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(msg) {
			return ""
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for i := 0; i < l; i++ {
			ch := msg[off+1+i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			b.WriteByte(ch)
		}
		if b.Len() > 255 {
			return ""
		}
		off += 1 + l
	}
	return ""
}

func extractDNSAnswerIPs(resp []byte) ([]netip.Addr, time.Duration) {
	if len(resp) < 12 {
		return nil, 0
	}
	if resp[2]&0x80 == 0 || resp[2]&0x02 != 0 || resp[3]&0x0F != 0 {
		return nil, 0
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return nil, 0
	}
	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return nil, 0
		}
		off += 4
	}
	var addrs []netip.Addr
	var minTTL uint32
	hasTTL := false
	for a := 0; a < anCount; a++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+10 > len(resp) {
			return addrs, clampDirectIPTTL(minTTL, hasTTL)
		}
		rrType := binary.BigEndian.Uint16(resp[off : off+2])
		rrClass := binary.BigEndian.Uint16(resp[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(resp[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			return addrs, clampDirectIPTTL(minTTL, hasTTL)
		}
		if rrClass == 1 {
			switch {
			case rrType == 1 && rdLen == 4:
				if addr, ok := netip.AddrFromSlice(resp[off : off+4]); ok {
					addrs = append(addrs, addr)
					if !hasTTL || ttl < minTTL {
						minTTL = ttl
						hasTTL = true
					}
				}
			case rrType == 28 && rdLen == 16:
				if addr, ok := netip.AddrFromSlice(resp[off : off+16]); ok {
					addrs = append(addrs, addr.Unmap())
					if !hasTTL || ttl < minTTL {
						minTTL = ttl
						hasTTL = true
					}
				}
			}
		}
		off += rdLen
	}
	return addrs, clampDirectIPTTL(minTTL, hasTTL)
}

func clampDirectIPTTL(minTTL uint32, hasTTL bool) time.Duration {
	if !hasTTL || minTTL == 0 {
		return minDirectIPTTL
	}
	d := time.Duration(minTTL) * time.Second
	if d < minDirectIPTTL {
		return minDirectIPTTL
	}
	if d > maxDirectIPTTL {
		return maxDirectIPTTL
	}
	return d
}

// isDNSAAAAQuery reports whether query is a standard IN/AAAA (type 28) DNS question.
func isDNSAAAAQuery(query []byte) bool {
	if len(query) < 12 || query[2]&0x80 != 0 {
		return false
	}
	if binary.BigEndian.Uint16(query[4:6]) == 0 {
		return false
	}
	off, ok := skipDNSName(query, 12)
	if !ok || off+4 > len(query) {
		return false
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	qclass := binary.BigEndian.Uint16(query[off+2 : off+4])
	return qtype == 28 && qclass == 1
}

// buildEmptyDNSNoErrorResponse synthesizes an RFC 4074 NODATA (NOERROR, ANCOUNT=0) reply
// preserving TXID, RD flag, and Question section — used to suppress AAAA queries when IPv6 TUN is disabled.
func buildEmptyDNSNoErrorResponse(query []byte) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	qdCount := int(binary.BigEndian.Uint16(query[4:6]))
	if qdCount == 0 {
		return nil, false
	}
	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(query, off)
		if !ok || off+4 > len(query) {
			return nil, false
		}
		off += 4
	}
	resp := make([]byte, off)
	copy(resp, query[:off])
	resp[2] = 0x80 | (query[2] & 0x01) // QR=1, Opcode=0, AA=0, TC=0, preserve RD
	resp[3] = 0x80                     // RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[4:6], uint16(qdCount))
	binary.BigEndian.PutUint16(resp[6:8], 0)   // ANCOUNT=0
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT=0
	return resp, true
}

// expandDNSName decompresses a DNS wire-format domain name starting at off into an
// uncompressed label sequence ending with 0x00, returning nextOff right after the field in msg.
func expandDNSName(msg []byte, off int) ([]byte, int, bool) {
	if off < 0 || off >= len(msg) {
		return nil, 0, false
	}
	var out []byte
	cur := off
	nextOff := -1
	steps := 0
	for cur < len(msg) {
		steps++
		if steps > 128 {
			return nil, 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			out = append(out, 0)
			if nextOff < 0 {
				nextOff = cur + 1
			}
			return out, nextOff, true
		}
		if l&0xC0 == 0xC0 {
			if cur+2 > len(msg) {
				return nil, 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr < 12 || ptr >= len(msg) || ptr == cur {
				return nil, 0, false
			}
			if nextOff < 0 {
				nextOff = cur + 2
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || cur+1+l > len(msg) || len(out)+1+l+1 > 255 {
			return nil, 0, false
		}
		out = append(out, msg[cur:cur+1+l]...)
		cur += 1 + l
	}
	return nil, 0, false
}

// isDNSSVCBOrHTTPSQuery reports whether query is an IN/SVCB (64) or IN/HTTPS (65) question (CL-13).
func isDNSSVCBOrHTTPSQuery(query []byte) bool {
	if len(query) < 12 || query[2]&0x80 != 0 {
		return false
	}
	if binary.BigEndian.Uint16(query[4:6]) == 0 {
		return false
	}
	off, ok := skipDNSName(query, 12)
	if !ok || off+4 > len(query) {
		return false
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	qclass := binary.BigEndian.Uint16(query[off+2 : off+4])
	return (qtype == 64 || qtype == 65) && qclass == 1
}

// stripSVCBIPv6Hint parses RFC 9460 SVCB (64) / HTTPS (65) RDATA and removes SvcParamKey 6 (ipv6hint)
// while preserving other parameters (alpn, ipv4hint, ech, etc.). Returns ok=false if RDATA is malformed (CL-13).
func stripSVCBIPv6Hint(msg []byte, rdataOff, rdLen int) (newRData []byte, stripped bool, ok bool) {
	end := rdataOff + rdLen
	if rdataOff < 0 || rdLen < 3 || end > len(msg) {
		return nil, false, false
	}
	priority := binary.BigEndian.Uint16(msg[rdataOff : rdataOff+2])
	targetName, nextOff, tok := expandDNSName(msg, rdataOff+2)
	if !tok || nextOff > end {
		return nil, false, false
	}
	out := make([]byte, 0, rdLen)
	out = append(out, msg[rdataOff:rdataOff+2]...)
	out = append(out, targetName...)
	if priority == 0 {
		// AliasMode carries no SvcParams.
		return out, false, true
	}
	off := nextOff
	for off < end {
		if off+4 > end {
			return nil, false, false
		}
		paramKey := binary.BigEndian.Uint16(msg[off : off+2])
		paramLen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		off += 4
		if off+paramLen > end {
			return nil, false, false
		}
		if paramKey == 6 { // RFC 9460 SvcParamKey 6 = ipv6hint
			stripped = true
			off += paramLen
			continue
		}
		out = binary.BigEndian.AppendUint16(out, paramKey)
		out = binary.BigEndian.AppendUint16(out, uint16(paramLen))
		out = append(out, msg[off:off+paramLen]...)
		off += paramLen
	}
	return out, stripped, true
}

// stripDNSAAAARecords removes all IN/AAAA (type 28) resource records AND strips SvcParamKey 6 (ipv6hint)
// from IN/SVCB (type 64) and IN/HTTPS (type 65) resource records without corrupting compression pointers (CL-13).
// Returns (resp, false) untouched if no AAAA or ipv6hint records exist.
func stripDNSAAAARecords(resp []byte) ([]byte, bool) {
	if len(resp) < 12 || resp[2]&0x80 == 0 {
		return resp, false
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	nsCount := int(binary.BigEndian.Uint16(resp[8:10]))
	arCount := int(binary.BigEndian.Uint16(resp[10:12]))

	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return resp, false
		}
		off += 4
	}
	qEnd := off

	// First pass: check whether any Answer, Authority, or Additional RR is IN/AAAA or SVCB/HTTPS with ipv6hint.
	hasIPv6Leak := false
	scanOff := qEnd
	totalRRs := anCount + nsCount + arCount
	for i := 0; i < totalRRs; i++ {
		var ok bool
		scanOff, ok = skipDNSName(resp, scanOff)
		if !ok || scanOff+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[scanOff : scanOff+2])
		rrClass := binary.BigEndian.Uint16(resp[scanOff+2 : scanOff+4])
		rdLen := int(binary.BigEndian.Uint16(resp[scanOff+8 : scanOff+10]))
		scanOff += 10
		if scanOff+rdLen > len(resp) {
			break
		}
		if rrClass == 1 {
			if rrType == 28 {
				hasIPv6Leak = true
				break
			}
			if rrType == 64 || rrType == 65 {
				_, stripped, valid := stripSVCBIPv6Hint(resp, scanOff, rdLen)
				if stripped || !valid {
					hasIPv6Leak = true
					break
				}
			}
		}
		scanOff += rdLen
	}
	if !hasIPv6Leak {
		return resp, false
	}

	// Second pass: rebuild header + Question + sanitized Answer RRs with decompressed names
	// so removing AAAA/ipv6hint records can never invalidate DNS compression pointers.
	out := make([]byte, 0, len(resp))
	out = append(out, resp[:qEnd]...)
	rrOff := qEnd
	var kept uint16
	for a := 0; a < anCount; a++ {
		owner, nextOff, ok := expandDNSName(resp, rrOff)
		if !ok || nextOff+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(resp[nextOff+2 : nextOff+4])
		ttl := binary.BigEndian.Uint32(resp[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(resp) {
			break
		}
		rrOff = rdataOff + rdLen

		if rrType == 28 && rrClass == 1 {
			continue
		}

		var rdata []byte
		switch rrType {
		case 64, 65: // SVCB, HTTPS — strip SvcParamKey 6 (ipv6hint), drop if malformed (CL-13)
			if rrClass == 1 {
				cleaned, _, valid := stripSVCBIPv6Hint(resp, rdataOff, rdLen)
				if !valid {
					continue
				}
				rdata = cleaned
			} else {
				rdata = resp[rdataOff : rdataOff+rdLen]
			}
		case 2, 5, 12: // NS, CNAME, PTR
			exp, _, ok := expandDNSName(resp, rdataOff)
			if !ok {
				continue
			}
			rdata = exp
		case 15: // MX
			if rdLen < 3 {
				continue
			}
			exp, _, ok := expandDNSName(resp, rdataOff+2)
			if !ok {
				continue
			}
			rdata = make([]byte, 0, 2+len(exp))
			rdata = append(rdata, resp[rdataOff:rdataOff+2]...)
			rdata = append(rdata, exp...)
		case 33: // SRV
			if rdLen < 7 {
				continue
			}
			exp, _, ok := expandDNSName(resp, rdataOff+6)
			if !ok {
				continue
			}
			rdata = make([]byte, 0, 6+len(exp))
			rdata = append(rdata, resp[rdataOff:rdataOff+6]...)
			rdata = append(rdata, exp...)
		case 6: // SOA
			mname, mNext, ok := expandDNSName(resp, rdataOff)
			if !ok {
				continue
			}
			rname, rNext, ok := expandDNSName(resp, mNext)
			if !ok || rNext+20 > rdataOff+rdLen {
				continue
			}
			rdata = make([]byte, 0, len(mname)+len(rname)+20)
			rdata = append(rdata, mname...)
			rdata = append(rdata, rname...)
			rdata = append(rdata, resp[rNext:rNext+20]...)
		default:
			rdata = resp[rdataOff : rdataOff+rdLen]
		}
		if len(rdata) > 65535 {
			continue
		}
		out = append(out, owner...)
		out = binary.BigEndian.AppendUint16(out, rrType)
		out = binary.BigEndian.AppendUint16(out, rrClass)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
		kept++
	}

	binary.BigEndian.PutUint16(out[6:8], kept)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out, true
}

// directIPTable tracks DNS-resolved IPs belonging to Split-Tunnel direct domains.
type directIPTable struct {
	mu      sync.RWMutex
	entries map[netip.Addr]time.Time
	nowFn   func() time.Time
}

func newDirectIPTable() *directIPTable {
	return &directIPTable{
		entries: make(map[netip.Addr]time.Time, 256),
		nowFn:   time.Now,
	}
}

func (t *directIPTable) now() time.Time {
	if t.nowFn != nil {
		return t.nowFn()
	}
	return time.Now()
}

func (t *directIPTable) MarkDirect(addrs []netip.Addr, ttl time.Duration, router *core.SplitRouter) {
	if t == nil || len(addrs) == 0 {
		return
	}
	if ttl < minDirectIPTTL {
		ttl = minDirectIPTTL
	}
	if ttl > maxDirectIPTTL {
		ttl = maxDirectIPTTL
	}
	now := t.now()
	exp := now.Add(ttl)

	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= maxDirectIPTableItems {
		for k, v := range t.entries {
			if now.After(v) {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= maxDirectIPTableItems {
			for k := range t.entries {
				delete(t.entries, k)
				if len(t.entries) <= (maxDirectIPTableItems*3)/4 {
					break
				}
			}
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if !isVerifiedDomesticDirectIP(a, router) {
			continue
		}
		t.entries[a] = exp
	}
}

func (t *directIPTable) Unmark(addrs []netip.Addr) {
	if t == nil || len(addrs) == 0 {
		return
	}
	t.mu.Lock()
	for _, a := range addrs {
		delete(t.entries, a.Unmap())
	}
	t.mu.Unlock()
}

func (t *directIPTable) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	now := t.now()
	t.mu.RLock()
	exp, ok := t.entries[addr]
	t.mu.RUnlock()
	return ok && !now.After(exp)
}

func (t *directIPTable) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.entries)
	t.mu.Unlock()
}

// directSecureDNSQueryWithDialer resolves Split-Tunnel direct domains via encrypted IP-pinned DoT/DoH
// bound strictly to the physical NIC (immune to MSK-IX plaintext UDP/53 hijacking).
func directSecureDNSQueryWithDialer(
	ctx context.Context,
	qname string,
	query []byte,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]byte, error) {
	resp, _, err := directSecureDNSQueryWithPolicy(ctx, qname, query, dialFn, true)
	return resp, err
}

// directSecureDNSQueryWithPolicy resolves Split-Tunnel direct domains and explicitly reports
// whether the response came from authenticated encrypted DoT/DoH (authenticated=true) vs
// unauthenticated plaintext UDP/53 fallback (authenticated=false, completely disabled when
// allowPlaintextFallback=false under StrictMode, CL-02 / CL-04).
func directSecureDNSQueryWithPolicy(
	ctx context.Context,
	qname string,
	query []byte,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	allowPlaintextFallback bool,
) (resp []byte, authenticated bool, err error) {
	if netutil.IsDomesticRUDomain(qname) {
		if resp, err := netutil.QueryWireSecureDNS(ctx, query, netutil.DomesticSecureDNSUpstreams, dialFn); err == nil {
			return resp, true, nil
		}
		if !allowPlaintextFallback {
			return nil, false, errors.New("strict mode: plaintext UDP/53 DNS fallback disabled")
		}
		resp, err := directUDPDNSQueryWithDialer(ctx, query, defaultDirectDNSUpstreams, dialFn)
		return resp, false, err
	}
	resp, err = netutil.QueryWireSecureDNS(ctx, query, netutil.ForeignSecureDNSUpstreams, dialFn)
	return resp, err == nil, err
}

// directUDPDNSQueryWithDialer performs a direct UDP DNS query using dialFn (which on Windows
// binds the socket to the physical default interface via IP_UNICAST_IF to prevent TUN loops).
func directUDPDNSQueryWithDialer(
	ctx context.Context,
	query []byte,
	upstreams []string,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]byte, error) {
	if len(query) < 12 || len(query) > dnsMaxMsgSize {
		return nil, errDNSBadQuery
	}
	if len(upstreams) == 0 {
		upstreams = defaultDirectDNSUpstreams
	}
	if dialFn == nil {
		d := net.Dialer{Timeout: 800 * time.Millisecond}
		dialFn = d.DialContext
	}
	var lastErr error
	for _, up := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		netName := "udp4"
		if host, _, err := net.SplitHostPort(up); err == nil {
			if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && ip.Is6() {
				netName = "udp6"
			}
		}
		c, err := dialFn(ctx, netName, up)
		if err != nil {
			lastErr = err
			continue
		}
		dl := time.Now().Add(900 * time.Millisecond)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = c.SetDeadline(dl)
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n < 12 || buf[0] != query[0] || buf[1] != query[1] || buf[2]&0x80 == 0 || buf[2]&0x02 != 0 {
			lastErr = errDNSBadResponse
			continue
		}
		return buf[:n], nil
	}
	if lastErr == nil {
		lastErr = io.ErrUnexpectedEOF
	}
	return nil, lastErr
}

// ---- Persistent Multiplexed DNS-over-TCP over Helix Tunnel ----

type dnsDeadlineConn interface {
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type dnsMuxConn struct {
	upstream     string
	conn         io.ReadWriteCloser
	readTimeout  time.Duration
	writeTimeout time.Duration
	txCh         chan []byte
	doneCh       chan struct{}
	closeOne     sync.Once

	pendingMu           sync.Mutex
	closed              bool
	nextTXID            uint16
	pending             map[uint16]chan []byte
	onDead              func(upstream string, mc *dnsMuxConn)
	consecutiveTimeouts atomic.Int32
}

func newDNSMuxConn(upstream string, conn io.ReadWriteCloser, onDead func(string, *dnsMuxConn)) *dnsMuxConn {
	return newDNSMuxConnWithTimeouts(upstream, conn, defaultDNSTimeout, dnsWriteTimeout, onDead)
}

func newDNSMuxConnWithTimeouts(upstream string, conn io.ReadWriteCloser, readTimeout, writeTimeout time.Duration, onDead func(string, *dnsMuxConn)) *dnsMuxConn {
	if readTimeout <= 0 {
		readTimeout = defaultDNSTimeout
	}
	if writeTimeout <= 0 {
		writeTimeout = dnsWriteTimeout
	}
	mc := &dnsMuxConn{
		upstream:     upstream,
		conn:         conn,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
		txCh:         make(chan []byte, 64),
		doneCh:       make(chan struct{}),
		pending:      make(map[uint16]chan []byte, 32),
		onDead:       onDead,
	}
	go mc.writeLoop()
	go mc.readLoop()
	return mc
}

func (mc *dnsMuxConn) close() {
	mc.closeOne.Do(func() {
		mc.pendingMu.Lock()
		mc.closed = true
		pending := mc.pending
		mc.pending = nil
		mc.pendingMu.Unlock()

		close(mc.doneCh)
		for _, ch := range pending {
			close(ch)
		}
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			_ = dc.SetDeadline(time.Unix(1, 0))
		}
		_ = mc.conn.Close()
		if mc.onDead != nil {
			mc.onDead(mc.upstream, mc)
		}
	})
}

func (mc *dnsMuxConn) writeLoop() {
	defer mc.close()
	for {
		select {
		case <-mc.doneCh:
			return
		case frame := <-mc.txCh:
			if dc, ok := mc.conn.(dnsDeadlineConn); ok {
				_ = dc.SetWriteDeadline(time.Now().Add(mc.writeTimeout))
			}
			if _, err := mc.conn.Write(frame); err != nil {
				return
			}
		}
	}
}

func (mc *dnsMuxConn) readLoop() {
	defer mc.close()
	var lenBuf [2]byte
	idleWin := dnsIdleReadWindow
	if w := mc.readTimeout * 4; w > idleWin {
		idleWin = w
	}
	for {
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			_ = dc.SetReadDeadline(time.Now().Add(idleWin))
		}
		if _, err := io.ReadFull(mc.conn, lenBuf[:]); err != nil {
			return
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > dnsMaxMsgSize {
			return
		}
		resp := make([]byte, respLen)
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			_ = dc.SetReadDeadline(time.Now().Add(mc.readTimeout))
		}
		if _, err := io.ReadFull(mc.conn, resp); err != nil {
			return
		}
		wireTXID := binary.BigEndian.Uint16(resp[:2])
		mc.consecutiveTimeouts.Store(0)
		mc.pendingMu.Lock()
		ch := mc.pending[wireTXID]
		if ch != nil {
			delete(mc.pending, wireTXID)
		}
		mc.pendingMu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
}

func (mc *dnsMuxConn) roundTrip(ctx context.Context, resetCh <-chan struct{}, query []byte) ([]byte, error) {
	respCh := make(chan []byte, 1)

	mc.pendingMu.Lock()
	if mc.closed {
		mc.pendingMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	var wireTXID uint16
	allocated := false
	for tries := 0; tries < 256; tries++ {
		mc.nextTXID++
		if mc.nextTXID == 0 {
			mc.nextTXID = 1
		}
		if _, exists := mc.pending[mc.nextTXID]; !exists {
			wireTXID = mc.nextTXID
			mc.pending[wireTXID] = respCh
			allocated = true
			break
		}
	}
	mc.pendingMu.Unlock()
	if !allocated {
		return nil, errors.New("dns mux txid table full")
	}

	cleanupPending := func() {
		mc.pendingMu.Lock()
		if mc.pending != nil {
			delete(mc.pending, wireTXID)
		}
		mc.pendingMu.Unlock()
	}

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	binary.BigEndian.PutUint16(frame[2:4], wireTXID)

	select {
	case mc.txCh <- frame:
	case <-mc.doneCh:
		cleanupPending()
		return nil, io.ErrClosedPipe
	case <-resetCh:
		cleanupPending()
		return nil, errDNSReset
	case <-ctx.Done():
		cleanupPending()
		return nil, ctx.Err()
	}

	select {
	case resp, ok := <-respCh:
		if !ok || len(resp) < 12 {
			return nil, io.ErrUnexpectedEOF
		}
		if binary.BigEndian.Uint16(resp[:2]) != wireTXID {
			return nil, errDNSBadResponse
		}
		resp[0], resp[1] = query[0], query[1]
		return resp, nil
	case <-mc.doneCh:
		cleanupPending()
		return nil, io.ErrUnexpectedEOF
	case <-resetCh:
		cleanupPending()
		return nil, errDNSReset
	case <-ctx.Done():
		cleanupPending()
		return nil, ctx.Err()
	}
}

type dnsDialCall struct {
	done   chan struct{}
	cancel context.CancelFunc
	mc     *dnsMuxConn
	err    error
}

type persistentDNSTunnel struct {
	dialFn    func(ctx context.Context, target string) (io.ReadWriteCloser, error)
	upstreams []string
	timeout   time.Duration

	mu      sync.Mutex
	conns   map[string]*dnsMuxConn
	dialing map[string]*dnsDialCall
	resetCh chan struct{}
	gen     atomic.Uint64
}

func newPersistentDNSTunnel(dialFn func(ctx context.Context, target string) (io.ReadWriteCloser, error), upstreams []string, timeout time.Duration) *persistentDNSTunnel {
	if len(upstreams) == 0 {
		upstreams = append([]string(nil), defaultDNSUpstreams...)
	} else {
		upstreams = append([]string(nil), upstreams...)
	}
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	return &persistentDNSTunnel{
		dialFn:    dialFn,
		upstreams: upstreams,
		timeout:   timeout,
		conns:     make(map[string]*dnsMuxConn, len(upstreams)),
		dialing:   make(map[string]*dnsDialCall, len(upstreams)),
		resetCh:   make(chan struct{}),
	}
}

// SetTimeout updates the per-query DNS tunnel timeout safely (e.g. 18s in Mail Drafts whitelist mode vs 3s direct).
func (d *persistentDNSTunnel) SetTimeout(timeout time.Duration) {
	if d == nil {
		return
	}
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	d.mu.Lock()
	changed := d.timeout != timeout
	d.timeout = timeout
	d.mu.Unlock()
	if changed {
		d.Reset()
	}
}

func (d *persistentDNSTunnel) currentTimeout() time.Duration {
	d.mu.Lock()
	t := d.timeout
	d.mu.Unlock()
	if t <= 0 {
		return defaultDNSTimeout
	}
	return t
}

func (d *persistentDNSTunnel) Reset() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.gen.Add(1)
	oldReset := d.resetCh
	d.resetCh = make(chan struct{})
	toClose := make([]*dnsMuxConn, 0, len(d.conns))
	for k, mc := range d.conns {
		toClose = append(toClose, mc)
		delete(d.conns, k)
	}
	toCancel := make([]context.CancelFunc, 0, len(d.dialing))
	for k, call := range d.dialing {
		if call != nil && call.cancel != nil {
			toCancel = append(toCancel, call.cancel)
		}
		delete(d.dialing, k)
	}
	d.mu.Unlock()

	close(oldReset)
	for _, cancel := range toCancel {
		cancel()
	}
	for _, mc := range toClose {
		mc.close()
	}
}

func (d *persistentDNSTunnel) detachConn(upstream string, mc *dnsMuxConn) {
	d.mu.Lock()
	if cur, ok := d.conns[upstream]; ok && cur == mc {
		delete(d.conns, upstream)
	}
	d.mu.Unlock()
}

func (d *persistentDNSTunnel) getOrDialConn(ctx context.Context, upstream string) (*dnsMuxConn, <-chan struct{}, error) {
	d.mu.Lock()
	resetCh := d.resetCh
	gen := d.gen.Load()
	if mc := d.conns[upstream]; mc != nil {
		d.mu.Unlock()
		return mc, resetCh, nil
	}
	if call := d.dialing[upstream]; call != nil {
		d.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, resetCh, call.err
			}
			return call.mc, resetCh, nil
		case <-resetCh:
			return nil, resetCh, errDNSReset
		case <-ctx.Done():
			return nil, resetCh, ctx.Err()
		}
	}
	curTimeout := d.timeout
	if curTimeout <= 0 {
		curTimeout = defaultDNSTimeout
	}
	dialBudget := curTimeout * 2
	if dialBudget < 2*time.Second {
		dialBudget = 2 * time.Second
	}
	maxDialBudget := 10 * time.Second
	if curTimeout > 5*time.Second {
		maxDialBudget = 30 * time.Second
	}
	if dialBudget > maxDialBudget {
		dialBudget = maxDialBudget
	}
	writeTimeout := dnsWriteTimeout
	if curTimeout/2 > writeTimeout {
		writeTimeout = curTimeout / 2
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), dialBudget)
	call := &dnsDialCall{
		done:   make(chan struct{}),
		cancel: dialCancel,
	}
	d.dialing[upstream] = call
	d.mu.Unlock()

	go func() {
		defer dialCancel()
		raw, err := d.dialFn(dialCtx, upstream)
		if err != nil {
			d.mu.Lock()
			if d.dialing[upstream] == call {
				delete(d.dialing, upstream)
			}
			d.mu.Unlock()
			call.err = err
			close(call.done)
			return
		}
		d.mu.Lock()
		if d.dialing[upstream] == call {
			delete(d.dialing, upstream)
		}
		if d.gen.Load() != gen || dialCtx.Err() != nil {
			d.mu.Unlock()
			_ = raw.Close()
			call.err = errDNSReset
			close(call.done)
			return
		}
		mc := newDNSMuxConnWithTimeouts(upstream, raw, curTimeout, writeTimeout, d.detachConn)
		d.conns[upstream] = mc
		d.mu.Unlock()

		call.mc = mc
		close(call.done)
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, resetCh, call.err
		}
		return call.mc, resetCh, nil
	case <-resetCh:
		return nil, resetCh, errDNSReset
	case <-ctx.Done():
		return nil, resetCh, ctx.Err()
	}
}

func (d *persistentDNSTunnel) QueryContext(parent context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > dnsMaxMsgSize {
		return nil, errDNSBadQuery
	}
	if d.dialFn == nil {
		return nil, errors.New("dns dialer not configured")
	}
	if parent == nil {
		parent = context.Background()
	}
	curTimeout := d.currentTimeout()
	ctx, cancel := context.WithTimeout(parent, curTimeout)
	defer cancel()

	var lastErr error
	nUp := len(d.upstreams)
	for idx, upstream := range d.upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dl, ok := ctx.Deadline()
		if !ok {
			dl = time.Now().Add(curTimeout)
		}
		rem := time.Until(dl)
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		remainingUpstreams := nUp - idx
		attemptBudget := rem
		if remainingUpstreams > 1 {
			share := rem / time.Duration(remainingUpstreams)
			if share < 400*time.Millisecond && rem > 400*time.Millisecond {
				share = 400 * time.Millisecond
			}
			primaryPct := time.Duration(45)
			if curTimeout >= 8*time.Second {
				primaryPct = 60
			}
			if idx == 0 && share < (curTimeout*primaryPct)/100 && rem > (curTimeout*primaryPct)/100 {
				share = (curTimeout * primaryPct) / 100
			}
			if share < attemptBudget {
				attemptBudget = share
			}
		}

		attemptCtx, attemptCancel := context.WithTimeout(ctx, attemptBudget)
		resp, err := d.queryUpstream(attemptCtx, upstream, query)
		attemptCancel()
		if err == nil {
			return resp, nil
		}
		lastErr = fmt.Errorf("upstream %s: %w", upstream, err)
		if errors.Is(err, errDNSReset) {
			return nil, errDNSReset
		}
	}
	if lastErr == nil {
		lastErr = io.ErrUnexpectedEOF
	}
	return nil, lastErr
}

func (d *persistentDNSTunnel) queryUpstream(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	mc, resetCh, err := d.getOrDialConn(ctx, upstream)
	if err != nil {
		return nil, err
	}
	resp, err := mc.roundTrip(ctx, resetCh, query)
	if err == nil {
		mc.consecutiveTimeouts.Store(0)
		return resp, nil
	}
	if errors.Is(err, errDNSReset) || errors.Is(err, context.Canceled) {
		return nil, err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if mc.consecutiveTimeouts.Add(1) >= dnsMaxConsecutiveTimeouts {
			mc.close()
		}
		return nil, err
	}
	mc.close()
	return nil, err
}

// ---- TLS ClientHello SNI Peek ----

type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixedConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func extractClientHelloSNI(data []byte) string {
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	// Reassemble up to maxClientHelloRecords consecutive TLS handshake records (handles fragmented PQ ClientHellos).
	var hs []byte
	pos := 0
	for rec := 0; rec < maxClientHelloRecords && pos+5 <= len(data); rec++ {
		if data[pos] != 0x16 || data[pos+1] != 0x03 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen <= 0 || pos+5+recLen > len(data) {
			break
		}
		chunk := data[pos+5 : pos+5+recLen]
		if rec == 0 && len(chunk) >= 4 && chunk[0] == 0x01 {
			hsLen := int(chunk[1])<<16 | int(chunk[2])<<8 | int(chunk[3])
			if 4+hsLen <= len(chunk) {
				hs = chunk
				break
			}
		}
		hs = append(hs, chunk...)
		pos += 5 + recLen
		if len(hs) >= 4 {
			if hs[0] != 0x01 {
				return ""
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen >= 38 && 4+hsLen <= len(hs) {
				break
			}
		}
	}
	if len(hs) < 42 || hs[0] != 0x01 {
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || 4+hsLen > len(hs) {
		return ""
	}
	body := hs[4 : 4+hsLen]
	off := 34
	if off >= len(body) {
		return ""
	}
	sidLen := int(body[off])
	off += 1 + sidLen
	if off+2 > len(body) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + csLen
	if off+1 > len(body) {
		return ""
	}
	cmLen := int(body[off])
	off += 1 + cmLen
	if off+2 > len(body) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		return ""
	}
	exts := body[off : off+extTotal]
	eOff := 0
	for eOff+4 <= len(exts) {
		extType := binary.BigEndian.Uint16(exts[eOff : eOff+2])
		extLen := int(binary.BigEndian.Uint16(exts[eOff+2 : eOff+4]))
		eOff += 4
		if eOff+extLen > len(exts) {
			return ""
		}
		if extType == 0x0000 {
			sniExt := exts[eOff : eOff+extLen]
			if len(sniExt) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(sniExt[0:2]))
			if 2+listLen > len(sniExt) {
				return ""
			}
			sOff := 2
			end := 2 + listLen
			for sOff+3 <= end {
				nameType := sniExt[sOff]
				nameLen := int(binary.BigEndian.Uint16(sniExt[sOff+1 : sOff+3]))
				sOff += 3
				if sOff+nameLen > end {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 && nameLen <= 255 {
					return strings.ToLower(string(sniExt[sOff : sOff+nameLen]))
				}
				sOff += nameLen
			}
			return ""
		}
		eOff += extLen
	}
	return ""
}

func peekClientHelloSNI(conn net.Conn, timeout time.Duration) (string, net.Conn, error) {
	if timeout <= 0 {
		timeout = sniPeekTimeout
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, maxClientHelloPeek)
	total := 0
	target := 5
	hsExpected := 0
	for total < len(buf) {
		if total >= target {
			// Check whether we already hold the full ClientHello across up to maxClientHelloRecords TLS records.
			pos := 0
			hsAvail := 0
			recs := 0
			done := false
			for recs < maxClientHelloRecords && pos+5 <= total {
				if buf[pos] != 0x16 || buf[pos+1] != 0x03 {
					done = true
					break
				}
				recLen := int(binary.BigEndian.Uint16(buf[pos+3 : pos+5]))
				if recLen <= 0 || pos+5+recLen > maxClientHelloPeek {
					done = true
					break
				}
				if pos+5+recLen > total {
					target = pos + 5 + recLen
					break
				}
				if recs == 0 && recLen >= 4 {
					if buf[pos+5] != 0x01 {
						done = true
						break
					}
					hsExpected = 4 + (int(buf[pos+6])<<16 | int(buf[pos+7])<<8 | int(buf[pos+8]))
				}
				hsAvail += recLen
				pos += 5 + recLen
				recs++
				if hsExpected > 0 && hsAvail >= hsExpected {
					done = true
					break
				}
				if pos+5 > total {
					target = pos + 5
				}
			}
			if done || recs >= maxClientHelloRecords || target > len(buf) {
				break
			}
		}
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
			if total >= 5 && (buf[0] != 0x16 || buf[1] != 0x03) {
				break
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if total == 0 {
				return "", conn, err
			}
			break
		}
	}
	if total == 0 {
		return "", conn, nil
	}
	peeked := append([]byte(nil), buf[:total]...)
	sni := extractClientHelloSNI(peeked)
	return sni, &prefixedConn{Conn: conn, prefix: peeked}, nil
}

// pipeConnsContext splices two net.Conns bidirectionally with clean TCP CloseWrite propagation,
// a 5-second idle half-close grace timeout (preventing goroutine/socket leaks on half-open peers,
// M-24 / Code-F-14), and immediate cancellation when ctx is done.
func pipeConnsContext(ctx context.Context, a, b net.Conn) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		_ = a.Close()
		_ = b.Close()
		return
	}

	grace := directTCPHalfCloseGrace
	if grace <= 0 {
		grace = 5 * time.Second
	}

	var (
		wg             sync.WaitGroup
		lastABProgress atomic.Int64
		lastBAProgress atomic.Int64
		graceMu        sync.Mutex
		graceTimer     *time.Timer
		finished       bool
	)
	nowNs := time.Now().UnixNano()
	lastABProgress.Store(nowNs)
	lastBAProgress.Store(nowNs)

	stop := context.AfterFunc(ctx, func() {
		graceMu.Lock()
		finished = true
		if graceTimer != nil {
			graceTimer.Stop()
			graceTimer = nil
		}
		graceMu.Unlock()
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	scheduleHalfCloseGuard := func(otherProgress *atomic.Int64) {
		if ctx.Err() != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		graceMu.Lock()
		defer graceMu.Unlock()
		if finished || graceTimer != nil {
			return
		}
		var check func()
		check = func() {
			graceMu.Lock()
			if finished {
				graceMu.Unlock()
				return
			}
			idle := time.Since(time.Unix(0, otherProgress.Load()))
			if idle < grace && ctx.Err() == nil {
				graceTimer = time.AfterFunc(grace-idle, check)
				graceMu.Unlock()
				return
			}
			graceMu.Unlock()
			_ = a.Close()
			_ = b.Close()
		}
		graceTimer = time.AfterFunc(grace, check)
	}

	cp := func(dst, src net.Conn, myProgress, otherProgress *atomic.Int64) {
		defer wg.Done()
		bp := directPipeBufPool.Get().(*[]byte)
		buf := *bp
		for {
			nr, rerr := src.Read(buf)
			if nr > 0 {
				myProgress.Store(time.Now().UnixNano())
				nw, werr := dst.Write(buf[:nr])
				if nw > 0 {
					myProgress.Store(time.Now().UnixNano())
				}
				if werr != nil || nw != nr {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		directPipeBufPool.Put(bp)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		scheduleHalfCloseGuard(otherProgress)
	}

	wg.Add(2)
	go cp(b, a, &lastABProgress, &lastBAProgress)
	go cp(a, b, &lastBAProgress, &lastABProgress)
	wg.Wait()

	graceMu.Lock()
	finished = true
	if graceTimer != nil {
		graceTimer.Stop()
		graceTimer = nil
	}
	graceMu.Unlock()
	_ = a.Close()
	_ = b.Close()
}
