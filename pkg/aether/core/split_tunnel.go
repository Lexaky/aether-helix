package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ErrOverbroadSplitRule is returned when a direct_domains rule is a catch-all or overbroad CIDR
// that would bypass the VPN tunnel for broad public internet ranges (CO-01 / CL-03).
var ErrOverbroadSplitRule = errors.New("overbroad direct_domains rule rejected")

// ValidateDirectDomainRule validates a single user/URI-supplied direct_domains entry (CO-01).
// Rejects catch-alls (".", "*", "*."), wildcard-bearing labels, single-label TLD catch-alls ("com", "net"),
// unspecified IPs ("0.0.0.0", "::"), IPv4 CIDRs broader than /16, and IPv6 CIDRs broader than /32.
func ValidateDirectDomainRule(raw string) error {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if trimmed == "" {
		return fmt.Errorf("%w: empty rule", ErrOverbroadSplitRule)
	}
	s := strings.TrimPrefix(trimmed, "domain:")
	s = strings.TrimPrefix(s, "full:")
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == "*" || s == "*." {
		return fmt.Errorf("%w: catch-all rule %q", ErrOverbroadSplitRule, raw)
	}
	s = strings.TrimPrefix(s, "*.")
	if strings.Contains(s, "*") {
		return fmt.Errorf("%w: wildcard rule %q", ErrOverbroadSplitRule, raw)
	}
	s = strings.TrimLeft(s, ".")
	s = strings.TrimRight(s, ".")
	if s == "" {
		return fmt.Errorf("%w: catch-all rule %q", ErrOverbroadSplitRule, raw)
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("%w: whitespace in rule %q", ErrOverbroadSplitRule, raw)
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr := pfx.Addr()
		bits := pfx.Bits()
		if addr.Is4In6() {
			if bits-96 < 16 {
				return fmt.Errorf("%w: IPv4-mapped CIDR %q broader than /16", ErrOverbroadSplitRule, raw)
			}
			return nil
		}
		if addr.Is4() {
			if bits < 16 {
				return fmt.Errorf("%w: IPv4 CIDR %q broader than /16", ErrOverbroadSplitRule, raw)
			}
			return nil
		}
		if bits < 32 {
			return fmt.Errorf("%w: IPv6 CIDR %q broader than /32", ErrOverbroadSplitRule, raw)
		}
		return nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.WithZone("").Unmap().IsUnspecified() {
			return fmt.Errorf("%w: unspecified IP %q", ErrOverbroadSplitRule, raw)
		}
		return nil
	}
	if strings.Contains(s, "/") {
		return fmt.Errorf("%w: invalid CIDR %q", ErrOverbroadSplitRule, raw)
	}
	if !strings.Contains(s, ".") {
		return fmt.Errorf("%w: single-label TLD catch-all %q", ErrOverbroadSplitRule, raw)
	}
	if strings.Contains(s, "..") {
		return fmt.Errorf("%w: empty label in %q", ErrOverbroadSplitRule, raw)
	}
	return nil
}

// RouteAction determines whether a destination is sent through the Helix tunnel or dialed directly.
type RouteAction uint8

const (
	RouteProxy RouteAction = iota
	RouteDirect
)

func (a RouteAction) String() string {
	if a == RouteDirect {
		return "direct"
	}
	return "proxy"
}

// Built-in domains that are ALWAYS routed through the proxy (never bypassed even if they share a CDN/IP).
var defaultForceProxyDomains = []string{
	"telegram.org",
	"t.me",
	"telegram.me",
	"tdesktop.com",
	"telesco.pe",
	"telegra.ph",
	"telegram.dog",
	"cdn-telegram.org",
	"telegram-cdn.org",
}

// Built-in Telegram IPv4 ranges that must ALWAYS stay inside the tunnel.
var defaultForceProxyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("91.108.4.0/22"),
	netip.MustParsePrefix("91.108.8.0/22"),
	netip.MustParsePrefix("91.108.12.0/22"),
	netip.MustParsePrefix("91.108.16.0/22"),
	netip.MustParsePrefix("91.108.20.0/22"),
	netip.MustParsePrefix("91.108.56.0/22"),
	netip.MustParsePrefix("149.154.160.0/20"),
	netip.MustParsePrefix("185.76.151.0/24"),
	netip.MustParsePrefix("95.161.64.0/20"),
}

// Private / LAN / loopback / link-local / CGNAT IP prefixes bypassed directly when Split Tunneling is enabled.
var defaultDirectPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Russian / domestic TLDs routed directly (covers gosuslugi.ru, sberbank.ru, ozon.ru, wb.ru, ya.ru, etc.).
var defaultDirectTLDs = []string{
	"ru",
	"su",
	"xn--p1ai",     // .рф
	"рф",           // raw UTF-8 .рф
	"xn--80adxhks", // .москва
	"москва",       // raw UTF-8 .москва
	"xn--p1acf",    // .рус
	"рус",          // raw UTF-8 .рус
	"xn--d1acj3b",  // .дети
	"дети",         // raw UTF-8 .дети
	"xn--80asehdb", // .онлайн
	"онлайн",       // raw UTF-8 .онлайн
	"moscow",
	"tatar",
	"yandex",
}

// Non-.ru domains of major Russian banks, marketplaces, social networks, maps, CDNs, and services.
// Intentionally excludes external IP-checkers (ipify.org, ifconfig.me, etc.) so VPN IP checks reflect the VPS.
var defaultDirectDomains = []string{
	// VK / Mail / OK ecosystem
	"vk.com",
	"vk.me",
	"vk.cc",
	"vk.link",
	"vk.company",
	"vkplay.live",
	"userapi.com",
	"vk-cdn.net",
	"vkuser.net",
	"vkuseraudio.net",
	"vkuservideo.net",
	"vk-portal.net",
	"mycdn.me",
	"ok.me",
	"mradx.net",
	// Yandex ecosystem
	"yandex.com",
	"yandex.net",
	"yastatic.net",
	"yastat.net",
	"yandexcloud.net",
	"yandex.cloud",
	"yadi.sk",
	"ya.cc",
	// Marketplaces & classifieds
	"ozon.com",
	"ozonusercontent.com",
	"wildberries.com",
	"wbstatic.net",
	"wbcontent.net",
	"paywb.com",
	"avito.st",
	"dodois.io",
	"dodois.com",
	// Banks & payments
	"sberbank.com",
	"sber.me",
	"sberdevices.com",
	"tinkoff.com",
	"tbank.com",
	"alfabank.com",
	"alfa-bank.com",
	"vtb.com",
	"nspk.com",
	"mir-pay.com",
	"qiwi.com",
	"korona.com",
	"moex.com",
	// Services, media, CDNs, hosting
	"2gis.com",
	"habr.com",
	"championat.com",
	"aviasales.com",
	"lenta.com",
	"timeweb.com",
	"timeweb.cloud",
	"boosty.to",
	"donationalerts.com",
	"okko.tv",
	"ivi.tv",
	"premier.one",
	"more.tv",
	"tilda.cc",
	"tildacdn.com",
	"kaspersky.com",
	"zvuk.com",
	"ngenix.net",
	"cdnvideo.net",
	"kinescope.io",
	"kinescopecdn.net",
	"emias.info",
}

// SplitRouter performs lightweight, lock-free, O(labels) domain and CIDR split-tunnel routing.
// Immutable once constructed; safe for concurrent use across all client goroutines.
type SplitRouter struct {
	enabled            bool
	forceProxyDomains  map[string]struct{}
	forceProxyPrefixes []netip.Prefix
	directTLDs         map[string]struct{}
	directDomains      map[string]struct{}
	directPrefixes     []netip.Prefix
}

// NewSplitRouter builds an immutable SplitRouter from Config.
// When cfg.StrictMode is true, split tunneling is forced OFF (CO-01).
// Catch-all or overbroad DirectDomains entries are rejected defensively.
func NewSplitRouter(cfg Config) *SplitRouter {
	r := &SplitRouter{
		enabled:            cfg.SplitTunnel && !cfg.StrictMode,
		forceProxyDomains:  make(map[string]struct{}, len(defaultForceProxyDomains)+len(cfg.ProxyDomains)),
		forceProxyPrefixes: slices.Clone(defaultForceProxyPrefixes),
		directTLDs:         make(map[string]struct{}, len(defaultDirectTLDs)),
		directDomains:      make(map[string]struct{}, len(defaultDirectDomains)+len(cfg.DirectDomains)),
		directPrefixes:     slices.Clone(defaultDirectPrefixes),
	}
	for _, d := range defaultForceProxyDomains {
		r.forceProxyDomains[d] = struct{}{}
	}
	for _, tld := range defaultDirectTLDs {
		r.directTLDs[tld] = struct{}{}
	}
	for _, d := range defaultDirectDomains {
		r.directDomains[d] = struct{}{}
	}
	for _, raw := range cfg.DirectDomains {
		if err := ValidateDirectDomainRule(raw); err != nil {
			continue
		}
		if norm := normalizeRuleHost(raw); norm != "" {
			if pfx, err := netip.ParsePrefix(norm); err == nil {
				r.directPrefixes = append(r.directPrefixes, pfx)
			} else if ip, err := netip.ParseAddr(norm); err == nil {
				ip = ip.WithZone("").Unmap()
				r.directPrefixes = append(r.directPrefixes, netip.PrefixFrom(ip, ip.BitLen()))
			} else {
				r.directDomains[norm] = struct{}{}
			}
		}
	}
	for _, raw := range cfg.ProxyDomains {
		if norm := normalizeRuleHost(raw); norm != "" {
			if pfx, err := netip.ParsePrefix(norm); err == nil {
				r.forceProxyPrefixes = append(r.forceProxyPrefixes, pfx)
			} else if ip, err := netip.ParseAddr(norm); err == nil {
				ip = ip.WithZone("").Unmap()
				r.forceProxyPrefixes = append(r.forceProxyPrefixes, netip.PrefixFrom(ip, ip.BitLen()))
			} else {
				r.forceProxyDomains[norm] = struct{}{}
			}
		}
	}
	return r
}

func normalizeRuleHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "domain:")
	s = strings.TrimPrefix(s, "full:")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimLeft(s, ".")
	s = strings.TrimRight(s, ".")
	return s
}

func extractTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		target = host
	}
	target = strings.TrimPrefix(target, "[")
	target = strings.TrimSuffix(target, "]")
	target = strings.TrimRight(target, ".")
	return strings.ToLower(strings.TrimSpace(target))
}

func matchDomainSet(host string, set map[string]struct{}) bool {
	if host == "" || len(set) == 0 {
		return false
	}
	if _, ok := set[host]; ok {
		return true
	}
	for i := 0; i < len(host); i++ {
		if host[i] == '.' && i+1 < len(host) {
			if _, ok := set[host[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

// Enabled reports whether Split Tunneling bypass is active.
func (r *SplitRouter) Enabled() bool {
	return r != nil && r.enabled
}

// IsForceProxyIP reports whether ip must NEVER be bypassed (e.g. Telegram CIDRs or custom ProxyDomains IP/CIDR).
func (r *SplitRouter) IsForceProxyIP(ip netip.Addr) bool {
	if r == nil || !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	for _, pfx := range r.forceProxyPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// IsForceProxyDomain reports whether domain is explicitly forced through the proxy.
func (r *SplitRouter) IsForceProxyDomain(domain string) bool {
	if r == nil {
		return false
	}
	host := extractTargetHost(domain)
	return matchDomainSet(host, r.forceProxyDomains)
}

// MatchIP evaluates routing for a literal IP address.
func (r *SplitRouter) MatchIP(ip netip.Addr) RouteAction {
	if r == nil || !r.enabled || !ip.IsValid() {
		return RouteProxy
	}
	ip = ip.WithZone("").Unmap()
	if r.IsForceProxyIP(ip) {
		return RouteProxy
	}
	for _, pfx := range r.directPrefixes {
		if pfx.Contains(ip) {
			return RouteDirect
		}
	}
	return RouteProxy
}

// MatchDomain evaluates routing for a hostname/domain (or IP literal).
func (r *SplitRouter) MatchDomain(domain string) RouteAction {
	if r == nil || !r.enabled {
		return RouteProxy
	}
	host := extractTargetHost(domain)
	if host == "" {
		return RouteProxy
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return r.MatchIP(ip)
	}
	// 1. Force-proxy overrides always win (e.g. Telegram or user ProxyDomains).
	if matchDomainSet(host, r.forceProxyDomains) {
		return RouteProxy
	}
	// 2. Single-label local hostnames (localhost, router, intranet).
	lastDot := strings.LastIndexByte(host, '.')
	if lastDot < 0 {
		return RouteDirect
	}
	// 3. Built-in RU/domestic + custom direct domains.
	if matchDomainSet(host, r.directDomains) {
		return RouteDirect
	}
	// 4. Built-in RU/domestic TLDs (.ru, .su, .xn--p1ai/.рф, .moscow, .tatar, .yandex, ...).
	tld := host[lastDot+1:]
	if _, ok := r.directTLDs[tld]; ok {
		return RouteDirect
	}
	return RouteProxy
}

// MatchTarget evaluates routing for a "host:port" or bare host/IP target.
func (r *SplitRouter) MatchTarget(target string) RouteAction {
	if r == nil || !r.enabled {
		return RouteProxy
	}
	return r.MatchDomain(target)
}
