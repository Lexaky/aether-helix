package reality

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/netutil"
)

// Clean TLS 1.3 + HTTP/2 default donors matching Go stdlib TLS 1.3 server JA4S
// (0x1301 AES-128-GCM-SHA256, ext order [0x002b,0x0033], 4-record ServerFlight, Finished=53B).
// github.com is prioritized ahead of Wikimedia domains because Rostelecom GPON TSPU can
// blackhole en.wikipedia.org / www.wikimedia.org SNIs while github/yahoo/heroku pass cleanly.
const DefaultDonor = "github.com:443"

// DefaultDonors provides an expanded curated pool of 28 dual-verified (Russia ISP/TSPU + EU VPS)
// TLS 1.3 + HTTP/2 donors across independent edge networks that negotiate CipherSuite 0x1301
// (AES-128-GCM-SHA256), Go-compatible ServerHello JA4S (ext order [0x002b, 0x0033]), and
// 4-record non-coalesced ServerFlight. ECDSA P-256 donors are prioritized early so DonorPool
// rotation keeps ECDSA SPKI certpin 100% invariant while clients rotate across all 28 SNIs.
var DefaultDonors = []string{
	// Primary ECDSA P-256 0x1301 ParityCompatible donors (certpin-invariant rotation pool)
	"github.com:443",
	"www.figma.com:443",
	"www.kubernetes.io:443",
	"www.netlify.com:443",
	"www.archlinux.org:443",
	"habr.com:443",
	"www.rbc.ru:443",
	"www.2gis.ru:443",
	"www.heroku.com:443",
	"www.yahoo.com:443",
	"www.tumblr.com:443",
	// Dual-verified 0x1301 ParityCompatible global & RU high-uptime SNIs (expanded rotation pool)
	"www.hh.ru:443",
	"www.dns-shop.ru:443",
	"www.citilink.ru:443",
	"www.atlassian.com:443",
	"www.jetbrains.com:443",
	"www.tradingview.com:443",
	"www.docker.com:443",
	"www.apache.org:443",
	"www.fastly.com:443",
	"www.vercel.com:443",
	"arxiv.org:443",
	"www.mozilla.org:443",
	"www.kernel.org:443",
	"www.mts.ru:443",
	"vk.com:443",
	// Legacy ECDSA donors kept at tail for backward compatibility with older saved URIs
	"en.wikipedia.org:443",
	"www.wikimedia.org:443",
}

func defaultDonorSNI() string {
	if host, _, err := net.SplitHostPort(DefaultDonor); err == nil && host != "" {
		return host
	}
	return "github.com"
}

// DonorCandidate describes a probed Reality TLS 1.3 + H2 donor candidate (RealiTLScanner-style).
type DonorCandidate struct {
	Addr             string
	IP               string
	SNI              string
	TLSVersion       uint16
	CipherSuite      uint16
	ALPN             string
	CertSubject      string
	CertIssuer       string
	CertNotAfter     time.Time
	SupportsPQ       bool
	JA4S             string
	CoalescedFlight  bool
	ParityCompatible bool
	LatencyMs        float64
	Valid            bool
	Err              error
}

// ScanOptions configures ScanNearbyDonors.
type ScanOptions struct {
	Port                  int           // Target TCP port (default 443)
	Concurrency           int           // Max concurrent probes (default 16)
	Timeout               time.Duration // Per-host dial+handshake timeout (default 2s)
	MaxHosts              int           // Max IPs to probe when scanning a CIDR/IP neighborhood (default 32)
	Candidates            []string      // Optional explicit host:port candidate list to probe instead of/in addition to CIDR
	SkipCertVerifyForTest bool          // ONLY for local loopback unit tests with self-signed mock donors (default false)
	AllowPrivateForTest   bool          // ONLY for local loopback unit tests: disables post-DNS SSRF filter (default false, RL-06)
}

// VerifyDonorTLS13H2 connects to addr using TLS 1.3 with ALPN ["h2", "http/1.1"] and verifies
// that the host is a genuine TLS 1.3 + H2 donor with a valid non-expired WebPKI certificate.
func VerifyDonorTLS13H2(ctx context.Context, addr, sni string) DonorCandidate {
	return verifyDonorTLS13H2Internal(ctx, addr, sni, false, false)
}

// VerifyDonorTLS13H2AllowPrivate is identical to VerifyDonorTLS13H2 with an explicit
// allowPrivate toggle for local loopback unit tests (RL-06).
func VerifyDonorTLS13H2AllowPrivate(ctx context.Context, addr, sni string, allowPrivate bool) DonorCandidate {
	return verifyDonorTLS13H2Internal(ctx, addr, sni, false, allowPrivate)
}

// selectDiscoveredDonorSNI selects a valid DNS hostname from leaf's SANs verified via Go's
// stdlib x509.Certificate.VerifyHostname (RL-08). Non-wildcard DNS SANs are preferred first;
// single-label wildcards (*.example.com) are verified using a synthetic subdomain ("www.")
// instead of naive "*." stripping. Returns "" if no valid DNS SAN exists.
func selectDiscoveredDonorSNI(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	// Pass 1: prefer explicit non-wildcard DNS SANs validated by stdlib VerifyHostname.
	for _, raw := range leaf.DNSNames {
		dn := strings.ToLower(strings.TrimSpace(raw))
		if dn == "" || strings.HasPrefix(dn, "*") || net.ParseIP(dn) != nil {
			continue
		}
		if leaf.VerifyHostname(dn) == nil {
			return dn
		}
	}
	// Pass 2: RFC 6125 single-label wildcard DNS SANs verified with a synthetic label.
	for _, raw := range leaf.DNSNames {
		dn := strings.ToLower(strings.TrimSpace(raw))
		if !strings.HasPrefix(dn, "*.") {
			continue
		}
		base := strings.TrimPrefix(dn, "*.")
		if base == "" || !strings.Contains(base, ".") || strings.Contains(base, "*") || net.ParseIP(base) != nil {
			continue
		}
		candHost := "www." + base
		if leaf.VerifyHostname(candHost) == nil {
			return candHost
		}
	}
	return ""
}

func verifyDonorTLS13H2Internal(ctx context.Context, addr, sni string, skipVerifyForTest, allowPrivateForTest bool) DonorCandidate {
	if ctx == nil {
		ctx = context.Background()
	}
	cand := DonorCandidate{Addr: addr, SNI: sni}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "443"
		addr = net.JoinHostPort(host, port)
		cand.Addr = addr
	}
	if net.ParseIP(host) != nil {
		cand.IP = host
	}
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
		cand.SNI = sni
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
	}

	t0 := time.Now()
	d := netutil.NewSafeNoMPTCPDialer(2500*time.Millisecond, allowPrivateForTest)
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		cand.Err = err
		return cand
	}
	defer raw.Close()
	if ta, ok := raw.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		cand.IP = ta.IP.String()
	}

	// Stage 1: Probe with TLS 1.3 + H2 through a passive wire tap to inspect negotiated version,
	// cipher suite, JA4S, 4-record vs coalesced flight parity, ALPN, PQ curve, and certificate.
	tap := &probeWireTapConn{Conn: raw}
	tlsCfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: skipVerifyForTest || sni == "",
	}
	tc := tls.Client(tap, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		cand.Err = err
		return cand
	}
	cand.LatencyMs = float64(time.Since(t0).Microseconds()) / 1000.0
	st := tc.ConnectionState()
	cand.TLSVersion = st.Version
	cand.CipherSuite = st.CipherSuite
	cand.ALPN = st.NegotiatedProtocol
	cand.SupportsPQ = st.CurveID == tls.X25519MLKEM768

	tap.mu.Lock()
	records := append([]probeObservedRecord(nil), tap.records...)
	tap.mu.Unlock()
	var shInfo ServerHelloInfo
	var hasSH bool
	preCFAppCount := 0
	for _, rec := range records {
		if rec.recType == 0x16 && !hasSH {
			if parsed, ok := ParseServerHelloRecord(rec.raw); ok {
				shInfo = parsed
				hasSH = true
			}
		}
		if rec.recType == 0x17 && !rec.postCF {
			preCFAppCount++
		}
	}
	if hasSH {
		cand.JA4S = ComputeJA4S(shInfo)
		cand.CoalescedFlight = preCFAppCount == 1
		cand.ParityCompatible = IsGoTLSServerParityCompatible(shInfo, preCFAppCount)
	}

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		cand.CertSubject = leaf.Subject.CommonName
		cand.CertIssuer = leaf.Issuer.CommonName
		cand.CertNotAfter = leaf.NotAfter
		if cand.SNI == "" {
			cand.SNI = selectDiscoveredDonorSNI(leaf)
			if cand.SNI == "" && skipVerifyForTest {
				// Test-only fallback for self-signed mock certificates that omit DNS SANs.
				if len(leaf.DNSNames) > 0 {
					cand.SNI = leaf.DNSNames[0]
				} else if leaf.Subject.CommonName != "" {
					cand.SNI = leaf.Subject.CommonName
				}
			}
		}
		if !skipVerifyForTest {
			if sni == "" {
				// RL-08: Fail closed whenever a discovered certificate lacks a valid DNS SAN.
				if cand.SNI == "" {
					cand.Err = errors.New("donor certificate missing valid DNS SAN/CN")
					return cand
				}
				if err := verifyDiscoveredCertChain(st.PeerCertificates, cand.SNI); err != nil {
					cand.Err = err
					return cand
				}
			} else if err := leaf.VerifyHostname(sni); err != nil {
				cand.Err = err
				return cand
			}
		}
		if time.Now().After(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
			cand.Err = errors.New("donor certificate expired or not yet valid")
			return cand
		}
	} else {
		cand.Err = errors.New("donor presented no certificate")
		return cand
	}

	if cand.TLSVersion != tls.VersionTLS13 {
		cand.Err = fmt.Errorf("donor negotiated TLS 0x%04x, want TLS 1.3", cand.TLSVersion)
		return cand
	}
	if cand.ALPN != "h2" {
		cand.Err = fmt.Errorf("donor negotiated ALPN %q, want h2", cand.ALPN)
		return cand
	}
	cand.Valid = true
	return cand
}

func verifyDiscoveredCertChain(certs []*x509.Certificate, sni string) error {
	if len(certs) == 0 {
		return errors.New("empty cert chain")
	}
	if strings.TrimSpace(sni) == "" {
		return errors.New("empty donor hostname")
	}
	if err := certs[0].VerifyHostname(sni); err != nil {
		return err
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       sni,
		Intermediates: intermediates,
	})
	return err
}

// ScanNearbyDonors implements a RealiTLScanner-style concurrent scanner that probes nearby IPs
// in the same /24 subnet or CIDR (and/or explicit candidate list), filtering strictly to valid
// TLS 1.3 + HTTP/2 donors and sorting results by ascending latency.
func ScanNearbyDonors(ctx context.Context, targetCIDRorIP string, opts ScanOptions) []DonorCandidate {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Port <= 0 {
		opts.Port = 443
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 16
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	if opts.MaxHosts <= 0 {
		opts.MaxHosts = 32
	}

	targets := make([]struct{ addr, sni string }, 0, opts.MaxHosts+len(opts.Candidates))
	seen := make(map[string]struct{})
	addTarget := func(addr, sni string) {
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		targets = append(targets, struct{ addr, sni string }{addr: addr, sni: sni})
	}

	for _, c := range opts.Candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(c); err != nil {
			addTarget(net.JoinHostPort(c, fmt.Sprintf("%d", opts.Port)), c)
		} else {
			h, _, _ := net.SplitHostPort(c)
			sni := ""
			if net.ParseIP(h) == nil {
				sni = h
			}
			addTarget(c, sni)
		}
	}

	if targetCIDRorIP = strings.TrimSpace(targetCIDRorIP); targetCIDRorIP != "" {
		for _, ip := range expandNearbyIPs(targetCIDRorIP, opts.MaxHosts) {
			addTarget(net.JoinHostPort(ip.String(), fmt.Sprintf("%d", opts.Port)), "")
		}
	}

	if len(targets) == 0 {
		return nil
	}

	sem := make(chan struct{}, opts.Concurrency)
	var mu sync.Mutex
	var results []DonorCandidate
	var wg sync.WaitGroup

	for _, t := range targets {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(addr, sni string) {
			defer wg.Done()
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			cand := verifyDonorTLS13H2Internal(pctx, addr, sni, opts.SkipCertVerifyForTest, opts.AllowPrivateForTest)
			if cand.Valid {
				mu.Lock()
				results = append(results, cand)
				mu.Unlock()
			}
		}(t.addr, t.sni)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].ParityCompatible != results[j].ParityCompatible {
			return results[i].ParityCompatible
		}
		return results[i].LatencyMs < results[j].LatencyMs
	})
	return results
}

func expandNearbyIPs(target string, maxHosts int) []netip.Addr {
	if maxHosts <= 0 {
		return nil
	}
	// Case 1: CIDR prefix (e.g. "198.51.100.0/28")
	if strings.Contains(target, "/") {
		pfx, err := netip.ParsePrefix(target)
		if err != nil {
			return nil
		}
		pfx = pfx.Masked()
		var out []netip.Addr
		for addr := pfx.Addr(); pfx.Contains(addr) && len(out) < maxHosts; addr = addr.Next() {
			if addr.Is4() {
				b := addr.As4()
				if pfx.Bits() <= 30 && (b[3] == 0 || b[3] == 255) {
					continue
				}
			}
			out = append(out, addr)
		}
		return out
	}

	// Case 2: Single IP (optionally host:port) -> expand symmetrically around host in same /24!
	if h, _, err := net.SplitHostPort(target); err == nil {
		target = h
	}
	addr, err := netip.ParseAddr(target)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return []netip.Addr{addr}
	}
	b := addr.As4()
	base := binary.BigEndian.Uint32(b[:]) & 0xFFFFFF00
	hostOctet := int(b[3])
	out := make([]netip.Addr, 0, maxHosts)
	// Walk outward from hostOctet (±1, ±2, ...) staying strictly within [1..254]
	for delta := 1; delta < 255 && len(out) < maxHosts; delta++ {
		if hi := hostOctet + delta; hi <= 254 {
			var nb [4]byte
			binary.BigEndian.PutUint32(nb[:], base|uint32(hi))
			out = append(out, netip.AddrFrom4(nb))
		}
		if len(out) >= maxHosts {
			break
		}
		if lo := hostOctet - delta; lo >= 1 {
			var nb [4]byte
			binary.BigEndian.PutUint32(nb[:], base|uint32(lo))
			out = append(out, netip.AddrFrom4(nb))
		}
	}
	return out
}

// =============================================================================
// Rotating 0x1301 ParityCompatible DonorPool (Refresh & Failure/Rate-Limit Failover)
// =============================================================================

const (
	defaultDonorCooldownBase     = 30 * time.Second
	defaultDonorCooldownMax      = 15 * time.Minute
	defaultDonorFailureThreshold = 5
	defaultDonorFailureWindow    = 60 * time.Second
)

// DonorEntry tracks the health, parity compatibility, and cooldown backoff state
// of one candidate donor in a DonorPool.
type DonorEntry struct {
	Addr             string
	SNI              string
	Profile          *DonorProfile
	ParityCompatible bool
	Healthy          bool
	Failures         int
	CooldownUntil    time.Time
	LastProbedAt     time.Time
	LastError        error
	failureTimes     []time.Time
}

// DonorPoolOptions customizes DonorPool probing and failure backoff behavior.
type DonorPoolOptions struct {
	// ProbeFunc probes (addr, sni) and returns its live DonorProfile (defaults to ProbeDonorProfile).
	// Injectable for deterministic offline unit tests with local mock donors.
	ProbeFunc        func(addr, sni string) (*DonorProfile, error)
	CooldownBase     time.Duration // Initial backoff when a donor fails/rate-limits (default 30s)
	CooldownMax      time.Duration // Maximum exponential backoff cooldown (default 15m)
	FailureThreshold    int           // Failures within FailureWindow before triggering rotation (default 5)
	FailureWindow       time.Duration // Sliding time window for counting donor failures (default 60s)
	AllowPrivateForTest bool          // ONLY for local loopback unit tests: disables post-DNS SSRF filter in default ProbeFunc (RL-06)
}

// DonorPool manages a thread-safe rotating pool of TLS 1.3 + H2 0x1301 ParityCompatible
// Reality fallback donors with health tracking and exponential cooldown on failure/rate-limit.
type DonorPool struct {
	mu               sync.RWMutex
	entries          []*DonorEntry
	activeIdx        int
	probeFn          func(addr, sni string) (*DonorProfile, error)
	cooldownBase     time.Duration
	cooldownMax      time.Duration
	failureThreshold int
	failureWindow    time.Duration
	nowFn            func() time.Time
}

func normalizeDonorCandidate(raw string) (addr, sni string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
		port = "443"
		addr = net.JoinHostPort(host, port)
	} else {
		if port == "" {
			port = "443"
		}
		addr = net.JoinHostPort(host, port)
	}
	if net.ParseIP(host) == nil {
		sni = strings.ToLower(host)
	}
	return addr, sni, true
}

// NewDonorPool constructs a DonorPool from candidates (defaulting to DefaultDonors when empty),
// deduplicating entries while preserving preference order (e.g. en.wikipedia.org:443 first).
func NewDonorPool(candidates []string, opts ...DonorPoolOptions) *DonorPool {
	var cfg DonorPoolOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if cfg.ProbeFunc == nil {
		allowPriv := cfg.AllowPrivateForTest
		cfg.ProbeFunc = func(addr, sni string) (*DonorProfile, error) {
			return probeDonorProfile(addr, sni, allowPriv)
		}
	}
	if cfg.CooldownBase <= 0 {
		cfg.CooldownBase = defaultDonorCooldownBase
	}
	if cfg.CooldownMax <= 0 {
		cfg.CooldownMax = defaultDonorCooldownMax
	}
	if cfg.CooldownMax < cfg.CooldownBase {
		cfg.CooldownMax = cfg.CooldownBase
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaultDonorFailureThreshold
	}
	if cfg.FailureWindow <= 0 {
		cfg.FailureWindow = defaultDonorFailureWindow
	}

	rawList := candidates
	if len(rawList) == 0 {
		rawList = DefaultDonors
	}
	seen := make(map[string]struct{}, len(rawList))
	entries := make([]*DonorEntry, 0, len(rawList))
	for _, c := range rawList {
		addr, sni, ok := normalizeDonorCandidate(c)
		if !ok {
			continue
		}
		key := strings.ToLower(addr)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, &DonorEntry{
			Addr:    addr,
			SNI:     sni,
			Healthy: true,
		})
	}
	if len(entries) == 0 {
		for _, c := range DefaultDonors {
			addr, sni, ok := normalizeDonorCandidate(c)
			if !ok {
				continue
			}
			entries = append(entries, &DonorEntry{
				Addr:    addr,
				SNI:     sni,
				Healthy: true,
			})
		}
	}

	return &DonorPool{
		entries:          entries,
		activeIdx:        0,
		probeFn:          cfg.ProbeFunc,
		cooldownBase:     cfg.CooldownBase,
		cooldownMax:      cfg.CooldownMax,
		failureThreshold: cfg.FailureThreshold,
		failureWindow:    cfg.FailureWindow,
		nowFn:            time.Now,
	}
}

// Len returns the number of donor candidates in the pool.
func (p *DonorPool) Len() int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.entries)
}

// Candidates returns a copy of all host:port donor addresses in pool order.
func (p *DonorPool) Candidates() []string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.entries))
	for i, e := range p.entries {
		out[i] = e.Addr
	}
	return out
}

// SNIs returns all unique non-IP hostnames associated with pool candidates (including probed
// certificate CN/SANs) so Listener.collectAllowedSNIs keeps existing clients authorized across rotations.
func (p *DonorPool) SNIs() []string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	seen := make(map[string]struct{}, len(p.entries)*2)
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || net.ParseIP(h) != nil {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	for _, e := range p.entries {
		add(e.SNI)
		if e.Profile != nil {
			add(e.Profile.SNI)
			add(e.Profile.CertCN)
			for _, dn := range e.Profile.CertDNSNames {
				add(dn)
			}
		}
	}
	return out
}

// LookupDonorForSNI returns the exact configured DonorPool host:port matching sni
// (strictly against configured pool entries — never untrusted client input, RL-03).
func (p *DonorPool) LookupDonorForSNI(sni string) (string, bool) {
	if p == nil {
		return "", false
	}
	target := strings.ToLower(strings.TrimSpace(sni))
	if target == "" || net.ParseIP(target) != nil {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	// Pass 1: exact match against configured entry SNI or probed profile SNI.
	for _, e := range p.entries {
		if strings.ToLower(strings.TrimSpace(e.SNI)) == target {
			return e.Addr, true
		}
		if e.Profile != nil && strings.ToLower(strings.TrimSpace(e.Profile.SNI)) == target {
			return e.Addr, true
		}
	}
	// Pass 2: exact or wildcard match against probed certificate CN/DNSNames.
	for _, e := range p.entries {
		if e.Profile == nil {
			continue
		}
		if cn := strings.ToLower(strings.TrimSpace(e.Profile.CertCN)); cn != "" && matchSNIPattern(target, cn) {
			return e.Addr, true
		}
		for _, dn := range e.Profile.CertDNSNames {
			pat := strings.ToLower(strings.TrimSpace(dn))
			if pat != "" && matchSNIPattern(target, pat) {
				return e.Addr, true
			}
		}
	}
	return "", false
}

// Active returns the currently selected donor address, SNI, and cached DonorProfile.
func (p *DonorPool) Active() (addr, sni string, prof *DonorProfile) {
	if p == nil {
		return DefaultDonor, defaultDonorSNI(), nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.entries) == 0 {
		return DefaultDonor, defaultDonorSNI(), nil
	}
	e := p.entries[p.activeIdx]
	return e.Addr, e.SNI, e.Profile
}

// Snapshot returns a thread-safe value copy of all DonorEntry records in the pool.
func (p *DonorPool) Snapshot() []DonorEntry {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]DonorEntry, len(p.entries))
	for i, e := range p.entries {
		out[i] = *e
	}
	return out
}

// ProfileForAddr returns any already-cached DonorProfile and SNI for addr in the pool (R2-CR-02).
func (p *DonorPool) ProfileForAddr(addr string) (*DonorProfile, string, bool) {
	if p == nil {
		return nil, "", false
	}
	key := strings.ToLower(strings.TrimSpace(addr))
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, e := range p.entries {
		if strings.ToLower(e.Addr) == key {
			if e.Profile != nil {
				return e.Profile, e.SNI, true
			}
			return nil, e.SNI, false
		}
	}
	return nil, "", false
}

// ProbeAddr probes a specific configured pool entry via the pool's ProbeFunc and caches its
// DonorProfile so authenticated handshakes targeting alternate pool SNIs match that donor's
// exact JA4S/CertLen/Ticket/RTT parity (R2-CR-02).
func (p *DonorPool) ProbeAddr(addr string) (*DonorProfile, string, error) {
	if p == nil {
		return nil, "", errors.New("reality: donor pool is nil")
	}
	key := strings.ToLower(strings.TrimSpace(addr))
	p.mu.RLock()
	idx := -1
	var eAddr, eSNI string
	probeFn := p.probeFn
	for i, e := range p.entries {
		if strings.ToLower(e.Addr) == key {
			idx = i
			eAddr = e.Addr
			eSNI = e.SNI
			break
		}
	}
	p.mu.RUnlock()
	if idx < 0 {
		return nil, "", fmt.Errorf("reality: donor %q not in pool", addr)
	}
	pr, err := probeFn(eAddr, eSNI)
	if err != nil || pr == nil {
		if err == nil {
			err = errors.New("empty donor profile")
		}
		return nil, eSNI, err
	}
	p.mu.Lock()
	if idx < len(p.entries) && strings.ToLower(p.entries[idx].Addr) == key {
		e := p.entries[idx]
		e.Profile = pr
		e.ParityCompatible = pr.IsServerParityCompatible()
		e.LastProbedAt = p.nowFn()
		if e.SNI == "" && pr.CertCN != "" && net.ParseIP(pr.CertCN) == nil {
			e.SNI = strings.ToLower(strings.TrimPrefix(pr.CertCN, "*."))
		}
		if e.SNI != "" {
			eSNI = e.SNI
		}
	}
	p.mu.Unlock()
	return pr, eSNI, nil
}

// RecordSuccess clears failure counters and cooldown backoff for addr.
func (p *DonorPool) RecordSuccess(addr string) {
	if p == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(addr))
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.entries {
		if strings.ToLower(e.Addr) == key {
			e.Failures = 0
			e.failureTimes = nil
			e.Healthy = true
			e.CooldownUntil = time.Time{}
			e.LastError = nil
			return
		}
	}
}

// RecordFailure records a runtime cold-dial error against addr inside a sliding time window,
// applying exponential cooldown backoff once FailureThreshold is reached within FailureWindow.
// It returns true when addr is the currently active donor and the pool has alternate candidates to rotate to.
func (p *DonorPool) RecordFailure(addr string, err error) (shouldRotate bool) {
	if p == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(addr))
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.nowFn()
	cutoff := now.Add(-p.failureWindow)
	for i, e := range p.entries {
		if strings.ToLower(e.Addr) == key {
			// Prune failure timestamps outside the sliding window (M-02 / Code-F-01).
			kept := e.failureTimes[:0]
			for _, ts := range e.failureTimes {
				if !ts.Before(cutoff) {
					kept = append(kept, ts)
				}
			}
			e.failureTimes = append(kept, now)
			e.Failures = len(e.failureTimes)
			e.LastError = err
			if e.Failures >= p.failureThreshold {
				e.Healthy = false
				shift := e.Failures - p.failureThreshold
				if shift > 5 {
					shift = 5
				}
				cd := p.cooldownBase << shift
				if cd > p.cooldownMax || cd <= 0 {
					cd = p.cooldownMax
				}
				e.CooldownUntil = now.Add(cd)
				if i == p.activeIdx && len(p.entries) > 1 {
					return true
				}
			}
			return false
		}
	}
	return false
}

// ProbeActive performs a single lightweight health probe against the currently active donor
// before failing over (M-02 / Code-F-01). If the active donor responds cleanly, its failure
// window and cooldown are cleared and (prof, true) is returned so unnecessary rotation is avoided.
func (p *DonorPool) ProbeActive() (*DonorProfile, bool) {
	if p == nil {
		return nil, false
	}
	p.mu.RLock()
	if len(p.entries) == 0 || p.activeIdx < 0 || p.activeIdx >= len(p.entries) {
		p.mu.RUnlock()
		return nil, false
	}
	idx := p.activeIdx
	eAddr := p.entries[idx].Addr
	eSNI := p.entries[idx].SNI
	probeFn := p.probeFn
	p.mu.RUnlock()

	pr, err := probeFn(eAddr, eSNI)
	if err != nil || pr == nil {
		return nil, false
	}
	p.mu.Lock()
	now := p.nowFn()
	parityOK := pr.IsServerParityCompatible()
	hasAlternate := len(p.entries) > 1
	if idx < len(p.entries) && p.entries[idx].Addr == eAddr {
		e := p.entries[idx]
		e.Profile = pr
		e.ParityCompatible = parityOK
		e.LastProbedAt = now
		if parityOK {
			e.Healthy = true
			e.Failures = 0
			e.failureTimes = nil
			e.CooldownUntil = time.Time{}
			e.LastError = nil
		} else {
			// R8: Automatically demote active donor whose TLS stack broke 0x1301/JA4S parity!
			e.Healthy = !hasAlternate
			e.LastError = fmt.Errorf("donor %s broke TLS 1.3 0x1301/JA4S parity (cipher=0x%04x coalesced=%v)", eAddr, pr.CipherSuite, pr.CoalescedFlight)
			if hasAlternate {
				e.CooldownUntil = now.Add(p.cooldownBase)
			}
		}
	}
	p.mu.Unlock()
	if !parityOK && hasAlternate {
		return pr, false
	}
	return pr, true
}

// DemoteParityIncompatible marks addr as parity-incompatible, puts it in cooldown, and returns true
// if addr is the currently active donor and alternate pool candidates exist (R8).
func (p *DonorPool) DemoteParityIncompatible(addr string, reason error) bool {
	if p == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(addr))
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.nowFn()
	for i, e := range p.entries {
		if strings.ToLower(e.Addr) == key {
			e.ParityCompatible = false
			e.Healthy = false
			if reason != nil {
				e.LastError = reason
			} else {
				e.LastError = errors.New("donor parity incompatible")
			}
			e.CooldownUntil = now.Add(p.cooldownBase)
			return i == p.activeIdx && len(p.entries) > 1
		}
	}
	return false
}

// ProbeAndSelectInitial probes pool candidates starting from the primary entry (index 0) and
// selects the first healthy 0x1301 ParityCompatible donor (preferring matching key type if
// preferIsRSA is non-nil). Falls back to any ParityCompatible or reachable donor if needed.
func (p *DonorPool) ProbeAndSelectInitial(preferIsRSA *bool) (addr, sni string, prof *DonorProfile, ok bool) {
	if p == nil {
		return "", "", nil, false
	}
	p.mu.RLock()
	n := len(p.entries)
	start := p.activeIdx
	p.mu.RUnlock()
	if n == 0 {
		return "", "", nil, false
	}
	order := make([]int, n)
	for i := 0; i < n; i++ {
		order[i] = (start + i) % n
	}
	return p.probeInOrder(order, preferIsRSA, false)
}

// Rotate advances round-robin to the next healthy 0x1301 ParityCompatible donor (skipping entries
// currently in failure cooldown unless all other candidates fail). Preserves preferIsRSA key type
// preference when non-nil so CertVerify and certpin parity remain unchanged across rotations.
func (p *DonorPool) Rotate(preferIsRSA *bool) (addr, sni string, prof *DonorProfile, ok bool) {
	if p == nil {
		return "", "", nil, false
	}
	p.mu.RLock()
	n := len(p.entries)
	cur := p.activeIdx
	p.mu.RUnlock()
	if n == 0 {
		return "", "", nil, false
	}
	order := make([]int, n)
	for i := 0; i < n; i++ {
		// Start with (cur+1)%n so alternate donors are tried before wrapping back to cur.
		order[i] = (cur + 1 + i) % n
	}
	return p.probeInOrder(order, preferIsRSA, true)
}

func (p *DonorPool) probeInOrder(order []int, preferIsRSA *bool, respectCooldown bool) (addr, sni string, prof *DonorProfile, ok bool) {
	type picked struct {
		idx  int
		addr string
		sni  string
		prof *DonorProfile
	}
	var bestParityOtherKey *picked
	var bestHealthyAny *picked

	tryIndex := func(idx int) (*picked, bool) {
		p.mu.RLock()
		eAddr := p.entries[idx].Addr
		eSNI := p.entries[idx].SNI
		probeFn := p.probeFn
		p.mu.RUnlock()

		pr, err := probeFn(eAddr, eSNI)

		p.mu.Lock()
		now := p.nowFn()
		e := p.entries[idx]
		e.LastProbedAt = now
		if err != nil || pr == nil {
			if err == nil {
				err = errors.New("empty donor profile")
			}
			e.Failures++
			e.LastError = err
			if e.Failures >= p.failureThreshold {
				e.Healthy = false
				shift := e.Failures - p.failureThreshold
				if shift > 5 {
					shift = 5
				}
				cd := p.cooldownBase << shift
				if cd > p.cooldownMax || cd <= 0 {
					cd = p.cooldownMax
				}
				e.CooldownUntil = now.Add(cd)
			}
			p.mu.Unlock()
			return nil, false
		}

		e.Profile = pr
		e.ParityCompatible = pr.IsServerParityCompatible()
		e.Healthy = true
		e.Failures = 0
		e.failureTimes = nil
		e.CooldownUntil = time.Time{}
		e.LastError = nil
		if e.SNI == "" && pr.CertCN != "" && net.ParseIP(pr.CertCN) == nil {
			e.SNI = strings.ToLower(strings.TrimPrefix(pr.CertCN, "*."))
		}
		resolvedSNI := e.SNI
		if resolvedSNI == "" {
			resolvedSNI = pr.SNI
		}
		p.mu.Unlock()

		cand := &picked{idx: idx, addr: eAddr, sni: resolvedSNI, prof: pr}
		if pr.IsServerParityCompatible() {
			if preferIsRSA == nil || pr.IsRSA == *preferIsRSA {
				return cand, true // Exact ideal match: stop probing immediately!
			}
			if bestParityOtherKey == nil {
				bestParityOtherKey = cand
			}
		} else if bestHealthyAny == nil {
			bestHealthyAny = cand
		}
		return nil, false
	}

	var deferred []int
	for _, idx := range order {
		if respectCooldown {
			p.mu.RLock()
			inCooldown := p.nowFn().Before(p.entries[idx].CooldownUntil)
			p.mu.RUnlock()
			if inCooldown {
				deferred = append(deferred, idx)
				continue
			}
		}
		if ideal, matched := tryIndex(idx); matched {
			p.mu.Lock()
			p.activeIdx = ideal.idx
			p.mu.Unlock()
			return ideal.addr, ideal.sni, ideal.prof, true
		}
	}

	// Pass 2: if no ideal donor matched outside cooldown, check if we have a good non-cooldown fallback;
	// only probe cooldown-deferred candidates if Pass 1 found ZERO ParityCompatible donors!
	if bestParityOtherKey == nil {
		for _, idx := range deferred {
			if ideal, matched := tryIndex(idx); matched {
				p.mu.Lock()
				p.activeIdx = ideal.idx
				p.mu.Unlock()
				return ideal.addr, ideal.sni, ideal.prof, true
			}
		}
	}

	chosen := bestParityOtherKey
	if chosen == nil {
		chosen = bestHealthyAny
	}
	if chosen == nil {
		return "", "", nil, false
	}
	p.mu.Lock()
	p.activeIdx = chosen.idx
	p.mu.Unlock()
	return chosen.addr, chosen.sni, chosen.prof, true
}
