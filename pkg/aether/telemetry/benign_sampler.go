package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
)

// BenignTarget defines one safe, low-bandwidth public TLS 1.3 + HTTP/2 target
// used to gather matched open-world benign baselines from the same host/network/day as Helix.
// Multiple Paths on one persistent H2 connection produce realistic 10-40+ TLS record flows
// (eliminating the single-GET c2s_len_6..9==0 shortcut identified in Stage 3 R0 analysis).
type BenignTarget struct {
	Host     string
	Addr     string   // optional override (defaults to Host+":443")
	Path     string   // legacy single-path fallback
	Paths    []string // sequential/multi-resource browsing paths fetched over ONE persistent H2 conn
	Workload string   // "web_h2_session" | "small_get" | "web_html" | "medium_get"
	MaxBytes int64    // per-response body cap
}

// DefaultBenignTargets spans diverse reachable TLS 1.3 CDNs/stacks (GitHub, Go/Google,
// Mozilla, Kernel, ArchLinux, Netlify, JetBrains, Kubernetes, Habr, RBC, Fastly, Ubuntu/Canonical)
// while excluding Fastly 151.101.*.223 (www.python.org) and flaky Cloudflare (www.cloudflare.com,
// 42% timeouts on RU ISPs in Dec 2026 Stage-3 telemetry).
var DefaultBenignTargets = []BenignTarget{
	{Host: "github.com", Paths: []string{"/robots.txt", "/favicon.ico", "/features", "/security", "/pricing", "/about", "/topics", "/explore"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "go.dev", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/doc/", "/learn/", "/solutions/", "/blog/", "/dl/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.mozilla.org", Paths: []string{"/robots.txt", "/favicon.ico", "/en-US/", "/en-US/about/", "/en-US/privacy/", "/en-US/firefox/", "/en-US/mission/", "/en-US/foundation/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.kernel.org", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/releases.json", "/category/about.html", "/category/releases.html", "/category/faq.html", "/category/signatures.html"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.archlinux.org", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/packages/", "/news/", "/download/", "/about/", "/donate/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.netlify.com", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/pricing/", "/platform/", "/blog/", "/about/", "/security/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.jetbrains.com", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/go/", "/idea/", "/pycharm/", "/company/", "/help/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.kubernetes.io", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/docs/home/", "/blog/", "/community/", "/releases/", "/case-studies/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "habr.com", Paths: []string{"/robots.txt", "/favicon.ico", "/ru/articles/", "/ru/news/", "/ru/hubs/", "/ru/flows/develop/", "/ru/flows/admin/", "/ru/flows/popsci/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.rbc.ru", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/economics/", "/technology_and_media/", "/finances/", "/business/", "/society/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.fastly.com", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/products/", "/pricing/", "/about/", "/security/", "/blog/"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
	{Host: "www.ubuntu.com", Paths: []string{"/robots.txt", "/favicon.ico", "/", "/download", "/desktop", "/server", "/security", "/cloud"}, Workload: "web_h2_session", MaxBytes: 24 << 10},
}

// BenignSamplerConfig configures periodic background open-world benign HTTPS sampling.
type BenignSamplerConfig struct {
	Collector          *Collector
	Targets            []BenignTarget
	DNSServers         []string                                                          // Optional explicit UDP/TCP DNS override (tests only; production uses encrypted DoH/DoT)
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) // Physical NIC / non-TUN dialer
	OSProfile          string                                                            // "auto" | "desktop" | "android"
	OuterPQ            bool                                                              // Match active Helix outer PQ setting (CO-09; default false)
	InitialDelay       time.Duration                                                     // Default randomized 2-8m after VPN connect (CO-09)
	Interval           time.Duration                                                     // Default 15m (jittered)
	TargetsPerBurst    int                                                               // Default 1 (CO-09: avoid synchronized multi-target burst)
	PerTargetTimeout   time.Duration                                                     // Default 15s
	InsecureSkipVerify bool                                                              // ONLY for local loopback unit tests
}

type dnsCacheEntry struct {
	ip      string
	expires time.Time
}

// BenignSampler periodically fetches realistic multi-request public HTTPS sessions using the exact same
// Chrome 133 uTLS + HTTP/2 stack as Helix, capturing matched open-world traces over real Wi-Fi/LTE.
type BenignSampler struct {
	cfg BenignSamplerConfig

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	netCh chan struct{}

	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry
}

// StartBenignSampler starts the background sampler (no-op if Collector is nil or disabled).
func StartBenignSampler(parent context.Context, cfg BenignSamplerConfig) *BenignSampler {
	if cfg.Collector == nil || cfg.Collector.Dir() == "" {
		return nil
	}
	if len(cfg.Targets) == 0 {
		cfg.Targets = append([]BenignTarget(nil), DefaultBenignTargets...)
	}
	if cfg.InitialDelay <= 0 {
		// CO-09: Randomize initial delay across 2..8m instead of fixed 15s post-connect fingerprint.
		cfg.InitialDelay = randDurationMs(120_000, 480_000)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Minute
	}
	if cfg.TargetsPerBurst <= 0 {
		cfg.TargetsPerBurst = 1
	}
	if cfg.PerTargetTimeout <= 0 {
		cfg.PerTargetTimeout = 15 * time.Second
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	s := &BenignSampler{
		cfg:      cfg,
		ctx:      ctx,
		cancel:   cancel,
		netCh:    make(chan struct{}, 1),
		dnsCache: make(map[string]dnsCacheEntry, 16),
	}
	s.wg.Add(1)
	go s.loop()
	return s
}

// NotifyNetworkChange requests a matched benign baseline burst after a Wi-Fi <-> LTE transition
// (rate-limited inside loop to prevent burst spam during flaky handovers).
func (s *BenignSampler) NotifyNetworkChange() {
	if s == nil {
		return
	}
	select {
	case s.netCh <- struct{}{}:
	default:
	}
}

// Stop cancels any in-flight probes and waits cleanly for the sampler goroutine to exit.
func (s *BenignSampler) Stop() {
	if s == nil {
		return
	}
	s.cancel()
	s.wg.Wait()
}

func (s *BenignSampler) loop() {
	defer s.wg.Done()

	var lastNetBurst time.Time
	initial := time.NewTimer(s.cfg.InitialDelay)
	defer initial.Stop()

	select {
	case <-s.ctx.Done():
		return
	case <-initial.C:
		s.runBurst()
		lastNetBurst = time.Now()
	}

	for {
		wait := s.jitteredInterval()
		timer := time.NewTimer(wait)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			s.runBurst()
			lastNetBurst = time.Now()
		case <-s.netCh:
			timer.Stop()
			if time.Since(lastNetBurst) < 5*time.Minute {
				continue
			}
			settle := time.NewTimer(randDurationMs(20_000, 90_000))
			select {
			case <-s.ctx.Done():
				settle.Stop()
				return
			case <-settle.C:
				s.runBurst()
				lastNetBurst = time.Now()
			}
		}
	}
}

func (s *BenignSampler) jitteredInterval() time.Duration {
	base := s.cfg.Interval
	if base < 5*time.Second {
		return base
	}
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	frac := (float64(binary.BigEndian.Uint16(rb[:])) / 65535.0) - 0.5
	delta := time.Duration(float64(base) * 0.4 * frac)
	out := base + delta
	if out < time.Second {
		return time.Second
	}
	return out
}

func randDurationMs(minMs, maxMs int) time.Duration {
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	span := uint64(maxMs - minMs + 1)
	return time.Duration(minMs+int(uint64(binary.BigEndian.Uint32(b[:]))%span)) * time.Millisecond
}

// RunBurstOnce executes one bounded sampling burst synchronously (useful for tests).
func (s *BenignSampler) RunBurstOnce() {
	if s == nil {
		return
	}
	s.runBurst()
}

func (s *BenignSampler) runBurst() {
	targets := append([]BenignTarget(nil), s.cfg.Targets...)
	if len(targets) == 0 {
		return
	}
	for i := len(targets) - 1; i > 0; i-- {
		var b [4]byte
		_, _ = rand.Read(b[:])
		j := int(binary.BigEndian.Uint32(b[:])) % (i + 1)
		targets[i], targets[j] = targets[j], targets[i]
	}
	n := s.cfg.TargetsPerBurst
	if n > len(targets) {
		n = len(targets)
	}
	for i := 0; i < n; i++ {
		if s.ctx.Err() != nil {
			return
		}
		s.probeTarget(targets[i])
		if i+1 < n {
			gap := time.NewTimer(randDurationMs(15_000, 90_000))
			select {
			case <-s.ctx.Done():
				gap.Stop()
				return
			case <-gap.C:
			}
		}
	}
}

func (s *BenignSampler) probeTarget(tgt BenignTarget) {
	ctx, cancel := context.WithTimeout(s.ctx, s.cfg.PerTargetTimeout)
	defer cancel()

	t0 := time.Now()
	addr := tgt.Addr
	if addr == "" {
		addr = net.JoinHostPort(tgt.Host, "443")
	}
	dialAddr, rerr := s.resolveDialAddr(ctx, addr)
	if rerr != nil {
		s.recordProbeErr(tgt, t0, "dns_resolve", rerr)
		return
	}
	paths := append([]string(nil), tgt.Paths...)
	if len(paths) == 0 {
		p := tgt.Path
		if p == "" {
			p = "/"
		}
		paths = []string{p}
	} else if len(paths) > 1 {
		// CO-09: Shuffle path order and pick a randomized subset (at least 5 when available)
		// to eliminate the fixed /robots.txt -> /favicon.ico 8-request burst signature.
		for i := len(paths) - 1; i > 0; i-- {
			var b [4]byte
			_, _ = rand.Read(b[:])
			j := int(binary.BigEndian.Uint32(b[:])) % (i + 1)
			paths[i], paths[j] = paths[j], paths[i]
		}
		if len(paths) > 5 {
			var b [2]byte
			_, _ = rand.Read(b[:])
			span := len(paths) - 5 + 1
			keep := 5 + int(binary.BigEndian.Uint16(b[:]))%span
			paths = paths[:keep]
		}
	}
	maxBytes := tgt.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 24 << 10
	}

	var raw net.Conn
	var err error
	if s.cfg.DialContext != nil {
		raw, err = s.cfg.DialContext(ctx, "tcp", dialAddr)
	} else {
		d := netutil.NewNoMPTCPDialer(s.cfg.PerTargetTimeout)
		raw, err = d.DialContext(ctx, "tcp", dialAddr)
	}
	if err != nil {
		s.recordProbeErr(tgt, t0, "tcp_dial", err)
		return
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tapped := s.cfg.Collector.WrapConn(raw, TapOptions{
		Meta: FlowMeta{
			Label:         "benign_open_world",
			Carrier:       "benign_h2",
			Profile:       "benign",
			Workload:      tgt.Workload,
			ControlSource: "open_world_chrome133_h2multi",
			SNI:           tgt.Host,
			OuterPQ:       s.cfg.OuterPQ,
		},
		ServerSide: false,
		KeepSNI:    true,
	})
	defer tapped.Close()

	spec, _, err := reality.ChooseClientHelloSpecForMode(s.cfg.OSProfile, !s.cfg.OuterPQ)
	if err != nil {
		s.recordProbeErr(tgt, t0, "spec", err)
		return
	}
	uconn := utls.UClient(tapped, &utls.Config{
		ServerName:         tgt.Host,
		RootCAs:            netutil.PlatformRootCAs(),
		InsecureSkipVerify: s.cfg.InsecureSkipVerify,
		NextProtos:         []string{"h2", "http/1.1"},
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		s.recordProbeErr(tgt, t0, "preset", err)
		return
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		s.recordProbeErr(tgt, t0, "tls_handshake", err)
		return
	}
	defer uconn.Close()

	proto := uconn.ConnectionState().NegotiatedProtocol
	makeReq := func(p string) (*http.Request, error) {
		reqURL := fmt.Sprintf("https://%s%s", tgt.Host, p)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		return req, nil
	}

	if proto == "h2" {
		tr := &http2.Transport{}
		cc, cerr := tr.NewClientConn(uconn)
		if cerr != nil {
			s.recordProbeErr(tgt, t0, "h2_init", cerr)
			return
		}
		defer cc.Close()

		// Issue realistic sequential multi-resource fetches over ONE persistent HTTP/2 connection
		// (8+ requests -> 12-40+ C2S & S2C records, closing the single-GET c2s_len_6..9==0 shortcut!).
		for idx, p := range paths {
			if ctx.Err() != nil {
				break
			}
			req, rerr := makeReq(p)
			if rerr != nil {
				continue
			}
			resp, gerr := cc.RoundTrip(req)
			if gerr != nil {
				if idx == 0 {
					s.recordProbeErr(tgt, t0, "http_get", gerr)
				}
				break
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
			_ = resp.Body.Close()

			if idx+1 < len(paths) {
				pace := time.NewTimer(randDurationMs(45, 220))
				select {
				case <-ctx.Done():
					pace.Stop()
					return
				case <-pace.C:
				}
			}
		}
		return
	}

	// HTTP/1.1 keep-alive fallback (fetch up to 4 paths over the single TLS connection)
	var used sync.Once
	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			var out net.Conn
			used.Do(func() { out = uconn })
			if out == nil {
				return nil, io.EOF
			}
			return out, nil
		},
	}
	defer tr.CloseIdleConnections()

	lim := len(paths)
	if lim > 4 {
		lim = 4
	}
	for idx := 0; idx < lim; idx++ {
		if ctx.Err() != nil {
			break
		}
		req, rerr := makeReq(paths[idx])
		if rerr != nil {
			continue
		}
		resp, gerr := tr.RoundTrip(req)
		if gerr != nil {
			if idx == 0 {
				s.recordProbeErr(tgt, t0, "http_get", gerr)
			}
			break
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
	}
}

func (s *BenignSampler) resolveDialAddr(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, nil
	}
	if ip := net.ParseIP(host); ip != nil || strings.EqualFold(host, "localhost") {
		return addr, nil
	}

	s.dnsMu.Lock()
	if ent, ok := s.dnsCache[host]; ok && time.Now().Before(ent.expires) {
		s.dnsMu.Unlock()
		return net.JoinHostPort(ent.ip, port), nil
	}
	s.dnsMu.Unlock()

	cacheAndReturn := func(ip string) (string, error) {
		s.dnsMu.Lock()
		if len(s.dnsCache) > 64 {
			clear(s.dnsCache)
		}
		s.dnsCache[host] = dnsCacheEntry{ip: ip, expires: time.Now().Add(10 * time.Minute)}
		s.dnsMu.Unlock()
		return net.JoinHostPort(ip, port), nil
	}

	// Explicit test-only DNSServers override (used by TestBenignSamplerPureGoDNSFallback).
	if len(s.cfg.DNSServers) > 0 {
		var lastErr error
		for _, dnsSrv := range s.cfg.DNSServers {
			srv := dnsSrv
			res := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
					d := netutil.NewNoMPTCPDialer(2 * time.Second)
					return d.DialContext(dctx, "udp", srv)
				},
			}
			qctx, qcancel := context.WithTimeout(ctx, 2*time.Second)
			ips, lerr := res.LookupIP(qctx, "ip4", host)
			qcancel()
			if lerr == nil && len(ips) > 0 {
				return cacheAndReturn(ips[0].String())
			}
			lastErr = lerr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no IPv4 address for %s", host)
		}
		return "", lastErr
	}

	// Production: strictly use IP-pinned encrypted DoH/DoT (immune to MSK-IX plaintext UDP/53 hijacking
	// AND works natively on CGO_ENABLED=0 Android without /etc/resolv.conf!).
	var upstreams []netutil.SecureDNSUpstream
	if netutil.IsDomesticRUDomain(host) {
		upstreams = append(upstreams, netutil.DomesticSecureDNSUpstreams...)
		upstreams = append(upstreams, netutil.ForeignSecureDNSUpstreams...)
	} else {
		upstreams = append(upstreams, netutil.ForeignSecureDNSUpstreams...)
		upstreams = append(upstreams, netutil.DomesticSecureDNSUpstreams...)
	}
	ips, serr := netutil.ResolveHostIPv4Secure(ctx, host, upstreams, s.cfg.DialContext)
	if serr == nil && len(ips) > 0 {
		return cacheAndReturn(ips[0].String())
	}
	return "", fmt.Errorf("encrypted DoH/DoT resolve %s failed: %w", host, serr)
}

func (s *BenignSampler) recordProbeErr(tgt BenignTarget, t0 time.Time, stage string, err error) {
	if s.ctx.Err() != nil {
		return
	}
	pq := s.cfg.OuterPQ
	s.cfg.Collector.RecordEvent(DPIEvent{
		Kind:       "benign_probe_err",
		Carrier:    "benign_h2",
		SNI:        tgt.Host,
		OuterPQ:    &pq,
		DurationMs: float64(time.Since(t0).Milliseconds()),
		ErrClass:   diag.ClassifyError(err),
		Error:      err.Error(),
		Detail: map[string]any{
			"stage":    stage,
			"workload": tgt.Workload,
		},
	})
}
