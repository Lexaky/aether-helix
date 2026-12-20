package telemetry

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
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
type BenignTarget struct {
	Host     string
	Addr     string // optional override (defaults to Host+":443")
	Path     string
	Workload string // "small_get" | "web_html" | "medium_get"
	MaxBytes int64
}

// DefaultBenignTargets spans diverse real TLS 1.3 CDNs/stacks (Fastly, GitHub, Wikimedia,
// Cloudflare, Go/Google, Mozilla, Kernel, ArchLinux, Netlify, JetBrains, Habr, Python)
// while keeping total daily transfer under ~10 MB/day.
var DefaultBenignTargets = []BenignTarget{
	{Host: "github.com", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.mozilla.org", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.kernel.org", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "go.dev", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.archlinux.org", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.netlify.com", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.jetbrains.com", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.kubernetes.io", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "habr.com", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.rbc.ru", Path: "/robots.txt", Workload: "small_get", MaxBytes: 16 << 10},
	{Host: "www.python.org", Path: "/", Workload: "web_html", MaxBytes: 64 << 10},
	{Host: "www.fastly.com", Path: "/", Workload: "medium_get", MaxBytes: 64 << 10},
}

// defaultPublicDNSServers provides fallback resolvers for CGO_ENABLED=0 Android builds
// where /etc/resolv.conf does not exist and Go's default stub hits [::1]:53.
var defaultPublicDNSServers = []string{
	"77.88.8.8:53",
	"8.8.8.8:53",
	"1.1.1.1:53",
}

// BenignSamplerConfig configures periodic background open-world benign HTTPS sampling.
type BenignSamplerConfig struct {
	Collector          *Collector
	Targets            []BenignTarget
	DNSServers         []string                                                          // Optional fallback DNS servers (default: 77.88.8.8:53, 8.8.8.8:53, 1.1.1.1:53)
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) // Physical NIC / non-TUN dialer
	OSProfile          string                                                            // "auto" | "desktop" | "android"
	InitialDelay       time.Duration                                                     // Default 15s after VPN connect
	Interval           time.Duration                                                     // Default 15m
	TargetsPerBurst    int                                                               // Default 3
	PerTargetTimeout   time.Duration                                                     // Default 10s
	InsecureSkipVerify bool                                                              // ONLY for local loopback unit tests
}

type dnsCacheEntry struct {
	ip      string
	expires time.Time
}

// BenignSampler periodically fetches tiny public HTTPS resources using the exact same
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
	if len(cfg.DNSServers) == 0 {
		cfg.DNSServers = append([]string(nil), defaultPublicDNSServers...)
	}
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = 15 * time.Second
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Minute
	}
	if cfg.TargetsPerBurst <= 0 {
		cfg.TargetsPerBurst = 3
	}
	if cfg.PerTargetTimeout <= 0 {
		cfg.PerTargetTimeout = 10 * time.Second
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
			// Wait 12s for the new Wi-Fi/LTE interface to settle before probing.
			settle := time.NewTimer(12 * time.Second)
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
	// ±20% uniform jitter so probes never create periodic FFT spikes!
	frac := (float64(binary.BigEndian.Uint16(rb[:])) / 65535.0) - 0.5 // [-0.5 .. +0.5]
	delta := time.Duration(float64(base) * 0.4 * frac)
	out := base + delta
	if out < time.Second {
		return time.Second
	}
	return out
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
	// Crypto-random Fisher-Yates shuffle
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
			gap := time.NewTimer(1500 * time.Millisecond)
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
	path := tgt.Path
	if path == "" {
		path = "/"
	}
	maxBytes := tgt.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 32 << 10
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
			ControlSource: "open_world_chrome133",
			SNI:           tgt.Host,
			OuterPQ:       true,
		},
		ServerSide: false,
		KeepSNI:    true,
	})
	defer tapped.Close()

	spec, _, err := reality.ChooseClientHelloSpecForMode(s.cfg.OSProfile, false)
	if err != nil {
		s.recordProbeErr(tgt, t0, "spec", err)
		return
	}
	uconn := utls.UClient(tapped, &utls.Config{
		ServerName:         tgt.Host,
		RootCAs:            platformRootCAs(),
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
	reqURL := fmt.Sprintf("https://%s%s", tgt.Host, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	var resp *http.Response
	if proto == "h2" {
		tr := &http2.Transport{}
		cc, cerr := tr.NewClientConn(uconn)
		if cerr != nil {
			s.recordProbeErr(tgt, t0, "h2_init", cerr)
			return
		}
		defer cc.Close()
		resp, err = cc.RoundTrip(req)
	} else {
		var used sync.Once
		tr := &http.Transport{
			DisableKeepAlives: true,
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
		resp, err = tr.RoundTrip(req)
	}
	if err != nil {
		s.recordProbeErr(tgt, t0, "http_get", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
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

	// On desktop/non-Android platforms, try the OS resolver first (respects local DNS/ISP).
	// On Android (CGO_ENABLED=0 Linux without /etc/resolv.conf), net.DefaultResolver hits [::1]:53,
	// so go straight to pure-Go UDP/TCP public resolvers (77.88.8.8 -> 8.8.8.8 -> 1.1.1.1).
	useSystemFirst := runtime.GOOS != "linux" || (s.cfg.Collector != nil && s.cfg.Collector.HostRole() != "android")
	if useSystemFirst {
		rctx, rcancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ips, lerr := net.DefaultResolver.LookupIP(rctx, "ip4", host)
		rcancel()
		if lerr == nil && len(ips) > 0 {
			return cacheAndReturn(ips[0].String())
		}
	}

	var lastErr error
	for _, dnsSrv := range s.cfg.DNSServers {
		for _, proto := range []string{"udp", "tcp"} {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			srv := dnsSrv
			netProto := proto
			res := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
					if netProto == "tcp" && s.cfg.DialContext != nil {
						return s.cfg.DialContext(dctx, "tcp", srv)
					}
					d := netutil.NewNoMPTCPDialer(2 * time.Second)
					return d.DialContext(dctx, netProto, srv)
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
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no IPv4 address for %s", host)
	}
	return "", lastErr
}

var (
	platformRootsOnce sync.Once
	platformRootsPool *x509.CertPool
)

// platformRootCAs loads the OS system cert pool plus Android's official Conscrypt/system CA directories
// (/apex/com.android.conscrypt/cacerts on Android 14+, /system/etc/security/cacerts on Android 8-13),
// which Go's GOOS=linux crypto/x509 does not scan automatically under CGO_ENABLED=0.
func platformRootCAs() *x509.CertPool {
	platformRootsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if runtime.GOOS == "linux" {
			loadCACertDir(pool, "/apex/com.android.conscrypt/cacerts")
			loadCACertDir(pool, "/system/etc/security/cacerts")
		}
		platformRootsPool = pool
	})
	return platformRootsPool
}

func loadCACertDir(pool *x509.CertPool, dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	loaded := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, de.Name()))
		if rerr != nil || len(data) == 0 {
			continue
		}
		if pool.AppendCertsFromPEM(data) {
			loaded++
		}
	}
	return loaded
}

func (s *BenignSampler) recordProbeErr(tgt BenignTarget, t0 time.Time, stage string, err error) {
	if s.ctx.Err() != nil {
		return
	}
	pq := true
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
