package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/netutil"
)

// ErrSSRFBlocked is returned when the server proxy blocks an upstream connection to a loopback,
// private, link-local, CGNAT, ULA, multicast, or unspecified IP address.
var ErrSSRFBlocked = errors.New("ssrf: upstream dial to private/internal IP blocked")

// AllowPrivateForTest disables the SSRF IP filter ONLY when explicitly enabled by local loopback unit tests.
// Default is false (strict SSRF protection enforced in production).
var AllowPrivateForTest atomic.Bool

// ProxyOptions configures server-side proxy handling.
type ProxyOptions struct {
	AllowPrivateForTest bool
	Context             context.Context                                // Optional cancellation context (e.g. Server shutdown context)
	SessionKey          string                                         // Optional per-session key for per-session resource limits
	UserID              [8]byte                                        // Optional authenticated user ID (e.g. for UDP-Sidecar BulkStream)
	RecordTraffic       func(uid [8]byte, txBytes, rxBytes int64)      // R2-CR-05: Per-user data-plane traffic accounting hook
}

// Global and per-user server-side CmdConnectTCP concurrency caps & idle timeout (M-09 / CO-04).
var (
	maxServerTCPConnects       int64 = 4096
	maxServerTCPConnectsPerUser int64 = 256
	activeServerTCPConnects    atomic.Int64
	serverTCPTunnelIdleTimeout = 10 * time.Minute
	localProxyMaxConns         = 512
)

type serverTCPConnectTracker struct {
	mu        sync.Mutex
	global    int64
	perTenant map[string]int64
}

var serverTCPConnects = &serverTCPConnectTracker{
	perTenant: make(map[string]int64, 64),
}

func proxyUserID(stream io.ReadWriteCloser, opts ProxyOptions) ([8]byte, bool) {
	if opts.UserID != ([8]byte{}) {
		return opts.UserID, true
	}
	if up, ok := stream.(interface{ UserID() ([8]byte, bool) }); ok {
		if uid, has := up.UserID(); has && uid != ([8]byte{}) {
			return uid, true
		}
	}
	return [8]byte{}, false
}

func proxyTenantKey(stream io.ReadWriteCloser, carrier string, opts ProxyOptions) string {
	if opts.SessionKey != "" {
		return opts.SessionKey
	}
	if uid, has := proxyUserID(stream, opts); has {
		return "user:" + hex.EncodeToString(uid[:])
	}
	if sp, ok := stream.(interface{ SessionID() string }); ok {
		if id := sp.SessionID(); id != "" {
			return "sess:" + id
		}
	}
	if ra, ok := stream.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := ra.RemoteAddr(); addr != nil {
			if host, _, err := net.SplitHostPort(addr.String()); err == nil && host != "" {
				return "peer:" + host
			}
			if s := strings.TrimSpace(addr.String()); s != "" && s != "<nil>" {
				return "peer:" + s
			}
		}
	}
	// R2-NC-35: Never return an empty tenant key for server proxy streams so legacy carriers
	// without UserID/SessionID/RemoteAddr still enforce the 256 per-tenant TCP connect cap.
	if c := strings.TrimSpace(carrier); c != "" {
		return "legacy:" + c
	}
	return "legacy:unknown"
}

func tryAcquireServerTCPConnectFor(tenantKey string) (func(), bool) {
	serverTCPConnects.mu.Lock()
	if serverTCPConnects.global >= maxServerTCPConnects {
		serverTCPConnects.mu.Unlock()
		return nil, false
	}
	if tenantKey != "" && maxServerTCPConnectsPerUser > 0 && serverTCPConnects.perTenant[tenantKey] >= maxServerTCPConnectsPerUser {
		serverTCPConnects.mu.Unlock()
		return nil, false
	}
	serverTCPConnects.global++
	if tenantKey != "" {
		serverTCPConnects.perTenant[tenantKey]++
	}
	activeServerTCPConnects.Store(serverTCPConnects.global)
	serverTCPConnects.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			serverTCPConnects.mu.Lock()
			serverTCPConnects.global--
			if tenantKey != "" {
				if n := serverTCPConnects.perTenant[tenantKey] - 1; n <= 0 {
					delete(serverTCPConnects.perTenant, tenantKey)
				} else {
					serverTCPConnects.perTenant[tenantKey] = n
				}
			}
			activeServerTCPConnects.Store(serverTCPConnects.global)
			serverTCPConnects.mu.Unlock()
		})
	}, true
}

func tryAcquireServerTCPConnect() bool {
	_, ok := tryAcquireServerTCPConnectFor("")
	return ok
}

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
	extraTest map[netip.Addr]struct{}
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
	if len(localIfIPs.extraTest) > 0 {
		if _, ok := localIfIPs.extraTest[clean]; ok {
			localIfIPs.mu.RUnlock()
			return true
		}
	}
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
	if !hit && len(localIfIPs.extraTest) > 0 {
		_, hit = localIfIPs.extraTest[clean]
	}
	localIfIPs.mu.Unlock()
	return hit
}

// IsBlockedUpstreamIP returns true if addr resolves to a non-public, transitional,
// local host interface, or SSRF-sensitive IP range.
// IPv4-mapped IPv6 addresses (::ffff:0:0/96) are blocked unconditionally prior to unmapping (CODE-P1-06).
func IsBlockedUpstreamIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Zone() != "" {
		return true
	}
	// Block all IPv4-mapped IPv6 (::ffff:0:0/96) before unmapping so SSRF bypasses cannot smuggle IPv4 via IPv6.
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

// SafeDialControl returns a net.Dialer.Control callback that validates the post-DNS resolved IP
// immediately prior to connect(2), blocking direct SSRF and DNS-rebinding attacks.
func SafeDialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		if allowPrivate || AllowPrivateForTest.Load() {
			return nil
		}
		var addr netip.Addr
		if ap, err := netip.ParseAddrPort(address); err == nil {
			if netutil.IsAllowedEndpoint(ap) {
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

// DialUpstreamContext dials an upstream TCP target with post-DNS SSRF filtering enforced inside net.Dialer.Control.
func DialUpstreamContext(ctx context.Context, target string, allowPrivate bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" || portStr == "" {
		return nil, fmt.Errorf("invalid target address %q", target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	d := netutil.DisableMultipathTCPDialer(&net.Dialer{
		Timeout: 10 * time.Second,
		Control: SafeDialControl(allowPrivate),
	})
	return d.DialContext(ctx, "tcp", target)
}

// Tunnel stream wire header (carried inside any authenticated Aether carrier):
//   [1B cmd: 0x01=CONNECT_TCP, 0x03=PING, 0x05=HELIX_CONFLUX_LEG, 0x06=RELAY_UDP][2B addrLen][addr "host:port"]
const (
	CmdConnectTCP byte = 0x01
	CmdPing       byte = 0x03
	CmdHelixLeg   byte = 0x05
	CmdRelayUDP   byte = 0x06
)

func WriteHelixLegHeader(w io.Writer) error {
	_, err := w.Write([]byte{CmdHelixLeg, 0x00, 0x00})
	return err
}

func WriteConnectHeader(w io.Writer, targetAddr string) error {
	tb := []byte(targetAddr)
	if len(tb) > 512 {
		return fmt.Errorf("target too long")
	}
	hdr := make([]byte, 3+len(tb))
	hdr[0] = CmdConnectTCP
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(tb)))
	copy(hdr[3:], tb)
	_, err := w.Write(hdr)
	return err
}

func HandleServerProxyStream(stream io.ReadWriteCloser) {
	HandleServerProxyStreamWithDiag(stream, "proxy", nil)
}

func HandleServerProxyStreamWithDiag(stream io.ReadWriteCloser, carrier string, rec *diag.Recorder) {
	HandleServerStreamFull(stream, carrier, rec, nil)
}

// HandleServerStreamFull handles 0-RTT Helix SYN_CONNECT, CONNECT_TCP, PING, and CmdHelixLeg.
func HandleServerStreamFull(stream io.ReadWriteCloser, carrier string, rec *diag.Recorder, onHelixLeg func(io.ReadWriteCloser, string) error) {
	HandleServerStreamFullWithOptions(stream, carrier, rec, onHelixLeg, ProxyOptions{})
}

// HandleServerStreamFullWithOptions handles 0-RTT Helix SYN_CONNECT, CONNECT_TCP, PING, and CmdHelixLeg with explicit proxy options.
func HandleServerStreamFullWithOptions(stream io.ReadWriteCloser, carrier string, rec *diag.Recorder, onHelixLeg func(io.ReadWriteCloser, string) error, opts ProxyOptions) {
	parentCtx := opts.Context
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		_ = stream.Close()
		return
	}
	t0 := time.Now()
	if rec != nil {
		rec.Record(diag.Event{Carrier: carrier, Kind: "stream_open"})
	}
	var onTraffic func(txDelta, rxDelta int64)
	if opts.RecordTraffic != nil {
		if uid, hasUID := proxyUserID(stream, opts); hasUID {
			onTraffic = func(txDelta, rxDelta int64) {
				opts.RecordTraffic(uid, txDelta, rxDelta)
			}
		}
	}
	// Module 6: 0-RTT Helix-Conflux SYN_CONNECT fast path (target embedded directly in cmdSYN!).
	// Eliminates 1 full RTT (~155ms) AND eliminates the 3-packet 119->140->120 eTLS prelude!
	if zt, ok := stream.(interface{ ZeroRTTTarget() string }); ok {
		if target := zt.ZeroRTTTarget(); target != "" {
			defer stream.Close()
			tenantKey := proxyTenantKey(stream, carrier, opts)
			releaseTCP, ok := tryAcquireServerTCPConnectFor(tenantKey)
			if !ok {
				if rec != nil {
					rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: target, ErrClass: "tcp_limit_exceeded", Error: "CmdConnectTCP concurrency limit reached"})
					rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
				}
				return
			}
			defer releaseTCP()
			dialStart := time.Now()
			dialCtx, dialCancel := context.WithTimeout(parentCtx, 10*time.Second)
			remote, err := DialUpstreamContext(dialCtx, target, opts.AllowPrivateForTest)
			dialCancel()
			dialMs := float64(time.Since(dialStart).Milliseconds())
			if err != nil {
				if rec != nil {
					errClass := "upstream_dial_err"
					errMsg := "0-rtt remote dial failed: " + diag.SanitizeError(err)
					if errors.Is(err, ErrSSRFBlocked) {
						errClass = "ssrf_blocked"
						errMsg = "0-rtt remote dial failed: " + ErrSSRFBlocked.Error()
					}
					rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: target, ErrClass: errClass, Error: errMsg, DurationMs: dialMs})
					rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
				}
				return
			}
			defer remote.Close()
			if rec != nil {
				rec.Record(diag.Event{Carrier: carrier, Kind: "stream_ok", Target: target, DurationMs: dialMs})
			}
			tx, rx, ttfbMs, errUp, errDown := pipeBidirectionalStatsContextWithIdleAndTraffic(parentCtx, stream, remote, nil, nil, serverTCPTunnelIdleTimeout, onTraffic)
			if rec != nil {
				if ttfbMs > 0 {
					rec.Record(diag.Event{Carrier: carrier, Kind: "ttfb", Target: target, DurationMs: ttfbMs})
				}
				lvl := "info"
				errStr := ""
				if errUp != nil {
					errStr = "up:" + diag.SanitizeError(errUp)
				}
				if errDown != nil {
					if errStr != "" {
						errStr += "; "
					}
					errStr += "down:" + diag.SanitizeError(errDown)
				}
				if rx == 0 && tx > 0 {
					lvl = "warn"
					if errStr == "" {
						errStr = "zero_rx_bytes"
					}
				}
				rec.Record(diag.Event{
					Level:      lvl,
					Carrier:    carrier,
					Kind:       "stream_done",
					Target:     target,
					TxBytes:    tx,
					RxBytes:    rx,
					DurationMs: float64(time.Since(t0).Milliseconds()),
					Error:      errStr,
				})
			}
			return
		}
	}
	// Prevent orphan QUIC stream-ID-gap streams from hanging 45-120s waiting for a connect header,
	// and tear down immediately when parentCtx (Server.Close) cancels.
	stopHdrWatch := context.AfterFunc(parentCtx, func() { _ = stream.Close() })
	if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = dl.SetReadDeadline(time.Now().Add(12 * time.Second))
	}
	var hdr [3]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		stopHdrWatch()
		_ = stream.Close()
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", ErrClass: "proxy_header_err", Error: "read connect header: " + err.Error(), DurationMs: float64(time.Since(t0).Milliseconds())})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
		}
		return
	}
	cmd := hdr[0]
	n := binary.BigEndian.Uint16(hdr[1:3])
	if n > 512 {
		stopHdrWatch()
		_ = stream.Close()
		if rec != nil {
			rec.Record(diag.Event{Level: "error", Carrier: carrier, Kind: "stream_err", ErrClass: "proxy_header_err", Error: fmt.Sprintf("bad connect addr len %d", n)})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
		}
		return
	}
	var tb []byte
	if n > 0 {
		tb = make([]byte, n)
		if _, err := io.ReadFull(stream, tb); err != nil {
			stopHdrWatch()
			_ = stream.Close()
			if rec != nil {
				rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", ErrClass: "proxy_header_err", Error: "read connect addr: " + err.Error()})
				rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
			}
			return
		}
	}
	stopHdrWatch()
	// Clear header read deadline before bidirectional proxy piping
	if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = dl.SetReadDeadline(time.Time{})
	}
	if parentCtx.Err() != nil {
		_ = stream.Close()
		return
	}
	if cmd == CmdHelixLeg && onHelixLeg != nil {
		defer stream.Close()
		if _, err := stream.Write([]byte{0x00}); err != nil {
			return
		}
		if rec != nil {
			rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": carrier}})
		}
		if err := onHelixLeg(stream, carrier); err != nil && rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": carrier}})
		}
		if rec != nil {
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
		}
		return
	}
	defer stream.Close()
	switch cmd {
	case CmdPing:
		_, _ = stream.Write([]byte("PONG"))
		if rec != nil {
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_ok", Target: "PING", DurationMs: float64(time.Since(t0).Milliseconds())})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
		}
		return
	case CmdRelayUDP:
		handleServerUDPRelay(parentCtx, stream, carrier, rec, opts, t0, n)
		return
	case CmdConnectTCP:
		target := string(tb)
		tenantKey := proxyTenantKey(stream, carrier, opts)
		releaseTCP, ok := tryAcquireServerTCPConnectFor(tenantKey)
		if !ok {
			if rec != nil {
				rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: target, ErrClass: "tcp_limit_exceeded", Error: "CmdConnectTCP concurrency limit reached"})
				rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
			}
			_, _ = stream.Write([]byte{0x01})
			return
		}
		defer releaseTCP()
		dialStart := time.Now()
		dialCtx, dialCancel := context.WithTimeout(parentCtx, 10*time.Second)
		remote, err := DialUpstreamContext(dialCtx, target, opts.AllowPrivateForTest)
		dialCancel()
		dialMs := float64(time.Since(dialStart).Milliseconds())
		if err != nil {
			if rec != nil {
				errClass := "upstream_dial_err"
				errMsg := "remote dial failed: " + diag.SanitizeError(err)
				if errors.Is(err, ErrSSRFBlocked) {
					errClass = "ssrf_blocked"
					errMsg = "remote dial failed: " + ErrSSRFBlocked.Error()
				}
				rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: target, ErrClass: errClass, Error: errMsg, DurationMs: dialMs})
				rec.Record(diag.Event{Level: "warn", Carrier: "proxy", Kind: "stream_err", Target: target, ErrClass: errClass, Error: errMsg, DurationMs: dialMs})
				rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
			}
			_, _ = stream.Write([]byte{0x01})
			return
		}
		defer remote.Close()
		if _, err := stream.Write([]byte{0x00}); err != nil {
			if rec != nil {
				rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: target, Error: "write connect ok: " + diag.SanitizeError(err)})
				rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done"})
			}
			return
		}
		if rec != nil {
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_ok", Target: target, DurationMs: dialMs})
		}
		tx, rx, ttfbMs, errUp, errDown := pipeBidirectionalStatsContextWithIdleAndTraffic(parentCtx, stream, remote, nil, nil, serverTCPTunnelIdleTimeout, onTraffic)
		if rec != nil {
			if ttfbMs > 0 {
				rec.Record(diag.Event{Carrier: carrier, Kind: "ttfb", Target: target, DurationMs: ttfbMs})
			}
			lvl := "info"
			errStr := ""
			if errUp != nil {
				errStr = "up:" + diag.SanitizeError(errUp)
			}
			if errDown != nil {
				if errStr != "" {
					errStr += "; "
				}
				errStr += "down:" + diag.SanitizeError(errDown)
			}
			if rx == 0 && tx > 0 {
				lvl = "warn"
				if errStr == "" {
					errStr = "zero_rx_bytes"
				}
			}
			rec.Record(diag.Event{
				Level:      lvl,
				Carrier:    carrier,
				Kind:       "stream_done",
				Target:     target,
				TxBytes:    tx,
				RxBytes:    rx,
				DurationMs: float64(time.Since(t0).Milliseconds()),
				Error:      errStr,
			})
		}
	}
}

func ReadConnectReply(r io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] != 0x00 {
		return fmt.Errorf("remote dial rejected (code %d)", b[0])
	}
	return nil
}

func pipeBidirectional(a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64) {
	_, _, _, _, _ = pipeBidirectionalStatsContext(context.Background(), a, b, txCounter, rxCounter)
}

func pipeBidirectionalContext(ctx context.Context, a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64) {
	_, _, _, _, _ = pipeBidirectionalStatsContext(ctx, a, b, txCounter, rxCounter)
}

var proxyCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024) // P6: 64KB pooled copy buffer matches 4x15.7KB Conflux frames!
		return &b
	},
}

// pipeHalfCloseGrace bounds how long a half-open stream without CloseWrite() can remain idle
// after the peer side finishes, preventing goroutine/socket/buffer leaks (AUD-20).
var pipeHalfCloseGrace = 5 * time.Second

func pipeBidirectionalStats(a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64) (tx, rx int64, ttfbMs float64, errAB, errBA error) {
	return pipeBidirectionalStatsContext(context.Background(), a, b, txCounter, rxCounter)
}

// pipeBidirectionalStatsContext splices a <-> b and immediately closes both sides when ctx is
// canceled (e.g. Server.Close() or ClientEngine.Stop()), preventing 15s half-close wedges (MEM-P1-3).
func pipeBidirectionalStatsContext(ctx context.Context, a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64) (tx, rx int64, ttfbMs float64, errAB, errBA error) {
	return pipeBidirectionalStatsContextWithIdle(ctx, a, b, txCounter, rxCounter, 0)
}

// pipeBidirectionalStatsContextWithIdle splices a <-> b with an optional bidirectional idle timeout (CO-04).
func pipeBidirectionalStatsContextWithIdle(ctx context.Context, a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64, idleTimeout time.Duration) (tx, rx int64, ttfbMs float64, errAB, errBA error) {
	return pipeBidirectionalStatsContextWithIdleAndTraffic(ctx, a, b, txCounter, rxCounter, idleTimeout, nil)
}

func pipeBidirectionalStatsContextWithIdleAndTraffic(ctx context.Context, a, b io.ReadWriteCloser, txCounter, rxCounter *atomic.Int64, idleTimeout time.Duration, onTraffic func(txDelta, rxDelta int64)) (tx, rx int64, ttfbMs float64, errAB, errBA error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		_ = a.Close()
		_ = b.Close()
		return 0, 0, 0, ctx.Err(), ctx.Err()
	}

	started := time.Now()
	var (
		wg             sync.WaitGroup
		abDone         atomic.Bool
		baDone         atomic.Bool
		lastABProgress atomic.Int64
		lastBAProgress atomic.Int64
		lastAnyProg    atomic.Int64

		graceMu      sync.Mutex
		graceTimer   *time.Timer
		idleTimer    *time.Timer
		pipeFinished bool
	)
	nowNs := started.UnixNano()
	lastABProgress.Store(nowNs)
	lastBAProgress.Store(nowNs)
	lastAnyProg.Store(nowNs)

	// Immediately tear down both sockets on server/engine shutdown without waiting for half-close grace.
	stopCtxWatch := context.AfterFunc(ctx, func() {
		graceMu.Lock()
		pipeFinished = true
		if graceTimer != nil {
			graceTimer.Stop()
			graceTimer = nil
		}
		if idleTimer != nil {
			idleTimer.Stop()
			idleTimer = nil
		}
		graceMu.Unlock()
		_ = a.Close()
		_ = b.Close()
	})
	defer stopCtxWatch()

	if idleTimeout > 0 {
		var checkIdle func()
		checkIdle = func() {
			graceMu.Lock()
			if pipeFinished {
				graceMu.Unlock()
				return
			}
			idle := time.Since(time.Unix(0, lastAnyProg.Load()))
			if idle < idleTimeout && ctx.Err() == nil {
				rem := idleTimeout - idle
				if rem < 10*time.Millisecond {
					rem = 10 * time.Millisecond
				}
				idleTimer = time.AfterFunc(rem, checkIdle)
				graceMu.Unlock()
				return
			}
			pipeFinished = true
			idleTimer = nil
			graceMu.Unlock()
			_ = a.Close()
			_ = b.Close()
		}
		graceMu.Lock()
		if !pipeFinished {
			idleTimer = time.AfterFunc(idleTimeout, checkIdle)
		}
		graceMu.Unlock()
	}

	scheduleHalfCloseGuard := func(grace time.Duration, lastAct *atomic.Int64) {
		if ctx.Err() != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		graceMu.Lock()
		defer graceMu.Unlock()
		if pipeFinished || graceTimer != nil {
			return
		}
		var check func()
		check = func() {
			graceMu.Lock()
			if pipeFinished {
				graceMu.Unlock()
				return
			}
			idle := time.Since(time.Unix(0, lastAct.Load()))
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

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer abDone.Store(true)
		bp := proxyCopyBufPool.Get().(*[]byte)
		defer proxyCopyBufPool.Put(bp)
		buf := *bp
		var total int64
		for {
			nr, rerr := a.Read(buf)
			if nr > 0 {
				ts := time.Now().UnixNano()
				lastABProgress.Store(ts)
				lastAnyProg.Store(ts)
				nw, werr := b.Write(buf[:nr])
				total += int64(nw)
				if txCounter != nil && nw > 0 {
					txCounter.Add(int64(nw))
				}
				if onTraffic != nil && nw > 0 {
					onTraffic(int64(nw), 0)
				}
				if werr != nil {
					errAB = werr
					break
				}
				if nw != nr {
					errAB = io.ErrShortWrite
					break
				}
			}
			if rerr != nil {
				if rerr != io.EOF {
					errAB = rerr
				}
				break
			}
		}
		tx = total
		if errAB != nil || ctx.Err() != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			if cw.CloseWrite() != nil {
				_ = a.Close()
				_ = b.Close()
				return
			}
			if baDone.Load() || ctx.Err() != nil {
				_ = a.Close()
				_ = b.Close()
			} else {
				scheduleHalfCloseGuard(pipeHalfCloseGrace*3, &lastBAProgress)
			}
		} else {
			if baDone.Load() || ctx.Err() != nil {
				_ = a.Close()
				_ = b.Close()
			} else {
				scheduleHalfCloseGuard(pipeHalfCloseGrace, &lastBAProgress)
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer baDone.Store(true)
		bp := proxyCopyBufPool.Get().(*[]byte)
		defer proxyCopyBufPool.Put(bp)
		buf := *bp
		first := true
		var total int64
		for {
			nr, rerr := b.Read(buf)
			if nr > 0 {
				ts := time.Now().UnixNano()
				lastBAProgress.Store(ts)
				lastAnyProg.Store(ts)
				if first {
					ttfbMs = float64(time.Since(started).Milliseconds())
					first = false
				}
				nw, werr := a.Write(buf[:nr])
				total += int64(nw)
				if rxCounter != nil && nw > 0 {
					rxCounter.Add(int64(nw))
				}
				if onTraffic != nil && nw > 0 {
					onTraffic(0, int64(nw))
				}
				if werr != nil {
					errBA = werr
					break
				}
				if nw != nr {
					errBA = io.ErrShortWrite
					break
				}
			}
			if rerr != nil {
				if rerr != io.EOF {
					errBA = rerr
				}
				break
			}
		}
		rx = total
		if errBA != nil || ctx.Err() != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			if cw.CloseWrite() != nil {
				_ = a.Close()
				_ = b.Close()
				return
			}
			if abDone.Load() || ctx.Err() != nil {
				_ = a.Close()
				_ = b.Close()
			} else {
				scheduleHalfCloseGuard(pipeHalfCloseGrace*3, &lastABProgress)
			}
		} else {
			// Without CloseWrite(), closing a is the only way to propagate EOF to the peer.
			_ = a.Close()
			if abDone.Load() || ctx.Err() != nil {
				_ = b.Close()
			} else {
				scheduleHalfCloseGuard(pipeHalfCloseGrace, &lastABProgress)
			}
		}
	}()
	wg.Wait()
	graceMu.Lock()
	pipeFinished = true
	if graceTimer != nil {
		graceTimer.Stop()
	}
	if idleTimer != nil {
		idleTimer.Stop()
	}
	graceMu.Unlock()
	return tx, rx, ttfbMs, errAB, errBA
}

// isLocalProxyTargetBlocked enforces CL-06 local proxy target safety:
//   - ALWAYS blocks self-proxy loops targeting the proxy listener's own address (preventing self-recursion DoS).
//   - Blocks loopback and unspecified targets (127.0.0.0/8, ::1, localhost, 0.0.0.0, ::, ::ffff:127.0.0.0/104)
//     unless AllowPrivateForTest is explicitly enabled for local loopback tests.
func isLocalProxyTargetBlocked(target string, listenerAddr net.Addr) (bool, string) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host == "" || portStr == "" {
		return true, "invalid target"
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		return true, "invalid port"
	}
	cleanHost := strings.TrimRight(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if cleanHost == "" {
		return true, "invalid target"
	}
	ip, ipErr := netip.ParseAddr(cleanHost)
	isLoopOrUnspec := cleanHost == "localhost" || strings.HasSuffix(cleanHost, ".localhost")
	if ipErr == nil {
		u := ip.WithZone("").Unmap()
		if u.IsLoopback() || u.IsUnspecified() || (u.Is4() && u.As4()[0] == 0) {
			isLoopOrUnspec = true
		}
	}

	// Self-proxy recursion check ALWAYS enforced (even when AllowPrivateForTest is set).
	if listenerAddr != nil {
		if lHost, lPortStr, lerr := net.SplitHostPort(listenerAddr.String()); lerr == nil && lPortStr == portStr {
			cleanLHost := strings.ToLower(strings.Trim(strings.TrimSpace(lHost), "[]"))
			if cleanHost == cleanLHost || isLoopOrUnspec {
				return true, "self-proxy target blocked"
			}
		}
	}

	if !AllowPrivateForTest.Load() && isLoopOrUnspec {
		return true, "loopback target blocked"
	}
	return false, ""
}

// hasForbiddenProxyBrowserHeader reports whether req carries Origin or Sec-Fetch-* headers
// indicating a cross-origin browser/DNS-rebinding request to the local proxy (CL-06).
func hasForbiddenProxyBrowserHeader(hdr http.Header) bool {
	if hdr == nil {
		return false
	}
	if strings.TrimSpace(hdr.Get("Origin")) != "" {
		return true
	}
	for k := range hdr {
		if strings.HasPrefix(strings.ToLower(k), "sec-fetch-") {
			return true
		}
	}
	return false
}

// =============================================================================
// LOCAL SOCKS5 & HTTP CONNECT PROXY FRONTENDS (used by PC & Android clients!)
// =============================================================================

type DialTargetFunc func(target string) (io.ReadWriteCloser, error)

type UDPRelayFunc func(ctx context.Context, local PacketRelay) error

type ProxyObserver func(proto, target string, tx, rx int64, ttfbMs, durMs float64, err error)

// ServeSOCKS5 runs a standard RFC 1928 SOCKS5 server (no-auth, CONNECT IPv4/IPv6/Domain) on ln.
func ServeSOCKS5(ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any)) {
	ServeSOCKS5WithUDPContext(context.Background(), ln, dialFn, nil, txCounter, rxCounter, activeConns, logf, nil)
}

func ServeSOCKS5Observed(ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	ServeSOCKS5WithUDPContext(context.Background(), ln, dialFn, nil, txCounter, rxCounter, activeConns, logf, obs)
}

func ServeSOCKS5ObservedContext(ctx context.Context, ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	ServeSOCKS5WithUDPContext(ctx, ln, dialFn, nil, txCounter, rxCounter, activeConns, logf, obs)
}

// ServeSOCKS5WithUDPContext runs a standard RFC 1928 SOCKS5 server supporting both CONNECT (0x01)
// and UDP ASSOCIATE (0x03, when udpFn != nil, loopback-only UDP socket torn down on TCP close).
// CL-06: Bounds concurrent local proxy handler goroutines with a semaphore (default 512).
func ServeSOCKS5WithUDPContext(ctx context.Context, ln net.Listener, dialFn DialTargetFunc, udpFn UDPRelayFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	maxC := localProxyMaxConns
	if maxC <= 0 {
		maxC = 512
	}
	sem := make(chan struct{}, maxC)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func(conn net.Conn) {
				defer func() { <-sem }()
				handleSOCKS5Conn(ctx, conn, dialFn, udpFn, txCounter, rxCounter, activeConns, logf, obs)
			}(c)
		default:
			_ = c.Close()
		}
	}
}

func handleSOCKS5Conn(ctx context.Context, c net.Conn, dialFn DialTargetFunc, udpFn UDPRelayFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	defer c.Close()
	if activeConns != nil {
		activeConns.Add(1)
		defer activeConns.Add(-1)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Accept NO AUTH (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	cmd := req[1]
	if cmd != 0x01 && cmd != 0x03 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(c, dlen[:]); err != nil {
			return
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portB [2]byte
	if _, err := io.ReadFull(c, portB[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB[:])

	if cmd == 0x03 {
		handleSOCKS5UDPAssociate(ctx, c, host, port, udpFn, logf, obs)
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	// CL-06: Reject loopback/self-proxy targets to prevent local service pivoting and self-recursion DoS.
	if blocked, reason := isLocalProxyTargetBlocked(target, c.LocalAddr()); blocked {
		if logf != nil {
			logf("SOCKS5 target %s rejected (%s)", target, reason)
		}
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	t0 := time.Now()
	remote, err := dialFn(target)
	if err != nil {
		if logf != nil {
			logf("SOCKS5 dial %s failed: %v", target, err)
		}
		if obs != nil {
			obs("socks5", target, 0, 0, 0, float64(time.Since(t0).Milliseconds()), err)
		}
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_ = c.SetDeadline(time.Time{})

	// Success reply
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	tx, rx, ttfbMs, e1, e2 := pipeBidirectionalStatsContext(ctx, c, remote, txCounter, rxCounter)
	if obs != nil {
		var perr error
		if e2 != nil {
			perr = e2
		} else if e1 != nil {
			perr = e1
		}
		obs("socks5", target, tx, rx, ttfbMs, float64(time.Since(t0).Milliseconds()), perr)
	}
}

// handleSOCKS5UDPAssociate implements RFC 1928 UDP ASSOCIATE (0x03) on a loopback-only UDP socket
// whose lifecycle is strictly bound to the controlling TCP socket c and parent ctx.
func handleSOCKS5UDPAssociate(ctx context.Context, c net.Conn, reqHost string, reqPort uint16, udpFn UDPRelayFunc, logf func(string, ...any), obs ProxyObserver) {
	if udpFn == nil {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Strictly bind loopback-only UDP socket matching the controlling TCP address family.
	useIPv6 := false
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && ta.IP.To4() == nil && ta.IP.IsLoopback() {
		useIPv6 = true
	}
	var (
		udpSock *net.UDPConn
		err     error
		reply   []byte
	)
	if useIPv6 {
		udpSock, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
		if err == nil {
			la := udpSock.LocalAddr().(*net.UDPAddr)
			reply = make([]byte, 4+16+2)
			reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x04
			copy(reply[4:20], net.IPv6loopback.To16())
			binary.BigEndian.PutUint16(reply[20:22], uint16(la.Port))
		}
	} else {
		udpSock, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err == nil {
			la := udpSock.LocalAddr().(*net.UDPAddr)
			reply = []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
			binary.BigEndian.PutUint16(reply[8:10], uint16(la.Port))
		}
	}
	if err != nil {
		if logf != nil {
			logf("SOCKS5 UDP ASSOCIATE listen failed: %v", err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpSock.Close()

	_ = c.SetDeadline(time.Time{})
	if _, err := c.Write(reply); err != nil {
		return
	}

	var expectedClient netip.AddrPort
	if reqPort != 0 {
		if ip, perr := netip.ParseAddr(reqHost); perr == nil && ip.Unmap().IsLoopback() {
			expectedClient = netip.AddrPortFrom(ip.Unmap(), reqPort)
		}
	}

	t0 := time.Now()
	assocCtx, assocCancel := context.WithCancel(ctx)
	defer assocCancel()

	stopClose := context.AfterFunc(assocCtx, func() {
		_ = udpSock.Close()
		_ = c.Close()
	})
	defer stopClose()

	// RFC 1928: Tear down UDP association immediately when controlling TCP connection closes.
	tcpDone := make(chan struct{})
	go func() {
		defer close(tcpDone)
		defer assocCancel()
		var sink [16]byte
		for {
			if _, rerr := c.Read(sink[:]); rerr != nil {
				return
			}
		}
	}()

	relay := newSOCKS5UDPRelay(udpSock, expectedClient)
	perr := udpFn(assocCtx, relay)
	assocCancel()
	_ = udpSock.Close()
	_ = c.Close()
	<-tcpDone

	if obs != nil {
		obs("socks5-udp", "UDP_ASSOCIATE", 0, 0, 0, float64(time.Since(t0).Milliseconds()), perr)
	}
}

// ServeHTTPProxy runs a standard HTTP/HTTPS CONNECT proxy server on ln (used by Windows System Proxy & Android!).
func ServeHTTPProxy(ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any)) {
	ServeHTTPProxyObservedContext(context.Background(), ln, dialFn, txCounter, rxCounter, activeConns, logf, nil)
}

func ServeHTTPProxyObserved(ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	ServeHTTPProxyObservedContext(context.Background(), ln, dialFn, txCounter, rxCounter, activeConns, logf, obs)
}

func ServeHTTPProxyObservedContext(ctx context.Context, ln net.Listener, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	maxC := localProxyMaxConns
	if maxC <= 0 {
		maxC = 512
	}
	sem := make(chan struct{}, maxC)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func(conn net.Conn) {
				defer func() { <-sem }()
				handleHTTPProxyConn(ctx, conn, dialFn, txCounter, rxCounter, activeConns, logf, obs)
			}(c)
		default:
			_ = c.Close()
		}
	}
}

func handleHTTPProxyConn(ctx context.Context, c net.Conn, dialFn DialTargetFunc, txCounter, rxCounter, activeConns *atomic.Int64, logf func(string, ...any), obs ProxyObserver) {
	defer c.Close()
	if activeConns != nil {
		activeConns.Add(1)
		defer activeConns.Add(-1)
	}
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	// CL-06: Reject browser DNS-rebinding / cross-origin requests carrying Origin or Sec-Fetch-* headers.
	if hasForbiddenProxyBrowserHeader(req.Header) {
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		return
	}
	// CL-06: Reject origin-form HTTP requests (e.g. GET / HTTP/1.1); require CONNECT or absolute-form http(s):// URL.
	if req.Method != http.MethodConnect {
		if req.URL == nil || !req.URL.IsAbs() || strings.TrimSpace(req.URL.Host) == "" ||
			(!strings.EqualFold(req.URL.Scheme, "http") && !strings.EqualFold(req.URL.Scheme, "https")) {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
			return
		}
	}

	target := strings.TrimSpace(req.Host)
	if target == "" && req.URL != nil {
		target = strings.TrimSpace(req.URL.Host)
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		if req.Method == http.MethodConnect {
			target = net.JoinHostPort(target, "443")
		} else {
			target = net.JoinHostPort(target, "80")
		}
	}
	// CL-06: Reject loopback/self-proxy targets to prevent local service pivoting and self-recursion DoS.
	if blocked, reason := isLocalProxyTargetBlocked(target, c.LocalAddr()); blocked {
		if logf != nil {
			logf("HTTP proxy target %s rejected (%s)", target, reason)
		}
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		return
	}

	t0 := time.Now()
	remote, err := dialFn(target)
	if err != nil {
		if logf != nil {
			logf("HTTP proxy dial %s failed: %v", target, err)
		}
		if obs != nil {
			obs("http", target, 0, 0, 0, float64(time.Since(t0).Milliseconds()), err)
		}
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer remote.Close()

	if req.Method == http.MethodConnect {
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		// Flush any buffered bytes from br if present
		if br.Buffered() > 0 {
			pre := make([]byte, br.Buffered())
			_, _ = io.ReadFull(br, pre)
			_, _ = remote.Write(pre)
		}
		tx, rx, ttfbMs, e1, e2 := pipeBidirectionalStatsContext(ctx, c, remote, txCounter, rxCounter)
		if obs != nil {
			var perr error
			if e2 != nil {
				perr = e2
			} else if e1 != nil {
				perr = e1
			}
			obs("http-connect", target, tx, rx, ttfbMs, float64(time.Since(t0).Milliseconds()), perr)
		}
		return
	}

	// Plain HTTP request forwarding (AUD-35: strip hop-by-hop Proxy-* headers)
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Authenticate")
	if err := req.Write(remote); err != nil {
		return
	}
	tx, rx, ttfbMs, e1, e2 := pipeBidirectionalStatsContext(ctx, c, remote, txCounter, rxCounter)
	if obs != nil {
		var perr error
		if e2 != nil {
			perr = e2
		} else if e1 != nil {
			perr = e1
		}
		obs("http-plain", target, tx, rx, ttfbMs, float64(time.Since(t0).Milliseconds()), perr)
	}
}
