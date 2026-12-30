//go:build linux

package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"proto-lab/pkg/aether/core"
)

const (
	// Android Optimization: local TUN MTU=9000 slashes TUN syscalls by ~6.7x
	// with zero change to outer LTE MSS (outer helix legs use standard path MTU).
	tunMTU            uint32 = 9000
	tunFrontHeadroom         = 128 // Front headroom for sing-tun IP+UDP headers (zero double-copy, M-11/M-23)
	maxConcurrentDNS         = 128
	tunStopWaitBudget        = 300 * time.Millisecond
	tunUDPIdleTimeout        = 30 * time.Second
)

var (
	// System stack requires a /30 IPv4 and /126 IPv6 subnet so sing-tun owns
	// addr (.1) for the kernel TCP listener and nextAddr (.2) for NAT peer rewriting.
	tunIPv4Prefix = netip.MustParsePrefix("10.88.0.1/30")
	tunIPv6Prefix = netip.MustParsePrefix("fd88::1/126")
)

// trackedTun wraps a sing-tun Tun (and LinuxTUN when supported) so StopTun()
// can deterministically wait for active read/write loops to unwind cleanly.
// CL-14: mu synchronizes closing state with wg.Add(1) so Wait() can never race Add(1).
type trackedTun struct {
	tun.Tun
	mu      sync.RWMutex
	closing bool
	wg      sync.WaitGroup
}

type trackedLinuxTun struct {
	*trackedTun
	linux tun.LinuxTUN
}

func (t *trackedTun) enterIO() bool {
	t.mu.RLock()
	if t.closing {
		t.mu.RUnlock()
		return false
	}
	t.wg.Add(1)
	t.mu.RUnlock()
	return true
}

func (t *trackedTun) leaveIO() {
	t.wg.Done()
}

func (t *trackedTun) Read(p []byte) (int, error) {
	if !t.enterIO() {
		return 0, os.ErrClosed
	}
	defer t.leaveIO()
	return t.Tun.Read(p)
}

func (t *trackedTun) Write(p []byte) (int, error) {
	if !t.enterIO() {
		return 0, os.ErrClosed
	}
	defer t.leaveIO()
	return t.Tun.Write(p)
}

func (t *trackedTun) Close() error {
	t.mu.Lock()
	t.closing = true
	t.mu.Unlock()
	return t.Tun.Close()
}

func (t *trackedTun) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (t *trackedLinuxTun) FrontHeadroom() int { return t.linux.FrontHeadroom() }
func (t *trackedLinuxTun) BatchSize() int     { return t.linux.BatchSize() }
func (t *trackedLinuxTun) TXChecksumOffload() bool {
	return t.linux.TXChecksumOffload()
}

func (t *trackedLinuxTun) BatchRead(buffers [][]byte, offset int, readN []int) (int, error) {
	if !t.enterIO() {
		return 0, os.ErrClosed
	}
	defer t.leaveIO()
	return t.linux.BatchRead(buffers, offset, readN)
}

func (t *trackedLinuxTun) BatchWrite(buffers [][]byte, offset int) (int, error) {
	if !t.enterIO() {
		return 0, os.ErrClosed
	}
	defer t.leaveIO()
	return t.linux.BatchWrite(buffers, offset)
}

type tunManager struct {
	engine    *core.ClientEngine
	ln        *net.UnixListener
	sock      string
	dns       *dnsCache
	dnsPool   *persistentDNSTunnel
	directIPs *directIPTable
	dnsSem    chan struct{}

	// AUD-21: lifecycleMu serializes AttachFD, StopTun, ResetNetwork, and Close
	// so concurrent attach/stop calls never race or leak file descriptors.
	lifecycleMu  sync.Mutex
	stackCtx     context.Context
	stackCancel  context.CancelFunc
	stack        tun.Stack
	tunWrap      *trackedTun
	active       atomic.Bool
	ipv6Disabled atomic.Bool

	tokenMu  sync.RWMutex
	apiToken string
}

func newTunManager(engine *core.ClientEngine) *tunManager {
	return &tunManager{
		engine:    engine,
		dns:       newDNSCache(),
		dnsPool:   newPersistentDNSTunnelContext(engine.DialTargetContext, defaultDNSUpstreams, defaultDNSTimeout),
		directIPs: newDirectIPTable(),
		dnsSem:    make(chan struct{}, maxConcurrentDNS),
	}
}

func (m *tunManager) Active() bool  { return m.active.Load() }
func (m *tunManager) ResetDNSConn() { m.dnsPool.Reset() }

// SetAPIToken sets the per-session secret required on aether_tun.sock alongside SCM_RIGHTS (CL-15).
func (m *tunManager) SetAPIToken(token string) {
	m.tokenMu.Lock()
	m.apiToken = strings.TrimSpace(token)
	m.tokenMu.Unlock()
}

func (m *tunManager) verifyTunControlToken(got []byte) bool {
	m.tokenMu.RLock()
	expected := m.apiToken
	m.tokenMu.RUnlock()
	if expected == "" {
		return false
	}
	trimmed := strings.TrimSpace(string(got))
	if len(trimmed) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1
}

// SetIPv6Disabled toggles DNS AAAA/HTTPS/SVCB suppression when Android IPv6 TUN setup fails (CL-10).
func (m *tunManager) SetIPv6Disabled(disabled bool) {
	if prev := m.ipv6Disabled.Swap(disabled); prev != disabled {
		m.dns.Clear()
	}
}

// verifyTunCharDevice verifies that an FD received over SCM_RIGHTS refers to a character device
// (/dev/tun), rejecting arbitrary files, sockets, or pipes (CL-15).
func verifyTunCharDevice(fd int) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat fd=%d: %w", fd, err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFCHR {
		return fmt.Errorf("fd=%d is not a character device (mode=0%o)", fd, st.Mode)
	}
	return nil
}

// SetMailMode adjusts the TUN DNS multiplexer timeout for high-latency Mail-Drafts mode (18s)
// vs standard low-latency TCP/UDP carriers (3s).
func (m *tunManager) SetMailMode(enabled bool) {
	if enabled {
		m.dnsPool.SetTimeout(mailCarrierDNSTimeout)
	} else {
		m.dnsPool.SetTimeout(defaultDNSTimeout)
	}
}

func (m *tunManager) ResetNetwork() {
	m.dns.Clear()
	m.directIPs.Clear()
	m.lifecycleMu.Lock()
	st := m.stack
	m.lifecycleMu.Unlock()
	if st != nil {
		st.ResetNetwork()
	}
}

func (m *tunManager) currentStackCtx() context.Context {
	m.lifecycleMu.Lock()
	ctx := m.stackCtx
	m.lifecycleMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (m *tunManager) StartListener(sockPath string) error {
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		return err
	}
	m.ln = ln
	m.sock = sockPath
	go m.acceptLoop()
	m.engine.Logf("Android TUN SCM_RIGHTS socket listening at %s (0600 + SO_PEERCRED)", sockPath)
	return nil
}

func (m *tunManager) acceptLoop() {
	for {
		uc, err := m.ln.AcceptUnix()
		if err != nil {
			return
		}
		go m.handleUnixConn(uc)
	}
}

func (m *tunManager) handleUnixConn(uc *net.UnixConn) {
	defer uc.Close()
	if err := verifyUnixPeerUID(uc, uint32(os.Getuid())); err != nil {
		m.engine.Logf("[SEC] Rejected TUN SCM_RIGHTS peer: %v", err)
		return
	}
	bufData := make([]byte, 256)
	oob := make([]byte, syscall.CmsgSpace(4))
	_ = uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, oobn, _, _, err := uc.ReadMsgUnix(bufData, oob)
	if err != nil {
		return
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return
	}
	var allFDs []int
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err != nil || len(fds) == 0 {
			continue
		}
		allFDs = append(allFDs, fds...)
	}
	if len(allFDs) == 0 {
		return
	}
	// CODE-P3-04b: Close any extra ancillary FDs so malformed/duplicate SCM_RIGHTS never leak descriptors.
	for _, extra := range allFDs[1:] {
		_ = syscall.Close(extra)
	}
	fd := allFDs[0]
	// CL-15: Require per-session AETHER_API_TOKEN alongside SCM_RIGHTS and verify S_IFCHR (/dev/tun).
	if !m.verifyTunControlToken(bufData[:n]) {
		_ = syscall.Close(fd)
		m.engine.Logf("[SEC] Rejected TUN SCM_RIGHTS fd=%d: invalid session API token", fd)
		_, _ = uc.Write([]byte{0})
		return
	}
	if err := verifyTunCharDevice(fd); err != nil {
		_ = syscall.Close(fd)
		m.engine.Logf("[SEC] Rejected TUN SCM_RIGHTS: %v", err)
		_, _ = uc.Write([]byte{0})
		return
	}
	if err := m.AttachFD(fd); err != nil {
		m.engine.Logf("TUN attach fd=%d failed: %v", fd, err)
		_, _ = uc.Write([]byte{0})
		return
	}
	_, _ = uc.Write([]byte{1})
}

// AttachFD attaches an Android VpnService TUN file descriptor to native sing-tun (system stack).
// On error, AttachFD closes fd before returning so callers never leak or double-close it.
func (m *tunManager) AttachFD(fd int) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stopTunLocked()

	// CRITICAL: Put Android VpnService TUN fd into non-blocking mode BEFORE os.NewFile
	// inside sing-tun so Go's epoll netpoller owns it and Close() immediately wakes tunLoop
	// with zero FD-reuse race and <50ms StopTun() completion!
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("setnonblock tun fd=%d: %w", fd, err)
	}

	tunOpts := tun.Options{
		Name:                      "tun0",
		FileDescriptor:            fd,
		MTU:                       tunMTU,
		Inet4Address:              []netip.Prefix{tunIPv4Prefix},
		Inet6Address:              []netip.Prefix{tunIPv6Prefix},
		GSO:                       false,
		EXP_ExternalConfiguration: true, // Android VpnService owns interface & routes
		Logger:                    logger.NOP(),
	}
	rawTun, err := tun.New(tunOpts)
	if err != nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("sing-tun New: %w", err)
	}
	// Ownership of fd has now transferred to rawTun (os.File).
	tracked, tunIf := wrapTrackedTun(rawTun)

	stackCtx, cancel := context.WithCancel(context.Background())
	stackOpts := tun.StackOptions{
		Context:                stackCtx,
		Tun:                    tunIf,
		TunOptions:             tunOpts,
		UDPTimeout:             30 * time.Second,
		ICMPTimeout:            30 * time.Second,
		Handler:                &aetherTunHandler{mgr: m},
		Logger:                 logger.NOP(),
		ForwarderBindInterface: false,
	}

	st, err := tun.NewStack(androidTunStackName, stackOpts)
	if err != nil {
		cancel()
		_ = tracked.Close()
		return fmt.Errorf("sing-tun NewStack(%s): %w", androidTunStackName, err)
	}
	if err := rawTun.Start(); err != nil {
		cancel()
		_ = st.Close()
		_ = tracked.Close()
		return fmt.Errorf("sing-tun tun.Start: %w", err)
	}
	if err := st.Start(); err != nil {
		cancel()
		_ = st.Close()
		_ = tracked.Close()
		tracked.Wait(tunStopWaitBudget)
		return fmt.Errorf("sing-tun stack.Start: %w", err)
	}

	m.stackCtx = stackCtx
	m.stackCancel = cancel
	m.stack = st
	m.tunWrap = tracked
	m.active.Store(true)

	m.engine.Logf("Android L3 TUN v7.6.1 ACTIVE (sing-tun %s stack, fd=%d, MTU=%d, ICMP Port Unreachable + PMTUD, Split-Tunnel DNS/SNI, UDP-over-Helix=%v)", androidTunStackName, fd, tunMTU, m.engine.UDPRelayEnabled())
	return nil
}

type aetherTunHandler struct {
	mgr *tunManager
}

var _ tun.Handler = (*aetherTunHandler)(nil)

// JudgeFlow routes TCP to the native kernel stack, hijacks UDP/53 to our non-blocking DNS
// multiplexer (full MTU=9000 payloads), returns real ICMPv4/ICMPv6 Port Unreachable for
// QUIC UDP/443 (<50ms Chrome/YouTube TCP fallback!), accepts all other UDP ports when
// UDP-over-Helix is enabled (games, Discord voice, WebRTC, Telegram calls), and passes
// ICMP (Echo + PMTUD) cleanly through.
func (h *aetherTunHandler) JudgeFlow(network uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
	switch network {
	case uint8(header.UDPProtocolNumber):
		if destination.Port() == 53 {
			return tun.FlowVerdict{Action: tun.ActionHijackDNS}
		}
		if destination.Port() == 443 {
			// AUD-22 + Stage 2: real ICMPv4/ICMPv6 Port Unreachable for QUIC -> <50ms TCP fallback.
			return tun.FlowVerdict{Action: tun.ActionReject}
		}
		if h.mgr.engine.UDPRelayEnabled() {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		return tun.FlowVerdict{Action: tun.ActionReject}
	case uint8(header.TCPProtocolNumber), uint8(header.ICMPv4ProtocolNumber), uint8(header.ICMPv6ProtocolNumber):
		return tun.FlowVerdict{Action: tun.ActionAccept}
	default:
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
}

func (h *aetherTunHandler) NewDNSPacket(payload []byte, _ M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if len(payload) < 12 || len(payload) > dnsMaxMsgSize {
		return
	}
	// Copy payload synchronously before returning to sing-tun's reusable packetBuffer!
	query := append([]byte(nil), payload...)
	select {
	case h.mgr.dnsSem <- struct{}{}:
		go func() {
			defer func() { <-h.mgr.dnsSem }()
			h.mgr.handleDNSPacket(query, destination, writer)
		}()
	default:
		// Bound DNS concurrency under Android 48MiB GOMEMLIMIT.
	}
}

func (h *aetherTunHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		if onClose != nil {
			onClose(nil)
		}
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetNoDelay(true)
	}
	target := destination.String()
	sr := h.mgr.engine.SplitRouter()
	if sr != nil && sr.Enabled() {
		dstAddr := destination.Addr.Unmap()
		if sr.IsForceProxyIP(dstAddr) {
			h.mgr.engine.Bridge(conn, target)
			return
		}
		if sr.MatchIP(dstAddr) == core.RouteDirect {
			h.mgr.engine.BridgeDirect(conn, target)
			return
		}
		if isTLSPeekPort(destination.Port) {
			sni, wrapped, err := peekClientHelloSNI(conn, sniPeekTimeout)
			if err != nil {
				_ = conn.Close()
				return
			}
			if sni != "" {
				if sr.MatchDomain(sni) == core.RouteDirect {
					h.mgr.engine.BridgeDirect(wrapped, target)
				} else {
					h.mgr.engine.Bridge(wrapped, target)
				}
				return
			}
			if h.mgr.directIPs.Contains(dstAddr) {
				h.mgr.engine.BridgeDirect(wrapped, target)
			} else {
				h.mgr.engine.Bridge(wrapped, target)
			}
			return
		}
		if h.mgr.directIPs.Contains(dstAddr) {
			h.mgr.engine.BridgeDirect(conn, target)
			return
		}
	}
	h.mgr.engine.Bridge(conn, target)
}

func isTLSPeekPort(port uint16) bool {
	switch port {
	case 443, 8443, 2053, 2083, 2096:
		return true
	default:
		return false
	}
}

func writePacketWithHeadroom(writer N.PacketWriter, payload []byte, dst M.Socksaddr) error {
	if len(payload) > int(tunMTU)-48 {
		return nil // M-23: drop single oversized datagram cleanly instead of failing session
	}
	pkt := buf.NewSize(tunFrontHeadroom + len(payload))
	pkt.Resize(tunFrontHeadroom, 0)
	_, _ = pkt.Write(payload)
	return writer.WritePacket(pkt, dst)
}

type singPacketRelay struct {
	conn      N.PacketConn
	hasFamily bool
	isV4      bool
}

func (r *singPacketRelay) ReadPacket(p []byte) (int, core.UDPAddr, error) {
	b := buf.With(p)
	dst, err := r.conn.ReadPacket(b)
	if err != nil {
		return 0, core.UDPAddr{}, err
	}
	n := copy(p, b.Bytes())
	if dst.IsFqdn() {
		return n, core.UDPAddrFromHostPort(dst.Fqdn, dst.Port), nil
	}
	return n, core.UDPAddrFromAddrPort(dst.AddrPort()), nil
}

func (r *singPacketRelay) WritePacket(payload []byte, src core.UDPAddr) error {
	ap, ok := src.AddrPort()
	if !ok {
		return nil
	}
	ip := ap.Addr().Unmap()
	if !ip.IsValid() {
		return nil
	}
	// M-23 / F-13: enforce address family match so sing-tun never corrupts IPv4/IPv6 headers!
	if r.hasFamily && ip.Is4() != r.isV4 {
		return nil
	}
	if len(payload) > int(tunMTU)-48 {
		return nil // M-23: drop single oversized UDP reply cleanly instead of tearing down session
	}
	pkt := buf.NewSize(tunFrontHeadroom + len(payload))
	pkt.Resize(tunFrontHeadroom, 0)
	_, _ = pkt.Write(payload)
	return r.conn.WritePacket(pkt, M.SocksaddrFromNetIP(netip.AddrPortFrom(ip, ap.Port())))
}

func (r *singPacketRelay) Close() error {
	return r.conn.Close()
}

func (h *aetherTunHandler) isDirectUDPTarget(dst core.UDPAddr) bool {
	sr := h.mgr.engine.SplitRouter()
	if sr == nil || !sr.Enabled() {
		return false
	}
	if ap, ok := dst.AddrPort(); ok {
		// CL-04: Never bypass QUIC (443) or STUN/TURN/WebRTC ports via split-tunnel direct UDP.
		if isBlockedDirectUDPPort(ap.Port()) {
			return false
		}
		ip := ap.Addr().Unmap()
		if sr.IsForceProxyIP(ip) {
			return false
		}
		if sr.MatchIP(ip) == core.RouteDirect {
			return true
		}
		return h.mgr.directIPs.Contains(ip)
	}
	if isBlockedDirectUDPPort(dst.Port) {
		return false
	}
	return sr.MatchDomain(dst.Host) == core.RouteDirect
}

func (h *aetherTunHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		if onClose != nil {
			onClose(nil)
		}
	}()
	if !h.mgr.engine.UDPRelayEnabled() {
		_ = conn.Close()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	h.mgr.lifecycleMu.Lock()
	stCtx := h.mgr.stackCtx
	h.mgr.lifecycleMu.Unlock()
	if stCtx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stopWatch := context.AfterFunc(stCtx, cancel)
		defer stopWatch()
	}
	relay := &singPacketRelay{conn: conn}
	if source.Addr.IsValid() {
		relay.hasFamily = true
		relay.isV4 = source.Addr.Unmap().Is4()
	} else if destination.Addr.IsValid() {
		relay.hasFamily = true
		relay.isV4 = destination.Addr.Unmap().Is4()
	}
	_ = h.mgr.engine.BridgeUDPWithRoute(ctx, relay, h.isDirectUDPTarget, tunUDPIdleTimeout)
}

func (m *tunManager) handleDNSPacket(query []byte, destination M.Socksaddr, writer N.PacketWriter) {
	parentCtx := m.currentStackCtx()
	if parentCtx.Err() != nil {
		return
	}
	ipv6Off := m.ipv6Disabled.Load()
	// CL-10: When IPv6 TUN capture failed, return NODATA for AAAA / SVCB / HTTPS queries
	// so apps never receive IPv6 addresses or ipv6hint records that would leak outside tun0.
	if ipv6Off && (isDNSAAAAQuery(query) || isDNSSVCBOrHTTPSQuery(query)) {
		if nodata := buildEmptyDNSNoErrorResponse(query); len(nodata) >= 12 {
			_ = writePacketWithHeadroom(writer, nodata, destination)
		}
		return
	}

	sr := m.engine.SplitRouter()
	splitOn := sr != nil && sr.Enabled()
	wantDirect := false
	qname := ""
	if splitOn {
		qname = parseDNSQuestionName(query)
		if qname != "" {
			wantDirect = sr.MatchDomain(qname) == core.RouteDirect
		}
	}

	if cached, authDirect, hit := m.dns.getWithMeta(query); hit {
		if ipv6Off {
			cached = stripDNSIPv6Records(cached)
		}
		if splitOn {
			if addrs, ttl := extractDNSAnswerIPs(cached); len(addrs) > 0 {
				if wantDirect && authDirect {
					m.directIPs.MarkDirect(addrs, ttl, sr)
				} else if !wantDirect {
					m.directIPs.Unmark(addrs)
				}
			}
		}
		_ = writePacketWithHeadroom(writer, cached, destination)
		return
	}

	var (
		resp          []byte
		err           error
		usedDirectDNS bool
		directDNSAuth bool
	)
	if wantDirect {
		dctx, cancel := context.WithTimeout(parentCtx, 2500*time.Millisecond)
		resp, directDNSAuth, err = directSecureDNSQueryAuth(dctx, qname, query)
		cancel()
		if err == nil && len(resp) >= 12 {
			usedDirectDNS = true
		}
	}
	if !usedDirectDNS {
		if parentCtx.Err() != nil {
			return
		}
		resp, err = m.dnsPool.QueryContext(parentCtx, query)
		if err != nil || len(resp) < 12 {
			return
		}
	}
	if ipv6Off {
		resp = stripDNSIPv6Records(resp)
	}
	if splitOn {
		if addrs, ttl := extractDNSAnswerIPs(resp); len(addrs) > 0 {
			if wantDirect && usedDirectDNS && directDNSAuth {
				// M-24 / F-16 / CL-04: ONLY mark IPs direct when resolved via authenticated encrypted
				// direct DNS (NEVER on tunnel fallback or unauthenticated plaintext UDP/53!).
				m.directIPs.MarkDirect(addrs, ttl, sr)
			} else if !wantDirect {
				m.directIPs.Unmark(addrs)
			}
		}
	}
	// Do not cache tunnel-fallback answers for direct domains so direct DNS recovers cleanly without poisoning.
	if !wantDirect || usedDirectDNS {
		m.dns.putWithMeta(query, resp, wantDirect && usedDirectDNS && directDNSAuth)
	}
	_ = writePacketWithHeadroom(writer, resp, destination)
}

func (m *tunManager) StopTun() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopTunLocked()
}

func (m *tunManager) stopTunLocked() {
	m.active.Store(false)
	m.dns.Clear()
	m.directIPs.Clear()
	// Non-blocking DNS reset aborts any hung DNS queries in < 1ms.
	m.dnsPool.Reset()

	if m.stackCancel != nil {
		m.stackCancel()
		m.stackCancel = nil
	}
	m.stackCtx = nil
	if m.stack != nil {
		_ = m.stack.Close()
		m.stack = nil
	}
	if m.tunWrap != nil {
		// Closing trackedTun closes the netpoller-owned os.File, waking tunLoop immediately
		// and deferring kernel close(fd) until poll.FD read/write locks release (zero FD-reuse race).
		_ = m.tunWrap.Close()
		m.tunWrap.Wait(tunStopWaitBudget)
		m.tunWrap = nil
	}
}

func (m *tunManager) Close() {
	m.StopTun()
	if m.ln != nil {
		_ = m.ln.Close()
	}
	if m.sock != "" {
		_ = os.Remove(m.sock)
	}
}
