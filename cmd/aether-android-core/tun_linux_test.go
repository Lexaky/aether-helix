//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"proto-lab/pkg/aether/core"
)

func TestSingTunJudgeFlowICMPUnreachableAndDNS(t *testing.T) {
	mgr := newTunManager(core.NewClientEngine())
	h := &aetherTunHandler{mgr: mgr}
	src := netip.MustParseAddrPort("10.88.0.1:54321")

	// UDP/53 -> ActionHijackDNS (full MTU=9000 DNS path).
	vDNS := h.JudgeFlow(uint8(header.UDPProtocolNumber), src, netip.MustParseAddrPort("1.1.1.1:53"), nil)
	if vDNS.Action != tun.ActionHijackDNS {
		t.Fatalf("expected ActionHijackDNS for UDP/53, got %v", vDNS.Action)
	}

	// UDP/443 (QUIC) -> ActionReject (real ICMPv4/ICMPv6 Port Unreachable -> <50ms TCP fallback).
	vQUIC := h.JudgeFlow(uint8(header.UDPProtocolNumber), src, netip.MustParseAddrPort("142.250.74.46:443"), nil)
	if vQUIC.Action != tun.ActionReject {
		t.Fatalf("expected ActionReject (ICMP Port Unreachable) for QUIC UDP/443, got %v", vQUIC.Action)
	}

	// Non-443/non-53 UDP (Discord voice, WebRTC, games, Telegram calls) -> ActionAccept when UDP relay enabled.
	for _, dst := range []string{"162.159.130.233:50000", "149.154.167.50:5222", "198.51.100.10:27015", "[2606:4700:4700::1111]:3478"} {
		vUDP := h.JudgeFlow(uint8(header.UDPProtocolNumber), src, netip.MustParseAddrPort(dst), nil)
		if vUDP.Action != tun.ActionAccept {
			t.Fatalf("expected ActionAccept for non-443 UDP %s when UDPRelay enabled, got %v", dst, vUDP.Action)
		}
	}

	// When UDP relay is explicitly disabled, non-53 UDP falls back to ActionReject.
	cfgOff := core.DefaultConfig("127.0.0.1", "test-psk-udp-off")
	cfgOff.TCPPort = 1
	cfgOff.SocksAddr = "127.0.0.1:0"
	cfgOff.HTTPAddr = "127.0.0.1:0"
	cfgOff.UDPRelay = false
	if err := mgr.engine.Start(cfgOff); err != nil {
		t.Fatalf("Start(UDPRelay=false): %v", err)
	}
	defer mgr.engine.Stop()
	vUDPOff := h.JudgeFlow(uint8(header.UDPProtocolNumber), src, netip.MustParseAddrPort("162.159.130.233:50000"), nil)
	if vUDPOff.Action != tun.ActionReject {
		t.Fatalf("expected ActionReject for non-443 UDP when UDPRelay disabled, got %v", vUDPOff.Action)
	}

	// TCP/443 -> ActionAccept (native kernel TCP stack).
	vTCP := h.JudgeFlow(uint8(header.TCPProtocolNumber), src, netip.MustParseAddrPort("142.250.74.46:443"), nil)
	if vTCP.Action != tun.ActionAccept {
		t.Fatalf("expected ActionAccept for TCP/443, got %v", vTCP.Action)
	}

	// ICMPv4 & ICMPv6 -> ActionAccept (Echo + PMTUD pass-through).
	vICMP4 := h.JudgeFlow(uint8(header.ICMPv4ProtocolNumber), src, netip.MustParseAddrPort("1.1.1.1:0"), nil)
	if vICMP4.Action != tun.ActionAccept {
		t.Fatalf("expected ActionAccept for ICMPv4, got %v", vICMP4.Action)
	}
	vICMP6 := h.JudgeFlow(uint8(header.ICMPv6ProtocolNumber), netip.MustParseAddrPort("[fd88::1]:0"), netip.MustParseAddrPort("[2606:4700:4700::1111]:0"), nil)
	if vICMP6.Action != tun.ActionAccept {
		t.Fatalf("expected ActionAccept for ICMPv6, got %v", vICMP6.Action)
	}
}

func TestStopTunFastUnderHangingDNS(t *testing.T) {
	mgr := newTunManager(core.NewClientEngine())
	mgr.dnsPool = newPersistentDNSTunnel(func(_ string) (io.ReadWriteCloser, error) {
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53"}, 3*time.Second)

	doneQ := make(chan struct{})
	go func() {
		_, _ = mgr.dnsPool.Query(buildTestDNSQuery(0x9999, "hang-stop.test", 1))
		close(doneQ)
	}()
	time.Sleep(50 * time.Millisecond)

	t0 := time.Now()
	mgr.StopTun()
	if dur := time.Since(t0); dur > 500*time.Millisecond {
		t.Fatalf("StopTun() took %v under hanging DNS (limit 500ms)", dur)
	}
	select {
	case <-doneQ:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("hung DNS query did not unblock after StopTun()")
	}
}

type testSingPacket struct {
	data []byte
	dst  M.Socksaddr
}

type mockSingPacketConn struct {
	in     chan testSingPacket
	out    chan testSingPacket
	closed atomic.Bool
	done   chan struct{}
}

func newMockSingPacketConn() *mockSingPacketConn {
	return &mockSingPacketConn{
		in:   make(chan testSingPacket, 4),
		out:  make(chan testSingPacket, 4),
		done: make(chan struct{}),
	}
}

func (m *mockSingPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	select {
	case p := <-m.in:
		_, _ = b.Write(p.data)
		return p.dst, nil
	case <-m.done:
		return M.Socksaddr{}, io.EOF
	}
}

func (m *mockSingPacketConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	cp := append([]byte(nil), b.Bytes()...)
	b.Release()
	select {
	case m.out <- testSingPacket{data: cp, dst: dst}:
		return nil
	case <-m.done:
		return io.ErrClosedPipe
	}
}

func (m *mockSingPacketConn) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		close(m.done)
	}
	return nil
}

func (m *mockSingPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (m *mockSingPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (m *mockSingPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (m *mockSingPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestSingTunUDPSplitRoutingAndStopTunTeardown(t *testing.T) {
	eng := core.NewClientEngine()
	defer eng.Stop()
	cfg := core.DefaultConfig("127.0.0.1", "test-psk-tun-udp")
	cfg.TCPPort = 1
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true
	cfg.UDPRelay = true
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	mgr := newTunManager(eng)
	stackCtx, stackCancel := context.WithCancel(context.Background())
	mgr.stackCtx = stackCtx
	mgr.stackCancel = stackCancel
	h := &aetherTunHandler{mgr: mgr}

	// Mark a RU IP in directIPTable and verify routing precedence (including ForceProxyIP override).
	ruIP := netip.MustParseAddr("77.88.55.77")
	tgIP := netip.MustParseAddr("149.154.167.50")
	mgr.directIPs.MarkDirect([]netip.Addr{ruIP, tgIP}, 60*time.Second, eng.SplitRouter())

	if !h.isDirectUDPTarget(core.UDPAddrFromAddrPort(netip.AddrPortFrom(ruIP, 5000))) {
		t.Fatal("expected DNS-learned RU IP to route direct for UDP")
	}
	if !h.isDirectUDPTarget(core.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.168.1.25:9000"))) {
		t.Fatal("expected LAN IP to route direct for UDP")
	}
	if h.isDirectUDPTarget(core.UDPAddrFromAddrPort(netip.AddrPortFrom(tgIP, 5222))) {
		t.Fatal("Telegram IsForceProxyIP MUST NEVER bypass direct for UDP")
	}
	if h.isDirectUDPTarget(core.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.4.4:3478"))) {
		t.Fatal("expected foreign IP to route through Helix UDP relay")
	}

	// Verify NewPacketConnectionEx echoes local direct UDP and cancels cleanly on StopTun().
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		rb := make([]byte, 2048)
		for {
			n, from, rerr := echoConn.ReadFromUDPAddrPort(rb)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(rb[:n], net.UDPAddrFromAddrPort(from))
		}
	}()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
	echoDst := M.SocksaddrFromNetIP(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), echoPort))

	pc := newMockSingPacketConn()
	var onClosed atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.NewPacketConnectionEx(context.Background(), pc, M.Socksaddr{}, echoDst, func(error) {
			onClosed.Store(true)
		})
	}()

	pc.in <- testSingPacket{data: []byte("android-tun-udp-ok"), dst: echoDst}
	select {
	case rep := <-pc.out:
		if string(rep.data) != "android-tun-udp-ok" || rep.dst.Port != echoPort {
			t.Fatalf("unexpected UDP reply: data=%q dst=%v", rep.data, rep.dst)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NewPacketConnectionEx direct UDP echo")
	}

	t0 := time.Now()
	mgr.StopTun()
	select {
	case <-done:
		if dur := time.Since(t0); dur > 500*time.Millisecond {
			t.Fatalf("NewPacketConnectionEx took %v to exit on StopTun()", dur)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("NewPacketConnectionEx did not unwind on StopTun()")
	}
	if !onClosed.Load() {
		t.Fatal("expected onClose callback to fire on NewPacketConnectionEx teardown")
	}
}

type recordingPacketWriter struct {
	mu       sync.Mutex
	headroom []int
	packets  [][]byte
}

func (w *recordingPacketWriter) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	w.mu.Lock()
	w.headroom = append(w.headroom, b.Start())
	w.packets = append(w.packets, append([]byte(nil), b.Bytes()...))
	w.mu.Unlock()
	b.Release()
	return nil
}

func TestHandleDNSPacketNoMarkDirectOnFallbackHeadroomAndCacheClear(t *testing.T) {
	eng := core.NewClientEngine()
	defer eng.Stop()
	cfg := core.DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.TCPPort = 1
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	// Point direct DNS upstreams to a closed local port so direct UDP DNS fails fast and triggers tunnel DNS fallback!
	origDirect := defaultDirectDNSUpstreams
	defaultDirectDNSUpstreams = []string{"127.0.0.1:1"}
	t.Cleanup(func() { defaultDirectDNSUpstreams = origDirect })

	foreignFallbackIP := netip.MustParseAddr("185.199.108.153")
	mgr := newTunManager(eng)
	stackCtx, stackCancel := context.WithCancel(context.Background())
	mgr.stackCtx = stackCtx
	mgr.stackCancel = stackCancel
	defer mgr.StopTun()

	mgr.dnsPool = newPersistentDNSTunnelContext(func(_ context.Context, _ string) (io.ReadWriteCloser, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var lenBuf [2]byte
			for {
				if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				resp := buildTestDNSResponseWithIPs(req, []netip.Addr{foreignFallbackIP}, 120)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c2.Write(out)
			}
		}()
		return c1, nil
	}, []string{"1.1.1.1:53"}, 2*time.Second)

	w := &recordingPacketWriter{}
	qRU := buildTestDNSQuery(0x5151, "ya.ru", 1)
	mgr.handleDNSPacket(qRU, M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53")), w)

	w.mu.Lock()
	gotPkts := len(w.packets)
	gotHeadroom := 0
	if gotPkts > 0 {
		gotHeadroom = w.headroom[0]
	}
	w.mu.Unlock()

	if gotPkts != 1 {
		t.Fatalf("expected 1 DNS response via tunnel fallback, got %d", gotPkts)
	}
	// M-11 / M-23: DNS downlink MUST allocate pooled buffer with >=128B front headroom (not buf.As 0 headroom)!
	if gotHeadroom < tunFrontHeadroom {
		t.Fatalf("expected DNS downlink front headroom >= %d, got %d", tunFrontHeadroom, gotHeadroom)
	}
	// M-24 / F-16: Tunnel fallback IP MUST NOT be marked direct!
	if mgr.directIPs.Contains(foreignFallbackIP) {
		t.Fatalf("M-24 regression: tunnel DNS fallback IP %s was falsely marked direct!", foreignFallbackIP)
	}

	// M-24: StopTun and ResetNetwork MUST clear dnsCache!
	qForeign := buildTestDNSQuery(0x6262, "example.com", 1)
	mgr.handleDNSPacket(qForeign, M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53")), w)
	if _, hit := mgr.dns.get(qForeign); !hit {
		t.Fatal("expected example.com response in dnsCache before ResetNetwork")
	}
	mgr.ResetNetwork()
	if _, hit := mgr.dns.get(qForeign); hit {
		t.Fatal("M-24 regression: ResetNetwork() did not clear dnsCache")
	}
	mgr.handleDNSPacket(qForeign, M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53")), w)
	if _, hit := mgr.dns.get(qForeign); !hit {
		t.Fatal("expected example.com response in dnsCache before StopTun")
	}
	mgr.StopTun()
	if _, hit := mgr.dns.get(qForeign); hit {
		t.Fatal("M-24 regression: StopTun() did not clear dnsCache")
	}
}

func TestSingPacketRelayFamilyMatchAndOversizedDrop(t *testing.T) {
	pc := newMockSingPacketConn()
	relay := &singPacketRelay{conn: pc, hasFamily: true, isV4: true}

	// 1. IPv6 source on IPv4 flow MUST be dropped cleanly without writing to sing-tun!
	if err := relay.WritePacket([]byte("v6-mismatch"), core.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700:4700::1111]:53"))); err != nil {
		t.Fatalf("WritePacket v6 mismatch returned error: %v", err)
	}
	// 2. Oversized payload (> tunMTU-48) MUST be dropped cleanly without error!
	if err := relay.WritePacket(make([]byte, int(tunMTU)), core.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53"))); err != nil {
		t.Fatalf("WritePacket oversized returned error: %v", err)
	}
	select {
	case unexpected := <-pc.out:
		t.Fatalf("expected mismatched/oversized packets to be dropped, got %dB to %v", len(unexpected.data), unexpected.dst)
	default:
	}

	// 3. Matching IPv4 normal packet succeeds!
	if err := relay.WritePacket([]byte("v4-ok"), core.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53"))); err != nil {
		t.Fatalf("WritePacket v4 normal: %v", err)
	}
	select {
	case rep := <-pc.out:
		if string(rep.data) != "v4-ok" {
			t.Fatalf("unexpected v4 reply: %q", rep.data)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for valid IPv4 packet")
	}
}
