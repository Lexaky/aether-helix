package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
)

func startLocalUDPEchoServer(t *testing.T) (netip.AddrPort, *atomic.Int64, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP echo: %v", err)
	}
	var recvCount atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, from, rerr := conn.ReadFromUDPAddrPort(buf)
			if rerr != nil {
				return
			}
			recvCount.Add(1)
			_, _ = conn.WriteToUDP(buf[:n], net.UDPAddrFromAddrPort(from))
		}
	}()
	la := conn.LocalAddr().(*net.UDPAddr)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(la.Port))
	return ap, &recvCount, func() {
		_ = conn.Close()
		<-done
	}
}

func TestUDPDatagramFramingAndValidation(t *testing.T) {
	cases := []struct {
		name    string
		addr    UDPAddr
		payload []byte
	}{
		{
			name:    "ipv4",
			addr:    UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:5353")),
			payload: []byte("hello-udp-v4"),
		},
		{
			name:    "ipv6",
			addr:    UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700:4700::1111]:3478")),
			payload: []byte("hello-udp-v6"),
		},
		{
			name:    "domain",
			addr:    UDPAddrFromHostPort("voice.discord.media", 50001),
			payload: []byte("hello-domain-udp"),
		},
		{
			name:    "empty-payload",
			addr:    UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.8.8:1234")),
			payload: []byte{},
		},
		{
			name:    "max-payload-65507",
			addr:    UDPAddrFromAddrPort(netip.MustParseAddrPort("9.9.9.9:9999")),
			payload: bytes.Repeat([]byte{0xAB}, MaxUDPPayloadSize),
		},
	}

	readBuf := make([]byte, MaxUDPPayloadSize)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteUDPDatagram(&buf, tc.addr, tc.payload); err != nil {
				t.Fatalf("WriteUDPDatagram: %v", err)
			}
			gotAddr, gotPayload, err := ReadUDPDatagram(&buf, readBuf)
			if err != nil {
				t.Fatalf("ReadUDPDatagram: %v", err)
			}
			if gotAddr != tc.addr {
				t.Fatalf("addr mismatch: got %+v want %+v", gotAddr, tc.addr)
			}
			if !bytes.Equal(gotPayload, tc.payload) {
				t.Fatalf("payload mismatch: got %dB want %dB", len(gotPayload), len(tc.payload))
			}
		})
	}

	// Oversized payload (> 65507 B) must be rejected on both write and read.
	var overBuf bytes.Buffer
	oversized := make([]byte, MaxUDPPayloadSize+1)
	if err := WriteUDPDatagram(&overBuf, UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:80")), oversized); !errors.Is(err, ErrUDPPayloadTooBig) {
		t.Fatalf("expected ErrUDPPayloadTooBig on write, got %v", err)
	}
	wireOversized := []byte{
		UDPAtypIPv4, 1, 1, 1, 1,
		0x00, 0x50, // port 80
		0xFF, 0xE4, // 65508 > 65507
	}
	if _, _, err := ReadUDPDatagram(bytes.NewReader(wireOversized), readBuf); !errors.Is(err, ErrUDPPayloadTooBig) {
		t.Fatalf("expected ErrUDPPayloadTooBig on read, got %v", err)
	}

	// Unknown ATYP, empty domain, zero port, truncated frame must be rejected cleanly.
	malformed := [][]byte{
		{0x99, 1, 2, 3, 4, 0, 80, 0, 1, 'a'},              // bad atyp
		{UDPAtypDomain, 0x00, 0, 80, 0, 1, 'a'},           // zero-length domain
		{UDPAtypIPv4, 1, 1, 1, 1, 0, 0, 0, 1, 'a'},        // port 0
		{UDPAtypIPv4, 1, 1, 1, 1, 0, 80, 0, 10, 'a', 'b'}, // truncated payload
	}
	for i, raw := range malformed {
		if _, _, err := ReadUDPDatagram(bytes.NewReader(raw), readBuf); err == nil {
			t.Fatalf("case %d: expected error for malformed UDP datagram", i)
		}
	}

	// IPv4-mapped IPv6 (::ffff:127.0.0.1) decoded via ATYP=4 must stay Is4In6() so SSRF blocks it.
	var mappedFrame bytes.Buffer
	mappedFrame.WriteByte(UDPAtypIPv6)
	ip16 := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	mappedFrame.Write(ip16[:])
	mappedFrame.Write([]byte{0x13, 0x88, 0x00, 0x02, 'h', 'i'})
	gotMapped, _, err := ReadUDPDatagram(&mappedFrame, readBuf)
	if err != nil {
		t.Fatalf("ReadUDPDatagram mapped ipv6: %v", err)
	}
	if !gotMapped.Addr.Is4In6() || !IsBlockedUpstreamIP(gotMapped.Addr) {
		t.Fatalf("expected decoded ::ffff:127.0.0.1 to remain 4-in-6 and SSRF-blocked, got %v", gotMapped.Addr)
	}
}

func TestServerUDPRelaySSRFEnforcementIdleAndCancelTeardown(t *testing.T) {
	echoAP, recvCount, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	// 1. Strict SSRF enforcement (AllowPrivateForTest=false): loopback IPv4, ::ffff:127.0.0.1,
	//    DNS "localhost", private RFC1918, CGNAT, and metadata IP must ALL be blocked!
	t.Run("ssrf_blocked_by_default", func(t *testing.T) {
		rec := diag.NewRecorder("server-udp-ssrf", "")
		defer rec.Close()

		ctx, cancel := context.WithCancel(context.Background())
		c1, c2 := net.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			HandleServerStreamFullWithOptions(c2, "helix", rec, nil, ProxyOptions{
				AllowPrivateForTest: false,
				Context:             ctx,
			})
		}()

		if err := WriteRelayUDPHeader(c1); err != nil {
			t.Fatalf("WriteRelayUDPHeader: %v", err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatalf("ReadConnectReply: %v", err)
		}

		// Send packets targeting blocked private/loopback/metadata destinations.
		blockedTargets := []UDPAddr{
			UDPAddrFromAddrPort(echoAP),
			{Addr: netip.MustParseAddr("::ffff:127.0.0.1"), Port: echoAP.Port()},
			{Host: "localhost", Port: echoAP.Port()},
			UDPAddrFromAddrPort(netip.MustParseAddrPort("169.254.169.254:53")),
			UDPAddrFromAddrPort(netip.MustParseAddrPort("10.0.0.1:5000")),
			UDPAddrFromAddrPort(netip.MustParseAddrPort("192.168.1.1:5000")),
			UDPAddrFromAddrPort(netip.MustParseAddrPort("100.64.0.1:5000")),
		}
		for _, dst := range blockedTargets {
			if err := WriteUDPDatagram(c1, dst, []byte("ssrf-probe")); err != nil {
				t.Fatalf("WriteUDPDatagram(%s): %v", dst, err)
			}
		}

		time.Sleep(150 * time.Millisecond)
		if got := recvCount.Load(); got != 0 {
			t.Fatalf("SSRF bypass: local UDP echo server received %d packets!", got)
		}

		// Cancel parentCtx -> immediate server teardown with zero hang!
		t0 := time.Now()
		cancel()
		select {
		case <-srvDone:
			if dur := time.Since(t0); dur > 300*time.Millisecond {
				t.Fatalf("server UDP relay took %v to exit after parentCtx cancel", dur)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("server UDP relay did not exit on parentCtx cancel")
		}
		_ = c1.Close()

		snap := rec.Snapshot()
		ssrfEvents := 0
		for _, ev := range snap.RecentEvents {
			if ev.ErrClass == "ssrf_blocked" {
				ssrfEvents++
			}
		}
		if ssrfEvents < len(blockedTargets) {
			t.Fatalf("expected >= %d ssrf_blocked diag events, got %d", len(blockedTargets), ssrfEvents)
		}
	})

	// 2. AllowPrivateForTest=true: loopback IPv4 and "localhost" domain echo succeed.
	t.Run("allow_private_echo_and_idle_timeout", func(t *testing.T) {
		origIdle := udpRelayServerIdleTimeout
		udpRelayServerIdleTimeout = 180 * time.Millisecond
		defer func() { udpRelayServerIdleTimeout = origIdle }()

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseG := runtime.NumGoroutine()

		c1, c2 := net.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			HandleServerStreamFullWithOptions(c2, "helix", nil, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
			})
		}()

		if err := WriteRelayUDPHeader(c1); err != nil {
			t.Fatalf("WriteRelayUDPHeader: %v", err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatalf("ReadConnectReply: %v", err)
		}

		sess := NewUDPRelaySession(c1)
		defer sess.Close()
		buf := make([]byte, 4096)

		// Echo via IPv4 literal
		msg1 := []byte("udp-echo-ipv4-ok")
		if err := sess.Send(UDPAddrFromAddrPort(echoAP), msg1); err != nil {
			t.Fatalf("Send ipv4: %v", err)
		}
		n, src, err := sess.Recv(buf)
		if err != nil {
			t.Fatalf("Recv ipv4: %v", err)
		}
		if !bytes.Equal(buf[:n], msg1) || src != UDPAddrFromAddrPort(echoAP) {
			t.Fatalf("ipv4 echo mismatch: got=%q from=%s want=%q from=%s", buf[:n], src, msg1, echoAP)
		}

		// Echo via Domain (ATYP=3 -> "localhost")
		msg2 := []byte("udp-echo-domain-ok")
		if err := sess.Send(UDPAddr{Host: "localhost", Port: echoAP.Port()}, msg2); err != nil {
			t.Fatalf("Send domain: %v", err)
		}
		n, src, err = sess.Recv(buf)
		if err != nil {
			t.Fatalf("Recv domain: %v", err)
		}
		if !bytes.Equal(buf[:n], msg2) || src.Port != echoAP.Port() {
			t.Fatalf("domain echo mismatch: got=%q from=%s", buf[:n], src)
		}

		// Stay idle > udpRelayServerIdleTimeout -> server must close relay cleanly without leaking goroutines!
		select {
		case <-srvDone:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("server UDP relay did not expire on idle deadline")
		}
		_ = sess.Close()

		runtime.GC()
		time.Sleep(40 * time.Millisecond)
		if afterG := runtime.NumGoroutine(); afterG > baseG+4 {
			t.Fatalf("goroutine leak after server UDP relay idle teardown: baseG=%d afterG=%d", baseG, afterG)
		}
	})

	// 3. Malformed frame immediately tears down server relay cleanly.
	t.Run("malformed_frame_closes_stream", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			HandleServerStreamFullWithOptions(c2, "helix", nil, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
			})
		}()
		if err := WriteRelayUDPHeader(c1); err != nil {
			t.Fatal(err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatal(err)
		}
		_, _ = c1.Write([]byte{0x77, 0x00, 0x01}) // Invalid ATYP
		select {
		case <-srvDone:
		case <-time.After(1 * time.Second):
			t.Fatal("server UDP relay did not close on malformed datagram frame")
		}
	})
}

func TestUDPOverHelixEndToEndAndSOCKS5UDPAssociate(t *testing.T) {
	echoAP, _, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "udp-over-helix-e2e-psk-v74"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	defer eng.Stop()
	if eng.Diag != nil {
		defer eng.Diag.Close()
	}

	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = false
	if !cfg.UDPRelay {
		t.Fatal("expected DefaultConfig to have UDPRelay=true")
	}
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	eng.mu.Lock()
	socksAddr := eng.socksLn.Addr().String()
	eng.mu.Unlock()

	// 1. Direct ClientEngine.OpenUDPRelay end-to-end echo over Helix stream.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := eng.OpenUDPRelay(ctx)
	if err != nil {
		t.Fatalf("OpenUDPRelay: %v", err)
	}
	recvBuf := make([]byte, 4096)
	for i := 0; i < 5; i++ {
		payload := []byte("HELIX-UDP-ECHO-" + string(rune('A'+i)))
		if err := sess.Send(UDPAddrFromAddrPort(echoAP), payload); err != nil {
			t.Fatalf("sess.Send %d: %v", i, err)
		}
		n, src, rerr := sess.Recv(recvBuf)
		if rerr != nil {
			t.Fatalf("sess.Recv %d: %v", i, rerr)
		}
		if !bytes.Equal(recvBuf[:n], payload) || src != UDPAddrFromAddrPort(echoAP) {
			t.Fatalf("packet %d mismatch: got=%q src=%s", i, recvBuf[:n], src)
		}
	}
	_ = sess.Close()

	// 2. Full RFC 1928 SOCKS5 UDP ASSOCIATE (0x03) over loopback-only UDP socket!
	tcpCtrl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	_ = tcpCtrl.SetDeadline(time.Now().Add(4 * time.Second))
	// Auth: NO AUTH
	if _, err := tcpCtrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var authRep [2]byte
	if _, err := io.ReadFull(tcpCtrl, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v %x", err, authRep)
	}
	// Request: CMD=0x03 (UDP ASSOCIATE), DST=0.0.0.0:0
	if _, err := tcpCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var assocRep [10]byte
	if _, err := io.ReadFull(tcpCtrl, assocRep[:]); err != nil {
		t.Fatalf("read UDP ASSOCIATE reply: %v", err)
	}
	if assocRep[0] != 0x05 || assocRep[1] != 0x00 || assocRep[3] != 0x01 {
		t.Fatalf("unexpected UDP ASSOCIATE reply: %x", assocRep)
	}
	bndIP := net.IP(assocRep[4:8])
	bndPort := binary.BigEndian.Uint16(assocRep[8:10])
	if !bndIP.Equal(net.IPv4(127, 0, 0, 1)) || bndPort == 0 {
		t.Fatalf("expected loopback 127.0.0.1:<nonzero>, got %s:%d", bndIP, bndPort)
	}
	_ = tcpCtrl.SetDeadline(time.Time{})

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer clientUDP.Close()
	relayUDPAddr := &net.UDPAddr{IP: bndIP, Port: int(bndPort)}

	// Send FRAG != 0 packet (must be silently dropped per RFC 1928) followed by valid IPv4 UDP packet.
	badFrag := []byte{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, byte(echoAP.Port() >> 8), byte(echoAP.Port()), 'X'}
	_, _ = clientUDP.WriteToUDP(badFrag, relayUDPAddr)

	socksMsg := []byte("SOCKS5-UDP-OVER-HELIX-OK")
	pktBuf := make([]byte, 256)
	wirePkt, err := encodeSOCKS5UDPPacket(pktBuf, UDPAddrFromAddrPort(echoAP), socksMsg)
	if err != nil {
		t.Fatalf("encodeSOCKS5UDPPacket: %v", err)
	}
	if _, err := clientUDP.WriteToUDP(wirePkt, relayUDPAddr); err != nil {
		t.Fatalf("WriteToUDP socks5: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
	rn, _, err := clientUDP.ReadFromUDP(recvBuf)
	if err != nil {
		t.Fatalf("ReadFromUDP socks5 reply: %v", err)
	}
	gotSrc, gotPayload, ok := parseSOCKS5UDPHeader(recvBuf[:rn])
	if !ok || !bytes.Equal(gotPayload, socksMsg) || gotSrc != UDPAddrFromAddrPort(echoAP) {
		t.Fatalf("socks5 udp echo mismatch: ok=%v payload=%q src=%s", ok, gotPayload, gotSrc)
	}

	if st := eng.Status(); !st.UDPRelay || st.UDPActiveSessions < 1 {
		t.Fatalf("expected UDPRelay=true and UDPActiveSessions>=1, got %+v", st)
	}

	// Close controlling TCP connection -> UDP association MUST tear down immediately!
	_ = tcpCtrl.Close()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Status().UDPActiveSessions == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if active := eng.Status().UDPActiveSessions; active != 0 {
		t.Fatalf("SOCKS5 UDP association leaked after TCP close: UDPActiveSessions=%d", active)
	}

	// 3. Disabled UDPRelay config must reject OpenUDPRelay and SOCKS5 UDP ASSOCIATE cleanly.
	cfgOff := cfg
	cfgOff.UDPRelay = false
	if err := eng.Start(cfgOff); err != nil {
		t.Fatalf("engine.Start(UDPRelay=false): %v", err)
	}
	if _, err := eng.OpenUDPRelay(context.Background()); !errors.Is(err, ErrUDPRelayDisabled) {
		t.Fatalf("expected ErrUDPRelayDisabled, got %v", err)
	}
	eng.mu.Lock()
	socksAddrOff := eng.socksLn.Addr().String()
	eng.mu.Unlock()
	tc2, err := net.DialTimeout("tcp", socksAddrOff, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc2.Close()
	_ = tc2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = tc2.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(tc2, authRep[:])
	_, _ = tc2.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	_, _ = io.ReadFull(tc2, assocRep[:])
	if assocRep[1] != 0x07 {
		t.Fatalf("expected SOCKS5 reply 0x07 when UDPRelay=false, got 0x%02x", assocRep[1])
	}
}

type mockPacket struct {
	dst     UDPAddr
	payload []byte
}

type chanPacketRelay struct {
	in     chan mockPacket
	out    chan mockPacket
	closed atomic.Bool
	done   chan struct{}
}

func newChanPacketRelay() *chanPacketRelay {
	return &chanPacketRelay{
		in:   make(chan mockPacket, 8),
		out:  make(chan mockPacket, 8),
		done: make(chan struct{}),
	}
}

func (r *chanPacketRelay) ReadPacket(buf []byte) (int, UDPAddr, error) {
	select {
	case p := <-r.in:
		n := copy(buf, p.payload)
		return n, p.dst, nil
	case <-r.done:
		return 0, UDPAddr{}, io.EOF
	}
}

func (r *chanPacketRelay) WritePacket(payload []byte, src UDPAddr) error {
	cp := append([]byte(nil), payload...)
	select {
	case r.out <- mockPacket{dst: src, payload: cp}:
		return nil
	case <-r.done:
		return io.ErrClosedPipe
	}
}

func (r *chanPacketRelay) Close() error {
	if r.closed.CompareAndSwap(false, true) {
		close(r.done)
	}
	return nil
}

func TestBridgeUDPSplitTunnelDirectAndForceProxy(t *testing.T) {
	echoAP, _, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	// Point ClientEngine at an unreachable server port -> direct LAN/loopback MUST bypass Helix cleanly!
	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", "split-udp-psk-000000")
	cfg.TCPPort = 1
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true
	cfg.UDPRelay = true
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	// Verify SplitRouter routes loopback direct and Telegram force-proxy IP via proxy.
	sr := eng.SplitRouter()
	if sr.MatchIP(echoAP.Addr()) != RouteDirect {
		t.Fatalf("expected %s to match RouteDirect", echoAP.Addr())
	}
	if sr.MatchIP(netip.MustParseAddr("149.154.167.50")) != RouteProxy || !sr.IsForceProxyIP(netip.MustParseAddr("149.154.167.50")) {
		t.Fatalf("expected Telegram IP to stay RouteProxy + IsForceProxyIP")
	}

	relay := newChanPacketRelay()
	ctx, cancel := context.WithCancel(context.Background())
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		_ = eng.BridgeUDP(ctx, relay)
	}()

	msg := []byte("split-direct-udp-ok")
	relay.in <- mockPacket{dst: UDPAddrFromAddrPort(echoAP), payload: msg}

	select {
	case reply := <-relay.out:
		if !bytes.Equal(reply.payload, msg) || reply.dst != UDPAddrFromAddrPort(echoAP) {
			t.Fatalf("direct UDP echo mismatch: got=%q from=%s", reply.payload, reply.dst)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for split-tunnel direct UDP echo")
	}

	cancel()
	select {
	case <-bridgeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("BridgeUDP did not exit promptly after cancel")
	}
	if eng.Status().DirectConns < 1 || eng.Status().UDPActiveSessions != 0 {
		t.Fatalf("unexpected counters after BridgeUDP: %+v", eng.Status())
	}
}

func TestConfigUDPRelayAndDesyncModeURIRoundTrip(t *testing.T) {
	cfg := DefaultConfig("203.0.113.10", "test-psk-v74-roundtrip")
	if !cfg.UDPRelay {
		t.Fatal("expected DefaultConfig UDPRelay=true")
	}
	if cfg.OuterPQ {
		t.Fatal("expected DefaultConfig OuterPQ=false (v8.2.7 1-segment ClientHello avoids RU ISP TSPU multi-segment drop)")
	}
	if cfg.DesyncMode != DesyncPresetAuto {
		t.Fatalf("expected DefaultConfig DesyncMode empty, got %q", cfg.DesyncMode)
	}

	cfg.DesyncMode = DesyncPresetTLSRecSoft
	cfg.UDPRelay = true
	cfg.OuterPQ = true
	uri := cfg.ToURI()
	if !strings.Contains(uri, "desync=tlsrec_soft") || !strings.Contains(uri, "udp=1") || !strings.Contains(uri, "outer_pq=1") {
		t.Fatalf("ToURI missing desync/udp/outer_pq params: %s", uri)
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if parsed.DesyncMode != DesyncPresetTLSRecSoft || !parsed.UDPRelay || !parsed.OuterPQ {
		t.Fatalf("parsed mismatch: desync=%q udp=%v outer_pq=%v", parsed.DesyncMode, parsed.UDPRelay, parsed.OuterPQ)
	}

	// Explicit UDPRelay=false & OuterPQ=false round-trip through ToURI/ParseURI and raw JSON.
	cfg.UDPRelay = false
	cfg.OuterPQ = false
	cfg.DesyncMode = DesyncPresetTLSRec
	uriOff := cfg.ToURI()
	if !strings.Contains(uriOff, "udp=0") || !strings.Contains(uriOff, "outer_pq=0") || !strings.Contains(uriOff, "desync=tlsrec") {
		t.Fatalf("ToURI(off) unexpected: %s", uriOff)
	}
	parsedOff, err := ParseURI(uriOff)
	if err != nil {
		t.Fatalf("ParseURI(off): %v", err)
	}
	if parsedOff.UDPRelay || parsedOff.OuterPQ || parsedOff.DesyncMode != DesyncPresetTLSRec {
		t.Fatalf("parsedOff mismatch: udp=%v outer_pq=%v desync=%q", parsedOff.UDPRelay, parsedOff.OuterPQ, parsedOff.DesyncMode)
	}

	// Legacy JSON omitting udp_relay & outer_pq defaults UDPRelay=true and OuterPQ=false; explicit opt-in stays true.
	legacy, err := ParseURI(`{"host":"1.2.3.4","psk":"legacy-psk"}`)
	if err != nil {
		t.Fatalf("ParseURI legacy json: %v", err)
	}
	if !legacy.UDPRelay || legacy.OuterPQ || legacy.DesyncMode != "" {
		t.Fatalf("legacy json defaults wrong: udp=%v outer_pq=%v desync=%q", legacy.UDPRelay, legacy.OuterPQ, legacy.DesyncMode)
	}
	explicitOn, err := ParseURI(`{"host":"1.2.3.4","psk":"legacy-psk","udp_relay":false,"outer_pq":true,"desync_mode":"auto"}`)
	if err != nil {
		t.Fatalf("ParseURI explicit outer_pq=true: %v", err)
	}
	if explicitOn.UDPRelay || !explicitOn.OuterPQ || explicitOn.DesyncMode != "" {
		t.Fatalf("explicit json mismatch: udp=%v outer_pq=%v desync=%q", explicitOn.UDPRelay, explicitOn.OuterPQ, explicitOn.DesyncMode)
	}

	// URL-style aether:// with query params
	urlCfg, err := ParseURI("aether://secretpsk@1.2.3.4:443?desync=tlsrec_soft&udp=0&outer_pq=1")
	if err != nil {
		t.Fatalf("ParseURI url-style: %v", err)
	}
	if urlCfg.DesyncMode != DesyncPresetTLSRecSoft || urlCfg.UDPRelay || !urlCfg.OuterPQ {
		t.Fatalf("url-style mismatch: desync=%q udp=%v outer_pq=%v", urlCfg.DesyncMode, urlCfg.UDPRelay, urlCfg.OuterPQ)
	}
}

func TestFastTorstClientHelloRSTEscalationAndSoftPreset(t *testing.T) {
	// 1. Explicit DesyncMode="tlsrec_soft" starts at soft fragmentation and works E2E against a real server!
	t.Run("explicit_soft_preset_e2e", func(t *testing.T) {
		echoAddr, stopEcho := startLocalEchoServer(t)
		defer stopEcho()

		srvPort := getFreePort(t)
		const psk = "soft-desync-e2e-psk"
		srv, err := StartServer(ServerConfig{
			TCPPort:             srvPort,
			PSK:                 psk,
			SNI:                 "localhost",
			RealityDonor:        "127.0.0.1:1",
			AllowPrivateForTest: true,
		})
		if err != nil {
			t.Fatalf("StartServer: %v", err)
		}
		defer srv.Close()

		eng := NewClientEngine()
		defer eng.Stop()
		cfg := DefaultConfig("127.0.0.1", psk)
		cfg.TCPPort = srvPort
		cfg.SNI = "localhost"
		cfg.DesyncMode = DesyncPresetTLSRecSoft
		cfg.ServerStaticPub = srv.ServerStaticPubB64()
		cfg.ServerCertPin = srv.CertPinB64()
		cfg.Carrier = CarrierHelix
		cfg.SocksAddr = "127.0.0.1:0"
		cfg.HTTPAddr = "127.0.0.1:0"
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if got := eng.CurrentDesyncMode(); got != reality.DesyncTLSRecSoft {
			t.Fatalf("expected initial desync=%q, got %q", reality.DesyncTLSRecSoft, got)
		}

		st, err := eng.DialTarget(echoAddr)
		if err != nil {
			t.Fatalf("DialTarget under tlsrec_soft failed: %v", err)
		}
		msg := []byte("TLSREC-SOFT-PRESET-ECHO-OK!")
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		_ = st.Close()
		if !bytes.Equal(msg, got) {
			t.Fatalf("echo mismatch: got=%q want=%q", got, msg)
		}
	})

	// 2. Immediate ClientHello TCP RST -> fast torst escalation:
	//    level 0 ("") -> level 1 ("tlsrec_soft") -> level 2 ("tlsrec") -> level 3 (rotate AltSNIs).
	t.Run("fast_torst_clienthello_rst_escalation", func(t *testing.T) {
		rstLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen rst mock: %v", err)
		}
		defer rstLn.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, aerr := rstLn.Accept()
				if aerr != nil {
					return
				}
				// Read a slice of ClientHello then send an abrupt TCP RST (SO_LINGER=0).
				var tmp [128]byte
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = c.Read(tmp[:])
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = c.Close()
			}
		}()

		eng := NewClientEngine()
		defer eng.Stop()
		cfg := DefaultConfig("127.0.0.1", "torst-psk-v74")
		cfg.SNI = "primary.example.com"
		cfg.AltSNIs = []string{"alt1.example.com", "alt2.example.com"}
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()

		if got := eng.CurrentDesyncMode(); got != reality.DesyncNone {
			t.Fatalf("expected initial desync empty, got %q", got)
		}

		// Canceled context must NOT falsely escalate.
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := eng.dialRealityConn(canceledCtx, cfg, rstLn.Addr().String(), cfg.SNI, true); err == nil {
			t.Fatal("expected error with canceled ctx")
		}
		if got := eng.CurrentDesyncMode(); got != reality.DesyncNone {
			t.Fatalf("canceled ctx falsely escalated desync to %q", got)
		}

		// 1st ClientHello RST/EOF -> level 0 -> tlsrec_soft
		dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err = eng.dialRealityConn(dctx, cfg, rstLn.Addr().String(), eng.currentDialSNI(cfg), true)
		dcancel()
		if err == nil {
			t.Fatal("expected RST/EOF dial error on attempt 1")
		}
		if got := eng.CurrentDesyncMode(); got != reality.DesyncTLSRecSoft {
			t.Fatalf("attempt 1: expected desync=%q, got %q (err=%v)", reality.DesyncTLSRecSoft, got, err)
		}

		// 2nd ClientHello RST/EOF -> level 1 -> tlsrec
		dctx, dcancel = context.WithTimeout(context.Background(), 2*time.Second)
		_, err = eng.dialRealityConn(dctx, cfg, rstLn.Addr().String(), eng.currentDialSNI(cfg), true)
		dcancel()
		if err == nil {
			t.Fatal("expected RST/EOF dial error on attempt 2")
		}
		if got := eng.CurrentDesyncMode(); got != reality.DesyncTLSRec {
			t.Fatalf("attempt 2: expected desync=%q, got %q (err=%v)", reality.DesyncTLSRec, got, err)
		}

		// 3rd ClientHello RST/EOF -> level 2 -> rotate AltSNIs to alt1.example.com
		dctx, dcancel = context.WithTimeout(context.Background(), 2*time.Second)
		_, err = eng.dialRealityConn(dctx, cfg, rstLn.Addr().String(), eng.currentDialSNI(cfg), true)
		dcancel()
		if err == nil {
			t.Fatal("expected RST/EOF dial error on attempt 3")
		}
		if sni := eng.currentDialSNI(cfg); sni != "alt1.example.com" {
			t.Fatalf("attempt 3: expected rotated SNI alt1.example.com, got %q", sni)
		}

		// 4th ClientHello RST/EOF -> rotate AltSNIs to alt2.example.com
		dctx, dcancel = context.WithTimeout(context.Background(), 2*time.Second)
		_, err = eng.dialRealityConn(dctx, cfg, rstLn.Addr().String(), eng.currentDialSNI(cfg), true)
		dcancel()
		if err == nil {
			t.Fatal("expected RST/EOF dial error on attempt 4")
		}
		if sni := eng.currentDialSNI(cfg); sni != "alt2.example.com" {
			t.Fatalf("attempt 4: expected rotated SNI alt2.example.com, got %q", sni)
		}

		// Verify fast torst log message was recorded.
		foundLog := false
		for _, line := range eng.Status().Logs {
			if strings.Contains(line, "Fast torst: ClientHello RST/EOF -> escalating") {
				foundLog = true
				break
			}
		}
		if !foundLog {
			t.Fatalf("expected Fast torst escalation log line, got logs=%v", eng.Status().Logs)
		}

		_ = rstLn.Close()
		wg.Wait()
	})
}

func TestUDPDatagramDecodeBytesAndShortBufferSafety(t *testing.T) {
	dst := UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53"))
	payload := []byte("short-buf-safe")

	// Undersized dst buffers must return error cleanly instead of panicking (F-19).
	for _, sz := range []int{0, 1, 4, 8, 12} {
		if _, err := encodeUDPDatagram(make([]byte, sz), dst, payload); err == nil {
			t.Fatalf("encodeUDPDatagram(len=%d) expected error, got nil", sz)
		}
		if _, err := encodeSOCKS5UDPPacket(make([]byte, sz), dst, payload); err == nil {
			t.Fatalf("encodeSOCKS5UDPPacket(len=%d) expected error, got nil", sz)
		}
	}

	// decodeUDPDatagramBytes round-trip + IPv4-mapped IPv6 preserved unmapped for SSRF.
	buf := make([]byte, 256)
	wire, err := encodeUDPDatagram(buf, dst, payload)
	if err != nil {
		t.Fatalf("encodeUDPDatagram: %v", err)
	}
	gotAddr, gotPay, err := decodeUDPDatagramBytes(wire)
	if err != nil || gotAddr != dst || !bytes.Equal(gotPay, payload) {
		t.Fatalf("decodeUDPDatagramBytes mismatch: addr=%v pay=%q err=%v", gotAddr, gotPay, err)
	}
	// Trailing byte mismatch must be rejected.
	if _, _, err := decodeUDPDatagramBytes(append(append([]byte(nil), wire...), 0xFF)); err == nil {
		t.Fatal("expected decodeUDPDatagramBytes to reject trailing bytes")
	}

	mapped := UDPAddr{Addr: netip.MustParseAddr("::ffff:127.0.0.1"), Port: 5353}
	wireM, err := encodeUDPDatagram(buf, mapped, []byte("ok"))
	if err != nil {
		t.Fatalf("encodeUDPDatagram mapped: %v", err)
	}
	gotM, _, err := decodeUDPDatagramBytes(wireM)
	if err != nil || !gotM.Addr.Is4In6() || !IsBlockedUpstreamIP(gotM.Addr) {
		t.Fatalf("expected mapped IPv6 to remain Is4In6 & SSRF blocked, got %v err=%v", gotM.Addr, err)
	}
}

func TestServerUDPRelayConcurrencyCapsGlobalAndPerSession(t *testing.T) {
	origGlobal := udpRelayMaxGlobal
	origPerSess := udpRelayMaxPerSession
	udpRelayMaxGlobal = 3
	udpRelayMaxPerSession = 2
	t.Cleanup(func() {
		udpRelayMaxGlobal = origGlobal
		udpRelayMaxPerSession = origPerSess
	})

	rec := diag.NewRecorder("udp-caps", "")
	defer rec.Close()

	openRelay := func(sessKey string) (net.Conn, chan struct{}, error) {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleServerStreamFullWithOptions(c2, "helix", rec, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
				SessionKey:          sessKey,
			})
		}()
		if err := WriteRelayUDPHeader(c1); err != nil {
			_ = c1.Close()
			<-done
			return nil, nil, err
		}
		if err := ReadConnectReply(c1); err != nil {
			_ = c1.Close()
			<-done
			return nil, nil, err
		}
		return c1, done, nil
	}

	// Session A opens 2 relays (at per-session limit = 2).
	a1, da1, err := openRelay("sess-A")
	if err != nil {
		t.Fatalf("sess-A #1 failed: %v", err)
	}
	a2, da2, err := openRelay("sess-A")
	if err != nil {
		t.Fatalf("sess-A #2 failed: %v", err)
	}
	// Session A #3 MUST be rejected by per-session cap!
	if a3, da3, err := openRelay("sess-A"); err == nil {
		_ = a3.Close()
		<-da3
		t.Fatal("expected sess-A #3 to be rejected by per-session UDP cap=2")
	}
	// Session B #1 succeeds (global = 3 = limit).
	b1, db1, err := openRelay("sess-B")
	if err != nil {
		t.Fatalf("sess-B #1 failed: %v", err)
	}
	// Session C #1 MUST be rejected by global cap=3!
	if c1, dc1, err := openRelay("sess-C"); err == nil {
		_ = c1.Close()
		<-dc1
		t.Fatal("expected sess-C #1 to be rejected by global UDP cap=3")
	}

	// Closing one relay releases both global and per-session slots cleanly.
	_ = a1.Close()
	<-da1
	c2, dc2, err := openRelay("sess-C")
	if err != nil {
		t.Fatalf("sess-C after release failed: %v", err)
	}
	_ = c2.Close()
	_ = a2.Close()
	_ = b1.Close()
	<-dc2
	<-da2
	<-db1
}

func TestServerUDPRelayAddressRestrictedConeAndHardMaxLifetime(t *testing.T) {
	// Echo server on 127.0.0.1 that captures the server relay's bound UDP port.
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	relayAddrCh := make(chan netip.AddrPort, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rerr := echoConn.ReadFromUDPAddrPort(buf)
			if rerr != nil {
				return
			}
			select {
			case relayAddrCh <- from:
			default:
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
	echoAP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), echoPort)

	// Subtest 1: Direct LRU capacity/eviction verification.
	t.Run("address_restricted_cone_lru", func(t *testing.T) {
		lru := newAllowedUDPPeerLRU(2)
		ip1 := netip.MustParseAddr("1.1.1.1")
		ip2 := netip.MustParseAddr("8.8.8.8")
		ip3 := netip.MustParseAddr("9.9.9.9")
		lru.Allow(ip1)
		lru.Allow(ip2)
		if !lru.Contains(ip2) || !lru.Contains(ip1) {
			t.Fatal("expected ip1 and ip2 in LRU")
		}
		// ip1 was accessed last (MRU), so ip2 is now LRU; adding ip3 evicts ip2, keeping ip1!
		lru.Allow(ip3)
		if !lru.Contains(ip1) || !lru.Contains(ip3) || lru.Contains(ip2) {
			t.Fatalf("unexpected LRU eviction state: ip1=%v ip2=%v ip3=%v", lru.Contains(ip1), lru.Contains(ip2), lru.Contains(ip3))
		}
	})

	// Subtest 2: Live relay drops unsolicited packets from uncontacted loopback alias 127.0.0.2
	// AND does not extend idle timeout when unsolicited packets arrive!
	t.Run("unsolicited_packet_dropped_and_does_not_extend_idle", func(t *testing.T) {
		rogueConn, rerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0})
		if rerr != nil {
			t.Skipf("loopback alias 127.0.0.2 unavailable on this host: %v", rerr)
		}
		defer rogueConn.Close()

		origIdle := udpRelayServerIdleTimeout
		udpRelayServerIdleTimeout = 250 * time.Millisecond
		defer func() { udpRelayServerIdleTimeout = origIdle }()

		c1, c2 := net.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			HandleServerStreamFullWithOptions(c2, "helix", nil, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
			})
		}()
		if err := WriteRelayUDPHeader(c1); err != nil {
			t.Fatal(err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatal(err)
		}
		sess := NewUDPRelaySession(c1)
		defer sess.Close()

		if err := sess.Send(UDPAddrFromAddrPort(echoAP), []byte("hello-cone")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, _, err := sess.Recv(buf)
		if err != nil || string(buf[:n]) != "hello-cone" {
			t.Fatalf("authorized echo failed: got=%q err=%v", buf[:n], err)
		}
		relayAP := <-relayAddrCh

		// Spam unsolicited packets from 127.0.0.2 every 40ms -> must NEVER be delivered and must NOT keep relay alive!
		stopSpam := make(chan struct{})
		go func() {
			tick := time.NewTicker(40 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stopSpam:
					return
				case <-tick.C:
					_, _ = rogueConn.WriteToUDPAddrPort([]byte("UNSOLICITED-FLOOD"), relayAP)
				}
			}
		}()
		defer close(stopSpam)

		recvErrCh := make(chan error, 1)
		go func() {
			rb := make([]byte, 2048)
			rn, src, err := sess.Recv(rb)
			if err == nil {
				recvErrCh <- errors.New("received unsolicited packet from " + src.String() + ": " + string(rb[:rn]))
				return
			}
			recvErrCh <- nil
		}()

		select {
		case <-srvDone:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("unsolicited UDP flood kept server relay alive past idle timeout!")
		}
		if err := <-recvErrCh; err != nil {
			t.Fatal(err)
		}
	})

	// Subtest 3: Hard max lifetime tears down active relay even under continuous authorized traffic!
	t.Run("hard_max_lifetime_enforced", func(t *testing.T) {
		origIdle := udpRelayServerIdleTimeout
		origMax := udpRelayServerMaxLifetime
		udpRelayServerIdleTimeout = 5 * time.Second
		udpRelayServerMaxLifetime = 240 * time.Millisecond
		defer func() {
			udpRelayServerIdleTimeout = origIdle
			udpRelayServerMaxLifetime = origMax
		}()

		c1, c2 := net.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			HandleServerStreamFullWithOptions(c2, "helix", nil, nil, ProxyOptions{
				AllowPrivateForTest: true,
				Context:             context.Background(),
			})
		}()
		if err := WriteRelayUDPHeader(c1); err != nil {
			t.Fatal(err)
		}
		if err := ReadConnectReply(c1); err != nil {
			t.Fatal(err)
		}
		sess := NewUDPRelaySession(c1)
		defer sess.Close()

		// Continuously ping every 40ms (would keep idle timeout alive forever).
		go func() {
			rb := make([]byte, 256)
			for {
				if err := sess.Send(UDPAddrFromAddrPort(echoAP), []byte("keepalive")); err != nil {
					return
				}
				if _, _, err := sess.Recv(rb); err != nil {
					return
				}
				time.Sleep(40 * time.Millisecond)
			}
		}()

		select {
		case <-srvDone:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("server UDP relay ignored hard max lifetime!")
		}
	})
}

func TestUDPRelayNegativeDNSCache(t *testing.T) {
	cache := make(map[string]cachedUDPIP)
	key := "nonexistent-neg-cache-test.invalid"
	sentinel := errors.New("no such host (cached)")
	storeUDPDNSCache(cache, key, cachedUDPIP{negErr: sentinel, expires: time.Now().Add(udpRelayNegDNSCacheTTL)}, time.Now())

	t0 := time.Now()
	_, err := resolveAndCheckUDPTarget(context.Background(), UDPAddr{Host: key, Port: 53}, true, false, cache)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected cached negative DNS error, got %v", err)
	}
	if time.Since(t0) > 50*time.Millisecond {
		t.Fatalf("negative DNS cache hit took too long: %v", time.Since(t0))
	}
}

type mtuRejectingRelay struct {
	*chanPacketRelay
	maxBytes int
	dropped  atomic.Int32
}

func (r *mtuRejectingRelay) WritePacket(payload []byte, src UDPAddr) error {
	if len(payload) > r.maxBytes {
		r.dropped.Add(1)
		return ErrUDPPacketOversized
	}
	return r.chanPacketRelay.WritePacket(payload, src)
}

func TestBridgeUDPDropsOversizedReplyWithoutClosingSession(t *testing.T) {
	echoAP, _, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	eng := NewClientEngine()
	defer eng.Stop()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.TCPPort = 1
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true
	cfg.UDPRelay = true
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}

	relay := &mtuRejectingRelay{
		chanPacketRelay: newChanPacketRelay(),
		maxBytes:        100,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = eng.BridgeUDPDirect(ctx, relay)
	}()

	// 1. Send jumbo (>100B) packet -> reply exceeds local MTU -> MUST be dropped cleanly!
	relay.in <- mockPacket{dst: UDPAddrFromAddrPort(echoAP), payload: bytes.Repeat([]byte("J"), 256)}
	time.Sleep(120 * time.Millisecond)

	// 2. Send normal (20B) packet on the SAME session -> MUST still succeed!
	okMsg := []byte("still-alive-after-mtu")
	relay.in <- mockPacket{dst: UDPAddrFromAddrPort(echoAP), payload: okMsg}
	select {
	case rep := <-relay.out:
		if !bytes.Equal(rep.payload, okMsg) {
			t.Fatalf("unexpected reply after oversized drop: %q", rep.payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("M-23 regression: single oversized UDP reply killed the entire BridgeUDP session!")
	}
	if relay.dropped.Load() < 1 {
		t.Fatal("expected oversized reply to trigger MTU drop path")
	}
	cancel()
	<-done
}

func TestUDPOverHelixDatagramPathAndAnyTLSFallback(t *testing.T) {
	echoAP, _, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "deadbeefcafebabe0123456789abcdef0123456789abcdef"
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// 1. CarrierHelix MUST use unreliable Conflux cmdDATAGRAM (0x0B) with dupSmall=true!
	engH := NewClientEngine()
	defer engH.Stop()
	cfgH := DefaultConfig("127.0.0.1", psk)
	cfgH.TCPPort = srvPort
	cfgH.SNI = "localhost"
	cfgH.ServerStaticPub = srv.ServerStaticPubB64()
	cfgH.ServerCertPin = srv.CertPinB64()
	cfgH.Carrier = CarrierHelix
	cfgH.SocksAddr = "127.0.0.1:0"
	cfgH.HTTPAddr = "127.0.0.1:0"
	if err := engH.Start(cfgH); err != nil {
		t.Fatalf("Start(Helix): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dgSess, err := engH.OpenUDPRelay(ctx)
	if err != nil {
		t.Fatalf("OpenUDPRelay(Helix): %v", err)
	}
	if dgSess.dgFlow == nil {
		t.Fatal("M-10 regression: CarrierHelix OpenUDPRelay did not use Conflux cmdDATAGRAM flow")
	}
	rb := make([]byte, 4096)
	for _, msg := range [][]byte{[]byte("small-voice-100B"), bytes.Repeat([]byte("M"), 1200)} {
		if err := dgSess.Send(UDPAddrFromAddrPort(echoAP), msg); err != nil {
			t.Fatalf("dgSess.Send(%dB): %v", len(msg), err)
		}
		n, src, rerr := dgSess.Recv(rb)
		if rerr != nil {
			t.Fatalf("dgSess.Recv(%dB): %v", len(msg), rerr)
		}
		if !bytes.Equal(rb[:n], msg) || src != UDPAddrFromAddrPort(echoAP) {
			t.Fatalf("cmdDATAGRAM echo mismatch: got=%dB src=%s want=%dB", n, src, len(msg))
		}
	}
	_ = dgSess.Close()

	// Confirm server handled UDP via cmdDATAGRAM path.
	foundDG := false
	for _, ev := range srv.Diag.Snapshot().RecentEvents {
		if ev.Target == "UDP_DATAGRAM" {
			foundDG = true
			break
		}
	}
	if !foundDG {
		t.Fatalf("expected server diag to record UDP_DATAGRAM event")
	}

	// 2. Non-Conflux carrier (AnyTLS, full_carriers builds) MUST seamlessly fall back to CmdRelayUDP (0x06) stream!
	if !fullCarriersEnabled {
		return
	}
	engA := NewClientEngine()
	defer engA.Stop()
	cfgA := cfgH
	cfgA.Carrier = CarrierAnyTLS
	if err := engA.Start(cfgA); err != nil {
		t.Fatalf("Start(AnyTLS): %v", err)
	}
	stSess, err := engA.OpenUDPRelay(ctx)
	if err != nil {
		t.Fatalf("OpenUDPRelay(AnyTLS): %v", err)
	}
	if stSess.dgFlow != nil || stSess.stream == nil {
		t.Fatal("expected AnyTLS OpenUDPRelay to fall back to CmdRelayUDP (0x06) stream")
	}
	fbMsg := []byte("anytls-cmdrelayudp-fallback-ok")
	if err := stSess.Send(UDPAddrFromAddrPort(echoAP), fbMsg); err != nil {
		t.Fatalf("stSess.Send: %v", err)
	}
	n, src, err := stSess.Recv(rb)
	if err != nil || !bytes.Equal(rb[:n], fbMsg) || src != UDPAddrFromAddrPort(echoAP) {
		t.Fatalf("AnyTLS fallback UDP echo mismatch: got=%q src=%s err=%v", rb[:n], src, err)
	}
	_ = stSess.Close()
}
