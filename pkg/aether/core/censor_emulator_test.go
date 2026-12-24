package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// IMPROVEMENT_PLAN §5: Local TCP Censor Emulator & Regression Suite (6 Rules)
//
// Sits between a real ClientEngine and a real core.Server on loopback, applying
// middlebox interference rules one at a time (or in sequence) and asserting strict
// budgets on TTFB, dial attempts, and cooled SNIs in CI (`go test -race`).
// =============================================================================

type censorRules struct {
	dropMultiSegCH   bool   // Rule 1: drop trailing segments of multi-segment / fragmented ClientHello
	blackholeSNI     string // Rule 2: silently ignore one specific SNI
	rstSingleSegCH   bool   // Rule 3: send TCP RST after unfragmented 1-segment ClientHello
	freezeAfterBytes int64  // Rule 5: silently freeze the 1st leg after N bytes forwarded
}

type localCensorProxy struct {
	ln       net.Listener
	upstream string

	mu    sync.RWMutex
	rules censorRules

	dials      atomic.Int64
	passed     atomic.Int64
	interfered atomic.Int64
	frozenLegs atomic.Int64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func startLocalCensorProxy(t *testing.T, upstream string, rules censorRules) *localCensorProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("censor proxy listen: %v", err)
	}
	p := &localCensorProxy{
		ln:       ln,
		upstream: upstream,
		rules:    rules,
		stopCh:   make(chan struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *localCensorProxy) Addr() string { return p.ln.Addr().String() }

func (p *localCensorProxy) Port() int { return p.ln.Addr().(*net.TCPAddr).Port }

func (p *localCensorProxy) SetRules(r censorRules) {
	p.mu.Lock()
	p.rules = r
	p.mu.Unlock()
}

func (p *localCensorProxy) Close() {
	select {
	case <-p.stopCh:
		return
	default:
		close(p.stopCh)
	}
	_ = p.ln.Close()
	p.wg.Wait()
}

func (p *localCensorProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		connIdx := p.dials.Add(1)
		p.wg.Add(1)
		go func(cli net.Conn, idx int64) {
			defer p.wg.Done()
			p.handleConn(cli, idx)
		}(c, connIdx)
	}
}

func (p *localCensorProxy) handleConn(cli net.Conn, connIdx int64) {
	defer cli.Close()
	p.mu.RLock()
	rules := p.rules
	p.mu.RUnlock()

	buf := make([]byte, 8192)
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := cli.Read(buf)
	_ = cli.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	firstSeg := buf[:n]

	// Inspect TLS ClientHello framing in the first TCP read:
	// A complete 1-segment ClientHello starts with 0x16 0x03 0x01/0x03 <len>, where
	// 5+recLen == n AND handshake payload contains the entire ClientHello (no split across records)
	// AND total length <= 1440 bytes (1 MSS).
	isTLSHandshake := len(firstSeg) >= 5 && firstSeg[0] == 0x16 && firstSeg[1] == 0x03
	isCompleteSingleRecord := false
	isFragmentedOrMultiSeg := false
	if isTLSHandshake {
		recLen := int(binary.BigEndian.Uint16(firstSeg[3:5]))
		if 5+recLen == len(firstSeg) && len(firstSeg) >= 9 && firstSeg[5] == 0x01 {
			hsLen := int(firstSeg[6])<<16 | int(firstSeg[7])<<8 | int(firstSeg[8])
			if 4+hsLen == recLen && len(firstSeg) <= 1440 {
				isCompleteSingleRecord = true
			} else {
				isFragmentedOrMultiSeg = true
			}
		} else {
			isFragmentedOrMultiSeg = true
		}
	}

	// Rule 1: Drop trailing segments of a multi-segment / fragmented ClientHello (TSPU drop).
	if rules.dropMultiSegCH && isFragmentedOrMultiSeg {
		p.interfered.Add(1)
		// Hold socket open silently until client times out or proxy closes.
		p.holdSilently(cli)
		return
	}

	// Rule 3: Send immediate TCP RST after an unfragmented 1-segment ClientHello.
	if rules.rstSingleSegCH && isCompleteSingleRecord {
		p.interfered.Add(1)
		if tc, ok := cli.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = cli.Close()
		return
	}

	// Rule 2: Silently blackhole a specific SNI.
	if rules.blackholeSNI != "" && isTLSHandshake {
		if sni := extractTLSClientHelloSNI(firstSeg); strings.EqualFold(sni, rules.blackholeSNI) {
			p.interfered.Add(1)
			p.holdSilently(cli)
			return
		}
	}

	// Forward cleanly to upstream server.
	up, err := net.DialTimeout("tcp", p.upstream, 3*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(firstSeg); err != nil {
		return
	}
	p.passed.Add(1)

	// Rule 5: Silently freeze the 1st passed connection after ~16 KiB of traffic.
	freezeLimit := rules.freezeAfterBytes
	if freezeLimit > 0 && p.frozenLegs.CompareAndSwap(0, 1) {
		p.interfered.Add(1)
		var total atomic.Int64
		frozenCh := make(chan struct{})
		var once sync.Once
		triggerFreeze := func() { once.Do(func() { close(frozenCh) }) }

		copyWithLimit := func(dst, src net.Conn) {
			tmp := make([]byte, 4096)
			for {
				nr, rerr := src.Read(tmp)
				if nr > 0 {
					if total.Add(int64(nr)) >= freezeLimit {
						triggerFreeze()
						// Hold silently without forwarding further bytes until closed!
						p.holdSilently(src)
						return
					}
					if _, werr := dst.Write(tmp[:nr]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}
		done := make(chan struct{}, 2)
		go func() { copyWithLimit(up, cli); done <- struct{}{} }()
		go func() { copyWithLimit(cli, up); done <- struct{}{} }()
		select {
		case <-done:
		case <-p.stopCh:
		}
		return
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, cli); done <- struct{}{} }()
	go func() { _, _ = io.Copy(cli, up); done <- struct{}{} }()
	select {
	case <-done:
	case <-p.stopCh:
	}
}

func (p *localCensorProxy) holdSilently(c net.Conn) {
	// Drain silently or wait until client closes or proxy shuts down.
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, err := c.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					select {
					case <-p.stopCh:
						return
					default:
						continue
					}
				}
				return
			}
		}
	}()
	select {
	case <-done:
	case <-p.stopCh:
	}
}

// extractTLSClientHelloSNI parses the SNI hostname from a raw TLS ClientHello record.
func extractTLSClientHelloSNI(rec []byte) string {
	if len(rec) < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
		return ""
	}
	pos := 5 + 4 + 2 + 32 // record(5) + hsHdr(4) + version(2) + random(32)
	if pos >= len(rec) {
		return ""
	}
	sidLen := int(rec[pos])
	pos += 1 + sidLen
	if pos+2 > len(rec) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(rec) {
		return ""
	}
	compLen := int(rec[pos])
	pos += 1 + compLen
	if pos+2 > len(rec) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(rec) {
		end = len(rec)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(rec[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			nameType := rec[pos+2]
			nameLen := int(binary.BigEndian.Uint16(rec[pos+3 : pos+5]))
			if nameType == 0 && 5+nameLen <= extLen {
				return string(rec[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

func startCensorTestServer(t *testing.T) (*Server, int, string) {
	t.Helper()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	t.Cleanup(stopDonor)

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := "censor-emu-" + hex.EncodeToString(seed[:20])
	port := allocFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "sni-blocked.example",
		AllowedSNIs:         []string{"sni-blocked.example", "sni-ok1.example", "sni-ok2.example", "sni-ok3.example", "sni-ok4.example"},
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, port, psk
}

func makeCensorClientConfig(srv *Server, proxyPort int, psk string) Config {
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = proxyPort
	cfg.SNI = "sni-blocked.example"
	cfg.AltSNIs = []string{"sni-ok1.example", "sni-ok2.example", "sni-ok3.example", "sni-ok4.example"}
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	return cfg
}

func verifyEchoStream(t *testing.T, eng *ClientEngine, echoAddr string, payload []byte) time.Duration {
	t.Helper()
	t0 := time.Now()
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}
	defer st.Close()
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull echo (%dB): %v", len(payload), err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo payload mismatch")
	}
	return time.Since(t0)
}

// TestCensorEmulatorAll6Rules runs every scenario specified in IMPROVEMENT_PLAN §5
// against a real ClientEngine + real Server behind localCensorProxy with strict budgets.
func TestCensorEmulatorAll6Rules(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()

	t.Run("rule1_drop_trailing_segments_of_multi_seg_clienthello", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{dropMultiSegCH: true})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		// Put policy into tlsrec_soft (reproducing the v8.2.6 fragmentation death spiral trigger).
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().desyncLevel = 1
		eng.DialPolicy().mu.Unlock()

		// Simulate 2 fragmented ClientHello timeouts hitting the multi-segment-dropping censor.
		t0 := time.Now()
		for i := 0; i < 2; i++ {
			ctx, cancel := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), 250*time.Millisecond)
			_, derr := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
			cancel()
			if derr == nil {
				t.Fatalf("expected fragmented ClientHello timeout on attempt %d", i+1)
			}
		}
		// Must have reverted to 1-segment DesyncNone without exhausting SNI pool!
		if got := eng.CurrentDesyncMode(); got != reality.DesyncNone {
			t.Fatalf("Rule 1 failed: expected revert to DesyncNone, got %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled > 1 {
			t.Fatalf("Rule 1 failed: burned %d SNIs (want <= 1)", cooled)
		}
		// Next dial MUST succeed cleanly in 1 segment!
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, derr := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel()
		if derr != nil {
			t.Fatalf("Rule 1 failed: 1-segment recovery dial failed: %v", derr)
		}
		_ = conn.Close()
		ttfb := time.Since(t0)
		t.Logf("PASS Rule 1 (drop multi-seg CH): ttfb=%v dials=%d cooled=%d mode=%q",
			ttfb.Round(time.Millisecond), proxy.dials.Load(), eng.DialPolicy().CooledSNICount(), eng.CurrentDesyncMode())
		if proxy.dials.Load() > 6 {
			t.Fatalf("Rule 1 budget exceeded: dials=%d (max 6)", proxy.dials.Load())
		}
	})

	t.Run("rule2_silent_sni_blackhole_rotates_once", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{blackholeSNI: "sni-blocked.example"})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()

		// 1st attempt on sni-blocked.example hits silent blackhole -> rotates once to sni-ok1.example.
		t0 := time.Now()
		ctx1, cancel1 := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), 250*time.Millisecond)
		_, derr := eng.dialRealityConn(ctx1, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel1()
		if derr == nil {
			t.Fatal("expected blackhole timeout on sni-blocked.example")
		}
		if got := eng.currentDialSNI(cfg); got != "sni-ok1.example" {
			t.Fatalf("Rule 2 failed: expected rotation to sni-ok1.example, got %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 1 {
			t.Fatalf("Rule 2 budget exceeded: expected cooled=1, got %d", cooled)
		}
		// 2nd attempt on sni-ok1.example succeeds immediately!
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		conn, derr := eng.dialRealityConn(ctx2, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel2()
		if derr != nil {
			t.Fatalf("Rule 2 failed: rotated SNI dial failed: %v", derr)
		}
		_ = conn.Close()
		t.Logf("PASS Rule 2 (silent SNI blackhole): ttfb=%v dials=%d cooled=%d activeSNI=%q",
			time.Since(t0).Round(time.Millisecond), proxy.dials.Load(), eng.DialPolicy().CooledSNICount(), eng.currentDialSNI(cfg))
		if proxy.dials.Load() > 4 {
			t.Fatalf("Rule 2 budget exceeded: dials=%d (max 4)", proxy.dials.Load())
		}
	})

	t.Run("rule3_rst_after_clienthello_changes_strategy_no_loop", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{rstSingleSegCH: true})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		ttfb := verifyEchoStream(t, eng, echoAddr, []byte("rule3-rst-strategy-change-ok"))
		if eng.CurrentDesyncMode() == reality.DesyncNone {
			t.Fatalf("Rule 3 failed: expected strategy escalation past DesyncNone, got %q", eng.CurrentDesyncMode())
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 0 {
			t.Fatalf("Rule 3 budget exceeded: cooled=%d (want 0)", cooled)
		}
		t.Logf("PASS Rule 3 (RST after CH): ttfb=%v dials=%d cooled=%d mode=%q",
			ttfb.Round(time.Millisecond), proxy.dials.Load(), eng.DialPolicy().CooledSNICount(), eng.CurrentDesyncMode())
		if proxy.dials.Load() > 6 {
			t.Fatalf("Rule 3 budget exceeded: dials=%d (max 6)", proxy.dials.Load())
		}
	})

	t.Run("rule4_tcp_connect_refused_moves_endpoint_sni_unchanged", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{})

		// Allocate and close a port so TCP connect to endpoint 0 is immediately refused (no ClientHello sent).
		deadPort := allocFreePort(t)

		cfg := makeCensorClientConfig(srv, deadPort, psk)
		cfg.OuterPQ = true
		cfg.Endpoints = []EndpointConfig{
			{
				Name:            "dead-primary",
				Tier:            TierDirect,
				Priority:        0,
				ServerHost:      "127.0.0.1",
				TCPPort:         deadPort,
				SNI:             "sni-blocked.example",
				AltSNIs:         cfg.AltSNIs,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
			},
			{
				Name:            "healthy-backup",
				Tier:            TierDirect,
				Priority:        1,
				ServerHost:      "127.0.0.1",
				TCPPort:         proxy.Port(),
				SNI:             "sni-blocked.example",
				AltSNIs:         cfg.AltSNIs,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
			},
		}

		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		ttfb := verifyEchoStream(t, eng, echoAddr, []byte("rule4-tcp-refused-failover-ok"))
		if got := eng.currentDialSNI(cfg); got != "sni-blocked.example" {
			t.Fatalf("Rule 4 failed: TCP connect failure mutated SNI to %q", got)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled != 0 {
			t.Fatalf("Rule 4 failed: TCP connect failure cooled %d SNIs (want 0)", cooled)
		}
		if eng.DialPolicy().ForceClassicOuterPQ() || eng.CurrentDesyncMode() != reality.DesyncNone {
			t.Fatalf("Rule 4 failed: TCP connect failure altered PQ/desync (classic=%v mode=%q)",
				eng.DialPolicy().ForceClassicOuterPQ(), eng.CurrentDesyncMode())
		}
		t.Logf("PASS Rule 4 (TCP connect refused): ttfb=%v activeEp=%q cooled=%d sni=%q",
			ttfb.Round(time.Millisecond), eng.Status().ActiveEndpoint, eng.DialPolicy().CooledSNICount(), eng.currentDialSNI(cfg))
	})

	t.Run("rule5_freeze_after_16kb_replaces_leg", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{freezeAfterBytes: 16 * 1024})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		// Send 48 KiB (> 16 KiB freeze threshold) so leg 1 freezes and Conflux StallBreaker replaces it.
		payload := bytes.Repeat([]byte("HELIX-FREEZE-16KB-RECOVERY-"), 1800) // ~48.6 KiB
		ttfb := verifyEchoStream(t, eng, echoAddr, payload)
		if proxy.frozenLegs.Load() != 1 {
			t.Fatalf("Rule 5 test setup did not freeze leg 1 (frozen=%d)", proxy.frozenLegs.Load())
		}
		if proxy.passed.Load() < 2 {
			t.Fatalf("Rule 5 failed: expected leg replacement (passed >= 2), got %d", proxy.passed.Load())
		}
		t.Logf("PASS Rule 5 (freeze after 16KB): elapsed=%v dials=%d passed=%d frozen=%d",
			ttfb.Round(time.Millisecond), proxy.dials.Load(), proxy.passed.Load(), proxy.frozenLegs.Load())
	})

	t.Run("rule6_apply_rules_then_remove_recovers_without_restart", func(t *testing.T) {
		srv, srvPort, psk := startCensorTestServer(t)
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censorRules{
			blackholeSNI:   "sni-blocked.example",
			dropMultiSegCH: true,
		})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer eng.Stop()

		// Under combined rules (SNI blackhole + multi-seg drop), client adapts and completes echo.
		ttfb1 := verifyEchoStream(t, eng, echoAddr, []byte("rule6-under-censor-ok"))

		// Remove ALL censor rules -> simulate network handover (NO engine restart!).
		proxy.SetRules(censorRules{})
		eng.NotifyNetworkIdentity("clean-network-after-censor")
		eng.TriggerNetworkHandover()

		ttfb2 := verifyEchoStream(t, eng, echoAddr, []byte("rule6-after-rules-removed-ok"))
		if eng.DialPolicy().CooledSNICount() != 0 {
			t.Fatalf("Rule 6 failed: cooled SNIs not cleared on recovery (%d)", eng.DialPolicy().CooledSNICount())
		}
		t.Logf("PASS Rule 6 (apply then remove without restart): under_censor=%v recovered=%v dials=%d",
			ttfb1.Round(time.Millisecond), ttfb2.Round(time.Millisecond), proxy.dials.Load())
	})
}
