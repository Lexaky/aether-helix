package leak_audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

// TestAbnormal_MidHandshakeRSTEOFStorm fires 100 concurrent clients performing mid-handshake
// TCP RST / EOF disconnects (raw TLS, Reality ClientHello, and HLX8 partial bytes) against core.StartServer!
func TestAbnormal_MidHandshakeRSTEOFStorm(t *testing.T) {
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	port := pickFreePort(t)
	psk := "rst-eof-storm-psk"
	srv, err := core.StartServer(core.ServerConfig{
		TCPPort:             port,
		PSK:                 psk,
		SNI:                 "donor.local",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	spub := srv.ServerStaticPub()
	certPin := srv.CertPinHex()

	time.Sleep(50 * time.Millisecond)
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE RST/EOF storm] %s", base)

	var wg sync.WaitGroup
	// 1. 40 raw TCP immediate RST / partial TLS ClientHello disconnects
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, derr := net.DialTimeout("tcp", addr, 2*time.Second)
			if derr != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // Force TCP RST on Close!
			}
			switch idx % 4 {
			case 0:
				// Immediate RST with 0 bytes
			case 1:
				// Truncated 3-byte TLS header + RST
				_, _ = c.Write([]byte{0x16, 0x03, 0x01})
			case 2:
				// Partial TLS ClientHello record + EOF
				_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xfc})
			case 3:
				// Garbage bytes + immediate close
				_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: evil\r\n\r\n"))
			}
			time.Sleep(time.Duration(idx%10) * time.Millisecond)
			_ = c.Close()
		}(i)
	}

	// 2. 60 authenticated Reality Direct connections that send partial HLX8 prefix and then RST/EOF!
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			rc, derr := reality.DialRealityWithOptions(ctx, addr, "donor.local", psk, true, reality.DialOptions{
				ServerCertPin:   certPin,
				ServerStaticPub: spub,
			})
			if derr != nil {
				return
			}
			if idx%3 == 0 {
				// 0 bytes inside TLS, abrupt close
				_ = rc.Close()
				return
			}
			// Send partial HLX8 handshake (20 or 100 random bytes) then abrupt close!
			n := 20
			if idx%3 == 1 {
				n = 100
			}
			junk := make([]byte, n)
			_, _ = rand.Read(junk)
			_, _ = rc.Write(junk)
			time.Sleep(5 * time.Millisecond)
			_ = rc.Close()
		}(i)
	}

	wg.Wait()

	// Check goroutines BEFORE Server.Close() (must already drain!), then AFTER Server.Close()
	mid, midDur := waitForGoroutineSettle(base.Goroutines, 4, 4*time.Second)
	t.Logf("[PRE-CLOSE after %v] %s | deltaG=%+d PooledBuf=%d", midDur, mid, mid.Goroutines-base.Goroutines, mid.PooledBufs)
	if mid.Goroutines > base.Goroutines+6 {
		t.Logf("[PRE-CLOSE GOROUTINE DIFFS]:\n%s", joinLines(diffGoroutineGroups(baseGroups, captureGoroutineGroups())))
	}

	t0 := time.Now()
	_ = srv.Close()
	closeDur := time.Since(t0)

	after, afterDur := waitForGoroutineSettle(base.Goroutines-2, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[POST-CLOSE srvClose=%v settle=%v] %s | deltaG=%+d PooledBuf=%d",
		closeDur, afterDur, after, after.Goroutines-base.Goroutines, after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 || after.PooledBufs != 0 {
		writeProfileFiles(t, "mid_handshake_rst_storm")
		dumpGoroutineSummary(t, "mid_handshake_rst_storm")
		t.Errorf("LEAK DETECTED in mid-handshake RST/EOF storm: baseG=%d afterG=%d pooledBuf=%d", base.Goroutines, after.Goroutines, after.PooledBufs)
	}
}

// TestAbnormal_HalfOpenProxyTargets verifies pipeBidirectionalStats does NOT wedge goroutines
// when upstream targets are half-open (read-only or write-closed or stalled), testing both
// CloseWrite-capable (*conflux.Stream) and non-CloseWrite (AnyTLS) carriers!
func TestAbnormal_HalfOpenProxyTargets(t *testing.T) {
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	// Half-open TCP target: accepts connection, reads 64B, sends 64B, then NEVER closes write side
	// and stops reading (simulating half-open stalled upstream!).
	halfLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("half-open listen: %v", err)
	}
	var halfMu sync.Mutex
	var halfConns []net.Conn
	defer func() {
		_ = halfLn.Close()
		halfMu.Lock()
		for _, c := range halfConns {
			_ = c.Close()
		}
		halfMu.Unlock()
	}()
	go func() {
		for {
			c, aerr := halfLn.Accept()
			if aerr != nil {
				return
			}
			halfMu.Lock()
			halfConns = append(halfConns, c)
			halfMu.Unlock()
			go func(nc net.Conn) {
				buf := make([]byte, 64)
				_, _ = io.ReadFull(nc, buf)
				_, _ = nc.Write(buf)
				// Intentionally hang open without closing until test cleanup!
				<-time.After(30 * time.Second)
				_ = nc.Close()
			}(c)
		}
	}()
	halfAddr := halfLn.Addr().String()

	port := pickFreePort(t)
	psk := "half-open-psk"
	srv, err := core.StartServer(core.ServerConfig{
		TCPPort: port, PSK: psk, SNI: "donor.local", RealityDonor: donorAddr, AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	eng := core.NewClientEngine()
	cfg := core.Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             psk,
		ServerStaticPub: srv.ServerStaticPubB64(),
		ServerCertPin:   srv.CertPinHex(),
		SNI:             "donor.local",
		Carrier:         core.CarrierHelix,
		SocksAddr:       fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
		HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
	}
	if err := eng.Start(cfg); err != nil {
		_ = srv.Close()
		t.Fatalf("Start: %v", err)
	}

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE HalfOpen] %s", base)

	// Open 20 streams to half-open target, exchange 64B, then client closes ONLY write half (CloseWrite)
	// and waits, then closes full stream!
	const N = 20
	var streams []io.ReadWriteCloser
	for i := 0; i < N; i++ {
		st, derr := eng.DialTarget(halfAddr)
		if derr != nil {
			t.Fatalf("DialTarget(%d): %v", i, derr)
		}
		msg := bytes.Repeat([]byte{byte('A' + i%26)}, 64)
		if _, werr := st.Write(msg); werr != nil {
			t.Fatalf("write: %v", werr)
		}
		resp := make([]byte, 64)
		if _, rerr := io.ReadFull(st, resp); rerr != nil {
			t.Fatalf("read: %v", rerr)
		}
		if cw, ok := st.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		streams = append(streams, st)
	}

	midSnap := settleAndSnapshot()
	t.Logf("[AFTER 20 half-open CloseWrite] %s (deltaG=%+d)", midSnap, midSnap.Goroutines-base.Goroutines)

	// Now close all client streams abruptly (simulating client giving up) -> server's pipeBidirectionalStats
	// MUST NOT stay wedged for 15s (pipeHalfCloseGrace*3) once stream is closed!
	for _, st := range streams {
		_ = st.Close()
	}

	// Wait 2s — if pipeBidirectionalStats is still wedged on server waiting for pipeHalfCloseGrace*3 (15s!),
	// we will catch it right here!
	afterClose, d := waitForGoroutineSettle(base.Goroutines, 4, 2*time.Second)
	t.Logf("[2s AFTER client st.Close()] %s (settle=%v deltaG=%+d PooledBuf=%d)",
		afterClose, d, afterClose.Goroutines-base.Goroutines, afterClose.PooledBufs)
	if afterClose.Goroutines > base.Goroutines+6 {
		diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
		t.Logf("[FINDING: pipeBidirectionalStats goroutines still wedged 2s after client Stream.Close()!]:\n%s", joinLines(diffs))
		writeProfileFiles(t, "half_open_pipe_wedged")
		dumpGoroutineSummary(t, "half_open_pipe_wedged")
	}

	// Now shut down engine + server and verify clean teardown
	t0 := time.Now()
	eng.Stop()
	_ = srv.Close()
	t.Logf("engine.Stop()+srv.Close() took %v", time.Since(t0))

	finalSnap, fd := waitForGoroutineSettle(base.Goroutines-6, 8, 3*time.Second)
	t.Logf("[FINAL HalfOpen after %v] %s PooledBuf=%d", fd, finalSnap, finalSnap.PooledBufs)
	if finalSnap.PooledBufs != 0 {
		t.Errorf("PooledBufInUse leaked: %d", finalSnap.PooledBufs)
	}
}

// TestAbnormal_SlowConsumers_48MiB_GOMEMLIMIT pumps 32 MiB through multiple Conflux streams
// into deliberately slow consumers under Android's 48 MiB GOMEMLIMIT, then abruptly tears down
// and verifies bounded RAM + PooledBufInUse() == 0!
func TestAbnormal_SlowConsumers_48MiB_GOMEMLIMIT(t *testing.T) {
	prevLim := debug.SetMemoryLimit(48 << 20)
	defer debug.SetMemoryLimit(prevLim)

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE SlowConsumer 48MiB] %s", base)

	c1, c2 := net.Pipe()
	psk := "slow-consumer-48mib-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	srvCfg := conflux.DefaultMultiPathConfig()
	srvCfg.StreamReceiveWindow = 512 * 1024 // 512 KiB/stream
	srvCfg.SessionReceiveWindow = 2 << 20   // 2 MiB session ceiling (tight mobile cap)
	srvCfg.EnableMaybenot = false

	cliCfg := srvCfg

	var srvStreamsMu sync.Mutex
	var srvStreams []*conflux.Stream
	reg := conflux.NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
	}, srvCfg, func(st io.ReadWriteCloser) {
		cs := st.(*conflux.Stream)
		srvStreamsMu.Lock()
		srvStreams = append(srvStreams, cs)
		srvStreamsMu.Unlock()
		// Very slow consumer: reads 4 KiB every 25ms -> builds up backpressure!
		buf := make([]byte, 4096)
		for {
			_, rerr := st.Read(buf)
			if rerr != nil {
				_ = st.Close()
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- reg.HandleCarrierLeg(c2, "direct")
	}()

	sess, err := conflux.NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
	}, cliCfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		_ = reg.Close()
		t.Fatalf("NewClientSession: %v", err)
	}

	// Launch 8 aggressive writers trying to push 4 MiB each (32 MiB total) into 2 MiB session window!
	var writerWG sync.WaitGroup
	chunk := make([]byte, 32*1024)
	_, _ = rand.Read(chunk)
	var peakHeapAlloc, peakHeapInuse atomic.Uint64
	var peakPooled atomic.Int64
	stopMon := make(chan struct{})
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopMon:
				return
			case <-tk.C:
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				for {
					cur := peakHeapAlloc.Load()
					if ms.HeapAlloc <= cur || peakHeapAlloc.CompareAndSwap(cur, ms.HeapAlloc) {
						break
					}
				}
				for {
					cur := peakHeapInuse.Load()
					if ms.HeapInuse <= cur || peakHeapInuse.CompareAndSwap(cur, ms.HeapInuse) {
						break
					}
				}
				if pb := conflux.PooledBufInUse(); pb > peakPooled.Load() {
					peakPooled.Store(pb)
				}
			}
		}
	}()

	for i := 0; i < 8; i++ {
		st, oerr := sess.OpenStreamWithTarget(fmt.Sprintf("slow-%d.local:443", i))
		if oerr != nil {
			t.Fatalf("OpenStream %d: %v", i, oerr)
		}
		writerWG.Add(1)
		go func(s *conflux.Stream) {
			defer writerWG.Done()
			defer s.Close()
			for j := 0; j < 128; j++ { // 4 MiB
				if _, werr := s.Write(chunk); werr != nil {
					return
				}
			}
		}(st)
	}

	// Let backpressure saturate for 800ms, then abruptly Close session & registry!
	time.Sleep(800 * time.Millisecond)
	close(stopMon)
	<-monDone
	t.Logf("[PEAK under backpressure] PeakHeapAlloc=%.2fMiB PeakHeapInuse=%.2fMiB PeakPooledBuf=%d",
		float64(peakHeapAlloc.Load())/(1024*1024), float64(peakHeapInuse.Load())/(1024*1024), peakPooled.Load())

	t0 := time.Now()
	_ = sess.Close()
	_ = reg.Close()
	closeDur := time.Since(t0)

	waitCh := make(chan struct{})
	go func() {
		writerWG.Wait()
		<-srvDone
		close(waitCh)
	}()
	select {
	case <-waitCh:
	case <-time.After(3 * time.Second):
		writeProfileFiles(t, "slow_consumer_teardown_hang")
		dumpGoroutineSummary(t, "slow_consumer_teardown_hang")
		t.Fatalf("TEARDOWN HANG: writers or HandleCarrierLeg did not exit within 3s after Close()!")
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 2, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL SlowConsumer closeDur=%v settle=%v] %s | deltaG=%+d PooledBuf=%d",
		closeDur, settleDur, after, after.Goroutines-base.Goroutines, after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.PooledBufs != 0 {
		t.Errorf("POOLED BUFFER LEAK: PooledBufInUse=%d (want 0)", after.PooledBufs)
	}
	if after.Goroutines > base.Goroutines+4 {
		writeProfileFiles(t, "slow_consumer_leak")
		dumpGoroutineSummary(t, "slow_consumer_leak")
		t.Errorf("GOROUTINE LEAK in slow consumer torture: baseG=%d afterG=%d", base.Goroutines, after.Goroutines)
	}
}

// blackholeConn wraps a net.Conn and can be flipped to drop all reads/writes (simulating network blackhole).
type blackholeConn struct {
	net.Conn
	bh     atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func newBlackholeConn(c net.Conn) *blackholeConn {
	return &blackholeConn{Conn: c, closed: make(chan struct{})}
}

func (b *blackholeConn) Blackhole() { b.bh.Store(true) }

func (b *blackholeConn) Read(p []byte) (int, error) {
	if b.bh.Load() {
		<-b.closed
		return 0, io.ErrClosedPipe
	}
	return b.Conn.Read(p)
}

func (b *blackholeConn) Write(p []byte) (int, error) {
	if b.bh.Load() {
		<-b.closed
		return 0, io.ErrClosedPipe
	}
	return b.Conn.Write(p)
}

func (b *blackholeConn) Close() error {
	b.once.Do(func() { close(b.closed) })
	return b.Conn.Close()
}

// TestAbnormal_LegBlackhole_HandoverStorm_And_CloseRace tests:
// 1. Forced leg blackholes triggering StallBreaker & PONG watchdog
// 2. Concurrent TriggerNetworkHandover() storm (50 goroutines)
// 3. Concurrent registerLeg() vs Session.Close() race!
func TestAbnormal_LegBlackhole_HandoverStorm_And_CloseRace(t *testing.T) {
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE Blackhole+Handover] %s", base)

	psk := "handover-storm-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	// Subtest 1: Forced leg blackhole + TriggerNetworkHandover storm + active traffic
	for round := 0; round < 5; round++ {
		srvCfg := conflux.DefaultMultiPathConfig()
		srvCfg.StallTimeout = 250 * time.Millisecond
		srvCfg.PongTimeout = 400 * time.Millisecond
		srvCfg.RTOMin = 80 * time.Millisecond
		srvCfg.XMUX = conflux.XMUXConfig{Enabled: false}
		srvCfg.EnableMaybenot = true

		reg := conflux.NewServerRegistryWithConfig(psk, helix_crypto.Options{
			ServerStaticSeed: seed,
		}, srvCfg, func(st io.ReadWriteCloser) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		})

		var legsMu sync.Mutex
		var bhLegs []*blackholeConn
		var dialCount atomic.Int32
		var stopDial atomic.Bool

		dialLeg := func() (io.ReadWriteCloser, string, error) {
			if stopDial.Load() {
				return nil, "", errors.New("stopped")
			}
			dialCount.Add(1)
			c1, c2 := net.Pipe()
			bc := newBlackholeConn(c1)
			legsMu.Lock()
			bhLegs = append(bhLegs, bc)
			legsMu.Unlock()
			go func() {
				_ = reg.HandleCarrierLeg(c2, "direct")
			}()
			return bc, "direct", nil
		}

		var stallHits atomic.Int32
		cliCfg := srvCfg
		cliCfg.TargetLegs = 2
		cliCfg.MaxLegs = 4
		cliCfg.OnStall = func(_ conflux.StallEvent) {
			stallHits.Add(1)
		}

		sess, err := conflux.NewClientSessionWithConfig(psk, helix_crypto.Options{
			ServerStaticPub: spub,
		}, cliCfg, dialLeg)
		if err != nil {
			_ = reg.Close()
			t.Fatalf("round %d NewClientSession: %v", round, err)
		}

		// Open 4 echo streams
		var ioWG sync.WaitGroup
		for sIdx := 0; sIdx < 4; sIdx++ {
			st, oerr := sess.OpenStream()
			if oerr != nil {
				continue
			}
			ioWG.Add(1)
			go func(s *conflux.Stream) {
				defer ioWG.Done()
				defer s.Close()
				msg := make([]byte, 4096)
				buf := make([]byte, 4096)
				for k := 0; k < 5; k++ {
					_ = s.SetDeadline(time.Now().Add(1500 * time.Millisecond))
					if _, werr := s.Write(msg); werr != nil {
						return
					}
					if _, rerr := io.ReadFull(s, buf); rerr != nil {
						return
					}
				}
			}(st)
		}

		// Blackhole leg 0 to trigger StallBreaker / PONG watchdog!
		time.Sleep(80 * time.Millisecond)
		legsMu.Lock()
		if len(bhLegs) > 0 {
			bhLegs[0].Blackhole()
		}
		legsMu.Unlock()

		// Fire concurrent TriggerNetworkHandover() storm from 50 goroutines!
		var hoWG sync.WaitGroup
		for g := 0; g < 50; g++ {
			hoWG.Add(1)
			go func() {
				defer hoWG.Done()
				sess.TriggerNetworkHandover()
			}()
		}
		hoWG.Wait()
		time.Sleep(150 * time.Millisecond)

		// Now abruptly Close() CONCURRENTLY with another handover wave (tests registerLeg vs Close race!!)!
		go sess.TriggerNetworkHandover()
		time.Sleep(2 * time.Millisecond)
		_ = sess.Close()
		stopDial.Store(true)
		_ = reg.Close()

		// Unblock any blackholed legs that might still be stuck if Close missed them
		ioWG.Wait()
		t.Logf("[round %d] dials=%d handovers=%d stalls=%d G=%d PooledBuf=%d",
			round, dialCount.Load(), sess.Handovers.Load(), stallHits.Load(), runtime.NumGoroutine(), conflux.PooledBufInUse())
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL Blackhole+Handover after %v] %s | deltaG=%+d PooledBuf=%d",
		settleDur, after, after.Goroutines-base.Goroutines, after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 || after.PooledBufs != 0 {
		writeProfileFiles(t, "blackhole_handover_close_race")
		dumpGoroutineSummary(t, "blackhole_handover_close_race")
		t.Errorf("LEAK DETECTED in Blackhole+Handover+Close race: baseG=%d afterG=%d pooledBuf=%d",
			base.Goroutines, after.Goroutines, after.PooledBufs)
	}
}

// TestAbnormal_ConnectTargetCancellationStorm_And_ServerRegistryEviction tests:
// 1. Rapid DialTarget cancellation / blackhole target storm + Stop()
// 2. ServerRegistry idle eviction (and empirically checks SetIdleTimeouts vs gcLoop 20s tick!).
func TestAbnormal_ConnectTargetCancellationStorm_And_ServerRegistryEviction(t *testing.T) {
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE CancelStorm+RegEvict] %s", base)

	// Part A: ServerRegistry idle eviction test
	psk := "reg-evict-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	reg := conflux.NewServerRegistry(psk, helix_crypto.Options{ServerStaticSeed: seed}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	// Call SetIdleTimeouts(1s, 1s) AFTER NewServerRegistry — does gcLoop notice within 3s?
	reg.SetIdleTimeouts(1*time.Second, 1*time.Second)

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()
	sess, err := conflux.NewClientSession(psk, helix_crypto.Options{ServerStaticPub: spub}, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		_ = reg.Close()
		t.Fatalf("NewClientSession: %v", err)
	}
	if reg.SessionCount() != 1 {
		t.Errorf("expected 1 session in registry, got %d", reg.SessionCount())
	}
	// Close client so server session has 0 legs and sits idle!
	_ = sess.Close()
	time.Sleep(2500 * time.Millisecond)
	remAfter2500ms := reg.SessionCount()
	t.Logf("[ServerRegistry SetIdleTimeouts(1s,1s)] SessionCount after 2.5s = %d (NOTE: gcLoop reads r.idleTimeout ONCE at startup -> 20s ticker ignores SetIdleTimeouts!)", remAfter2500ms)
	_ = reg.Close()

	// Part B: DialTarget cancellation storm against blackholed upstream target + abrupt ClientEngine.Stop()
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	// Blackhole upstream target (accepts TCP, never sends anything)
	bhUp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bhUp listen: %v", err)
	}
	var upMu sync.Mutex
	var upConns []net.Conn
	defer func() {
		_ = bhUp.Close()
		upMu.Lock()
		for _, c := range upConns {
			_ = c.Close()
		}
		upMu.Unlock()
	}()
	go func() {
		for {
			c, aerr := bhUp.Accept()
			if aerr != nil {
				return
			}
			upMu.Lock()
			upConns = append(upConns, c)
			upMu.Unlock()
		}
	}()

	port := pickFreePort(t)
	srv, err := core.StartServer(core.ServerConfig{
		TCPPort: port, PSK: "cancel-storm-psk", SNI: "donor.local", RealityDonor: donorAddr, AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	eng := core.NewClientEngine()
	if err := eng.Start(core.Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             "cancel-storm-psk",
		ServerStaticPub: srv.ServerStaticPubB64(),
		ServerCertPin:   srv.CertPinHex(),
		SNI:             "donor.local",
		Carrier:         core.CarrierHelix,
		SocksAddr:       fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
		HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
	}); err != nil {
		_ = srv.Close()
		t.Fatalf("Start: %v", err)
	}

	var stormWG sync.WaitGroup
	// 50 concurrent DialTarget calls to both unreachable and blackholed targets, followed by immediate Stop()!
	for i := 0; i < 50; i++ {
		stormWG.Add(1)
		go func(idx int) {
			defer stormWG.Done()
			target := bhUp.Addr().String()
			if idx%2 == 0 {
				// Non-routable / refused localhost port
				target = "127.0.0.1:1"
			}
			st, derr := eng.DialTarget(target)
			if derr == nil && st != nil {
				_, _ = st.Write([]byte("ping"))
				time.Sleep(15 * time.Millisecond)
				_ = st.Close()
			}
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	t0 := time.Now()
	eng.Stop()
	_ = srv.Close()
	stopDur := time.Since(t0)
	stormWG.Wait()

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL CancelStorm stopDur=%v settle=%v] %s | deltaG=%+d PooledBuf=%d",
		stopDur, settleDur, after, after.Goroutines-base.Goroutines, after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 || after.PooledBufs != 0 {
		writeProfileFiles(t, "cancel_storm_leak")
		dumpGoroutineSummary(t, "cancel_storm_leak")
		t.Errorf("LEAK DETECTED in CancelStorm: baseG=%d afterG=%d pooledBuf=%d", base.Goroutines, after.Goroutines, after.PooledBufs)
	}
}
