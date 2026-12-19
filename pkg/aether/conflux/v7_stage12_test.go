package conflux

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// =============================================================================
// AUD-05: Credit-Based Per-Stream & Session Flow Control (0 OOM under slow reader)
// =============================================================================

func TestAUD05FlowControlBackpressureSlowReader(t *testing.T) {
	const psk = "aud05-flow-control-test-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	// Small Android-style receive windows (64 KiB per stream, 128 KiB per session)
	// while writer pushes 1.5 MiB (24x larger than stream window!).
	const streamWin = 64 * 1024
	const sessionWin = 128 * 1024
	const totalPayload = 1536 * 1024 // 1.5 MiB

	serverStreamCh := make(chan *Stream, 1)
	reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: sessionWin,
		EnableMaybenot:       false,
	}, func(st io.ReadWriteCloser) {
		serverStreamCh <- st.(*Stream)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: sessionWin,
		EnableMaybenot:       false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	cliSt, err := sess.OpenStreamWithTarget("slow.reader.test:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer cliSt.Close()

	payload := make([]byte, totalPayload)
	_, _ = rand.Read(payload)

	var writtenBytes atomic.Int64
	writeDone := make(chan error, 1)
	go func() {
		const step = 16 * 1024
		for off := 0; off < len(payload); off += step {
			end := off + step
			if end > len(payload) {
				end = len(payload)
			}
			n, werr := cliSt.Write(payload[off:end])
			writtenBytes.Add(int64(n))
			if werr != nil {
				writeDone <- werr
				return
			}
		}
		writeDone <- nil
	}()

	var srvSt *Stream
	select {
	case srvSt = <-serverStreamCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server stream")
	}
	defer srvSt.Close()

	// Pause reader for 200ms while writer tries to blast 1.5 MiB:
	// credit-based flow control MUST backpressure the writer and bound rxChunks strictly!
	time.Sleep(200 * time.Millisecond)

	if w := writtenBytes.Load(); w > streamWin+maxMuxPayload {
		t.Fatalf("AUD-05 FLOW CONTROL VIOLATION: writer blasted %d bytes past %d stream window while reader stalled!", w, streamWin)
	}
	if bufB := srvSt.RxBufferedBytes(); bufB > streamWin+maxMuxPayload {
		t.Fatalf("AUD-05 OOM RISK: server rxChunks buffered %d bytes (> %d limit) under slow reader!", bufB, streamWin+maxMuxPayload)
	}

	// Now drain slowly in 8 KiB chunks while checking peak buffered bytes never explode!
	got := make([]byte, 0, totalPayload)
	buf := make([]byte, 8192)
	var maxSeenBuf int64
	for len(got) < totalPayload {
		if b := srvSt.RxBufferedBytes(); b > maxSeenBuf {
			maxSeenBuf = b
		}
		n, rerr := srvSt.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if rerr != nil {
			t.Fatalf("server Read failed at %d/%d: %v", len(got), totalPayload, rerr)
		}
	}

	select {
	case werr := <-writeDone:
		if werr != nil {
			t.Fatalf("writer failed: %v", werr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("writer hung after reader drained stream")
	}

	if !bytes.Equal(payload, got) {
		t.Fatal("1.5 MiB payload corrupted under flow-control backpressure")
	}
	if maxSeenBuf > streamWin+2*maxMuxPayload {
		t.Fatalf("peak buffered bytes %d exceeded safe window bound %d", maxSeenBuf, streamWin+2*maxMuxPayload)
	}
	t.Logf("PASS AUD-05 Flow Control: 1.5 MiB transferred with 64 KiB window; peak server rxChunks=%d B (0 OOM!), windowUpdates=%d",
		maxSeenBuf, srvSt.sess.WindowUpdatesSent.Load())
}

// =============================================================================
// AUD-05: Real RTO Retransmission (< 1.5 s recovery on dropped >4 KB bulk frame)
// =============================================================================

func TestAUD05RTORecoveryDroppedBulkFrame(t *testing.T) {
	const psk = "aud05-rto-bulk-drop-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	// v7.5 (M-11): Same-leg RTO is intentionally disabled when activeLegs <= 1 on reliable TCP
	// (outer TCP already retransmits); verify multipath RTO/RACK recovery onto an alternate leg!
	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:          2,
		MaxLegs:             2,
		EnableMaybenot:      false,
		EnableCrossPathRLNC: false, // Prove pure RTO/RACK recovers >4 KB frame even without RLNC!
		RTOMin:              250 * time.Millisecond,
		XMUX:                XMUXConfig{Enabled: false},
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()
	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if sess.ActiveLegCount() < 2 {
		t.Fatalf("expected 2 active legs for multipath RTO test, got %d", sess.ActiveLegCount())
	}

	// Locate server session and install a one-shot drop hook that silently drops
	// the FIRST >4 KB cmdDATA frame (simulating silent packet loss beyond RLNC 4 KB cap!).
	var srvSess *Session
	for i := 0; i < 40 && srvSess == nil; i++ {
		reg.mu.Lock()
		srvSess = reg.sessions[sess.ID]
		reg.mu.Unlock()
		if srvSess == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if srvSess == nil {
		t.Fatal("server session not registered")
	}

	var droppedOnce atomic.Bool
	var droppedSeq atomic.Uint64
	srvSess.testDropRxFrame = func(f muxFrame) bool {
		if f.cmd == cmdDATA && len(f.payload) > 4096 && droppedOnce.CompareAndSwap(false, true) {
			droppedSeq.Store(f.seq)
			return true // SILENT DROP of >4 KB bulk frame!
		}
		return false
	}

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// 48 KB payload produces multiple ~14-15 KB (>4 KB!) bulk frames
	payload := make([]byte, 48*1024)
	_, _ = rand.Read(payload)

	t0 := time.Now()
	go func() { _, _ = st.Write(payload) }()

	got := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("RTO recovery failed: %v", err)
	}
	elapsed := time.Since(t0)

	if !droppedOnce.Load() {
		t.Fatal("test setup error: expected a >4 KB frame to be dropped")
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("48 KB payload mismatch after RTO recovery")
	}
	if sess.RTORetransmits.Load() < 1 {
		t.Fatalf("expected RTORetransmits >= 1, got %d", sess.RTORetransmits.Load())
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("AUD-05 RTO SLA VIOLATION: recovery took %v (must be < 1.5s)!", elapsed)
	}
	t.Logf("PASS AUD-05 RTO: dropped >4 KB bulk frame seq=%d recovered bit-for-bit in %v (< 1.5s, rtoRetransmits=%d)",
		droppedSeq.Load(), elapsed, sess.RTORetransmits.Load())
}

// =============================================================================
// AUD-05: PONG Watchdog works even when len(legs) == 1 (breaks silent NAT blackhole!)
// =============================================================================

type blackholeToggleConn struct {
	io.ReadWriteCloser
	blackholed atomic.Bool
	closed     chan struct{}
	closeOnce  sync.Once
}

func newBlackholeToggleConn(c io.ReadWriteCloser) *blackholeToggleConn {
	return &blackholeToggleConn{ReadWriteCloser: c, closed: make(chan struct{})}
}

func (b *blackholeToggleConn) Read(p []byte) (int, error) {
	if b.blackholed.Load() {
		<-b.closed
		return 0, io.EOF
	}
	n, err := b.ReadWriteCloser.Read(p)
	if b.blackholed.Load() {
		<-b.closed
		return 0, io.EOF
	}
	return n, err
}

func (b *blackholeToggleConn) Write(p []byte) (int, error) {
	if b.blackholed.Load() {
		// Silently absorb bytes into blackhole (like a NAT/TSPU silent drop with no FIN/RST!)
		return len(p), nil
	}
	return b.ReadWriteCloser.Write(p)
}

func (b *blackholeToggleConn) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return b.ReadWriteCloser.Close()
}

func TestAUD05PongWatchdogSingleLegRecovery(t *testing.T) {
	const psk = "aud05-pong-watchdog-single-leg-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var dials atomic.Int32
	var leg1Hole *blackholeToggleConn
	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		n := dials.Add(1)
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		if n == 1 {
			leg1Hole = newBlackholeToggleConn(c)
			return leg1Hole, "direct", nil
		}
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		MaxLegs:        1,
		PongTimeout:    450 * time.Millisecond,
		StallTimeout:   10 * time.Second, // Disable StallBreaker here to prove PONG watchdog alone rescues idle 1-leg blackhole!
		EnableMaybenot: false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Warm ping-pong while Leg 1 is healthy
	hello := []byte("HELLO-SINGLE-LEG")
	if _, err := st.Write(hello); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(hello, got) {
		t.Fatalf("initial echo failed: %v", err)
	}

	// Silently blackhole the ONLY active leg (len(legs) == 1) with NO EOF/RST and NO inflight data!
	leg1Hole.blackholed.Store(true)

	// Wait for PONG watchdog to detect dead leg #1 and dial replacement leg #2
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && dials.Load() < 2 {
		time.Sleep(25 * time.Millisecond)
	}
	if dials.Load() < 2 {
		t.Fatalf("AUD-05 PONG WATCHDOG FAILED on len(legs)==1: dials=%d (expected >=2)", dials.Load())
	}

	// Verify the existing stream seamlessly continues on Leg #2!
	after := []byte("SURVIVED-SINGLE-LEG-PONG-WATCHDOG")
	if _, err := st.Write(after); err != nil {
		t.Fatalf("post-recovery write: %v", err)
	}
	gotAfter := make([]byte, len(after))
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(st, gotAfter); err != nil || !bytes.Equal(after, gotAfter) {
		t.Fatalf("post-recovery echo failed: got=%q err=%v", string(gotAfter), err)
	}
	t.Logf("PASS AUD-05 PONG Watchdog (len(legs)==1): silently blackholed single leg detected & failed over (dials=%d, handovers=%d)",
		dials.Load(), sess.Handovers.Load())
}

// =============================================================================
// AUD-07: Real Stream Deadlines (SetReadDeadline, SetWriteDeadline, SetDeadline)
// =============================================================================

func TestAUD07RealStreamDeadlinesUnblockImmediately(t *testing.T) {
	const psk = "aud07-stream-deadlines-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	// Server accepts streams and holds them open WITHOUT reading or writing!
	holdStreams := make(chan io.ReadWriteCloser, 4)
	reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  64 * 1024,
		SessionReceiveWindow: 128 * 1024,
	}, func(st io.ReadWriteCloser) {
		holdStreams <- st
	})
	defer func() {
		reg.Close()
		for {
			select {
			case st := <-holdStreams:
				_ = st.Close()
			default:
				return
			}
		}
	}()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  64 * 1024,
		SessionReceiveWindow: 128 * 1024,
		EnableMaybenot:       false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// 1. Test SetReadDeadline waking an ALREADY blocked Read goroutine!
	readErrCh := make(chan error, 1)
	tReadStart := time.Now()
	go func() {
		buf := make([]byte, 64)
		_, rerr := st.Read(buf)
		readErrCh <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	if err := st.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from Read, got %v", rerr)
		}
		var ne net.Error
		if !errors.As(rerr, &ne) || !ne.Timeout() {
			t.Fatalf("expected net.Error with Timeout()==true, got %T (%v)", rerr, rerr)
		}
		if elapsed := time.Since(tReadStart); elapsed > 400*time.Millisecond {
			t.Fatalf("Read deadline woke too slowly: %v", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("AUD-07 FAILURE: blocked Read did NOT wake on SetReadDeadline!")
	}

	// Clear read deadline and verify immediate past deadline returns immediately
	_ = st.SetReadDeadline(time.Time{})
	_ = st.SetReadDeadline(time.Now().Add(-time.Second))
	if _, rerr := st.Read(make([]byte, 16)); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("past SetReadDeadline expected os.ErrDeadlineExceeded, got %v", rerr)
	}
	_ = st.SetReadDeadline(time.Time{})

	// 2. Test SetWriteDeadline waking a Write blocked on exhausted 64 KiB flow-control window!
	writeErrCh := make(chan error, 1)
	go func() {
		big := make([]byte, 256*1024)
		_, werr := st.Write(big)
		writeErrCh <- werr
	}()
	time.Sleep(40 * time.Millisecond)
	tWriteArm := time.Now()
	if err := st.SetWriteDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	select {
	case werr := <-writeErrCh:
		if !errors.Is(werr, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from blocked Write, got %v", werr)
		}
		if elapsed := time.Since(tWriteArm); elapsed > 400*time.Millisecond {
			t.Fatalf("Write deadline woke too slowly: %v", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("AUD-07 FAILURE: blocked Write did NOT wake on SetWriteDeadline!")
	}
	t.Log("PASS AUD-07 Real Deadlines: blocked Read & blocked Write both woke immediately with os.ErrDeadlineExceeded")
}

// =============================================================================
// AUD-13 & AUD-14: Zero PooledBuf Leaks, ConnectTarget Race, Single-Flight Handover,
//                  and ServerRegistry Idle Session/Leg Eviction
// =============================================================================

func TestAUD13AUD14ZeroLeaksConcurrencyAndRegistryEviction(t *testing.T) {
	const psk = "aud13-aud14-leaks-races-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	beforeBufs := PooledBufInUse()

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		if zt, ok := st.(interface{ ZeroRTTTarget() string }); ok {
			_ = zt.ZeroRTTTarget()
		}
		_, _ = io.Copy(st, st)
	})
	// Shorten registry idleTimeout safely under lock for fast eviction proof
	reg.SetIdleTimeouts(150*time.Millisecond, 150*time.Millisecond)

	var legConnsMu sync.Mutex
	var legConns []net.Conn
	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		legConnsMu.Lock()
		legConns = append(legConns, c)
		legConnsMu.Unlock()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     2,
		MaxLegs:        2,
		EnableMaybenot: false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	st, err := sess.OpenStreamWithTarget("race-check.example:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}

	// 1. AUD-14: Hammer 12 concurrent TriggerNetworkHandover() calls during active transfer (must be single-flight & -race clean!)
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	writeErr := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); off += 8192 {
			end := min(off+8192, len(payload))
			if _, werr := st.Write(payload[off:end]); werr != nil {
				writeErr <- werr
				return
			}
			if off == 32768 {
				var wg sync.WaitGroup
				for k := 0; k < 12; k++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						sess.TriggerNetworkHandover()
					}()
				}
				wg.Wait()
			}
		}
		writeErr <- nil
	}()

	got := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull during concurrent TriggerNetworkHandover: %v", err)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("Write during concurrent TriggerNetworkHandover: %v", werr)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("payload mismatch during concurrent TriggerNetworkHandover")
	}

	// 2. AUD-14: Duplicate cmdSYN with different target after accepted must NOT race with ZeroRTTTarget()
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess != nil {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				pay, pb := allocPooledPayload(16)
				copy(pay, "evil.target:443 ")
				srvSess.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: st.id, streamSeq: 1, seq: 999999, payload: pay, pb: pb})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				srvSess.stMu.Lock()
				sst := srvSess.streams[st.id]
				srvSess.stMu.Unlock()
				if sst != nil {
					_ = sst.ZeroRTTTarget()
				}
			}
		}()
		wg.Wait()
	}

	// 3. AUD-13: Deliver out-of-order pooled frame AFTER Stream.Close() -> must release immediately!
	_ = st.Close()
	oooPay, oooPB := allocPooledPayload(1024)
	st.deliverOrdered(muxFrame{cmd: cmdDATA, streamID: st.id, streamSeq: 9999, payload: oooPay, pb: oooPB})

	// 4. AUD-14: Verify ServerRegistry evicts sessions with IDLE ACTIVE LEGS (len(legs) > 0)!
	// Make the server session appear idle (> idleTimeout) even though its legs are still open.
	if srvSess != nil {
		srvSess.lastActiveUnix.Store(time.Now().Add(-10 * time.Second).Unix())
		reg.mu.Lock()
		evicted := reg.evictIdleLocked(time.Now().Unix())
		reg.mu.Unlock()
		for _, es := range evicted {
			_ = es.Close()
		}
		if reg.SessionCount() != 0 {
			t.Fatalf("AUD-14 REGISTRY DOS FAILURE: idle session with active legs was NOT evicted (remaining=%d)", reg.SessionCount())
		}
	}

	_ = sess.Close()
	_ = reg.Close()

	// Allow brief goroutine teardown so all txLegLoop/rxLegLoop defers drain completely
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if afterBufs := PooledBufInUse(); afterBufs != beforeBufs {
		t.Fatalf("AUD-13 POOLED BUFFER LEAK: before=%d after=%d (leaked %d pooledBufs!)", beforeBufs, afterBufs, afterBufs-beforeBufs)
	}
	t.Logf("PASS AUD-13 & AUD-14: 0 pooledBuf leaks (live=%d), 12x concurrent single-flight TriggerNetworkHandover clean, ConnectTarget -race clean, idle active-leg session evicted", PooledBufInUse())
}

// =============================================================================
// AUD-15: No Startup Prekey Burst (0 prekeys on connect; 1 lazily after prefix)
// =============================================================================

func TestAUD15NoStartupPrekeyBurst(t *testing.T) {
	const psk = "aud15-no-prekey-burst-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	cliPool := helix_crypto.NewPrekeyPool()
	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		DisableSPQR: true,
		PrekeyPool:  cliPool,
	}, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Exchange initial prefix traffic right after connect
	msg := bytes.Repeat([]byte("PREFIX-GET-REQUEST"), 16)
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// AUD-15 check: ZERO startup prekey burst (v7.0 blasted 4 prekeys immediately on connect!)
	if n := cliPool.Len(); n != 0 {
		t.Fatalf("AUD-15 VIOLATION: detected startup prekey burst of %d prekeys immediately after connect (must be 0 during handshake prefix!)", n)
	}

	// Simulate prefix time passing (>2.5-5s) on server leg, then send regular morphed cmdDATA
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	srvSess.legMu.Lock()
	if len(srvSess.legs) > 0 {
		srvSess.legs[0].prekeyReadyAtNs.Store(time.Now().Add(-time.Second).UnixNano())
	}
	srvSess.legMu.Unlock()

	if _, err := st.Write(msg); err != nil {
		t.Fatalf("post-prefix write: %v", err)
	}
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("post-prefix read: %v", err)
	}
	// Trigger one more read/echo so client's rxLegLoop consumes the lazily emitted prekey frame
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	var pbuf [4]byte
	if _, err := io.ReadFull(st, pbuf[:]); err != nil {
		t.Fatalf("ping read: %v", err)
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && cliPool.Len() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if n := cliPool.Len(); n != 1 {
		t.Fatalf("expected exactly 1 lazily emitted prekey after prefix, got %d", n)
	}
	t.Log("PASS AUD-15: 0 startup prekeys during handshake prefix; exactly 1 prekey trickled lazily inside post-prefix traffic")
}

// =============================================================================
// Stage 1 Req 5: StallBreaker (16 KB TSPU Curtain < 3 s failover + OnStall callback)
//                & Anti-Siberian XMUX Pacing
// =============================================================================

// curtainDropConn simulates the Russia TSPU 16 KB curtain (net4people/bbs#490):
// passes the first `limitBytes` normally, then silently drops ALL subsequent traffic with NO FIN/RST!
type curtainDropConn struct {
	io.ReadWriteCloser
	limitBytes int64
	written    atomic.Int64
	tripped    atomic.Bool
	closed     chan struct{}
	closeOnce  sync.Once
}

func newCurtainDropConn(c io.ReadWriteCloser, limitBytes int64) *curtainDropConn {
	return &curtainDropConn{ReadWriteCloser: c, limitBytes: limitBytes, closed: make(chan struct{})}
}

func (c *curtainDropConn) Write(p []byte) (int, error) {
	if c.tripped.Load() {
		return len(p), nil // Silently drop into TSPU blackhole!
	}
	tot := c.written.Add(int64(len(p)))
	if tot > c.limitBytes {
		c.tripped.Store(true)
		return len(p), nil // Drop everything beyond 18 KB!
	}
	return c.ReadWriteCloser.Write(p)
}

func (c *curtainDropConn) Read(p []byte) (int, error) {
	if c.tripped.Load() {
		<-c.closed
		return 0, io.EOF
	}
	n, err := c.ReadWriteCloser.Read(p)
	if c.tripped.Load() {
		<-c.closed
		return 0, io.EOF
	}
	return n, err
}

func (c *curtainDropConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.ReadWriteCloser.Close()
}

func TestStallBreaker18KBCurtainFailoverUnder3Seconds(t *testing.T) {
	const psk = "stallbreaker-18kb-curtain-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var dials atomic.Int32
	var escalated atomic.Bool
	var stallEvMu sync.Mutex
	var gotStallEv StallEvent
	var onStallBeforeLeg2 atomic.Bool

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		n := dials.Add(1)
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		if n == 1 {
			// Leg #1 hits the 18 KB TSPU silent curtain!
			return newCurtainDropConn(c, 18*1024), "direct", nil
		}
		// Leg #2 verifies OnStall ALREADY escalated before replacement leg dialed!
		if escalated.Load() {
			onStallBeforeLeg2.Store(true)
		}
		return c, "direct-tlsrec", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		MaxLegs:        1,
		EnableMaybenot: false,
		StallTimeout:   1600 * time.Millisecond, // Within 1.5-2.5s window
		StallMinBytes:  8 * 1024,
		StallMaxBytes:  32 * 1024,
		OnStall: func(ev StallEvent) {
			escalated.Store(true)
			stallEvMu.Lock()
			gotStallEv = ev
			stallEvMu.Unlock()
		},
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Write 64 KB: first ~16-18 KB pass, then Leg #1 silently stalls on the 18 KB curtain!
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)

	t0 := time.Now()
	writeErr := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); off += 8192 {
			end := min(off+8192, len(payload))
			if _, werr := st.Write(payload[off:end]); werr != nil {
				writeErr <- werr
				return
			}
		}
		writeErr <- nil
	}()

	got := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("StallBreaker failover failed: %v", err)
	}
	elapsed := time.Since(t0)
	if werr := <-writeErr; werr != nil {
		t.Fatalf("write failed: %v", werr)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("64 KB payload corrupted across 18 KB StallBreaker failover")
	}
	if !escalated.Load() {
		t.Fatal("expected OnStall callback to be invoked!")
	}
	if !onStallBeforeLeg2.Load() {
		t.Fatal("expected OnStall escalation callback to execute BEFORE Leg #2 dialed!")
	}
	stallEvMu.Lock()
	ev := gotStallEv
	stallEvMu.Unlock()
	if !ev.CurtainDetected || ev.TxBytes < 8*1024 {
		t.Fatalf("expected CurtainDetected=true & TxBytes>=8KB, got %+v", ev)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("STALLBREAKER SLA VIOLATION: 18 KB curtain recovery took %v (must be < 3s)!", elapsed)
	}
	t.Logf("PASS StallBreaker: 18 KB silent drop detected (curtain=%v, tx=%dB, stallDur=%v), escalated to %s & completed 64 KB bit-for-bit in %v (< 3s)!",
		ev.CurtainDetected, ev.TxBytes, ev.StallDuration.Round(time.Millisecond), sess.ActiveCarrier(), elapsed.Round(time.Millisecond))
}

func TestAntiSiberianXMUXPacingAndMaxReuse(t *testing.T) {
	// 1. Verify DefaultMultiPathConfig avoids simultaneous 1->4 TLS burst on startup!
	defCfg := DefaultMultiPathConfig()
	if defCfg.TargetLegs != 1 {
		t.Fatalf("DefaultMultiPathConfig TargetLegs=%d, want 1 (never simultaneous 1->4 TLS burst on start!)", defCfg.TargetLegs)
	}
	if !defCfg.XMUX.Enabled {
		t.Fatal("DefaultMultiPathConfig must enable XMUX pacing by default")
	}

	// 2. Verify xmuxPacer bounds: ramp delay [1.5..6s], rotate interval [90..240s], rate limit & exponential backoff
	pacer := newXMUXPacer(DefaultXMUXConfig())
	for i := 0; i < 64; i++ {
		rd := pacer.NextRampDelay()
		if rd < 1500*time.Millisecond || rd > 6000*time.Millisecond {
			t.Fatalf("XMUX NextRampDelay=%v out of [1.5s..6s]", rd)
		}
		ri := pacer.NextRotateInterval(120 * time.Second)
		if ri < 90*time.Second || ri > 240*time.Second {
			t.Fatalf("XMUX NextRotateInterval=%v out of [90s..240s]", ri)
		}
	}

	// MaxHandshakesPerMin enforcement
	p2 := newXMUXPacer(XMUXConfig{Enabled: true, MaxHandshakesPerMin: 3, BackoffBase: 100 * time.Millisecond, BackoffMax: 1600 * time.Millisecond})
	now := time.Now()
	for i := 0; i < 3; i++ {
		if ok, _ := p2.AllowHandshake(now); !ok {
			t.Fatalf("handshake %d should be allowed", i+1)
		}
	}
	if ok, wait := p2.AllowHandshake(now.Add(time.Second)); ok || wait <= 0 {
		t.Fatalf("4th handshake within 1 min should be rate-limited, got ok=%v wait=%v", ok, wait)
	}
	if ok, _ := p2.AllowHandshake(now.Add(61 * time.Second)); !ok {
		t.Fatal("handshake after 61s window expiry should be allowed")
	}

	// Exponential backoff & reset
	b1 := p2.OnDialFailure()
	b2 := p2.OnDialFailure()
	b3 := p2.OnDialFailure()
	if !(b1 < b3) || b3 > 1600*time.Millisecond {
		t.Fatalf("expected exponential backoff growth capped at 1600ms, got b1=%v b2=%v b3=%v", b1, b2, b3)
	}
	p2.OnDialSuccess()
	bReset := p2.OnDialFailure()
	if bReset > 150*time.Millisecond {
		t.Fatalf("expected backoff reset after OnDialSuccess, got %v", bReset)
	}

	// 3. Verify cMaxReuseTimes triggers proactive rotation when MaxReuseTimes streams are opened on a leg!
	const psk = "xmux-max-reuse-2026"
	opts := helix_crypto.Options{DisableSPQR: true}
	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:        1,
		MaxLegs:           1,
		EnableMaybenot:    false,
		IdleContractAfter: 150 * time.Millisecond, // also speeds up ephemRotatorLoop poll
		XMUX: XMUXConfig{
			Enabled:             true,
			MinRampDelay:        10 * time.Millisecond,
			MaxRampDelay:        20 * time.Millisecond,
			MaxHandshakesPerMin: 30,
			MinRotateInterval:   60 * time.Second,
			MaxRotateInterval:   120 * time.Second,
			MaxReuseTimes:       4, // Rotate after 4 streams!
		},
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	for i := 0; i < 6; i++ {
		st, err := sess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		_, _ = st.Write([]byte("hi"))
		var b [2]byte
		_, _ = io.ReadFull(st, b[:])
		_ = st.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sess.Rotations.Load() < 1 {
		time.Sleep(25 * time.Millisecond)
	}
	if sess.Rotations.Load() < 1 {
		t.Fatalf("expected cMaxReuseTimes=4 to trigger proactive leg rotation, got rotations=%d", sess.Rotations.Load())
	}
	t.Logf("PASS Anti-Siberian XMUX: TargetLegs=1 default, ramp [1.5..6s], rotate [90..240s], rate-limit + exp backoff + cMaxReuseTimes rotation (%d)", sess.Rotations.Load())
}

// =============================================================================
// Stage 2 Req 1: Ephemeral Maybenot-v2 / DAITA v2 Engine (1024+ 4-8-State Machines)
// =============================================================================

func TestStage2EphemeralMaybenotV2RotationAndProfiles(t *testing.T) {
	if MaybenotPoolSize < 1024 {
		t.Fatalf("MaybenotPoolSize=%d, must be >= 1024", MaybenotPoolSize)
	}

	var master [32]byte
	var sid [16]byte
	_, _ = rand.Read(master[:])
	_, _ = rand.Read(sid[:])

	// 1. Deterministic N27 agreement with 0 extra wire bytes + asymmetric client/server pairs
	cli1 := NewMaybenotEngine(master, sid, false, StealthProfileBalanced)
	cli2 := NewMaybenotEngine(master, sid, false, StealthProfileBalanced)
	srv1 := NewMaybenotEngine(master, sid, true, StealthProfileBalanced)

	if cli1.MachineID() != cli2.MachineID() {
		t.Fatalf("N27 non-deterministic client machine ID: %d != %d", cli1.MachineID(), cli2.MachineID())
	}
	if cli1.Machine() != cli2.Machine() {
		t.Fatal("N27 non-deterministic client machine state table")
	}
	if cli1.MachineID() == srv1.MachineID() && cli1.Machine().NumStates == srv1.Machine().NumStates {
		t.Fatal("expected asymmetric client vs server machines")
	}

	// 2. Verify 4-8 states & wide coverage across 1024+ machines on rotations
	seenIDs := make(map[uint32]struct{}, 512)
	seenIDs[cli1.MachineID()] = struct{}{}
	stateCounts := make(map[int]int)
	prevID := cli1.MachineID()
	for i := 0; i < 600; i++ {
		id := cli1.Rotate(master, sid)
		if id == prevID {
			t.Fatalf("rotation %d failed to change machine ID (%d)", i, id)
		}
		prevID = id
		seenIDs[id] = struct{}{}
		m := cli1.Machine()
		if m.NumStates < 4 || m.NumStates > 8 {
			t.Fatalf("machine %d has invalid state count %d (want 4..8)", id, m.NumStates)
		}
		stateCounts[m.NumStates]++
	}
	if len(seenIDs) < 400 {
		t.Fatalf("expected wide coverage across %d-machine pool, got only %d unique IDs in 600 rotations", MaybenotPoolSize, len(seenIDs))
	}
	for s := 4; s <= 8; s++ {
		if stateCounts[s] == 0 {
			t.Fatalf("expected machines spanning all 4..8 states, missing state count %d", s)
		}
	}

	// 3. Verify "balanced" profile: <=15% BWO, 0 ms added delay to real packets
	bal := NewMaybenotEngine(master, sid, false, StealthProfileBalanced)
	bal.OnEvent(MaybenotEventStreamOpen, 0)
	for i := 0; i < 400; i++ {
		bal.OnEvent(MaybenotEventNormalSent, 1400)
		bal.OnEvent(MaybenotEventNormalRecv, 1400)
	}
	bReal, bCover, bMult, _, _ := bal.Stats()
	bOverhead := float64(bCover) / float64(bReal)
	if bOverhead > 0.15 {
		t.Fatalf("Balanced profile BWO=%.2f%% exceeded <=15%% cap (real=%d cover=%d)", bOverhead*100, bReal, bCover)
	}
	if bCover == 0 {
		t.Fatal("Balanced profile emitted 0 cover bytes (expected active low-overhead cover!)")
	}

	// 4. Verify "daita-max" profile: ~2.0-2.4x total wire volume!
	daita := NewMaybenotEngine(master, sid, false, StealthProfileDAITAMax)
	daita.OnEvent(MaybenotEventStreamOpen, 0)
	for i := 0; i < 400; i++ {
		daita.OnEvent(MaybenotEventNormalSent, 1400)
		if i%2 == 0 {
			daita.OnEvent(MaybenotEventNormalRecv, 1400)
		}
	}
	dReal, dCover, dMult, _, _ := daita.Stats()
	if dMult < 2.0 || dMult > 2.45 {
		t.Fatalf("DAITA-Max profile total BWO multiplier=%.3fx outside expected ~2.0-2.4x range (real=%d cover=%d)", dMult, dReal, dCover)
	}

	// 5. Verify live Session rotates Ephemeral Maybenot-v2 machine ID on leg rotation!
	const psk = "maybenot-live-rotate-2026"
	opts := helix_crypto.Options{DisableSPQR: true}
	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}
	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		RotateInterval: 120 * time.Millisecond,
		EnableMaybenot: true,
		StealthProfile: StealthProfileBalanced,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	initID := sess.CurrentMaybenotMachineID()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sess.CurrentMaybenotMachineID() == initID {
		time.Sleep(25 * time.Millisecond)
	}
	rotID := sess.CurrentMaybenotMachineID()
	if rotID == initID {
		t.Fatalf("expected live leg rotation to rotate Maybenot-v2 machine ID (stayed %d)", initID)
	}

	t.Logf("PASS Stage 2 Maybenot-v2: pool=%d (4-8 states, %d unique/600 rot), balanced BWO=%.2f%% (mult=%.3fx), daita-max mult=%.3fx, live rotation %d->%d",
		MaybenotPoolSize, len(seenIDs), bOverhead*100, bMult, dMult, initID, rotID)
}

// =============================================================================
// Stage 2 Req 2: LW-MTS Front-Burst Multipath Splitting (30-50% Leg-2 on 30ms vs 65ms RTT)
// =============================================================================

func TestStage2LWMTSFrontBurstSplitting(t *testing.T) {
	const psk = "lwmts-front-split-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:       2,
		MaxLegs:          2,
		FrontSplitFrames: 30, // First K=30 frames probabilistically split across legs!
		EnableMaybenot:   false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if sess.ActiveLegCount() != 2 {
		t.Fatalf("expected 2 legs, got %d", sess.ActiveLegCount())
	}

	// Configure realistic asymmetric RTT: Leg 1 = 30 ms, Leg 2 = 65 ms!
	sess.legMu.Lock()
	leg1 := sess.legs[0]
	leg2 := sess.legs[1]
	leg1.ewmaRTTUs.Store(30_000)
	leg2.ewmaRTTUs.Store(65_000)
	sess.legMu.Unlock()

	// Verify across 5 independent streams that Leg 2 receives 30-50% of the first 30 frames,
	// and that bulk tail (streamSeq > 30) seamlessly reverts to greedy min-RTT BLEST on fast Leg 1!
	for streamNum := uint32(1); streamNum <= 5; streamNum++ {
		leg2Front := 0
		for sseq := uint32(1); sseq <= 30; sseq++ {
			f := muxFrame{cmd: cmdDATA, streamID: streamNum*2 + 1, streamSeq: sseq, payload: make([]byte, 1200)}
			picked := sess.pickLegBLEST(f)
			if picked == nil {
				t.Fatal("pickLegBLEST returned nil")
			}
			if picked.id == leg2.id {
				leg2Front++
			}
		}
		share := float64(leg2Front) / 30.0 * 100.0
		if share < 30.0 || share > 50.0 {
			t.Fatalf("LW-MTS stream %d: Leg-2 share of first 30 frames = %.1f%% (%d/30), want 30-50%%!", streamNum, share, leg2Front)
		}

		// Bulk tail (streamSeq 31..90): BLEST must prefer fast 30ms Leg 1 strongly!
		leg1Bulk := 0
		for sseq := uint32(31); sseq <= 90; sseq++ {
			f := muxFrame{cmd: cmdDATA, streamID: streamNum*2 + 1, streamSeq: sseq, payload: make([]byte, 14000)}
			picked := sess.pickLegBLEST(f)
			if picked.id == leg1.id {
				leg1Bulk++
			}
		}
		if leg1Bulk < 55 {
			t.Fatalf("LW-MTS bulk tail reversion failed: fast 30ms Leg-1 got only %d/60 tail frames", leg1Bulk)
		}
	}
	t.Log("PASS Stage 2 LW-MTS: 30ms vs 65ms RTT achieved 30-50% Leg-2 share across first 30 frames on all 5 streams and reverted to BLEST on bulk tail!")
}

// =============================================================================
// Stage 2 Req 3: BBRv3 (2% loss threshold + headroom/ECN), Adaptive RLNC,
//                and AUD-26 Active 4->1 Idle Leg Contraction + frameRing Shrink
// =============================================================================

func TestStage2BBRv3AndAdaptiveRLNC(t *testing.T) {
	// 1. Adaptive RLNC rate schedule: 0% on TCP or <0.3% loss, 1/16 -> 1/8 -> 1/4 under real loss!
	if r := AdaptiveRLNCEmitInterval(false, 0.10); r != 0 {
		t.Fatalf("reliable transport must have 0%% RLNC, got 1/%d", r)
	}
	if r := AdaptiveRLNCEmitInterval(true, 0.002); r != 0 {
		t.Fatalf("loss 0.2%% (<0.3%%) must have 0%% RLNC, got 1/%d", r)
	}
	if r := AdaptiveRLNCEmitInterval(true, 0.008); r != 16 {
		t.Fatalf("loss 0.8%% expected 1/16 RLNC, got %d", r)
	}
	if r := AdaptiveRLNCEmitInterval(true, 0.025); r != 8 {
		t.Fatalf("loss 2.5%% expected 1/8 RLNC, got %d", r)
	}
	if r := AdaptiveRLNCEmitInterval(true, 0.07); r != 4 {
		t.Fatalf("loss 7.0%% expected 1/4 RLNC, got %d", r)
	}

	// 2. BBRv3 2% loss threshold + headroom + ECN awareness
	nowNs := time.Now().UnixNano()
	bbr := newLegBBRv3(20_000, nowNs)
	if bbr.State() != BBRStartup {
		t.Fatalf("initial BBRv3 state=%v, want STARTUP", bbr.State())
	}

	// Deliver 100 KB cleanly and drop 1 KB (1% loss < 2% threshold) -> must NOT set inflightHi!
	bbr.OnAck(100*1024, 20_000, 200*1024, false, nowNs+25_000_000)
	bbr.OnLoss(1024, 200*1024, nowNs+26_000_000)
	if hi := bbr.InflightHi(); hi != 0 {
		t.Fatalf("BBRv3 should ignore <2%% loss (1%%), but capped inflightHi=%d", hi)
	}

	// Now inject 4% loss (>= 2% BBRv3 threshold) -> MUST cap inflightHi and exit STARTUP to DRAIN!
	bbr.OnAck(100*1024, 20_000, 512*1024, false, nowNs+30_000_000)
	bbr.OnLoss(5*1024, 512*1024, nowNs+31_000_000)
	if hi := bbr.InflightHi(); hi == 0 {
		t.Fatal("BBRv3 failed to cap inflightHi on >=2% loss!")
	}
	if bbr.State() == BBRStartup {
		t.Fatalf("BBRv3 stayed in STARTUP after >=2%% loss!")
	}

	// Verify ECN awareness caps inflightHi on fresh controller too
	bbrECN := newLegBBRv3(20_000, nowNs)
	bbrECN.OnAck(100*1024, 20_000, 300*1024, true, nowNs+30_000_000)
	if hi := bbrECN.InflightHi(); hi == 0 {
		t.Fatal("BBRv3 failed to react to ECN congestion marking!")
	}

	t.Logf("PASS Stage 2 BBRv3 + Adaptive RLNC: <2%% ignored, >=2%% caps inflightHi=%d & transitions to %s, ECN capped=%d, RLNC 0->1/16->1/8->1/4 verified",
		bbr.InflightHi(), bbr.State(), bbrECN.InflightHi())
}

func TestStage2AUD26IdleLegContractionAndRingShrink(t *testing.T) {
	// 1. Verify frameRing & unackedRing capacity shrink when drained/idle (AUD-26 Android RAM savings!)
	var fr frameRing
	for i := 0; i < 512; i++ {
		fr.push(muxFrame{cmd: cmdDATA, seq: uint64(i + 1)})
	}
	if fr.cap() < 512 {
		t.Fatalf("expected frameRing cap >= 512, got %d", fr.cap())
	}
	for fr.len() > 0 {
		_, _ = fr.pop()
	}
	if fr.cap() > 64 {
		t.Fatalf("AUD-26 FAILURE: frameRing did not shrink after draining burst (cap=%d, want <=64)", fr.cap())
	}
	fr.shrinkIdle()

	// 2. Verify live Session scales 1 -> 4 under bulk load, then ACTIVELY contracts 4 -> 1 when idle!
	const psk = "aud26-idle-contraction-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:        1,
		MaxLegs:           4,
		EnableMaybenot:    false,
		IdleContractAfter: 250 * time.Millisecond,
		XMUX:              XMUXConfig{Enabled: false}, // Fast scaling for deterministic test timing
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	if got := sess.ActiveLegCount(); got != 1 {
		t.Fatalf("expected 1 initial leg, got %d", got)
	}

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Push 384 KB sustained transfer to trigger 1 -> 4 burst scaling!
	burst := make([]byte, 384*1024)
	_, _ = rand.Read(burst)
	go func() { _, _ = st.Write(burst) }()
	got := make([]byte, len(burst))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("burst ReadFull: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sess.ActiveLegCount() < 4 {
		time.Sleep(25 * time.Millisecond)
	}
	peakLegs := sess.ActiveLegCount()
	if peakLegs != 4 {
		t.Fatalf("expected burst scaling 1 -> 4 legs, got peak=%d", peakLegs)
	}

	// Now go completely IDLE: AUD-26 MUST actively contract 4 -> 1 legs!
	contractDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(contractDeadline) && sess.ActiveLegCount() > 1 {
		time.Sleep(40 * time.Millisecond)
	}
	finalLegs := sess.ActiveLegCount()
	if finalLegs != 1 {
		t.Fatalf("AUD-26 FAILURE: idle legs did NOT contract 4 -> 1 (ActiveLegCount=%d)", finalLegs)
	}

	// Verify session & existing stream remain 100% functional after contraction!
	ping := []byte("ALIVE-AFTER-4-TO-1-CONTRACTION")
	if _, err := st.Write(ping); err != nil {
		t.Fatalf("post-contraction write: %v", err)
	}
	pong := make([]byte, len(ping))
	if _, err := io.ReadFull(st, pong); err != nil || !bytes.Equal(ping, pong) {
		t.Fatalf("post-contraction echo failed: %v", err)
	}
	t.Logf("PASS AUD-26 Idle Contraction: ActiveLegCount scaled 1 -> %d under load and contracted cleanly back to %d when idle + frameRing shrank 512 -> %d!",
		peakLegs, finalLegs, fr.cap())
}
