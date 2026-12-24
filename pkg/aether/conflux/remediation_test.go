package conflux

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// =============================================================================
// Phase 2 Remediation Regression Tests (MEM-P0-1, MEM-P0-2, CODE-P0-2, CODE-P0-3,
// CODE-P1-02, CODE-P1-03, MEM-P1-4, MEM-P2-3, CODE-P2-03/04, DPI-P0-1/3/7)
// =============================================================================

// TestMEMP01ZombieStreamResurrectionAndTombstoneBounds verifies that late cmdDATA/cmdFIN/cmdSYN/cmdRST
// frames arriving after Stream.Close() NEVER resurrect zombie *Stream entries, NEVER leak PooledBufInUse,
// and properly account for dropped bytes in session flow control even after tombstone ring eviction.
func TestMEMP01ZombieStreamResurrectionAndTombstoneBounds(t *testing.T) {
	const psk = "mem-p0-1-zombie-tombstone-psk"
	seed, err := helix_crypto.GenerateServerStaticSeed()
	if err != nil {
		t.Fatalf("GenerateServerStaticSeed: %v", err)
	}
	spub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatalf("DeriveServerStaticPubFromSeed: %v", err)
	}

	beforeBufs := PooledBufInUse()
	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	cfg.EnableSYNCoalesce = false

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		var req [32]byte
		if _, rerr := io.ReadFull(st, req[:]); rerr != nil {
			return
		}
		_, _ = st.Write(bytes.Repeat([]byte("A"), 2048))
		_, _ = st.Write(bytes.Repeat([]byte("B"), 2048))
	})
	defer reg.Close()

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// 1. Live churn: client reads first 2KB and closes early while server's trailing 2KB+FIN are in flight.
	req := bytes.Repeat([]byte("Q"), 32)
	resp := make([]byte, 2048)
	const cycles = 200
	for i := 0; i < cycles; i++ {
		st, oerr := sess.OpenStream()
		if oerr != nil {
			t.Fatalf("OpenStream %d: %v", i, oerr)
		}
		if _, werr := st.Write(req); werr != nil {
			t.Fatalf("Write %d: %v", i, werr)
		}
		if _, rerr := io.ReadFull(st, resp); rerr != nil {
			t.Fatalf("ReadFull %d: %v", i, rerr)
		}
		_ = st.Close()
	}

	time.Sleep(150 * time.Millisecond)

	sess.stMu.Lock()
	cliZombies := len(sess.streams)
	sess.stMu.Unlock()

	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	srvSess.stMu.Lock()
	srvZombies := len(srvSess.streams)
	srvSess.stMu.Unlock()

	if cliZombies != 0 || srvZombies != 0 {
		t.Fatalf("MEM-P0-1 FAILURE: zombie streams resurrected (client=%d server=%d)", cliZombies, srvZombies)
	}

	// 2. Direct injection of late frames for closed peer stream IDs + bounded tombstone floor (>8192).
	consumedBefore := srvSess.rxSessionConsumed.Load()
	for i := 0; i < maxClosedStreamTombstones+128; i++ {
		peerID := uint32(i*2 + 1) // odd = client-initiated peer stream on server
		srvSess.removeStream(peerID)
	}
	srvSess.stMu.Lock()
	tombCount := len(srvSess.closedStreams)
	floor := srvSess.closedPeerFloor
	srvSess.stMu.Unlock()
	if tombCount > maxClosedStreamTombstones {
		t.Fatalf("MEM-P0-1 FAILURE: tombstone map exceeded cap (%d > %d)", tombCount, maxClosedStreamTombstones)
	}
	if floor == 0 {
		t.Fatalf("MEM-P0-1 FAILURE: expected closedPeerFloor > 0 after cap eviction")
	}

	// Deliver late cmdDATA, cmdFIN, cmdSYN, cmdRST for BOTH evicted (<=floor) and recent closed IDs.
	for _, id := range []uint32{1, floor, uint32((maxClosedStreamTombstones+50)*2 + 1)} {
		pay, pb := allocPooledPayload(1024)
		srvSess.deliverFramePerStream(muxFrame{cmd: cmdDATA, streamID: id, streamSeq: 5, seq: 999999, payload: pay, pb: pb})
		srvSess.deliverFramePerStream(muxFrame{cmd: cmdFIN, streamID: id, streamSeq: 6, seq: 999999})
		srvSess.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: id, streamSeq: 1, seq: 999999})
		srvSess.deliverFramePerStream(muxFrame{cmd: cmdRST, streamID: id, streamSeq: 7, seq: 999999})
	}
	// Verify session flow-control credit accounted for the 3 dropped 1024B cmdDATA payloads.
	if gotCons := srvSess.rxSessionConsumed.Load(); gotCons < consumedBefore+3*1024 {
		t.Fatalf("dropped late cmdDATA leaked session flow-control credit: before=%d after=%d", consumedBefore, gotCons)
	}
	srvSess.stMu.Lock()
	srvZombiesAfter := len(srvSess.streams)
	srvSess.stMu.Unlock()
	if srvZombiesAfter != 0 {
		t.Fatalf("MEM-P0-1 FAILURE: direct late frames resurrected %d zombie streams", srvZombiesAfter)
	}

	_ = sess.Close()
	_ = reg.Close()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("MEM-P0-1 FAILURE: PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
}

// TestMEMP02RegisterLegVsSessionCloseRace proves concurrent/post-Close registerLeg()
// never appends legs to closed sessions and leaks 0 txLegLoop/rxLegLoop goroutines.
func TestMEMP02RegisterLegVsSessionCloseRace(t *testing.T) {
	const psk = "mem-p0-2-registerleg-close-race-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	const trials = 24
	for i := 0; i < trials; i++ {
		c1, c2 := net.Pipe()
		srvErrCh := make(chan error, 1)
		var srvHS *helix_crypto.Stream
		go func() {
			var err error
			srvHS, err = helix_crypto.ServerHandshake(c2, psk, nil, helix_crypto.Options{
				ServerStaticSeed: seed,
				DisableSPQR:      true,
			})
			srvErrCh <- err
		}()
		cliHS, err := helix_crypto.ClientHandshake(c1, psk, helix_crypto.Options{
			ServerStaticPub: spub,
			DisableSPQR:     true,
		})
		if err != nil {
			t.Fatalf("trial %d client hs: %v", i, err)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("trial %d server hs: %v", i, err)
		}

		var id [16]byte
		id[0] = byte(i + 1)
		s := newSession(id, false, psk, helix_crypto.Options{ServerStaticPub: spub, DisableSPQR: true}, SessionConfig{
			TargetLegs:     1,
			EnableMaybenot: false,
		}, nil)

		if i%2 == 0 {
			// Deterministic post-Close registerLeg
			_ = s.Close()
			done := s.registerLeg(cliHS, "direct", false, 0, false, 50_000)
			select {
			case <-done:
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("trial %d: registerLeg after Close did not return closed done channel", i)
			}
		} else {
			// True concurrent barrier race under -race
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			var done <-chan struct{}
			go func() {
				defer wg.Done()
				<-start
				_ = s.Close()
			}()
			go func() {
				defer wg.Done()
				<-start
				done = s.registerLeg(cliHS, "direct", false, 0, false, 50_000)
			}()
			close(start)
			wg.Wait()
			select {
			case <-done:
			case <-time.After(1 * time.Second):
				t.Fatalf("trial %d: leg did not terminate after concurrent Close/registerLeg race", i)
			}
		}

		s.legMu.Lock()
		nLegs := len(s.legs)
		s.legMu.Unlock()
		if nLegs != 0 {
			t.Fatalf("MEM-P0-2 FAILURE: trial %d left %d legs in closed session", i, nLegs)
		}
		_ = srvHS.Close()
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > baseG+4 {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > baseG+4 {
		t.Fatalf("MEM-P0-2 FAILURE: goroutine leak after %d Close/registerLeg races (base=%d after=%d)", trials, baseG, afterG)
	}
}

// TestCODEP02FifthLegRotationSessionWindowMonotonicity proves that 1-RTT leg rotation
// (PQRefreshEvery=5) NEVER rolls back txSessionMaxOffset after transferring > SessionReceiveWindow,
// and advertises real rxSessionConsumed on leg attach.
func TestCODEP02FifthLegRotationSessionWindowMonotonicity(t *testing.T) {
	const psk = "code-p0-2-fifth-leg-window-monotonic-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	const streamWin = 64 * 1024
	const sessionWin = 128 * 1024

	reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: sessionWin,
		EnableMaybenot:       false,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var dials atomic.Int32
	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		dials.Add(1)
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		MaxLegs:              2,
		PQRefreshEvery:       5,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: sessionWin,
		EnableMaybenot:       false,
		XMUX:                 XMUXConfig{Enabled: false},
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

	// Step 1: Transfer 384 KiB (3x sessionWin=128 KiB!) so txSessionSent & rxSessionConsumed >> 128 KiB.
	chunk := make([]byte, 384*1024)
	_, _ = rand.Read(chunk)
	wErrCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(chunk)
		wErrCh <- werr
	}()
	got := make([]byte, len(chunk))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("initial 384KiB echo failed: %v", err)
	}
	if err := <-wErrCh; err != nil {
		t.Fatalf("initial 384KiB write failed: %v", err)
	}
	if !bytes.Equal(chunk, got) {
		t.Fatal("initial 384KiB echo corrupted")
	}

	sess.txSessWinMu.Lock()
	maxBefore := sess.txSessionMaxOffset
	sentBefore := sess.txSessionSent
	sess.txSessWinMu.Unlock()
	if sentBefore < uint64(len(chunk)) || maxBefore < sentBefore {
		t.Fatalf("unexpected pre-rotation state: sent=%d max=%d", sentBefore, maxBefore)
	}

	// Step 2: Add legs until totalLegsEver crosses 5 (the 5th-leg full 1-RTT HLX8 + opAttachV2 rotation!).
	for i := 0; i < 5; i++ {
		if err := sess.dialAndAddLeg(true, true); err != nil {
			t.Fatalf("leg rotation %d failed: %v", i+2, err)
		}
		sess.txSessWinMu.Lock()
		curMax := sess.txSessionMaxOffset
		sess.txSessWinMu.Unlock()
		if curMax < maxBefore {
			t.Fatalf("CODE-P0-2 FAILURE: leg rotation #%d rolled back txSessionMaxOffset from %d to %d!", i+2, maxBefore, curMax)
		}
		maxBefore = curMax
	}

	// Step 3: Even an explicit stale consumed=0 update MUST NOT roll back txSessionMaxOffset!
	sess.onPeerSessionWindowUpdate(0, sessionWin, streamWin)
	sess.txSessWinMu.Lock()
	afterStale := sess.txSessionMaxOffset
	sess.txSessWinMu.Unlock()
	if afterStale < maxBefore {
		t.Fatalf("CODE-P0-2 FAILURE: stale consumed=0 update rolled back txSessionMaxOffset %d -> %d", maxBefore, afterStale)
	}

	// Step 4: Verify live transfer of another 256 KiB after 5th-leg 1-RTT rotation completes without deadlock!
	post := make([]byte, 256*1024)
	_, _ = rand.Read(post)
	wErr2 := make(chan error, 1)
	go func() {
		_, werr := st.Write(post)
		wErr2 <- werr
	}()
	got2 := make([]byte, len(post))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, got2); err != nil {
		t.Fatalf("CODE-P0-2 DEADLOCK after 5th-leg rotation: %v", err)
	}
	if err := <-wErr2; err != nil {
		t.Fatalf("post-rotation write failed: %v", err)
	}
	if !bytes.Equal(post, got2) {
		t.Fatal("post-rotation payload corrupted")
	}
	t.Logf("PASS CODE-P0-2: 5th-leg 1-RTT rotation preserved monotonic txSessionMaxOffset (%d -> %d, dials=%d)", sentBefore, afterStale, dials.Load())
}

// TestCODEP03DroppedWindowUpdateRecovery proves that dropping unreliable cmdWindowUpdate frames
// (both stream-level and session-level) NEVER causes a permanent deadlock.
func TestCODEP03DroppedWindowUpdateRecovery(t *testing.T) {
	const psk = "code-p0-3-dropped-winupdate-recovery-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	const streamWin = 64 * 1024
	const sessionWin = 128 * 1024

	reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: sessionWin,
		EnableMaybenot:       false,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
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

	// Drop the first 6 stream cmdWindowUpdate AND first 6 session cmdWindowUpdate frames arriving at client!
	var droppedStream atomic.Int32
	var droppedSess atomic.Int32
	sess.testDropWindowUpdate = func(f muxFrame) bool {
		if f.streamID == 0 && len(f.payload) >= 16 && binary.BigEndian.Uint32(f.payload[8:12]) > 0 {
			if droppedSess.Add(1) <= 6 {
				return true
			}
		}
		if f.streamID > 0 && len(f.payload) >= 12 && binary.BigEndian.Uint32(f.payload[8:12]) > 0 {
			if droppedStream.Add(1) <= 6 {
				return true
			}
		}
		return false
	}

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Transfer 512 KiB (8x stream window, 4x session window) despite dropped window updates!
	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	_ = st.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("CODE-P0-3 DEADLOCK: Write failed under dropped cmdWindowUpdate (droppedStream=%d droppedSess=%d): %v",
			droppedStream.Load(), droppedSess.Load(), err)
	}
	if droppedStream.Load() == 0 || droppedSess.Load() == 0 {
		t.Fatalf("test setup error: expected both stream (%d) and session (%d) window updates to be dropped",
			droppedStream.Load(), droppedSess.Load())
	}
	t.Logf("PASS CODE-P0-3: recovered cleanly from dropped cmdWindowUpdate (droppedStream=%d droppedSess=%d) with 0 deadlock",
		min(droppedStream.Load(), 6), min(droppedSess.Load(), 6))
}

// TestCODEP102WriteDeadlineNoTxNextSeqGap proves that WriteDeadline expiring mid-Write
// (both at flow-control credit wait AND at maxUnackedFrames saturation) NEVER leaves a
// permanent txNextSeq gap on the stream.
func TestCODEP102WriteDeadlineNoTxNextSeqGap(t *testing.T) {
	const psk = "code-p1-02-write-deadline-no-gap-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	const streamWin = 64 * 1024
	srvStreamCh := make(chan *Stream, 1)
	reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:           1,
		StreamReceiveWindow:  streamWin,
		SessionReceiveWindow: 256 * 1024,
		EnableMaybenot:       false,
	}, func(st io.ReadWriteCloser) {
		srvStreamCh <- st.(*Stream)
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
		SessionReceiveWindow: 256 * 1024,
		EnableMaybenot:       false,
		EnableSYNCoalesce:    true,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	cliSt, err := sess.OpenStreamWithTarget("deadline-nogap.test:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer cliSt.Close()

	// 1. Trigger expired WriteDeadline right before cmdSYNData enqueue -> must NOT corrupt synPending or txNextSeq!
	_ = cliSt.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if n, werr := cliSt.Write([]byte("SHOULD-FAIL-DEADLINE")); !errors.Is(werr, os.ErrDeadlineExceeded) || n != 0 {
		t.Fatalf("expected (0, ErrDeadlineExceeded) on expired SYNData write, got (%d, %v)", n, werr)
	}
	cliSt.txMu.Lock()
	seqAfterFailedSYN := cliSt.txNextSeq
	cliSt.txMu.Unlock()
	if seqAfterFailedSYN != 1 {
		t.Fatalf("CODE-P1-02 FAILURE: expired WriteDeadline incremented txNextSeq to %d before SYNData!", seqAfterFailedSYN)
	}

	// 2. Clear deadline, fill stream window, hit WriteDeadline mid-Write!
	_ = cliSt.SetWriteDeadline(time.Time{})
	part1 := bytes.Repeat([]byte("P1"), 16*1024) // 32 KiB
	if _, err := cliSt.Write(part1); err != nil {
		t.Fatalf("part1 write: %v", err)
	}

	var srvSt *Stream
	select {
	case srvSt = <-srvStreamCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server stream")
	}
	defer srvSt.Close()

	// Now push a 128 KiB write (exceeds 64 KiB streamWin) with a short 50ms WriteDeadline so it times out mid-stream!
	big := bytes.Repeat([]byte("M"), 128*1024)
	_ = cliSt.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	nPartial, werr := cliSt.Write(big)
	if !errors.Is(werr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded on partial write, got n=%d err=%v", nPartial, werr)
	}

	// 3. Also test deadline expiring directly inside enqueueReliableForStream when unacked is saturated!
	cliSt.txMu.Lock()
	seqBeforeFull := cliSt.txNextSeq
	cliSt.txMu.Unlock()
	_ = cliSt.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	chunk, pb := allocPooledPayload(64)
	if err := sess.enqueueReliableForStream(cliSt, cmdDATA, chunk, pb); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded from enqueueReliableForStream, got %v", err)
	}
	cliSt.txMu.Lock()
	seqAfterFull := cliSt.txNextSeq
	cliSt.txMu.Unlock()
	if seqAfterFull != seqBeforeFull {
		t.Fatalf("CODE-P1-02 FAILURE: failed enqueueReliableForStream left txNextSeq gap (%d -> %d)!", seqBeforeFull, seqAfterFull)
	}

	// 4. Clear deadline, write final sentinel, close write, and prove server receives EVERY byte in exact order!
	_ = cliSt.SetWriteDeadline(time.Time{})
	part3 := []byte("POST-DEADLINE-TAIL-NO-GAP-SENTINEL")
	writeTailDone := make(chan error, 1)
	go func() {
		_, err := cliSt.Write(part3)
		if err == nil {
			_ = cliSt.CloseWrite()
		}
		writeTailDone <- err
	}()

	expected := make([]byte, 0, len(part1)+nPartial+len(part3))
	expected = append(expected, part1...)
	expected = append(expected, big[:nPartial]...)
	expected = append(expected, part3...)

	_ = srvSt.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotAll, rerr := io.ReadAll(srvSt)
	if rerr != nil {
		t.Fatalf("CODE-P1-02 FAILURE: server ReadAll stalled/failed (txNextSeq gap!): %v (got %d/%d bytes)", rerr, len(gotAll), len(expected))
	}
	if err := <-writeTailDone; err != nil {
		t.Fatalf("post-deadline tail write failed: %v", err)
	}
	if !bytes.Equal(expected, gotAll) {
		t.Fatalf("byte mismatch after WriteDeadline recovery: got %d bytes, want %d bytes", len(gotAll), len(expected))
	}
}

// TestCODEP103BBRv3InflightHiNoOverflow proves BBRv3 inflightHi never overflows int64
// across thousands of ProbeBWUp *= 1.15 cycles and remains responsive to subsequent >=2% loss.
func TestCODEP103BBRv3InflightHiNoOverflow(t *testing.T) {
	nowNs := time.Now().UnixNano()
	bbr := newLegBBRv3(5_000, nowNs)

	// Trigger >=2% loss to initialize inflightHi = bbrv3MinCwnd (64 KiB) and leave STARTUP.
	bbr.OnAck(64*1024, 5_000, 64*1024, false, nowNs+10_000_000)
	bbr.OnLoss(8*1024, 64*1024, nowNs+11_000_000)
	if hi := bbr.InflightHi(); hi <= 0 {
		t.Fatalf("expected inflightHi > 0 after loss, got %d", hi)
	}

	// Simulate 3,200 clean rounds (~320+ ProbeBWUp cycles, well past the 234-cycle int64 wrap!).
	tNs := nowNs + 20_000_000
	for r := 0; r < 3200; r++ {
		tNs += 10_000_000 // +10ms per round
		bbr.OnAck(512*1024, 5_000, 128*1024, false, tNs)
		hi := bbr.InflightHi()
		if hi <= 0 || hi > bbrv3MaxCwnd {
			t.Fatalf("CODE-P1-03 OVERFLOW at round %d: inflightHi=%d (want 1..%d)", r, hi, bbrv3MaxCwnd)
		}
		if cwnd := bbr.Cwnd(); cwnd < bbrv3MinCwnd || cwnd > bbrv3MaxCwnd {
			t.Fatalf("invalid cwnd=%d at round %d", cwnd, r)
		}
		if pace := bbr.PacingBps(); pace <= 0 {
			t.Fatalf("invalid pacingBps=%d at round %d", pace, r)
		}
	}

	// Verify loss limiting STILL works after 3,200 rounds!
	bbr.OnLoss(64*1024, 256*1024, tNs+1_000_000)
	if hi := bbr.InflightHi(); hi != 256*1024 {
		t.Fatalf("CODE-P1-03 FAILURE: BBRv3 lost ability to cap inflightHi after expansion (got %d, want %d)", hi, 256*1024)
	}
}

// TestMEMP104PostCloseDeadlinesZeroTimerLeak verifies post-Close SetDeadline/SetReadDeadline/SetWriteDeadline
// allocate ZERO timers and active deadline updates reuse the same *time.Timer via Reset().
func TestMEMP104PostCloseDeadlinesZeroTimerLeak(t *testing.T) {
	const psk = "mem-p1-4-post-close-deadlines-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// 1. Open stream: verify Reset() reuses the SAME *time.Timer pointer across 1,000 updates!
	openSt, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_ = openSt.SetReadDeadline(time.Now().Add(time.Minute))
	_ = openSt.SetWriteDeadline(time.Now().Add(time.Minute))
	openSt.rxMu.Lock()
	firstReadTimer := openSt.readDeadlineTimer
	openSt.rxMu.Unlock()
	openSt.txWinMu.Lock()
	firstWriteTimer := openSt.writeDeadlineTimer
	openSt.txWinMu.Unlock()
	if firstReadTimer == nil || firstWriteTimer == nil {
		t.Fatal("expected initial non-nil deadline timers on open stream")
	}
	for i := 0; i < 1000; i++ {
		_ = openSt.SetReadDeadline(time.Now().Add(time.Duration(i+10) * time.Second))
		_ = openSt.SetWriteDeadline(time.Now().Add(time.Duration(i+10) * time.Second))
	}
	openSt.rxMu.Lock()
	reusedRead := openSt.readDeadlineTimer == firstReadTimer
	openSt.rxMu.Unlock()
	openSt.txWinMu.Lock()
	reusedWrite := openSt.writeDeadlineTimer == firstWriteTimer
	openSt.txWinMu.Unlock()
	if !reusedRead || !reusedWrite {
		t.Fatalf("expected active deadline timers to be reused via Reset() (read=%v write=%v)", reusedRead, reusedWrite)
	}
	_ = openSt.Close()

	// 2. Post-Close: 500 closed streams calling SetDeadline(+1h) must allocate ZERO timers!
	for i := 0; i < 500; i++ {
		st, oerr := sess.OpenStream()
		if oerr != nil {
			t.Fatalf("OpenStream %d: %v", i, oerr)
		}
		_ = st.Close()
		_ = st.SetDeadline(time.Now().Add(time.Hour))
		_ = st.SetReadDeadline(time.Now().Add(time.Hour))
		_ = st.SetWriteDeadline(time.Now().Add(time.Hour))

		st.rxMu.Lock()
		rt := st.readDeadlineTimer
		st.rxMu.Unlock()
		st.txWinMu.Lock()
		wt := st.writeDeadlineTimer
		st.txWinMu.Unlock()
		if rt != nil || wt != nil {
			t.Fatalf("MEM-P1-4 FAILURE: stream %d allocated timer after Close() (readTimer=%v writeTimer=%v)", i, rt != nil, wt != nil)
		}
	}
}

var wireSpyEventSeq atomic.Uint64

type wireWriteEvent struct {
	id   uint64
	ts   time.Time
	dir  string
	size int
}

type wireSpyConn struct {
	io.ReadWriteCloser
	dir string
	mu  *sync.Mutex
	evs *[]wireWriteEvent
}

func (w *wireSpyConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return w.ReadWriteCloser.Write(p)
	}
	// Record before Write so synchronous net.Pipe() readers observe a strict happens-before
	// edge with the recorded event; reconcile/remove by unique id if Write returns short/error.
	id := wireSpyEventSeq.Add(1)
	w.mu.Lock()
	*w.evs = append(*w.evs, wireWriteEvent{id: id, ts: time.Now(), dir: w.dir, size: len(p)})
	w.mu.Unlock()

	n, err := w.ReadWriteCloser.Write(p)
	if n != len(p) {
		w.mu.Lock()
		evs := *w.evs
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].id == id {
				if n > 0 {
					evs[i].size = n
				} else {
					*w.evs = append(evs[:i], evs[i+1:]...)
				}
				break
			}
		}
		w.mu.Unlock()
	}
	return n, err
}

// TestDPIP01IdleSilenceZeroClockworkPings proves that an idle session (including one with an open
// keep-alive stream!) emits ZERO clockwork 2.000s PING/PONG probes and schedules any optional
// keepalive strictly >= 45-75s out (matching real idle browser HTTPS/H2 silence!).
func TestDPIP01IdleSilenceZeroClockworkPings(t *testing.T) {
	const psk = "dpi-p0-1-idle-silence-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistryWithConfig(psk, opts, DefaultMultiPathConfig(), func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var spyMu sync.Mutex
	var events []wireWriteEvent

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		cSpy := &wireSpyConn{ReadWriteCloser: c, dir: "c2s", mu: &spyMu, evs: &events}
		sSpy := &wireSpyConn{ReadWriteCloser: s, dir: "s2c", mu: &spyMu, evs: &events}
		go func() { _ = reg.HandleCarrierLeg(sSpy, "direct") }()
		return cSpy, "direct", nil
	}

	cfg := DefaultMultiPathConfig() // PongTimeout=8s, EnableMaybenot=true (exact production config!)
	sess, err := NewClientSessionWithConfig(psk, opts, cfg, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Perform 1 small request/response and leave the stream OPEN (mirrors idle_30s HTTP/1.1 Keep-Alive!).
	st, err := sess.OpenStreamWithTarget("idle.example.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer st.Close()
	msg := []byte("GET /ping HTTP/1.1\r\nHost: idle.example.com\r\n\r\n")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("ReadFull: err=%v", err)
	}

	// Allow initial ACK + any stream-open cover cell (~400ms) to settle completely.
	time.Sleep(400 * time.Millisecond)

	spyMu.Lock()
	idleMark := len(events)
	spyMu.Unlock()

	// Stay COMPLETELY IDLE for 5.0 seconds (old rttProbeLoop emitted 2-3 clockwork 2.000s PING+PONG pairs = 4-6 records!).
	time.Sleep(5000 * time.Millisecond)

	spyMu.Lock()
	idleEvents := append([]wireWriteEvent(nil), events[idleMark:]...)
	spyMu.Unlock()

	if len(idleEvents) != 0 {
		t.Fatalf("DPI-P0-1 FAILURE: idle session emitted %d wire records during 5s idle window (expected 0 clockwork pings!): %+v",
			len(idleEvents), idleEvents)
	}

	// Verify nextIdleKeepaliveNs is strictly >= 35s ahead (proving zero probes across a full 30s idle trace!).
	sess.legMu.Lock()
	if len(sess.legs) != 1 {
		sess.legMu.Unlock()
		t.Fatalf("expected 1 active leg, got %d", len(sess.legs))
	}
	nextKA := time.Unix(0, sess.legs[0].nextIdleKeepaliveNs.Load())
	remKA := time.Until(nextKA)
	sess.legMu.Unlock()
	if remKA < 35*time.Second {
		t.Fatalf("DPI-P0-1 FAILURE: nextIdleKeepaliveNs is only %v away (must stay silent across 30s idle!)", remKA)
	}
	t.Logf("PASS DPI-P0-1: 0 wire records during idle window (0 clockwork 2s pings!), next optional keepalive in %v", remKA.Round(time.Second))
}

// TestDPIP03HLX8FoldedAttachZeroSecondRTT proves that opAttachV2/opAttachOKV2 are folded inside
// HLX8 ClientHello/ServerHello (ZERO 2nd-RTT attach exchange) and that fallback wire opAttachV2
// uses stochastic non-constant padding.
func TestDPIP03HLX8FoldedAttachZeroSecondRTT(t *testing.T) {
	const psk = "dpi-p0-3-folded-attach-zero-2nd-rtt-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var spyMu sync.Mutex
	var events []wireWriteEvent

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		cSpy := &wireSpyConn{ReadWriteCloser: c, dir: "c2s", mu: &spyMu, evs: &events}
		sSpy := &wireSpyConn{ReadWriteCloser: s, dir: "s2c", mu: &spyMu, evs: &events}
		go func() { _ = reg.HandleCarrierLeg(sSpy, "direct") }()
		return cSpy, "direct", nil
	}

	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Count directional turnarounds BEFORE any stream is opened:
	// Folded HLX8 MUST have EXACTLY 1 turnaround (C2S HLX8 ClientHello -> S2C HLX8 ServerHello),
	// NOT 3 turnarounds (which happened when standalone 2nd-RTT opAttach -> opAttachOK was sent!).
	spyMu.Lock()
	hsEvs := append([]wireWriteEvent(nil), events...)
	spyMu.Unlock()

	turnarounds := 0
	for i := 1; i < len(hsEvs); i++ {
		if hsEvs[i].dir != hsEvs[i-1].dir {
			turnarounds++
		}
	}
	if turnarounds != 1 {
		t.Fatalf("DPI-P0-3 FAILURE: expected exactly 1 directional turnaround (folded HLX8 attach, 0 2nd RTT), got %d turnarounds (%+v)",
			turnarounds, hsEvs)
	}

	// Verify session works immediately after folded attach!
	st, err := sess.OpenStreamWithTarget("folded.example.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer st.Close()
	msg := []byte("FOLDED-HLX8-1RTT-ATTACH-OK")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("ReadFull failed: err=%v", err)
	}

	// Also verify fallback sampleAttachPadLen produces diverse non-constant sizes across 30 samples.
	uniqCli := make(map[int]struct{})
	uniqSrv := make(map[int]struct{})
	for i := 0; i < 30; i++ {
		uniqCli[sampleAttachPadLen(true, false)] = struct{}{}
		uniqSrv[sampleAttachPadLen(false, false)] = struct{}{}
	}
	if len(uniqCli) < 10 || len(uniqSrv) < 10 {
		t.Fatalf("DPI-P0-3 FAILURE: fallback attach pad not stochastic (uniqCli=%d uniqSrv=%d)", len(uniqCli), len(uniqSrv))
	}
	t.Logf("PASS DPI-P0-3: opAttachV2/opAttachOKV2 folded into HLX8 (turnarounds=%d, 0 2nd RTT!), fallback pad diversity cli=%d srv=%d",
		turnarounds, len(uniqCli), len(uniqSrv))
}

// TestDPIP07TLSInTLSSmoothingAndFragmentation proves that inner TLS 1.3 ClientHello (~1759B) and
// ServerFlight (~4200B) bursts on new stream startup are fragmented across multiple outer records
// with Maybenot-v2 cover injection (disrupting USENIX'24 1:1 outer TLS record sizing!).
func TestDPIP07TLSInTLSSmoothingAndFragmentation(t *testing.T) {
	for _, profile := range []string{StealthProfileBalanced, StealthProfileDAITAMax} {
		t.Run(profile, func(t *testing.T) {
			const psk = "dpi-p0-7-tls-in-tls-smoothing-psk"
			opts := helix_crypto.Options{DisableSPQR: true, StealthProfile: profile}

			// Synthetic inner TLS 1.3 ClientHello (1759B) and ServerFlight (4200B)
			innerCH := make([]byte, 1759)
			innerCH[0], innerCH[1], innerCH[2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(innerCH[3:5], uint16(len(innerCH)-5))
			_, _ = rand.Read(innerCH[5:])

			innerSF := make([]byte, 4200)
			innerSF[0], innerSF[1], innerSF[2] = 0x16, 0x03, 0x03
			binary.BigEndian.PutUint16(innerSF[3:5], uint16(len(innerSF)-5))
			_, _ = rand.Read(innerSF[5:])

			reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
				TargetLegs:        1,
				EnableMaybenot:    true,
				EnableSYNCoalesce: true,
				StealthProfile:    profile,
			}, func(st io.ReadWriteCloser) {
				defer st.Close()
				gotCH := make([]byte, len(innerCH))
				if _, err := io.ReadFull(st, gotCH); err != nil {
					return
				}
				if !bytes.Equal(gotCH, innerCH) {
					return
				}
				_, _ = st.Write(innerSF)
			})
			defer reg.Close()

			var spyMu sync.Mutex
			var events []wireWriteEvent
			dialLeg := func() (io.ReadWriteCloser, string, error) {
				c, s := net.Pipe()
				cSpy := &wireSpyConn{ReadWriteCloser: c, dir: "c2s", mu: &spyMu, evs: &events}
				sSpy := &wireSpyConn{ReadWriteCloser: s, dir: "s2c", mu: &spyMu, evs: &events}
				go func() { _ = reg.HandleCarrierLeg(sSpy, "direct") }()
				return cSpy, "direct", nil
			}

			sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
				TargetLegs:        1,
				EnableMaybenot:    true,
				EnableSYNCoalesce: true,
				StealthProfile:    profile,
			}, dialLeg)
			if err != nil {
				t.Fatalf("NewClientSessionWithConfig: %v", err)
			}
			defer sess.Close()

			spyMu.Lock()
			mark := len(events)
			spyMu.Unlock()

			st, err := sess.OpenStreamWithTarget("tls-target.example.com:443")
			if err != nil {
				t.Fatalf("OpenStreamWithTarget: %v", err)
			}
			defer st.Close()

			if _, err := st.Write(innerCH); err != nil {
				t.Fatalf("Write innerCH: %v", err)
			}
			gotSF := make([]byte, len(innerSF))
			_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
			if _, err := io.ReadFull(st, gotSF); err != nil {
				t.Fatalf("ReadFull innerSF: %v", err)
			}
			if !bytes.Equal(gotSF, innerSF) {
				t.Fatal("inner TLS ServerFlight corrupted during startup smoothing")
			}

			spyMu.Lock()
			tlsEvs := append([]wireWriteEvent(nil), events[mark:]...)
			spyMu.Unlock()

			c2sRecs, s2cRecs := 0, 0
			maxC2S, maxS2C := 0, 0
			for _, ev := range tlsEvs {
				if ev.dir == "c2s" {
					c2sRecs++
					if ev.size > maxC2S {
						maxC2S = ev.size
					}
				} else {
					s2cRecs++
					if ev.size > maxS2C {
						maxS2C = ev.size
					}
				}
			}
			if c2sRecs < 2 {
				t.Fatalf("DPI-P0-7 (%s): expected inner 1759B ClientHello to fragment across >=2 C2S records, got %d (max=%dB)", profile, c2sRecs, maxC2S)
			}
			if s2cRecs < 2 {
				t.Fatalf("DPI-P0-7 (%s): expected inner 4200B ServerFlight to fragment across >=2 S2C records, got %d (max=%dB)", profile, s2cRecs, maxS2C)
			}
			t.Logf("PASS DPI-P0-7 (%s): inner CH(1759B) -> %d C2S recs (max %dB), inner SF(4200B) -> %d S2C recs (max %dB), cover=%d",
				profile, c2sRecs, maxC2S, s2cRecs, maxS2C, sess.CoverCellsSent.Load())
		})
	}
}

// TestMEMP23SetIdleTimeoutsWakesGcLoop proves ServerRegistry.SetIdleTimeouts() immediately
// resets gcLoop()'s ticker instead of waiting 20 seconds.
func TestMEMP23SetIdleTimeoutsWakesGcLoop(t *testing.T) {
	const psk = "mem-p2-3-gc-reset-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) { _ = st.Close() })
	defer reg.Close()

	// Let gcLoop start with default 20s ticker first.
	time.Sleep(30 * time.Millisecond)
	reg.SetIdleTimeouts(1*time.Second, 1*time.Second)

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()
	sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	if reg.SessionCount() != 1 {
		t.Fatalf("expected SessionCount=1, got %d", reg.SessionCount())
	}
	_ = sess.Close()

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) && reg.SessionCount() > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := reg.SessionCount(); n != 0 {
		t.Fatalf("MEM-P2-3 FAILURE: SetIdleTimeouts(1s,1s) did not wake gcLoop (remaining SessionCount=%d)", n)
	}
}

// TestXMUXCurtainBackoffAndReset verifies v8.2.5 IP-curtain / mobile whitelist exponential backoff:
// first 2 early curtains within 45s keep 0 delay for instant SNI/tlsrec evasion, 3rd+ apply
// jittered exponential backoff (5s -> 10s -> 20s -> 30s cap), and real healthy traffic or handover
// clears the backoff immediately.
func TestXMUXCurtainBackoffAndReset(t *testing.T) {
	p := newXMUXPacer(DefaultXMUXConfig())
	t0 := time.Date(2026, 12, 21, 4, 35, 31, 0, time.UTC)

	if streak, d := p.OnCurtainStall(t0); streak != 1 || d != 0 {
		t.Fatalf("1st curtain: expected streak=1 d=0, got streak=%d d=%v", streak, d)
	}
	if streak, d := p.OnCurtainStall(t0.Add(3 * time.Second)); streak != 2 || d != 0 {
		t.Fatalf("2nd curtain: expected streak=2 d=0, got streak=%d d=%v", streak, d)
	}
	if w := p.CurtainWait(t0.Add(4 * time.Second)); w != 0 {
		t.Fatalf("expected 0 CurtainWait after 2 curtains, got %v", w)
	}

	// 3rd curtain within 45s engages ~5s backoff (4s..6s).
	streak, d3 := p.OnCurtainStall(t0.Add(6 * time.Second))
	if streak != 3 || d3 < 4*time.Second || d3 > 6*time.Second {
		t.Fatalf("3rd curtain: expected streak=3 d in [4s,6s], got streak=%d d=%v", streak, d3)
	}
	if w := p.CurtainWait(t0.Add(7 * time.Second)); w <= 0 {
		t.Fatalf("expected positive CurtainWait after 3rd curtain, got %v", w)
	}

	// 4th -> ~10s, 5th -> ~20s, 6th -> capped <=30s.
	_, d4 := p.OnCurtainStall(t0.Add(12 * time.Second))
	if d4 < 8*time.Second || d4 > 12*time.Second {
		t.Fatalf("4th curtain: expected d in [8s,12s], got %v", d4)
	}
	_, d5 := p.OnCurtainStall(t0.Add(24 * time.Second))
	if d5 < 16*time.Second || d5 > 24*time.Second {
		t.Fatalf("5th curtain: expected d in [16s,24s], got %v", d5)
	}
	_, d6 := p.OnCurtainStall(t0.Add(40 * time.Second))
	if d6 < 24*time.Second || d6 > 30*time.Second {
		t.Fatalf("6th curtain: expected d in [24s,30s], got %v", d6)
	}

	// Genuine traffic progress or handover resets backoff to 0 immediately.
	p.OnTrafficHealthy()
	if w := p.CurtainWait(t0.Add(41 * time.Second)); w != 0 {
		t.Fatalf("expected CurtainWait=0 after OnTrafficHealthy, got %v", w)
	}
	if streak, d := p.OnCurtainStall(t0.Add(42 * time.Second)); streak != 1 || d != 0 {
		t.Fatalf("post-reset 1st curtain: expected streak=1 d=0, got streak=%d d=%v", streak, d)
	}
}

// TestStallBreakerWarmedLegThreshold verifies v8.2.6 StallBreaker threshold differentiation:
// unwarmed early-curtain legs still trip at ~StallTimeout (2s default), while warmed legs
// (wire-confirmed ackedBytes > StallMaxBytes or rxBytes > 2*StallMaxBytes) tolerate transient
// congestion past StallTimeout and only trip at 3*StallTimeout (6s default) with CurtainDetected=false.
func TestStallBreakerWarmedLegThreshold(t *testing.T) {
	runCase := func(name string, preWarm bool) (time.Duration, StallEvent) {
		t.Helper()
		const psk = "v826-stallbreaker-warmed-leg-psk-0123456789"
		opts := helix_crypto.Options{DisableSPQR: true, DisableCellQuantize: true}

		var dropAll atomic.Bool
		reg := NewServerRegistryWithConfig(psk, opts, SessionConfig{
			TargetLegs:     1,
			EnableMaybenot: false,
		}, func(st io.ReadWriteCloser) {
			defer st.Close()
			buf := make([]byte, 16*1024)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					_, _ = st.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		})
		defer reg.Close()

		var legCount atomic.Int32
		dialLeg := func() (io.ReadWriteCloser, string, error) {
			n := legCount.Add(1)
			c, s := net.Pipe()
			if n > 1 {
				// Replacement leg after stall: keep healthy
				go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
				return c, "direct", nil
			}
			// Leg 1: drop writes from server->client and client->server once dropAll is armed
			wrappedS := &blackholeRWC{ReadWriteCloser: s, drop: &dropAll}
			go func() { _ = reg.HandleCarrierLeg(wrappedS, "direct") }()
			return c, "direct", nil
		}

		stallCh := make(chan StallEvent, 2)
		const baseTimeout = 350 * time.Millisecond
		sess, err := NewClientSessionWithConfig(psk, opts, SessionConfig{
			TargetLegs:     1,
			StallTimeout:   baseTimeout,
			StallMinBytes:  8 * 1024,
			StallMaxBytes:  32 * 1024,
			EnableMaybenot: false,
			OnStall: func(ev StallEvent) {
				select {
				case stallCh <- ev:
				default:
				}
			},
		}, dialLeg)
		if err != nil {
			t.Fatalf("%s: NewClientSession: %v", name, err)
		}
		defer sess.Close()

		st, err := sess.OpenStream()
		if err != nil {
			t.Fatalf("%s: OpenStream: %v", name, err)
		}
		defer st.Close()

		if preWarm {
			warm := make([]byte, 80*1024)
			_, _ = rand.Read(warm)
			done := make(chan error, 1)
			go func() {
				_, werr := st.Write(warm)
				done <- werr
			}()
			got := make([]byte, len(warm))
			_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Fatalf("%s: preWarm read: %v", name, err)
			}
			if err := <-done; err != nil {
				t.Fatalf("%s: preWarm write: %v", name, err)
			}
		}

		// Arm silent blackhole and send 16 KiB (> StallMinBytes)
		dropAll.Store(true)
		t0 := time.Now()
		go func() {
			_, _ = st.Write(make([]byte, 16*1024))
		}()

		select {
		case ev := <-stallCh:
			return time.Since(t0), ev
		case <-time.After(4 * time.Second):
			t.Fatalf("%s: StallBreaker never fired within 4s", name)
			return 0, StallEvent{}
		}
	}

	unwarmedDur, unwarmedEv := runCase("unwarmed_curtain", false)
	if !unwarmedEv.CurtainDetected {
		t.Fatalf("unwarmed leg: expected CurtainDetected=true, got %+v", unwarmedEv)
	}
	if unwarmedDur > 900*time.Millisecond {
		t.Fatalf("unwarmed leg took too long to trip: %v (want ~350ms)", unwarmedDur)
	}

	warmedDur, warmedEv := runCase("warmed_congestion", true)
	if warmedEv.CurtainDetected {
		t.Fatalf("warmed leg: expected CurtainDetected=false, got %+v", warmedEv)
	}
	if warmedDur < 850*time.Millisecond {
		t.Fatalf("warmed leg tripped too early at %v (want >= ~1050ms = 3*350ms, ev=%+v)", warmedDur, warmedEv)
	}
	t.Logf("PASS v8.2.6 StallBreaker: unwarmed=%v (curtain=%v acked=%dB rx=%dB) vs warmed=%v (curtain=%v acked=%dB rx=%dB)",
		unwarmedDur.Round(time.Millisecond), unwarmedEv.CurtainDetected, unwarmedEv.AckedBytes, unwarmedEv.RxBytes,
		warmedDur.Round(time.Millisecond), warmedEv.CurtainDetected, warmedEv.AckedBytes, warmedEv.RxBytes)
}

type blackholeRWC struct {
	io.ReadWriteCloser
	drop *atomic.Bool
}

func (b *blackholeRWC) Read(p []byte) (int, error) {
	for {
		n, err := b.ReadWriteCloser.Read(p)
		if err != nil {
			return n, err
		}
		if b.drop.Load() {
			// Silently swallow frames without closing socket (simulates silent TSPU/WAN blackhole)
			continue
		}
		return n, nil
	}
}

func (b *blackholeRWC) Write(p []byte) (int, error) {
	if b.drop.Load() {
		return len(p), nil
	}
	return b.ReadWriteCloser.Write(p)
}
