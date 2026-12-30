package conflux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// =============================================================================
// Comprehensive Security Remediation Regression Tests:
// CF-01..CF-15, XV-CP-01..05, XV-NC-01, XV-NC-04, CO-04 (Stream.SessionID)
// =============================================================================

// TestCF01ProcessSACKMaxUint64NoInfiniteLoopAndClampAck verifies that peerAck = math.MaxUint64
// (and cumAck + eOff == math.MaxUint64) cannot trigger a uint64 wraparound infinite loop under s.txMu,
// cannot poison s.lastPeerAck, and never deadlocks Session.Close() or ServerRegistry.KickUser().
func TestCF01ProcessSACKMaxUint64NoInfiniteLoopAndClampAck(t *testing.T) {
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	s := newSession(sid, true, "cf01-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()

	// Seed 10 unacked frames (seq 1..10).
	for i := 0; i < 10; i++ {
		pay, pb := allocPooledPayload(64)
		if err := s.enqueueReliable(cmdDATA, 1, uint32(i+1), pay, pb, nil); err != nil {
			t.Fatalf("enqueueReliable %d: %v", i, err)
		}
	}

	makeSACK := func(sOff, eOff uint32) []byte {
		b := make([]byte, 10)
		b[0] = sackMagic
		b[1] = 1
		binary.BigEndian.PutUint32(b[2:6], sOff)
		binary.BigEndian.PutUint32(b[6:10], eOff)
		return b
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Classic CF-01 DoS triggers:
		s.processSACK(math.MaxUint64, makeSACK(1, 1))
		s.processSACK(math.MaxUint64-1, makeSACK(1, 1))
		s.processSACK(math.MaxUint64-100, makeSACK(1, math.MaxUint32))
		s.processSACK(0, makeSACK(1, math.MaxUint32))
		s.processSACK(2, makeSACK(1, math.MaxUint32))
		// Clamp ackSeq in processAck too:
		s.processAck(math.MaxUint64)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("CF-01 FAILURE: processSACK / processAck hung in uint64 wraparound infinite loop!")
	}

	if got := s.lastPeerAck.Load(); got > 10 {
		t.Fatalf("CF-01 FAILURE: lastPeerAck poisoned beyond nextSeq-1: got %d, want <= 10", got)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Session.Close: %v", err)
	}
}

// TestCF02SendDatagramDupSmallRaceNoUAF stress-tests 2-leg small datagram duplication under -race
// alongside concurrent Stream.Write allocations sharing tinyPayPool/pooledBufMetaPool, plus all
// 4 enqueue outcome paths for exact refcount balance.
func TestCF02SendDatagramDupSmallRaceNoUAF(t *testing.T) {
	const psk = "cf02-datagram-uaf-race-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	beforeBufs := PooledBufInUse()
	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 2
	cfg.MaxLegs = 2
	cfg.EnableMaybenot = false
	cfg.XMUX = XMUXConfig{Enabled: false}

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer reg.Close()

	var serverSess atomic.Pointer[Session]
	reg.SetSessionLifecycleHooks(func(sess *Session, _ [32]byte) {
		serverSess.Store(sess)
	}, nil)

	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		c1, c2 := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Wait for both legs to attach so dupSmall takes the 2-leg duplication branch.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.ActiveLegCount() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if sess.ActiveLegCount() < 2 {
		t.Fatalf("expected 2 active legs, got %d", sess.ActiveLegCount())
	}

	srvSess := serverSess.Load()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	srvFlow, err := srvSess.OpenDatagramFlow(77, true)
	if err != nil {
		t.Fatalf("server OpenDatagramFlow: %v", err)
	}
	defer srvFlow.Close()

	// Drain server datagrams concurrently and verify every received payload matches its prefix/checksum!
	const totalPkts = 600
	var rxCount atomic.Int32
	var corrupt atomic.Bool
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for {
			pkt, rerr := srvFlow.Recv(ctx)
			if rerr != nil {
				return
			}
			if len(pkt) != 128 {
				corrupt.Store(true)
				continue
			}
			marker := pkt[0]
			for _, b := range pkt {
				if b != marker {
					corrupt.Store(true)
					break
				}
			}
			if rxCount.Add(1) >= totalPkts {
				return
			}
		}
	}()

	// Concurrent tiny-pool pressure from Stream.Write (same tinyPayPool/pooledBufMetaPool!).
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		noise := bytes.Repeat([]byte{0xEE}, 200)
		for i := 0; i < 400; i++ {
			_, _ = st.Write(noise)
		}
	}()

	// Blast duplicated small datagrams from 4 concurrent goroutines.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < totalPkts/4; i++ {
				marker := byte(1 + ((gid*40 + i) % 200))
				pkt := bytes.Repeat([]byte{marker}, 128)
				_ = sess.SendDatagram(77, pkt, true)
			}
		}(g)
	}
	wg.Wait()
	_ = st.Close()

	select {
	case <-rxDone:
	case <-time.After(3 * time.Second):
	}
	if corrupt.Load() {
		t.Fatal("CF-02 FAILURE: cross-stream buffer corruption detected in duplicated small datagrams!")
	}
	if sess.DatagramsDuplicated.Load() == 0 {
		t.Fatal("expected DatagramsDuplicated > 0 in 2-leg dupSmall stress test")
	}

	_ = sess.Close()
	_ = reg.Close()

	// Unit-verify all 4 enqueue outcomes (leg1/leg2 ok/fail) leave zero refcount leaks.
	var sid [16]byte
	s2 := newSession(sid, false, psk, helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	for _, tc := range []struct {
		name     string
		l1Closed bool
		l2Closed bool
	}{
		{"ok_ok", false, false},
		{"ok_fail", false, true},
		{"fail_ok", true, false},
		{"fail_fail", true, true},
	} {
		l1 := newActiveLeg(1, nil, "direct", false, time.Now(), time.Time{}, 5000, false)
		l2 := newActiveLeg(2, nil, "direct", false, time.Now(), time.Time{}, 6000, false)
		if tc.l1Closed {
			l1.closeTx()
		}
		if tc.l2Closed {
			l2.closeTx()
		}
		s2.legMu.Lock()
		s2.legs = []*activeLeg{l1, l2}
		s2.legMu.Unlock()
		_ = s2.SendDatagram(9, []byte("small-dgram"), true)
		l1.closeTx()
		l2.closeTx()
	}
	_ = s2.Close()

	waitDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(waitDeadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("CF-02 FAILURE: PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
}

// TestCF04CF11RLNCParityBoundsDedupAndReliableGate verifies CF-04, CF-11, and XV-CP-03:
// - vecLen > 4115 and w > 16 are unconditionally rejected
// - duplicate repairID and zero/duplicate member seqs are rejected
// - rank-deficient components do NOT allocate payload RREF matrices
// - "ztb-direct" is classified reliable (hasLossyLeg == false) and cmdParity is dropped when reliable/disabled.
func TestCF04CF11RLNCParityBoundsDedupAndReliableGate(t *testing.T) {
	dec := newRLNCDecoder()

	buildRawParity := func(rid uint32, seqs []uint64, vecLen int) []byte {
		hdrLen := 8 + len(seqs)*8
		raw := make([]byte, hdrLen+vecLen)
		raw[0] = rlncSlidingMagic
		binary.BigEndian.PutUint32(raw[1:5], rid)
		raw[5] = byte(len(seqs))
		binary.BigEndian.PutUint16(raw[6:8], uint16(vecLen))
		for i, sq := range seqs {
			binary.BigEndian.PutUint64(raw[8+i*8:16+i*8], sq)
		}
		return raw
	}

	// 1. Oversized vecLen (4116 and 19800) rejected unconditionally!
	if got := dec.ObserveParity(buildRawParity(1, []uint64{10, 11}, rlncMaxVecLen+1)); got != nil {
		t.Fatalf("expected nil for vecLen=%d", rlncMaxVecLen+1)
	}
	if len(dec.eqs) != 0 {
		t.Fatalf("CF-04 FAILURE: oversized vecLen equation entered dec.eqs (%d)", len(dec.eqs))
	}
	if got := dec.ObserveParity(buildRawParity(2, []uint64{10, 11}, 19800)); got != nil {
		t.Fatalf("expected nil for vecLen=19800")
	}
	if len(dec.eqs) != 0 {
		t.Fatalf("CF-04 FAILURE: 19800B vecLen equation entered dec.eqs")
	}

	// 2. Oversized w (> rlncWinSize = 16) rejected unconditionally!
	seq17 := make([]uint64, rlncWinSize+1)
	for i := range seq17 {
		seq17[i] = uint64(i + 1)
	}
	dec.ObserveParity(buildRawParity(3, seq17, 64))
	if len(dec.eqs) != 0 {
		t.Fatalf("CF-04 FAILURE: w=%d equation entered dec.eqs", len(seq17))
	}

	// 3. Duplicate member seq or seq == 0 inside packet rejected.
	dec.ObserveParity(buildRawParity(4, []uint64{0, 1}, 64))
	dec.ObserveParity(buildRawParity(5, []uint64{7, 7}, 64))
	if len(dec.eqs) != 0 {
		t.Fatalf("CF-04 FAILURE: zero/duplicate member seq entered dec.eqs")
	}

	// 4. Duplicate repairID deduplicated!
	dec.ObserveParity(buildRawParity(42, []uint64{100, 101}, 100))
	dec.ObserveParity(buildRawParity(42, []uint64{100, 101}, 100))
	if len(dec.eqs) != 1 {
		t.Fatalf("CF-04 FAILURE: duplicate rid was not deduplicated (len=%d)", len(dec.eqs))
	}

	// 5. Rank-deficient component (7 equations on 8 unknowns with max vecLen=4115) MUST skip B payload allocation!
	dec2 := newRLNCDecoder()
	unk8 := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
	// Seed 1 large eq (4115B) + 6 tiny eqs (rank 7 < 8)
	dec2.ObserveParity(buildRawParity(100, unk8, rlncMaxVecLen))
	for rid := uint32(101); rid <= 106; rid++ {
		dec2.ObserveParity(buildRawParity(rid, unk8, 19))
	}
	// Verify all 7 equations were marked clean (dirty==false) or skipped when rank < 8; adding
	// a new unsolvable component (2 eqs on 3 unknowns) MUST NOT re-allocate 4115B B rows for unk8!
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	for rid := uint32(200); rid < 220; rid++ {
		dec2.ObserveParity(buildRawParity(rid, []uint64{50, 51, 52}, 24))
	}
	runtime.ReadMemStats(&mAfter)
	allocDelta := mAfter.TotalAlloc - mBefore.TotalAlloc
	if allocDelta > 256*1024 {
		t.Fatalf("CF-04 FAILURE: unsolvable parity frames caused excessive allocation (%d bytes)", allocDelta)
	}

	// 6. CF-11 + CF-04 session gate: "ztb-direct" MUST set hasLossyLeg == false!
	var sid [16]byte
	s := newSession(sid, true, "cf11-psk", helix_crypto.Options{}, SessionConfig{
		EnableMaybenot:      false,
		EnableCrossPathRLNC: true,
	}, nil)
	defer s.Close()
	s.legMu.Lock()
	s.legs = []*activeLeg{newActiveLeg(1, nil, "ztb-direct", false, time.Now(), time.Time{}, 20_000, true)}
	s.refreshHasLossyLocked()
	s.legMu.Unlock()
	if s.hasLossyLeg.Load() {
		t.Fatal("CF-11 / XV-CP-03 FAILURE: ztb-direct leg flipped hasLossyLeg = true!")
	}
}

// TestCF05AcceptChOverflowNoRxDeadlockAndStreamCloseBounded verifies that:
// (a) acceptCh overflow under a full unacked ring does NOT block rxLegLoop / deliverFramePerStream,
// (b) Stream.Close() frees RX slabs & stream slot immediately and finishes within bounded timeout even when unacked is full!
func TestCF05AcceptChOverflowNoRxDeadlockAndStreamCloseBounded(t *testing.T) {
	var sid [16]byte
	s := newSession(sid, true, "cf05-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()

	// Fill unacked ring completely to maxUnackedFrames (4096).
	for i := 0; i < maxUnackedFrames; i++ {
		if err := s.enqueueReliable(cmdDATA, 99999, uint32(i+1), nil, nil, nil); err != nil {
			t.Fatalf("fill unacked %d: %v", i, err)
		}
	}

	// Fill acceptCh (256) with valid peer cmdSYN frames (odd IDs on server).
	for i := 0; i < cap(s.acceptCh); i++ {
		s.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: uint32(i*2 + 1), streamSeq: 1, seq: uint64(i + 1)})
	}

	// 257th cmdSYN overflows acceptCh while unacked == 4096 -> MUST NOT deadlock!
	overflowDone := make(chan struct{})
	go func() {
		defer close(overflowDone)
		s.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: uint32(cap(s.acceptCh)*2 + 1), streamSeq: 1, seq: 9999})
	}()
	select {
	case <-overflowDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("CF-05 FAILURE: deliverFramePerStream deadlocked on acceptCh overflow under full unacked ring!")
	}

	// Test Stream.Close() under full unacked ring: must release RX buffers & finish in ~150-400ms!
	st := <-s.acceptCh
	pay, pb := allocPooledPayload(1024)
	st.deliverOrdered(muxFrame{cmd: cmdDATA, streamID: st.id, streamSeq: 2, seq: 10000, payload: pay, pb: pb})
	if st.RxBufferedBytes() != 1024 {
		t.Fatalf("expected 1024 buffered bytes, got %d", st.RxBufferedBytes())
	}

	t0 := time.Now()
	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = st.Close()
	}()
	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("CF-05 FAILURE: Stream.Close() deadlocked under full unacked ring!")
	}
	if elapsed := time.Since(t0); elapsed > 800*time.Millisecond {
		t.Fatalf("CF-05: Stream.Close() took too long (%v)", elapsed)
	}
	if st.RxBufferedBytes() != 0 || s.RxSlabBytes() != 0 {
		t.Fatalf("CF-05: Stream.Close() left RX buffers/slabs unreleased (buf=%d slab=%d)", st.RxBufferedBytes(), s.RxSlabBytes())
	}
	s.stMu.Lock()
	_, stillPresent := s.streams[st.id]
	s.stMu.Unlock()
	if stillPresent {
		t.Fatal("CF-05: stream still present in s.streams after Close()")
	}
}

// TestCF07PeerForgedSYNOnLocalStreamIDRejected verifies that remote cmdSYN/cmdSYNData targeting
// an existing locally-initiated stream ID is rejected unconditionally without mutating ConnectTarget,
// pushing onto acceptCh, or killing the local stream.
func TestCF07PeerForgedSYNOnLocalStreamIDRejected(t *testing.T) {
	var sid [16]byte
	s := newSession(sid, false, "cf07-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()

	st, err := s.OpenStream() // client local stream ID = 1 (odd), ConnectTarget = ""
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if !st.accepted {
		t.Fatal("CF-07 FAILURE: locally-initiated stream must have accepted=true")
	}

	beforeBufs := PooledBufInUse()
	for i := 0; i < 300; i++ {
		pay, pb := allocPooledPayload(16)
		copy(pay, "evil.example:443")
		s.deliverFramePerStream(muxFrame{
			cmd:       cmdSYN,
			streamID:  st.id, // local stream ID!
			streamSeq: 1,
			seq:       uint64(i + 1),
			payload:   pay,
			pb:        pb,
		})
	}
	if st.ConnectTarget != "" {
		t.Fatalf("CF-07 FAILURE: remote cmdSYN mutated local stream ConnectTarget to %q", st.ConnectTarget)
	}
	if len(s.acceptCh) != 0 {
		t.Fatalf("CF-07 FAILURE: local stream pushed onto acceptCh (%d entries)", len(s.acceptCh))
	}
	s.stMu.Lock()
	_, alive := s.streams[st.id]
	s.stMu.Unlock()
	if !alive {
		t.Fatal("CF-07 FAILURE: forged cmdSYN killed active local stream!")
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("CF-07: PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
}

// TestCF08CtrlExtDirectionAndBoundedWorker verifies that server sessions reject inbound
// CmdManifest/CmdUDPMigrate and client sessions process bursts on a single bounded worker goroutine.
func TestCF08CtrlExtDirectionAndBoundedWorker(t *testing.T) {
	const psk = "cf08-ctrl-ext-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	cfg.XMUX = XMUXConfig{Enabled: false}

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, cfg, nil)
	defer reg.Close()

	var srvSess atomic.Pointer[Session]
	var srvGotCtrl atomic.Int32
	reg.SetSessionLifecycleHooks(func(sess *Session, _ [32]byte) {
		srvSess.Store(sess)
		sess.SetControlExtensionHandler(func(_ *Session, _ byte, _ []byte) {
			srvGotCtrl.Add(1)
		})
	}, nil)

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()
	cliSess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer cliSess.Close()

	// 1. Client -> Server CmdManifest / CmdUDPMigrate MUST be dropped on server!
	_ = cliSess.SendControlExtension(CmdManifest, []byte("forged-client-manifest"))
	_ = cliSess.SendControlExtension(CmdUDPMigrate, []byte("forged-client-migrate"))
	time.Sleep(80 * time.Millisecond)
	if srvGotCtrl.Load() != 0 {
		t.Fatalf("CF-08 FAILURE: server processed %d client-sent control extensions!", srvGotCtrl.Load())
	}

	// 2. Bounded single worker on client: block handler briefly while sending 100 CmdManifest frames -> no goroutine explosion!
	gate := make(chan struct{})
	var cliHandled atomic.Int32
	cliSess.SetControlExtensionHandler(func(_ *Session, _ byte, _ []byte) {
		<-gate
		cliHandled.Add(1)
	})
	baseG := runtime.NumGoroutine()
	ss := srvSess.Load()
	for i := 0; i < 100; i++ {
		cliSess.enqueueInboundCtrlExt(CmdManifest, []byte("manifest-burst"))
	}
	time.Sleep(20 * time.Millisecond)
	peakDelta := runtime.NumGoroutine() - baseG
	close(gate)
	if peakDelta > 5 {
		t.Fatalf("CF-08 FAILURE: unbounded goroutine spawn on CmdManifest burst (delta=%d)", peakDelta)
	}
	// Also verify oversized CmdUDPMigrate (>256B) is dropped in rxLegLoop.
	var oversizedGot atomic.Int32
	cliSess.SetControlExtensionHandler(func(_ *Session, cmd byte, pay []byte) {
		if cmd == CmdUDPMigrate && len(pay) > maxCtrlExtUDPMigratePayload {
			oversizedGot.Add(1)
		}
	})
	_ = ss.SendControlExtension(CmdUDPMigrate, bytes.Repeat([]byte("X"), 500))
	time.Sleep(80 * time.Millisecond)
	if oversizedGot.Load() != 0 {
		t.Fatal("CF-08 FAILURE: oversized CmdUDPMigrate payload was not rejected")
	}
}

// TestCF09TargetLengthValidationAndWriteMuxFrameBounds verifies CF-09:
// oversized ConnectTarget is rejected cleanly (no slice panic) and writeMuxFrameTo rejects > max payload.
func TestCF09TargetLengthValidationAndWriteMuxFrameBounds(t *testing.T) {
	var sid [16]byte
	s := newSession(sid, false, "cf09-psk", helix_crypto.Options{}, SessionConfig{
		EnableMaybenot:    false,
		EnableSYNCoalesce: true,
	}, nil)
	defer s.Close()

	if _, err := s.OpenStreamWithTarget(strings.Repeat("a", maxConnectTargetLen+1)); err == nil {
		t.Fatal("CF-09 FAILURE: OpenStreamWithTarget accepted target > 512 bytes")
	}
	if _, err := s.OpenStreamWithTarget(strings.Repeat("b", 20000)); err == nil {
		t.Fatal("CF-09 FAILURE: OpenStreamWithTarget accepted 20KB target")
	}

	// Defensive guard directly inside enqueueStreamSYNDataOpt and Stream.Write even if synTarget were mutated.
	st := newStream(s, 99, "", false)
	st.synPending = true
	st.synTarget = strings.Repeat("z", maxMuxPayload)
	if _, _, err := s.enqueueStreamSYNDataOpt(st, []byte("hello"), false, 0); err == nil {
		t.Fatal("CF-09 FAILURE: enqueueStreamSYNDataOpt accepted oversized synTarget without error")
	}
	if _, err := st.Write([]byte("hello")); err == nil {
		t.Fatal("CF-09 FAILURE: Stream.Write accepted oversized synTarget without error")
	}

	// writeMuxFrameTo must reject payload exceeding maxMuxPayload+4096 instead of truncating uint16.
	err := writeMuxFrameTo(func(b []byte) (int, error) { return len(b), nil }, muxFrame{
		cmd:     cmdDATA,
		payload: make([]byte, 70000),
	}, 0)
	if err == nil {
		t.Fatal("CF-09 FAILURE: writeMuxFrameTo silently truncated 70000-byte payload!")
	}
}

// TestCF12OutOfOrderNonDataSlabRelease verifies that draining out-of-order cmdSYN/cmdFIN/cmdRST/unknown
// frames with pooled payloads releases st.rxSlabBytes and s.rxSlabBytes completely.
func TestCF12OutOfOrderNonDataSlabRelease(t *testing.T) {
	beforeBufs := PooledBufInUse()
	var sid [16]byte
	s := newSession(sid, true, "cf12-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()

	st := newStream(s, 1, "", true)
	cmds := []byte{cmdSYN, 0xFE, cmdFIN, cmdRST}
	for idx, cmd := range cmds {
		pay, pb := allocPooledPayload(4000)
		st.deliverOrdered(muxFrame{
			cmd:       cmd,
			streamID:  1,
			streamSeq: uint32(idx + 2), // out of order (waiting on streamSeq=1)
			seq:       uint64(idx + 2),
			payload:   pay,
			pb:        pb,
		})
	}
	if s.RxSlabBytes() == 0 {
		t.Fatal("expected non-zero RxSlabBytes while OOO non-data frames are buffered")
	}
	// Deliver streamSeq=1 to drain all OOO frames through appendRxFrameLocked(nf, true).
	st.deliverOrdered(muxFrame{cmd: cmdSYN, streamID: 1, streamSeq: 1, seq: 1})

	st.rxMu.Lock()
	stSlab := st.rxSlabBytes
	st.rxMu.Unlock()
	if stSlab != 0 || s.RxSlabBytes() != 0 {
		t.Fatalf("CF-12 FAILURE: rxSlabBytes leaked after draining OOO non-data frames (stream=%d, sess=%d)", stSlab, s.RxSlabBytes())
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("CF-12: PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
}

// TestCF13StreamWindowUpdateWraparoundAndInitialClamp verifies CF-13 wraparound and initial shrink guards.
func TestCF13StreamWindowUpdateWraparoundAndInitialClamp(t *testing.T) {
	var sid [16]byte
	s := newSession(sid, false, "cf13-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()

	// 1. Wraparound guard: consumed near MaxUint64 + win must saturate at MaxUint64, NOT wrap to 0!
	st1 := newStream(s, 1, "", false)
	st1.onPeerWindowUpdate(math.MaxUint64-100, minReceiveWindow)
	st1.txWinMu.Lock()
	max1 := st1.txPeerMaxOffset
	st1.txWinMu.Unlock()
	if max1 != math.MaxUint64 {
		t.Fatalf("CF-13 FAILURE: txPeerMaxOffset wrapped to %d, want MaxUint64", max1)
	}

	// 2. Initial update clamp: must never shrink below already-sent txSentBytes!
	st2 := newStream(s, 3, "", false)
	st2.txWinMu.Lock()
	st2.txSentBytes = 500_000
	st2.txWinMu.Unlock()
	st2.onPeerWindowUpdate(0, minReceiveWindow) // 65536 < 500000
	st2.txWinMu.Lock()
	max2 := st2.txPeerMaxOffset
	st2.txWinMu.Unlock()
	if max2 < 500_000 {
		t.Fatalf("CF-13 FAILURE: initial window shrank below txSentBytes (%d < 500000)", max2)
	}
}

// failSwitchConn lets handshake writes succeed and fails writes once armed (testing CF-14).
type failSwitchConn struct {
	net.Conn
	failWrites atomic.Bool
}

func (f *failSwitchConn) Write(p []byte) (int, error) {
	if f.failWrites.Load() {
		return 0, io.ErrClosedPipe
	}
	return f.Conn.Write(p)
}

// TestCF14FallbackAttachCleanupOnWriteFailure verifies that a fallback wire attach whose opAttachOKV2
// hs.Write fails cleans up the newly created 0-leg session immediately instead of leaking it for 180s.
func TestCF14FallbackAttachCleanupOnWriteFailure(t *testing.T) {
	const psk = "cf14-fallback-cleanup-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()

	c1, c2 := net.Pipe()
	wrappedSrv := &failSwitchConn{Conn: c2}
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- reg.HandleCarrierLeg(wrappedSrv, "direct")
	}()

	// Client performs bare HLX9 handshake WITHOUT folded HandshakePayload -> forces fallback wire attach path!
	hs, err := helix_crypto.ClientHandshake(c1, psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	// Handshake succeeded; arm write failure on server before sending fallback opAttachV2 so opAttachOKV2 write fails!
	wrappedSrv.failWrites.Store(true)

	var sid [16]byte
	_, _ = rand.Read(sid[:])
	attachMsg := encodeAttachV2(sid, 0, 0, defaultStreamReceiveWindow, defaultSessionReceiveWindow, 0)
	if _, err := hs.Write(attachMsg); err != nil {
		t.Fatalf("write fallback opAttachV2: %v", err)
	}
	_ = hs.Close()

	select {
	case serr := <-srvErrCh:
		if serr == nil {
			t.Fatal("expected server error when opAttachOKV2 write failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HandleCarrierLeg")
	}

	if got := reg.SessionCount(); got != 0 {
		t.Fatalf("CF-14 FAILURE: leaked %d orphan 0-leg session(s) after fallback hs.Write failure!", got)
	}
}

// TestCF15HardeningContiguousFloorResolveCBAndStreamSessionID verifies CF-15 hardening items
// and CO-04 Stream.SessionID() / UserID() exposure.
func TestCF15HardeningContiguousFloorResolveCBAndStreamSessionID(t *testing.T) {
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	s := newSession(sid, true, "cf15-psk", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
	defer s.Close()
	uid := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	s.userID = uid
	s.hasUser = true

	// 1. CO-04: Stream.SessionID() returns sess.IDHex, SessionIDBytes() returns sess.ID, UserID() returns uid.
	st := newStream(s, 1, "example.com:443", true)
	if st.SessionID() != s.IDHex || st.SessionIDBytes() != s.ID {
		t.Fatalf("CO-04 FAILURE: Stream.SessionID()=%q want %q", st.SessionID(), s.IDHex)
	}
	if gotUID, ok := st.UserID(); !ok || gotUID != uid {
		t.Fatalf("Stream.UserID()=(%x,%v) want (%x,true)", gotUID, ok, uid)
	}

	// 2. CF-15: Out-of-order close of high peer ID (e.g. 50001) MUST NOT jump closedPeerFloor past unclosed ID 1!
	s.stMu.Lock()
	s.streams[1] = st // peer stream 1 still open
	s.stMu.Unlock()
	now := time.Now().Unix()
	s.stMu.Lock()
	// Insert a high peer ID first, then enough later tombstones to evict it.
	s.recordClosedStreamLocked(50001, now-closedStreamTTLSec-10)
	s.recordClosedStreamLocked(50003, now)
	floor := s.closedPeerFloor
	is1Closed := s.isStreamClosedLocked(1)
	s.stMu.Unlock()
	if floor >= 1 || is1Closed {
		t.Fatalf("CF-15 FAILURE: closedPeerFloor jumped to %d over active peer stream 1!", floor)
	}

	// 3. CF-15: resolveLegCB unwraps nested Unwrap() / NetConn() wrappers.
	baseCB := &mockCBConn{cb: []byte("channel-binding-32-bytes-0123456")}
	wrapped := &mockUnwrapRWC{inner: baseCB}
	gotCB := resolveLegCB(wrapped, helix_crypto.Options{})
	if !bytes.Equal(gotCB, baseCB.cb) {
		t.Fatalf("CF-15 FAILURE: resolveLegCB failed to unwrap nested wrapper (got=%x)", gotCB)
	}

	// 4. CF-15: processAck with >8 distinct legIDs still delivers ACK accounting to the 9th active leg.
	for i := 0; i < maxServerLegs+2; i++ {
		_ = s.enqueueReliable(cmdDATA, 1, uint32(i+1), nil, nil, nil)
	}
	activeLeg9 := newActiveLeg(99, nil, "direct", false, time.Now(), time.Time{}, 5000, true)
	activeLeg9.onFrameDispatched(0, time.Now().UnixNano())
	s.legMu.Lock()
	s.legs = []*activeLeg{activeLeg9}
	s.legMu.Unlock()
	s.txMu.Lock()
	for i := 0; i < maxServerLegs+1; i++ {
		s.unacked.at(i).legID = uint64(i + 1) // 9 dead leg IDs
	}
	s.unacked.at(maxServerLegs + 1).legID = activeLeg9.id // 10th entry belongs to activeLeg9
	s.txMu.Unlock()
	s.processAck(uint64(maxServerLegs + 2))
	if activeLeg9.inflightFrames.Load() != 0 {
		t.Fatalf("CF-15 FAILURE: activeLeg9 missed ACK update beyond 8-leg delta array (inflight=%d)", activeLeg9.inflightFrames.Load())
	}
}

type mockCBConn struct {
	io.ReadWriteCloser
	cb []byte
}

func (m *mockCBConn) HelixChannelBinding() ([]byte, error) { return m.cb, nil }

type mockUnwrapRWC struct {
	inner io.ReadWriteCloser
}

func (m *mockUnwrapRWC) Read(p []byte) (int, error)  { return m.inner.Read(p) }
func (m *mockUnwrapRWC) Write(p []byte) (int, error) { return m.inner.Write(p) }
func (m *mockUnwrapRWC) Close() error                { return m.inner.Close() }
func (m *mockUnwrapRWC) Unwrap() io.ReadWriteCloser  { return m.inner }

// noDeadlineAuthRWC strips SetReadDeadline (simulating xhttp/h2connect streams) and optionally provides AuthenticatedUser / IsBridgeRelay.
type noDeadlineAuthRWC struct {
	r       io.ReadCloser
	w       io.WriteCloser
	uid     [8]byte
	sec     string
	hasUser bool
	bridge  bool
}

func (n *noDeadlineAuthRWC) Read(p []byte) (int, error)  { return n.r.Read(p) }
func (n *noDeadlineAuthRWC) Write(p []byte) (int, error) { return n.w.Write(p) }
func (n *noDeadlineAuthRWC) Close() error {
	_ = n.r.Close()
	return n.w.Close()
}
func (n *noDeadlineAuthRWC) AuthenticatedUser() ([8]byte, string, bool) {
	return n.uid, n.sec, n.hasUser
}
func (n *noDeadlineAuthRWC) IsBridgeRelay() bool { return n.bridge }

func newNoDeadlinePipePair(uid [8]byte, sec string, hasUser, bridge bool) (*noDeadlineAuthRWC, *noDeadlineAuthRWC) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	cli := &noDeadlineAuthRWC{r: r1, w: w2}
	srv := &noDeadlineAuthRWC{r: r2, w: w1, uid: uid, sec: sec, hasUser: hasUser, bridge: bridge}
	return cli, srv
}

// TestXVNC01PreHandshakeDeadlineSemaphoreAndKickUser verifies XV-NC-01:
// - strict pre-handshake deadline closes stalled streams even when SetReadDeadline is unsupported
// - bounded global/per-user pre-handshake semaphore rejects excess stalled streams
// - KickUser(uid) immediately closes stalled pre-handshake streams for uid.
func TestXVNC01PreHandshakeDeadlineSemaphoreAndKickUser(t *testing.T) {
	reg := NewServerRegistry("xv-nc-01-psk", helix_crypto.Options{DisableSPQR: true}, nil)
	defer reg.Close()
	reg.SetPreHandshakeTimeouts(120*time.Millisecond, 260*time.Millisecond)
	reg.SetPreHandshakeLimits(4, 2)

	// 1. Pre-handshake timeout watchdog on a stream WITHOUT SetReadDeadline!
	cli1, srv1 := newNoDeadlinePipePair([8]byte{}, "", false, false)
	defer cli1.Close()
	t0 := time.Now()
	err := reg.HandleCarrierLeg(srv1, "xhttp")
	elapsed := time.Since(t0)
	if err == nil {
		t.Fatal("XV-NC-01 FAILURE: stalled pre-handshake stream succeeded")
	}
	if elapsed < 80*time.Millisecond || elapsed > 1*time.Second {
		t.Fatalf("XV-NC-01: unexpected pre-handshake timeout duration %v", elapsed)
	}

	// 2. Per-user pre-handshake semaphore (cap=2) + KickUser unblocking stalled pre-handshake streams!
	reg.SetPreHandshakeTimeouts(5*time.Second, 5*time.Second)
	uidA := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	secA := "xv-nc-01-user-a-secret"

	var doneWG sync.WaitGroup
	errCh := make(chan error, 3)
	for i := 0; i < 2; i++ {
		c, s := newNoDeadlinePipePair(uidA, secA, true, false)
		t.Cleanup(func() { _ = c.Close() })
		doneWG.Add(1)
		go func(srv io.ReadWriteCloser) {
			defer doneWG.Done()
			errCh <- reg.HandleCarrierLeg(srv, "h2connect")
		}(s)
	}
	// Wait briefly for both to enter ServerHandshakeOrResumeMulti.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		reg.mu.Lock()
		n := reg.preHsByUser[uidA]
		reg.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 3rd pre-handshake stream for uidA MUST be rejected immediately by per-user limit=2!
	c3, s3 := newNoDeadlinePipePair(uidA, secA, true, false)
	defer c3.Close()
	if err3 := reg.HandleCarrierLeg(s3, "h2connect"); err3 == nil {
		t.Fatal("XV-NC-01 FAILURE: 3rd pre-handshake stream bypassed per-user limit=2")
	}

	// KickUser(uidA) MUST immediately close both stalled pre-handshake streams!
	kicked := reg.KickUser(uidA)
	if kicked != 2 {
		t.Fatalf("XV-NC-01 FAILURE: KickUser(uidA) kicked %d, want 2 stalled pre-handshake streams", kicked)
	}
	kickedDone := make(chan struct{})
	go func() {
		doneWG.Wait()
		close(kickedDone)
	}()
	select {
	case <-kickedDone:
	case <-time.After(1 * time.Second):
		t.Fatal("XV-NC-01 FAILURE: stalled pre-handshake goroutines did not exit after KickUser!")
	}
}

// TestXVCP02AndCF03BridgeRelayIdentityAndUserValidator verifies:
// (a) CF-03: Outer bridge-relay AuthenticatedUser() is NOT treated as inner end-user identity, so HLXA end users succeed!
// (b) XV-CP-02: SetUserValidator rejects BOTH secondary 1-RTT attaches and 0-RTT resumes once user becomes inactive!
func TestXVCP02AndCF03BridgeRelayIdentityAndUserValidator(t *testing.T) {
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	ep1, ek1, _ := ring.Active()

	bridgeUID := [8]byte{0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7}
	bridgeSec := "hop2-bridge-only-secret-01234567"
	endUserUID := [8]byte{0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7}
	endUserSec := "end-user-e2e-secret-9876543210!!"

	var endUserActive atomic.Bool
	endUserActive.Store(true)

	reg := NewServerRegistryWithConfig("", helix_crypto.Options{
		ServerStaticSeed: seed,
		AnonPQRing:       ring,
		AnonUserLookup: func(uid [8]byte) (string, bool) {
			if uid == endUserUID {
				return endUserSec, true
			}
			return "", false
		},
		DisableSPQR: true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()
	reg.SetUserValidator(func(uid [8]byte) bool {
		return uid == endUserUID && endUserActive.Load()
	})

	// (a) CF-03: Connect over a bridge-relay conn carrying bridgeUID != endUserUID, with inner HLXA endUserUID!
	cli1, srv1 := newNoDeadlinePipePair(bridgeUID, bridgeSec, true, true)
	go func() { _ = reg.HandleCarrierLeg(srv1, "ztb-direct") }()

	cliSess, err := NewClientSessionWithConfig(endUserSec, helix_crypto.Options{
		ServerStaticPub: spub,
		AnonPQUserID:    endUserUID,
		AnonPQEpoch:     ep1,
		AnonPQEK:        ek1,
		DisableSPQR:     true,
	}, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, func() (io.ReadWriteCloser, string, error) {
		return cli1, "ztb-direct", nil
	})
	if err != nil {
		t.Fatalf("CF-03 FAILURE: HLXA over bridgeRelay conn failed: %v", err)
	}
	defer cliSess.Close()

	reg.mu.Lock()
	srvSess := reg.sessions[cliSess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	if gotUID, ok := srvSess.UserID(); !ok || gotUID != endUserUID {
		t.Fatalf("CF-03 FAILURE: server session owner=(%x,%v), want endUserUID=%x", gotUID, ok, endUserUID)
	}

	// (b) XV-CP-02: Mark endUser inactive (simulating expiry without KickUser) and verify:
	//     1) Secondary 1-RTT attach on existing session is REJECTED!
	//     2) 0-RTT HLR6 resume on existing session is REJECTED!
	endUserActive.Store(false)

	cli2, srv2 := newNoDeadlinePipePair(bridgeUID, bridgeSec, true, true)
	srv2Err := make(chan error, 1)
	go func() { srv2Err <- reg.HandleCarrierLeg(srv2, "ztb-direct") }()
	if aerr := cliSess.AddClientLeg(cli2, "ztb-direct", false); aerr == nil {
		t.Fatal("XV-CP-02 FAILURE: expired user attached secondary 1-RTT leg!")
	}
	<-srv2Err

	// Direct non-bridge 0-RTT resume attempt by the same expired user (outer authUID == endUserUID).
	cli3, srv3 := newNoDeadlinePipePair(endUserUID, endUserSec, true, false)
	srv3Err := make(chan error, 1)
	go func() { srv3Err <- reg.HandleCarrierLeg(srv3, "direct") }()
	if aerr := cliSess.AddClientLeg(cli3, "direct", true); aerr == nil {
		// 0-RTT writes optimistically on client; server MUST reject and close srv3!
		select {
		case serr := <-srv3Err:
			if serr == nil {
				t.Fatal("XV-CP-02 FAILURE: server accepted 0-RTT resume for inactive user!")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for server 0-RTT rejection")
		}
	} else {
		<-srv3Err
	}
}

// TestXVCP01DynamicAnonPQKeyRotationAndErrorRecovery verifies XV-CP-01:
// (a) Rotating AnonPQKeyRing twice (evicting Epoch 1 -> Epoch 3) succeeds cleanly on new 1-RTT legs
//     when UpdateAnonPQKey / AnonPQProvider supplies live (Epoch 3, ek3);
// (b) When a client holds an evicted stale Epoch 1, HLXA dial failure invokes OnAnonPQError,
//     clears the stale epoch, and the immediate retry succeeds cleanly!
func TestXVCP01DynamicAnonPQKeyRotationAndErrorRecovery(t *testing.T) {
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	ep1, ek1, _ := ring.Active()
	uid := [8]byte{0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8}
	userSec := "xv-cp-01-user-secret-0123456789!"

	reg := NewServerRegistryWithConfig(userSec, helix_crypto.Options{
		ServerStaticSeed: seed,
		AnonPQRing:       ring,
		AnonUserLookup: func(u [8]byte) (string, bool) {
			if u == uid {
				return userSec, true
			}
			return "", false
		},
		DisableSPQR: true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()

	// (a) Establish Leg 1 on Epoch 1, rotate server ring twice (Epoch 1 evicted, active=Epoch 3),
	//     update live key via UpdateAnonPQKey, and verify Leg 2 attaches cleanly on Epoch 3!
	c1, s1 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s1, "ztb-direct") }()
	sess, err := NewClientSessionWithConfig(userSec, helix_crypto.Options{
		ServerStaticPub: spub,
		AnonPQUserID:    uid,
		AnonPQEpoch:     ep1,
		AnonPQEK:        ek1,
		DisableSPQR:     true,
	}, SessionConfig{TargetLegs: 1, EnableMaybenot: false}, func() (io.ReadWriteCloser, string, error) {
		return c1, "ztb-direct", nil
	})
	if err != nil {
		t.Fatalf("initial HLXA Epoch 1 attach: %v", err)
	}
	defer sess.Close()

	_, _, _ = ring.Rotate()        // Epoch 2
	ep3, ek3, err := ring.Rotate() // Epoch 3 (Epoch 1 is now EVICTED!)
	if err != nil {
		t.Fatalf("ring.Rotate: %v", err)
	}
	sess.UpdateAnonPQKey(ep3, ek3)

	c2, s2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s2, "ztb-direct") }()
	if err := sess.AddClientLeg(c2, "ztb-direct", false); err != nil {
		t.Fatalf("XV-CP-01 FAILURE: Leg 2 failed after UpdateAnonPQKey(epoch=%d): %v", ep3, err)
	}

	// (b) Stale evicted Epoch 1 client: 1st dial fails -> OnAnonPQError fires -> stale epoch cleared -> retry succeeds via HLX9!
	var errEpoch atomic.Uint64
	var staleMu sync.Mutex
	provEp, provEK, provOK := ep1, ek1, true

	c3, s3 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s3, "direct") }()
	staleSess := newSession([16]byte{9, 8, 7}, false, userSec, helix_crypto.Options{
		ServerStaticPub: spub,
		AnonPQUserID:    uid,
		AnonPQEpoch:     ep1,
		AnonPQEK:        ek1,
		DisableSPQR:     true,
	}, SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
		AnonPQProvider: func() (uint64, []byte, bool) {
			staleMu.Lock()
			defer staleMu.Unlock()
			return provEp, provEK, provOK
		},
		OnAnonPQError: func(ep uint64, _ error) {
			errEpoch.Store(ep)
			staleMu.Lock()
			provEp, provEK, provOK = 0, nil, false
			staleMu.Unlock()
		},
	}, nil)
	defer staleSess.Close()

	if err := staleSess.AddClientLeg(c3, "direct", false); err == nil {
		t.Fatal("expected HLXA dial with evicted Epoch 1 to fail")
	}
	if errEpoch.Load() != ep1 {
		t.Fatalf("XV-CP-01 FAILURE: OnAnonPQError got epoch=%d, want %d", errEpoch.Load(), ep1)
	}
	// Retry immediately: provider now cleared -> falls back cleanly to standard HLX9 and succeeds!
	c4, s4 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s4, "direct") }()
	if err := staleSess.AddClientLeg(c4, "direct", false); err != nil {
		t.Fatalf("XV-CP-01 FAILURE: retry after stale-epoch clear failed: %v", err)
	}
}

// TestXVNC04OnSessionMasterAfterRegisterLegAndHasCarrier verifies XV-NC-04:
// onSessionMaster and SetOnSessionMasterWithCarrier run AFTER registerLeg so Leg 1 of a "mail"
// session already reports ActiveCarrier() == "mail" and HasCarrier("mail") == true!
func TestXVNC04OnSessionMasterAfterRegisterLegAndHasCarrier(t *testing.T) {
	const psk = "xv-nc-04-mail-master-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()

	var sawActiveCarrier string
	var sawHasMail bool
	var sawCallbackCarrier string
	var mu sync.Mutex
	masterFired := make(chan struct{}, 2)

	reg.SetSessionLifecycleHooks(func(sess *Session, _ [32]byte) {
		mu.Lock()
		sawActiveCarrier = sess.ActiveCarrier()
		sawHasMail = sess.HasCarrier("mail")
		mu.Unlock()
		_ = sess.SendControlExtension(CmdManifest, []byte("mail-safe-manifest"))
		masterFired <- struct{}{}
	}, nil)
	reg.SetOnSessionMasterWithCarrier(func(_ *Session, _ [32]byte, carrierName string) {
		mu.Lock()
		sawCallbackCarrier = carrierName
		mu.Unlock()
		masterFired <- struct{}{}
	})

	c1, s1 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s1, "mail") }()

	cliGotManifest := make(chan []byte, 1)
	cliSess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, SessionConfig{TargetLegs: 1, EnableMaybenot: false}, func() (io.ReadWriteCloser, string, error) {
		return c1, "mail", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer cliSess.Close()
	cliSess.SetControlExtensionHandler(func(_ *Session, cmd byte, pay []byte) {
		if cmd == CmdManifest {
			cliGotManifest <- pay
		}
	})

	for i := 0; i < 2; i++ {
		select {
		case <-masterFired:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for onSessionMaster callbacks")
		}
	}

	mu.Lock()
	gotActive := sawActiveCarrier
	gotHasMail := sawHasMail
	gotCbCarrier := sawCallbackCarrier
	mu.Unlock()

	if gotActive != "mail" {
		t.Fatalf("XV-NC-04 FAILURE: sess.ActiveCarrier() inside onSessionMaster = %q, want \"mail\"", gotActive)
	}
	if !gotHasMail {
		t.Fatal("XV-NC-04 FAILURE: sess.HasCarrier(\"mail\") inside onSessionMaster = false, want true")
	}
	if gotCbCarrier != "mail" {
		t.Fatalf("XV-NC-04 FAILURE: SetOnSessionMasterWithCarrier got %q, want \"mail\"", gotCbCarrier)
	}

	select {
	case m := <-cliGotManifest:
		if string(m) != "mail-safe-manifest" {
			t.Fatalf("unexpected manifest payload %q", string(m))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("XV-NC-04: CmdManifest pushed inside post-registerLeg onSessionMaster never reached client")
	}
}

// TestXVCP05AnonPQSkipsHLR6ZeroRTTOnBridgeAndMailCarriers verifies XV-CP-05:
//   - Legacy HLR6 (PreferLegacyHLR6: true) still skips 0-RTT on anonymous outer carriers (ztb-direct / mail)
//     and completes Leg 2 cleanly via folded 1-RTT HLXA.
//   - Canonical HLR7 (default) resumes multi-user HLXA sessions in 0-RTT over ztb-direct and mail
//     with DisableLegacyPSK (psk == ""), derives authUID from sess.userID, validates via userValidator,
//     and rejects revoked users immediately!
func TestXVCP05AnonPQSkipsHLR6ZeroRTTOnBridgeAndMailCarriers(t *testing.T) {
	t.Run("LegacyHLR6Skips0RTT", func(t *testing.T) {
		seed, _ := helix_crypto.GenerateServerStaticSeed()
		spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
		ring, err := helix_crypto.NewAnonPQKeyRing(2)
		if err != nil {
			t.Fatalf("NewAnonPQKeyRing: %v", err)
		}
		ep1, ek1, _ := ring.Active()
		uid := [8]byte{0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}
		userSec := "xv-cp-05-user-secret-0123456789!"

		reg := NewServerRegistryWithConfig("", helix_crypto.Options{
			ServerStaticSeed: seed,
			AnonPQRing:       ring,
			AnonUserLookup: func(u [8]byte) (string, bool) {
				if u == uid {
					return userSec, true
				}
				return "", false
			},
			DisableSPQR: true,
		}, SessionConfig{EnableMaybenot: false}, nil)
		defer reg.Close()

		c1, s1 := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s1, "ztb-direct") }()

		cliSess, err := NewClientSessionWithConfig(userSec, helix_crypto.Options{
			ServerStaticPub:  spub,
			AnonPQUserID:     uid,
			AnonPQEpoch:      ep1,
			AnonPQEK:         ek1,
			PreferLegacyHLR6: true,
			DisableSPQR:      true,
		}, SessionConfig{
			TargetLegs:     1,
			PQRefreshEvery: 5,
			EnableMaybenot: false,
		}, func() (io.ReadWriteCloser, string, error) {
			return c1, "ztb-direct", nil
		})
		if err != nil {
			t.Fatalf("Leg 1 HLXA: %v", err)
		}
		defer cliSess.Close()

		c2, s2 := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s2, "ztb-direct") }()
		leg2Done := make(chan error, 1)
		go func() {
			leg2Done <- cliSess.AddClientLeg(c2, "ztb-direct", true)
		}()
		select {
		case err := <-leg2Done:
			if err != nil {
				t.Fatalf("XV-CP-05 FAILURE: Leg 2 legacy HLR6 fallback over ztb-direct failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("XV-CP-05 FAILURE: Leg 2 legacy HLR6 over ztb-direct hung!")
		}
		if cliSess.ZeroRTTResumes.Load() != 0 {
			t.Fatalf("XV-CP-05 FAILURE: expected 0 HLR6 0-RTT resumes on ztb-direct, got %d", cliSess.ZeroRTTResumes.Load())
		}
		if cliSess.ActiveLegCount() != 2 {
			t.Fatalf("expected 2 active legs, got %d", cliSess.ActiveLegCount())
		}
	})

	for _, carrier := range []string{"ztb-direct", "mail"} {
		t.Run("CanonicalHLR7Resumes0RTT_"+carrier, func(t *testing.T) {
			seed, _ := helix_crypto.GenerateServerStaticSeed()
			spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
			ring, err := helix_crypto.NewAnonPQKeyRing(2)
			if err != nil {
				t.Fatalf("NewAnonPQKeyRing: %v", err)
			}
			ep1, ek1, _ := ring.Active()
			uid := [8]byte{0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCD}
			userSec := "xv-cp-05-hlr7-secret-0123456789!"

			var userActive atomic.Bool
			userActive.Store(true)
			var validatedCount atomic.Int32

			reg := NewServerRegistryWithConfig("", helix_crypto.Options{
				ServerStaticSeed: seed,
				AnonPQRing:       ring,
				AnonUserLookup: func(u [8]byte) (string, bool) {
					if u == uid && userActive.Load() {
						return userSec, true
					}
					return "", false
				},
				DisableSPQR: true,
			}, SessionConfig{EnableMaybenot: false}, nil)
			reg.SetUserValidator(func(u [8]byte) bool {
				if u == uid {
					validatedCount.Add(1)
					return userActive.Load()
				}
				return false
			})
			defer reg.Close()

			c1, s1 := net.Pipe()
			go func() { _ = reg.HandleCarrierLeg(s1, carrier) }()

			cliSess, err := NewClientSessionWithConfig(userSec, helix_crypto.Options{
				ServerStaticPub: spub,
				AnonPQUserID:    uid,
				AnonPQEpoch:     ep1,
				AnonPQEK:        ek1,
				DisableSPQR:     true,
			}, SessionConfig{
				TargetLegs:     1,
				PQRefreshEvery: 5,
				EnableMaybenot: false,
			}, func() (io.ReadWriteCloser, string, error) {
				return c1, carrier, nil
			})
			if err != nil {
				t.Fatalf("Leg 1 HLXA (%s): %v", carrier, err)
			}
			defer cliSess.Close()

			// Leg 2 MUST resume via canonical HLR7 0-RTT and verify sess.userID via userValidator!
			c2, s2 := net.Pipe()
			srvLeg2Err := make(chan error, 1)
			go func() { srvLeg2Err <- reg.HandleCarrierLeg(s2, carrier) }()
			if err := cliSess.AddClientLeg(c2, carrier, true); err != nil {
				t.Fatalf("XV-CP-05 FAILURE: Leg 2 HLR7 0-RTT over %s failed: %v", carrier, err)
			}
			// Wait for server to finish registering the 0-RTT leg (HandleCarrierLeg blocks until leg closes).
			reg.mu.Lock()
			srvSess := reg.sessions[cliSess.ID]
			reg.mu.Unlock()
			if srvSess == nil {
				t.Fatalf("server session missing for %s", carrier)
			}
			waitDL := time.Now().Add(2 * time.Second)
			for srvSess.ZeroRTTResumes.Load() < 1 && time.Now().Before(waitDL) {
				select {
				case err := <-srvLeg2Err:
					t.Fatalf("XV-CP-05 FAILURE: Server rejected HLR7 0-RTT Leg 2 over %s: %v", carrier, err)
				default:
					time.Sleep(10 * time.Millisecond)
				}
			}
			if srvSess.ZeroRTTResumes.Load() != 1 {
				t.Fatalf("XV-CP-05 FAILURE: expected server ZeroRTTResumes=1 on %s, got %d", carrier, srvSess.ZeroRTTResumes.Load())
			}
			if cliSess.ZeroRTTResumes.Load() != 1 {
				t.Fatalf("XV-CP-05 FAILURE: expected client 1 canonical HLR7 0-RTT resume on %s, got %d", carrier, cliSess.ZeroRTTResumes.Load())
			}
			if validatedCount.Load() == 0 {
				t.Fatalf("XV-CP-05 FAILURE: userValidator was not called for HLR7 0-RTT leg on %s", carrier)
			}

			// Now revoke the user: Leg 3 HLR7 0-RTT MUST be rejected by userValidator!
			userActive.Store(false)
			c3, s3 := net.Pipe()
			srvLeg3Err := make(chan error, 1)
			go func() { srvLeg3Err <- reg.HandleCarrierLeg(s3, carrier) }()
			_ = cliSess.AddClientLeg(c3, carrier, true)
			select {
			case err := <-srvLeg3Err:
				if err == nil {
					t.Fatalf("XV-CP-05 FAILURE: Server accepted HLR7 0-RTT Leg 3 after user revocation on %s!", carrier)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("XV-CP-05 FAILURE: Server hung on revoked HLR7 0-RTT Leg 3 on %s", carrier)
			}
			_ = cliSess.Close()
			select {
			case <-srvLeg2Err:
			case <-time.After(2 * time.Second):
			}
		})
	}
}
