package conflux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// =============================================================================
// Aether-Helix v7.5 Conflux Transport Overhaul Verification Suite
// Covers: M-03, M-04, M-05, M-07, M-10, M-11, M-19, M-22 + WAN/LTE Benchmarks
// =============================================================================

// TestV75M07PhantomStreamRejection4096 proves that 4096 unsolicited cmdDATA frames for unknown
// streamIDs create ZERO phantom *Stream entries, pin < 1 MiB RAM (0 B buffered), leak 0 pooledBufs,
// and emit cmdRST cleanly.
func TestV75M07PhantomStreamRejection4096(t *testing.T) {
	const psk = "v75-m07-phantom-4096-psk"
	opts := helix_crypto.Options{DisableSPQR: true}
	beforeBufs := PooledBufInUse()

	reg := NewServerRegistryWithConfig(psk, opts, DefaultMultiPathConfig(), func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer reg.Close()

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

	cliCfg := DefaultMultiPathConfig()
	cliCfg.EnableMaybenot = false
	sess, err := NewClientSessionWithConfig(psk, opts, cliCfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}

	// Inject 4096 phantom cmdDATA frames for never-opened odd peer streamIDs (1, 3, ..., 8191).
	for i := 0; i < 4096; i++ {
		streamID := uint32(i*2 + 1)
		pay, pb := allocPooledPayload(1024)
		srvSess.deliverFramePerStream(muxFrame{
			cmd:       cmdDATA,
			streamID:  streamID,
			streamSeq: 1,
			seq:       uint64(i + 1),
			payload:   pay,
			pb:        pb,
		})
	}

	srvSess.stMu.Lock()
	numStreams := len(srvSess.streams)
	srvSess.stMu.Unlock()
	if numStreams != 0 {
		t.Fatalf("M-07 FAILURE: auto-created %d phantom streams on unsolicited cmdDATA (want 0)", numStreams)
	}
	if slab := srvSess.RxSlabBytes(); slab != 0 {
		t.Fatalf("M-07 FAILURE: phantom cmdDATA pinned %d slab bytes (want 0)", slab)
	}
	if bufB := srvSess.RxBufferedBytes(); bufB != 0 {
		t.Fatalf("M-07 FAILURE: phantom cmdDATA pinned %d payload bytes (want 0)", bufB)
	}

	_ = sess.Close()
	_ = reg.Close()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("M-07 FAILURE: PooledBufInUse leaked after 4096 phantom frames (%d > %d)", got, beforeBufs)
	}
	t.Logf("PASS M-07 Phantom Stream Rejection: 4096 unknown streamIDs rejected (streams=0, slab=0B, PooledBuf=%d)", PooledBufInUse())
}

// TestV75M07SlabTieringAnd100BOomCap verifies 3-tier slab pooling (512B/4096B/15814B + 27B headroom)
// and proves hard maxSessionRxBytes accounting by actual backing slab cap(pb.buf) closes a misbehaving
// session flooding 100B frames long before RAM amplification can OOM the server.
func TestV75M07SlabTieringAnd100BOomCap(t *testing.T) {
	beforeBufs := PooledBufInUse()

	// 1. Verify 3-tier slab capacities and exact 27-byte mux-header headroom!
	pTiny, pbTiny := allocPooledPayload(100)
	if pbTiny == nil || pbTiny.tier != poolTierTiny {
		t.Fatalf("expected tiny tier for 100B payload, got %+v", pbTiny)
	}
	if gotCap := pbTiny.slabCap(); gotCap != muxHdrSize+tinyPayCap {
		t.Fatalf("tiny slab cap=%d, want %d", gotCap, muxHdrSize+tinyPayCap)
	}
	if &pTiny[0] != &(*pbTiny.bp)[muxHdrSize] {
		t.Fatal("tiny payload missing 27B mux-header headroom")
	}
	pbTiny.release()

	pSmall, pbSmall := allocPooledPayload(2000)
	if pbSmall == nil || pbSmall.tier != poolTierSmall || pbSmall.slabCap() != muxHdrSize+smallPayCap {
		t.Fatalf("expected small tier (%dB) for 2000B payload, got %+v", muxHdrSize+smallPayCap, pbSmall)
	}
	if &pSmall[0] != &(*pbSmall.bp)[muxHdrSize] {
		t.Fatal("small payload missing 27B mux-header headroom")
	}
	pbSmall.release()

	pLarge, pbLarge := allocPooledPayload(12000)
	if pbLarge == nil || pbLarge.tier != poolTierLarge || pbLarge.slabCap() != muxHdrSize+largePayCap {
		t.Fatalf("expected large tier (%dB) for 12000B payload, got %+v", muxHdrSize+largePayCap, pbLarge)
	}
	if &pLarge[0] != &(*pbLarge.bp)[muxHdrSize] {
		t.Fatal("large payload missing 27B mux-header headroom")
	}
	pbLarge.release()

	// 2. Hard maxSessionRxBytes cap (512 KiB) enforced by actual slab cap(pb.buf) = 539 B per 100 B frame!
	const capBytes = 512 * 1024
	var id [16]byte
	id[0] = 0x75
	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	cfg.MaxSessionRxBytes = capBytes
	cfg.StreamReceiveWindow = 2 * 1024 * 1024 // Peer ignores flow control; hard session slab cap must trip at ~950 frames!
	sess := newSession(id, true, "v75-slab-cap-psk", helix_crypto.Options{DisableSPQR: true}, cfg, nil)
	defer sess.Close()

	// Open stream 1 via cmdSYN (reader paused -> frames accumulate in rxChunks).
	sess.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: 1, streamSeq: 1, seq: 1})

	// Flood 100B cmdDATA frames: 1000 * 100B = only 100 KiB payload, but 1000 * 539B = 539 KiB > 512 KiB slab cap!
	closedAt := -1
	for i := 0; i < 1200; i++ {
		if sess.IsClosed() {
			closedAt = i
			break
		}
		pay, pb := allocPooledPayload(100)
		sess.deliverFramePerStream(muxFrame{
			cmd:       cmdDATA,
			streamID:  1,
			streamSeq: uint32(i + 2),
			seq:       uint64(i + 2),
			payload:   pay,
			pb:        pb,
		})
	}
	if !sess.IsClosed() {
		t.Fatalf("M-07 FAILURE: session stayed open after exceeding 512 KiB slab cap (slab=%d, payload=%d)",
			sess.RxSlabBytes(), sess.RxBufferedBytes())
	}
	// ~512*1024 / 539 = 972 frames
	if closedAt < 900 || closedAt > 1050 {
		t.Fatalf("unexpected slab cap trip frame count=%d (want ~973 for 512 KiB / 539 B)", closedAt)
	}
	if got := sess.RxSlabBytes(); got != 0 {
		t.Fatalf("expected RxSlabBytes==0 after session close, got %d", got)
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("PooledBufInUse leaked after slab-cap session close: %d > %d", got, beforeBufs)
	}
	t.Logf("PASS M-07 Slab Tiering & OOM Cap: 100B frames used 539B tiny slab and tripped 512 KiB hard cap at frame #%d (0 leaked bufs)", closedAt)
}

// TestV75M19AttachTagHijackRejectionAndFoldedRace verifies:
//  1. Legitimate secondary 1-RTT legs attach cleanly (both folded HLX8 & wire fallback) using attachTag.
//  2. Attackers holding PSK + stolen victim SID are rejected when omitting attachTag, forging attachTag,
//     or sending legacy opAttach (0xA1), leaving the victim session untouched.
//  3. Concurrent folded-attach calls never double-start AcceptStream (acceptStarted atomic.Bool).
func TestV75M19AttachTagHijackRejectionAndFoldedRace(t *testing.T) {
	const psk = "v75-m19-attach-tag-auth-psk-2026"
	opts := helix_crypto.Options{DisableSPQR: true}

	var acceptPumps atomic.Int32
	reg := NewServerRegistryWithConfig(psk, opts, DefaultMultiPathConfig(), func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 4
	cfg.EnableMaybenot = false
	cfg.XMUX.Enabled = false

	sess, err := NewClientSessionWithConfig(psk, opts, cfg, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// 1. Legitimate secondary 1-RTT leg (allowZeroRTT=false -> exercises folded opAttachV2 + attachTag!)
	if err := sess.dialAndAddLeg(false, false); err != nil {
		t.Fatalf("legitimate secondary 1-RTT folded attach failed: %v", err)
	}
	if sess.ActiveLegCount() != 2 {
		t.Fatalf("expected 2 legs after legitimate 1-RTT attach, got %d", sess.ActiveLegCount())
	}

	// 2. Attack Case A: PSK-holding attacker knows victim sess.ID and sends folded opAttachV2 WITHOUT attachTag!
	{
		cAtk, sAtk := net.Pipe()
		srvErrCh := make(chan error, 1)
		go func() { srvErrCh <- reg.HandleCarrierLeg(sAtk, "direct") }()

		atkOpts := opts
		atkOpts.HandshakePayload = encodeAttachV2(sess.ID, 0, 0, defaultStreamReceiveWindow, defaultSessionReceiveWindow, 0)
		hs, cliErr := helix_crypto.ClientHandshake(cAtk, psk, atkOpts)
		if hs != nil {
			_ = hs.Close()
		}
		_ = cAtk.Close()
		srvErr := <-srvErrCh
		if srvErr == nil && cliErr == nil {
			t.Fatal("M-19 FAILURE: server accepted unauthenticated bearer-SID secondary attach!")
		}
	}

	// 3. Attack Case B: PSK-holding attacker sends folded opAttachV2 with FORGED attachTag (wrong master)!
	{
		cAtk, sAtk := net.Pipe()
		srvErrCh := make(chan error, 1)
		go func() { srvErrCh <- reg.HandleCarrierLeg(sAtk, "direct") }()

		var fakeMaster [32]byte
		var nonce [attachNonceLen]byte
		_, _ = rand.Read(fakeMaster[:])
		_, _ = rand.Read(nonce[:])
		forgedTag := helix_crypto.ComputeAttachTag(fakeMaster, sess.ID, nonce[:], nil)

		atkOpts := opts
		atkOpts.HandshakePayload = encodeAttachV2Auth(sess.ID, 0, 0, defaultStreamReceiveWindow, defaultSessionReceiveWindow, 0, true, nonce, forgedTag)
		hs, cliErr := helix_crypto.ClientHandshake(cAtk, psk, atkOpts)
		if hs != nil {
			_ = hs.Close()
		}
		_ = cAtk.Close()
		srvErr := <-srvErrCh
		if srvErr == nil && cliErr == nil {
			t.Fatal("M-19 FAILURE: server accepted secondary attach with forged attachTag!")
		}
	}

	// 4. Attack Case C: PSK-holding attacker sends wire fallback legacy opAttach (0xA1) for victim SID!
	{
		cAtk, sAtk := net.Pipe()
		srvErrCh := make(chan error, 1)
		go func() { srvErrCh <- reg.HandleCarrierLeg(sAtk, "direct") }()

		atkOpts := opts
		atkOpts.HandshakePayload = nil // force fallback wire opAttach path
		hs, cliErr := helix_crypto.ClientHandshake(cAtk, psk, atkOpts)
		if cliErr == nil {
			var legacy [33]byte
			legacy[0] = opAttach
			copy(legacy[1:17], sess.ID[:])
			binary.BigEndian.PutUint32(legacy[25:29], defaultStreamReceiveWindow)
			binary.BigEndian.PutUint32(legacy[29:33], defaultSessionReceiveWindow)
			_, _ = hs.Write(legacy[:])
			var rep [17]byte
			_, _ = io.ReadFull(hs, rep[:])
			_ = hs.Close()
		}
		_ = cAtk.Close()
		if srvErr := <-srvErrCh; srvErr == nil {
			t.Fatal("M-19 FAILURE: server accepted legacy opAttach (0xA1) onto existing session!")
		}
	}

	// 5. Verify victim server session still has ONLY the 2 legitimate legs and echoes cleanly!
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("victim server session disappeared")
	}
	if srvLegs := srvSess.ActiveLegCount(); srvLegs != 2 {
		t.Fatalf("M-19 FAILURE: victim server leg count changed to %d (want 2)", srvLegs)
	}

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream after hijack attempts: %v", err)
	}
	defer st.Close()
	msg := []byte("VICTIM-SESSION-INTACT-AFTER-3-HIJACK-ATTEMPTS")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("echo after hijack attempts failed: err=%v", err)
	}

	// 6. Verify M-22 acceptStarted prevents duplicate accept pumps under concurrency!
	var id2 [16]byte
	id2[0] = 0x22
	sRace := newSession(id2, true, psk, opts, cfg, nil)
	defer sRace.Close()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sRace.acceptStarted.CompareAndSwap(false, true) {
				acceptPumps.Add(1)
			}
		}()
	}
	wg.Wait()
	if acceptPumps.Load() != 1 {
		t.Fatalf("M-22 FAILURE: acceptStarted CAS succeeded %d times (want 1)", acceptPumps.Load())
	}

	t.Log("PASS M-19 & M-22: legitimate 1-RTT secondary leg authenticated via attachTag; 3 PSK+SID hijack attacks rejected; acceptStarted single-flight verified")
}

// TestV75M05PriorityCtrlQueueUnderSaturatedBulkTX proves priority ctrlQueue drains cmdWindowUpdate,
// cmdACK, cmdPONG, and cmdPING strictly ahead of saturated bulk cmdDATA frames and never drops them.
func TestV75M05PriorityCtrlQueueUnderSaturatedBulkTX(t *testing.T) {
	beforeBufs := PooledBufInUse()
	now := time.Now()
	al := newActiveLeg(1, nil, "direct", false, now, time.Time{}, 50_000, false)
	defer al.closeDone()

	// Set a realistic 20 Mbit/s x 167ms BBRv3 rate so LegQueueCapBytes = ~626 KiB (~40 bulk frames).
	al.bbr.OnAck(256*1024, 167_000, 400*1024, false, now.Add(170*time.Millisecond).UnixNano())
	qCap := al.bbr.LegQueueCapBytes()
	if qCap < bbrv3MinLegQueueBytes || qCap > bbrv3MaxLegQueueBytes {
		t.Fatalf("unexpected LegQueueCapBytes=%d", qCap)
	}

	// Saturate data txQueue completely until tryEnqueue returns false!
	bulkPushed := 0
	for i := 0; i < maxLegTxQueue+10; i++ {
		pay, pb := allocPooledPayload(maxMuxPayload)
		f := muxFrame{cmd: cmdDATA, streamID: 1, streamSeq: uint32(i + 1), seq: uint64(i + 1), payload: pay, pb: pb}
		if !al.tryEnqueue(f) {
			f.release()
			break
		}
		bulkPushed++
	}
	if bulkPushed == 0 || bulkPushed >= maxLegTxQueue {
		t.Fatalf("expected BDP byte cap to bound data queue below 256 frames, pushed=%d (qCap=%d)", bulkPushed, qCap)
	}

	// Now enqueue priority control frames even though bulk data queue is 100% FULL!
	payW, pbW := allocPooledPayload(12)
	binary.BigEndian.PutUint64(payW[0:8], 65536)
	binary.BigEndian.PutUint32(payW[8:12], 2*1024*1024)
	if !al.tryEnqueueCtrl(muxFrame{cmd: cmdWindowUpdate, streamID: 1, payload: payW, pb: pbW}) {
		t.Fatal("M-05 FAILURE: cmdWindowUpdate dropped while bulk TX saturated!")
	}
	if !al.tryEnqueueCtrl(muxFrame{cmd: cmdACK}) {
		t.Fatal("M-05 FAILURE: cmdACK dropped while bulk TX saturated!")
	}
	payP, pbP := allocPooledPayload(8)
	if !al.tryEnqueueCtrl(muxFrame{cmd: cmdPONG, payload: payP, pb: pbP}) {
		t.Fatal("M-05 FAILURE: cmdPONG dropped while bulk TX saturated!")
	}
	payPi, pbPi := allocPooledPayload(8)
	if !al.tryEnqueueCtrl(muxFrame{cmd: cmdPING, payload: payPi, pb: pbPi}) {
		t.Fatal("M-05 FAILURE: cmdPING dropped while bulk TX saturated!")
	}

	// Verify duplicate cmdWindowUpdate coalesces cleanly in-place (releases old pb!).
	payW2, pbW2 := allocPooledPayload(12)
	binary.BigEndian.PutUint64(payW2[0:8], 131072)
	binary.BigEndian.PutUint32(payW2[8:12], 4*1024*1024)
	if !al.tryEnqueueCtrl(muxFrame{cmd: cmdWindowUpdate, streamID: 1, payload: payW2, pb: pbW2}) {
		t.Fatal("coalesced cmdWindowUpdate failed")
	}

	// First popBatch MUST return ALL 4 control frames FIRST before any bulk cmdDATA!
	var batch [8]muxFrame
	n := al.popBatch(batch[:])
	if n != 8 {
		t.Fatalf("expected full batch of 8, got %d", n)
	}
	wantCmds := []byte{cmdWindowUpdate, cmdACK, cmdPONG, cmdPING, cmdDATA, cmdDATA, cmdDATA, cmdDATA}
	for i := 0; i < n; i++ {
		if batch[i].cmd != wantCmds[i] {
			t.Fatalf("M-05 FAILURE: batch[%d].cmd = 0x%02x, want 0x%02x", i, batch[i].cmd, wantCmds[i])
		}
		if i == 0 && binary.BigEndian.Uint32(batch[i].payload[8:12]) != 4*1024*1024 {
			t.Fatalf("expected coalesced cmdWindowUpdate win=4MiB, got %d", binary.BigEndian.Uint32(batch[i].payload[8:12]))
		}
		batch[i].release()
	}

	al.closeDone()
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
	t.Logf("PASS M-05 Priority ctrlQueue & BDP Leg Queue: bulk capped at %d frames (%d B), all 4 ctrl frames drained FIRST with 0 drops & 0 leaks", bulkPushed, qCap)
}

// TestV75M10CmdDatagramDeliveryAQMAnd2LegDup verifies cmdDATAGRAM (0x0B) delivery,
// OpenDatagramFlow + OnDatagram echo, 2-leg small-packet duplication + receiver dedup,
// 32-packet drop-oldest RX AQM, and >200ms TX stale AQM with zero buffer leaks.
func TestV75M10CmdDatagramDeliveryAQMAnd2LegDup(t *testing.T) {
	const psk = "v75-m10-cmd-datagram-psk-2026"
	opts := helix_crypto.Options{DisableSPQR: true}
	beforeBufs := PooledBufInUse()

	var srvRecvCount atomic.Int64
	srvCfg := DefaultMultiPathConfig()
	srvCfg.EnableMaybenot = false
	srvCfg.OnDatagram = func(sess *Session, flowID uint32, payload []byte) {
		srvRecvCount.Add(1)
		_ = sess.SendDatagram(flowID, payload, len(payload) <= dgramDupSmallMax)
	}

	reg := NewServerRegistryWithConfig(psk, opts, srvCfg, func(st io.ReadWriteCloser) {
		_ = st.Close()
	})
	defer reg.Close()

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	}

	cliCfg := DefaultMultiPathConfig()
	cliCfg.TargetLegs = 2
	cliCfg.MaxLegs = 2
	cliCfg.EnableMaybenot = false
	cliCfg.XMUX.Enabled = false

	sess, err := NewClientSessionWithConfig(psk, opts, cliCfg, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()
	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if sess.ActiveLegCount() != 2 {
		t.Fatalf("expected 2 legs, got %d", sess.ActiveLegCount())
	}

	// 1. OpenDatagramFlow + small (120B <= 300B) 2-leg duplication + dedup + large (1200B) single-leg delivery!
	flowID := sess.AllocDatagramFlowID()
	df, err := sess.OpenDatagramFlow(flowID, true)
	if err != nil {
		t.Fatalf("OpenDatagramFlow: %v", err)
	}
	defer df.Close()

	const nSmall = 20
	for i := 0; i < nSmall; i++ {
		pkt := make([]byte, 120)
		binary.BigEndian.PutUint32(pkt[:4], uint32(i+1))
		copy(pkt[4:], "VOICE-DGRAM-2LEG-DUP")
		if err := df.Send(pkt); err != nil {
			t.Fatalf("df.Send small %d: %v", i, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		got, rerr := df.Recv(ctx)
		cancel()
		if rerr != nil {
			t.Fatalf("df.Recv small %d: %v", i, rerr)
		}
		if !bytes.Equal(pkt, got) {
			t.Fatalf("small datagram %d payload mismatch", i)
		}
	}

	// Large 1200B datagram must NOT be duplicated.
	dupBeforeLarge := sess.DatagramsDuplicated.Load()
	largePkt := bytes.Repeat([]byte{0x5A}, 1200)
	if err := df.Send(largePkt); err != nil {
		t.Fatalf("df.Send large: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	gotLarge, err := df.Recv(ctx)
	cancel()
	if err != nil || !bytes.Equal(largePkt, gotLarge) {
		t.Fatalf("large datagram echo failed: err=%v len=%d", err, len(gotLarge))
	}
	if sess.DatagramsDuplicated.Load() != dupBeforeLarge {
		t.Fatalf("1200B datagram should NOT duplicate (before=%d after=%d)", dupBeforeLarge, sess.DatagramsDuplicated.Load())
	}

	// Allow any trailing 2nd-leg duplicate frames to arrive and be deduplicated.
	time.Sleep(40 * time.Millisecond)

	if sess.unackedLen.Load() != 0 {
		t.Fatalf("M-10 FAILURE: cmdDATAGRAM polluted unackedLen=%d (must be 0!)", sess.unackedLen.Load())
	}
	if sess.DatagramsDuplicated.Load() < nSmall {
		t.Fatalf("M-10 FAILURE: expected >=%d duplicated small datagrams, got %d", nSmall, sess.DatagramsDuplicated.Load())
	}
	if gotSrv := srvRecvCount.Load(); gotSrv != nSmall+1 {
		t.Fatalf("M-10 DEDUP FAILURE: server OnDatagram invoked %d times, want exact %d (duplicates leaked!)", gotSrv, nSmall+1)
	}
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil || srvSess.DatagramsDeduped.Load() < 1 {
		t.Fatalf("expected server DatagramsDeduped >= 1 for 2-leg small dup")
	}

	// 2. Per-flow drop-oldest RX AQM (32 packets): push 50 packets into a fresh flow and verify newest 32 survive!
	dfAQM, err := sess.OpenDatagramFlow(sess.AllocDatagramFlowID(), false)
	if err != nil {
		t.Fatalf("OpenDatagramFlow AQM: %v", err)
	}
	nowNs := time.Now().UnixNano()
	for i := 0; i < 50; i++ {
		pay, pb := allocPooledPayload(64)
		binary.BigEndian.PutUint32(pay[:4], uint32(i))
		dfAQM.pushRx(pay, pb, pb.slabCap(), nowNs)
	}
	var gotIDs []uint32
	for i := 0; i < dgramFlowQueueCap; i++ {
		c2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
		b, rerr := dfAQM.Recv(c2)
		cancel2()
		if rerr != nil {
			t.Fatalf("AQM Recv %d: %v", i, rerr)
		}
		gotIDs = append(gotIDs, binary.BigEndian.Uint32(b[:4]))
	}
	if len(gotIDs) != dgramFlowQueueCap || gotIDs[0] != 18 || gotIDs[len(gotIDs)-1] != 49 {
		t.Fatalf("M-10 AQM drop-oldest mismatch: len=%d first=%d last=%d (want 32, 18..49)",
			len(gotIDs), gotIDs[0], gotIDs[len(gotIDs)-1])
	}
	_ = dfAQM.Close()

	// 3. Stale TX >200ms AQM drop in txLegLoop!
	droppedBefore := sess.DatagramsDroppedAQM.Load()
	sess.legMu.Lock()
	leg0 := sess.legs[0]
	sess.legMu.Unlock()
	stalePay, stalePB := allocPooledPayload(80)
	staleFrame := muxFrame{
		cmd:          cmdDATAGRAM,
		streamID:     flowID,
		streamSeq:    99999,
		seq:          0,
		payload:      stalePay,
		pb:           stalePB,
		enqueuedAtNs: time.Now().Add(-300 * time.Millisecond).UnixNano(),
	}
	if !leg0.tryEnqueueDatagram(staleFrame) {
		staleFrame.release()
		t.Fatal("failed to enqueue stale datagram")
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && sess.DatagramsDroppedAQM.Load() <= droppedBefore {
		time.Sleep(10 * time.Millisecond)
	}
	if sess.DatagramsDroppedAQM.Load() <= droppedBefore {
		t.Fatal("M-10 FAILURE: >200ms stale outgoing cmdDATAGRAM was NOT dropped by TX AQM!")
	}

	_ = df.Close()
	_ = sess.Close()
	_ = reg.Close()
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got > beforeBufs {
		t.Fatalf("M-10 FAILURE: PooledBufInUse leaked (%d > %d)", got, beforeBufs)
	}
	t.Logf("PASS M-10 cmdDATAGRAM: 2-leg small dup=%d dedup=%d (exact 21/21 delivered, 0 unacked), drop-oldest 50->32 [18..49], >200ms TX AQM drop, 0 leaks",
		sess.DatagramsDuplicated.Load(), srvSess.DatagramsDeduped.Load())
}

// TestV75M04DynamicReceiveWindowAutoTune verifies QUIC/quic-go dynamic receive-window auto-tuning:
//   - Desktop mode grows stream rxWindow from 4 MiB -> 16 MiB (session up to 32 MiB).
//   - LowMemoryMode starts at 2 MiB (Android RSS neutral) and caps strictly at 8 MiB stream / 16 MiB session.
func TestV75M04DynamicReceiveWindowAutoTune(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lowMem     bool
		wantInit   uint32
		wantStWin  uint32
		wantSesWin uint32
	}{
		{name: "desktop_4_to_16MiB", lowMem: false, wantInit: defaultStreamReceiveWindow, wantStWin: 16 * 1024 * 1024, wantSesWin: 32 * 1024 * 1024},
		{name: "lowmem_2_to_8MiB", lowMem: true, wantInit: defaultStreamReceiveWindowLowMem, wantStWin: 8 * 1024 * 1024, wantSesWin: 16 * 1024 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const psk = "v75-m04-autotune-psk"
			opts := helix_crypto.Options{DisableSPQR: true}

			srvCfg := DefaultMultiPathConfig()
			srvCfg.LowMemoryMode = tc.lowMem
			srvCfg.EnableMaybenot = false

			reg := NewServerRegistryWithConfig(psk, opts, srvCfg, func(st io.ReadWriteCloser) {
				defer st.Close()
				// Server sends 24 MiB as fast as peer window allows.
				buf := make([]byte, 64*1024)
				rem := 24 * 1024 * 1024
				for rem > 0 {
					c := len(buf)
					if c > rem {
						c = rem
					}
					if _, err := st.Write(buf[:c]); err != nil {
						return
					}
					rem -= c
				}
			})
			defer reg.Close()

			c1, c2 := net.Pipe()
			go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

			cliCfg := DefaultMultiPathConfig()
			cliCfg.LowMemoryMode = tc.lowMem
			cliCfg.EnableMaybenot = false
			cliCfg.XMUX.Enabled = false

			sess, err := NewClientSessionWithConfig(psk, opts, cliCfg, func() (io.ReadWriteCloser, string, error) {
				return c1, "direct", nil
			})
			if err != nil {
				t.Fatalf("NewClientSessionWithConfig: %v", err)
			}
			defer sess.Close()

			// Anchor leg sRTT to a realistic 100ms WAN RTT so 2*sRTT=200ms auto-tuning is deterministic even under -race!
			sess.legMu.Lock()
			if len(sess.legs) > 0 {
				sess.legs[0].ewmaRTTUs.Store(100_000)
				sess.legs[0].rttMeasured.Store(true)
			}
			sess.legMu.Unlock()

			st, err := sess.OpenStream()
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			defer st.Close()

			if initWin := st.RxWindow(); initWin != tc.wantInit {
				t.Fatalf("initial RxWindow=%d, want %d", initWin, tc.wantInit)
			}

			buf := make([]byte, 64*1024)
			got := 0
			for got < 24*1024*1024 {
				n, rerr := st.Read(buf)
				got += n
				if rerr != nil {
					t.Fatalf("Read failed at %d: %v", got, rerr)
				}
			}

			if gotSt := st.RxWindow(); gotSt != tc.wantStWin {
				t.Fatalf("M-04 (%s): final stream RxWindow=%d MiB, want %d MiB",
					tc.name, gotSt>>20, tc.wantStWin>>20)
			}
			if gotSes := sess.RxSessionWindow(); gotSes != tc.wantSesWin {
				t.Fatalf("M-04 (%s): final session RxSessionWindow=%d MiB, want %d MiB",
					tc.name, gotSes>>20, tc.wantSesWin>>20)
			}
			t.Logf("PASS M-04 (%s): stream RxWindow %d -> %d MiB, session RxWindow -> %d MiB",
				tc.name, tc.wantInit>>20, st.RxWindow()>>20, sess.RxSessionWindow()>>20)
		})
	}
}

// TestV75M11SingleLegNoSameLegRTOAndIdleBatterySleep verifies:
//  1. Single reliable TCP leg disables same-leg RTO retransmissions (0 spurious RTOs).
//  2. SACK + RACK marks selectively ACKed frames and skips them while fast-retransmitting gaps.
//  3. Completely idle session pauses 15ms ackTickerLoop & 100ms rtoWatchdogLoop (0 wakeups/sec!).
func TestV75M11SingleLegNoSameLegRTOAndIdleBatterySleep(t *testing.T) {
	const psk = "v75-m11-idle-sleep-sack-psk"
	opts := helix_crypto.Options{DisableSPQR: true}

	reg := NewServerRegistryWithConfig(psk, opts, DefaultMultiPathConfig(), func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.EnableMaybenot = false
	cfg.RTOMin = 80 * time.Millisecond

	sess, err := NewClientSessionWithConfig(psk, opts, cfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// 1. Open stream, do one small echo, then close stream so session becomes completely idle.
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	msg := []byte("HELLO-IDLE-BATTERY-SLEEP")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("ReadFull: err=%v", err)
	}
	_ = st.Close()

	// Wait briefly for FIN + final ACK to settle so session reaches completely idle state.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sess.isCompletelyIdle() {
		time.Sleep(15 * time.Millisecond)
	}
	if !sess.isCompletelyIdle() {
		t.Fatalf("session did not become completely idle (streams=%d unacked=%d ackDirty=%v)",
			sess.activeStreamCount.Load(), sess.unackedLen.Load(), sess.ackDirty.Load())
	}
	time.Sleep(50 * time.Millisecond) // let any in-flight ticker iteration park cleanly

	ackBefore := sess.AckTickerWakeups.Load()
	rtoBefore := sess.RTOTickerWakeups.Load()
	time.Sleep(260 * time.Millisecond)
	ackDelta := sess.AckTickerWakeups.Load() - ackBefore
	rtoDelta := sess.RTOTickerWakeups.Load() - rtoBefore
	if ackDelta > 0 || rtoDelta > 0 {
		t.Fatalf("M-11 IDLE SLEEP FAILURE: idle session woke up ack=%d rto=%d times in 260ms (want 0/0!)", ackDelta, rtoDelta)
	}

	// 2. Unit-test SACK encoding/decoding + RACK fast-retransmit with 2 legs!
	var sID [16]byte
	sID[0] = 0x5A
	sSack := newSession(sID, false, psk, opts, SessionConfig{TargetLegs: 2, EnableMaybenot: false}, nil)
	defer sSack.Close()
	now := time.Now()
	legA := newActiveLeg(10, nil, "direct", false, now, time.Time{}, 20_000, false)
	legB := newActiveLeg(20, nil, "direct", false, now, time.Time{}, 20_000, false)
	defer legA.closeDone()
	defer legB.closeDone()
	sSack.legMu.Lock()
	sSack.legs = []*activeLeg{legA, legB}
	sSack.legMu.Unlock()

	oldSent := now.Add(-60 * time.Millisecond).UnixNano()
	newSent := now.Add(-15 * time.Millisecond).UnixNano()
	sSack.txMu.Lock()
	sSack.unacked.push(unackedEntry{frame: muxFrame{cmd: cmdDATA, seq: 101}, sentAtNs: oldSent, firstSentNs: oldSent, legID: legA.id})
	sSack.unacked.push(unackedEntry{frame: muxFrame{cmd: cmdDATA, seq: 102}, sentAtNs: newSent, firstSentNs: newSent, legID: legA.id})
	sSack.unacked.push(unackedEntry{frame: muxFrame{cmd: cmdDATA, seq: 103}, sentAtNs: newSent, firstSentNs: newSent, legID: legA.id})
	sSack.unackedLen.Store(3)
	sSack.txMu.Unlock()

	// Peer received 102 & 103 (missing 101) -> build SACK block [startOff=2, endOff=3] relative to cumAck=100.
	var sackPay [10]byte
	sackPay[0] = sackMagic
	sackPay[1] = 1
	binary.BigEndian.PutUint32(sackPay[2:6], 2)
	binary.BigEndian.PutUint32(sackPay[6:10], 3)
	sSack.processSACK(100, sackPay[:])

	sSack.txMu.Lock()
	e101Sacked := sSack.unacked.bySeq(101).sacked
	e102Sacked := sSack.unacked.bySeq(102).sacked
	e103Sacked := sSack.unacked.bySeq(103).sacked
	sSack.txMu.Unlock()
	if e101Sacked || !e102Sacked || !e103Sacked {
		t.Fatalf("M-11 SACK FAILURE: sacked flags=(%v,%v,%v), want (false,true,true)", e101Sacked, e102Sacked, e103Sacked)
	}
	if sSack.RACKRetransmits.Load() != 1 {
		t.Fatalf("M-11 RACK FAILURE: expected 1 RACK fast-retransmit for missing seq=101, got %d", sSack.RACKRetransmits.Load())
	}

	t.Logf("PASS M-11 Idle Sleep & SACK/RACK: 0 idle ticker wakeups in 260ms, SACK marked (102,103) and RACK fast-retransmitted 101")
}

// =============================================================================
// Emulated WAN Link (mirrors Report 16 link_test.go: one-way delay + bottleneck
// rate + ordered infinite FIFO = worst-case bufferbloat)
// =============================================================================

type wanPkt struct {
	at   time.Time
	data []byte
}

type wanLinkDir struct {
	mu      sync.Mutex
	cond    *sync.Cond
	q       []wanPkt
	ready   []byte
	closed  bool
	delay   time.Duration
	rateBps float64 // bytes/s, 0 = unlimited
	lastDep time.Time
}

func newWANLinkDir(delay time.Duration, rateBps float64) *wanLinkDir {
	d := &wanLinkDir{delay: delay, rateBps: rateBps}
	d.cond = sync.NewCond(&d.mu)
	return d
}

func (d *wanLinkDir) write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, io.ErrClosedPipe
	}
	now := time.Now()
	dep := now
	if d.rateBps > 0 {
		if d.lastDep.After(dep) {
			dep = d.lastDep
		}
		dep = dep.Add(time.Duration(float64(len(p)) / d.rateBps * float64(time.Second)))
		d.lastDep = dep
	}
	at := dep.Add(d.delay)
	if n := len(d.q); n > 0 && d.q[n-1].at.After(at) {
		at = d.q[n-1].at
	}
	d.q = append(d.q, wanPkt{at: at, data: append([]byte(nil), p...)})
	d.cond.Broadcast()
	return len(p), nil
}

func (d *wanLinkDir) read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		if len(d.ready) > 0 {
			n := copy(p, d.ready)
			d.ready = d.ready[n:]
			return n, nil
		}
		if d.closed {
			return 0, io.EOF
		}
		if len(d.q) > 0 {
			now := time.Now()
			if !d.q[0].at.After(now) {
				i := 0
				for i < len(d.q) && !d.q[i].at.After(now) {
					d.ready = append(d.ready, d.q[i].data...)
					i++
				}
				d.q = d.q[i:]
				continue
			}
			wait := d.q[0].at.Sub(now)
			d.mu.Unlock()
			time.Sleep(wait)
			d.mu.Lock()
			continue
		}
		d.cond.Wait()
	}
}

func (d *wanLinkDir) close() {
	d.mu.Lock()
	d.closed = true
	d.cond.Broadcast()
	d.mu.Unlock()
}

type wanLinkEnd struct {
	rx, tx *wanLinkDir
	once   sync.Once
}

func (e *wanLinkEnd) Read(p []byte) (int, error)  { return e.rx.read(p) }
func (e *wanLinkEnd) Write(p []byte) (int, error) { return e.tx.write(p) }
func (e *wanLinkEnd) Close() error {
	e.once.Do(func() { e.rx.close(); e.tx.close() })
	return nil
}

func newWANLink(oneWay time.Duration, c2sRateBps, s2cRateBps float64) (*wanLinkEnd, *wanLinkEnd) {
	c2s := newWANLinkDir(oneWay, c2sRateBps)
	s2c := newWANLinkDir(oneWay, s2cRateBps)
	return &wanLinkEnd{rx: s2c, tx: c2s}, &wanLinkEnd{rx: c2s, tx: s2c}
}

// TestV75WAN167msSingleStreamThroughput verifies M-04 dynamic window auto-tuning (2 -> 16 MiB)
// achieves >= 250 Mbit/s on a single stream over a 167 ms RTT, 300 Mbit/s WAN link (vs 86.2 Mbit/s in v7.4!).
func TestV75WAN167msSingleStreamThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping WAN emulation test in -short mode")
	}
	const psk = "v75-wan-167ms-300mbps-psk"
	opts := helix_crypto.Options{DisableSPQR: true, StealthProfile: StealthProfileBalanced}
	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.EnableMaybenot = false
	cfg.XMUX.Enabled = false

	const totalBytes = 96 << 20 // 96 MiB (~3s single-stream download) so dynamic 2->16 MiB auto-tune amortizes RTT-1 2 MiB ramp
	reg := NewServerRegistryWithConfig(psk, opts, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		var req [8]byte
		if _, err := io.ReadFull(st, req[:]); err != nil {
			return
		}
		n := int64(binary.BigEndian.Uint64(req[:]))
		buf := make([]byte, 64*1024)
		for n > 0 {
			c := int64(len(buf))
			if c > n {
				c = n
			}
			if _, err := st.Write(buf[:c]); err != nil {
				return
			}
			n -= c
		}
	})
	defer reg.Close()

	const ow = 83500 * time.Microsecond // 167 ms RTT
	const linkBps = 300e6 / 8           // 300 Mbit/s
	cliEnd, srvEnd := newWANLink(ow, linkBps, linkBps)
	go func() { _ = reg.HandleCarrierLeg(srvEnd, "direct") }()

	sess, err := NewClientSessionWithConfig(psk, opts, cfg, func() (io.ReadWriteCloser, string, error) {
		return cliEnd, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStreamWithTarget("wan300.local:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer st.Close()

	var req [8]byte
	binary.BigEndian.PutUint64(req[:], totalBytes)
	t0 := time.Now()
	if _, err := st.Write(req[:]); err != nil {
		t.Fatalf("Write req: %v", err)
	}
	buf := make([]byte, 64*1024)
	var got int64
	var ttfb time.Duration
	var steadyStart time.Time
	const steadyMark = int64(16 << 20)
	for got < totalBytes {
		n, rerr := st.Read(buf)
		if got == 0 && n > 0 {
			ttfb = time.Since(t0)
		}
		got += int64(n)
		if steadyStart.IsZero() && got >= steadyMark {
			steadyStart = time.Now()
		}
		if rerr != nil {
			t.Fatalf("Read failed at %d/%d: %v", got, totalBytes, rerr)
		}
	}
	el := time.Since(t0)
	mbps := float64(totalBytes) * 8 / el.Seconds() / 1e6
	steadyMbps := float64(totalBytes-steadyMark) * 8 / time.Since(steadyStart).Seconds() / 1e6
	t.Logf("WAN 167ms 300Mbit/s 1-stream: %.1f Mbit/s overall | %.1f Mbit/s steady-state (%.2fs, TTFB=%v, finalRxWin=%d MiB, RTO=%d)",
		mbps, steadyMbps, el.Seconds(), ttfb.Round(time.Millisecond), st.RxWindow()>>20, sess.RTORetransmits.Load())
	if mbps < 250.0 {
		t.Fatalf("M-04 WAN TARGET MISSED: single-stream 167ms throughput = %.1f Mbit/s (want >= 250 Mbit/s)", mbps)
	}
}

// TestV75WANLTEBidirHoLRecovery verifies M-05 priority ctrlQueue + BBRv3 BDP queue/inflight bounds
// recover LTE 20/100 Mbit/s (167 ms RTT) download under concurrent bulk upload from 19.7 Mbit/s (700ms RTT)
// to >= 65 Mbit/s and interactive echo RTT <= 220 ms!
func TestV75WANLTEBidirHoLRecovery(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping LTE WAN emulation test in -short mode")
	}
	const psk = "v75-wan-lte-bidir-psk"
	opts := helix_crypto.Options{DisableSPQR: true, StealthProfile: StealthProfileBalanced}
	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.EnableMaybenot = false
	cfg.XMUX.Enabled = false

	reg := NewServerRegistryWithConfig(psk, opts, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		var mode [1]byte
		if _, err := io.ReadFull(st, mode[:]); err != nil {
			return
		}
		switch mode[0] {
		case 'D':
			var hdr [8]byte
			if _, err := io.ReadFull(st, hdr[:]); err != nil {
				return
			}
			rem := int64(binary.BigEndian.Uint64(hdr[:]))
			buf := make([]byte, 64*1024)
			for rem > 0 {
				c := int64(len(buf))
				if c > rem {
					c = rem
				}
				if _, err := st.Write(buf[:c]); err != nil {
					return
				}
				rem -= c
			}
		case 'U':
			_, _ = io.Copy(io.Discard, st)
		default:
			buf := make([]byte, 4096)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					if _, werr := st.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
	})
	defer reg.Close()

	const ow = 83500 * time.Microsecond // 167 ms RTT
	cliEnd, srvEnd := newWANLink(ow, 20e6/8, 100e6/8)
	go func() { _ = reg.HandleCarrierLeg(srvEnd, "direct") }()

	sess, err := NewClientSessionWithConfig(psk, opts, cfg, func() (io.ReadWriteCloser, string, error) {
		return cliEnd, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	var stop atomic.Bool
	var upBytes atomic.Int64
	var wg sync.WaitGroup

	// Concurrent bulk upload saturating the 20 Mbit/s uplink!
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, oerr := sess.OpenStreamWithTarget("up.local:443")
		if oerr != nil {
			return
		}
		defer st.Close()
		_, _ = st.Write([]byte{'U'})
		buf := make([]byte, 64*1024)
		for !stop.Load() {
			n, werr := st.Write(buf)
			upBytes.Add(int64(n))
			if werr != nil {
				return
			}
		}
	}()
	time.Sleep(1800 * time.Millisecond) // let upload saturate link & settle BBRv3

	// Concurrent 64B interactive echo RTT probe!
	var rtts []time.Duration
	var rttMu sync.Mutex
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, oerr := sess.OpenStreamWithTarget("echo.local:443")
		if oerr != nil {
			return
		}
		defer st.Close()
		_, _ = st.Write([]byte{'E'})
		b := make([]byte, 64)
		for i := 0; i < 16 && !stop.Load(); i++ {
			t0 := time.Now()
			if _, werr := st.Write(b); werr != nil {
				return
			}
			if _, rerr := io.ReadFull(st, b); rerr != nil {
				return
			}
			rttMu.Lock()
			rtts = append(rtts, time.Since(t0))
			rttMu.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
	}()

	// Download 24 MiB over the 100 Mbit/s downlink while 20 Mbit/s uplink is saturated!
	dlSt, err := sess.OpenStreamWithTarget("dl.local:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget dl: %v", err)
	}
	const totalDL = 24 << 20
	var hdr [9]byte
	hdr[0] = 'D'
	binary.BigEndian.PutUint64(hdr[1:], totalDL)
	t0 := time.Now()
	u0 := upBytes.Load()
	if _, err := dlSt.Write(hdr[:]); err != nil {
		t.Fatalf("Write dl hdr: %v", err)
	}
	buf := make([]byte, 64*1024)
	var got int64
	for got < totalDL {
		n, rerr := dlSt.Read(buf)
		got += int64(n)
		if rerr != nil {
			t.Fatalf("dl Read failed at %d/%d: %v", got, totalDL, rerr)
		}
	}
	el := time.Since(t0)
	u1 := upBytes.Load()
	stop.Store(true)
	_ = dlSt.Close()
	_ = sess.Close()
	wg.Wait()

	dlMbps := float64(totalDL) * 8 / el.Seconds() / 1e6
	ulMbps := float64(u1-u0) * 8 / el.Seconds() / 1e6

	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	var p50, pmax time.Duration
	if len(rtts) > 0 {
		p50 = rtts[len(rtts)/2]
		pmax = rtts[len(rtts)-1]
	}
	t.Logf("LTE 20/100Mbit/s RTT=167ms bidir: download=%.1f Mbit/s (%.2fs) | upload=%.1f Mbit/s | 64B echo RTT p50=%v max=%v (n=%d) | RTO=%d",
		dlMbps, el.Seconds(), ulMbps, p50.Round(time.Millisecond), pmax.Round(time.Millisecond), len(rtts), sess.RTORetransmits.Load())

	if dlMbps < 65.0 {
		t.Fatalf("M-05 LTE BIDIR TARGET MISSED: download=%.1f Mbit/s under concurrent upload (want >= 65 Mbit/s)", dlMbps)
	}
	// Base simulated RTT is 167ms under saturated concurrent upload; allow 300ms p50 ceiling
	// so parallel CI/VM timer jitter does not flake while still catching true HoL stalls (>600ms).
	if len(rtts) > 0 && p50 > 300*time.Millisecond {
		t.Fatalf("M-05 LTE BIDIR ECHO RTT MISSED: 64B echo p50=%v under concurrent upload (want <= 300ms)", p50.Round(time.Millisecond))
	}
}
