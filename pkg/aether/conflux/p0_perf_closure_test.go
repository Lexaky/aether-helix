package conflux

import (
	"bytes"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// =============================================================================
// P0-1a: legBBRv3 App-Limited & Stall-Limited STARTUP Regression + Window Defaults
// =============================================================================

func TestP01aBBRv3AppLimitedAndStallLimitedStartupPreservation(t *testing.T) {
	nowNs := time.Now().UnixNano()
	const rttUs = int64(155_000) // 155 ms WAN RTT
	const roundNs = int64(160_000_000)

	bbr := newLegBBRv3WithMeasured(rttUs, true, nowNs)
	if bbr.State() != BBRStartup {
		t.Fatalf("initial state=%v, want STARTUP", bbr.State())
	}
	if got := bbr.BulkInflightCapBytes(); got != 1024*1024 {
		t.Fatalf("bbrv3WANInitBulk=%d, want 1 MiB (%d)", got, 1024*1024)
	}

	// Anchor initial idleGap on first ACK (matches WAN leg cold start).
	tNs := nowNs + roundNs
	bbr.OnAck(4096, rttUs, 0, false, tNs)

	// 1. Six consecutive app-limited small HTTP responses (48 KiB each, inflight=0):
	// MUST NOT lock bwMeasured=true, MUST NOT collapse curBdp/bulkCap to 256 KiB, MUST stay in BBRStartup!
	for r := 0; r < 6; r++ {
		tNs += roundNs
		bbr.OnAck(48*1024, rttUs, 0, false, tNs)
		if bbr.BwMeasured() {
			t.Fatalf("round %d: app-limited 48 KiB sample prematurely set bwMeasured=true (btlBw=%d)", r, bbr.BtlBwBps())
		}
		if bbr.State() != BBRStartup {
			t.Fatalf("round %d: app-limited small responses exited BBRStartup -> %v", r, bbr.State())
		}
		if capB := bbr.BulkInflightCapBytes(); capB < bbrv3WANInitBulk {
			t.Fatalf("round %d: bulkInflightCap collapsed to %d (< %d)", r, capB, bbrv3WANInitBulk)
		}
	}

	// 2. First genuine bulk round (>= 256 KiB delivered): flips bwMeasured=true and establishes baseline.
	tNs += roundNs
	bbr.OnAck(320*1024, rttUs, 512*1024, false, tNs)
	if !bbr.BwMeasured() {
		t.Fatal("expected genuine 320 KiB bulk round to set bwMeasured=true")
	}
	if bbr.State() != BBRStartup {
		t.Fatalf("first genuine bulk round should stay in BBRStartup, got %v", bbr.State())
	}
	measuredBw := bbr.BtlBwBps()
	if measuredBw <= 0 {
		t.Fatalf("expected positive measured btlBwBps, got %d", measuredBw)
	}

	// 3. Five consecutive under-filled pacing-stalled rounds (inflight < curBdp/2 with MarkStall):
	// MUST NOT increment fullBwCount or exit BBRStartup, and MUST NOT collapse btlBwBps!
	for r := 0; r < 5; r++ {
		bbr.MarkStall(tNs + roundNs/2)
		tNs += roundNs
		bbr.OnAck(260*1024, rttUs, 64*1024, false, tNs)
		if bbr.State() != BBRStartup {
			t.Fatalf("stalled under-filled round %d exited BBRStartup -> %v", r, bbr.State())
		}
	}

	// 4. Five consecutive post-measurement app-limited rounds (inflight=0 < curBdp/2, delivered=48 KiB < 256 KiB):
	// MUST NOT increment fullBwCount or exit BBRStartup!
	for r := 0; r < 5; r++ {
		tNs += roundNs
		bbr.OnAck(48*1024, rttUs, 0, false, tNs)
		if bbr.State() != BBRStartup {
			t.Fatalf("post-measurement app-limited round %d exited BBRStartup -> %v", r, bbr.State())
		}
		if bbr.BtlBwBps() < measuredBw {
			t.Fatalf("app-limited round %d dragged btlBwBps down: %d < %d", r, bbr.BtlBwBps(), measuredBw)
		}
	}

	// 5. Three genuine non-stalled, non-app-limited flat-bandwidth probing rounds cleanly exit BBRStartup!
	for r := 0; r < 3; r++ {
		tNs += roundNs
		bbr.OnAck(320*1024, rttUs, 400*1024, false, tNs)
	}
	if bbr.State() != BBRProbeBWCruise {
		t.Fatalf("expected clean exit from BBRStartup to BBRProbeBWCruise after 3 genuine flat rounds, got %v", bbr.State())
	}

	// 6. Verify desktop defaultStreamReceiveWindow=4 MiB vs LowMemoryMode=2 MiB (Android RSS neutral!).
	if defaultStreamReceiveWindow != 4*1024*1024 {
		t.Fatalf("defaultStreamReceiveWindow=%d, want 4 MiB", defaultStreamReceiveWindow)
	}
	desktopCfg := DefaultMultiPathConfig().withDefaults()
	if desktopCfg.StreamReceiveWindow != 4*1024*1024 {
		t.Fatalf("desktop StreamReceiveWindow=%d, want 4 MiB", desktopCfg.StreamReceiveWindow)
	}
	lowFromZero := (SessionConfig{LowMemoryMode: true}).withDefaults()
	if lowFromZero.StreamReceiveWindow != 2*1024*1024 {
		t.Fatalf("LowMemoryMode zero-config StreamReceiveWindow=%d, want 2 MiB", lowFromZero.StreamReceiveWindow)
	}
	lowFromDefault := DefaultMultiPathConfig()
	lowFromDefault.LowMemoryMode = true
	lowFromDefault = lowFromDefault.withDefaults()
	if lowFromDefault.StreamReceiveWindow != 2*1024*1024 {
		t.Fatalf("LowMemoryMode from DefaultMultiPathConfig StreamReceiveWindow=%d, want 2 MiB", lowFromDefault.StreamReceiveWindow)
	}

	// 7. Verify checkBulkCapacity() behavior (MF-2):
	//    - Full txQueue reflects downstream bottleneck saturation -> does NOT call MarkStall().
	//    - Pacing skip during BBRStartup does NOT call MarkStall() (so Startup plateaus still converge).
	//    - Pacing skip outside BBRStartup (e.g. ProbeBWCruise) DOES call MarkStall().
	var sid [16]byte
	sid[0] = 0x1A
	s := newSession(sid, false, "p01a-stall-check", helix_crypto.Options{DisableSPQR: true}, DefaultMultiPathConfig(), nil)
	defer s.Close()

	leg := newActiveLeg(1, nil, "direct", false, time.Now(), time.Time{}, rttUs, false)
	defer leg.closeDone()
	leg.inflightBytes.Store(128 * 1024)
	leg.txQueueBytes.Store(leg.bbr.LegQueueCapBytes() + 1024) // txQueue full!
	s.legMu.Lock()
	s.legs = []*activeLeg{leg}
	s.publishLegsSnapLocked()
	s.legMu.Unlock()

	if ready, _, _ := s.checkBulkCapacity(); ready {
		t.Fatal("expected checkBulkCapacity ready=false when txQueue >= LegQueueCapBytes")
	}
	if leg.bbr.lastStallNs.Load() != 0 {
		t.Fatal("txQueue saturation must NOT call MarkStall() (otherwise bandwidth drops freeze btlBwBps)")
	}

	// Pacing skip during BBRStartup must NOT call MarkStall().
	leg.bbr.lastStallNs.Store(0)
	leg.txQueueBytes.Store(0)
	leg.inflightBytes.Store(0)
	leg.bbr.bwMeasuredAtomic.Store(true)
	leg.bbr.minRTTAtomic.Store(rttUs)
	leg.bbr.stateAtomic.Store(uint32(BBRStartup))
	leg.pacingNextNs.Store(time.Now().Add(30 * time.Millisecond).UnixNano())
	if ready, waitDur, _ := s.checkBulkCapacity(); ready || waitDur <= 0 {
		t.Fatalf("expected pacing throttle ready=false waitDur>0, got ready=%v waitDur=%v", ready, waitDur)
	}
	if leg.bbr.lastStallNs.Load() != 0 {
		t.Fatal("BBRStartup pacing skip must NOT call MarkStall()")
	}

	// Pacing skip during ProbeBWCruise DOES call MarkStall().
	leg.bbr.stateAtomic.Store(uint32(BBRProbeBWCruise))
	if ready, waitDur, _ := s.checkBulkCapacity(); ready || waitDur <= 0 {
		t.Fatalf("expected ProbeBWCruise pacing throttle ready=false waitDur>0, got ready=%v waitDur=%v", ready, waitDur)
	}
	if leg.bbr.lastStallNs.Load() == 0 {
		t.Fatal("expected ProbeBWCruise pacing skip to call MarkStall()")
	}
}

func TestP01aMF1SlowCellular2MbpsMeasuresAndPaces(t *testing.T) {
	nowNs := time.Now().UnixNano()
	const rttUs = int64(80_000) // 80 ms LTE RTT; at 2 Mbps (250 KB/s) 1-RTT BDP is only 20 KiB!
	const roundNs = int64(85_000_000)

	bbr := newLegBBRv3WithMeasured(rttUs, true, nowNs)
	tNs := nowNs + roundNs
	bbr.OnAck(4096, rttUs, 512*1024, false, tNs) // anchor initial idleGap

	// Sustained bulk backlog (inflight >= 256 KiB) delivering 20 KiB/round (~2 Mbps):
	// MUST measure bandwidth promptly instead of staying permanently unmeasured at 1 MiB bulkCap!
	tNs += roundNs
	bbr.OnAck(20*1024, rttUs, 512*1024, false, tNs)
	if !bbr.BwMeasured() {
		t.Fatal("MF-1 regression: 2 Mbps LTE bulk round (20 KiB delivered, 512 KiB inflight) stayed bwMeasured=false")
	}
	if got := bbr.BtlBwBps(); got < 150*1024 || got > 400*1024 {
		t.Fatalf("expected ~250 KB/s measured btlBwBps on 2 Mbps LTE, got %d B/s", got)
	}
	for r := 0; r < 3; r++ {
		tNs += roundNs
		bbr.OnAck(20*1024, rttUs, 256*1024, false, tNs)
	}
	if bbr.State() == BBRStartup {
		t.Fatalf("expected 2 Mbps LTE leg to exit BBRStartup cleanly after 3 plateau rounds, still %v", bbr.State())
	}
	if capB := bbr.BulkInflightCapBytes(); capB > 512*1024 {
		t.Fatalf("expected bounded bulkCap on 2 Mbps LTE (no 1-4 MiB bufferbloat), got %d", capB)
	}
}

func TestP01aMF2BandwidthDrop100To10MbpsAndPacedStartupExit(t *testing.T) {
	nowNs := time.Now().UnixNano()
	const rttUs = int64(50_000) // 50 ms RTT
	const roundNs = int64(55_000_000)

	bbr := newLegBBRv3WithMeasured(rttUs, true, nowNs)
	tNs := nowNs + roundNs
	bbr.OnAck(4096, rttUs, 600*1024, false, tNs) // anchor initial idleGap

	// Ramp at ~100 Mbps (~680 KiB / 55ms), establish baseline, and exit Startup despite saturated pacing.
	for r := 0; r < 5; r++ {
		bbr.MarkStall(tNs + roundNs/2) // simulate worst-case pacing marks with saturated inflight
		tNs += roundNs
		bbr.OnAck(680*1024, rttUs, 800*1024, false, tNs)
	}
	if bbr.State() == BBRStartup {
		t.Fatalf("MF-2 regression: saturated Startup plateau failed to exit BBRStartup")
	}
	highBw := bbr.BtlBwBps()
	if highBw < 8*1024*1024 {
		t.Fatalf("expected >=8 MB/s peak measured bandwidth, got %d", highBw)
	}

	// Capacity drops 10x to ~10 Mbps (~70 KiB / 55ms) with saturated inflight (>= curBdp/2) and pacing marks:
	// Over bbrv3BWWindowSize (10) rounds, btlBwBps MUST adapt downward instead of freezing at 100 Mbps!
	for r := 0; r < bbrv3BWWindowSize+2; r++ {
		bbr.MarkStall(tNs + roundNs/2)
		tNs += roundNs
		curBdp := bbr.BtlBwBps() * rttUs / 1_000_000
		inflight := curBdp
		if inflight < 512*1024 {
			inflight = 512 * 1024
		}
		bbr.OnAck(70*1024, rttUs, inflight, false, tNs)
	}
	lowBw := bbr.BtlBwBps()
	if lowBw > 3*1024*1024 {
		t.Fatalf("MF-2 regression: btlBwBps stayed frozen at %d B/s after 100->10 Mbps drop (high=%d)", lowBw, highBw)
	}
}

// =============================================================================
// P0-1b: LW-MTS Interactive Opening & Heterogeneous Carrier / Tight RTT Gating
// =============================================================================

func TestP01bLWMTSInteractiveAndHeterogeneousCarrierGating(t *testing.T) {
	now := time.Now()

	makeSess := func(leg1Carrier string, leg1RTT int64, leg2Carrier string, leg2RTT int64) (*Session, *activeLeg, *activeLeg) {
		l1 := newActiveLeg(1, nil, leg1Carrier, false, now, now.Add(time.Hour), leg1RTT, false)
		l1.ewmaRTTUs.Store(leg1RTT)
		l1.confirmedRx.Store(true)
		l2 := newActiveLeg(2, nil, leg2Carrier, false, now, now.Add(time.Hour), leg2RTT, false)
		l2.ewmaRTTUs.Store(leg2RTT)
		l2.confirmedRx.Store(true)
		s := &Session{
			legs: []*activeLeg{l1, l2},
			cfg:  SessionConfig{FrontSplitFrames: 30},
		}
		s.lwmtsBaseSeed = 0x123456789ABCDEF1
		return s, l1, l2
	}

	// 1. Interactive openings (cmdSYN and cmdSYNData) MUST NEVER be LW-MTS split onto slower leg2!
	sSyn, l1, l2 := makeSess("direct", 30_000, "direct", 65_000)
	defer l1.closeDone()
	defer l2.closeDone()
	for i := uint32(1); i <= 40; i++ {
		fSyn := muxFrame{cmd: cmdSYN, streamID: i*2 + 1, streamSeq: 1, payload: []byte("example.com:443")}
		fSynData := muxFrame{cmd: cmdSYNData, streamID: i*2 + 101, streamSeq: 1, payload: make([]byte, 300)}
		sSyn.legMu.Lock()
		if got := sSyn.pickLegLWMTSSplitLocked(fSyn, 30_000); got != nil {
			sSyn.legMu.Unlock()
			t.Fatalf("LW-MTS split cmdSYN onto leg %d (must return nil!)", got.id)
		}
		if got := sSyn.pickLegLWMTSSplitLocked(fSynData, 30_000); got != nil {
			sSyn.legMu.Unlock()
			t.Fatalf("LW-MTS split cmdSYNData onto leg %d (must return nil!)", got.id)
		}
		sSyn.legMu.Unlock()
		if picked := sSyn.pickLegBLEST(fSynData); picked == nil || picked.id != l1.id {
			t.Fatalf("cmdSYNData routed to leg %v instead of fastest 30ms leg1", picked)
		}
	}

	// 2. Heterogeneous carriers (direct vs h2connect / xhttp / mail): LW-MTS MUST be gated OFF!
	for _, slowCarrier := range []string{"h2connect", "xhttp", "mail", "mail-imap"} {
		sHet, a1, a2 := makeSess("direct", 30_000, slowCarrier, 40_000)
		for sseq := uint32(1); sseq <= 30; sseq++ {
			f := muxFrame{cmd: cmdDATA, streamID: 7, streamSeq: sseq, payload: make([]byte, 1200)}
			sHet.legMu.Lock()
			got := sHet.pickLegLWMTSSplitLocked(f, 30_000)
			sHet.legMu.Unlock()
			if got != nil {
				a1.closeDone()
				a2.closeDone()
				t.Fatalf("LW-MTS split direct -> %s heterogeneous carrier (got leg %d, want nil)", slowCarrier, got.id)
			}
		}
		a1.closeDone()
		a2.closeDone()
	}

	// 3. Tightened RTT ceiling max(2.5*minRTT, minRTT+50ms):
	//    - 30ms vs 90ms (> 80ms ceiling) -> gated OFF!
	//    - 10ms vs 70ms (> 60ms ceiling) -> gated OFF!
	for _, pair := range [][2]int64{{30_000, 90_000}, {10_000, 70_000}} {
		sRtt, a1, a2 := makeSess("direct", pair[0], "direct", pair[1])
		for sseq := uint32(1); sseq <= 30; sseq++ {
			f := muxFrame{cmd: cmdDATA, streamID: 9, streamSeq: sseq, payload: make([]byte, 1200)}
			sRtt.legMu.Lock()
			got := sRtt.pickLegLWMTSSplitLocked(f, pair[0])
			sRtt.legMu.Unlock()
			if got != nil {
				a1.closeDone()
				a2.closeDone()
				t.Fatalf("LW-MTS split %dus vs %dus past tightened RTT ceiling (got leg %d, want nil)", pair[0], pair[1], got.id)
			}
		}
		a1.closeDone()
		a2.closeDone()
	}

	// 4. Homogeneous carriers (direct+direct, direct+direct-tlsrec, empty+empty) at 30ms vs 65ms
	//    MUST preserve exact LW-MTS [30%..50%] leg-2 share!
	for _, cp := range [][2]string{{"direct", "direct"}, {"direct", "direct-tlsrec"}, {"", ""}} {
		sHom, a1, a2 := makeSess(cp[0], 30_000, cp[1], 65_000)
		leg2Count := 0
		for sseq := uint32(1); sseq <= 30; sseq++ {
			f := muxFrame{cmd: cmdDATA, streamID: 11, streamSeq: sseq, payload: make([]byte, 1200)}
			picked := sHom.pickLegBLEST(f)
			if picked != nil && picked.id == a2.id {
				leg2Count++
			}
		}
		share := float64(leg2Count) / 30.0 * 100.0
		a1.closeDone()
		a2.closeDone()
		if share < 30.0 || share > 50.0 {
			t.Fatalf("homogeneous (%q,%q) 30ms vs 65ms leg2 share=%.1f%% (%d/30), want [30%%..50%%]", cp[0], cp[1], share, leg2Count)
		}
	}
}

// =============================================================================
// P0-1c: Phase-Aware B2 ACK Cadence (Startup 64 KiB/30ms vs Steady 256 KiB/90ms)
// =============================================================================

func TestP01cPhaseAwareB2ACKCadenceAndIdleSilence(t *testing.T) {
	beforeBufs := PooledBufInUse()
	var sid [16]byte
	sid[0] = 0x1C
	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	s := newSession(sid, false, "p01c-b2-ack-psk", helix_crypto.Options{DisableSPQR: true}, cfg, nil)
	defer s.Close()

	now := time.Now()
	al := newActiveLeg(1, nil, "direct", false, now, time.Time{}, 150_000, false)
	defer al.closeDone()
	s.legMu.Lock()
	s.legs = []*activeLeg{al}
	s.publishLegsSnapLocked()
	s.legMu.Unlock()

	// 1. Startup phase: leg in BBRStartup & rxTotalPayloadBytes < 2 MiB -> 64 KiB threshold!
	if !s.inStartupACKPhase() {
		t.Fatal("expected inStartupACKPhase() == true for fresh BBRStartup leg with rx < 2 MiB")
	}
	if th := s.ackByteThreshold(); th != 64*1024 {
		t.Fatalf("startup ackByteThreshold=%d, want 64 KiB", th)
	}

	// Open stream 2 (server-initiated peer stream on client session) so deliverFramePerStream accepts cleanly.
	s.deliverFramePerStream(muxFrame{cmd: cmdSYN, streamID: 2, streamSeq: 1, seq: 1})
	s.rxMu.Lock()
	s.rxNext = 2
	s.rxMu.Unlock()
	s.rxNextAtomic.Store(1)
	s.ackDirty.Store(false)
	s.rxBytesSinceAck.Store(0)
	s.rxSinceAck.Store(0)

	// Drain any queued ctrl frames first.
	var drainBuf [16]muxFrame
	for n := al.tryPopBatch(drainBuf[:]); n > 0; n = al.tryPopBatch(drainBuf[:]) {
		for i := 0; i < n; i++ {
			drainBuf[i].release()
		}
	}

	// Feed 4 x 16 KiB = 64 KiB in-order frames -> MUST emit standalone cmdACK immediately at 64 KiB!
	for i := 0; i < 4; i++ {
		pay, pb := allocPooledPayload(16 * 1024)
		s.ingestReceivedFrame(muxFrame{
			cmd:       cmdDATA,
			streamID:  2,
			streamSeq: uint32(i + 2),
			seq:       uint64(i + 2),
			payload:   pay,
			pb:        pb,
		}, false)
	}
	if got := al.ctrlQueueLen.Load(); got < 1 {
		t.Fatalf("startup phase: expected standalone cmdACK enqueued after 64 KiB, ctrlQueueLen=%d", got)
	}
	// Drain queued ACK
	for n := al.tryPopBatch(drainBuf[:]); n > 0; n = al.tryPopBatch(drainBuf[:]) {
		for i := 0; i < n; i++ {
			drainBuf[i].release()
		}
	}
	// Drain stream RX chunks so stream hard cap is never hit.
	st2, err := s.AcceptStream()
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	tmp := make([]byte, 64*1024)
	if _, err := io.ReadFull(st2, tmp); err != nil {
		t.Fatalf("ReadFull startup 64KiB: %v", err)
	}
	// Drain any window updates from ReadFull.
	for n := al.tryPopBatch(drainBuf[:]); n > 0; n = al.tryPopBatch(drainBuf[:]) {
		for i := 0; i < n; i++ {
			drainBuf[i].release()
		}
	}

	// 2. Steady state (>= 2 MiB received): MUST flip to inStartupACKPhase()==false and 256 KiB threshold!
	// Use a dedicated ticker-free session struct for exact volume-threshold verification so
	// ackTickerLoop's asynchronous 90ms tick can never race with the 192 KiB < 256 KiB assertion.
	sVol := &Session{
		rxNext:            1,
		rxSeen:            make(map[uint64]struct{}),
		closed:            make(chan struct{}),
		streams:           map[uint32]*Stream{},
		maxSessionRxBytes: defaultMaxSessionRxDesktop,
	}
	sVol.rxSessionWindow.Store(defaultSessionReceiveWindow)
	volLeg := newActiveLeg(2, nil, "direct", false, now, time.Time{}, 150_000, false)
	defer volLeg.closeDone()
	sVol.legs = []*activeLeg{volLeg}
	sVol.publishLegsSnapLocked()
	sVol.rxTotalPayloadBytes.Store(2 * 1024 * 1024)
	if sVol.inStartupACKPhase() {
		t.Fatal("expected inStartupACKPhase() == false once rxTotalPayloadBytes >= 2 MiB")
	}
	if th := sVol.ackByteThreshold(); th != 256*1024 {
		t.Fatalf("steady-state ackByteThreshold=%d, want 256 KiB (cwnd=4 MiB)", th)
	}

	// Feed 12 x 16 KiB = 192 KiB (< 256 KiB) -> MUST NOT trigger volume standalone ACK yet!
	for i := 0; i < 12; i++ {
		pay, pb := allocPooledPayload(16 * 1024)
		sVol.ingestReceivedFrame(muxFrame{
			cmd:       cmdDATA,
			streamID:  0,
			streamSeq: uint32(i + 1),
			seq:       uint64(i + 1),
			payload:   pay,
			pb:        pb,
		}, false)
	}
	if got := volLeg.ctrlQueueLen.Load(); got != 0 {
		t.Fatalf("steady state: expected 0 volume ACKs after 192 KiB (< 256 KiB), got ctrlQueueLen=%d", got)
	}
	// Feed 4 more x 16 KiB (cumulative 256 KiB) -> MUST emit standalone cmdACK now!
	for i := 0; i < 4; i++ {
		pay, pb := allocPooledPayload(16 * 1024)
		sVol.ingestReceivedFrame(muxFrame{
			cmd:       cmdDATA,
			streamID:  0,
			streamSeq: uint32(i + 13),
			seq:       uint64(i + 13),
			payload:   pay,
			pb:        pb,
		}, false)
	}
	nAck := volLeg.tryPopBatch(drainBuf[:])
	sawAck := false
	for i := 0; i < nAck; i++ {
		if drainBuf[i].cmd == cmdACK {
			sawAck = true
		}
		drainBuf[i].release()
	}
	if !sawAck {
		t.Fatalf("steady state: expected standalone cmdACK at 256 KiB, popped %d ctrl frames without cmdACK", nAck)
	}

	// 3. Dynamic cwnd scaling in steady state: small 1 MiB cwnd -> clamp(1MiB/16, 64KiB, 256KiB) = 64 KiB.
	volLeg.bbr.cwndBytes.Store(1024 * 1024)
	if th := sVol.ackByteThreshold(); th != 64*1024 {
		t.Fatalf("constrained steady-state cwnd=1MiB ackByteThreshold=%d, want 64 KiB", th)
	}
	volLeg.bbr.cwndBytes.Store(bbrv3InitCwnd)

	// 4. Post-startup leg (BBRProbeBWCruise + bwMeasured) returns inStartupACKPhase()==false even if rx < 2 MiB.
	sVol.rxTotalPayloadBytes.Store(100 * 1024)
	volLeg.bbr.stateAtomic.Store(uint32(BBRProbeBWCruise))
	volLeg.bbr.bwMeasuredAtomic.Store(true)
	if sVol.inStartupACKPhase() {
		t.Fatal("expected inStartupACKPhase() == false once leg exited BBRStartup and measured BW")
	}
	volLeg.closeDone()

	// 5. Verify startup 30ms timer ACK cadence fires faster than 90ms when ackDirty is set!
	al.bbr.stateAtomic.Store(uint32(BBRStartup))
	al.bbr.bwMeasuredAtomic.Store(false)
	s.ackDirty.Store(true)
	s.wakeAckLoop()
	t0 := time.Now()
	gotTimerAck := false
	for time.Since(t0) < 85*time.Millisecond {
		if al.ctrlQueueLen.Load() > 0 {
			gotTimerAck = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !gotTimerAck {
		t.Fatal("startup phase: expected 30ms timer ACK (< 85ms), but no ACK fired")
	}
	for n := al.tryPopBatch(drainBuf[:]); n > 0; n = al.tryPopBatch(drainBuf[:]) {
		for i := 0; i < n; i++ {
			drainBuf[i].release()
		}
	}

	// 6. Clean teardown & strict 0 idle wakeups check + 0 pooledBuf leaks.
	_ = st2.Close()
	s.txMu.Lock()
	s.unacked.clearRelease()
	s.unackedLen.Store(0)
	s.pendingP0.clearRelease()
	s.pendingOut.clearRelease()
	s.txMu.Unlock()
	s.ackDirty.Store(false)
	s.winSyncNeeded.Store(false)
	s.sessWinSyncRetries.Store(0)
	time.Sleep(50 * time.Millisecond)

	if !s.isCompletelyIdle() {
		t.Fatalf("expected session completely idle, streams=%d unacked=%d ackDirty=%v",
			s.activeStreamCount.Load(), s.unackedLen.Load(), s.ackDirty.Load())
	}
	wakeBefore := s.AckTickerWakeups.Load()
	time.Sleep(220 * time.Millisecond)
	if delta := s.AckTickerWakeups.Load() - wakeBefore; delta > 0 {
		t.Fatalf("DPI-P0-1/M-11 regression: idle AckTickerWakeups=%d in 220ms (want 0)", delta)
	}

	_ = s.Close()
	al.closeDone()
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got != beforeBufs {
		t.Fatalf("PooledBufInUse leaked in P0-1c test: before=%d after=%d", beforeBufs, got)
	}
}

// =============================================================================
// P1-1c: Partial cmdDATA Frame Coalescing (Exact Refcounting, Zero Gap, -race)
// =============================================================================

func TestP11cPartialCmdDataCoalescingAndZeroLeak(t *testing.T) {
	beforeBufs := PooledBufInUse()

	// Part 1: Deterministic coalescing unit test with txPumpLoop WAN-gated so pendingOut holds frames!
	var sid [16]byte
	sid[0] = 0x1E
	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	cfg.EnableSTORM = true
	s := newSession(sid, false, "p11c-coalesce-psk", helix_crypto.Options{DisableSPQR: true}, cfg, nil)

	// Install one saturated WAN leg + wanBulkGate=true so txPumpLoop leaves bulk frames in pendingOut.
	now := time.Now()
	satLeg := newActiveLeg(1, nil, "direct", false, now, time.Time{}, 150_000, false)
	satLeg.inflightBytes.Store(satLeg.bbr.BulkInflightCapBytes() + 65536)
	s.legMu.Lock()
	s.legs = []*activeLeg{satLeg}
	s.publishLegsSnapLocked()
	s.legMu.Unlock()
	s.wanBulkGate.Store(true)

	st := newStream(s, 1, "", false)
	st.txNextSeq = 4 // past P0 streamSeq<=3 so plain cmdDATA goes into pendingOut
	st.txSeqHint.Store(4)
	s.stMu.Lock()
	s.streams[1] = st
	s.activeStreamCount.Store(1)
	s.stMu.Unlock()

	// Enqueue 10 consecutive plain 1400 B cmdDATA frames -> ALL 10 MUST coalesce into 1 single 14,000 B frame!
	var expected bytes.Buffer
	for i := 0; i < 10; i++ {
		chunk, pb := allocPooledPayload(1400)
		for j := range chunk {
			chunk[j] = byte((i*31 + j) & 0xFF)
		}
		expected.Write(chunk)
		if err := s.enqueueReliableForStreamOpt(st, cmdDATA, chunk, pb, false, 0); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	s.txMu.Lock()
	pOutLen := s.pendingOut.len()
	unackedLen := s.unacked.len()
	tail := s.pendingOut.tailPtr()
	var tailPayload []byte
	var tailSeq uint64
	var tailSSeq uint32
	var tailRefs int32
	var unackedPayload []byte
	if tail != nil {
		tailPayload = append([]byte(nil), tail.payload...)
		tailSeq = tail.seq
		tailSSeq = tail.streamSeq
		if tail.pb != nil {
			tailRefs = tail.pb.refs.Load()
		}
		if e := s.unacked.bySeq(tail.seq); e != nil {
			unackedPayload = append([]byte(nil), e.frame.payload...)
		}
	}
	nextSessSeq := s.nextSeq
	s.txMu.Unlock()

	st.txMu.Lock()
	nextStreamSeq := st.txNextSeq
	st.txMu.Unlock()

	if pOutLen != 1 || unackedLen != 1 {
		t.Fatalf("P1-1c FAILURE: 10x1400B writes produced pendingOut=%d unacked=%d (want 1/1 coalesced!)", pOutLen, unackedLen)
	}
	if tailSeq != 1 || nextSessSeq != 2 {
		t.Fatalf("P1-1c FAILURE: session seq not contiguous (tailSeq=%d nextSeq=%d, want 1/2)", tailSeq, nextSessSeq)
	}
	if tailSSeq != 4 || nextStreamSeq != 5 {
		t.Fatalf("P1-1c FAILURE: streamSeq not contiguous (tailSSeq=%d txNextSeq=%d, want 4/5)", tailSSeq, nextStreamSeq)
	}
	if tailRefs != 2 {
		t.Fatalf("P1-1c REFCOUNT BUG: expected tail.pb.refs==2 (pendingOut+unacked), got %d", tailRefs)
	}
	if !bytes.Equal(tailPayload, expected.Bytes()) || !bytes.Equal(unackedPayload, expected.Bytes()) {
		t.Fatalf("P1-1c DATA CORRUPTION: coalesced len=(%d,%d) want %d", len(tailPayload), len(unackedPayload), expected.Len())
	}

	// Next 3000 B chunk (14000 + 3000 = 17000 > maxMuxPayload=15750) MUST start a 2nd frame cleanly!
	cOver, pbOver := allocPooledPayload(3000)
	if err := s.enqueueReliableForStreamOpt(st, cmdDATA, cOver, pbOver, false, 0); err != nil {
		t.Fatalf("enqueue overflow chunk: %v", err)
	}
	s.txMu.Lock()
	if s.pendingOut.len() != 2 || s.unacked.len() != 2 {
		s.txMu.Unlock()
		t.Fatalf("expected 2nd frame after exceeding maxMuxPayload, got pendingOut=%d unacked=%d", s.pendingOut.len(), s.unacked.len())
	}
	// Mark 2nd frame as already dispatched (legID=1) -> next chunk MUST NOT coalesce into it!
	t2 := s.pendingOut.tailPtr()
	e2 := s.unacked.bySeq(t2.seq)
	e2.legID = 1
	s.txMu.Unlock()

	cNoMerge, pbNoMerge := allocPooledPayload(1000)
	if err := s.enqueueReliableForStreamOpt(st, cmdDATA, cNoMerge, pbNoMerge, false, 0); err != nil {
		t.Fatalf("enqueue after dispatched: %v", err)
	}
	s.txMu.Lock()
	if s.pendingOut.len() != 3 {
		s.txMu.Unlock()
		t.Fatalf("P1-1c SAFETY VIOLATION: coalesced into already-dispatched (legID!=0) frame! pendingOut=%d", s.pendingOut.len())
	}
	// Mark 3rd frame as requeued -> next chunk MUST NOT coalesce into it!
	t3 := s.pendingOut.tailPtr()
	s.unacked.bySeq(t3.seq).requeued = true
	s.txMu.Unlock()

	cAfterReq, pbAfterReq := allocPooledPayload(1000)
	if err := s.enqueueReliableForStreamOpt(st, cmdDATA, cAfterReq, pbAfterReq, false, 0); err != nil {
		t.Fatalf("enqueue after requeued: %v", err)
	}
	s.txMu.Lock()
	if s.pendingOut.len() != 4 {
		s.txMu.Unlock()
		t.Fatalf("P1-1c SAFETY VIOLATION: coalesced into requeued frame! pendingOut=%d", s.pendingOut.len())
	}
	s.txMu.Unlock()

	// earlyFlush=true MUST NOT coalesce into pendingOut tail!
	cEarly, pbEarly := allocPooledPayload(500)
	if err := s.enqueueReliableForStreamOpt(st, cmdDATA, cEarly, pbEarly, true, 0); err != nil {
		t.Fatalf("enqueue earlyFlush: %v", err)
	}
	s.txMu.Lock()
	if s.unacked.len() != 5 {
		s.txMu.Unlock()
		t.Fatalf("expected earlyFlush frame not to coalesce (unacked=%d, want 5)", s.unacked.len())
	}
	s.txMu.Unlock()

	_ = s.Close()
	satLeg.closeDone()

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got != beforeBufs {
		t.Fatalf("P1-1c POOLED BUFFER LEAK (unit): before=%d after=%d", beforeBufs, got)
	}

	// Part 2: Live end-to-end WAN transfer under -race with many 1400 B small writes across 4 streams!
	const psk = "p11c-live-wan-coalesce-psk"
	opts := helix_crypto.Options{DisableSPQR: true, DisableCellQuantize: true}
	liveCfg := DefaultMultiPathConfig()
	liveCfg.TargetLegs = 1
	liveCfg.MaxLegs = 1
	liveCfg.EnableMaybenot = false
	liveCfg.XMUX.Enabled = false

	reg := NewServerRegistryWithConfig(psk, opts, liveCfg, func(srvSt io.ReadWriteCloser) {
		defer srvSt.Close()
		_, _ = io.Copy(srvSt, srvSt)
	})
	defer reg.Close()

	cliEnd, srvEnd := newWANLink(25*time.Millisecond, 40e6/8, 40e6/8) // 50ms RTT WAN so pendingOut buffers!
	go func() { _ = reg.HandleCarrierLeg(srvEnd, "direct") }()

	liveSess, err := NewClientSessionWithConfig(psk, opts, liveCfg, func() (io.ReadWriteCloser, string, error) {
		return cliEnd, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}

	const numStreams = 4
	const writesPerStream = 120
	const writeSize = 1400
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for si := 0; si < numStreams; si++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lst, oerr := liveSess.OpenStream()
			if oerr != nil {
				errCh <- oerr
				return
			}
			defer lst.Close()
			payload := make([]byte, writesPerStream*writeSize)
			_, _ = rand.Read(payload)
			wDone := make(chan error, 1)
			go func() {
				for off := 0; off < len(payload); off += writeSize {
					if _, werr := lst.Write(payload[off : off+writeSize]); werr != nil {
						wDone <- werr
						return
					}
				}
				wDone <- nil
			}()
			got := make([]byte, len(payload))
			_ = lst.SetReadDeadline(time.Now().Add(8 * time.Second))
			if _, rerr := io.ReadFull(lst, got); rerr != nil {
				errCh <- rerr
				return
			}
			if werr := <-wDone; werr != nil {
				errCh <- werr
				return
			}
			if !bytes.Equal(payload, got) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("live coalescing stream failed: %v", e)
	}

	_ = liveSess.Close()
	_ = reg.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if got := PooledBufInUse(); got != beforeBufs {
		t.Fatalf("P1-1c POOLED BUFFER LEAK (live): before=%d after=%d", beforeBufs, got)
	}
}

// TestP01aE1SmallResponsesThen2MBDownloadWAN155ms reproduces the E1 regression scenario:
// 4 sequential 48 KiB app-limited HTTP-like responses followed by a 2 MiB download on a
// 155 ms RTT, 100 Mbit/s WAN link. Previously BBRv3 collapsed to 256 KiB bulk cap (~11 Mbps);
// with P0-1a + P0-1c it must stay uncollapsed and finish >= 30 Mbit/s with 0 pooledBuf leaks.
func TestP01aE1SmallResponsesThen2MBDownloadWAN155ms(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 155ms WAN emulation test in -short mode")
	}
	beforeBufs := PooledBufInUse()
	const psk = "p01a-e1-2mb-wan-155ms-psk"
	opts := helix_crypto.Options{DisableSPQR: true, StealthProfile: StealthProfileBalanced}
	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.EnableMaybenot = false
	cfg.XMUX.Enabled = false

	const smallRespBytes = 48 * 1024
	const bulkRespBytes = 2 * 1024 * 1024

	reg := NewServerRegistryWithConfig(psk, opts, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		var kind [1]byte
		if _, err := io.ReadFull(st, kind[:]); err != nil {
			return
		}
		rem := smallRespBytes
		if kind[0] == 'B' {
			rem = bulkRespBytes
		}
		buf := make([]byte, 32*1024)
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

	const ow = 77500 * time.Microsecond // 155 ms RTT
	const linkBps = 100e6 / 8           // 100 Mbit/s
	cliEnd, srvEnd := newWANLink(ow, linkBps, linkBps)
	go func() { _ = reg.HandleCarrierLeg(srvEnd, "direct") }()

	sess, err := NewClientSessionWithConfig(psk, opts, cfg, func() (io.ReadWriteCloser, string, error) {
		return cliEnd, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}

	// 1. Perform 4 small 48 KiB app-limited HTTP responses (separated by 1 RTT each).
	smallBuf := make([]byte, smallRespBytes)
	for i := 0; i < 4; i++ {
		st, oerr := sess.OpenStreamWithTarget("e1-small.local:443")
		if oerr != nil {
			t.Fatalf("small OpenStream %d: %v", i, oerr)
		}
		if _, werr := st.Write([]byte{'S'}); werr != nil {
			_ = st.Close()
			t.Fatalf("small Write %d: %v", i, werr)
		}
		if _, rerr := io.ReadFull(st, smallBuf); rerr != nil {
			_ = st.Close()
			t.Fatalf("small ReadFull %d: %v", i, rerr)
		}
		_ = st.Close()
	}

	// Confirm server leg stayed in BBRStartup and did NOT lock bwMeasured on 48 KiB small responses!
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	srvSess.legMu.Lock()
	if len(srvSess.legs) == 0 {
		srvSess.legMu.Unlock()
		t.Fatal("missing server leg")
	}
	srvLeg := srvSess.legs[0]
	srvState := srvLeg.bbr.State()
	srvMeasured := srvLeg.bbr.BwMeasured()
	srvBulkCap := srvLeg.bbr.BulkInflightCapBytes()
	srvSess.legMu.Unlock()
	if srvState != BBRStartup {
		t.Fatalf("E1 REGRESSION: server leg exited BBRStartup after 4x48 KiB responses (state=%v, measured=%v, bulkCap=%d)",
			srvState, srvMeasured, srvBulkCap)
	}
	if srvBulkCap < bbrv3WANInitBulk {
		t.Fatalf("E1 REGRESSION: server leg bulkCap collapsed to %d after 4x48 KiB responses", srvBulkCap)
	}

	// 2. Now download 2 MiB on the SAME warmed session!
	dlSt, err := sess.OpenStreamWithTarget("e1-2mb.local:443")
	if err != nil {
		t.Fatalf("OpenStream 2MB: %v", err)
	}
	t0 := time.Now()
	if _, err := dlSt.Write([]byte{'B'}); err != nil {
		_ = dlSt.Close()
		t.Fatalf("Write 2MB req: %v", err)
	}
	dlBuf := make([]byte, 64*1024)
	got := 0
	var ttfb time.Duration
	for got < bulkRespBytes {
		n, rerr := dlSt.Read(dlBuf)
		if got == 0 && n > 0 {
			ttfb = time.Since(t0)
		}
		got += n
		if rerr != nil {
			_ = dlSt.Close()
			t.Fatalf("Read 2MB failed at %d/%d: %v", got, bulkRespBytes, rerr)
		}
	}
	el := time.Since(t0)
	_ = dlSt.Close()

	mbps := float64(bulkRespBytes) * 8 / el.Seconds() / 1e6
	t.Logf("PASS E1 155ms 100Mbps (4x48KiB -> 2MiB DL): %.1f Mbit/s in %v (TTFB=%v, preDL state=%v bulkCap=%d KiB)",
		mbps, el.Round(time.Millisecond), ttfb.Round(time.Millisecond), srvState, srvBulkCap>>10)
	if mbps < 30.0 {
		t.Fatalf("E1 2MB DL REGRESSION: achieved only %.1f Mbit/s after small HTTP responses (want >= 30 Mbit/s)", mbps)
	}

	_ = sess.Close()
	_ = reg.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && PooledBufInUse() > beforeBufs {
		time.Sleep(10 * time.Millisecond)
	}
	if after := PooledBufInUse(); after != beforeBufs {
		t.Fatalf("E1 test pooledBuf leak: before=%d after=%d", beforeBufs, after)
	}
}
