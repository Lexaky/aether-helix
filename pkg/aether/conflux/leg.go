package conflux

import (
	"io"
	"proto-lab/pkg/aether/helix_crypto"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// SESSION (Flow Control + RTO + StallBreaker + XMUX + Maybenot-v2 + LW-MTS + BBRv3)
// =============================================================================

type LegDialFunc func() (io.ReadWriteCloser, string, error)

// MultiPathConfig is the exported v7.5 alias for SessionConfig.
type MultiPathConfig = SessionConfig

type SessionConfig struct {
	TargetLegs          int           // Base simultaneous active legs (default 1 under XMUX pacing!)
	MaxLegs             int           // Dynamic burst ceiling under sustained load (default 4)
	RotateInterval      time.Duration // Ephem-Legs max age before make-before-break rotation (XMUX uses 90-240s jitter)
	RotateBytes         int64         // Ephem-Legs max TX bytes per leg before rotation (default 128MB)
	EnableMaybenot      bool          // Ephemeral Maybenot-v2 / DAITA v2 probabilistic 4-8 state machine cover
	EnableSplitPath     bool          // Asymmetric Split-Path for control frames after LW-MTS front burst
	EnableSYNCoalesce   bool          // 3ms SYN+FirstData single-cell coalescing
	EnableCrossPathRLNC bool          // Adaptive Sliding-Window GF(2^8) RLNC parity on lossy legs
	EnableSTORM         bool          // STORM Dual-Plane P0/P1 + N20 First-16KB priority & proactive redundancy
	PQRefreshEvery      int           // Full 1-RTT ObfuKEM every N legs for Post-Compromise Security (default 5)

	// Stage 1 (v7.1) & Stage 2 (v7.2) additions:
	StealthProfile       string           // "balanced" (default, <=15% BWO, 0ms delay) or "daita-max" (~2.0-2.4x BWO)
	FrontSplitFrames     int              // LW-MTS: probabilistically split first K=20..40 frames per stream (default 30; <0 disables)
	StreamReceiveWindow  int              // AUD-05: per-stream credit receive window in bytes (default 4 MiB desktop / 2 MiB LowMemoryMode)
	SessionReceiveWindow int              // AUD-05: per-session aggregate receive window in bytes (default 16 MiB)
	RTOMin               time.Duration    // AUD-05: minimum RTO retransmission timer (default 300ms)
	PongTimeout          time.Duration    // AUD-05: PONG watchdog timeout working even for len(legs)==1 (default 8s)
	StallTimeout         time.Duration    // StallBreaker: silent stall trigger window (default 2s, 1.5-2.5s range)
	StallMinBytes        int64            // StallBreaker: min TX bytes on leg before stall triggers (default 8 KiB)
	StallMaxBytes        int64            // StallBreaker: upper bound for 16KB curtain classification (default 32 KiB)
	OnStall              func(StallEvent) // StallBreaker callback for core escalation to desync/SNI switch
	XMUX                 XMUXConfig       // Anti-Siberian XMUX pacing config
	IdleContractAfter    time.Duration    // AUD-26: idle time before actively contracting excess legs back to TargetLegs (default 30s)

	// v7.5 (M-04, M-07, M-10) additions:
	MaxSessionRxBytes int64                                              // Hard session RX slab cap (0 = 32 MiB desktop / 16 MiB LowMemoryMode)
	LowMemoryMode     bool                                               // Android low-RAM mode: 8 MiB stream / 16 MiB session auto-tune caps
	OnDatagram        func(sess *Session, flowID uint32, payload []byte) // Invoked on incoming cmdDATAGRAM without a registered *DatagramFlow
	// v8.1 (P1.1 UniProxy, ACM CoNEXT 2026 Best Paper): disable unified cross-flow scheduler (enabled by default!)
	DisableUniProxy bool

	// XV-CP-01: Dynamic R4-wire (HLXA) ML-KEM-768 anonymity epoch provider and stale-epoch error callback.
	AnonPQProvider func() (epoch uint64, ek []byte, ok bool) // Optional live (epoch, ek) source queried on every 1-RTT leg attach
	OnAnonPQError  func(epoch uint64, err error)             // Optional callback invoked when an HLXA 1-RTT handshake fails
}

func (c SessionConfig) withDefaults() SessionConfig {
	if c.TargetLegs <= 0 {
		c.TargetLegs = 1
	}
	if c.MaxLegs < c.TargetLegs {
		c.MaxLegs = c.TargetLegs
	}
	if c.PQRefreshEvery <= 0 {
		c.PQRefreshEvery = 5
	}
	c.StealthProfile = NormalizeStealthProfile(c.StealthProfile)
	if c.FrontSplitFrames == 0 {
		c.FrontSplitFrames = defaultFrontSplitFrames
	} else if c.FrontSplitFrames < 0 {
		c.FrontSplitFrames = 0
	}
	if c.StreamReceiveWindow <= 0 {
		if c.LowMemoryMode {
			c.StreamReceiveWindow = defaultStreamReceiveWindowLowMem
		} else {
			c.StreamReceiveWindow = defaultStreamReceiveWindow
		}
	} else if c.LowMemoryMode && c.StreamReceiveWindow == defaultStreamReceiveWindow {
		// Callers deriving from DefaultMultiPathConfig() and enabling LowMemoryMode keep 2 MiB initial stream window.
		c.StreamReceiveWindow = defaultStreamReceiveWindowLowMem
	} else if c.StreamReceiveWindow < minReceiveWindow {
		c.StreamReceiveWindow = minReceiveWindow
	}
	if c.SessionReceiveWindow <= 0 {
		if c.LowMemoryMode {
			c.SessionReceiveWindow = 8 * 1024 * 1024
		} else {
			c.SessionReceiveWindow = defaultSessionReceiveWindow
		}
	}
	if c.SessionReceiveWindow < c.StreamReceiveWindow {
		c.SessionReceiveWindow = c.StreamReceiveWindow
	}
	if c.MaxSessionRxBytes <= 0 {
		if c.LowMemoryMode {
			c.MaxSessionRxBytes = defaultMaxSessionRxLowMem
		} else {
			c.MaxSessionRxBytes = defaultMaxSessionRxDesktop
		}
	}
	if c.RTOMin <= 0 {
		c.RTOMin = defaultRTOMin
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = defaultPongTimeout
	}
	if c.StallTimeout <= 0 {
		c.StallTimeout = defaultStallTimeout
	}
	if c.StallMinBytes <= 0 {
		c.StallMinBytes = defaultStallMinBytes
	}
	if c.StallMaxBytes < c.StallMinBytes {
		c.StallMaxBytes = max(defaultStallMaxBytes, c.StallMinBytes)
	}
	if c.IdleContractAfter <= 0 {
		c.IdleContractAfter = defaultIdleContractAfter
	}
	c.XMUX = c.XMUX.withDefaults()
	return c
}

func DefaultMultiPathConfig() SessionConfig {
	return SessionConfig{
		TargetLegs:           1, // Anti-Siberian XMUX: start with 1 leg; scale 2..4 staggered 1.5-6s under real load!
		MaxLegs:              4,
		RotateInterval:       240 * time.Second,
		RotateBytes:          128 * 1024 * 1024,
		EnableMaybenot:       true,
		StealthProfile:       StealthProfileBalanced,
		FrontSplitFrames:     defaultFrontSplitFrames,
		EnableSplitPath:      true,
		EnableSYNCoalesce:    true,
		EnableCrossPathRLNC:  true,
		EnableSTORM:          true,
		PQRefreshEvery:       5,
		StreamReceiveWindow:  defaultStreamReceiveWindow,
		SessionReceiveWindow: defaultSessionReceiveWindow,
		RTOMin:               defaultRTOMin,
		PongTimeout:          defaultPongTimeout,
		StallTimeout:         defaultStallTimeout,
		StallMinBytes:        defaultStallMinBytes,
		StallMaxBytes:        defaultStallMaxBytes,
		XMUX:                 DefaultXMUXConfig(),
		IdleContractAfter:    defaultIdleContractAfter,
	}
}

type activeLeg struct {
	id                  uint64
	hs                  *helix_crypto.Stream
	carrier             string
	zeroRTT             bool
	pendingResSecret    [32]byte    // v8.1.1: 0-RTT ratcheted secret held until 1st authenticated server RX confirms leg
	hasPendingRes       atomic.Bool // true while pendingResSecret awaits first server RX frame
	confirmedRx         atomic.Bool // true once rxLegLoop has read >=1 authenticated frame on this leg
	createdAt           time.Time
	rotateAt            time.Time
	ewmaRTTUs           atomic.Int64 // Live EWMA RTT in microseconds
	ewmaJitterUs        atomic.Int64 // Live EWMA RTT jitter in microseconds
	cachedBanditMilli   atomic.Int64 // Cached LinUCB score * 1000 updated on PONG
	txBytes             atomic.Int64 // Bytes flushed to hs
	rxBytes             atomic.Int64 // Bytes received on this leg (bidirectional progress for StallBreaker curtain check)
	txQueuedBytes       atomic.Int64 // Bytes dispatched onto this leg (catches blocked Write stalls too!)
	txFrames            atomic.Int64
	ackedBytes          atomic.Int64 // Bytes acknowledged on this leg (StallBreaker 8-32KB curtain check!)
	inflightBytes       atomic.Int64
	inflightFrames      atomic.Int32
	firstUnackedNs      atomic.Int64
	lastAckProgressNs   atomic.Int64
	lastPongNs          atomic.Int64
	lastRxNs            atomic.Int64
	probeSentNs         atomic.Int64 // DPI-P0-1: non-zero ONLY when an explicit active PING probe is awaiting response
	lastBanditUpdateNs  atomic.Int64 // Passive RTT bandit update throttle
	nextIdleKeepaliveNs atomic.Int64 // DPI-P0-1: heavily jittered >=45-75s idle silence window
	streamsUsed         atomic.Int32 // XMUX cMaxReuseTimes counter
	stalled             atomic.Bool
	retiring            atomic.Bool
	healthyReported     atomic.Bool // v8.2.5: true once wire-confirmed RX/ACK progress resets IP-curtain backoff

	// Server-side AUD-15 lazy prekey trickle schedule (>2.5-5s after connect, 1 at a time!)
	prekeyReadyAtNs atomic.Int64
	prekeysSent     atomic.Int32

	// BBRv3 per-leg congestion controller
	bbr          *legBBRv3
	rttMeasured  atomic.Bool  // M-05: snap first real RTT sample cleanly instead of blending synthetic 50ms placeholder
	pacingNextNs atomic.Int64 // M-05: WAN bulk pacing release deadline (UnixNano; 0 on loopback/LAN <15ms!)

	// AUD-13 fix #1 + M-05: Dedicated priority ctrlQueue (16 slots, drained FIRST) +
	// BDP-bounded data txQueue (keeps backlog at session level where STORM routes around congested legs!).
	txMu         sync.Mutex
	ctrlQueue    frameRing
	txQueue      frameRing
	txCond       *sync.Cond
	txClosed     bool
	ctrlQueueLen atomic.Int32
	txQueueLen   atomic.Int32
	txQueueBytes atomic.Int64

	done      chan struct{}
	closeOnce sync.Once
}

func newActiveLeg(id uint64, hs *helix_crypto.Stream, carrierName string, zeroRTT bool, now time.Time, rotateAt time.Time, initRTTUs int64, isServer bool) *activeLeg {
	measuredInit := !isServer && initRTTUs > 0
	if initRTTUs <= 0 {
		initRTTUs = 50_000
	} else if initRTTUs < 500 {
		initRTTUs = 500
	}
	nowNs := now.UnixNano()
	al := &activeLeg{
		id:        id,
		hs:        hs,
		carrier:   carrierName,
		zeroRTT:   zeroRTT,
		createdAt: now,
		rotateAt:  rotateAt,
		bbr:       newLegBBRv3WithMeasured(initRTTUs, measuredInit, nowNs),
		done:      make(chan struct{}),
	}
	al.ewmaRTTUs.Store(initRTTUs)
	if measuredInit {
		al.rttMeasured.Store(true)
	}
	al.lastPongNs.Store(nowNs)
	al.lastRxNs.Store(nowNs)
	al.lastAckProgressNs.Store(nowNs)
	al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
	if isServer {
		// AUD-15: never burst prekeys on connect; emit 1 lazily strictly after initial 2.5-5s handshake prefix!
		al.prekeyReadyAtNs.Store(now.Add(randDurationRange(2500*time.Millisecond, 5000*time.Millisecond)).UnixNano())
	}
	al.txCond = sync.NewCond(&al.txMu)
	return al
}

func (al *activeLeg) closeDone() {
	al.closeOnce.Do(func() {
		al.closeTx()
		close(al.done)
	})
}

func (al *activeLeg) closeTx() {
	al.txMu.Lock()
	if !al.txClosed {
		al.txClosed = true
		al.ctrlQueue.clearRelease()
		al.txQueue.clearRelease()
		al.ctrlQueueLen.Store(0)
		al.txQueueLen.Store(0)
		al.txQueueBytes.Store(0)
		al.txCond.Broadcast()
	}
	al.txMu.Unlock()
}

// tryEnqueueCtrl inserts a high-priority control frame (cmdWindowUpdate, cmdACK, cmdPONG, cmdPING, cmdRST)
// into al's dedicated 16-slot ctrlQueue (drained FIRST in popBatch, NEVER dropped behind saturated bulk TX!).
func (al *activeLeg) tryEnqueueCtrl(f muxFrame) bool {
	al.txMu.Lock()
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	if f.cmd == cmdACK {
		if al.ctrlQueue.replaceACK(f) {
			al.txCond.Signal()
			al.txMu.Unlock()
			return true
		}
	} else if f.cmd == cmdWindowUpdate {
		isZWP := len(f.payload) >= 12 &&
			f.payload[8] == 0 && f.payload[9] == 0 && f.payload[10] == 0 && f.payload[11] == 0
		if al.ctrlQueue.replaceWindowUpdate(f, isZWP) {
			al.txCond.Signal()
			al.txMu.Unlock()
			return true
		}
	}
	if al.ctrlQueue.len() >= maxLegCtrlQueue {
		al.txMu.Unlock()
		return false
	}
	al.ctrlQueue.push(f)
	al.ctrlQueueLen.Store(int32(al.ctrlQueue.len()))
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

// isHighLatencyMailCarrier reports whether carrierName is an IMAP drafts carrier,
// which operates at ~0.5-3s RTT and relies on internal multi-lane parallel APPEND batching.
func isHighLatencyMailCarrier(name string) bool {
	return name == "mail" || name == "mail-imap"
}

func (al *activeLeg) dataQueueFullLocked() bool {
	if al.txQueue.len() >= maxLegTxQueue {
		return true
	}
	qCap := al.bbr.LegQueueCapBytes()
	if isHighLatencyMailCarrier(al.carrier) && qCap < 2*1024*1024 {
		qCap = 2 * 1024 * 1024
	}
	if al.txQueue.len() > 0 && al.txQueueBytes.Load() >= qCap {
		return true
	}
	return false
}

// tryEnqueue attempts non-blocking insertion into al's BDP-bounded data TX ring; returns false if closed or full (caller must release f!).
func (al *activeLeg) tryEnqueue(f muxFrame) bool {
	al.txMu.Lock()
	if al.txClosed || al.dataQueueFullLocked() {
		al.txMu.Unlock()
		return false
	}
	fBytes := int64(muxHdrSize + len(f.payload))
	al.txQueue.push(f)
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(fBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

// tryEnqueueDatagram attempts non-blocking insertion for an unreliable cmdDATAGRAM frame.
func (al *activeLeg) tryEnqueueDatagram(f muxFrame) bool {
	return al.tryEnqueue(f)
}

// enqueueBlocking waits for space in al's BDP-bounded data TX ring unless al closes (returns false -> caller retries another leg).
func (al *activeLeg) enqueueBlocking(f muxFrame) bool {
	al.txMu.Lock()
	for !al.txClosed && al.dataQueueFullLocked() {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	fBytes := int64(muxHdrSize + len(f.payload))
	al.txQueue.push(f)
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(fBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

// enqueueBatchBlocking inserts a batch of bulk frames in ONE mutex acquisition & ONE signal,
// drastically reducing per-frame lock & WSASend fragmentation overhead for small (1400 B) writes!
func (al *activeLeg) enqueueBatchBlocking(frames []muxFrame) bool {
	if len(frames) == 0 {
		return true
	}
	al.txMu.Lock()
	for !al.txClosed && al.dataQueueFullLocked() {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	var totalBytes int64
	for i := range frames {
		al.txQueue.push(frames[i])
		totalBytes += int64(muxHdrSize + len(frames[i].payload))
	}
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(totalBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

func (al *activeLeg) hasPendingTx() bool {
	return al.ctrlQueueLen.Load() > 0 || al.txQueueLen.Load() > 0
}

func (al *activeLeg) popBatchLocked(out []muxFrame) int {
	n := 0
	for n < len(out) && al.ctrlQueue.len() > 0 {
		f, _ := al.ctrlQueue.pop()
		out[n] = f
		n++
	}
	al.ctrlQueueLen.Store(int32(al.ctrlQueue.len()))
	var poppedBytes int64
	for n < len(out) && al.txQueue.len() > 0 {
		f, _ := al.txQueue.pop()
		poppedBytes += int64(muxHdrSize + len(f.payload))
		out[n] = f
		n++
	}
	remLen := al.txQueue.len()
	al.txQueueLen.Store(int32(remLen))
	if remLen == 0 {
		al.txQueueBytes.Store(0)
	} else if poppedBytes > 0 {
		if rem := al.txQueueBytes.Add(-poppedBytes); rem < 0 {
			al.txQueueBytes.Store(0)
		}
	}
	al.txCond.Broadcast()
	return n
}

// popBatch waits for at least 1 frame and pops up to len(out) frames in ONE mutex acquisition,
// ALWAYS draining the priority ctrlQueue FIRST before bulk data frames!
func (al *activeLeg) popBatch(out []muxFrame) int {
	al.txMu.Lock()
	for !al.txClosed && al.ctrlQueue.len() == 0 && al.txQueue.len() == 0 {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return 0
	}
	n := al.popBatchLocked(out)
	al.txMu.Unlock()
	return n
}

// tryPopBatch non-blockingly drains additional ready frames into out inside an active cork scope (0 added latency!).
func (al *activeLeg) tryPopBatch(out []muxFrame) int {
	al.txMu.Lock()
	if al.txClosed || (al.ctrlQueue.len() == 0 && al.txQueue.len() == 0) {
		al.txMu.Unlock()
		return 0
	}
	n := al.popBatchLocked(out)
	al.txMu.Unlock()
	return n
}

func (al *activeLeg) onBulkPaced(wireBytes int64, nowNs int64) {
	if wireBytes <= 0 || isHighLatencyMailCarrier(al.carrier) || !al.bbr.BwMeasured() || al.bbr.MinRTTUs() < 15_000 {
		return
	}
	paceBps := al.bbr.PacingBps()
	if paceBps <= 0 {
		return
	}
	durNs := int64(float64(wireBytes) / float64(paceBps) * 1e9)
	if durNs <= 0 {
		return
	}
	// Preserve timer-overshoot credit across active pacing wakes (up to 12ms) so coarse OS timer
	// granularity (Windows 1-15ms) never throws away bandwidth on high-BDP links, while resetting
	// cleanly after >50ms idle gaps so idle links never emit bursts!
	const maxCarryNs = int64(12 * time.Millisecond)
	const idleResetNs = int64(50 * time.Millisecond)
	for {
		cur := al.pacingNextNs.Load()
		var base int64
		if cur == 0 || nowNs-cur > idleResetNs {
			base = nowNs
		} else if nowNs-cur > maxCarryNs {
			base = nowNs - maxCarryNs
		} else {
			base = cur
		}
		nxt := base + durNs
		maxAhead := nowNs + int64(40*time.Millisecond)
		if nxt > maxAhead {
			nxt = maxAhead
		}
		if al.pacingNextNs.CompareAndSwap(cur, nxt) {
			return
		}
	}
}

func (al *activeLeg) onFrameDispatched(payLen int, nowNs int64) {
	al.txQueuedBytes.Add(int64(muxHdrSize + payLen))
	al.inflightBytes.Add(int64(muxHdrSize + payLen))
	al.inflightFrames.Add(1)
	al.firstUnackedNs.CompareAndSwap(0, nowNs)
}

func (al *activeLeg) onFrameReassignedAway(payLen int) {
	if rem := al.inflightBytes.Add(-int64(muxHdrSize + payLen)); rem < 0 {
		al.inflightBytes.Store(0)
	}
	if rem := al.inflightFrames.Add(-1); rem <= 0 {
		al.inflightFrames.Store(0)
		al.firstUnackedNs.Store(0)
	}
}

func (al *activeLeg) onFramesAcked(count int32, bytes int64, sampleRTTUs int64, nowNs int64) {
	al.ackedBytes.Add(bytes)
	al.lastAckProgressNs.Store(nowNs)
	remBytes := al.inflightBytes.Add(-bytes)
	if remBytes < 0 {
		al.inflightBytes.Store(0)
		remBytes = 0
	}
	remFrames := al.inflightFrames.Add(-count)
	if remFrames <= 0 {
		al.inflightFrames.Store(0)
		al.firstUnackedNs.Store(0)
	}
	if sampleRTTUs > 0 {
		al.updateRTT(sampleRTTUs)
		al.lastPongNs.Store(nowNs)
		al.probeSentNs.Store(0)
	}
	if sampleRTTUs <= 0 {
		sampleRTTUs = al.ewmaRTTUs.Load()
	}
	al.bbr.OnAck(bytes, sampleRTTUs, remBytes, false, nowNs)
}

func (al *activeLeg) onFrameLost(payLen int, nowNs int64) {
	al.bbr.OnLoss(int64(muxHdrSize+payLen), al.inflightBytes.Load(), nowNs)
}

func (al *activeLeg) updateRTT(sampleUs int64) {
	if sampleUs < 500 {
		sampleUs = 500
	}
	if sampleUs > 5_000_000 {
		sampleUs = 5_000_000
	}
	if al.rttMeasured.CompareAndSwap(false, true) {
		al.ewmaRTTUs.Store(sampleUs)
		return
	}
	old := al.ewmaRTTUs.Load()
	if old <= 0 {
		al.ewmaRTTUs.Store(sampleUs)
		return
	}
	diff := sampleUs - old
	if diff < 0 {
		diff = -diff
	}
	oldJ := al.ewmaJitterUs.Load()
	al.ewmaJitterUs.Store((oldJ*3 + diff) / 4)
	al.ewmaRTTUs.Store((old*3 + sampleUs) / 4)
}

// lwmtsStreamState tracks zero-alloc per-stream LW-MTS front-burst multipath splitting (first K=20..40 frames).
