package conflux

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"proto-lab/pkg/aether/helix_crypto"
	"sync"
	"sync/atomic"
	"time"
)

type lwmtsStreamState struct {
	streamID uint32
	seed     uint64
	counts   [maxServerLegs]uint16
	total    uint16
}

type coverReq struct {
	size    int
	delayUs uint32
}

type closedStreamEntry struct {
	id         uint32
	closedUnix int64
}

type ctrlExtItem struct {
	cmd     byte
	payload []byte
}

type dgramFastPathEntry struct {
	owner any
	fn    func(flowID uint32, seq uint32, payload []byte) bool
}

type masterEpochEntry struct {
	master [32]byte
	epoch  uint64
}

type Session struct {
	ID       [16]byte
	IDHex    string
	isServer bool
	psk      string
	opts     helix_crypto.Options
	cfg      SessionConfig

	// Active physical legs (protected by legMu)
	legMu                sync.Mutex
	legs                 []*activeLeg
	legsSnap             atomic.Pointer[[]*activeLeg] // P0-1c: lock-free snapshot for phase-aware ACK cadence
	legsClosed           bool // MEM-P0-2: guarded under legMu so registerLeg() NEVER adds legs after Close()!
	nextLegID            uint64
	totalLegsEver        uint64
	resSecret            [32]byte
	hasResSecret         bool
	resSecretRing        [4][32]byte // v8.1.1: newest-first recent valid 0-RTT secrets (prevents SPQR/concurrent-leg desync!)
	resSecretRingLen     int
	sessionMaster        [32]byte // N27/M-19 shared session secret for attachTag & Maybenot-v2 rotation
	hasSessionMaster     bool
	prevSessionMaster    [32]byte // M-19: previous sessionMaster kept across 1-RTT rotation overlap
	hasPrevSessionMaster bool
	sessionMasterEpoch   uint64              // R2-NC-05: monotonic epoch incremented on each SessionMaster change
	masterEpochRing      [8]masterEpochEntry // R2-NC-05: bounded history mapping master -> epoch
	masterEpochRingLen   int
	dialLegMu               sync.Mutex  // v8.1.1: serializes client attachClientLegMode 0-RTT ratchets
	forceFullHandshake      atomic.Bool // v8.1.1: set after an unconfirmed 0-RTT leg EOF -> instant 1-RTT heal on next dial
	disableZeroRTTForAnonPQ atomic.Bool // XV-CP-05: sticky-skip HLR6 0-RTT after failure on HLXA without outer user auth
	sessionExpired          atomic.Bool // v8.1.1: set when server confirms SID expired via authenticated opAttachExpired
	anonPQMu                sync.RWMutex
	anonPQEpoch             uint64
	anonPQEK                []byte
	anonPQCleared           bool
	anonPQProvider          func() (uint64, []byte, bool)
	onAnonPQError           func(uint64, error)
	manifestSentEpoch    atomic.Uint64
	udpOfferSent         atomic.Bool
	acceptStarted        atomic.Bool // M-22: guards AcceptStream pump against concurrent folded-attach race
	maybenotReseeded     atomic.Bool // M-22: ensures deterministic initial Maybenot reseed runs once
	legCond              *sync.Cond
	lastActiveUnix       atomic.Int64 // Lock-free unix seconds updated in rxLegLoop
	hasLossyLeg          atomic.Bool  // true ONLY when at least 1 active leg is lossy UDP/VP8/DNS
	dialLeg              LegDialFunc
	ensuring             bool
	rrCursor             uint64
	dynTargetLegs        atomic.Int32
	recentBytes          atomic.Int64
	lwmtsSlots           [64]lwmtsStreamState // protected by legMu (zero alloc!)
	lwmtsBaseSeed        uint64

	// AUD-14: Single-flight TriggerNetworkHandover
	handoverRunning atomic.Bool
	handoverPending atomic.Bool

	// Anti-Siberian XMUX pacer
	xmux        *xmuxPacer
	curtainWake chan struct{} // v8.2.5: interrupts IP-curtain backoff sleep on network handover

	// AUD-05 + M-04 + M-07: Session-level flow control, dynamic window auto-tuning & hard slab cap
	peerStreamInitWin     atomic.Uint32
	peerSessionWin        atomic.Uint32
	txSessWinMu           sync.Mutex
	txSessWinCond         *sync.Cond
	txSessionSent         uint64
	txSessionMaxOffset    uint64
	txSessionWinSeen      bool // CODE-P0-2: distinguishes initial window adoption from strictly monotonic updates
	txSessWinBlocked      atomic.Int32
	txAnyStreamBlocked    atomic.Int32
	lastSessZWPProbeNs    atomic.Int64
	lastStreamZWPProbeNs  atomic.Int64
	rxBufferedBytes       atomic.Int64
	rxSlabBytes           atomic.Int64  // M-07: actual backing slab capacity buffered across all streams & datagrams
	maxSessionRxBytes     int64         // M-07: hard session RX slab cap (session closes cleanly on violation!)
	rxSessionWindow       atomic.Uint32 // M-04: dynamic session receive window (auto-tuned up to maxAutoTuneSessionWin)
	maxAutoTuneStreamWin  uint32        // M-04: 16 MiB desktop / 8 MiB LowMemoryMode (bounded by maxSessionRxBytes)
	maxAutoTuneSessionWin uint32        // M-04: 32 MiB desktop / 16 MiB LowMemoryMode (bounded by maxSessionRxBytes)
	rxSessWinEpochStartNs atomic.Int64
	rxSessWinEpochBytes   atomic.Uint64
	rxSessionConsumed     atomic.Uint64
	rxSessionAdvertised   atomic.Uint64
	winSyncNeeded         atomic.Bool
	sessWinSyncRetries    atomic.Int32
	sessWinNextSyncNs     atomic.Int64

	// Reliable frame resend queue & session-level ACK tracker (circular ring -> AUD-26 zero shift!)
	txMu        sync.Mutex
	nextSeq     uint64 // starts at 1
	unacked     unackedRing
	unackedLen  atomic.Int32 // Lock-free mirror of unacked.len() for O(1) idle check
	pendingP0   frameRing
	pendingOut  frameRing
	requeueGen  atomic.Uint64 // Monotonic generation incremented on requeueUnackedLocked so txPumpLoop drops stale pre-handover popped frames before cmdSYN
	txCond      *sync.Cond
	bulkWaiting atomic.Bool // M-05: true when txPumpLoop is waiting on BBRv3 bulk inflight/queue capacity
	lastPeerAck atomic.Uint64

	// Stage 2: Adaptive Sliding-Window RLNC + LinUCB + Ephemeral Maybenot-v2 / DAITA v2 Engine
	rlncEnc    *rlncEncoder
	rlncDec    *rlncDecoder
	bandit     *linUCBBandit
	maybenot   *MaybenotEngine
	coverReqCh chan coverReq

	rxMu                sync.Mutex
	rxNext              uint64        // highest contiguous session seq received
	rxNextAtomic        atomic.Uint64 // lock-free mirror of rxNext-1
	rxSeen              map[uint64]struct{}
	rxSinceAck          atomic.Int32
	rxBytesSinceAck     atomic.Int64
	rxTotalPayloadBytes atomic.Int64 // P0-1c: cumulative received payload bytes for phase-aware B2 ACK cadence
	ackDirty            atomic.Bool
	lastUserTrafficNs   atomic.Int64

	// M-11: Battery-saving idle wake channels for 15ms ackTickerLoop & 100ms rtoWatchdogLoop
	ackWakeCh chan struct{}
	rtoWakeCh chan struct{}

	// Multiplexed per-stream state
	stMu              sync.Mutex
	streams           map[uint32]*Stream
	closedStreams     map[uint32]int64 // MEM-P0-1: bounded closed-stream tombstone map (id -> closedUnix)
	closedRing        []closedStreamEntry
	closedRingHead    int
	closedPeerFloor   uint32 // MEM-P0-1: highest evicted peer stream ID so very old closed IDs stay dead
	activeStreamCount atomic.Int32
	nextStID          uint32
	acceptCh          chan *Stream

	// M-05: Fast-path atomic indicating at least one leg has measured WAN RTT (>=15ms)
	// requiring BBRv3 bulk inflight/pacing checks in txPumpLoop (0 overhead on loopback/LAN!).
	wanBulkGate atomic.Bool

	// M-10: Unreliable cmdDATAGRAM (0x0B) state
	dgramMu              sync.Mutex
	dgramFlows           map[uint32]*DatagramFlow
	dgramTxSeq           map[uint32]uint32
	dgramDedup           map[uint32]*dgramDedupRing
	nextDgramFlowID      uint32
	activeDgramFlowCount atomic.Int32

	// v8.0 Phase A/C: Per-user identity, lifecycle hooks, and optional UDP fast-path hook.
	userID   [8]byte
	hasUser  bool
	onClose  func()
	udpTxSeq atomic.Uint64 // R2-NC-04: monotonic C2S UDP pktSeq shared across Client instances on this Session
	// Optional fast-path outgoing datagram sender (Phase C Helix-UDP-Sidecar);
	// returns true if sent over native UDP fast-path, false to fall back to TCP cmdDATAGRAM.
	dgramFastPath atomic.Pointer[dgramFastPathEntry]
	// v8.1: Control-plane extension handler (CmdManifest 0x0E, CmdUDPMigrate 0x0F) + bounded single worker (CF-08).
	ctrlExtHandler   atomic.Pointer[func(sess *Session, cmd byte, payload []byte)]
	ctrlExtMu        sync.Mutex
	ctrlExtCh        chan ctrlExtItem
	ctrlExtStarted   bool
	pendingCtrlExt   []ctrlExtItem
	pendingTxCtrlExt []muxFrame

	// Unexported test hooks (always nil in production -> zero overhead)
	testDropRxFrame      func(muxFrame) bool
	testDropWindowUpdate func(muxFrame) bool

	// Telemetry
	Handovers                 atomic.Int64
	Rotations                 atomic.Int64
	ZeroRTTResumes            atomic.Int64
	FramesReplayed            atomic.Int64
	RTORetransmits            atomic.Int64
	RACKRetransmits           atomic.Int64
	StallEvents               atomic.Int64
	WindowUpdatesSent         atomic.Int64
	CoverCellsSent            atomic.Int64
	SYNCoalesced              atomic.Int64
	RLNCRecovered             atomic.Int64
	UniProxyInteractiveRouted atomic.Int64
	UniProxyBulkStriped       atomic.Int64
	STORMP0Mirrored           atomic.Int64
	DatagramsSent             atomic.Int64
	DatagramsRecv             atomic.Int64
	DatagramsDuplicated       atomic.Int64
	DatagramsDeduped          atomic.Int64
	DatagramsDroppedAQM       atomic.Int64
	AckTickerWakeups          atomic.Int64
	RTOTickerWakeups          atomic.Int64
	PQEpochs                  atomic.Uint32
	SPQREpochs                atomic.Uint32

	closed    chan struct{}
	closeOnce sync.Once
}

func newSession(id [16]byte, isServer bool, psk string, opts helix_crypto.Options, cfg SessionConfig, dialLeg LegDialFunc) *Session {
	cfg = cfg.withDefaults()
	if opts.StealthProfile == "" {
		opts.StealthProfile = cfg.StealthProfile
	}
	if !isServer && opts.PrekeyPool == nil {
		opts.PrekeyPool = helix_crypto.NewPrekeyPool()
	}
	var seedBuf [8]byte
	_, _ = rand.Read(seedBuf[:])
	baseSeed := binary.BigEndian.Uint64(seedBuf[:])
	if baseSeed == 0 {
		baseSeed = 0x9E3779B97F4A7C15
	}

	maxRxCap := cfg.MaxSessionRxBytes
	defaultInitStWin := defaultStreamReceiveWindow
	if cfg.LowMemoryMode {
		defaultInitStWin = defaultStreamReceiveWindowLowMem
	}
	var maxStWin, maxSeWin uint32
	if cfg.StreamReceiveWindow < defaultInitStWin {
		// Explicit small custom window (e.g. tight backpressure tests): honor configured cap strictly!
		maxStWin = uint32(cfg.StreamReceiveWindow)
		maxSeWin = uint32(cfg.SessionReceiveWindow)
	} else {
		if cfg.LowMemoryMode {
			maxStWin = maxAutoTuneStreamLowMem
			maxSeWin = maxAutoTuneSessionLowMem
		} else {
			maxStWin = maxAutoTuneStreamDesktop
			maxSeWin = maxAutoTuneSessionDesktop
		}
		if uint32(cfg.StreamReceiveWindow) > maxStWin {
			maxStWin = uint32(cfg.StreamReceiveWindow)
		}
		if uint32(cfg.SessionReceiveWindow) > maxSeWin {
			maxSeWin = uint32(cfg.SessionReceiveWindow)
		}
	}
	// M-04 × M-07: Auto-tuning MUST NEVER exceed hard maxSessionRxBytes!
	if maxRxCap > 0 && maxRxCap < int64(maxSeWin) {
		if maxRxCap < minReceiveWindow {
			maxSeWin = minReceiveWindow
		} else {
			maxSeWin = uint32(maxRxCap)
		}
	}
	if maxStWin > maxSeWin {
		maxStWin = maxSeWin
	}

	s := &Session{
		ID:                    id,
		IDHex:                 hex.EncodeToString(id[:]),
		isServer:              isServer,
		psk:                   psk,
		opts:                  opts,
		cfg:                   cfg,
		anonPQEpoch:           opts.AnonPQEpoch,
		anonPQEK:              append([]byte(nil), opts.AnonPQEK...),
		anonPQProvider:        cfg.AnonPQProvider,
		onAnonPQError:         cfg.OnAnonPQError,
		dialLeg:               dialLeg,
		lwmtsBaseSeed:         baseSeed,
		xmux:                  newXMUXPacer(cfg.XMUX),
		curtainWake:           make(chan struct{}, 1),
		txSessionMaxOffset:    uint64(cfg.SessionReceiveWindow),
		maxSessionRxBytes:     maxRxCap,
		maxAutoTuneStreamWin:  maxStWin,
		maxAutoTuneSessionWin: maxSeWin,
		nextSeq:               1,
		rlncEnc:               newRLNCEncoder(),
		rlncDec:               newRLNCDecoder(),
		bandit:                newLinUCBBandit(),
		maybenot:              NewMaybenotEngine([32]byte{}, id, isServer, cfg.StealthProfile),
		rxNext:                1,
		rxSeen:                make(map[uint64]struct{}, 256),
		ackWakeCh:             make(chan struct{}, 1),
		rtoWakeCh:             make(chan struct{}, 1),
		streams:               make(map[uint32]*Stream),
		closedStreams:         make(map[uint32]int64, 64),
		dgramFlows:            make(map[uint32]*DatagramFlow),
		dgramTxSeq:            make(map[uint32]uint32),
		dgramDedup:            make(map[uint32]*dgramDedupRing),
		nextStID:              1,
		nextDgramFlowID:       1,
		acceptCh:              make(chan *Stream, 256),
		closed:                make(chan struct{}),
	}
	s.rxSessionWindow.Store(uint32(cfg.SessionReceiveWindow))
	s.peerStreamInitWin.Store(uint32(cfg.StreamReceiveWindow))
	s.peerSessionWin.Store(uint32(cfg.SessionReceiveWindow))
	s.lastActiveUnix.Store(time.Now().Unix())
	s.dynTargetLegs.Store(int32(cfg.TargetLegs))
	if isServer {
		s.nextStID = 2
		s.nextDgramFlowID = 2
	}
	s.legCond = sync.NewCond(&s.legMu)
	s.txCond = sync.NewCond(&s.txMu)
	s.txSessWinCond = sync.NewCond(&s.txSessWinMu)

	if cfg.EnableMaybenot {
		s.coverReqCh = make(chan coverReq, 32)
		go s.maybenotLoop()
	}

	go s.txPumpLoop()
	go s.ackTickerLoop()
	go s.rtoWatchdogLoop()
	go s.rttProbeLoop()
	if !isServer && dialLeg != nil {
		go s.ephemRotatorLoop()
	}
	return s
}

// NewClientSession creates a single-leg Helix-Conflux session with automatic zero-drop handover.
func NewClientSession(psk string, opts helix_crypto.Options, dialLeg LegDialFunc) (*Session, error) {
	return NewClientSessionWithConfig(psk, opts, SessionConfig{TargetLegs: 1}, dialLeg)
}

// NewClientSessionWithConfig creates a Helix-Conflux v7.2 session.
func NewClientSessionWithConfig(psk string, opts helix_crypto.Options, cfg SessionConfig, dialLeg LegDialFunc) (*Session, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	s := newSession(id, false, psk, opts, cfg, dialLeg)
	if dialLeg != nil {
		if err := s.dialAndAddLeg(false, false); err != nil {
			_ = s.Close()
			return nil, err
		}
		if s.cfg.TargetLegs > 1 {
			s.triggerEnsureTargetLegs()
		}
	}
	return s, nil
}

// CurrentMaybenotMachineID returns the active deterministic Ephemeral Maybenot-v2 machine ID (0..2047).
func (s *Session) CurrentMaybenotMachineID() uint32 {
	if s.maybenot == nil {
		return 0
	}
	return s.maybenot.MachineID()
}

// MaybenotStats returns cumulative realBytes, coverBytes, total wire multiplier, machine ID, and state count.
func (s *Session) MaybenotStats() (realBytes, coverBytes int64, totalMult float64, machineID uint32, numStates int) {
	if s.maybenot == nil {
		return 0, 0, 1.0, 0, 0
	}
	return s.maybenot.Stats()
}

// RxBufferedBytes returns the exact aggregate payload bytes currently buffered across all streams.
func (s *Session) RxBufferedBytes() int64 {
	return s.rxBufferedBytes.Load()
}

func (s *Session) ActiveCarrier() string {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) == 0 {
		return ""
	}
	if len(s.legs) == 1 {
		return s.legs[0].carrier
	}
	counts := make(map[string]int, 3)
	order := make([]string, 0, 3)
	for _, al := range s.legs {
		if counts[al.carrier] == 0 {
			order = append(order, al.carrier)
		}
		counts[al.carrier]++
	}
	out := ""
	for i, name := range order {
		if i > 0 {
			out += "+"
		}
		if counts[name] > 1 {
			out += fmt.Sprintf("%s×%d", name, counts[name])
		} else {
			out += name
		}
	}
	return out
}

// HasCarrier reports whether this session currently has at least one active leg using carrier name
// (treating "mail" and "mail-imap" equivalently when name == "mail") (XV-NC-04).
func (s *Session) HasCarrier(name string) bool {
	if s == nil || name == "" {
		return false
	}
	s.legMu.Lock()
	defer s.legMu.Unlock()
	for _, al := range s.legs {
		if al.carrier == name {
			return true
		}
		if name == "mail" && isHighLatencyMailCarrier(al.carrier) {
			return true
		}
	}
	return false
}

// UpdateAnonPQKey atomically updates the live R4-wire (HLXA) ML-KEM-768 anonymity epoch and
// encapsulation key used by subsequent 1-RTT leg handshakes (XV-CP-01).
// Passing epoch == 0 or empty ek clears the cached key so subsequent legs fall back cleanly.
func (s *Session) UpdateAnonPQKey(epoch uint64, ek []byte) {
	if s == nil {
		return
	}
	var ekCopy []byte
	if epoch > 0 && len(ek) > 0 {
		ekCopy = append([]byte(nil), ek...)
	} else {
		epoch = 0
	}
	s.anonPQMu.Lock()
	s.anonPQEpoch = epoch
	s.anonPQEK = ekCopy
	s.anonPQCleared = (epoch == 0)
	s.anonPQMu.Unlock()
}

// SetAnonPQProvider installs or clears a dynamic live (epoch, ek) provider queried on every 1-RTT leg (XV-CP-01).
func (s *Session) SetAnonPQProvider(fn func() (uint64, []byte, bool)) {
	if s == nil {
		return
	}
	s.anonPQMu.Lock()
	s.anonPQProvider = fn
	s.anonPQMu.Unlock()
}

// SetOnAnonPQError installs or clears an error callback fired when an HLXA 1-RTT handshake fails (XV-CP-01).
func (s *Session) SetOnAnonPQError(fn func(uint64, error)) {
	if s == nil {
		return
	}
	s.anonPQMu.Lock()
	s.onAnonPQError = fn
	s.anonPQMu.Unlock()
}

func (s *Session) currentAnonPQKey() (uint64, []byte) {
	s.anonPQMu.RLock()
	prov := s.anonPQProvider
	ep := s.anonPQEpoch
	ek := s.anonPQEK
	cleared := s.anonPQCleared
	s.anonPQMu.RUnlock()

	if prov != nil {
		if liveEp, liveEK, ok := prov(); ok && liveEp > 0 && len(liveEK) > 0 {
			return liveEp, append([]byte(nil), liveEK...)
		}
		return 0, nil
	}
	if cleared || ep == 0 || len(ek) == 0 {
		return 0, nil
	}
	return ep, append([]byte(nil), ek...)
}

func (s *Session) ActiveLegCount() int {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	return len(s.legs)
}

func (s *Session) IsClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Closed returns a channel that is closed when the session shuts down.
func (s *Session) Closed() <-chan struct{} {
	return s.closed
}

func (s *Session) wakeTxWaiters() {
	s.txSessWinMu.Lock()
	s.txSessWinCond.Broadcast()
	s.txSessWinMu.Unlock()

	s.txMu.Lock()
	s.txCond.Broadcast()
	s.txMu.Unlock()
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.legMu.Lock()
		s.legsClosed = true
		oldLegs := s.legs
		s.legs = nil
		s.publishLegsSnapLocked()
		clear(s.resSecret[:])
		for i := range s.resSecretRing {
			clear(s.resSecretRing[i][:])
		}
		s.resSecretRingLen = 0
		s.hasResSecret = false
		clear(s.sessionMaster[:])
		clear(s.prevSessionMaster[:])
		for i := range s.masterEpochRing {
			clear(s.masterEpochRing[i].master[:])
			s.masterEpochRing[i].epoch = 0
		}
		s.masterEpochRingLen = 0
		s.legCond.Broadcast()
		s.legMu.Unlock()
		for _, al := range oldLegs {
			al.closeDone()
			if al.hs != nil {
				_ = al.hs.Close()
			}
		}

		s.txSessWinMu.Lock()
		s.txSessWinCond.Broadcast()
		s.txSessWinMu.Unlock()

		s.txMu.Lock()
		s.unacked.clearRelease()
		s.unackedLen.Store(0)
		s.pendingP0.clearRelease()
		s.pendingOut.clearRelease()
		s.txCond.Broadcast()
		s.txMu.Unlock()

		// AUD-13 fix #4: fully close ALL streams (including unaccepted / pre-allocated streams)
		// to release every pooledBuf in rxChunks & rxBufMap and stop all timers!
		s.stMu.Lock()
		allStreams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			allStreams = append(allStreams, st)
		}
		s.streams = make(map[uint32]*Stream)
		s.closedStreams = nil
		s.closedRing = nil
		s.closedRingHead = 0
		s.activeStreamCount.Store(0)
		s.stMu.Unlock()
		for _, st := range allStreams {
			st.closeLocal()
		}

		// M-10 + R2-NC-01: Close all registered DatagramFlows cleanly so zero pooledBufs leak and Recv unblocks!
		// NEVER set dgramTxSeq/dgramDedup to nil while concurrent rxLegLoop/SendDatagram goroutines may access them.
		s.dgramMu.Lock()
		allFlows := make([]*DatagramFlow, 0, len(s.dgramFlows))
		for _, df := range s.dgramFlows {
			allFlows = append(allFlows, df)
		}
		s.dgramFlows = make(map[uint32]*DatagramFlow)
		s.dgramTxSeq = make(map[uint32]uint32)
		s.dgramDedup = make(map[uint32]*dgramDedupRing)
		s.activeDgramFlowCount.Store(0)
		s.dgramMu.Unlock()
		for _, df := range allFlows {
			df.closeLocal()
		}

		s.ctrlExtMu.Lock()
		s.pendingCtrlExt = nil
		for i := range s.pendingTxCtrlExt {
			s.pendingTxCtrlExt[i].release()
		}
		s.pendingTxCtrlExt = nil
		s.ctrlExtMu.Unlock()

		for {
			select {
			case st := <-s.acceptCh:
				if st != nil {
					st.closeLocal()
				}
			default:
				if s.onClose != nil {
					s.onClose()
				}
				return
			}
		}
	})
	return nil
}

// SessionExpired reports whether this session closed because the server confirmed its SID had expired.
func (s *Session) SessionExpired() bool {
	if s == nil {
		return false
	}
	return s.sessionExpired.Load()
}

// MarkManifestPushed atomically records that signed manifest `epoch` has been pushed on this session,
// returning false if this epoch (or newer) was already pushed (prevents Leg 5/10/15 spam).
func (s *Session) MarkManifestPushed(epoch uint64) bool {
	if s == nil || epoch == 0 {
		return false
	}
	for {
		cur := s.manifestSentEpoch.Load()
		if epoch <= cur {
			return false
		}
		if s.manifestSentEpoch.CompareAndSwap(cur, epoch) {
			return true
		}
	}
}

// MarkUDPMigrateOffered atomically records that a Stork CmdUDPMigrate offer has been sent on this session.
func (s *Session) MarkUDPMigrateOffered() bool {
	if s == nil {
		return false
	}
	return s.udpOfferSent.CompareAndSwap(false, true)
}

// setResSecretLocked updates s.resSecret and inserts sec at the head of the bounded 4-slot
// history ring (newest-first, deduplicated). Caller MUST hold s.legMu.
func (s *Session) setResSecretLocked(sec [32]byte) {
	if sec == ([32]byte{}) {
		return
	}
	s.resSecret = sec
	s.hasResSecret = true
	for i := 0; i < s.resSecretRingLen; i++ {
		if s.resSecretRing[i] == sec {
			for j := i; j > 0; j-- {
				s.resSecretRing[j] = s.resSecretRing[j-1]
			}
			s.resSecretRing[0] = sec
			return
		}
	}
	n := s.resSecretRingLen
	if n >= len(s.resSecretRing) {
		n = len(s.resSecretRing) - 1
	} else {
		s.resSecretRingLen++
	}
	for j := n; j > 0; j-- {
		s.resSecretRing[j] = s.resSecretRing[j-1]
	}
	s.resSecretRing[0] = sec
}

// UserID returns the authenticated v8.0 per-user ID associated with this session, if any.
func (s *Session) UserID() ([8]byte, bool) {
	if s == nil {
		return [8]byte{}, false
	}
	return s.userID, s.hasUser
}

// SessionMaster returns the active HLX9/HLC9 session master secret (used for secondary attach
// verification and Phase C UDP-Sidecar stateless key derivation).
func (s *Session) SessionMaster() ([32]byte, bool) {
	if s == nil {
		return [32]byte{}, false
	}
	s.legMu.Lock()
	defer s.legMu.Unlock()
	return s.sessionMaster, s.hasSessionMaster
}

// recordSessionMasterLocked updates s.sessionMaster and advances the monotonic sessionMasterEpoch
// whenever a distinct non-zero master is installed (R2-NC-05). Caller MUST hold s.legMu.
func (s *Session) recordSessionMasterLocked(newMaster [32]byte) ([32]byte, uint64) {
	if newMaster != ([32]byte{}) {
		if !s.hasSessionMaster || s.sessionMaster != newMaster {
			if s.hasSessionMaster {
				s.prevSessionMaster = s.sessionMaster
				s.hasPrevSessionMaster = true
			}
			s.sessionMaster = newMaster
			s.hasSessionMaster = true
			s.sessionMasterEpoch++
			// Record newest-first in bounded 8-slot history ring.
			n := s.masterEpochRingLen
			if n >= len(s.masterEpochRing) {
				n = len(s.masterEpochRing) - 1
			} else {
				s.masterEpochRingLen++
			}
			for j := n; j > 0; j-- {
				s.masterEpochRing[j] = s.masterEpochRing[j-1]
			}
			s.masterEpochRing[0] = masterEpochEntry{
				master: newMaster,
				epoch:  s.sessionMasterEpoch,
			}
		}
	}
	return s.sessionMaster, s.sessionMasterEpoch
}

// SessionMasterEpoch returns the current monotonic SessionMaster epoch on this session (R2-NC-05).
func (s *Session) SessionMasterEpoch() uint64 {
	if s == nil {
		return 0
	}
	s.legMu.Lock()
	defer s.legMu.Unlock()
	return s.sessionMasterEpoch
}

// SessionMasterEpochFor returns the monotonic epoch recorded when master was installed on this session (R2-NC-05).
func (s *Session) SessionMasterEpochFor(master [32]byte) (uint64, bool) {
	if s == nil || master == ([32]byte{}) {
		return 0, false
	}
	s.legMu.Lock()
	defer s.legMu.Unlock()
	for i := 0; i < s.masterEpochRingLen; i++ {
		if s.masterEpochRing[i].master == master {
			return s.masterEpochRing[i].epoch, true
		}
	}
	return 0, false
}

// SetDatagramFastPath installs or clears a lock-free native UDP fast-path hook (Phase C).
func (s *Session) SetDatagramFastPath(fn func(flowID uint32, seq uint32, payload []byte) bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.dgramFastPath.Store(nil)
		return
	}
	s.dgramFastPath.Store(&dgramFastPathEntry{fn: fn})
}

// SetDatagramFastPathOwned installs a native UDP fast-path hook tagged with owner so an older
// closing client instance can clear only its own hook via ClearDatagramFastPathIfOwner (R2-NC-04).
func (s *Session) SetDatagramFastPathOwned(owner any, fn func(flowID uint32, seq uint32, payload []byte) bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.ClearDatagramFastPathIfOwner(owner)
		return
	}
	s.dgramFastPath.Store(&dgramFastPathEntry{owner: owner, fn: fn})
}

// NextUDPTxSeq allocates a strictly monotonic C2S UDP packet sequence shared across all
// UDP-Sidecar Client instances bound to this Conflux Session (R2-NC-04).
func (s *Session) NextUDPTxSeq() uint64 {
	if s == nil {
		return 0
	}
	return s.udpTxSeq.Add(1)
}

// ClearDatagramFastPathIfOwner atomically clears the datagram fast-path hook ONLY if it is
// currently owned by owner (R2-NC-04: prevents older Client.Close() from wiping newer client hook).
func (s *Session) ClearDatagramFastPathIfOwner(owner any) {
	if s == nil {
		return
	}
	for {
		cur := s.dgramFastPath.Load()
		if cur == nil || cur.owner != owner {
			return
		}
		if s.dgramFastPath.CompareAndSwap(cur, nil) {
			return
		}
	}
}

func (s *Session) startCtrlExtWorkerLocked() {
	if s.ctrlExtStarted {
		return
	}
	if s.ctrlExtCh == nil {
		s.ctrlExtCh = make(chan ctrlExtItem, 8)
	}
	s.ctrlExtStarted = true
	ch := s.ctrlExtCh
	go func() {
		for {
			select {
			case <-s.closed:
				return
			case item := <-ch:
				if hp := s.ctrlExtHandler.Load(); hp != nil && *hp != nil {
					(*hp)(s, item.cmd, item.payload)
				}
			}
		}
	}()
}

// enqueueInboundCtrlExt delivers an inbound CmdManifest/CmdUDPMigrate payload to the session's
// bounded single-worker channel without unbounded goroutine spawning (CF-08).
func (s *Session) enqueueInboundCtrlExt(cmd byte, cp []byte) {
	s.ctrlExtMu.Lock()
	if s.IsClosed() {
		s.ctrlExtMu.Unlock()
		return
	}
	if hp := s.ctrlExtHandler.Load(); hp != nil && *hp != nil {
		s.startCtrlExtWorkerLocked()
		ch := s.ctrlExtCh
		s.ctrlExtMu.Unlock()
		item := ctrlExtItem{cmd: cmd, payload: cp}
		select {
		case ch <- item:
		default:
			// Channel full: drop oldest item and keep freshest control extension.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- item:
			default:
			}
		}
		return
	}
	if len(s.pendingCtrlExt) < 8 {
		s.pendingCtrlExt = append(s.pendingCtrlExt, ctrlExtItem{cmd: cmd, payload: cp})
	}
	s.ctrlExtMu.Unlock()
}

// SetControlExtensionHandler installs a callback for v8.1 session control-plane extensions
// (CmdManifest 0x0E for Signed Server Statements and CmdUDPMigrate 0x0F for Stork UDP offers)
// and immediately replays any early frames that arrived during the initial attach handshake!
func (s *Session) SetControlExtensionHandler(fn func(sess *Session, cmd byte, payload []byte)) {
	if s == nil {
		return
	}
	if fn == nil {
		s.ctrlExtHandler.Store(nil)
		return
	}
	f := fn
	s.ctrlExtMu.Lock()
	s.ctrlExtHandler.Store(&f)
	pending := s.pendingCtrlExt
	s.pendingCtrlExt = nil
	var ch chan ctrlExtItem
	if len(pending) > 0 && !s.IsClosed() {
		s.startCtrlExtWorkerLocked()
		ch = s.ctrlExtCh
	}
	s.ctrlExtMu.Unlock()
	for _, p := range pending {
		if ch == nil {
			break
		}
		select {
		case ch <- p:
		default:
		}
	}
}

// SendControlExtension emits a v8.1 session control-plane extension frame (CmdManifest / CmdUDPMigrate)
// over the priority control lane. If invoked before the first leg finishes attaching (e.g. inside
// onSessionMaster), it buffers cleanly and flushes immediately once registerLeg attaches the leg.
func (s *Session) SendControlExtension(cmd byte, payload []byte) bool {
	if s == nil || s.IsClosed() || len(payload) > maxMuxPayload {
		return false
	}
	if cmd != CmdManifest && cmd != CmdUDPMigrate {
		return false
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	f := muxFrame{cmd: cmd, streamID: 0, payload: cp}
	if s.dispatchControlFrame(f) {
		return true
	}
	s.ctrlExtMu.Lock()
	if len(s.pendingTxCtrlExt) < 8 {
		s.pendingTxCtrlExt = append(s.pendingTxCtrlExt, f)
		s.ctrlExtMu.Unlock()
		return true
	}
	s.ctrlExtMu.Unlock()
	return false
}

// DeliverExternalDatagram injects a decrypted datagram received on an external UDP fast-path
// directly into the session's per-flow DatagramFlow / OnDatagram handler with dedup & AQM.
func (s *Session) DeliverExternalDatagram(flowID uint32, seq uint32, payload []byte) {
	if s == nil || s.IsClosed() || len(payload) == 0 || len(payload) > maxMuxPayload {
		return
	}
	nowNs := time.Now().UnixNano()
	s.lastActiveUnix.Store(nowNs / int64(time.Second))
	pay, pb := allocPooledPayload(len(payload))
	copy(pay, payload)
	f := muxFrame{
		cmd:       cmdDATAGRAM,
		streamID:  flowID,
		streamSeq: seq,
		seq:       0,
		payload:   pay,
		pb:        pb,
	}
	s.handleDatagramFrame(f, nowNs)
}

// RxSlabBytes returns the exact aggregate backing-slab bytes currently buffered across the session (M-07).
func (s *Session) RxSlabBytes() int64 {
	return s.rxSlabBytes.Load()
}

// RxSessionWindow returns the current (auto-tuned) session-level receive window in bytes (M-04).
func (s *Session) RxSessionWindow() uint32 {
	return s.rxSessionWindow.Load()
}

func (s *Session) tryReserveRxSlab(slab int64) bool {
	if slab <= 0 {
		return true
	}
	limit := s.maxSessionRxBytes
	if limit <= 0 {
		return true
	}
	for {
		cur := s.rxSlabBytes.Load()
		if cur+slab > limit {
			return false
		}
		if s.rxSlabBytes.CompareAndSwap(cur, cur+slab) {
			return true
		}
	}
}

func (s *Session) releaseRxSlab(slab int64) {
	if slab <= 0 {
		return
	}
	if rem := s.rxSlabBytes.Add(-slab); rem < 0 {
		s.rxSlabBytes.Store(0)
	}
}

// currentSRTTNs returns the smoothed RTT in nanoseconds across active legs (floored at 10ms for auto-tuning stability).
func (s *Session) currentSRTTNs() int64 {
	var minUs int64 = 1 << 60
	s.legMu.Lock()
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minUs {
			minUs = r
		}
	}
	if minUs == int64(1<<60) && len(s.legs) > 0 {
		minUs = s.legs[0].ewmaRTTUs.Load()
	}
	s.legMu.Unlock()
	if minUs == int64(1<<60) || minUs < 25_000 {
		return int64(25 * time.Millisecond)
	}
	return minUs * 1000
}

// maybeGrowSessionWindow raises the dynamic session receive window whenever a stream auto-tunes upward
// or session consumption drains faster than 2*sRTT, strictly bounded by maxAutoTuneSessionWin <= maxSessionRxBytes.
func (s *Session) maybeGrowSessionWindow(streamWin uint32, nowNs int64) {
	if s.rxSlabBytes.Load() >= s.maxSessionRxBytes/2 {
		return
	}
	maxSe := s.maxAutoTuneSessionWin
	for {
		cur := s.rxSessionWindow.Load()
		if cur >= maxSe {
			return
		}
		target := cur
		if streamWin > target {
			target = streamWin
		}
		if uint64(streamWin)*2 > uint64(target) {
			doubled := uint64(streamWin) * 2
			if doubled > uint64(maxSe) {
				doubled = uint64(maxSe)
			}
			target = uint32(doubled)
		}
		if target <= cur {
			return
		}
		if s.rxSessionWindow.CompareAndSwap(cur, target) {
			curCons := s.rxSessionConsumed.Load()
			s.sessWinSyncRetries.Store(2)
			s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
			s.wakeAckLoop()
			if s.sendSessionWindowUpdate(curCons) {
				atomicMaxUint64(&s.rxSessionAdvertised, curCons)
			}
			return
		}
	}
}

func (s *Session) isCompletelyIdle() bool {
	return s.activeStreamCount.Load() == 0 &&
		s.unackedLen.Load() == 0 &&
		s.activeDgramFlowCount.Load() == 0 &&
		!s.ackDirty.Load() &&
		!s.winSyncNeeded.Load() &&
		s.sessWinSyncRetries.Load() == 0 &&
		s.txSessWinBlocked.Load() == 0 &&
		s.txAnyStreamBlocked.Load() == 0
}

func (s *Session) wakeAckLoop() {
	select {
	case s.ackWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) wakeRTOLoop() {
	select {
	case s.rtoWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) reserveSessionTxCredit(st *Stream, want int) (int, error) {
	s.txSessWinMu.Lock()
	defer s.txSessWinMu.Unlock()
	for {
		if s.IsClosed() || st.txClosedAtomic.Load() {
			return 0, io.ErrClosedPipe
		}
		if st.isWriteDeadlineExpired() {
			return 0, os.ErrDeadlineExceeded
		}
		if s.txSessionSent < s.txSessionMaxOffset {
			avail := s.txSessionMaxOffset - s.txSessionSent
			grant := uint64(want)
			if grant > avail {
				grant = avail
			}
			s.txSessionSent += grant
			return int(grant), nil
		}
		if s.txSessWinBlocked.Add(1) == 1 {
			s.wakeRTOLoop()
		}
		s.txSessWinCond.Wait()
		s.txSessWinBlocked.Add(-1)
	}
}

func (s *Session) refundSessionTxCredit(n int) {
	if n <= 0 {
		return
	}
	s.txSessWinMu.Lock()
	if uint64(n) <= s.txSessionSent {
		s.txSessionSent -= uint64(n)
	}
	s.txSessWinCond.Broadcast()
	s.txSessWinMu.Unlock()
}

func (s *Session) onPeerSessionWindowUpdate(consumed uint64, sessWin uint32, streamWin uint32) {
	if sessWin < minReceiveWindow {
		sessWin = minReceiveWindow
	}
	if streamWin >= minReceiveWindow {
		s.peerStreamInitWin.Store(streamWin)
	}
	s.peerSessionWin.Store(sessWin)
	newMax := consumed + uint64(sessWin)
	if newMax < consumed {
		newMax = math.MaxUint64 // guard uint64 wraparound
	}
	s.txSessWinMu.Lock()
	if !s.txSessionWinSeen {
		s.txSessionWinSeen = true
		// First window update: adopt peer's advertised ceiling (never shrinking below already-sent bytes).
		if newMax < s.txSessionSent {
			newMax = s.txSessionSent
		}
		s.txSessionMaxOffset = newMax
		s.txSessWinCond.Broadcast()
	} else if newMax > s.txSessionMaxOffset {
		// CODE-P0-2: Strictly monotonic after initial window adoption — NEVER roll back txSessionMaxOffset!
		s.txSessionMaxOffset = newMax
		s.txSessWinCond.Broadcast()
	}
	s.txSessWinMu.Unlock()
}

func (s *Session) onRxBytesConsumed(n int64, wasBuffered bool) {
	if n <= 0 {
		return
	}
	if wasBuffered {
		if rem := s.rxBufferedBytes.Add(-n); rem < 0 {
			s.rxBufferedBytes.Store(0)
		}
	}
	cur := s.rxSessionConsumed.Add(uint64(n))
	nowNs := time.Now().UnixNano()

	// M-04: Dynamic session-level receive window auto-tuning (16 -> 32 MiB desktop / 8 -> 16 MiB LowMemoryMode).
	curWin := s.rxSessionWindow.Load()
	if curWin < s.maxAutoTuneSessionWin {
		s.rxSessWinEpochStartNs.CompareAndSwap(0, nowNs)
		eb := s.rxSessWinEpochBytes.Add(uint64(n))
		if eb >= uint64(curWin)/2 {
			startNs := s.rxSessWinEpochStartNs.Swap(nowNs)
			s.rxSessWinEpochBytes.Store(0)
			if startNs > 0 && nowNs-startNs <= 2*s.currentSRTTNs() && s.rxSlabBytes.Load() < s.maxSessionRxBytes/2 {
				nextWin := uint64(curWin) * 2
				if nextWin > uint64(s.maxAutoTuneSessionWin) {
					nextWin = uint64(s.maxAutoTuneSessionWin)
				}
				if uint32(nextWin) > curWin && s.rxSessionWindow.CompareAndSwap(curWin, uint32(nextWin)) {
					curWin = uint32(nextWin)
					s.sessWinSyncRetries.Store(2)
					s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
					s.wakeAckLoop()
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
					return
				}
			}
		}
	}

	adv := s.rxSessionAdvertised.Load()
	thresh := uint64(curWin) / 4
	if thresh < 32768 {
		thresh = 32768
	}
	if thresh > 1024*1024 {
		thresh = 1024 * 1024
	}
	if cur >= adv && cur-adv >= thresh {
		s.sessWinSyncRetries.Store(2)
		s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
		s.wakeAckLoop()
		// CODE-P0-3: Advance rxSessionAdvertised ONLY when sendSessionWindowUpdate succeeds!
		if s.sendSessionWindowUpdate(cur) {
			atomicMaxUint64(&s.rxSessionAdvertised, cur)
		}
	}
}

func (s *Session) sendStreamWindowUpdate(streamID uint32, consumed uint64, win uint32) bool {
	if s.IsClosed() {
		return false
	}
	pay, pb := allocPooledPayload(12)
	binary.BigEndian.PutUint64(pay[0:8], consumed)
	binary.BigEndian.PutUint32(pay[8:12], win)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: streamID, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
		return false
	}
	if win > 0 {
		s.WindowUpdatesSent.Add(1)
	}
	return true
}

func (s *Session) sendSessionWindowUpdate(consumed uint64) bool {
	if s.IsClosed() {
		return false
	}
	pay, pb := allocPooledPayload(16)
	binary.BigEndian.PutUint64(pay[0:8], consumed)
	binary.BigEndian.PutUint32(pay[8:12], s.rxSessionWindow.Load())
	binary.BigEndian.PutUint32(pay[12:16], uint32(s.cfg.StreamReceiveWindow))
	f := muxFrame{cmd: cmdWindowUpdate, streamID: 0, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
		return false
	}
	s.WindowUpdatesSent.Add(1)
	return true
}

func (s *Session) sendSessionZeroWindowProbe() {
	if s.IsClosed() {
		return
	}
	pay, pb := allocPooledPayload(16)
	binary.BigEndian.PutUint64(pay[0:8], 0)
	binary.BigEndian.PutUint32(pay[8:12], 0) // win==0 sentinel: Zero-Window Probe (CODE-P0-3)
	binary.BigEndian.PutUint32(pay[12:16], 0)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: 0, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

func (s *Session) sendStreamZeroWindowProbe(streamID uint32) {
	if s.IsClosed() || streamID == 0 {
		return
	}
	pay, pb := allocPooledPayload(12)
	binary.BigEndian.PutUint64(pay[0:8], 0)
	binary.BigEndian.PutUint32(pay[8:12], 0) // win==0 sentinel: Zero-Window Probe (CODE-P0-3)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: streamID, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

// dispatchControlFrame routes high-priority control frames (cmdWindowUpdate, cmdACK, cmdPONG, cmdPING, cmdRST)
// strictly into a leg's priority ctrlQueue (NEVER queued behind bulk data!).
func (s *Session) dispatchControlFrame(f muxFrame) bool {
	var cands [maxServerLegs]*activeLeg
	nCand := 0
	s.legMu.Lock()
	if len(s.legs) > 0 {
		s.rrCursor++
		start := int(s.rrCursor % uint64(len(s.legs)))
		// Healthy non-retiring, non-stalled legs first
		for i := 0; i < len(s.legs) && nCand < len(cands); i++ {
			cand := s.legs[(start+i)%len(s.legs)]
			if !cand.retiring.Load() && !cand.stalled.Load() {
				cands[nCand] = cand
				nCand++
			}
		}
		if nCand == 0 {
			cands[0] = s.legs[0]
			nCand = 1
		}
	}
	s.legMu.Unlock()
	for i := 0; i < nCand; i++ {
		if cands[i].tryEnqueueCtrl(f) {
			return true
		}
	}
	return false
}

func (s *Session) broadcastAllWindowUpdates() bool {
	allOK := true
	curSess := s.rxSessionConsumed.Load()
	if curSess > 0 || int(s.rxSessionWindow.Load()) != defaultSessionReceiveWindow {
		if s.sendSessionWindowUpdate(curSess) {
			atomicMaxUint64(&s.rxSessionAdvertised, curSess)
		} else {
			allOK = false
		}
	}
	s.stMu.Lock()
	type winSnap struct {
		st       *Stream
		id       uint32
		consumed uint64
		win      uint32
	}
	var snaps []winSnap
	for _, st := range s.streams {
		st.rxMu.Lock()
		if !st.rxClosed && (st.rxConsumed > 0 || st.rxWindow != defaultStreamReceiveWindow || st.rxWindow != uint32(s.cfg.StreamReceiveWindow)) {
			snaps = append(snaps, winSnap{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow})
		}
		st.rxMu.Unlock()
	}
	s.stMu.Unlock()
	for _, sn := range snaps {
		if s.sendStreamWindowUpdate(sn.id, sn.consumed, sn.win) {
			sn.st.rxMu.Lock()
			if sn.consumed > sn.st.rxLastAdvertised {
				sn.st.rxLastAdvertised = sn.consumed
			}
			sn.st.rxMu.Unlock()
		} else {
			allOK = false
		}
	}
	return allOK
}
