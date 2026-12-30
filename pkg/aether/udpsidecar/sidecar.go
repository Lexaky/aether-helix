package udpsidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/conflux"
)

// =============================================================================
// Phase C: Helix-UDP-Sidecar Server & Client
//
// Combines BOTH modes on one lightweight pure-Go UDP socket (0 external libs):
//   1. Low-latency native cmdDATAGRAM fast-path (games/VoIP/DNS) with adaptive
//      GF(2^8) 0-RTT FEC and instantaneous 0ms auto-fallback to TCP if TSPU blocks UDP!
//   2. Brutal-like paced reliable UDP BulkStream (OpenBulkStream / OnBulkStream)
//      for high-loss mobile LTE channels!
// =============================================================================

const (
	probeTimeout            = 450 * time.Millisecond
	probeInterval           = 2 * time.Second
	maxMissedProbes         = 3
	udpPeerIdleExpiry       = 45 * time.Second
	maxDatagramFECFlows     = 64
	flowFECIdleExpiry       = 60 * time.Second // R2-NC-08: evict idle flowFEC entries
	maxProbeEchoBytes       = 64
	pathChallengeLen        = 16
	pathChallengeTTL        = 10 * time.Second
	maxPendingPaths         = 4 // R2-NC-10: keep multiple pending path-challenge slots
	maxSeenTokensPerSession = 256
	probeRateBurst          = 8
	probeRateRefillNs       = int64(100 * time.Millisecond)
	chalRateBurst           = 4
	chalRateRefillNs        = int64(200 * time.Millisecond)
)

// prevKeyGraceTTL bounds how long a demoted pre-rotation key slot remains valid for
// in-flight UDP packets before zeroing & deletion from byToken (R2-NC-05).
var prevKeyGraceTTL = 30 * time.Second

type flowFECEntry struct {
	fecDec   *fecDecoder
	rlncEnc  *SWRLNCEncoder
	rlncDec  *SWRLNCDecoder
	dgramCnt atomic.Uint32
	lastUsed atomic.Int64
}

type flowFECMap struct {
	mu          sync.Mutex
	flows       map[uint32]*flowFECEntry
	lastSweepNs int64
}

func newFlowFECMap() *flowFECMap {
	return &flowFECMap{
		flows: make(map[uint32]*flowFECEntry, 8),
	}
}

func (m *flowFECMap) sweepIdleLocked(now int64) {
	cutoff := now - int64(flowFECIdleExpiry)
	for id, e := range m.flows {
		if e.lastUsed.Load() < cutoff {
			delete(m.flows, id)
		}
	}
	m.lastSweepNs = now
}

func (m *flowFECMap) getEntryLocked(flowID uint32, now int64) *flowFECEntry {
	if now-m.lastSweepNs >= int64(flowFECIdleExpiry/4) {
		m.sweepIdleLocked(now)
	}
	if e, ok := m.flows[flowID]; ok {
		e.lastUsed.Store(now)
		return e
	}
	if len(m.flows) >= maxDatagramFECFlows {
		m.sweepIdleLocked(now)
	}
	if len(m.flows) >= maxDatagramFECFlows {
		var oldestID uint32
		var oldestTs int64
		first := true
		for id, e := range m.flows {
			ts := e.lastUsed.Load()
			if first || ts < oldestTs {
				oldestID = id
				oldestTs = ts
				first = false
			}
		}
		if !first {
			delete(m.flows, oldestID)
		}
	}
	e := &flowFECEntry{}
	e.lastUsed.Store(now)
	m.flows[flowID] = e
	return e
}

func (m *flowFECMap) getOrCreate(flowID uint32) *flowFECEntry {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.getEntryLocked(flowID, now)
	if e.fecDec == nil {
		e.fecDec = newFECDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	if e.rlncEnc == nil {
		e.rlncEnc = NewSWRLNCEncoder(8)
	}
	if e.rlncDec == nil {
		e.rlncDec = NewSWRLNCDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	return e
}

func (m *flowFECMap) getOrCreateTx(flowID uint32) (*flowFECEntry, *SWRLNCEncoder) {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.getEntryLocked(flowID, now)
	if e.rlncEnc == nil {
		e.rlncEnc = NewSWRLNCEncoder(8)
	}
	return e, e.rlncEnc
}

func (m *flowFECMap) getOrCreateRx(flowID uint32) (*fecDecoder, *SWRLNCDecoder) {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.getEntryLocked(flowID, now)
	if e.fecDec == nil {
		e.fecDec = newFECDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	if e.rlncDec == nil {
		e.rlncDec = NewSWRLNCDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	return e.fecDec, e.rlncDec
}

func (m *flowFECMap) getOrCreateFECDec(flowID uint32) *fecDecoder {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.getEntryLocked(flowID, now)
	if e.fecDec == nil {
		e.fecDec = newFECDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	return e.fecDec
}

func (m *flowFECMap) getOrCreateRLNCDec(flowID uint32) *SWRLNCDecoder {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.getEntryLocked(flowID, now)
	if e.rlncDec == nil {
		e.rlncDec = NewSWRLNCDecoderWithMax(256, maxFECSmallDgramBytes)
	}
	return e.rlncDec
}

func (m *flowFECMap) evictIdle(now int64) int {
	m.mu.Lock()
	before := len(m.flows)
	m.sweepIdleLocked(now)
	evicted := before - len(m.flows)
	m.mu.Unlock()
	return evicted
}

type keySlot struct {
	gen         uint64
	demoted     bool  // R2-NC-05: true when demoted from active -> prevKeys (forbids peerAddr hijack & new BulkStreams)
	expiresAtNs int64 // R2-NC-05: unix nanos grace expiry on demoted prevKeys (0 = active/pending)
	useMu       sync.RWMutex
	keys        *SessionKeys
	txSeq       atomic.Uint64
	replayMu    sync.Mutex
	replay      replayWindow
}

func (ks *keySlot) wipe() {
	if ks == nil {
		return
	}
	ks.useMu.Lock()
	if ks.keys != nil {
		clear(ks.keys.Token[:])
		clear(ks.keys.ObfsSeed[:])
		ks.keys.C2S = nil
		ks.keys.S2C = nil
		ks.keys = nil
	}
	ks.useMu.Unlock()
}

type pendingPathChallenge struct {
	peer            *net.UDPAddr
	nonce           [pathChallengeLen]byte
	expiresNs       int64
	hasProbe        bool
	probeFlowID     uint32
	probeSubSeq     uint32
	probePayload    []byte
	hasMigrate      bool
	consumeMigOffer bool
	migrateSubSeq   uint32
	migrateNonce    []byte
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := make(net.IP, len(a.IP))
	copy(ip, a.IP)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}

type boundServerSession struct {
	sid  [16]byte
	sess *conflux.Session

	// 2-slot key ring (TR-14 / XV-CP-04 / R2-NC-05): each slot owns independent txSeq & replayWindow,
	// plus seenTokens & maxMasterEpoch prevent evicted-key resurrection and downgrade.
	keyMu          sync.RWMutex
	keyGen         uint64
	maxMasterEpoch uint64
	seenTokens     map[[8]byte]struct{}
	seenOrder      [][8]byte
	active         *keySlot // active TX key slot
	prevKeys       *keySlot // secondary bounded-grace or newly rotated pending key slot

	peerMu       sync.RWMutex
	peerAddr     *net.UDPAddr
	peerSeen     atomic.Int64 // unix nanos
	pendingPaths []*pendingPathChallenge
	migOffer     MigrationOffer
	hasMigOffer  bool
	probeTokens  int
	probeLastNs  int64
	chalTokens   int
	chalLastNs   int64
	flowFEC      *flowFECMap
	bulkMu       sync.Mutex
	bulks        map[uint32]*BulkStream
}

func (b *boundServerSession) recordSeenTokenLocked(tok [8]byte) {
	if b.seenTokens == nil {
		b.seenTokens = make(map[[8]byte]struct{}, 8)
	}
	if _, exists := b.seenTokens[tok]; exists {
		return
	}
	if len(b.seenOrder) >= maxSeenTokensPerSession {
		old := b.seenOrder[0]
		b.seenOrder = b.seenOrder[1:]
		delete(b.seenTokens, old)
	}
	b.seenTokens[tok] = struct{}{}
	b.seenOrder = append(b.seenOrder, tok)
}

func (b *boundServerSession) activeSlot() *keySlot {
	b.keyMu.RLock()
	sl := b.active
	b.keyMu.RUnlock()
	return sl
}

func (b *boundServerSession) lookupSlot(tok [8]byte, nowNs int64) (slot *keySlot, shouldPromote bool, isDemoted bool, prevExpired bool) {
	b.keyMu.RLock()
	defer b.keyMu.RUnlock()
	if b.prevKeys != nil && b.prevKeys.demoted && b.prevKeys.expiresAtNs > 0 && nowNs > b.prevKeys.expiresAtNs {
		prevExpired = true
	}
	if b.active != nil && b.active.keys != nil && b.active.keys.Token == tok {
		return b.active, false, false, prevExpired
	}
	if b.prevKeys != nil && b.prevKeys.keys != nil && b.prevKeys.keys.Token == tok {
		if prevExpired {
			return nil, false, true, true
		}
		if b.active != nil && b.prevKeys.gen > b.active.gen {
			return b.prevKeys, true, false, false
		}
		return b.prevKeys, false, true, false
	}
	return nil, false, false, prevExpired
}

func (b *boundServerSession) promoteSlot(sl *keySlot, nowNs int64) {
	b.keyMu.Lock()
	if b.prevKeys == sl && b.active != nil && sl.gen > b.active.gen {
		demoted := b.active
		demoted.demoted = true
		demoted.expiresAtNs = nowNs + int64(prevKeyGraceTTL)
		sl.demoted = false
		sl.expiresAtNs = 0
		b.prevKeys, b.active = demoted, sl
	}
	b.keyMu.Unlock()
}

func (b *boundServerSession) prunePendingPathsLocked(nowNs int64) {
	if len(b.pendingPaths) == 0 {
		return
	}
	w := 0
	for _, p := range b.pendingPaths {
		if p != nil && nowNs <= p.expiresNs {
			b.pendingPaths[w] = p
			w++
		}
	}
	for i := w; i < len(b.pendingPaths); i++ {
		b.pendingPaths[i] = nil
	}
	b.pendingPaths = b.pendingPaths[:w]
}

func (b *boundServerSession) findPendingPathLocked(peer *net.UDPAddr, nowNs int64) *pendingPathChallenge {
	b.prunePendingPathsLocked(nowNs)
	for _, p := range b.pendingPaths {
		if udpAddrEqual(p.peer, peer) {
			return p
		}
	}
	return nil
}

func (b *boundServerSession) addPendingPathLocked(p *pendingPathChallenge, nowNs int64) {
	b.prunePendingPathsLocked(nowNs)
	for i, existing := range b.pendingPaths {
		if udpAddrEqual(existing.peer, p.peer) {
			b.pendingPaths[i] = p
			return
		}
	}
	if len(b.pendingPaths) >= maxPendingPaths {
		copy(b.pendingPaths, b.pendingPaths[1:])
		b.pendingPaths[len(b.pendingPaths)-1] = p
		return
	}
	b.pendingPaths = append(b.pendingPaths, p)
}

func (b *boundServerSession) peer() *net.UDPAddr {
	b.peerMu.RLock()
	a := b.peerAddr
	b.peerMu.RUnlock()
	return a
}

func (b *boundServerSession) isPeerIdle() bool {
	seen := b.peerSeen.Load()
	if seen == 0 {
		return true
	}
	return time.Now().UnixNano()-seen > int64(udpPeerIdleExpiry)
}

func (b *boundServerSession) setPeer(a *net.UDPAddr) {
	b.peerMu.Lock()
	b.peerAddr = cloneUDPAddr(a)
	b.peerMu.Unlock()
	b.peerSeen.Store(time.Now().UnixNano())
}

func (b *boundServerSession) allowProbeLocked(nowNs int64) bool {
	if b.probeLastNs == 0 {
		b.probeTokens = probeRateBurst
		b.probeLastNs = nowNs
	} else if elapsed := nowNs - b.probeLastNs; elapsed >= probeRateRefillNs {
		add := int(elapsed / probeRateRefillNs)
		b.probeTokens += add
		if b.probeTokens > probeRateBurst {
			b.probeTokens = probeRateBurst
		}
		b.probeLastNs = nowNs
	}
	if b.probeTokens <= 0 {
		return false
	}
	b.probeTokens--
	return true
}

func (b *boundServerSession) allowChallengeLocked(nowNs int64) bool {
	if b.chalLastNs == 0 {
		b.chalTokens = chalRateBurst
		b.chalLastNs = nowNs
	} else if elapsed := nowNs - b.chalLastNs; elapsed >= chalRateRefillNs {
		add := int(elapsed / chalRateRefillNs)
		b.chalTokens += add
		if b.chalTokens > chalRateBurst {
			b.chalTokens = chalRateBurst
		}
		b.chalLastNs = nowNs
	}
	if b.chalTokens <= 0 {
		return false
	}
	b.chalTokens--
	return true
}

// Server listens on a single shared UDP port and dispatches packets in O(1) to bound Conflux sessions.
type Server struct {
	conn           *net.UDPConn
	obfsSeed       [32]byte
	onBulkStream   func(sess *conflux.Session, st *BulkStream)
	bulkTargetMbps int

	mu            sync.RWMutex
	isClosed      bool
	byToken       map[[8]byte]*boundServerSession
	bySID         map[[16]byte]*boundServerSession
	pendingOffers map[[16]byte]MigrationOffer
	closed        chan struct{}
	closeOnce     sync.Once

	PacketsIn      atomic.Int64
	PacketsOut     atomic.Int64
	PacketsDropped atomic.Int64
	FECRecovered   atomic.Int64
}

// StartServer starts a single-socket Helix-UDP-Sidecar listener (e.g. ":443").
func StartServer(listenAddr string, serverStaticPub []byte, fallbackKey string, onBulkStream func(*conflux.Session, *BulkStream)) (*Server, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("udpsidecar resolve %s: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("udpsidecar listen %s: %w", listenAddr, err)
	}
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)

	s := &Server{
		conn:           conn,
		obfsSeed:       DeriveObfsSeed(serverStaticPub, fallbackKey),
		onBulkStream:   onBulkStream,
		bulkTargetMbps: 100,
		byToken:        make(map[[8]byte]*boundServerSession),
		bySID:          make(map[[16]byte]*boundServerSession),
		pendingOffers:  make(map[[16]byte]MigrationOffer),
		closed:         make(chan struct{}),
	}
	go s.readLoop()
	return s, nil
}

// Addr returns the bound UDP listener address.
func (s *Server) Addr() net.Addr {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

func (s *Server) pruneExpiredPrevKey(bs *boundServerSession, nowNs int64) {
	if s == nil || bs == nil {
		return
	}
	var retired *keySlot
	s.mu.Lock()
	bs.keyMu.Lock()
	if bs.prevKeys != nil && bs.prevKeys.demoted && bs.prevKeys.expiresAtNs > 0 && nowNs > bs.prevKeys.expiresAtNs {
		if bs.prevKeys.keys != nil && (bs.active == nil || bs.active.keys == nil || bs.prevKeys.keys.Token != bs.active.keys.Token) {
			delete(s.byToken, bs.prevKeys.keys.Token)
		}
		retired = bs.prevKeys
		bs.prevKeys = nil
	}
	bs.keyMu.Unlock()
	s.mu.Unlock()
	if retired != nil {
		retired.wipe()
	}
}

// RegisterMigrationOffer records a server-issued Stork MigrationOffer for session sid
// so incoming pktMigrateProbe packets are validated against offer.Nonce and offer.ExpiresUnix.
func (s *Server) RegisterMigrationOffer(sid [16]byte, offer MigrationOffer) error {
	if s == nil {
		return errors.New("udpsidecar: nil server")
	}
	if offer.ExpiresUnix <= 0 {
		return errors.New("stork: migration offer missing expiry")
	}
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	bs := s.bySID[sid]
	if bs == nil {
		if len(s.pendingOffers) >= 4096 {
			nowSec := time.Now().Unix()
			for k, v := range s.pendingOffers {
				if v.ExpiresUnix <= nowSec {
					delete(s.pendingOffers, k)
				}
			}
		}
		s.pendingOffers[sid] = offer
		s.mu.Unlock()
		return nil
	}
	if bs.sess.IsClosed() {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	s.mu.Unlock()

	bs.peerMu.Lock()
	bs.migOffer = offer
	bs.hasMigOffer = true
	bs.peerMu.Unlock()
	return nil
}

// BindSession registers a Conflux session's HLX9 SessionMaster for O(1) UDP fast-path dispatch
// and installs a lock-free server -> client native UDP datagram fast-path hook on sess!
func (s *Server) BindSession(sess *conflux.Session, master [32]byte) error {
	if s == nil || sess == nil {
		return nil
	}
	if sess.IsClosed() {
		return io.ErrClosedPipe
	}
	keys, err := DeriveSessionKeys(master, sess.ID, s.obfsSeed)
	if err != nil {
		return err
	}
	masterEpoch, hasEpoch := sess.SessionMasterEpochFor(master)
	nowNs := time.Now().UnixNano()

	var retiredSlot *keySlot
	s.mu.Lock()
	// R2-NC-07: Guard against racing UnbindSession / Server.Close() under s.mu!
	if s.isClosed || sess.IsClosed() {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	if old, ok := s.bySID[sess.ID]; ok {
		old.keyMu.Lock()
		// Prune any expired demoted prevKeys before checking slots.
		if old.prevKeys != nil && old.prevKeys.demoted && old.prevKeys.expiresAtNs > 0 && nowNs > old.prevKeys.expiresAtNs {
			if old.prevKeys.keys != nil && (old.active == nil || old.active.keys == nil || old.prevKeys.keys.Token != old.active.keys.Token) {
				delete(s.byToken, old.prevKeys.keys.Token)
			}
			retiredSlot = old.prevKeys
			old.prevKeys = nil
		}
		// TR-14: Idempotent re-bind with the SAME Token must NEVER reset txSeq, replayWindow,
		// or orphan active BulkStreams (prevents ChaCha20-Poly1305 nonce reuse!).
		if (old.active != nil && old.active.keys != nil && old.active.keys.Token == keys.Token) ||
			(old.prevKeys != nil && old.prevKeys.keys != nil && old.prevKeys.keys.Token == keys.Token) {
			old.keyMu.Unlock()
			s.mu.Unlock()
			if retiredSlot != nil {
				retiredSlot.wipe()
			}
			return nil
		}
		// R2-NC-05: NEVER resurrect an evicted SessionMaster at txSeq=0 / empty replayWindow,
		// and NEVER accept an out-of-order older masterEpoch after a newer epoch has been bound!
		if _, wasSeen := old.seenTokens[keys.Token]; wasSeen {
			old.keyMu.Unlock()
			s.mu.Unlock()
			if retiredSlot != nil {
				retiredSlot.wipe()
			}
			return nil
		}
		if hasEpoch && old.maxMasterEpoch > 0 && masterEpoch < old.maxMasterEpoch {
			old.keyMu.Unlock()
			s.mu.Unlock()
			if retiredSlot != nil {
				retiredSlot.wipe()
			}
			return nil
		}

		// TR-14 & XV-CP-04: Genuine PQRefreshEvery rotation (new Token):
		// Keep a 2-slot key ring so active UDP peers continue uninterrupted on old.active,
		// while newly attached/rotated clients authenticate under newSlot and atomically promote it!
		old.keyGen++
		if hasEpoch && masterEpoch > old.maxMasterEpoch {
			old.maxMasterEpoch = masterEpoch
		}
		old.recordSeenTokenLocked(keys.Token)
		newSlot := &keySlot{gen: old.keyGen, keys: keys}
		if old.prevKeys != nil && old.prevKeys.keys != nil && (old.active == nil || old.active.keys == nil || old.prevKeys.keys.Token != old.active.keys.Token) {
			delete(s.byToken, old.prevKeys.keys.Token)
			if retiredSlot == nil {
				retiredSlot = old.prevKeys
			}
		}
		if old.peer() != nil {
			// Live peer exists: preserve old.active for TX; store newSlot in prevKeys awaiting C2S promotion.
			old.prevKeys = newSlot
		} else {
			// No active peer yet: activate newSlot immediately and demote old.active with bounded grace TTL.
			if old.active != nil {
				old.active.demoted = true
				old.active.expiresAtNs = nowNs + int64(prevKeyGraceTTL)
			}
			old.prevKeys = old.active
			old.active = newSlot
		}
		s.byToken[keys.Token] = old
		old.keyMu.Unlock()
		s.mu.Unlock()
		if retiredSlot != nil {
			retiredSlot.wipe()
		}
		return nil
	}

	bs := &boundServerSession{
		sid:            sess.ID,
		sess:           sess,
		keyGen:         1,
		maxMasterEpoch: masterEpoch,
		active:         &keySlot{gen: 1, keys: keys},
		flowFEC:        newFlowFECMap(),
		bulks:          make(map[uint32]*BulkStream),
	}
	bs.recordSeenTokenLocked(keys.Token)
	if offer, hasOff := s.pendingOffers[sess.ID]; hasOff {
		delete(s.pendingOffers, sess.ID)
		bs.migOffer = offer
		bs.hasMigOffer = true
	}
	s.bySID[sess.ID] = bs
	s.byToken[keys.Token] = bs
	s.mu.Unlock()

	// Install server -> client UDP fast-path on sess; automatically returns false (TCP fallback)
	// if client hasn't validated UDP yet or UDP peer went idle!
	sess.SetDatagramFastPathOwned(bs, func(flowID uint32, seq uint32, payload []byte) bool {
		if len(payload) > maxUDPPayload {
			return false
		}
		peer := bs.peer()
		if peer == nil || bs.isPeerIdle() {
			return false
		}
		if err := s.sendBound(bs, peer, pktDatagram, flowID, seq, payload, true); err != nil {
			return false
		}
		if len(payload) <= maxFECSmallDgramBytes {
			fe, enc := bs.flowFEC.getOrCreateTx(flowID)
			enc.AddSource(seq, payload)
			if fe.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := enc.EmitCoded(); ready {
					_ = s.sendBound(bs, peer, pktDatagramRLNC, flowID, seq, coded, false)
				}
			}
		}
		return true
	})

	// R2-NC-07: Re-check sess.IsClosed() after releasing s.mu in case UnbindSession raced before SetDatagramFastPath.
	if sess.IsClosed() {
		s.UnbindSession(sess.ID)
		return io.ErrClosedPipe
	}
	return nil
}

// UnbindSession removes a closed/revoked session and closes any attached UDP BulkStreams.
func (s *Server) UnbindSession(sid [16]byte) {
	if s == nil {
		return
	}
	var oldActive, oldPrev *keySlot
	s.mu.Lock()
	delete(s.pendingOffers, sid)
	bs, ok := s.bySID[sid]
	if ok {
		delete(s.bySID, sid)
		bs.keyMu.Lock()
		if bs.active != nil {
			if bs.active.keys != nil {
				delete(s.byToken, bs.active.keys.Token)
			}
			oldActive = bs.active
			bs.active = nil
		}
		if bs.prevKeys != nil {
			if bs.prevKeys.keys != nil {
				delete(s.byToken, bs.prevKeys.keys.Token)
			}
			oldPrev = bs.prevKeys
			bs.prevKeys = nil
		}
		bs.keyMu.Unlock()
	}
	s.mu.Unlock()
	if ok && bs != nil {
		bs.sess.ClearDatagramFastPathIfOwner(bs)
		bs.bulkMu.Lock()
		streams := make([]*BulkStream, 0, len(bs.bulks))
		for _, st := range bs.bulks {
			streams = append(streams, st)
		}
		bs.bulks = nil
		bs.bulkMu.Unlock()
		for _, st := range streams {
			_ = st.Close()
		}
	}
	if oldActive != nil {
		oldActive.wipe()
	}
	if oldPrev != nil {
		oldPrev.wipe()
	}
}

func (s *Server) sendBoundWithSlot(slot *keySlot, peer *net.UDPAddr, pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	if slot == nil || peer == nil {
		return io.ErrClosedPipe
	}
	slot.useMu.RLock()
	if slot.keys == nil {
		slot.useMu.RUnlock()
		return io.ErrClosedPipe
	}
	seq := slot.txSeq.Add(1)
	wire, err := SealPacket(nil, slot.keys, false, seq, pktType, flowID, subSeq, payload, jitterPad)
	slot.useMu.RUnlock()
	if err != nil {
		return err
	}
	if _, err := s.conn.WriteToUDP(wire, peer); err != nil {
		return err
	}
	s.PacketsOut.Add(1)
	return nil
}

func (s *Server) sendBound(bs *boundServerSession, peer *net.UDPAddr, pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	return s.sendBoundWithSlot(bs.activeSlot(), peer, pktType, flowID, subSeq, payload, jitterPad)
}

func (s *Server) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				continue
			}
		}
		if n < minPacketLen {
			s.PacketsDropped.Add(1)
			continue
		}
		s.handleRawPacket(buf[:n], peer)
	}
}

func (s *Server) handleRawPacket(raw []byte, peer *net.UDPAddr) {
	// TR-01: Per-packet panic recovery guard so malformed packets can never crash the process.
	defer func() {
		if recover() != nil {
			s.PacketsDropped.Add(1)
		}
	}()

	tok, pktSeq, ok := UnmaskHeader(s.obfsSeed, raw)
	if !ok {
		s.PacketsDropped.Add(1)
		return
	}
	s.mu.RLock()
	bs := s.byToken[tok]
	s.mu.RUnlock()
	if bs == nil || bs.sess.IsClosed() {
		// Silent drop: zero bytes sent back (immune to active probing & amplification!)
		s.PacketsDropped.Add(1)
		return
	}
	now := time.Now()
	nowNs := now.UnixNano()
	slot, shouldPromote, isDemoted, prevExpired := bs.lookupSlot(tok, nowNs)
	if prevExpired {
		s.pruneExpiredPrevKey(bs, nowNs)
	}
	if slot == nil {
		s.PacketsDropped.Add(1)
		return
	}
	slot.useMu.RLock()
	if slot.keys == nil {
		slot.useMu.RUnlock()
		s.PacketsDropped.Add(1)
		return
	}
	pkt, err := OpenPacket(slot.keys, true, pktSeq, raw)
	slot.useMu.RUnlock()
	if err != nil {
		s.PacketsDropped.Add(1)
		return
	}
	// AUD-04: Anti-replay window updated strictly AFTER AEAD auth succeeds!
	slot.replayMu.Lock()
	accepted := slot.replay.CheckAndAccept(pktSeq)
	slot.replayMu.Unlock()
	if !accepted {
		s.PacketsDropped.Add(1)
		return
	}
	if shouldPromote {
		bs.promoteSlot(slot, nowNs)
	}

	s.PacketsIn.Add(1)

	// TR-03 + R2-NC-05 + R2-NC-10: RFC 9000 §8.2 PATH_RESPONSE validation completes peer address binding/roaming.
	// Retired/demoted keys (isDemoted) are FORBIDDEN from updating bs.peerAddr!
	if pkt.Type == pktPathResponse {
		if isDemoted {
			s.PacketsDropped.Add(1)
			return
		}
		var (
			validated     bool
			hasProbe      bool
			probeFlowID   uint32
			probeSubSeq   uint32
			probePayload  []byte
			hasMigrate    bool
			migrateSubSeq uint32
			migrateNonce  []byte
		)
		bs.peerMu.Lock()
		bs.prunePendingPathsLocked(nowNs)
		matchIdx := -1
		for i, pv := range bs.pendingPaths {
			if udpAddrEqual(pv.peer, peer) &&
				len(pkt.Payload) == pathChallengeLen && subtle.ConstantTimeCompare(pkt.Payload, pv.nonce[:]) == 1 {
				matchIdx = i
				break
			}
		}
		if matchIdx >= 0 {
			pv := bs.pendingPaths[matchIdx]
			if pv.consumeMigOffer {
				if !bs.hasMigOffer || ValidateMigrationOffer(bs.migOffer, pv.migrateNonce, now) != nil {
					bs.pendingPaths = append(bs.pendingPaths[:matchIdx], bs.pendingPaths[matchIdx+1:]...)
					bs.peerMu.Unlock()
					s.PacketsDropped.Add(1)
					return
				}
				bs.hasMigOffer = false
			}
			bs.peerAddr = cloneUDPAddr(peer)
			bs.peerSeen.Store(nowNs)
			validated = true
			hasProbe = pv.hasProbe
			probeFlowID = pv.probeFlowID
			probeSubSeq = pv.probeSubSeq
			probePayload = pv.probePayload
			hasMigrate = pv.hasMigrate
			migrateSubSeq = pv.migrateSubSeq
			migrateNonce = pv.migrateNonce
			bs.pendingPaths = append(bs.pendingPaths[:matchIdx], bs.pendingPaths[matchIdx+1:]...)
		}
		bs.peerMu.Unlock()
		if !validated {
			s.PacketsDropped.Add(1)
			return
		}
		if hasProbe {
			_ = s.sendBoundWithSlot(slot, peer, pktProbeResp, probeFlowID, probeSubSeq, probePayload, true)
		}
		if hasMigrate {
			_ = s.sendBoundWithSlot(slot, peer, pktMigrateOK, 0, migrateSubSeq, migrateNonce, true)
		}
		return
	}

	switch pkt.Type {
	case pktProbeReq:
		// TR-03: Cap ping/probe echo payload <= 64 bytes with per-session rate limit.
		if len(pkt.Payload) > maxProbeEchoBytes {
			s.PacketsDropped.Add(1)
			return
		}
		var (
			alreadyValid bool
			sendChal     bool
			chalNonce    [pathChallengeLen]byte
		)
		bs.peerMu.Lock()
		if !bs.allowProbeLocked(nowNs) {
			bs.peerMu.Unlock()
			s.PacketsDropped.Add(1)
			return
		}
		if udpAddrEqual(bs.peerAddr, peer) {
			alreadyValid = true
			bs.peerSeen.Store(nowNs)
		} else if !isDemoted {
			// R2-NC-10: Reuse an existing unexpired challenge for this same peer so concurrent
			// roaming healthLoop probes never overwrite an in-flight PATH_CHALLENGE nonce!
			if existing := bs.findPendingPathLocked(peer, nowNs); existing != nil {
				payCopy := make([]byte, len(pkt.Payload))
				copy(payCopy, pkt.Payload)
				existing.hasProbe = true
				existing.probeFlowID = pkt.FlowID
				existing.probeSubSeq = pkt.SubSeq
				existing.probePayload = payCopy
				existing.expiresNs = nowNs + int64(pathChallengeTTL)
				if bs.allowChallengeLocked(nowNs) {
					chalNonce = existing.nonce
					sendChal = true
				}
			} else if bs.allowChallengeLocked(nowNs) {
				if _, rerr := rand.Read(chalNonce[:]); rerr == nil {
					payCopy := make([]byte, len(pkt.Payload))
					copy(payCopy, pkt.Payload)
					bs.addPendingPathLocked(&pendingPathChallenge{
						peer:         cloneUDPAddr(peer),
						nonce:        chalNonce,
						expiresNs:    nowNs + int64(pathChallengeTTL),
						hasProbe:     true,
						probeFlowID:  pkt.FlowID,
						probeSubSeq:  pkt.SubSeq,
						probePayload: payCopy,
					}, nowNs)
					sendChal = true
				}
			}
		}
		bs.peerMu.Unlock()
		if alreadyValid {
			_ = s.sendBoundWithSlot(slot, peer, pktProbeResp, pkt.FlowID, pkt.SubSeq, pkt.Payload, true)
		} else if sendChal {
			_ = s.sendBoundWithSlot(slot, peer, pktPathChallenge, pkt.FlowID, pkt.SubSeq, chalNonce[:], true)
		}
		return

	case pktMigrateProbe:
		if len(pkt.Payload) != migrationNonceLen {
			s.PacketsDropped.Add(1)
			return
		}
		var (
			sendOK    bool
			sendChal  bool
			chalNonce [pathChallengeLen]byte
		)
		bs.peerMu.Lock()
		if bs.hasMigOffer {
			if err := ValidateMigrationOffer(bs.migOffer, pkt.Payload, now); err != nil {
				bs.peerMu.Unlock()
				s.PacketsDropped.Add(1)
				return
			}
			if udpAddrEqual(bs.peerAddr, peer) {
				// Peer IP:port is ALREADY UDP path-validated: consume single-use offer & reply immediately.
				bs.hasMigOffer = false
				bs.peerSeen.Store(nowNs)
				sendOK = true
			} else if !isDemoted {
				// TR-03: NEVER commit a new bs.peerAddr from offer.Nonce alone (which was sent over TCP,
				// not UDP!). Require a real UDP PATH_CHALLENGE / PATH_RESPONSE round-trip to peer first!
				nonceCopy := make([]byte, len(pkt.Payload))
				copy(nonceCopy, pkt.Payload)
				if existing := bs.findPendingPathLocked(peer, nowNs); existing != nil {
					existing.hasMigrate = true
					existing.consumeMigOffer = true
					existing.migrateSubSeq = pkt.SubSeq
					existing.migrateNonce = nonceCopy
					existing.expiresNs = nowNs + int64(pathChallengeTTL)
					if bs.allowChallengeLocked(nowNs) {
						chalNonce = existing.nonce
						sendChal = true
					}
				} else if bs.allowChallengeLocked(nowNs) {
					if _, rerr := rand.Read(chalNonce[:]); rerr == nil {
						bs.addPendingPathLocked(&pendingPathChallenge{
							peer:            cloneUDPAddr(peer),
							nonce:           chalNonce,
							expiresNs:       nowNs + int64(pathChallengeTTL),
							hasMigrate:      true,
							consumeMigOffer: true,
							migrateSubSeq:   pkt.SubSeq,
							migrateNonce:    nonceCopy,
						}, nowNs)
						sendChal = true
					}
				}
			}
		} else if udpAddrEqual(bs.peerAddr, peer) {
			if !bs.allowProbeLocked(nowNs) {
				bs.peerMu.Unlock()
				s.PacketsDropped.Add(1)
				return
			}
			bs.peerSeen.Store(nowNs)
			sendOK = true
		} else if !isDemoted {
			nonceCopy := make([]byte, len(pkt.Payload))
			copy(nonceCopy, pkt.Payload)
			if existing := bs.findPendingPathLocked(peer, nowNs); existing != nil {
				existing.hasMigrate = true
				existing.migrateSubSeq = pkt.SubSeq
				existing.migrateNonce = nonceCopy
				existing.expiresNs = nowNs + int64(pathChallengeTTL)
				if bs.allowChallengeLocked(nowNs) {
					chalNonce = existing.nonce
					sendChal = true
				}
			} else if bs.allowChallengeLocked(nowNs) {
				if _, rerr := rand.Read(chalNonce[:]); rerr == nil {
					bs.addPendingPathLocked(&pendingPathChallenge{
						peer:          cloneUDPAddr(peer),
						nonce:         chalNonce,
						expiresNs:     nowNs + int64(pathChallengeTTL),
						hasMigrate:    true,
						migrateSubSeq: pkt.SubSeq,
						migrateNonce:  nonceCopy,
					}, nowNs)
					sendChal = true
				}
			}
		}
		bs.peerMu.Unlock()
		if sendOK {
			_ = s.sendBoundWithSlot(slot, peer, pktMigrateOK, pkt.FlowID, pkt.SubSeq, pkt.Payload, true)
		} else if sendChal {
			_ = s.sendBoundWithSlot(slot, peer, pktPathChallenge, pkt.FlowID, pkt.SubSeq, chalNonce[:], true)
		}
		return
	}

	// TR-03 + R2-NC-05 + R2-NC-10: For data/bulk packets, NEVER switch bs.peerAddr on IP:port change without
	// RFC 9000 PATH_CHALLENGE / PATH_RESPONSE validation, and never let demoted keys initiate roaming!
	peerValidated := false
	var sendRoamChal bool
	var roamChalNonce [pathChallengeLen]byte
	bs.peerMu.Lock()
	if udpAddrEqual(bs.peerAddr, peer) {
		peerValidated = true
		bs.peerSeen.Store(nowNs)
	} else if !isDemoted {
		if bs.findPendingPathLocked(peer, nowNs) == nil && bs.allowChallengeLocked(nowNs) {
			if _, rerr := rand.Read(roamChalNonce[:]); rerr == nil {
				bs.addPendingPathLocked(&pendingPathChallenge{
					peer:      cloneUDPAddr(peer),
					nonce:     roamChalNonce,
					expiresNs: nowNs + int64(pathChallengeTTL),
				}, nowNs)
				sendRoamChal = true
			}
		}
	}
	bs.peerMu.Unlock()
	if sendRoamChal {
		_ = s.sendBoundWithSlot(slot, peer, pktPathChallenge, 0, 0, roamChalNonce[:], true)
	}

	switch pkt.Type {
	case pktDatagram:
		if len(pkt.Payload) <= maxFECSmallDgramBytes {
			fecDec, rlncDec := bs.flowFEC.getOrCreateRx(pkt.FlowID)
			fecDec.RecordData(pkt.SubSeq, pkt.Payload)
			for _, rp := range rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
				s.FECRecovered.Add(1)
				bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		}
		bs.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
	case pktDatagramFEC:
		fecDec := bs.flowFEC.getOrCreateFECDec(pkt.FlowID)
		if recSeq, recPay, ok := fecDec.Recover(pkt.Payload); ok {
			s.FECRecovered.Add(1)
			bs.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
		}
	case pktDatagramRLNC:
		rlncDec := bs.flowFEC.getOrCreateRLNCDec(pkt.FlowID)
		for _, rp := range rlncDec.AddCoded(pkt.Payload) {
			s.FECRecovered.Add(1)
			bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
		}
	case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
		bs.bulkMu.Lock()
		st := bs.bulks[pkt.FlowID]
		isNew := false
		if st == nil && pkt.Type == pktBulkData && peerValidated && !isDemoted && bs.bulks != nil && len(bs.bulks) < 64 {
			fid := pkt.FlowID
			var created *BulkStream
			created = NewBulkStream(fid, BulkConfig{
				TargetMbps: s.bulkTargetMbps,
				EnableFEC:  true,
				OnClose: func() {
					bs.bulkMu.Lock()
					if bs.bulks != nil && bs.bulks[fid] == created {
						delete(bs.bulks, fid)
					}
					bs.bulkMu.Unlock()
				},
			}, func(pt byte, f uint32, sq uint32, pay []byte) error {
				p := bs.peer()
				if p == nil || bs.isPeerIdle() {
					return io.ErrClosedPipe
				}
				return s.sendBound(bs, p, pt, f, sq, pay, false)
			})
			st = created
			bs.bulks[fid] = st
			isNew = true
		}
		bs.bulkMu.Unlock()
		if isNew && s.onBulkStream != nil {
			go s.onBulkStream(bs.sess, st)
		}
		// R2-NC-06: Do NOT eagerly delete bs.bulks[pkt.FlowID] on pktBulkClose!
		// BulkConfig.OnClose removes flowID once st.Close() actually completes so dialing/active
		// streams cannot escape the 64-stream cap or orphan from UnbindSession/Server.Close().
		if st != nil {
			st.HandlePacket(pkt)
		}
	}
}

// Close shuts down the UDP listener and unbinds all sessions cleanly.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.conn != nil {
			err = s.conn.Close()
		}
		s.mu.Lock()
		s.isClosed = true
		all := make([]*boundServerSession, 0, len(s.bySID))
		for _, bs := range s.bySID {
			all = append(all, bs)
		}
		s.bySID = make(map[[16]byte]*boundServerSession)
		s.byToken = make(map[[8]byte]*boundServerSession)
		s.pendingOffers = make(map[[16]byte]MigrationOffer)
		s.mu.Unlock()
		for _, bs := range all {
			bs.sess.ClearDatagramFastPathIfOwner(bs)
			bs.keyMu.Lock()
			a, p := bs.active, bs.prevKeys
			bs.active, bs.prevKeys = nil, nil
			bs.keyMu.Unlock()
			if a != nil {
				a.wipe()
			}
			if p != nil {
				p.wipe()
			}
			bs.bulkMu.Lock()
			streams := make([]*BulkStream, 0, len(bs.bulks))
			for _, st := range bs.bulks {
				streams = append(streams, st)
			}
			bs.bulks = nil
			bs.bulkMu.Unlock()
			for _, st := range streams {
				_ = st.Close()
			}
		}
	})
	return err
}

// Client attaches a lightweight stateless UDP fast-path + optional Brutal BulkStream to a live Conflux Session.
type Client struct {
	sess         *conflux.Session
	conn         *net.UDPConn
	writeMu      sync.Mutex
	keys         *SessionKeys
	instanceSalt [3]byte // R2-NC-04: fresh random non-zero 3-byte nonce[1:4] salt per Client instance
	txSeq        atomic.Uint64
	healthy      atomic.Bool
	rttUs     atomic.Int64
	missed    atomic.Int32
	lastUseNs atomic.Int64
	enableFEC bool

	probeMu   sync.Mutex
	probeWait map[uint32]chan time.Time
	probeSeq  atomic.Uint32

	replayMu sync.Mutex
	replay   replayWindow
	flowFEC  *flowFECMap

	migrateMu   sync.Mutex
	migrateWait map[uint32]chan []byte
	migrated    atomic.Bool

	bulkMu   sync.Mutex
	bulks    map[uint32]*BulkStream
	nextBulk atomic.Uint32

	PacketsIn    atomic.Int64
	PacketsOut   atomic.Int64
	FECRecovered atomic.Int64

	closed    chan struct{}
	closeOnce sync.Once
}

// ClientOptions configures the client-side Helix-UDP-Sidecar.
type ClientOptions struct {
	ServerStaticPub []byte
	FallbackKey     string
	EnableFEC       bool
	SendCPSWarmup   bool // Send 1 benign STUN/CPS warmup packet before probing
	DialUDP         func(ctx context.Context, addr string) (*net.UDPConn, error)
}

// AttachClient opens a UDP-Sidecar channel bound to sess (using its HLX9 SessionMaster),
// probes UDP reachability, and wires automatic 0ms fallback to TCP if UDP is blocked or degrades.
func AttachClient(ctx context.Context, serverUDPAddr string, sess *conflux.Session, opts ClientOptions) (*Client, error) {
	if sess == nil {
		return nil, fmt.Errorf("udpsidecar: nil conflux session")
	}
	master, ok := sess.SessionMaster()
	if !ok {
		return nil, fmt.Errorf("udpsidecar: session master not established yet")
	}
	obfsSeed := DeriveObfsSeed(opts.ServerStaticPub, opts.FallbackKey)
	keys, err := DeriveSessionKeys(master, sess.ID, obfsSeed)
	if err != nil {
		return nil, err
	}

	var conn *net.UDPConn
	if opts.DialUDP != nil {
		conn, err = opts.DialUDP(ctx, serverUDPAddr)
	} else {
		raddr, rerr := net.ResolveUDPAddr("udp", serverUDPAddr)
		if rerr != nil {
			return nil, rerr
		}
		conn, err = net.DialUDP("udp", nil, raddr)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(2 << 20)
	_ = conn.SetWriteBuffer(2 << 20)

	// R2-NC-04: Generate a fresh random non-zero 3-byte client instance salt placed in nonce[1:4]
	// so dual AttachClient / AttachMigratedClient instances under the same SessionMaster never reuse a C2S nonce.
	var instSalt [3]byte
	for instSalt == ([3]byte{}) {
		if _, rerr := rand.Read(instSalt[:]); rerr != nil {
			_ = conn.Close()
			return nil, rerr
		}
	}

	c := &Client{
		sess:         sess,
		conn:         conn,
		keys:         keys,
		instanceSalt: instSalt,
		enableFEC:    opts.EnableFEC,
		probeWait:    make(map[uint32]chan time.Time),
		migrateWait:  make(map[uint32]chan []byte),
		flowFEC:      newFlowFECMap(),
		bulks:        make(map[uint32]*BulkStream),
		closed:       make(chan struct{}),
	}
	c.lastUseNs.Store(time.Now().UnixNano())
	if opts.SendCPSWarmup {
		_, _ = conn.Write(BuildCPSWarmupPacket())
	}
	go c.readLoop()

	// Probe UDP reachability synchronously (bounded <= 450ms); if TSPU blocks UDP,
	// healthy stays false and TCP cmdDATAGRAM handles everything seamlessly!
	if rtt, perr := c.Probe(ctx); perr == nil {
		c.rttUs.Store(rtt.Microseconds())
		c.healthy.Store(true)
	}

	// Install lock-free datagram fast-path onto Conflux Session tagged with c as owner (R2-NC-04).
	sess.SetDatagramFastPathOwned(c, func(flowID uint32, seq uint32, payload []byte) bool {
		if !c.healthy.Load() || len(payload) > maxUDPPayload {
			return false
		}
		c.lastUseNs.Store(time.Now().UnixNano())
		if err := c.sendPacket(pktDatagram, flowID, seq, payload, true); err != nil {
			c.healthy.Store(false)
			return false
		}
		if c.enableFEC && len(payload) <= maxFECSmallDgramBytes {
			fe, enc := c.flowFEC.getOrCreateTx(flowID)
			enc.AddSource(seq, payload)
			if fe.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := enc.EmitCoded(); ready {
					_ = c.sendPacket(pktDatagramRLNC, flowID, seq, coded, false)
				}
			}
		}
		return true
	})

	go c.healthLoop()
	return c, nil
}

// Healthy reports whether native UDP fast-path is currently active (false = seamless TCP fallback).
func (c *Client) Healthy() bool {
	if c == nil {
		return false
	}
	return c.healthy.Load()
}

// RTT returns the last measured native UDP round-trip latency.
func (c *Client) RTT() time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.rttUs.Load()) * time.Microsecond
}

// Probe performs one lightweight LWO-masked UDP RTT probe.
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	if c == nil {
		return 0, ErrUDPBlocked
	}
	pid := c.probeSeq.Add(1)
	ch := make(chan time.Time, 1)
	c.probeMu.Lock()
	c.probeWait[pid] = ch
	c.probeMu.Unlock()
	defer func() {
		c.probeMu.Lock()
		delete(c.probeWait, pid)
		c.probeMu.Unlock()
	}()

	var tsBuf [8]byte
	t0 := time.Now()
	binary.BigEndian.PutUint64(tsBuf[:], uint64(t0.UnixNano()))
	if err := c.sendPacket(pktProbeReq, 0, pid, tsBuf[:], true); err != nil {
		return 0, err
	}

	timer := time.NewTimer(probeTimeout)
	defer timer.Stop()
	select {
	case t1 := <-ch:
		return t1.Sub(t0), nil
	case <-timer.C:
		return 0, ErrUDPBlocked
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.closed:
		return 0, io.ErrClosedPipe
	}
}

// OpenBulkStream opens a Brutal-paced reliable UDP bulk stream (Mode 2) over this sidecar.
func (c *Client) OpenBulkStream(targetMbps int) (*BulkStream, error) {
	if c == nil || !c.healthy.Load() {
		return nil, ErrUDPBlocked
	}
	fid := c.nextBulk.Add(1)
	var st *BulkStream
	st = NewBulkStream(fid, BulkConfig{
		TargetMbps: targetMbps,
		EnableFEC:  true,
		OnClose: func() {
			c.bulkMu.Lock()
			if c.bulks != nil && c.bulks[fid] == st {
				delete(c.bulks, fid)
			}
			c.bulkMu.Unlock()
		},
	}, func(pt byte, f uint32, sq uint32, pay []byte) error {
		c.lastUseNs.Store(time.Now().UnixNano())
		return c.sendPacket(pt, f, sq, pay, false)
	})
	c.bulkMu.Lock()
	if c.bulks == nil {
		c.bulkMu.Unlock()
		_ = st.Close()
		return nil, io.ErrClosedPipe
	}
	c.bulks[fid] = st
	c.bulkMu.Unlock()
	return st, nil
}

func (c *Client) sendPacket(pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	var seq uint64
	if c.sess != nil {
		seq = c.sess.NextUDPTxSeq()
	} else {
		seq = c.txSeq.Add(1)
	}
	for {
		cur := c.txSeq.Load()
		if seq <= cur || c.txSeq.CompareAndSwap(cur, seq) {
			break
		}
	}
	wire, err := SealPacketWithNonceSalt(nil, c.keys, true, c.instanceSalt, seq, pktType, flowID, subSeq, payload, jitterPad)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_, err = c.conn.Write(wire)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.PacketsOut.Add(1)
	return nil
}

func (c *Client) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
				continue
			}
		}
		if n < minPacketLen {
			continue
		}
		c.handleRawPacket(buf[:n])
	}
}

func (c *Client) handleRawPacket(raw []byte) {
	// TR-01: Per-packet panic recovery guard so malformed packets can never crash the process.
	defer func() {
		_ = recover()
	}()

	tok, pktSeq, ok := UnmaskHeader(c.keys.ObfsSeed, raw)
	if !ok || tok != c.keys.Token {
		return
	}
	pkt, err := OpenPacket(c.keys, false, pktSeq, raw)
	if err != nil {
		return
	}
	c.replayMu.Lock()
	accepted := c.replay.CheckAndAccept(pktSeq)
	c.replayMu.Unlock()
	if !accepted {
		return
	}
	c.PacketsIn.Add(1)

	switch pkt.Type {
	case pktPathChallenge:
		// RFC 9000 §8.2: Echo the server's 16-byte path validation nonce immediately.
		if len(pkt.Payload) == pathChallengeLen {
			_ = c.sendPacket(pktPathResponse, pkt.FlowID, pkt.SubSeq, pkt.Payload, true)
		}
	case pktProbeResp:
		c.probeMu.Lock()
		ch := c.probeWait[pkt.SubSeq]
		c.probeMu.Unlock()
		if ch != nil {
			select {
			case ch <- time.Now():
			default:
			}
		}
	case pktMigrateOK:
		c.migrateMu.Lock()
		ch := c.migrateWait[pkt.SubSeq]
		c.migrateMu.Unlock()
		if ch != nil {
			cp := make([]byte, len(pkt.Payload))
			copy(cp, pkt.Payload)
			select {
			case ch <- cp:
			default:
			}
		}
	case pktDatagram:
		if len(pkt.Payload) <= maxFECSmallDgramBytes {
			fecDec, rlncDec := c.flowFEC.getOrCreateRx(pkt.FlowID)
			fecDec.RecordData(pkt.SubSeq, pkt.Payload)
			for _, rp := range rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
				c.FECRecovered.Add(1)
				c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		}
		c.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
	case pktDatagramFEC:
		fecDec := c.flowFEC.getOrCreateFECDec(pkt.FlowID)
		if recSeq, recPay, ok := fecDec.Recover(pkt.Payload); ok {
			c.FECRecovered.Add(1)
			c.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
		}
	case pktDatagramRLNC:
		rlncDec := c.flowFEC.getOrCreateRLNCDec(pkt.FlowID)
		for _, rp := range rlncDec.AddCoded(pkt.Payload) {
			c.FECRecovered.Add(1)
			c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
		}
	case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
		c.bulkMu.Lock()
		st := c.bulks[pkt.FlowID]
		c.bulkMu.Unlock()
		if st != nil {
			st.HandlePacket(pkt)
		}
	}
}

func (c *Client) healthLoop() {
	t := time.NewTicker(probeInterval)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-c.sess.Closed():
			_ = c.Close()
			return
		case <-t.C:
			// Battery optimization: only probe UDP while UDP datagrams/bulk have been active recently!
			if time.Now().UnixNano()-c.lastUseNs.Load() > int64(25*time.Second) {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			rtt, err := c.Probe(ctx)
			cancel()
			if err == nil {
				c.missed.Store(0)
				c.rttUs.Store(rtt.Microseconds())
				c.healthy.Store(true)
			} else if c.missed.Add(1) >= maxMissedProbes {
				// Auto-disable fast-path -> seamless 0ms fallback to TCP cmdDATAGRAM!
				c.healthy.Store(false)
			}
		}
	}
}

// Close detaches the UDP fast-path and releases the UDP socket cleanly.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.healthy.Store(false)
		if c.sess != nil {
			c.sess.ClearDatagramFastPathIfOwner(c)
		}
		close(c.closed)
		if c.conn != nil {
			err = c.conn.Close()
		}
		c.bulkMu.Lock()
		streams := make([]*BulkStream, 0, len(c.bulks))
		for _, st := range c.bulks {
			streams = append(streams, st)
		}
		c.bulks = nil
		c.bulkMu.Unlock()
		for _, st := range streams {
			_ = st.Close()
		}
	})
	return err
}
