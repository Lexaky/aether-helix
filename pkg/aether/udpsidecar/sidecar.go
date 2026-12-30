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
	probeTimeout        = 450 * time.Millisecond
	probeInterval       = 2 * time.Second
	maxMissedProbes     = 3
	udpPeerIdleExpiry   = 45 * time.Second
	maxDatagramFECFlows = 64
	maxProbeEchoBytes   = 64
	pathChallengeLen    = 16
	pathChallengeTTL    = 10 * time.Second
	probeRateBurst      = 8
	probeRateRefillNs   = int64(100 * time.Millisecond)
	chalRateBurst       = 4
	chalRateRefillNs    = int64(200 * time.Millisecond)
)

type flowFECEntry struct {
	fecDec   *fecDecoder
	rlncEnc  *SWRLNCEncoder
	rlncDec  *SWRLNCDecoder
	dgramCnt atomic.Uint32
	lastUsed atomic.Int64
}

type flowFECMap struct {
	mu    sync.Mutex
	flows map[uint32]*flowFECEntry
}

func newFlowFECMap() *flowFECMap {
	return &flowFECMap{
		flows: make(map[uint32]*flowFECEntry, 8),
	}
}

func (m *flowFECMap) getOrCreate(flowID uint32) *flowFECEntry {
	now := time.Now().UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.flows[flowID]; ok {
		e.lastUsed.Store(now)
		return e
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
	e := &flowFECEntry{
		fecDec:  newFECDecoder(256),
		rlncEnc: NewSWRLNCEncoder(8),
		rlncDec: NewSWRLNCDecoder(256),
	}
	e.lastUsed.Store(now)
	m.flows[flowID] = e
	return e
}

type keySlot struct {
	gen      uint64
	keys     *SessionKeys
	txSeq    atomic.Uint64
	replayMu sync.Mutex
	replay   replayWindow
}

type pendingPathChallenge struct {
	peer          *net.UDPAddr
	nonce         [pathChallengeLen]byte
	expiresNs     int64
	hasProbe      bool
	probeFlowID   uint32
	probeSubSeq   uint32
	probePayload  []byte
	hasMigrate    bool
	migrateSubSeq uint32
	migrateNonce  []byte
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

	// 2-slot key ring (TR-14 / XV-CP-04): each slot owns independent txSeq & replayWindow.
	keyMu    sync.RWMutex
	keyGen   uint64
	active   *keySlot // active TX key slot
	prevKeys *keySlot // secondary grace or newly rotated pending key slot

	peerMu        sync.RWMutex
	peerAddr      *net.UDPAddr
	peerSeen      atomic.Int64 // unix nanos
	pendingPath   *pendingPathChallenge
	migOffer      MigrationOffer
	hasMigOffer   bool
	probeTokens   int
	probeLastNs   int64
	chalTokens    int
	chalLastNs    int64
	flowFEC       *flowFECMap
	bulkMu        sync.Mutex
	bulks         map[uint32]*BulkStream
}

func (b *boundServerSession) activeSlot() *keySlot {
	b.keyMu.RLock()
	sl := b.active
	b.keyMu.RUnlock()
	return sl
}

func (b *boundServerSession) lookupSlot(tok [8]byte) (*keySlot, bool) {
	b.keyMu.RLock()
	defer b.keyMu.RUnlock()
	if b.active != nil && b.active.keys.Token == tok {
		return b.active, false
	}
	if b.prevKeys != nil && b.prevKeys.keys.Token == tok {
		return b.prevKeys, b.prevKeys.gen > b.active.gen
	}
	return nil, false
}

func (b *boundServerSession) promoteSlot(sl *keySlot) {
	b.keyMu.Lock()
	if b.prevKeys == sl && b.active != nil && sl.gen > b.active.gen {
		b.prevKeys, b.active = b.active, sl
	}
	b.keyMu.Unlock()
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
	keys, err := DeriveSessionKeys(master, sess.ID, s.obfsSeed)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if old, ok := s.bySID[sess.ID]; ok {
		old.keyMu.Lock()
		// TR-14: Idempotent re-bind with the SAME Token must NEVER reset txSeq, replayWindow,
		// or orphan active BulkStreams (prevents ChaCha20-Poly1305 nonce reuse!).
		if (old.active != nil && old.active.keys.Token == keys.Token) ||
			(old.prevKeys != nil && old.prevKeys.keys.Token == keys.Token) {
			old.keyMu.Unlock()
			s.mu.Unlock()
			return nil
		}

		// TR-14 & XV-CP-04: Genuine PQRefreshEvery rotation (new Token):
		// Keep a 2-slot key ring so active UDP peers continue uninterrupted on old.active,
		// while newly attached/rotated clients authenticate under newSlot and atomically promote it!
		old.keyGen++
		newSlot := &keySlot{gen: old.keyGen, keys: keys}
		if old.prevKeys != nil && old.prevKeys.keys.Token != old.active.keys.Token {
			delete(s.byToken, old.prevKeys.keys.Token)
		}
		if old.peer() != nil {
			// Live peer exists: preserve old.active for TX; store newSlot in prevKeys awaiting C2S promotion.
			old.prevKeys = newSlot
		} else {
			// No active peer yet: activate newSlot immediately and keep old.active as grace slot.
			old.prevKeys = old.active
			old.active = newSlot
		}
		s.byToken[keys.Token] = old
		old.keyMu.Unlock()
		s.mu.Unlock()
		return nil
	}

	bs := &boundServerSession{
		sid:     sess.ID,
		sess:    sess,
		keyGen:  1,
		active:  &keySlot{gen: 1, keys: keys},
		flowFEC: newFlowFECMap(),
		bulks:   make(map[uint32]*BulkStream),
	}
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
	sess.SetDatagramFastPath(func(flowID uint32, seq uint32, payload []byte) bool {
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
			fe := bs.flowFEC.getOrCreate(flowID)
			fe.rlncEnc.AddSource(seq, payload)
			if fe.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := fe.rlncEnc.EmitCoded(); ready {
					_ = s.sendBound(bs, peer, pktDatagramRLNC, flowID, seq, coded, false)
				}
			}
		}
		return true
	})
	return nil
}

// UnbindSession removes a closed/revoked session and closes any attached UDP BulkStreams.
func (s *Server) UnbindSession(sid [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.pendingOffers, sid)
	bs, ok := s.bySID[sid]
	if ok {
		delete(s.bySID, sid)
		bs.keyMu.RLock()
		if bs.active != nil {
			delete(s.byToken, bs.active.keys.Token)
		}
		if bs.prevKeys != nil {
			delete(s.byToken, bs.prevKeys.keys.Token)
		}
		bs.keyMu.RUnlock()
	}
	s.mu.Unlock()
	if ok && bs != nil {
		bs.sess.SetDatagramFastPath(nil)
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
}

func (s *Server) sendBoundWithSlot(slot *keySlot, peer *net.UDPAddr, pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	if slot == nil || slot.keys == nil || peer == nil {
		return io.ErrClosedPipe
	}
	seq := slot.txSeq.Add(1)
	wire, err := SealPacket(nil, slot.keys, false, seq, pktType, flowID, subSeq, payload, jitterPad)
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
	slot, shouldPromote := bs.lookupSlot(tok)
	if slot == nil {
		s.PacketsDropped.Add(1)
		return
	}
	pkt, err := OpenPacket(slot.keys, true, pktSeq, raw)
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
		bs.promoteSlot(slot)
	}

	s.PacketsIn.Add(1)
	now := time.Now()
	nowNs := now.UnixNano()

	// TR-03: RFC 9000 §8.2 PATH_RESPONSE validation completes peer address binding/roaming.
	if pkt.Type == pktPathResponse {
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
		pv := bs.pendingPath
		if pv != nil && nowNs <= pv.expiresNs && udpAddrEqual(pv.peer, peer) &&
			len(pkt.Payload) == pathChallengeLen && subtle.ConstantTimeCompare(pkt.Payload, pv.nonce[:]) == 1 {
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
			bs.pendingPath = nil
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
		} else if bs.allowChallengeLocked(nowNs) {
			if _, rerr := rand.Read(chalNonce[:]); rerr == nil {
				payCopy := make([]byte, len(pkt.Payload))
				copy(payCopy, pkt.Payload)
				bs.pendingPath = &pendingPathChallenge{
					peer:         cloneUDPAddr(peer),
					nonce:        chalNonce,
					expiresNs:    nowNs + int64(pathChallengeTTL),
					hasProbe:     true,
					probeFlowID:  pkt.FlowID,
					probeSubSeq:  pkt.SubSeq,
					probePayload: payCopy,
				}
				sendChal = true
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
			// Valid single-use server-generated E2E nonce proves reachability in 1 RTT!
			bs.hasMigOffer = false
			bs.peerAddr = cloneUDPAddr(peer)
			bs.peerSeen.Store(nowNs)
			sendOK = true
		} else if udpAddrEqual(bs.peerAddr, peer) {
			if !bs.allowProbeLocked(nowNs) {
				bs.peerMu.Unlock()
				s.PacketsDropped.Add(1)
				return
			}
			bs.peerSeen.Store(nowNs)
			sendOK = true
		} else if bs.allowChallengeLocked(nowNs) {
			if _, rerr := rand.Read(chalNonce[:]); rerr == nil {
				nonceCopy := make([]byte, len(pkt.Payload))
				copy(nonceCopy, pkt.Payload)
				bs.pendingPath = &pendingPathChallenge{
					peer:          cloneUDPAddr(peer),
					nonce:         chalNonce,
					expiresNs:     nowNs + int64(pathChallengeTTL),
					hasMigrate:    true,
					migrateSubSeq: pkt.SubSeq,
					migrateNonce:  nonceCopy,
				}
				sendChal = true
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

	// TR-03: For data/bulk packets, NEVER switch bs.peerAddr on IP:port change without
	// RFC 9000 PATH_CHALLENGE / PATH_RESPONSE validation!
	peerValidated := false
	var sendRoamChal bool
	var roamChalNonce [pathChallengeLen]byte
	bs.peerMu.Lock()
	if udpAddrEqual(bs.peerAddr, peer) {
		peerValidated = true
		bs.peerSeen.Store(nowNs)
	} else {
		needChal := bs.pendingPath == nil || nowNs > bs.pendingPath.expiresNs || !udpAddrEqual(bs.pendingPath.peer, peer)
		if needChal && bs.allowChallengeLocked(nowNs) {
			if _, rerr := rand.Read(roamChalNonce[:]); rerr == nil {
				bs.pendingPath = &pendingPathChallenge{
					peer:      cloneUDPAddr(peer),
					nonce:     roamChalNonce,
					expiresNs: nowNs + int64(pathChallengeTTL),
				}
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
			fe := bs.flowFEC.getOrCreate(pkt.FlowID)
			fe.fecDec.RecordData(pkt.SubSeq, pkt.Payload)
			for _, rp := range fe.rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
				s.FECRecovered.Add(1)
				bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		}
		bs.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
	case pktDatagramFEC:
		fe := bs.flowFEC.getOrCreate(pkt.FlowID)
		if recSeq, recPay, ok := fe.fecDec.Recover(pkt.Payload); ok {
			s.FECRecovered.Add(1)
			bs.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
		}
	case pktDatagramRLNC:
		fe := bs.flowFEC.getOrCreate(pkt.FlowID)
		for _, rp := range fe.rlncDec.AddCoded(pkt.Payload) {
			s.FECRecovered.Add(1)
			bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
		}
	case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
		bs.bulkMu.Lock()
		st := bs.bulks[pkt.FlowID]
		isNew := false
		if st == nil && pkt.Type == pktBulkData && peerValidated && bs.bulks != nil && len(bs.bulks) < 64 {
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
		if st != nil {
			st.HandlePacket(pkt)
			if pkt.Type == pktBulkClose {
				bs.bulkMu.Lock()
				if bs.bulks != nil && bs.bulks[pkt.FlowID] == st {
					delete(bs.bulks, pkt.FlowID)
				}
				bs.bulkMu.Unlock()
			}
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
		all := make([]*boundServerSession, 0, len(s.bySID))
		for _, bs := range s.bySID {
			all = append(all, bs)
		}
		s.bySID = make(map[[16]byte]*boundServerSession)
		s.byToken = make(map[[8]byte]*boundServerSession)
		s.pendingOffers = make(map[[16]byte]MigrationOffer)
		s.mu.Unlock()
		for _, bs := range all {
			bs.sess.SetDatagramFastPath(nil)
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
	sess      *conflux.Session
	conn      *net.UDPConn
	writeMu   sync.Mutex
	keys      *SessionKeys
	txSeq     atomic.Uint64
	healthy   atomic.Bool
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

	c := &Client{
		sess:        sess,
		conn:        conn,
		keys:        keys,
		enableFEC:   opts.EnableFEC,
		probeWait:   make(map[uint32]chan time.Time),
		migrateWait: make(map[uint32]chan []byte),
		flowFEC:     newFlowFECMap(),
		bulks:       make(map[uint32]*BulkStream),
		closed:      make(chan struct{}),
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

	// Install lock-free datagram fast-path onto Conflux Session.
	sess.SetDatagramFastPath(func(flowID uint32, seq uint32, payload []byte) bool {
		if !c.healthy.Load() || len(payload) > maxUDPPayload {
			return false
		}
		c.lastUseNs.Store(time.Now().UnixNano())
		if err := c.sendPacket(pktDatagram, flowID, seq, payload, true); err != nil {
			c.healthy.Store(false)
			return false
		}
		if c.enableFEC && len(payload) <= maxFECSmallDgramBytes {
			fe := c.flowFEC.getOrCreate(flowID)
			fe.rlncEnc.AddSource(seq, payload)
			if fe.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := fe.rlncEnc.EmitCoded(); ready {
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
	seq := c.txSeq.Add(1)
	wire, err := SealPacket(nil, c.keys, true, seq, pktType, flowID, subSeq, payload, jitterPad)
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
			fe := c.flowFEC.getOrCreate(pkt.FlowID)
			fe.fecDec.RecordData(pkt.SubSeq, pkt.Payload)
			for _, rp := range fe.rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
				c.FECRecovered.Add(1)
				c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		}
		c.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
	case pktDatagramFEC:
		fe := c.flowFEC.getOrCreate(pkt.FlowID)
		if recSeq, recPay, ok := fe.fecDec.Recover(pkt.Payload); ok {
			c.FECRecovered.Add(1)
			c.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
		}
	case pktDatagramRLNC:
		fe := c.flowFEC.getOrCreate(pkt.FlowID)
		for _, rp := range fe.rlncDec.AddCoded(pkt.Payload) {
			c.FECRecovered.Add(1)
			c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
		}
	case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
		c.bulkMu.Lock()
		st := c.bulks[pkt.FlowID]
		c.bulkMu.Unlock()
		if st != nil {
			st.HandlePacket(pkt)
			if pkt.Type == pktBulkClose {
				c.bulkMu.Lock()
				if c.bulks != nil && c.bulks[pkt.FlowID] == st {
					delete(c.bulks, pkt.FlowID)
				}
				c.bulkMu.Unlock()
			}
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
			c.sess.SetDatagramFastPath(nil)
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
