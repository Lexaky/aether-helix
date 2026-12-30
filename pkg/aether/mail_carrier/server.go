package mail_carrier

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
)

// Server accepts multiplexed client virtual legs arriving via IMAP4rev1 drafts using a
// multi-lane parallel TX APPEND pool (default 4 lanes) + 1 fast streaming RX session.
type Server struct {
	cfg          Config
	txKey        [32]byte
	rxKey        [32]byte
	txSubjPrefix string
	rxSubjPrefix string
	txFolder     string
	rxFolder     string
	singleFolder bool
	onStream     func(io.ReadWriteCloser)

	ctx    context.Context
	cancel context.CancelFunc

	txWorkers     []*txWorkerSlot
	busyTxWorkers atomic.Int32
	rxMu          sync.Mutex
	rxSess        *imapSession
	rxNudgeCh     chan struct{}
	delCh         chan imap.UID
	lastTxNano    atomic.Int64

	mu          sync.Mutex
	conns       map[[8]byte]*serverConn
	connOrder   [][8]byte
	rrIdx       int
	closedConns map[[8]byte]int64 // bounded tombstone map preventing late-draft resurrection
	finQueue     chan [8]byte      // best-effort FIN notifications for closed conns
	txWakeCh     chan struct{}     // wakes primary TX lane 0
	txBulkWakeCh chan struct{}     // wakes auxiliary bulk TX lanes 1..N-1 when >= bulkLaneThreshold queued

	SessionsTotal atomic.Int64
	DraftsSent    atomic.Int64
	DraftsRecv    atomic.Int64
	Reconnects    atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

const (
	maxProcessedUIDsCap = 8192 // R2-NC-23: bound processedUIDs map even under prolonged gaps
	maxSafeUIDLag       = 4096 // R2-NC-23: cap fastMinUID - safeMinUID lag
	maxDeferredEarlyUID = 256  // R2-NC-24: cap deferred out-of-order Seq>=2 drafts awaiting Seq==1
)

var (
	// R2-NC-23: Evict serverConns stuck behind an unresolved sequence gap so one conn cannot freeze safeMinUID!
	maxReorderGapTimeout = 45 * time.Second
	// R2-NC-24: Short grace window to retry early out-of-order Seq>=2 drafts before Seq==1 commits on IMAP shard!
	earlySeqDeferGrace = 10 * time.Second
)

type serverConn struct {
	srv      *Server
	connID   [8]byte
	rxQueue  *byteQueue
	reorder  *seqReorder
	txBuf    *txByteBuffer
	pumpMu   sync.Mutex
	finSent  atomic.Bool
	wantFIN  atomic.Bool
	lastAct  atomic.Int64
	closed   atomic.Bool
	closeOne sync.Once
}

func newServerConn(srv *Server, connID [8]byte) *serverConn {
	sc := &serverConn{
		srv:     srv,
		connID:  connID,
		rxQueue: newByteQueue(defaultMaxRxBufBytes),
		reorder: newSeqReorder(),
		txBuf:   newTxByteBufferWithChunk(defaultMaxTxBufBytes, srv.cfg.MaxChunkBytes),
	}
	sc.lastAct.Store(time.Now().Unix())
	return sc
}

// pumpReorderToRxQueue drains staged in-order chunks from sc.reorder into sc.rxQueue incrementally
// up to sc.rxQueue.Available() headroom without tripping errQueueFull on healthy bulk streams (R2-NC-24).
func (sc *serverConn) pumpReorderToRxQueue() {
	sc.pumpMu.Lock()
	defer sc.pumpMu.Unlock()
	if sc.closed.Load() {
		return
	}
	avail := sc.rxQueue.Available()
	if avail <= 0 {
		return
	}
	chunks := sc.reorder.PopReadyFit(avail)
	for _, ch := range chunks {
		if err := sc.rxQueue.TryPush(ch); err != nil {
			sc.closeLocalWithErr(true, errQueueFull)
			return
		}
	}
}

func (sc *serverConn) Read(p []byte) (int, error) {
	sc.pumpReorderToRxQueue()
	n, err := sc.rxQueue.Read(p)
	if n > 0 {
		sc.lastAct.Store(time.Now().Unix())
		sc.pumpReorderToRxQueue()
	}
	return n, err
}

func (sc *serverConn) Write(p []byte) (int, error) {
	if sc.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := sc.txBuf.Write(p)
	if n > 0 {
		sc.lastAct.Store(time.Now().Unix())
		sc.srv.signalTx()
		if sc.txBuf.Len() >= sc.txBuf.bulkThresh {
			sc.srv.signalBulkTx()
		}
	}
	return n, err
}

func (sc *serverConn) LocalAddr() net.Addr  { return mailAddr{"mail-imap-srv", sc.srv.cfg.Username} }
func (sc *serverConn) RemoteAddr() net.Addr { return mailAddr{"mail-imap-cli", hex.EncodeToString(sc.connID[:])} }
func (sc *serverConn) SetReadDeadline(t time.Time) error {
	sc.rxQueue.SetReadDeadline(t)
	return nil
}
func (sc *serverConn) SetWriteDeadline(_ time.Time) error { return nil }
func (sc *serverConn) SetDeadline(t time.Time) error      { return sc.SetReadDeadline(t) }

func (sc *serverConn) Close() error {
	sc.closeLocal(true)
	return nil
}

func (sc *serverConn) closeLocal(notifyPeer bool) {
	sc.closeLocalWithErr(notifyPeer, io.EOF)
}

func (sc *serverConn) closeLocalWithErr(notifyPeer bool, readErr error) {
	sc.closeOne.Do(func() {
		if readErr == io.EOF {
			// Drain any already-contiguous chunks before signaling clean EOF.
			sc.pumpReorderToRxQueue()
		}
		sc.closed.Store(true)
		sc.rxQueue.Close(readErr)
		sc.txBuf.Close()
		sc.srv.removeConn(sc.connID)
		if notifyPeer && sc.finSent.CompareAndSwap(false, true) {
			select {
			case sc.srv.finQueue <- sc.connID:
				sc.srv.signalTx()
			default:
			}
		}
	})
}

// StartServer connects to the IMAP mailbox, resolves/creates folders, cleans stale drafts,
// and starts accepting client virtual streams via onStream across a multi-lane TX pool.
func StartServer(parent context.Context, cfg Config, onStream func(io.ReadWriteCloser)) (*Server, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if parent == nil {
		parent = context.Background()
	}

	type connRes struct {
		sess *imapSession
		err  error
	}
	rxCh := make(chan connRes, 1)
	go func() {
		if !sleepWithContext(parent, 120*time.Millisecond) {
			rxCh <- connRes{err: parent.Err()}
			return
		}
		s, err := connectIMAPSession(parent, cfg)
		rxCh <- connRes{sess: s, err: err}
	}()

	txSess0, err := connectIMAPSession(parent, cfg)
	if err != nil {
		if rr := <-rxCh; rr.sess != nil {
			_ = rr.sess.Close()
		}
		return nil, fmt.Errorf("mail server tx connect: %w", err)
	}
	txFolder, rxFolder, singleFolder, err := txSess0.resolveFolders(parent, true)
	if err != nil {
		_ = txSess0.Close()
		if rr := <-rxCh; rr.sess != nil {
			_ = rr.sess.Close()
		}
		return nil, fmt.Errorf("mail server folders: %w", err)
	}

	rxRes := <-rxCh
	if rxRes.err != nil {
		_ = txSess0.Close()
		return nil, fmt.Errorf("mail server rx connect: %w", rxRes.err)
	}
	rxSess := rxRes.sess

	selData, err := rxSess.selectMailbox(parent, rxFolder)
	if err != nil {
		_ = txSess0.Close()
		_ = rxSess.Close()
		return nil, fmt.Errorf("mail server rx select %q: %w", rxFolder, err)
	}

	// Server writes S2C and reads C2S.
	txKey := deriveDirKey(cfg.PSK, cfg.Channel, "S2C")
	rxKey := deriveDirKey(cfg.PSK, cfg.Channel, "C2S")
	txPref := subjectTagPrefix(txKey, "S2C")
	rxPref := subjectTagPrefix(rxKey, "C2S")

	cleaned := 0
	if selData == nil || selData.NumMessages > 0 {
		cleanCtx, cleanCancel := context.WithTimeout(parent, 4*time.Second)
		subjFilter := ""
		if singleFolder {
			subjFilter = rxPref
		}
		cleaned = rxSess.cleanupStaleDrafts(cleanCtx, subjFilter, rxKey, cfg.StaleDraftAge)
		cleanCancel()
	}

	nTx := cfg.effectiveTxWorkers(true)
	workers := make([]*txWorkerSlot, nTx)
	for i := 0; i < nTx; i++ {
		workers[i] = &txWorkerSlot{}
	}
	workers[0].sess = txSess0

	srvCtx, srvCancel := context.WithCancel(parent)
	s := &Server{
		cfg:          cfg,
		txKey:        txKey,
		rxKey:        rxKey,
		txSubjPrefix: txPref,
		rxSubjPrefix: rxPref,
		txFolder:     txFolder,
		rxFolder:     rxFolder,
		singleFolder: singleFolder,
		onStream:     onStream,
		ctx:          srvCtx,
		cancel:       srvCancel,
		txWorkers:    workers,
		rxSess:       rxSess,
		rxNudgeCh:    make(chan struct{}, 1),
		delCh:        make(chan imap.UID, 512),
		conns:        make(map[[8]byte]*serverConn),
		closedConns:  make(map[[8]byte]int64),
		finQueue:     make(chan [8]byte, 64),
		txWakeCh:     make(chan struct{}, 1),
		txBulkWakeCh: make(chan struct{}, nTx),
	}

	var initUIDVal uint32
	if selData != nil {
		initUIDVal = selData.UIDValidity
	}

	cfg.logf("Mail-Drafts Server READY (%s, user=%s, tx=%s, rx=%s, lanes=%d, chunk=%dKiB, single=%v, caps=[%s], stale_cleaned=%d)",
		cfg.ServerAddr, cfg.Username, txFolder, rxFolder, nTx, cfg.MaxChunkBytes/1024, singleFolder, formatCapsSummary(rxSess.caps), cleaned)

	s.wg.Add(nTx + 3)
	go s.rxLoop(initUIDVal)
	for i := 0; i < nTx; i++ {
		go s.txWorkerLoop(i)
	}
	go s.gcLoop()
	go func() {
		defer s.wg.Done()
		runDeleteJanitor(s.ctx, s.cfg, s.rxFolder, s.delCh)
	}()
	return s, nil
}

// TxFolder returns the outbound S2C folder name selected by the server.
func (s *Server) TxFolder() string { return s.txFolder }

// RxFolder returns the inbound C2S folder name monitored by the server.
func (s *Server) RxFolder() string { return s.rxFolder }

// TxWorkers returns the number of configured parallel TX IMAP worker lanes.
func (s *Server) TxWorkers() int { return len(s.txWorkers) }

func (s *Server) signalTx() {
	select {
	case s.txWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) signalBulkTx() {
	select {
	case s.txBulkWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) nudgeRxActive() {
	s.lastTxNano.Store(time.Now().UnixNano())
	select {
	case s.rxNudgeCh <- struct{}{}:
	default:
	}
}

func (s *Server) enqueueDelete(uid imap.UID) {
	if uid == 0 {
		return
	}
	select {
	case s.delCh <- uid:
	default:
	}
}

func (s *Server) tombstoneTTL() time.Duration {
	minTTL := 2*maxEnvelopeClockSkew + time.Minute
	if s.cfg.SessionIdleTimeout > minTTL {
		return s.cfg.SessionIdleTimeout
	}
	return minTTL
}

func (s *Server) removeConn(connID [8]byte) {
	now := time.Now().Unix()
	tombCutoff := now - int64(s.tombstoneTTL()/time.Second)
	s.mu.Lock()
	if _, ok := s.conns[connID]; ok {
		delete(s.conns, connID)
		for i, id := range s.connOrder {
			if id == connID {
				s.connOrder = append(s.connOrder[:i], s.connOrder[i+1:]...)
				break
			}
		}
	}
	// TR-05 / TR-07: Always tombstone closed/evicted connIDs; evict expired/oldest if cap reached.
	if len(s.closedConns) >= 4096 {
		for id, ts := range s.closedConns {
			if ts < tombCutoff {
				delete(s.closedConns, id)
			}
		}
		if len(s.closedConns) >= 4096 {
			var oldestID [8]byte
			var oldestTS int64
			first := true
			for id, ts := range s.closedConns {
				if first || ts < oldestTS {
					oldestID = id
					oldestTS = ts
					first = false
				}
			}
			if !first {
				delete(s.closedConns, oldestID)
			}
		}
	}
	s.closedConns[connID] = now
	s.mu.Unlock()
}

func (s *Server) getOrCreateConn(connID [8]byte, allowCreate bool) (*serverConn, bool) {
	s.mu.Lock()
	if sc, ok := s.conns[connID]; ok {
		s.mu.Unlock()
		return sc, false
	}
	if !allowCreate || s.closed.Load() {
		s.mu.Unlock()
		return nil, false
	}
	if _, tomb := s.closedConns[connID]; tomb {
		s.mu.Unlock()
		return nil, false
	}
	if len(s.conns) >= s.cfg.MaxServerConns {
		s.mu.Unlock()
		return nil, false
	}
	sc := newServerConn(s, connID)
	s.conns[connID] = sc
	s.connOrder = append(s.connOrder, connID)
	s.mu.Unlock()
	s.SessionsTotal.Add(1)
	if s.onStream != nil {
		go func() {
			defer sc.Close()
			s.onStream(sc)
		}()
	}
	return sc, true
}

func (s *Server) isConnTombstoned(connID [8]byte) bool {
	s.mu.Lock()
	_, tomb := s.closedConns[connID]
	s.mu.Unlock()
	return tomb
}

// evictStalledGappedConns closes any serverConn stuck behind an unresolved sequence gap longer
// than maxReorderGapTimeout so a single gapped conn can never freeze safeMinUID or force a polling storm (R2-NC-23).
func (s *Server) evictStalledGappedConns(now time.Time) int {
	if maxReorderGapTimeout <= 0 {
		return 0
	}
	var stalled []*serverConn
	s.mu.Lock()
	for _, sc := range s.conns {
		if sc != nil && sc.reorder.GapAge(now) >= maxReorderGapTimeout {
			stalled = append(stalled, sc)
		}
	}
	s.mu.Unlock()
	for _, sc := range stalled {
		sc.closeLocalWithErr(true, errReorderGapTimeout)
	}
	return len(stalled)
}

func (s *Server) reorderGapState() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.connOrder {
		sc := s.conns[id]
		if sc == nil {
			continue
		}
		if seq, has := sc.reorder.GapSeq(); has {
			// Combine connID prefix + stuck Seq so gap timer tracks the exact blocked sequence!
			key := (uint64(id[0])<<56 | uint64(id[1])<<48 | uint64(id[2])<<40 | uint64(id[3])<<32) ^ seq
			if key == 0 {
				key = 1
			}
			return key, true
		}
	}
	return 0, false
}

func (s *Server) rxLoop(initUIDValidity uint32) {
	defer s.wg.Done()
	uidValidity := initUIDValidity
	var fastMinUID imap.UID = 1
	var safeMinUID imap.UID = 1
	processedUIDs := make(map[imap.UID]struct{}, 64)
	deferredEarly := make(map[imap.UID]time.Time)
	var gapSince time.Time
	var stuckGapKey uint64
	var stuckGapSince time.Time
	lastActivity := time.Now()
	lastRefresh := time.Now()
	lastReselect := time.Now()
	backoff := 300 * time.Millisecond
	wokeByExists := false
	wokeFromWait := false
	subjFilter := ""
	if s.singleFolder {
		subjFilter = s.rxSubjPrefix
	}

	pruneProcessed := func(floor imap.UID) {
		if len(processedUIDs) > 256 {
			for u := range processedUIDs {
				if u < floor {
					delete(processedUIDs, u)
				}
			}
		}
		// R2-NC-23: Hard ceiling on processedUIDs even if safeMinUID lags!
		if len(processedUIDs) > maxProcessedUIDsCap {
			var minKeep imap.UID
			if fastMinUID > maxSafeUIDLag {
				minKeep = fastMinUID - maxSafeUIDLag
			}
			for u := range processedUIDs {
				if u < minKeep || len(processedUIDs) > maxProcessedUIDsCap {
					delete(processedUIDs, u)
				}
			}
		}
		now := time.Now()
		for u, ts := range deferredEarly {
			if u < floor || now.Sub(ts) >= earlySeqDeferGrace {
				delete(deferredEarly, u)
				processedUIDs[u] = struct{}{}
				s.enqueueDelete(u)
			}
		}
	}

	for s.ctx.Err() == nil {
		s.rxMu.Lock()
		sess := s.rxSess
		s.rxMu.Unlock()

		if sess != nil && time.Since(lastRefresh) >= s.cfg.IdleRefresh {
			s.rxMu.Lock()
			if s.rxSess == sess {
				s.rxSess = nil
			}
			s.rxMu.Unlock()
			_ = sess.Close()
			sess = nil
		}

		if sess == nil {
			ns, err := connectIMAPSession(s.ctx, s.cfg)
			if err != nil {
				if s.ctx.Err() != nil {
					return
				}
				if !sleepWithContext(s.ctx, backoff) {
					return
				}
				backoff = min(backoff*2, 5*time.Second)
				continue
			}
			sel, err := ns.selectMailbox(s.ctx, s.rxFolder)
			if err != nil {
				_ = ns.Close()
				if !sleepWithContext(s.ctx, backoff) {
					return
				}
				backoff = min(backoff*2, 5*time.Second)
				continue
			}
			if sel != nil && sel.UIDValidity != uidValidity {
				uidValidity = sel.UIDValidity
				fastMinUID = 1
				safeMinUID = 1
				clear(processedUIDs)
				clear(deferredEarly)
				gapSince = time.Time{}
				stuckGapKey = 0
				stuckGapSince = time.Time{}
			}
			s.rxMu.Lock()
			if s.closed.Load() {
				s.rxMu.Unlock()
				_ = ns.Close()
				return
			}
			s.rxSess = ns
			s.rxMu.Unlock()
			sess = ns
			lastRefresh = time.Now()
			lastReselect = lastRefresh
			backoff = 300 * time.Millisecond
			wokeByExists = false
			wokeFromWait = false
			s.Reconnects.Add(1)
		}

		if sess.drainWake() {
			wokeByExists = true
		}
		s.evictStalledGappedConns(time.Now())
		_, hasGap := s.reorderGapState()
		hasDeferredEarly := len(deferredEarly) > 0
		fetchMin := fastMinUID
		useDirect := !s.singleFolder && wokeByExists && !hasGap && !hasDeferredEarly && safeMinUID == fastMinUID
		if hasGap || hasDeferredEarly || (!useDirect && safeMinUID < fastMinUID) {
			fetchMin = safeMinUID
			useDirect = false
		}
		wasWokeFromWait := wokeFromWait
		wokeByExists = false
		wokeFromWait = false

		minFetchedUID, maxSeenUID, gotCount, err := sess.fetchDraftsStream(s.ctx, fetchMin, subjFilter, useDirect, processedUIDs, func(d fetchedDraft) bool {
			envRaw, ok := decodeDraftMIME(d.Body)
			if !ok {
				processedUIDs[d.UID] = struct{}{}
				return true
			}
			env, derr := decodeEnvelope(s.rxKey, envRaw)
			if derr != nil {
				processedUIDs[d.UID] = struct{}{}
				return true // Ignore unrelated drafts or forged/corrupted drafts
			}
			now := time.Now()
			// TR-07: Enforce envelope timestamp freshness (±5m skew) to block cross-restart/stale replays!
			if !isEnvelopeTimestampFresh(env.Timestamp, now, maxEnvelopeClockSkew) {
				processedUIDs[d.UID] = struct{}{}
				s.enqueueDelete(d.UID)
				return true
			}
			if env.Flags&FlagFIN != 0 {
				processedUIDs[d.UID] = struct{}{}
				s.enqueueDelete(d.UID)
				s.DraftsRecv.Add(1)
				lastActivity = now
				sc, _ := s.getOrCreateConn(env.ConnID, false)
				if sc != nil {
					sc.closeLocal(false)
				}
				return true
			}

			// TR-07 + R2-NC-24: Reject non-Seq-1 creation of new serverConn, while deferring early
			// out-of-order Seq>=2 drafts (for non-tombstoned conns) across a short grace window instead
			// of permanently deleting/dropping them before Seq=1 commits on distributed IMAP shards!
			allowCreate := env.Seq == 1
			sc, _ := s.getOrCreateConn(env.ConnID, allowCreate)
			if sc == nil {
				if env.Seq > 1 && !s.isConnTombstoned(env.ConnID) && !s.closed.Load() {
					if firstSeen, exists := deferredEarly[d.UID]; exists {
						if now.Sub(firstSeen) < earlySeqDeferGrace {
							return true // Keep awaiting Seq==1
						}
						delete(deferredEarly, d.UID)
					} else if len(deferredEarly) < maxDeferredEarlyUID {
						deferredEarly[d.UID] = now
						if d.UID < safeMinUID {
							safeMinUID = d.UID
						}
						return true
					}
				}
				processedUIDs[d.UID] = struct{}{}
				s.enqueueDelete(d.UID)
				return true
			}

			delete(deferredEarly, d.UID)
			processedUIDs[d.UID] = struct{}{}
			s.enqueueDelete(d.UID)
			s.DraftsRecv.Add(1)
			lastActivity = now

			// R2-NC-23 + R2-NC-24: Only refresh sc.lastAct on novel Seq accepted by reorder, and
			// incrementally drain staged ready chunks into rxQueue up to available headroom!
			accepted, rerr := sc.reorder.InsertBuffered(env.Seq, env.Payload, now)
			if rerr != nil {
				sc.closeLocalWithErr(true, errQueueFull)
				return true
			}
			if accepted {
				sc.lastAct.Store(now.Unix())
			}
			sc.pumpReorderToRxQueue()
			return true
		})
		if err != nil {
			// R2-NC-17: Advance fastMinUID past any poisoned UID observed before aborting the socket!
			if maxSeenUID >= fastMinUID && maxSeenUID > 0 {
				if maxSeenUID < math.MaxUint32 {
					fastMinUID = maxSeenUID + 1
				} else {
					fastMinUID = math.MaxUint32
				}
			}
			s.dropRxSession(sess)
			if s.ctx.Err() != nil {
				return
			}
			if !sleepWithContext(s.ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}
		backoff = 300 * time.Millisecond

		s.evictStalledGappedConns(time.Now())
		gapKeyNow, hasGapNow := s.reorderGapState()
		if hasGapNow {
			if gapKeyNow != stuckGapKey {
				stuckGapKey = gapKeyNow
				stuckGapSince = time.Now()
			}
		} else {
			stuckGapKey = 0
			stuckGapSince = time.Time{}
		}
		if maxSeenUID >= fastMinUID && maxSeenUID > 0 {
			prevFast := fastMinUID
			// R2-NC-16: Guard uint32 MaxUint32 wraparound on fastMinUID!
			if maxSeenUID < math.MaxUint32 {
				fastMinUID = maxSeenUID + 1
			} else {
				fastMinUID = math.MaxUint32
			}
			if !hasGapNow && len(deferredEarly) == 0 {
				if minFetchedUID <= prevFast && int(maxSeenUID-prevFast+1) <= gotCount {
					safeMinUID = fastMinUID
					gapSince = time.Time{}
				} else if gapSince.IsZero() {
					gapSince = time.Now()
				}
			} else if gapSince.IsZero() {
				gapSince = time.Now()
			}
		}
		// R2-NC-23: Cap fastMinUID - safeMinUID lag so safeMinUID can never stay frozen unboundedly.
		if fastMinUID > maxSafeUIDLag && safeMinUID < fastMinUID-maxSafeUIDLag {
			safeMinUID = fastMinUID - maxSafeUIDLag
		}
		if !hasGapNow && len(deferredEarly) == 0 && safeMinUID < fastMinUID {
			if !gapSince.IsZero() && time.Since(gapSince) >= 8*time.Second {
				safeMinUID = fastMinUID
				gapSince = time.Time{}
			} else if gotCount == 0 && !useDirect && fetchMin == safeMinUID && !gapSince.IsZero() && time.Since(gapSince) >= 2*time.Second {
				safeMinUID = fastMinUID
				gapSince = time.Time{}
			}
		}
		pruneProcessed(safeMinUID)

		recentAct := lastActivity
		if txNs := s.lastTxNano.Load(); txNs > 0 {
			if txT := time.Unix(0, txNs); txT.After(recentAct) {
				recentAct = txT
			}
		}
		activeMode := hasGapNow || time.Since(recentAct) < 12*time.Second

		// Self-heal snapshot refresh:
		//   1. If the SAME missing Seq stays stuck behind a gap for >= 1.5s (EVEN when newer drafts
		//      keep arriving with gotCount > 0!), immediately re-SELECT (~150ms) so Yandex shard-lag
		//      never deadlocks the connection's seqReorder queue!
		//   2. Also re-SELECT if * EXISTS woke waitForActivity yet fetch returned 0.
		if time.Since(lastReselect) >= 1500*time.Millisecond {
			stuckGapTimeout := hasGapNow && !stuckGapSince.IsZero() && time.Since(stuckGapSince) >= 1500*time.Millisecond
			if stuckGapTimeout || (gotCount == 0 && wasWokeFromWait) {
				sel, serr := sess.selectMailbox(s.ctx, s.rxFolder)
				if serr != nil {
					s.dropRxSession(sess)
					continue
				}
				if sel != nil && sel.UIDValidity != uidValidity {
					uidValidity = sel.UIDValidity
					fastMinUID = 1
					safeMinUID = 1
					clear(processedUIDs)
					gapSince = time.Time{}
					stuckGapKey = 0
					stuckGapSince = time.Time{}
				}
				lastReselect = time.Now()
				wokeByExists = false
				wokeFromWait = false
				continue
			}
		}

		if sess.drainWake() {
			wokeByExists = true
			continue
		}
		if gotCount >= maxFetchBatchUIDs || (s.singleFolder && gotCount > 0) {
			continue
		}

		waitDur := s.cfg.SafetyRescan
		if hasGapNow {
			if waitDur > 150*time.Millisecond {
				waitDur = 150 * time.Millisecond
			}
		} else if activeMode {
			if waitDur > 1500*time.Millisecond {
				waitDur = 1500 * time.Millisecond
			}
		} else {
			select {
			case <-s.rxNudgeCh:
			default:
			}
		}
		woke, werr := sess.waitForActivity(s.ctx, activeMode, waitDur, s.rxNudgeCh)
		if woke {
			wokeByExists = true
			wokeFromWait = true
		}
		if werr != nil {
			s.dropRxSession(sess)
			if s.ctx.Err() != nil {
				return
			}
		}
	}
}

func (s *Server) txWorkerLoop(idx int) {
	defer s.wg.Done()

	// Stagger warm-up of auxiliary server TX workers (1..N-1) so startup is instant and avoids burst login limits.
	if idx > 0 {
		if !sleepWithContext(s.ctx, time.Duration(idx)*180*time.Millisecond) {
			return
		}
		if sess, err := connectIMAPSession(s.ctx, s.cfg); err == nil {
			slot := s.txWorkers[idx]
			slot.mu.Lock()
			if s.closed.Load() {
				slot.mu.Unlock()
				_ = sess.Close()
				return
			}
			if slot.sess == nil {
				slot.sess = sess
				slot.mu.Unlock()
				s.signalBulkTx()
			} else {
				slot.mu.Unlock()
				_ = sess.Close()
			}
		}
	}

	for {
		if idx == 0 {
			select {
			case <-s.ctx.Done():
				return
			case <-s.txWakeCh:
			}
		} else {
			select {
			case <-s.ctx.Done():
				return
			case <-s.txBulkWakeCh:
			}
		}
		for {
			if s.ctx.Err() != nil {
				return
			}
			// Drain one pending FIN notification if available.
			select {
			case finID := <-s.finQueue:
				if envBytes, err := encodeEnvelope(s.txKey, envelope{
					Flags:     FlagFIN,
					ConnID:    finID,
					Seq:       0,
					Timestamp: time.Now().Unix(),
				}); err == nil {
					subj := formatDraftSubject(s.txSubjPrefix, finID, 0)
					_ = s.appendWithRetry(idx, encodeDraftMIME(s.cfg.Username, subj, envBytes))
				}
				continue
			default:
			}

			sc, blen := s.pickNextTxConn()
			if sc == nil {
				break
			}
			// Smart lane gating: let lane 0 coalesce small/chatty replies (< 32 KiB) cleanly in order,
			// while auxiliary lanes 1..N-1 immediately kick in for bulk transfers (>= 32 KiB) or if lane 0 is idle!
			if idx > 0 && blen > 0 && blen < sc.txBuf.bulkThresh && s.busyTxWorkers.Load() > 0 && !(sc.wantFIN.Load() && !sc.finSent.Load()) {
				break
			}
			if blen > 0 && blen < s.cfg.MaxChunkBytes {
				cw := s.cfg.CoalesceWindow
				if s.busyTxWorkers.Load() > 0 {
					cw = s.cfg.bulkCoalesceWindow()
				}
				timer := time.NewTimer(cw)
				select {
				case <-timer.C:
				case <-sc.txBuf.fullCh:
					timer.Stop()
				case <-s.ctx.Done():
					timer.Stop()
					return
				}
			}

			chunk, seq := sc.txBuf.DrainUpToWithSeq(s.cfg.MaxChunkBytes)
			if sc.txBuf.Len() >= sc.txBuf.bulkThresh {
				// Immediately wake another idle bulk TX lane so multi-chunk downloads stripe in parallel!
				s.signalBulkTx()
			}
			if len(chunk) > 0 {
				envBytes, err := encodeEnvelope(s.txKey, envelope{
					Flags:     FlagDATA,
					ConnID:    sc.connID,
					Seq:       seq,
					Timestamp: time.Now().Unix(),
					Payload:   chunk,
				})
				if err == nil {
					subj := formatDraftSubject(s.txSubjPrefix, sc.connID, seq)
					s.busyTxWorkers.Add(1)
					s.nudgeRxActive()
					aerr := s.appendWithRetry(idx, encodeDraftMIME(s.cfg.Username, subj, envBytes))
					s.busyTxWorkers.Add(-1)
					if aerr != nil {
						sc.closeLocal(false)
					} else {
						s.nudgeRxActive()
						s.DraftsSent.Add(1)
					}
				}
			}
			if sc.wantFIN.Load() && sc.txBuf.Len() == 0 && sc.finSent.CompareAndSwap(false, true) {
				if envBytes, err := encodeEnvelope(s.txKey, envelope{
					Flags:     FlagFIN,
					ConnID:    sc.connID,
					Seq:       0,
					Timestamp: time.Now().Unix(),
				}); err == nil {
					subj := formatDraftSubject(s.txSubjPrefix, sc.connID, 0)
					_ = s.appendWithRetry(idx, encodeDraftMIME(s.cfg.Username, subj, envBytes))
				}
			}
		}
	}
}

func (s *Server) pickNextTxConn() (*serverConn, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.connOrder)
	if n == 0 {
		return nil, 0
	}
	for i := 0; i < n; i++ {
		idx := (s.rrIdx + i) % n
		id := s.connOrder[idx]
		sc := s.conns[id]
		if sc == nil {
			continue
		}
		blen := sc.txBuf.Len()
		if blen > 0 || (sc.wantFIN.Load() && !sc.finSent.Load()) {
			s.rrIdx = (idx + 1) % n
			return sc, blen
		}
	}
	return nil, 0
}

func (s *Server) appendWithRetry(idx int, mimeBody []byte) error {
	slot := s.txWorkers[idx]
	backoff := 250 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		slot.mu.Lock()
		sess := slot.sess
		slot.mu.Unlock()

		if sess == nil {
			ns, rerr := connectIMAPSession(s.ctx, s.cfg)
			if rerr != nil {
				lastErr = rerr
				if !sleepWithContext(s.ctx, backoff) {
					return s.ctx.Err()
				}
				backoff = min(backoff*2, 4*time.Second)
				continue
			}
			slot.mu.Lock()
			if s.closed.Load() {
				slot.mu.Unlock()
				_ = ns.Close()
				return errMailClosed
			}
			slot.sess = ns
			slot.mu.Unlock()
			sess = ns
			s.Reconnects.Add(1)
		}

		slot.appendMu.Lock()
		_, err := sess.appendDraft(s.ctx, s.txFolder, mimeBody, s.singleFolder)
		slot.appendMu.Unlock()
		if err == nil {
			return nil
		}
		lastErr = err
		slot.mu.Lock()
		if slot.sess == sess {
			slot.sess = nil
		}
		slot.mu.Unlock()
		_ = sess.Close()

		// Immediate reconnect on first failure of a previously idle socket (0ms wasted delay).
		if attempt == 0 {
			continue
		}
		if !sleepWithContext(s.ctx, backoff) {
			return s.ctx.Err()
		}
		backoff = min(backoff*2, 4*time.Second)
	}
	return fmt.Errorf("mail server tx[%d] append failed: %w", idx, lastErr)
}

func (s *Server) dropRxSession(sess *imapSession) {
	s.rxMu.Lock()
	if s.rxSess == sess {
		s.rxSess = nil
	}
	s.rxMu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

func (s *Server) gcLoop() {
	defer s.wg.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			cutoff := now.Add(-s.cfg.SessionIdleTimeout).Unix()
			tombCutoff := now.Add(-s.tombstoneTTL()).Unix()
			var expired []*serverConn
			s.mu.Lock()
			for _, sc := range s.conns {
				if sc.lastAct.Load() < cutoff {
					expired = append(expired, sc)
				}
			}
			for id, closedAt := range s.closedConns {
				if closedAt < tombCutoff {
					delete(s.closedConns, id)
				}
			}
			s.mu.Unlock()
			for _, sc := range expired {
				sc.closeLocal(true)
			}
			s.evictStalledGappedConns(now)
		}
	}
}

// Close stops all background loops, closes active virtual connections, and closes all IMAP sockets.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()

		s.mu.Lock()
		all := make([]*serverConn, 0, len(s.conns))
		for _, sc := range s.conns {
			all = append(all, sc)
		}
		s.conns = make(map[[8]byte]*serverConn)
		s.connOrder = nil
		s.mu.Unlock()

		for _, sc := range all {
			sc.closeLocal(false)
		}

		for _, slot := range s.txWorkers {
			slot.mu.Lock()
			ts := slot.sess
			slot.sess = nil
			slot.mu.Unlock()
			if ts != nil {
				_ = ts.Close()
			}
		}

		s.rxMu.Lock()
		rs := s.rxSess
		s.rxSess = nil
		s.rxMu.Unlock()
		if rs != nil {
			_ = rs.Close()
		}
	})
	s.wg.Wait()
	return nil
}
