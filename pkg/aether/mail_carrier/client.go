package mail_carrier

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
)

type mailAddr struct {
	net  string
	addr string
}

func (a mailAddr) Network() string { return a.net }
func (a mailAddr) String() string  { return a.addr }

// ClientStats exposes live counters for observability and TUI telemetry.
type ClientStats struct {
	Provider     string
	ServerAddr   string
	TxFolder     string
	RxFolder     string
	SingleFolder bool
	TxWorkers    int
	HasIdle      bool
	HasLiteralP  bool
	HasUIDPlus   bool
	DraftsSent   int64
	DraftsRecv   int64
	BytesTx      int64
	BytesRx      int64
	IdleWakeups  int64
	Reconnects   int64
	LastAppendMs int64
}

type txWorkerSlot struct {
	mu       sync.Mutex
	appendMu sync.Mutex
	sess     *imapSession
}

// ClientConn implements io.ReadWriteCloser (and net.Conn deadlines) over an IMAP4rev1 mailbox
// using a multi-lane parallel APPEND pool for uplink and hybrid active-NOOP / RFC 2177 IDLE +
// streaming direct UID FETCH / batched UID EXPUNGE for downlink.
type ClientConn struct {
	cfg          Config
	connID       [8]byte
	connIDHex    string
	txKey        [32]byte
	rxKey        [32]byte
	txSubjPrefix string
	rxSubjPrefix string
	txFolder     string
	rxFolder     string
	singleFolder bool

	ctx    context.Context
	cancel context.CancelFunc

	txWorkers     []*txWorkerSlot
	busyTxWorkers atomic.Int32
	rxMu          sync.Mutex
	rxSess        *imapSession
	rxNudgeCh     chan struct{}
	delCh         chan imap.UID
	lastTxNano    atomic.Int64

	txBuf   *txByteBuffer
	rxQueue *byteQueue
	reorder *seqReorder
	synSent atomic.Bool
	synCh   chan struct{}
	synOnce sync.Once

	hasIdle     atomic.Bool
	hasLiteralP atomic.Bool
	hasUIDPlus  atomic.Bool

	DraftsSent   atomic.Int64
	DraftsRecv   atomic.Int64
	BytesTx      atomic.Int64
	BytesRx      atomic.Int64
	IdleWakeups  atomic.Int64
	Reconnects   atomic.Int64
	LastAppendMs atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Dial connects persistent IMAP4rev1 sessions (parallel TX worker pool + fast streaming RX),
// resolves folders, and returns a full-duplex ClientConn ready to carry E2E encrypted Helix/Conflux traffic.
func Dial(ctx context.Context, cfg Config) (*ClientConn, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Connect primary TX session and RX session concurrently (staggered 120ms to avoid burst throttling).
	type connRes struct {
		sess *imapSession
		err  error
	}
	rxCh := make(chan connRes, 1)
	go func() {
		if !sleepWithContext(ctx, 120*time.Millisecond) {
			rxCh <- connRes{err: ctx.Err()}
			return
		}
		s, err := connectIMAPSession(ctx, cfg)
		rxCh <- connRes{sess: s, err: err}
	}()

	txSess0, err := connectIMAPSession(ctx, cfg)
	if err != nil {
		if rr := <-rxCh; rr.sess != nil {
			_ = rr.sess.Close()
		}
		return nil, fmt.Errorf("mail tx connect: %w", err)
	}
	txFolder, rxFolder, singleFolder, err := txSess0.resolveFolders(ctx, false)
	if err != nil {
		_ = txSess0.Close()
		if rr := <-rxCh; rr.sess != nil {
			_ = rr.sess.Close()
		}
		return nil, fmt.Errorf("mail folders: %w", err)
	}

	rxRes := <-rxCh
	if rxRes.err != nil {
		_ = txSess0.Close()
		return nil, fmt.Errorf("mail rx connect: %w", rxRes.err)
	}
	rxSess := rxRes.sess

	selData, err := rxSess.selectMailbox(ctx, rxFolder)
	if err != nil {
		_ = txSess0.Close()
		_ = rxSess.Close()
		return nil, fmt.Errorf("mail rx select %q: %w", rxFolder, err)
	}

	txKey := deriveDirKey(cfg.PSK, cfg.Channel, "C2S")
	rxKey := deriveDirKey(cfg.PSK, cfg.Channel, "S2C")
	txPref := subjectTagPrefix(txKey, "C2S")
	rxPref := subjectTagPrefix(rxKey, "S2C")

	var connID [8]byte
	if _, err := rand.Read(connID[:]); err != nil {
		_ = txSess0.Close()
		_ = rxSess.Close()
		return nil, err
	}

	nTx := cfg.effectiveTxWorkers(false)
	workers := make([]*txWorkerSlot, nTx)
	for i := 0; i < nTx; i++ {
		workers[i] = &txWorkerSlot{}
	}
	workers[0].sess = txSess0

	connCtx, connCancel := context.WithCancel(context.Background())
	c := &ClientConn{
		cfg:          cfg,
		connID:       connID,
		connIDHex:    hex.EncodeToString(connID[:]),
		txKey:        txKey,
		rxKey:        rxKey,
		txSubjPrefix: txPref,
		rxSubjPrefix: rxPref,
		txFolder:     txFolder,
		rxFolder:     rxFolder,
		singleFolder: singleFolder,
		ctx:          connCtx,
		cancel:       connCancel,
		txWorkers:    workers,
		rxSess:       rxSess,
		rxNudgeCh:    make(chan struct{}, 1),
		delCh:        make(chan imap.UID, 512),
		txBuf:        newTxByteBufferWithChunk(defaultMaxTxBufBytes, cfg.MaxChunkBytes),
		rxQueue:      newByteQueue(defaultMaxRxBufBytes),
		reorder:      newSeqReorder(),
		synCh:        make(chan struct{}),
	}
	c.hasIdle.Store(rxSess.hasCap(imap.CapIdle))
	c.hasLiteralP.Store(txSess0.hasCap(imap.CapLiteralPlus))
	c.hasUIDPlus.Store(rxSess.hasCap(imap.CapUIDPlus))

	var initUIDVal uint32
	var initMinUID imap.UID = 1
	if selData != nil {
		initUIDVal = selData.UIDValidity
		// Fresh random connID cannot have any replies predating UIDNext, so skip stale old drafts at 0ms cost!
		if selData.UIDNext > 1 {
			initMinUID = selData.UIDNext
		}
	}

	cfg.logf("Mail-Drafts connected (%s, tx=%s, rx=%s, lanes=%d, chunk=%dKiB, single=%v, caps=[%s], conn=%s)",
		cfg.ServerAddr, txFolder, rxFolder, nTx, cfg.MaxChunkBytes/1024, singleFolder, formatCapsSummary(rxSess.caps), c.connIDHex[:8])

	c.wg.Add(nTx + 2)
	for i := 0; i < nTx; i++ {
		go c.txWorkerLoop(i)
	}
	go c.rxLoop(initUIDVal, initMinUID)
	go func() {
		defer c.wg.Done()
		runDeleteJanitor(c.ctx, c.cfg, c.rxFolder, c.delCh)
	}()
	return c, nil
}

// Stats returns a point-in-time snapshot of mail carrier metrics.
func (c *ClientConn) Stats() ClientStats {
	return ClientStats{
		Provider:     c.cfg.Provider,
		ServerAddr:   c.cfg.ServerAddr,
		TxFolder:     c.txFolder,
		RxFolder:     c.rxFolder,
		SingleFolder: c.singleFolder,
		TxWorkers:    len(c.txWorkers),
		HasIdle:      c.hasIdle.Load(),
		HasLiteralP:  c.hasLiteralP.Load(),
		HasUIDPlus:   c.hasUIDPlus.Load(),
		DraftsSent:   c.DraftsSent.Load(),
		DraftsRecv:   c.DraftsRecv.Load(),
		BytesTx:      c.BytesTx.Load(),
		BytesRx:      c.BytesRx.Load(),
		IdleWakeups:  c.IdleWakeups.Load(),
		Reconnects:   c.Reconnects.Load(),
		LastAppendMs: c.LastAppendMs.Load(),
	}
}

func (c *ClientConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	return c.txBuf.Write(p)
}

func (c *ClientConn) Read(p []byte) (int, error) {
	return c.rxQueue.Read(p)
}

func (c *ClientConn) LocalAddr() net.Addr  { return mailAddr{"mail-imap", c.cfg.Username} }
func (c *ClientConn) RemoteAddr() net.Addr { return mailAddr{"mail-imap", c.cfg.ServerAddr} }
func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.rxQueue.SetReadDeadline(t)
	return nil
}
func (c *ClientConn) SetWriteDeadline(_ time.Time) error { return nil }
func (c *ClientConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }

func (c *ClientConn) nudgeRxActive() {
	c.lastTxNano.Store(time.Now().UnixNano())
	select {
	case c.rxNudgeCh <- struct{}{}:
	default:
	}
}

func (c *ClientConn) enqueueDelete(uid imap.UID) {
	if uid == 0 {
		return
	}
	select {
	case c.delCh <- uid:
	default:
	}
}

func (c *ClientConn) txWorkerLoop(idx int) {
	defer c.wg.Done()

	// Stagger warm-up of auxiliary TX workers (1..N-1) so Dial() returns immediately and never trips burst login caps.
	if idx > 0 {
		if !sleepWithContext(c.ctx, time.Duration(idx)*180*time.Millisecond) {
			return
		}
		if sess, err := connectIMAPSession(c.ctx, c.cfg); err == nil {
			slot := c.txWorkers[idx]
			slot.mu.Lock()
			if c.closed.Load() {
				slot.mu.Unlock()
				_ = sess.Close()
				return
			}
			if slot.sess == nil {
				slot.sess = sess
				slot.mu.Unlock()
			} else {
				slot.mu.Unlock()
				_ = sess.Close()
			}
		}
	}

	// Ensure auxiliary lanes (1..N-1) wait until lane 0 has committed Seq=1 (FlagSYN)
	// so Seq>=2 never races ahead of Seq=1 when the server rejects non-Seq-1 conn creation (TR-07).
	if idx > 0 {
		select {
		case <-c.ctx.Done():
			return
		case <-c.synCh:
		}
	}

	for {
		if idx == 0 {
			if c.txBuf.Len() == 0 {
				select {
				case <-c.ctx.Done():
					return
				case <-c.txBuf.wakeCh:
				}
			}
		} else {
			// Smart lane gating: auxiliary TX lanes (1..N-1) only wake for bulk payloads (>= 32 KiB)
			// so chatty small-packet storms (Telegram/DNS) coalesce cleanly in order on lane 0 with
			// zero out-of-order Yandex UID races and 10x fewer IMAP APPENDs.
			if c.txBuf.Len() < c.txBuf.bulkThresh {
				select {
				case <-c.ctx.Done():
					return
				case <-c.txBuf.bulkCh:
				}
			}
		}
		for {
			if c.ctx.Err() != nil {
				return
			}
			blen := c.txBuf.Len()
			if blen == 0 || (idx > 0 && blen < c.txBuf.bulkThresh) {
				break
			}
			// Adaptive coalescing: 45ms flush on lane 0 (batches chatty Telegram/browser bursts into
			// 1-2 clean drafts), or up to 140ms (woken immediately at 384 KiB fullCh!) during bulk.
			if blen < c.cfg.MaxChunkBytes {
				cw := c.cfg.CoalesceWindow
				if c.busyTxWorkers.Load() > 0 {
					cw = c.cfg.bulkCoalesceWindow()
				}
				timer := time.NewTimer(cw)
				select {
				case <-timer.C:
				case <-c.txBuf.fullCh:
					timer.Stop()
				case <-c.ctx.Done():
					timer.Stop()
					return
				}
			}
			if idx > 0 && c.txBuf.Len() < c.txBuf.bulkThresh {
				break
			}
			chunk, seq := c.txBuf.DrainUpToWithSeq(c.cfg.MaxChunkBytes)
			if len(chunk) == 0 {
				break
			}
			flags := FlagDATA
			if seq == 1 {
				flags |= FlagSYN
			}
			envBytes, err := encodeEnvelope(c.txKey, envelope{
				Flags:     flags,
				ConnID:    c.connID,
				Seq:       seq,
				Timestamp: time.Now().Unix(),
				Payload:   chunk,
			})
			if err != nil {
				c.failAndClose(err)
				return
			}
			subj := formatDraftSubject(c.txSubjPrefix, c.connID, seq)
			mimeBody := encodeDraftMIME(c.cfg.Username, subj, envBytes)

			c.busyTxWorkers.Add(1)
			c.nudgeRxActive()
			err = c.appendWithRetry(idx, mimeBody)
			c.busyTxWorkers.Add(-1)
			if err != nil {
				c.failAndClose(err)
				return
			}
			c.nudgeRxActive()
			if seq == 1 {
				c.synSent.Store(true)
				c.synOnce.Do(func() { close(c.synCh) })
			}
			c.DraftsSent.Add(1)
			c.BytesTx.Add(int64(len(chunk)))
		}
	}
}

func (c *ClientConn) appendWithRetry(idx int, mimeBody []byte) error {
	slot := c.txWorkers[idx]
	backoff := 250 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		slot.mu.Lock()
		sess := slot.sess
		slot.mu.Unlock()

		if sess == nil {
			var rerr error
			sess, rerr = connectIMAPSession(c.ctx, c.cfg)
			if rerr != nil {
				lastErr = rerr
				if !sleepWithContext(c.ctx, backoff) {
					return c.ctx.Err()
				}
				backoff = min(backoff*2, 4*time.Second)
				continue
			}
			slot.mu.Lock()
			if c.closed.Load() {
				slot.mu.Unlock()
				_ = sess.Close()
				return io.ErrClosedPipe
			}
			slot.sess = sess
			slot.mu.Unlock()
			c.Reconnects.Add(1)
		}

		t0 := time.Now()
		slot.appendMu.Lock()
		_, err := sess.appendDraft(c.ctx, c.txFolder, mimeBody, c.singleFolder)
		slot.appendMu.Unlock()
		if err == nil {
			c.LastAppendMs.Store(time.Since(t0).Milliseconds())
			return nil
		}
		lastErr = err
		slot.mu.Lock()
		if slot.sess == sess {
			slot.sess = nil
		}
		slot.mu.Unlock()
		_ = sess.Close()

		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		// Immediate reconnect on first failure of a previously idle socket (0ms wasted delay).
		if attempt == 0 {
			continue
		}
		if !sleepWithContext(c.ctx, backoff) {
			return c.ctx.Err()
		}
		backoff = min(backoff*2, 4*time.Second)
	}
	return fmt.Errorf("mail tx[%d] append failed after retries: %w", idx, lastErr)
}

func (c *ClientConn) rxLoop(initUIDValidity uint32, initMinUID imap.UID) {
	defer c.wg.Done()
	uidValidity := initUIDValidity
	fastMinUID := initMinUID
	if fastMinUID == 0 {
		fastMinUID = 1
	}
	safeMinUID := fastMinUID
	processedUIDs := make(map[imap.UID]struct{}, 64)
	var gapSince time.Time
	var stuckGapSeq uint64
	var stuckGapSince time.Time
	lastActivity := time.Now()
	lastRxAt := time.Now()
	lastRefresh := time.Now()
	lastReselect := time.Now()
	backoff := 300 * time.Millisecond
	wokeByExists := false
	wokeFromWait := false
	subjFilter := ""
	if c.singleFolder {
		subjFilter = c.rxSubjPrefix
	}

	pruneProcessed := func(floor imap.UID) {
		if len(processedUIDs) > 256 {
			for u := range processedUIDs {
				if u < floor {
					delete(processedUIDs, u)
				}
			}
		}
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
	}

	for c.ctx.Err() == nil {
		c.rxMu.Lock()
		sess := c.rxSess
		c.rxMu.Unlock()

		// Proactively rotate IDLE session before provider ~20-29m idle cutoff.
		if sess != nil && time.Since(lastRefresh) >= c.cfg.IdleRefresh {
			c.rxMu.Lock()
			if c.rxSess == sess {
				c.rxSess = nil
			}
			c.rxMu.Unlock()
			_ = sess.Close()
			sess = nil
		}

		if sess == nil {
			ns, err := connectIMAPSession(c.ctx, c.cfg)
			if err != nil {
				if c.ctx.Err() != nil {
					return
				}
				if !sleepWithContext(c.ctx, backoff) {
					return
				}
				backoff = min(backoff*2, 5*time.Second)
				continue
			}
			sel, err := ns.selectMailbox(c.ctx, c.rxFolder)
			if err != nil {
				_ = ns.Close()
				if !sleepWithContext(c.ctx, backoff) {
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
				gapSince = time.Time{}
				stuckGapSeq = 0
				stuckGapSince = time.Time{}
			}
			c.rxMu.Lock()
			if c.closed.Load() {
				c.rxMu.Unlock()
				_ = ns.Close()
				return
			}
			c.rxSess = ns
			c.rxMu.Unlock()
			sess = ns
			lastRefresh = time.Now()
			lastReselect = lastRefresh
			backoff = 300 * time.Millisecond
			wokeByExists = false
			wokeFromWait = false
			c.Reconnects.Add(1)
		}

		if sess.drainWake() {
			wokeByExists = true
		}
		// Distributed IMAP clusters (e.g. Yandex) can commit concurrent parallel APPENDs out of UID
		// visibility order (UID 133 becomes visible 100ms before UID 132!). Whenever a Seq gap is
		// open OR fastMinUID outran safeMinUID, scan from safeMinUID with UID SEARCH + processedUIDs
		// skip so late-committing lower UIDs are ALWAYS caught without re-downloading a single body!
		hasGap := c.reorder.HasGap()
		fetchMin := fastMinUID
		useDirect := !c.singleFolder && wokeByExists && !hasGap && safeMinUID == fastMinUID
		if hasGap || (!useDirect && safeMinUID < fastMinUID) {
			fetchMin = safeMinUID
			useDirect = false
		}
		wasWokeFromWait := wokeFromWait
		wokeByExists = false
		wokeFromWait = false

		var peerFIN bool
		var fatalReorderErr error
		var queueClosed bool
		minFetchedUID, maxSeenUID, gotCount, err := sess.fetchDraftsStream(c.ctx, fetchMin, subjFilter, useDirect, processedUIDs, func(d fetchedDraft) bool {
			processedUIDs[d.UID] = struct{}{}
			envRaw, ok := decodeDraftMIME(d.Body)
			if !ok {
				return true
			}
			env, derr := decodeEnvelope(c.rxKey, envRaw)
			if derr != nil {
				return true // Ignore unrelated drafts or bad MACs
			}
			if env.ConnID != c.connID {
				return true // Belongs to another concurrent client on the same mailbox
			}
			c.enqueueDelete(d.UID)
			now := time.Now()
			// TR-07: Enforce envelope timestamp freshness (±5m skew) on S2C drafts too!
			if !isEnvelopeTimestampFresh(env.Timestamp, now, maxEnvelopeClockSkew) {
				return true
			}
			c.DraftsRecv.Add(1)
			lastActivity = now
			lastRxAt = now

			if env.Flags&FlagFIN != 0 {
				peerFIN = true
				return true
			}
			ready, rerr := c.reorder.Insert(env.Seq, env.Payload)
			if rerr != nil {
				fatalReorderErr = rerr
				return false
			}
			for _, pay := range ready {
				c.BytesRx.Add(int64(len(pay)))
				if perr := c.rxQueue.Push(pay); perr != nil {
					queueClosed = true
					return false
				}
			}
			return true
		})
		if fatalReorderErr != nil {
			c.failAndClose(fatalReorderErr)
			return
		}
		if queueClosed {
			return
		}
		if err != nil {
			// R2-NC-17: Advance fastMinUID past any poisoned UID observed before aborting the socket!
			if maxSeenUID >= fastMinUID && maxSeenUID > 0 {
				if maxSeenUID < math.MaxUint32 {
					fastMinUID = maxSeenUID + 1
				} else {
					fastMinUID = math.MaxUint32
				}
			}
			c.dropRxSession(sess)
			if c.ctx.Err() != nil {
				return
			}
			if !sleepWithContext(c.ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}
		backoff = 300 * time.Millisecond

		gapSeqNow, hasGapNow := c.reorder.GapSeq()
		if hasGapNow {
			if gapSeqNow != stuckGapSeq {
				stuckGapSeq = gapSeqNow
				stuckGapSince = time.Now()
			}
		} else {
			stuckGapSeq = 0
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
			// Only advance safeMinUID past skipped UID numbers once there is no reorder gap
			// AND either no UIDs were skipped or the gap window has settled cleanly.
			if !hasGapNow {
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
		if fastMinUID > maxSafeUIDLag && safeMinUID < fastMinUID-maxSafeUIDLag {
			safeMinUID = fastMinUID - maxSafeUIDLag
		}
		if !hasGapNow && safeMinUID < fastMinUID {
			// Advance safeMinUID once we observed a clean rescan or the parallel-commit settle window elapsed.
			if !gapSince.IsZero() && time.Since(gapSince) >= 8*time.Second {
				safeMinUID = fastMinUID
				gapSince = time.Time{}
			} else if gotCount == 0 && !useDirect && fetchMin == safeMinUID && !gapSince.IsZero() && time.Since(gapSince) >= 2*time.Second {
				safeMinUID = fastMinUID
				gapSince = time.Time{}
			}
		}
		pruneProcessed(safeMinUID)

		if peerFIN {
			c.failAndClose(io.EOF)
			return
		}

		recentAct := lastActivity
		var lastTxT time.Time
		if txNs := c.lastTxNano.Load(); txNs > 0 {
			lastTxT = time.Unix(0, txNs)
			if lastTxT.After(recentAct) {
				recentAct = lastTxT
			}
		}
		activeMode := hasGapNow || time.Since(recentAct) < 12*time.Second

		// Self-heal snapshot refresh:
		//   1. If the SAME missing Seq stays stuck behind a gap for >= 1.5s (EVEN when newer drafts
		//      keep arriving with gotCount > 0!), immediately re-SELECT (~150ms) to pull Yandex's
		//      shard-lagged lower UID out of a stale session view instead of deadlocking!
		//   2. If * EXISTS woke waitForActivity yet fetch returned 0, or a reply to recent TX is
		//      overdue > 3s with gotCount == 0, re-SELECT as well.
		if time.Since(lastReselect) >= 1500*time.Millisecond {
			stuckGapTimeout := hasGapNow && !stuckGapSince.IsZero() && time.Since(stuckGapSince) >= 1500*time.Millisecond
			emptyStall := gotCount == 0 && (wasWokeFromWait ||
				(!lastTxT.IsZero() && lastTxT.After(lastRxAt) && time.Since(lastTxT) >= 3*time.Second && time.Since(lastTxT) <= 30*time.Second))
			if stuckGapTimeout || emptyStall {
				sel, serr := sess.selectMailbox(c.ctx, c.rxFolder)
				if serr != nil {
					c.dropRxSession(sess)
					continue
				}
				if sel != nil && sel.UIDValidity != uidValidity {
					uidValidity = sel.UIDValidity
					fastMinUID = 1
					safeMinUID = 1
					clear(processedUIDs)
					gapSince = time.Time{}
					stuckGapSeq = 0
					stuckGapSince = time.Time{}
				}
				lastReselect = time.Now()
				wokeByExists = false
				wokeFromWait = false
				continue
			}
		}

		// If more drafts arrived while we were streaming, loop immediately with zero wait!
		if sess.drainWake() {
			wokeByExists = true
			continue
		}
		if gotCount >= maxFetchBatchUIDs || (c.singleFolder && gotCount > 0) {
			continue
		}

		waitDur := c.cfg.SafetyRescan
		if hasGapNow {
			// Actively poll with tight cadence while waiting for a late-committing parallel UID!
			if waitDur > 150*time.Millisecond {
				waitDur = 150 * time.Millisecond
			}
		} else if activeMode {
			if waitDur > 1500*time.Millisecond {
				waitDur = 1500 * time.Millisecond
			}
		} else {
			// Drain any stale nudge before entering IDLE so we only break on fresh TX.
			select {
			case <-c.rxNudgeCh:
			default:
			}
		}
		woke, werr := sess.waitForActivity(c.ctx, activeMode, waitDur, c.rxNudgeCh)
		if woke {
			wokeByExists = true
			wokeFromWait = true
			c.IdleWakeups.Add(1)
		}
		if werr != nil {
			c.dropRxSession(sess)
			if c.ctx.Err() != nil {
				return
			}
		}
	}
}

func (c *ClientConn) dropRxSession(sess *imapSession) {
	c.rxMu.Lock()
	if c.rxSess == sess {
		c.rxSess = nil
	}
	c.rxMu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

func (c *ClientConn) failAndClose(err error) {
	c.closeInternal(err, false)
}

// Close gracefully notifies the server with a best-effort FIN draft and tears down all IMAP sessions.
func (c *ClientConn) Close() error {
	c.closeInternal(io.EOF, true)
	return nil
}

func (c *ClientConn) closeInternal(readErr error, sendFIN bool) {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.txBuf.Close()

		// Cancel context first so any in-flight TX/RX commands abort promptly, then send best-effort FIN.
		c.cancel()
		c.rxQueue.Close(readErr)

		if sendFIN {
			for _, slot := range c.txWorkers {
				slot.mu.Lock()
				sess := slot.sess
				slot.mu.Unlock()
				if sess == nil {
					continue
				}
				if envBytes, err := encodeEnvelope(c.txKey, envelope{
					Flags:     FlagFIN,
					ConnID:    c.connID,
					Seq:       0,
					Timestamp: time.Now().Unix(),
				}); err == nil {
					finCtx, finCancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
					subj := formatDraftSubject(c.txSubjPrefix, c.connID, 0)
					slot.appendMu.Lock()
					_, _ = sess.appendDraft(finCtx, c.txFolder, encodeDraftMIME(c.cfg.Username, subj, envBytes), c.singleFolder)
					slot.appendMu.Unlock()
					finCancel()
				}
				break
			}
		}

		for _, slot := range c.txWorkers {
			slot.mu.Lock()
			ts := slot.sess
			slot.sess = nil
			slot.mu.Unlock()
			if ts != nil {
				_ = ts.Close()
			}
		}

		c.rxMu.Lock()
		rs := c.rxSess
		c.rxSess = nil
		c.rxMu.Unlock()
		if rs != nil {
			_ = rs.Close()
		}
	})
}

// WaitClosed blocks until background TX and RX goroutines exit (useful in tests/shutdown audits).
func (c *ClientConn) WaitClosed() {
	c.wg.Wait()
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

var errMailClosed = errors.New("mail_carrier: closed")
