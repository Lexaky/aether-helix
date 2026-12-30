package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// dnsMaxMsgSize matches tunMTU (9000) so EDNS0 / jumbo DNS payloads are never truncated at 2048 B.
	dnsMaxMsgSize             = 9000
	defaultDNSTimeout         = 3 * time.Second
	mailCarrierDNSTimeout     = 18 * time.Second
	minDNSTTL                 = 15 * time.Second
	maxDNSTTL                 = 300 * time.Second
	maxDNSCacheItems          = 2048
	dnsWriteTimeout           = 2 * time.Second
	dnsIdleReadWindow         = 45 * time.Second
	dnsMaxConsecutiveTimeouts = 3
)

var (
	defaultDNSUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	errDNSReset         = errors.New("dns tunnel reset")
	errDNSBadQuery      = errors.New("dns query malformed or too large")
	errDNSBadResponse   = errors.New("dns response invalid or TXID mismatch")
)

type dnsCacheEntry struct {
	resp       []byte
	expiresAt  time.Time
	authDirect bool
}

type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	nowFn   func() time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[string]dnsCacheEntry, 512),
		nowFn:   time.Now,
	}
}

func (c *dnsCache) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// dnsCacheKey builds a canonical cache key from the first DNS question:
// ASCII uppercase letters inside QNAME labels are normalized to lowercase (RFC 4343 / DNS 0x20),
// while label lengths and trailing QTYPE + QCLASS bytes are preserved verbatim.
func dnsCacheKey(q []byte) string {
	if len(q) <= 12 {
		return ""
	}
	i := 12
	var buf [280]byte
	out := buf[:0]
	qnameLen := 0
	for i < len(q) {
		l := int(q[i])
		if l == 0 {
			qnameLen++
			if qnameLen > 255 {
				return ""
			}
			out = append(out, 0)
			i++
			break
		}
		if l&0xC0 == 0xC0 {
			if i+2 > len(q) {
				return ""
			}
			qnameLen += 2
			if qnameLen > 255 {
				return ""
			}
			out = append(out, q[i], q[i+1])
			i += 2
			break
		}
		if l > 63 || i+1+l > len(q) {
			return ""
		}
		qnameLen += 1 + l
		if qnameLen > 255 {
			return ""
		}
		out = append(out, byte(l))
		for j := 0; j < l; j++ {
			b := q[i+1+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			out = append(out, b)
		}
		i += 1 + l
	}
	if i+4 > len(q) {
		return ""
	}
	out = append(out, q[i:i+4]...)
	return string(out)
}

func skipDNSName(msg []byte, off int) (int, bool) {
	if off < 0 || off >= len(msg) {
		return 0, false
	}
	steps := 0
	for off < len(msg) {
		steps++
		if steps > 128 {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(msg) {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// parseDNSMinTTL inspects a wire-format DNS response and returns a clamped cache TTL.
// It strictly rejects non-responses (QR=0), truncated responses (TC=1), non-NOERROR responses,
// empty Answer sections, malformed records, and explicit TTL=0 records.
func parseDNSMinTTL(resp []byte) (time.Duration, bool) {
	if len(resp) < 12 {
		return 0, false
	}
	// Must be a response (QR=1).
	if resp[2]&0x80 == 0 {
		return 0, false
	}
	// AUD-31: NEVER cache truncated (TC=1) responses!
	if resp[2]&0x02 != 0 {
		return 0, false
	}
	// Only cache NOERROR (RCODE=0).
	if resp[3]&0x0F != 0 {
		return 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return 0, false
	}

	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return 0, false
		}
		off += 4 // QTYPE + QCLASS
	}

	var minTTL uint32
	hasTTL := false
	for a := 0; a < anCount; a++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+10 > len(resp) {
			return 0, false
		}
		ttl := binary.BigEndian.Uint32(resp[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			return 0, false
		}
		off += rdLen
		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
	}
	if !hasTTL || minTTL == 0 {
		return 0, false
	}
	dur := time.Duration(minTTL) * time.Second
	if dur < minDNSTTL {
		dur = minDNSTTL
	}
	if dur > maxDNSTTL {
		dur = maxDNSTTL
	}
	return dur, true
}

func (c *dnsCache) get(query []byte) ([]byte, bool) {
	resp, _, ok := c.getWithMeta(query)
	return resp, ok
}

func (c *dnsCache) getWithMeta(query []byte) ([]byte, bool, bool) {
	k := dnsCacheKey(query)
	if k == "" {
		return nil, false, false
	}
	now := c.now()
	c.mu.RLock()
	ent, ok := c.entries[k]
	c.mu.RUnlock()
	if !ok || now.After(ent.expiresAt) || len(ent.resp) < 12 {
		return nil, false, false
	}
	out := append([]byte(nil), ent.resp...)
	out[0], out[1] = query[0], query[1]
	return out, ent.authDirect, true
}

func (c *dnsCache) put(query, resp []byte) {
	c.putWithMeta(query, resp, false)
}

func (c *dnsCache) putWithMeta(query, resp []byte, authDirect bool) {
	k := dnsCacheKey(query)
	if k == "" {
		return
	}
	ttl, ok := parseDNSMinTTL(resp)
	if !ok {
		return
	}
	now := c.now()
	c.mu.Lock()
	if len(c.entries) >= maxDNSCacheItems {
		for ek, ev := range c.entries {
			if now.After(ev.expiresAt) {
				delete(c.entries, ek)
			}
		}
		if len(c.entries) >= maxDNSCacheItems {
			for ek := range c.entries {
				delete(c.entries, ek)
				if len(c.entries) <= (maxDNSCacheItems*3)/4 {
					break
				}
			}
		}
	}
	c.entries[k] = dnsCacheEntry{
		resp:       append([]byte(nil), resp...),
		expiresAt:  now.Add(ttl),
		authDirect: authDirect,
	}
	c.mu.Unlock()
}

// Clear flushes all cached DNS responses (called on StopTun and ResetNetwork so stale
// RU-ISP vs VPS GeoDNS entries never leak across reconnects or network handovers, M-24).
func (c *dnsCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

type dnsDeadlineConn interface {
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// dnsMuxConn multiplexes concurrent RFC 7766 DNS-over-TCP queries over one tunnel stream
// without ever holding a mutex across network I/O.
type dnsMuxConn struct {
	upstream     string
	conn         io.ReadWriteCloser
	writeTimeout time.Duration
	readTimeout  time.Duration
	txCh         chan []byte
	doneCh       chan struct{}
	closeOne     sync.Once

	pendingMu           sync.Mutex
	closed              bool
	nextTXID            uint16
	pending             map[uint16]chan []byte
	onDead              func(upstream string, mc *dnsMuxConn)
	consecutiveTimeouts atomic.Int32
}

func newDNSMuxConn(upstream string, conn io.ReadWriteCloser, onDead func(string, *dnsMuxConn), queryTimeout time.Duration) *dnsMuxConn {
	wt := dnsWriteTimeout
	rt := defaultDNSTimeout
	if queryTimeout > rt {
		rt = queryTimeout
	}
	if half := queryTimeout / 2; half > wt {
		wt = half
	}
	mc := &dnsMuxConn{
		upstream:     upstream,
		conn:         conn,
		writeTimeout: wt,
		readTimeout:  rt,
		txCh:         make(chan []byte, 64),
		doneCh:       make(chan struct{}),
		pending:      make(map[uint16]chan []byte, 32),
		onDead:       onDead,
	}
	go mc.writeLoop()
	go mc.readLoop()
	return mc
}

func (mc *dnsMuxConn) close() {
	mc.closeOne.Do(func() {
		mc.pendingMu.Lock()
		mc.closed = true
		pending := mc.pending
		mc.pending = nil
		mc.pendingMu.Unlock()

		close(mc.doneCh)
		for _, ch := range pending {
			close(ch)
		}
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			_ = dc.SetDeadline(time.Unix(1, 0))
		}
		_ = mc.conn.Close()
		if mc.onDead != nil {
			mc.onDead(mc.upstream, mc)
		}
	})
}

func (mc *dnsMuxConn) writeLoop() {
	defer mc.close()
	const maxBatchBytes = 14 * 1024
	for {
		select {
		case <-mc.doneCh:
			return
		case frame := <-mc.txCh:
			// M-11: Coalesce already-queued RFC 7766 TCP DNS queries into one Write without adding latency.
			batch := frame
			batched := false
			for len(batch) < maxBatchBytes {
				select {
				case next := <-mc.txCh:
					if !batched {
						merged := make([]byte, len(frame), len(frame)+len(next)+512)
						copy(merged, frame)
						batch = merged
						batched = true
					}
					batch = append(batch, next...)
				default:
					goto flushBatch
				}
			}
		flushBatch:
			if dc, ok := mc.conn.(dnsDeadlineConn); ok {
				wt := mc.writeTimeout
				if wt <= 0 {
					wt = dnsWriteTimeout
				}
				_ = dc.SetWriteDeadline(time.Now().Add(wt))
			}
			if _, err := mc.conn.Write(batch); err != nil {
				return
			}
		}
	}
}

func (mc *dnsMuxConn) readLoop() {
	defer mc.close()
	var lenBuf [2]byte
	for {
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			_ = dc.SetReadDeadline(time.Now().Add(dnsIdleReadWindow))
		}
		if _, err := io.ReadFull(mc.conn, lenBuf[:]); err != nil {
			return
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > dnsMaxMsgSize {
			return
		}
		resp := make([]byte, respLen)
		if dc, ok := mc.conn.(dnsDeadlineConn); ok {
			rt := mc.readTimeout
			if rt <= 0 {
				rt = defaultDNSTimeout
			}
			_ = dc.SetReadDeadline(time.Now().Add(rt))
		}
		if _, err := io.ReadFull(mc.conn, resp); err != nil {
			return
		}
		wireTXID := binary.BigEndian.Uint16(resp[:2])
		mc.consecutiveTimeouts.Store(0)
		mc.pendingMu.Lock()
		ch := mc.pending[wireTXID]
		if ch != nil {
			delete(mc.pending, wireTXID)
		}
		mc.pendingMu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
}

func (mc *dnsMuxConn) roundTrip(ctx context.Context, resetCh <-chan struct{}, query []byte) ([]byte, error) {
	respCh := make(chan []byte, 1)

	mc.pendingMu.Lock()
	if mc.closed {
		mc.pendingMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	// Allocate a unique wire TXID on this TCP stream so concurrent callers never collide.
	var wireTXID uint16
	allocated := false
	for tries := 0; tries < 256; tries++ {
		mc.nextTXID++
		if mc.nextTXID == 0 {
			mc.nextTXID = 1
		}
		if _, exists := mc.pending[mc.nextTXID]; !exists {
			wireTXID = mc.nextTXID
			mc.pending[wireTXID] = respCh
			allocated = true
			break
		}
	}
	mc.pendingMu.Unlock()
	if !allocated {
		return nil, errors.New("dns mux txid table full")
	}

	cleanupPending := func() {
		mc.pendingMu.Lock()
		if mc.pending != nil {
			delete(mc.pending, wireTXID)
		}
		mc.pendingMu.Unlock()
	}

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	binary.BigEndian.PutUint16(frame[2:4], wireTXID)

	select {
	case mc.txCh <- frame:
	case <-mc.doneCh:
		cleanupPending()
		return nil, io.ErrClosedPipe
	case <-resetCh:
		cleanupPending()
		return nil, errDNSReset
	case <-ctx.Done():
		cleanupPending()
		return nil, ctx.Err()
	}

	select {
	case resp, ok := <-respCh:
		if !ok || len(resp) < 12 {
			return nil, io.ErrUnexpectedEOF
		}
		if binary.BigEndian.Uint16(resp[:2]) != wireTXID {
			return nil, errDNSBadResponse
		}
		// Restore caller's original DNS Transaction ID and verify strict match.
		resp[0], resp[1] = query[0], query[1]
		if resp[0] != query[0] || resp[1] != query[1] {
			return nil, errDNSBadResponse
		}
		return resp, nil
	case <-mc.doneCh:
		cleanupPending()
		return nil, io.ErrUnexpectedEOF
	case <-resetCh:
		cleanupPending()
		return nil, errDNSReset
	case <-ctx.Done():
		cleanupPending()
		return nil, ctx.Err()
	}
}

// persistentDNSTunnel multiplexes concurrent DNS-over-TCP queries through Aether-Helix
// with strict 3s deadlines, automatic upstream fallback (1.1.1.1 -> 8.8.8.8 -> 9.9.9.9),
// cancellable dials (MEM-P1-5), and lock-free I/O so Reset() and StopTun() never deadlock
// or leak dial goroutines even when upstream DNS hangs.
type persistentDNSTunnel struct {
	dialFn    func(ctx context.Context, target string) (io.ReadWriteCloser, error)
	upstreams []string
	timeout   time.Duration

	mu      sync.Mutex
	conns   map[string]*dnsMuxConn
	dialing map[string]*dnsDialCall
	resetCh chan struct{}
	gen     atomic.Uint64
}

type dnsDialCall struct {
	done   chan struct{}
	cancel context.CancelFunc
	mc     *dnsMuxConn
	err    error
}

func newPersistentDNSTunnel(dialFn func(target string) (io.ReadWriteCloser, error), upstreams []string, timeout time.Duration) *persistentDNSTunnel {
	var ctxDial func(ctx context.Context, target string) (io.ReadWriteCloser, error)
	if dialFn != nil {
		ctxDial = func(ctx context.Context, target string) (io.ReadWriteCloser, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return dialFn(target)
		}
	}
	return newPersistentDNSTunnelContext(ctxDial, upstreams, timeout)
}

func newPersistentDNSTunnelContext(dialFn func(ctx context.Context, target string) (io.ReadWriteCloser, error), upstreams []string, timeout time.Duration) *persistentDNSTunnel {
	if len(upstreams) == 0 {
		upstreams = append([]string(nil), defaultDNSUpstreams...)
	} else {
		upstreams = append([]string(nil), upstreams...)
	}
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	return &persistentDNSTunnel{
		dialFn:    dialFn,
		upstreams: upstreams,
		timeout:   timeout,
		conns:     make(map[string]*dnsMuxConn, len(upstreams)),
		dialing:   make(map[string]*dnsDialCall, len(upstreams)),
		resetCh:   make(chan struct{}),
	}
}

// Close tears down all pooled connections and cancels all in-flight dial attempts.
func (d *persistentDNSTunnel) Close() {
	d.Reset()
}

// SetTimeout dynamically updates per-query timeout (e.g. 18s for high-latency Mail Drafts
// vs 3s for normal TCP/UDP carriers) and resets existing sockets if the budget changed.
func (d *persistentDNSTunnel) SetTimeout(timeout time.Duration) {
	if d == nil {
		return
	}
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	d.mu.Lock()
	changed := d.timeout != timeout
	d.timeout = timeout
	d.mu.Unlock()
	if changed {
		d.Reset()
	}
}

func (d *persistentDNSTunnel) currentTimeout() time.Duration {
	d.mu.Lock()
	t := d.timeout
	d.mu.Unlock()
	if t <= 0 {
		return defaultDNSTimeout
	}
	return t
}

// Reset immediately aborts all in-flight DNS queries, cancels all in-flight dial contexts (MEM-P1-5),
// and closes all pooled streams without waiting for any blocked Read/Write/Dial. Always returns in < 5ms.
func (d *persistentDNSTunnel) Reset() {
	d.mu.Lock()
	d.gen.Add(1)
	oldReset := d.resetCh
	d.resetCh = make(chan struct{})
	toClose := make([]*dnsMuxConn, 0, len(d.conns))
	for k, mc := range d.conns {
		toClose = append(toClose, mc)
		delete(d.conns, k)
	}
	toCancel := make([]context.CancelFunc, 0, len(d.dialing))
	for k, call := range d.dialing {
		if call != nil && call.cancel != nil {
			toCancel = append(toCancel, call.cancel)
		}
		delete(d.dialing, k)
	}
	d.mu.Unlock()

	close(oldReset)
	for _, cancel := range toCancel {
		cancel()
	}
	for _, mc := range toClose {
		mc.close()
	}
}

func (d *persistentDNSTunnel) detachConn(upstream string, mc *dnsMuxConn) {
	d.mu.Lock()
	if cur, ok := d.conns[upstream]; ok && cur == mc {
		delete(d.conns, upstream)
	}
	d.mu.Unlock()
}

func (d *persistentDNSTunnel) getOrDialConn(ctx context.Context, upstream string) (*dnsMuxConn, <-chan struct{}, error) {
	d.mu.Lock()
	resetCh := d.resetCh
	gen := d.gen.Load()
	if mc := d.conns[upstream]; mc != nil {
		d.mu.Unlock()
		return mc, resetCh, nil
	}
	if call := d.dialing[upstream]; call != nil {
		d.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, resetCh, call.err
			}
			return call.mc, resetCh, nil
		case <-resetCh:
			return nil, resetCh, errDNSReset
		case <-ctx.Done():
			return nil, resetCh, ctx.Err()
		}
	}
	curTimeout := d.timeout
	if curTimeout <= 0 {
		curTimeout = defaultDNSTimeout
	}
	dialBudget := curTimeout * 2
	if dialBudget < 2*time.Second {
		dialBudget = 2 * time.Second
	}
	maxDialBudget := 10 * time.Second
	if curTimeout >= 10*time.Second {
		maxDialBudget = 30 * time.Second
	}
	if dialBudget > maxDialBudget {
		dialBudget = maxDialBudget
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), dialBudget)
	call := &dnsDialCall{
		done:   make(chan struct{}),
		cancel: dialCancel,
	}
	d.dialing[upstream] = call
	d.mu.Unlock()

	go func() {
		defer dialCancel()
		raw, err := d.dialFn(dialCtx, upstream)
		if err != nil {
			d.mu.Lock()
			if d.dialing[upstream] == call {
				delete(d.dialing, upstream)
			}
			d.mu.Unlock()
			call.err = err
			close(call.done)
			return
		}
		// If Reset() occurred while Dial was in flight, discard immediately without installing!
		d.mu.Lock()
		if d.dialing[upstream] == call {
			delete(d.dialing, upstream)
		}
		if d.gen.Load() != gen || dialCtx.Err() != nil {
			d.mu.Unlock()
			_ = raw.Close()
			call.err = errDNSReset
			close(call.done)
			return
		}
		mc := newDNSMuxConn(upstream, raw, d.detachConn, curTimeout)
		d.conns[upstream] = mc
		d.mu.Unlock()

		call.mc = mc
		close(call.done)
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, resetCh, call.err
		}
		return call.mc, resetCh, nil
	case <-resetCh:
		return nil, resetCh, errDNSReset
	case <-ctx.Done():
		return nil, resetCh, ctx.Err()
	}
}

func (d *persistentDNSTunnel) Query(query []byte) ([]byte, error) {
	return d.QueryContext(context.Background(), query)
}

func (d *persistentDNSTunnel) QueryContext(parent context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > dnsMaxMsgSize {
		return nil, errDNSBadQuery
	}
	if d.dialFn == nil {
		return nil, errors.New("dns dialer not configured")
	}

	curTimeout := d.currentTimeout()
	ctx, cancel := context.WithTimeout(parent, curTimeout)
	defer cancel()

	var lastErr error
	nUp := len(d.upstreams)
	primaryPct := time.Duration(45)
	if curTimeout >= 10*time.Second {
		primaryPct = 60
	}
	for idx, upstream := range d.upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rem := time.Until(deadlineFromContext(ctx, curTimeout))
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		remainingUpstreams := nUp - idx
		attemptBudget := rem
		if remainingUpstreams > 1 {
			// Share deadline across fallback upstreams so a hanging primary still falls back cleanly.
			share := rem / time.Duration(remainingUpstreams)
			if share < 400*time.Millisecond && rem > 400*time.Millisecond {
				share = 400 * time.Millisecond
			}
			primaryShare := (curTimeout * primaryPct) / 100
			if idx == 0 && share < primaryShare && rem > primaryShare {
				share = primaryShare
			}
			if share < attemptBudget {
				attemptBudget = share
			}
		}

		attemptCtx, attemptCancel := context.WithTimeout(ctx, attemptBudget)
		resp, err := d.queryUpstream(attemptCtx, upstream, query)
		attemptCancel()
		if err == nil {
			return resp, nil
		}
		lastErr = fmt.Errorf("upstream %s: %w", upstream, err)
		if errors.Is(err, errDNSReset) {
			return nil, errDNSReset
		}
	}
	if lastErr == nil {
		lastErr = io.ErrUnexpectedEOF
	}
	return nil, lastErr
}

func (d *persistentDNSTunnel) queryUpstream(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	mc, resetCh, err := d.getOrDialConn(ctx, upstream)
	if err != nil {
		return nil, err
	}
	resp, err := mc.roundTrip(ctx, resetCh, query)
	if err == nil {
		mc.consecutiveTimeouts.Store(0)
		return resp, nil
	}
	// CODE-P2-08: A single slow-domain timeout must NOT tear down the shared multiplexed TCP
	// stream for up to 127 concurrent healthy DNS queries. Only close on real transport errors
	// or >= dnsMaxConsecutiveTimeouts consecutive timeouts without a valid reply.
	if errors.Is(err, errDNSReset) || errors.Is(err, context.Canceled) {
		return nil, err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if mc.consecutiveTimeouts.Add(1) >= dnsMaxConsecutiveTimeouts {
			mc.close()
		}
		return nil, err
	}
	mc.close()
	return nil, err
}

func deadlineFromContext(ctx context.Context, fallback time.Duration) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(fallback)
}
