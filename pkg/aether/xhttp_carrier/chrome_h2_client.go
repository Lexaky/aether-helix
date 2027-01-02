package xhttp_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/h2connect"
)

// Chrome Desktop 133+ HTTP/2 client transport for Helix-XHTTP (P1-1b):
//   - Reuses h2connect's verified Chrome 133 wire constants:
//     SETTINGS:      1:65536; 2:0; 4:6291456; 6:262144
//     WINDOW_UPDATE: 15663105 (stream 0), flushed as a separate 70B plaintext (87B TLS 1.3) preface record
//     Pseudo-order:  :method, :authority, :scheme, :path (m,a,s,p)
//   - Full HTTP/2 stream multiplexing (long-lived GET /s/ + concurrent/pipelined POST /u/)
//   - Chrome 6 MiB stream / 15 MiB connection receive windows with 5 s small WINDOW_UPDATE buffering
//   - Chromium SpdySession prefacePing() (10 s read silence -> piggyback PING on next HEADERS/DATA,
//     close if still silent 10 s later; ZERO periodic idle timers -> zero E6 timer-heap leaks!)
//   - Xray@bc7ab83 setDoNotReuse() pool discipline on GOAWAY / stream-ID exhaustion / teardown
const (
	chromeH2WindowRefillBatch int64  = 256 * 1024
	chromeH2DefaultMaxStreams uint32 = 100
	chromeH2MaxStreamID       uint32 = (1 << 31) - 3
	chromeH2InitialConnRxWin  int64  = 65535 + int64(h2connect.ChromeConnWindowUpdate)
	chromeH2InitialStrmRxWin  int64  = int64(h2connect.ChromeInitialWindowSize)
	chromeH2MaxAllowedFrameSz uint32 = 65536
)

// Package-internal timing vars matching Chrome defaults; shortened in deterministic unit tests.
var (
	xhttpChromeAtRiskOfLoss         = 10 * time.Second
	xhttpChromeHungInterval         = 10 * time.Second
	xhttpChromeMaxWindowUpdateDelay = 5 * time.Second
)

var (
	errH2ConnCannotReuse = errors.New("xhttp h2: pooled connection cannot accept new streams")
	errH2ConnAtCapacity  = errors.New("xhttp h2: pooled connection at max concurrent streams")
)

type dialTLSALPNFunc func(ctx context.Context, network, addr string) (conn net.Conn, alpn string, err error)

// chromeH2RoundTripper implements http.RoundTripper with Chrome 133 HTTP/2 wire parity
// and transparent fallback to HTTP/1.1 if a peer explicitly negotiates ALPN "http/1.1".
type chromeH2RoundTripper struct {
	dialTLS dialTLSALPNFunc

	mu     sync.Mutex
	closed bool
	conns  map[string][]*chromeH2ClientConn
}

func newChromeH2RoundTripper(dialTLS dialTLSALPNFunc) *chromeH2RoundTripper {
	return &chromeH2RoundTripper{
		dialTLS: dialTLS,
		conns:   make(map[string][]*chromeH2ClientConn),
	}
}

func authorityDialAddr(u *url.URL) string {
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if strings.EqualFold(u.Scheme, "http") {
		return net.JoinHostPort(host, "80")
	}
	return net.JoinHostPort(host, "443")
}

func closeReqBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}

func (rt *chromeH2RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("xhttp h2: nil request or URL")
	}
	if err := req.Context().Err(); err != nil {
		closeReqBody(req)
		return nil, err
	}

	addr := authorityDialAddr(req.URL)
	for attempt := 0; attempt < 3; attempt++ {
		cc, closed := rt.pickPooledConn(addr)
		if closed {
			closeReqBody(req)
			return nil, net.ErrClosed
		}
		if cc != nil {
			resp, err := cc.roundTrip(req)
			if errors.Is(err, errH2ConnCannotReuse) || errors.Is(err, errH2ConnAtCapacity) {
				// Nothing was sent on the wire and req.Body was untouched; retry cleanly.
				continue
			}
			return resp, err
		}

		conn, alpn, err := rt.dialTLS(req.Context(), "tcp", addr)
		if err != nil {
			closeReqBody(req)
			return nil, err
		}
		if strings.EqualFold(alpn, "http/1.1") {
			return roundTripHTTP11OnConn(req, conn)
		}

		newCC, err := newChromeH2ClientConn(conn, rt, addr)
		if err != nil {
			_ = conn.Close()
			closeReqBody(req)
			return nil, err
		}
		if !rt.addPooledConn(addr, newCC) {
			newCC.closeWithErr(net.ErrClosed)
			closeReqBody(req)
			return nil, net.ErrClosed
		}
		resp, err := newCC.roundTrip(req)
		if errors.Is(err, errH2ConnCannotReuse) && attempt == 0 {
			continue
		}
		return resp, err
	}
	closeReqBody(req)
	return nil, errors.New("xhttp h2: exhausted pooled connection retries")
}

func (rt *chromeH2RoundTripper) pickPooledConn(addr string) (*chromeH2ClientConn, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed {
		return nil, true
	}
	list := rt.conns[addr]
	if len(list) == 0 {
		return nil, false
	}
	var kept []*chromeH2ClientConn
	var chosen *chromeH2ClientConn
	for _, cc := range list {
		usable, dead := cc.poolStatus()
		if dead {
			continue
		}
		kept = append(kept, cc)
		if chosen == nil && usable {
			chosen = cc
		}
	}
	if len(kept) == 0 {
		delete(rt.conns, addr)
	} else {
		rt.conns[addr] = kept
	}
	return chosen, false
}

func (rt *chromeH2RoundTripper) addPooledConn(addr string, cc *chromeH2ClientConn) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed {
		return false
	}
	rt.conns[addr] = append(rt.conns[addr], cc)
	return true
}

func (rt *chromeH2RoundTripper) removeConn(addr string, target *chromeH2ClientConn) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	list := rt.conns[addr]
	if len(list) == 0 {
		return
	}
	out := list[:0]
	for _, cc := range list {
		if cc != target {
			out = append(out, cc)
		}
	}
	if len(out) == 0 {
		delete(rt.conns, addr)
	} else {
		rt.conns[addr] = out
	}
}

// CloseIdleConnections implements net/http's closeIdler interface, closing pooled H2
// connections that currently have zero active streams.
func (rt *chromeH2RoundTripper) CloseIdleConnections() {
	var idle []*chromeH2ClientConn
	rt.mu.Lock()
	for addr, list := range rt.conns {
		kept := list[:0]
		for _, cc := range list {
			if cc.markDoNotReuseIfIdle() {
				idle = append(idle, cc)
			} else {
				kept = append(kept, cc)
			}
		}
		if len(kept) == 0 {
			delete(rt.conns, addr)
		} else {
			rt.conns[addr] = kept
		}
	}
	rt.mu.Unlock()

	for _, cc := range idle {
		cc.closeWithErr(net.ErrClosed)
	}
}

// CloseAll permanently closes the transport and all active/idle H2 connections.
func (rt *chromeH2RoundTripper) CloseAll() {
	var all []*chromeH2ClientConn
	rt.mu.Lock()
	rt.closed = true
	for addr, list := range rt.conns {
		all = append(all, list...)
		delete(rt.conns, addr)
	}
	rt.mu.Unlock()

	for _, cc := range all {
		cc.closeWithErr(net.ErrClosed)
	}
}

// roundTripHTTP11OnConn executes a single HTTP/1.1 request over an already-dialed TLS conn
// when a peer explicitly negotiates ALPN "http/1.1". DisableKeepAlives guarantees zero
// lingering transport goroutines once resp.Body.Close() completes.
func roundTripHTTP11OnConn(req *http.Request, conn net.Conn) (*http.Response, error) {
	var once sync.Once
	h1 := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = conn })
			if c == nil {
				return nil, errors.New("xhttp: http/1.1 fallback connection already consumed")
			}
			return c, nil
		},
	}
	resp, err := h1.RoundTrip(req)
	if err != nil {
		_ = conn.Close()
		h1.CloseIdleConnections()
		return nil, err
	}
	return resp, nil
}

// =============================================================================
// chromeH2ClientConn: Multiplexed Chrome 133 HTTP/2 Connection
//
// Strict global lock hierarchy (zero lock inversions):
//   rt.mu -> cc.mu -> (never across I/O)
//   cc.wMu -> cc.rxWinMu / cc.pingMu (leaf locks)
//   st.rxPipe.mu (leaf lock)
// =============================================================================

type chromeH2ClientConn struct {
	rt      *chromeH2RoundTripper
	poolKey string
	conn    net.Conn

	atRiskOfLoss         time.Duration
	hungInterval         time.Duration
	maxWindowUpdateDelay time.Duration

	// Protected by wMu (never acquired while holding cc.mu).
	wMu      sync.Mutex
	bw       *bufio.Writer
	fr       *http2.Framer
	hpackBuf bytes.Buffer
	hpackEnc *hpack.Encoder

	// Protected by mu (never held across blocking network I/O).
	mu                   sync.Mutex
	fcCond               *sync.Cond
	streams              map[uint32]*chromeH2ReqStream
	nextStreamID         uint32
	connSendWin          int64
	peerInitialWinSize   uint32
	peerMaxFrameSize     uint32
	maxConcurrentStreams uint32
	doNotReuse           bool
	goAwayReceived       bool
	closed               bool
	closeErr             error

	// Leaf lock rxWinMu protects connection and per-stream receive window accounting.
	rxWinMu              sync.Mutex
	rxConnRemain         int64
	rxConnUnacked        int64
	rxConnUnackedSinceNs int64
	unackedStreams       map[uint32]*chromeH2ReqStream
	hasRxUnacked         atomic.Bool

	// Leaf lock pingMu protects prefacePing timer and state.
	lastReadNs   atomic.Int64
	readFrameSeq atomic.Uint64
	pingMu       sync.Mutex
	pingSentNs   atomic.Int64
	pingOpaque   [8]byte
	pingTimer    *time.Timer
	pingClosed   bool

	readDone  chan struct{}
	closeOnce sync.Once
}

func newChromeH2ClientConn(conn net.Conn, rt *chromeH2RoundTripper, poolKey string) (*chromeH2ClientConn, error) {
	bw := bufio.NewWriterSize(conn, 64*1024)
	br := bufio.NewReaderSize(conn, 64*1024)
	fr := http2.NewFramer(bw, br)
	fr.SetMaxReadFrameSize(chromeH2MaxAllowedFrameSz)
	fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
	fr.MaxHeaderListSize = h2connect.ChromeMaxHeaderListSize

	cc := &chromeH2ClientConn{
		rt:                   rt,
		poolKey:              poolKey,
		conn:                 conn,
		atRiskOfLoss:         xhttpChromeAtRiskOfLoss,
		hungInterval:         xhttpChromeHungInterval,
		maxWindowUpdateDelay: xhttpChromeMaxWindowUpdateDelay,
		bw:                   bw,
		fr:                   fr,
		streams:              make(map[uint32]*chromeH2ReqStream),
		nextStreamID:         1,
		connSendWin:          65535,
		peerInitialWinSize:   65535,
		peerMaxFrameSize:     16384,
		maxConcurrentStreams: chromeH2DefaultMaxStreams,
		rxConnRemain:         chromeH2InitialConnRxWin,
		unackedStreams:       make(map[uint32]*chromeH2ReqStream),
		readDone:             make(chan struct{}),
	}
	cc.hpackEnc = hpack.NewEncoder(&cc.hpackBuf)
	cc.fcCond = sync.NewCond(&cc.mu)
	cc.lastReadNs.Store(time.Now().UnixNano())

	if err := cc.writeClientPreface(); err != nil {
		return nil, err
	}
	go cc.readLoop()
	return cc, nil
}

// writeClientPreface emits Chrome Desktop 133's exact HTTP/2 preface + SETTINGS + WINDOW_UPDATE(0, 15663105)
// and flushes it as its own standalone 70B plaintext (87B TLS 1.3) record.
func (cc *chromeH2ClientConn) writeClientPreface() error {
	cc.wMu.Lock()
	defer cc.wMu.Unlock()

	if _, err := cc.bw.WriteString(http2.ClientPreface); err != nil {
		return err
	}
	if err := cc.fr.WriteSettings(
		http2.Setting{ID: http2.SettingHeaderTableSize, Val: h2connect.ChromeHeaderTableSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: h2connect.ChromeEnablePush},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2connect.ChromeInitialWindowSize},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: h2connect.ChromeMaxHeaderListSize},
	); err != nil {
		return err
	}
	if err := cc.fr.WriteWindowUpdate(0, h2connect.ChromeConnWindowUpdate); err != nil {
		return err
	}
	return cc.bw.Flush()
}

func (cc *chromeH2ClientConn) poolStatus() (usable bool, dead bool) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.closed || cc.doNotReuse || cc.goAwayReceived || cc.nextStreamID > chromeH2MaxStreamID {
		return false, true
	}
	return uint32(len(cc.streams)) < cc.maxConcurrentStreams, false
}

func (cc *chromeH2ClientConn) markDoNotReuseIfIdle() bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.closed {
		return true
	}
	if len(cc.streams) == 0 {
		cc.doNotReuse = true
		return true
	}
	return false
}

// setDoNotReuse implements Xray@bc7ab83's pool discipline: permanently removes cc from
// future request selection without aborting already-valid in-flight streams.
func (cc *chromeH2ClientConn) setDoNotReuse() {
	cc.mu.Lock()
	cc.doNotReuse = true
	cc.mu.Unlock()
	if cc.rt != nil {
		cc.rt.removeConn(cc.poolKey, cc)
	}
}

func (cc *chromeH2ClientConn) getCloseErr() error {
	cc.mu.Lock()
	err := cc.closeErr
	cc.mu.Unlock()
	if err == nil {
		return net.ErrClosed
	}
	return err
}

func (cc *chromeH2ClientConn) closeWithErr(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	cc.closeOnce.Do(func() {
		cc.closePrefacePing()

		cc.mu.Lock()
		cc.closed = true
		cc.doNotReuse = true
		if cc.closeErr == nil {
			cc.closeErr = err
		}
		active := make([]*chromeH2ReqStream, 0, len(cc.streams))
		for sid, st := range cc.streams {
			active = append(active, st)
			delete(cc.streams, sid)
		}
		cc.fcCond.Broadcast()
		cc.mu.Unlock()

		cc.rxWinMu.Lock()
		clear(cc.unackedStreams)
		cc.hasRxUnacked.Store(false)
		cc.rxWinMu.Unlock()

		if cc.rt != nil {
			cc.rt.removeConn(cc.poolKey, cc)
		}

		for _, st := range active {
			st.abortLocal(err)
		}

		// Close underlying conn WITHOUT acquiring wMu (MEM-P0-3: never deadlock against a blocked Flush).
		_ = cc.conn.Close()
	})
}

func (cc *chromeH2ClientConn) clearPrefacePing() {
	cc.pingMu.Lock()
	cc.pingSentNs.Store(0)
	if cc.pingTimer != nil {
		cc.pingTimer.Stop()
		cc.pingTimer = nil
	}
	cc.pingMu.Unlock()
}

func (cc *chromeH2ClientConn) closePrefacePing() {
	cc.pingMu.Lock()
	cc.pingClosed = true
	cc.pingSentNs.Store(0)
	if cc.pingTimer != nil {
		cc.pingTimer.Stop()
		cc.pingTimer = nil
	}
	cc.pingMu.Unlock()
}

// prefacePingLocked implements Chromium's SpdySession prefacePing (Xray-core@8f05446):
// when writing HEADERS or DATA after >= atRiskOfLoss (10s) of read silence and no PING is
// in flight, piggybacks an 8-byte random PING in the same wMu flush and arms a one-shot
// hungInterval (10s) timer. Zero periodic idle timers -> zero E6 timer-heap leaks!
func (cc *chromeH2ClientConn) prefacePingLocked() error {
	if cc.atRiskOfLoss <= 0 || cc.pingSentNs.Load() != 0 {
		return nil
	}
	nowNs := time.Now().UnixNano()
	if nowNs-cc.lastReadNs.Load() < cc.atRiskOfLoss.Nanoseconds() {
		return nil
	}

	var opaque [8]byte
	cc.pingMu.Lock()
	if cc.pingClosed || cc.pingSentNs.Load() != 0 {
		cc.pingMu.Unlock()
		return nil
	}
	seqBefore := cc.readFrameSeq.Load()
	nowNs = time.Now().UnixNano()
	if nowNs-cc.lastReadNs.Load() < cc.atRiskOfLoss.Nanoseconds() {
		cc.pingMu.Unlock()
		return nil
	}
	_, _ = rand.Read(opaque[:])
	cc.pingOpaque = opaque
	cc.pingSentNs.Store(nowNs)
	sentAt := nowNs
	if cc.hungInterval > 0 {
		cc.pingTimer = time.AfterFunc(cc.hungInterval, func() {
			cc.pingMu.Lock()
			if cc.pingSentNs.Load() == sentAt {
				cc.pingSentNs.Store(0)
				cc.pingTimer = nil
			}
			stillHung := !cc.pingClosed && cc.readFrameSeq.Load() == seqBefore
			cc.pingMu.Unlock()
			if stillHung && cc.readFrameSeq.Load() == seqBefore {
				cc.closeWithErr(errors.New("xhttp h2: connection hung (no response to preface ping)"))
			}
		})
	}
	cc.pingMu.Unlock()

	return cc.fr.WritePing(false, opaque)
}

type winUpdatePair struct {
	streamID uint32
	inc      uint32
}

// takeRxWindowUpdatesLocked computes connection and (optional) stream WINDOW_UPDATE increments
// respecting Chrome's immediate >= 256 KiB refill batch and 5 s small-update buffering.
func (cc *chromeH2ClientConn) takeRxWindowUpdatesLocked(st *chromeH2ReqStream, nowNs int64) (cInc uint32, sInc uint32) {
	delayNs := cc.maxWindowUpdateDelay.Nanoseconds()
	connAged := cc.rxConnUnackedSinceNs > 0 && delayNs > 0 && nowNs-cc.rxConnUnackedSinceNs >= delayNs
	if cc.rxConnUnacked >= chromeH2WindowRefillBatch || (connAged && cc.rxConnUnacked > 0) {
		cInc = uint32(cc.rxConnUnacked)
		cc.rxConnRemain += cc.rxConnUnacked
		cc.rxConnUnacked = 0
		cc.rxConnUnackedSinceNs = 0
	}

	if st != nil && !st.rxDone && st.rxStrmUnacked > 0 {
		strmAged := st.rxStrmUnackedSinceNs > 0 && delayNs > 0 && nowNs-st.rxStrmUnackedSinceNs >= delayNs
		if st.rxStrmUnacked >= chromeH2WindowRefillBatch || strmAged {
			sInc = uint32(st.rxStrmUnacked)
			st.rxRemain += st.rxStrmUnacked
			st.rxStrmUnacked = 0
			st.rxStrmUnackedSinceNs = 0
			delete(cc.unackedStreams, st.id)
		}
	}

	cc.hasRxUnacked.Store(cc.rxConnUnacked > 0 || len(cc.unackedStreams) > 0)
	return cInc, sInc
}

// takeAllAgedWindowUpdates gathers any connection or stream WINDOW_UPDATEs that have reached
// either the 256 KiB immediate batch or the 5 s Chrome holdback delay.
func (cc *chromeH2ClientConn) takeAllAgedWindowUpdates() (cInc uint32, streamUpdates []winUpdatePair) {
	if !cc.hasRxUnacked.Load() {
		return 0, nil
	}
	nowNs := time.Now().UnixNano()
	delayNs := cc.maxWindowUpdateDelay.Nanoseconds()

	cc.rxWinMu.Lock()
	connAged := cc.rxConnUnackedSinceNs > 0 && delayNs > 0 && nowNs-cc.rxConnUnackedSinceNs >= delayNs
	if cc.rxConnUnacked >= chromeH2WindowRefillBatch || (connAged && cc.rxConnUnacked > 0) {
		cInc = uint32(cc.rxConnUnacked)
		cc.rxConnRemain += cc.rxConnUnacked
		cc.rxConnUnacked = 0
		cc.rxConnUnackedSinceNs = 0
	}
	for sid, st := range cc.unackedStreams {
		if st.rxDone || st.rxStrmUnacked <= 0 {
			delete(cc.unackedStreams, sid)
			continue
		}
		strmAged := st.rxStrmUnackedSinceNs > 0 && delayNs > 0 && nowNs-st.rxStrmUnackedSinceNs >= delayNs
		if st.rxStrmUnacked >= chromeH2WindowRefillBatch || strmAged {
			inc := uint32(st.rxStrmUnacked)
			st.rxRemain += st.rxStrmUnacked
			st.rxStrmUnacked = 0
			st.rxStrmUnackedSinceNs = 0
			delete(cc.unackedStreams, sid)
			streamUpdates = append(streamUpdates, winUpdatePair{streamID: sid, inc: inc})
		}
	}
	cc.hasRxUnacked.Store(cc.rxConnUnacked > 0 || len(cc.unackedStreams) > 0)
	cc.rxWinMu.Unlock()
	return cInc, streamUpdates
}

func (cc *chromeH2ClientConn) writeAgedWindowUpdatesLocked() error {
	cInc, sUpds := cc.takeAllAgedWindowUpdates()
	if cInc > 0 {
		if err := cc.fr.WriteWindowUpdate(0, cInc); err != nil {
			return err
		}
	}
	for _, su := range sUpds {
		if err := cc.fr.WriteWindowUpdate(su.streamID, su.inc); err != nil {
			return err
		}
	}
	return nil
}

func (cc *chromeH2ClientConn) creditRxWindow(st *chromeH2ReqStream, n int64) {
	if n <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	cc.rxWinMu.Lock()
	if cc.rxConnUnacked == 0 {
		cc.rxConnUnackedSinceNs = nowNs
	}
	cc.rxConnUnacked += n
	if st != nil && !st.rxDone {
		if st.rxStrmUnacked == 0 {
			st.rxStrmUnackedSinceNs = nowNs
			cc.unackedStreams[st.id] = st
		}
		st.rxStrmUnacked += n
	}
	cInc, sInc := cc.takeRxWindowUpdatesLocked(st, nowNs)
	cc.rxWinMu.Unlock()

	if cInc > 0 || sInc > 0 {
		var sid uint32
		if st != nil {
			sid = st.id
		}
		cc.flushWindowUpdates(cInc, sid, sInc)
	}
}

func (cc *chromeH2ClientConn) flushStreamDelayedWindowUpdates(st *chromeH2ReqStream) {
	if !cc.hasRxUnacked.Load() {
		return
	}
	nowNs := time.Now().UnixNano()
	cc.rxWinMu.Lock()
	cInc, sInc := cc.takeRxWindowUpdatesLocked(st, nowNs)
	cc.rxWinMu.Unlock()
	if cInc > 0 || sInc > 0 {
		var sid uint32
		if st != nil {
			sid = st.id
		}
		cc.flushWindowUpdates(cInc, sid, sInc)
	}
}

func (cc *chromeH2ClientConn) flushWindowUpdates(cInc uint32, streamID uint32, sInc uint32) {
	if cInc == 0 && sInc == 0 {
		return
	}
	cc.mu.Lock()
	isClosed := cc.closed
	cc.mu.Unlock()
	if isClosed {
		return
	}
	cc.wMu.Lock()
	var werr error
	if cInc > 0 {
		werr = cc.fr.WriteWindowUpdate(0, cInc)
	}
	if werr == nil && sInc > 0 && streamID > 0 {
		werr = cc.fr.WriteWindowUpdate(streamID, sInc)
	}
	if werr == nil {
		werr = cc.bw.Flush()
	}
	cc.wMu.Unlock()
	if werr != nil {
		cc.closeWithErr(werr)
	}
}

func (cc *chromeH2ClientConn) sendRSTStream(st *chromeH2ReqStream, code http2.ErrCode) {
	cc.mu.Lock()
	isClosed := cc.closed
	cc.mu.Unlock()
	if isClosed {
		return
	}
	cc.wMu.Lock()
	if st.rstSent.Swap(true) {
		cc.wMu.Unlock()
		return
	}
	werr := cc.fr.WriteRSTStream(st.id, code)
	if werr == nil {
		werr = cc.bw.Flush()
	}
	cc.wMu.Unlock()
	if werr != nil {
		cc.closeWithErr(werr)
	}
}

func (cc *chromeH2ClientConn) removeStreamAndCheckDrain(sid uint32) {
	cc.mu.Lock()
	delete(cc.streams, sid)
	shouldClose := !cc.closed && cc.doNotReuse && len(cc.streams) == 0
	cc.mu.Unlock()

	if shouldClose {
		cc.closeWithErr(net.ErrClosed)
	}
}

// allocateStreamAndWriteHeaders serializes HTTP/2 stream-ID allocation and HEADERS emission
// under cc.wMu -> cc.mu (RFC 9113 §5.1.1: client-initiated stream IDs MUST open in strictly
// ascending order on the wire under concurrent requests). Lock order cc.wMu -> cc.mu is acyclic.
func (cc *chromeH2ClientConn) allocateStreamAndWriteHeaders(req *http.Request, hasBody bool) (st *chromeH2ReqStream, allocated bool, err error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	authority := req.Host
	if authority == "" {
		authority = req.URL.Host
	}
	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = "https"
	}
	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	endStream := !hasBody

	cc.wMu.Lock()

	cc.mu.Lock()
	if cc.closed || cc.doNotReuse || cc.goAwayReceived {
		cc.mu.Unlock()
		cc.wMu.Unlock()
		return nil, false, errH2ConnCannotReuse
	}
	if cc.nextStreamID > chromeH2MaxStreamID {
		cc.doNotReuse = true
		cc.mu.Unlock()
		cc.wMu.Unlock()
		if cc.rt != nil {
			cc.rt.removeConn(cc.poolKey, cc)
		}
		return nil, false, errH2ConnCannotReuse
	}
	if uint32(len(cc.streams)) >= cc.maxConcurrentStreams {
		cc.mu.Unlock()
		cc.wMu.Unlock()
		return nil, false, errH2ConnAtCapacity
	}
	sid := cc.nextStreamID
	cc.nextStreamID += 2
	exhausted := cc.nextStreamID > chromeH2MaxStreamID
	if exhausted {
		cc.doNotReuse = true
	}
	maxFrame := int(cc.peerMaxFrameSize)
	if maxFrame < 16384 {
		maxFrame = 16384
	}

	st = &chromeH2ReqStream{
		id:              sid,
		cc:              cc,
		req:             req,
		sendWin:         int64(cc.peerInitialWinSize),
		rxRemain:        chromeH2InitialStrmRxWin,
		rxPipe:          newH2StreamPipe(int(h2connect.ChromeInitialWindowSize)),
		hdrCh:           make(chan h2RespHead, 1),
		doneCh:          make(chan struct{}),
		bodyDone:        make(chan struct{}),
		clientEndStream: endStream,
		writeClosed:     endStream,
	}
	if !hasBody {
		close(st.bodyDone)
	}
	cc.streams[sid] = st
	cc.mu.Unlock()

	werr := cc.writeRequestHeadersLocked(st, req, method, authority, scheme, reqPath, maxFrame, endStream)
	cc.wMu.Unlock()

	if exhausted && cc.rt != nil {
		cc.rt.removeConn(cc.poolKey, cc)
	}
	return st, true, werr
}

// chromeRequestHeaderOrder defines Chrome Desktop's deterministic request header ordering.
var chromeRequestHeaderOrder = []string{
	"Content-Length",
	"User-Agent",
	"Content-Type",
	"Accept",
	"Accept-Language",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Dest",
	"Authorization",
	"X-Request-Id",
	"Cookie",
}

func isForbiddenH2Header(lowerKey string) bool {
	switch lowerKey {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host":
		return true
	default:
		return false
	}
}

// writeRequestHeadersLocked writes HPACK-encoded HEADERS (+ CONTINUATION) while caller holds cc.wMu.
func (cc *chromeH2ClientConn) writeRequestHeadersLocked(st *chromeH2ReqStream, req *http.Request, method, authority, scheme, reqPath string, maxFrame int, endStream bool) error {
	if err := cc.prefacePingLocked(); err != nil {
		return err
	}

	cc.hpackBuf.Reset()
	writeHF := func(name, val string) error {
		return cc.hpackEnc.WriteField(hpack.HeaderField{Name: name, Value: val})
	}
	// Exact Chrome 133 pseudo-header order: :method, :authority, :scheme, :path (m,a,s,p)
	if err := writeHF(":method", method); err != nil {
		return err
	}
	if err := writeHF(":authority", authority); err != nil {
		return err
	}
	if err := writeHF(":scheme", scheme); err != nil {
		return err
	}
	if err := writeHF(":path", reqPath); err != nil {
		return err
	}

	emitted := make(map[string]bool, len(chromeRequestHeaderOrder)+len(req.Header))
	for _, k := range chromeRequestHeaderOrder {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Content-Length" {
			if vals := req.Header.Values(ck); len(vals) > 0 {
				for _, v := range vals {
					if err := writeHF("content-length", v); err != nil {
						return err
					}
				}
				emitted[ck] = true
			} else if !endStream && req.ContentLength > 0 {
				if err := writeHF("content-length", strconv.FormatInt(req.ContentLength, 10)); err != nil {
					return err
				}
				emitted[ck] = true
			}
			continue
		}
		if vals := req.Header.Values(ck); len(vals) > 0 {
			lk := strings.ToLower(ck)
			for _, v := range vals {
				if err := writeHF(lk, v); err != nil {
					return err
				}
			}
			emitted[ck] = true
		}
	}

	var extraKeys []string
	for k := range req.Header {
		ck := http.CanonicalHeaderKey(k)
		if emitted[ck] {
			continue
		}
		lk := strings.ToLower(ck)
		if isForbiddenH2Header(lk) {
			continue
		}
		extraKeys = append(extraKeys, ck)
	}
	sort.Strings(extraKeys)
	for _, ck := range extraKeys {
		lk := strings.ToLower(ck)
		for _, v := range req.Header.Values(ck) {
			if lk == "te" && !strings.EqualFold(strings.TrimSpace(v), "trailers") {
				continue
			}
			if err := writeHF(lk, v); err != nil {
				return err
			}
		}
	}

	block := cc.hpackBuf.Bytes()
	first := len(block)
	if first > maxFrame {
		first = maxFrame
	}
	if err := cc.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      st.id,
		BlockFragment: block[:first],
		EndHeaders:    first == len(block),
		EndStream:     endStream,
	}); err != nil {
		return err
	}
	for off := first; off < len(block); {
		end := off + maxFrame
		if end > len(block) {
			end = len(block)
		}
		if err := cc.fr.WriteContinuation(st.id, end == len(block), block[off:end]); err != nil {
			return err
		}
		off = end
	}
	if err := cc.writeAgedWindowUpdatesLocked(); err != nil {
		return err
	}
	return cc.bw.Flush()
}

func waitBodyWriterBounded(st *chromeH2ReqStream) {
	// Give non-blocking bodies (e.g. bytes.Reader) a brief window to finish cleanly before
	// RoundTrip returns, without ever deadlocking on a blocked streaming io.PipeReader.
	select {
	case <-st.bodyDone:
	case <-time.After(10 * time.Millisecond):
	}
}

func (cc *chromeH2ClientConn) roundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		closeReqBody(req)
		return nil, err
	}
	hasBody := req.Body != nil && req.Body != http.NoBody

	st, allocated, err := cc.allocateStreamAndWriteHeaders(req, hasBody)
	if !allocated {
		// Stream was not allocated and req.Body was not touched; caller may retry.
		return nil, err
	}
	if !hasBody && req.Body != nil {
		_ = req.Body.Close()
	}
	if err != nil {
		if hasBody {
			_ = req.Body.Close()
			close(st.bodyDone)
		}
		cc.clearPrefacePing()
		cc.closeWithErr(err)
		return nil, err
	}

	if ctxDone := req.Context().Done(); ctxDone != nil {
		go func() {
			select {
			case <-ctxDone:
				st.cancelByContext(req.Context().Err())
			case <-st.doneCh:
			}
		}()
	}

	if hasBody {
		go st.writeRequestBody(req.Body)
	}

	select {
	case h := <-st.hdrCh:
		if h.err != nil {
			if hasBody {
				st.stopBodyWriter(h.err)
				waitBodyWriterBounded(st)
			}
			return nil, h.err
		}
		return h.resp, nil
	case <-st.doneCh:
		select {
		case h := <-st.hdrCh:
			if h.err != nil {
				if hasBody {
					st.stopBodyWriter(h.err)
					waitBodyWriterBounded(st)
				}
				return nil, h.err
			}
			return h.resp, nil
		default:
			serr := st.getAbortErr()
			if serr == nil {
				serr = io.EOF
			}
			if hasBody {
				st.stopBodyWriter(serr)
				waitBodyWriterBounded(st)
			}
			return nil, serr
		}
	}
}

func (cc *chromeH2ClientConn) readLoop() {
	var readErr error
	defer func() {
		if readErr == nil {
			readErr = io.EOF
		}
		cc.closeWithErr(readErr)
		close(cc.readDone)
	}()

	for {
		f, err := cc.fr.ReadFrame()
		if err != nil {
			readErr = err
			return
		}
		cc.readFrameSeq.Add(1)
		cc.lastReadNs.Store(time.Now().UnixNano())
		if cc.pingSentNs.Load() != 0 {
			cc.clearPrefacePing()
		}

		switch fr := f.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				var (
					hasTableSize bool
					tableSize    uint32
				)
				cc.mu.Lock()
				_ = fr.ForeachSetting(func(s http2.Setting) error {
					switch s.ID {
					case http2.SettingHeaderTableSize:
						hasTableSize = true
						tableSize = s.Val
					case http2.SettingInitialWindowSize:
						delta := int64(s.Val) - int64(cc.peerInitialWinSize)
						cc.peerInitialWinSize = s.Val
						for _, st := range cc.streams {
							st.sendWin += delta
						}
					case http2.SettingMaxFrameSize:
						if s.Val >= 16384 && s.Val <= 16777215 {
							sz := s.Val
							if sz > chromeH2MaxAllowedFrameSz {
								sz = chromeH2MaxAllowedFrameSz
							}
							cc.peerMaxFrameSize = sz
						}
					case http2.SettingMaxConcurrentStreams:
						cc.maxConcurrentStreams = s.Val
						if s.Val == 0 {
							cc.doNotReuse = true
						}
					}
					return nil
				})
				zeroMaxStreams := cc.maxConcurrentStreams == 0
				cc.fcCond.Broadcast()
				cc.mu.Unlock()

				if zeroMaxStreams && cc.rt != nil {
					cc.rt.removeConn(cc.poolKey, cc)
				}

				cc.wMu.Lock()
				if hasTableSize && tableSize < cc.hpackEnc.MaxDynamicTableSize() {
					cc.hpackEnc.SetMaxDynamicTableSizeLimit(tableSize)
				}
				werr := cc.fr.WriteSettingsAck()
				if werr == nil {
					werr = cc.bw.Flush()
				}
				cc.wMu.Unlock()
				if werr != nil {
					readErr = werr
					return
				}
				if zeroMaxStreams {
					cc.mu.Lock()
					idleNow := !cc.closed && len(cc.streams) == 0
					cc.mu.Unlock()
					if idleNow {
						readErr = net.ErrClosed
						return
					}
				}
			}

		case *http2.WindowUpdateFrame:
			var fcErr error
			cc.mu.Lock()
			if fr.StreamID == 0 {
				if cc.connSendWin+int64(fr.Increment) > (1<<31)-1 {
					fcErr = errors.New("xhttp h2: connection send window overflow")
				} else {
					cc.connSendWin += int64(fr.Increment)
				}
			} else if st, ok := cc.streams[fr.StreamID]; ok {
				st.sendWin += int64(fr.Increment)
			}
			cc.fcCond.Broadcast()
			cc.mu.Unlock()
			if fcErr != nil {
				readErr = fcErr
				return
			}

		case *http2.PingFrame:
			if !fr.IsAck() {
				cc.wMu.Lock()
				werr := cc.fr.WritePing(true, fr.Data)
				if werr == nil {
					werr = cc.bw.Flush()
				}
				cc.wMu.Unlock()
				if werr != nil {
					readErr = werr
					return
				}
			}

		case *http2.MetaHeadersFrame:
			cc.handleMetaHeadersFrame(fr)

		case *http2.DataFrame:
			if err := cc.handleDataFrame(fr); err != nil {
				readErr = err
				return
			}

		case *http2.RSTStreamFrame:
			cc.mu.Lock()
			st, ok := cc.streams[fr.StreamID]
			if ok {
				delete(cc.streams, fr.StreamID)
			}
			shouldClose := !cc.closed && cc.doNotReuse && len(cc.streams) == 0
			cc.mu.Unlock()
			if ok {
				st.abortLocal(fmt.Errorf("xhttp h2 stream %d reset: %v", fr.StreamID, fr.ErrCode))
			}
			if shouldClose {
				readErr = net.ErrClosed
				return
			}

		case *http2.GoAwayFrame:
			gerr := fmt.Errorf("xhttp h2 server goaway (last=%d): %v", fr.LastStreamID, fr.ErrCode)
			cc.mu.Lock()
			cc.goAwayReceived = true
			cc.doNotReuse = true
			var rejected []*chromeH2ReqStream
			for sid, st := range cc.streams {
				if sid > fr.LastStreamID {
					rejected = append(rejected, st)
					delete(cc.streams, sid)
				}
			}
			noActive := len(cc.streams) == 0
			cc.mu.Unlock()

			if cc.rt != nil {
				cc.rt.removeConn(cc.poolKey, cc)
			}
			for _, st := range rejected {
				st.abortLocal(gerr)
			}
			if noActive {
				readErr = gerr
				return
			}
		}
	}
}

func (cc *chromeH2ClientConn) handleMetaHeadersFrame(fr *http2.MetaHeadersFrame) {
	cc.mu.Lock()
	st, ok := cc.streams[fr.StreamID]
	cc.mu.Unlock()
	if !ok {
		return
	}

	if st.headersReceived {
		// RFC 9113 §8.1: trailing HEADERS after initial response headers MUST set END_STREAM.
		// Rejecting non-final repeated HEADERS prevents unbounded Trailer OOM DoS & data races.
		if !fr.StreamEnded() {
			perr := errors.New("xhttp h2: unexpected HEADERS frame without END_STREAM")
			cc.removeStreamAndCheckDrain(st.id)
			st.abortLocal(perr)
			cc.sendRSTStream(st, http2.ErrCodeProtocol)
			return
		}
		// Response trailers (RFC 9113 §8.1). Populated strictly before rxPipe.CloseWrite(io.EOF).
		if st.resp != nil {
			if st.resp.Trailer == nil {
				st.resp.Trailer = make(http.Header)
			}
			for _, hf := range fr.Fields {
				if !strings.HasPrefix(hf.Name, ":") {
					st.resp.Trailer.Add(hf.Name, hf.Value)
				}
			}
		}
		cc.finishPeerStream(st)
		return
	}

	statusCode := 0
	hdr := make(http.Header)
	for _, hf := range fr.Fields {
		if hf.Name == ":status" {
			statusCode, _ = strconv.Atoi(hf.Value)
			continue
		}
		if strings.HasPrefix(hf.Name, ":") {
			continue
		}
		hdr.Add(hf.Name, hf.Value)
	}
	// Ignore 1xx informational responses (e.g. 100 Continue / 103 Early Hints) and await final headers.
	if statusCode >= 100 && statusCode < 200 {
		return
	}

	st.headersReceived = true
	resp := &http.Response{
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		StatusCode:    statusCode,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          &chromeH2RespBody{st: st},
		ContentLength: parseContentLength(hdr),
		Request:       st.req,
	}
	st.resp = resp

	if fr.StreamEnded() {
		// Mark peerEndStream and EOF BEFORE delivering headers so a caller immediately calling
		// resp.Body.Read/Close never waits or emits a spurious RST_STREAM, while closing doneCh
		// STRICTLY AFTER deliverHeaders so roundTrip never observes closed doneCh with empty hdrCh.
		cc.rxWinMu.Lock()
		st.rxDone = true
		st.rxStrmUnacked = 0
		st.rxStrmUnackedSinceNs = 0
		delete(cc.unackedStreams, st.id)
		cc.hasRxUnacked.Store(cc.rxConnUnacked > 0 || len(cc.unackedStreams) > 0)
		cc.rxWinMu.Unlock()

		cc.mu.Lock()
		st.peerEndStream = true
		cc.mu.Unlock()

		st.rxPipe.CloseWrite(io.EOF)
	}
	st.deliverHeaders(h2RespHead{resp: resp})
	if fr.StreamEnded() {
		cc.finishPeerStream(st)
	}
}

func (cc *chromeH2ClientConn) handleDataFrame(fr *http2.DataFrame) error {
	frameLen := int64(fr.Header().Length)
	data := fr.Data()

	cc.mu.Lock()
	st, ok := cc.streams[fr.StreamID]
	cc.mu.Unlock()

	var connOverflow, strmOverflow bool
	cc.rxWinMu.Lock()
	cc.rxConnRemain -= frameLen
	if cc.rxConnRemain < 0 {
		connOverflow = true
	}
	if ok && !st.rxDone {
		st.rxRemain -= frameLen
		if st.rxRemain < 0 {
			strmOverflow = true
		}
	}
	cc.rxWinMu.Unlock()

	if connOverflow {
		return errors.New("xhttp h2: server exceeded connection receive window")
	}
	if !ok {
		// Late DATA on an already-closed stream: credit connection window so 15 MiB budget never leaks.
		cc.creditRxWindow(nil, frameLen)
		return nil
	}
	if !st.headersReceived {
		perr := errors.New("xhttp h2: data frame received before headers")
		cc.creditRxWindow(nil, frameLen)
		cc.removeStreamAndCheckDrain(st.id)
		st.abortLocal(perr)
		cc.sendRSTStream(st, http2.ErrCodeProtocol)
		return nil
	}
	if strmOverflow {
		ferr := errors.New("xhttp h2: server exceeded stream receive window")
		cc.creditRxWindow(nil, frameLen)
		cc.removeStreamAndCheckDrain(st.id)
		st.abortLocal(ferr)
		cc.sendRSTStream(st, http2.ErrCodeFlowControl)
		return nil
	}

	if len(data) > 0 {
		if _, werr := st.rxPipe.Write(data); werr != nil {
			// Consumer already closed resp.Body: return those bytes to connection window immediately.
			cc.creditRxWindow(nil, int64(len(data)))
		}
	}
	if padOverhead := frameLen - int64(len(data)); padOverhead > 0 {
		cc.creditRxWindow(st, padOverhead)
	}
	if fr.StreamEnded() {
		cc.finishPeerStream(st)
	}
	return nil
}

func (cc *chromeH2ClientConn) finishPeerStream(st *chromeH2ReqStream) {
	cc.rxWinMu.Lock()
	st.rxDone = true
	st.rxStrmUnacked = 0
	st.rxStrmUnackedSinceNs = 0
	delete(cc.unackedStreams, st.id)
	cc.hasRxUnacked.Store(cc.rxConnUnacked > 0 || len(cc.unackedStreams) > 0)
	cc.rxWinMu.Unlock()

	st.rxPipe.CloseWrite(io.EOF)

	cc.mu.Lock()
	st.peerEndStream = true
	bothDone := st.clientEndStream
	if bothDone {
		delete(cc.streams, st.id)
	}
	shouldClose := bothDone && !cc.closed && cc.doNotReuse && len(cc.streams) == 0
	cc.mu.Unlock()

	if bothDone {
		st.closeDone()
	}
	if shouldClose {
		cc.closeWithErr(net.ErrClosed)
	}
}

func parseContentLength(h http.Header) int64 {
	cl := strings.TrimSpace(h.Get("Content-Length"))
	if cl == "" {
		return -1
	}
	n, err := strconv.ParseInt(cl, 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// =============================================================================
// chromeH2ReqStream & chromeH2RespBody
// =============================================================================

type h2RespHead struct {
	resp *http.Response
	err  error
}

type chromeH2ReqStream struct {
	id  uint32
	cc  *chromeH2ClientConn
	req *http.Request

	// Accessed solely by readLoop until headers are delivered to hdrCh.
	headersReceived bool
	resp            *http.Response

	// Protected by cc.mu
	sendWin         int64
	clientEndStream bool
	peerEndStream   bool
	writeClosed     bool
	writeErr        error

	// Protected by cc.rxWinMu
	rxRemain             int64
	rxStrmUnacked        int64
	rxStrmUnackedSinceNs int64
	rxDone               bool

	rxPipe *h2StreamPipe

	hdrCh    chan h2RespHead
	hdrOnce  sync.Once
	doneCh   chan struct{}
	doneOnce sync.Once
	bodyDone chan struct{}

	abortMu  sync.Mutex
	abortErr error

	rstSent       atomic.Bool // Set under cc.wMu in sendRSTStream; prevents post-RST DATA frames (RFC 9113 §5.1).
	bodyCloseOnce sync.Once
}

func (st *chromeH2ReqStream) deliverHeaders(h h2RespHead) {
	st.hdrOnce.Do(func() {
		st.hdrCh <- h
	})
}

func (st *chromeH2ReqStream) closeDone() {
	st.doneOnce.Do(func() {
		close(st.doneCh)
	})
}

func (st *chromeH2ReqStream) setAbortErr(err error) {
	if err == nil {
		return
	}
	st.abortMu.Lock()
	if st.abortErr == nil {
		st.abortErr = err
	}
	st.abortMu.Unlock()
}

func (st *chromeH2ReqStream) getAbortErr() error {
	st.abortMu.Lock()
	defer st.abortMu.Unlock()
	return st.abortErr
}

func (st *chromeH2ReqStream) stopBodyWriter(err error) {
	st.cc.mu.Lock()
	st.writeClosed = true
	if st.writeErr == nil && err != nil {
		st.writeErr = err
	}
	st.cc.fcCond.Broadcast()
	st.cc.mu.Unlock()
}

func (st *chromeH2ReqStream) abortLocal(err error) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	st.setAbortErr(err)
	st.stopBodyWriter(err)

	st.cc.rxWinMu.Lock()
	st.rxDone = true
	st.rxStrmUnacked = 0
	st.rxStrmUnackedSinceNs = 0
	delete(st.cc.unackedStreams, st.id)
	st.cc.hasRxUnacked.Store(st.cc.rxConnUnacked > 0 || len(st.cc.unackedStreams) > 0)
	st.cc.rxWinMu.Unlock()

	st.rxPipe.CloseWrite(err)
	st.deliverHeaders(h2RespHead{err: err})
	st.closeDone()
}

func (st *chromeH2ReqStream) abortWithReset(err error, code http2.ErrCode) {
	st.cc.mu.Lock()
	_, inMap := st.cc.streams[st.id]
	needRST := inMap && !st.peerEndStream
	delete(st.cc.streams, st.id)
	shouldClose := !st.cc.closed && st.cc.doNotReuse && len(st.cc.streams) == 0
	st.cc.mu.Unlock()

	st.abortLocal(err)
	if needRST {
		st.cc.sendRSTStream(st, code)
	}
	if shouldClose {
		st.cc.closeWithErr(net.ErrClosed)
	}
}

func (st *chromeH2ReqStream) cancelByContext(err error) {
	if err == nil {
		err = context.Canceled
	}
	st.abortWithReset(err, http2.ErrCodeCancel)
}

func (st *chromeH2ReqStream) markClientEndStream() {
	cc := st.cc
	cc.mu.Lock()
	st.clientEndStream = true
	st.writeClosed = true
	bothDone := st.peerEndStream
	if bothDone {
		delete(cc.streams, st.id)
	}
	shouldClose := bothDone && !cc.closed && cc.doNotReuse && len(cc.streams) == 0
	cc.mu.Unlock()

	if bothDone {
		st.closeDone()
	}
	if shouldClose {
		cc.closeWithErr(net.ErrClosed)
	}
}

func (st *chromeH2ReqStream) writeRequestBody(body io.ReadCloser) {
	defer func() {
		_ = body.Close()
		close(st.bodyDone)
	}()

	buf := make([]byte, 32*1024)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			eofAfter := rerr == io.EOF
			if werr := st.writeDataChunks(buf[:n], eofAfter); werr != nil {
				return
			}
			if eofAfter {
				st.markClientEndStream()
				return
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				if werr := st.writeEmptyEndStream(); werr != nil {
					return
				}
				st.markClientEndStream()
				return
			}
			st.abortWithReset(rerr, http2.ErrCodeCancel)
			return
		}
	}
}

func (st *chromeH2ReqStream) writeDataChunks(data []byte, endStream bool) error {
	cc := st.cc
	for len(data) > 0 {
		cc.mu.Lock()
		for !cc.closed && !st.writeClosed && (cc.connSendWin <= 0 || st.sendWin <= 0) {
			cc.fcCond.Wait()
		}
		if cc.closed {
			err := cc.closeErr
			cc.mu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return err
		}
		if st.writeClosed {
			err := st.writeErr
			cc.mu.Unlock()
			if err == nil {
				err = io.ErrClosedPipe
			}
			return err
		}
		avail := cc.connSendWin
		if st.sendWin < avail {
			avail = st.sendWin
		}
		if maxF := int64(cc.peerMaxFrameSize); avail > maxF {
			avail = maxF
		}
		chunkLen := int64(len(data))
		if chunkLen > avail {
			chunkLen = avail
		}
		cc.connSendWin -= chunkLen
		st.sendWin -= chunkLen
		isLast := endStream && chunkLen == int64(len(data))
		cc.mu.Unlock()

		cc.wMu.Lock()
		if st.rstSent.Load() {
			cc.wMu.Unlock()
			cc.mu.Lock()
			cc.connSendWin += chunkLen
			st.sendWin += chunkLen
			cc.fcCond.Broadcast()
			err := st.writeErr
			cc.mu.Unlock()
			if err == nil {
				err = io.ErrClosedPipe
			}
			return err
		}
		werr := cc.prefacePingLocked()
		if werr == nil {
			werr = cc.fr.WriteData(st.id, isLast, data[:chunkLen])
		}
		if werr == nil {
			werr = cc.writeAgedWindowUpdatesLocked()
		}
		if werr == nil {
			werr = cc.bw.Flush()
		}
		cc.wMu.Unlock()
		if werr != nil {
			cc.clearPrefacePing()
			cc.closeWithErr(werr)
			return werr
		}
		data = data[chunkLen:]
	}
	return nil
}

func (st *chromeH2ReqStream) writeEmptyEndStream() error {
	cc := st.cc
	cc.mu.Lock()
	if cc.closed || st.writeClosed {
		err := st.writeErr
		if err == nil {
			err = cc.closeErr
		}
		cc.mu.Unlock()
		if err == nil {
			err = io.ErrClosedPipe
		}
		return err
	}
	cc.mu.Unlock()

	cc.wMu.Lock()
	if st.rstSent.Load() {
		cc.wMu.Unlock()
		cc.mu.Lock()
		err := st.writeErr
		cc.mu.Unlock()
		if err == nil {
			err = io.ErrClosedPipe
		}
		return err
	}
	werr := cc.prefacePingLocked()
	if werr == nil {
		werr = cc.fr.WriteData(st.id, true, nil)
	}
	if werr == nil {
		werr = cc.writeAgedWindowUpdatesLocked()
	}
	if werr == nil {
		werr = cc.bw.Flush()
	}
	cc.wMu.Unlock()
	if werr != nil {
		cc.clearPrefacePing()
		cc.closeWithErr(werr)
		return werr
	}
	return nil
}

type chromeH2RespBody struct {
	st *chromeH2ReqStream
}

func (b *chromeH2RespBody) Read(p []byte) (int, error) {
	b.st.cc.flushStreamDelayedWindowUpdates(b.st)
	n, err := b.st.rxPipe.Read(p)
	if n > 0 {
		b.st.cc.creditRxWindow(b.st, int64(n))
	}
	return n, err
}

func (b *chromeH2RespBody) Close() error {
	st := b.st
	st.bodyCloseOnce.Do(func() {
		cc := st.cc
		cc.rxWinMu.Lock()
		st.rxDone = true
		st.rxStrmUnacked = 0
		st.rxStrmUnackedSinceNs = 0
		delete(cc.unackedStreams, st.id)
		cc.hasRxUnacked.Store(cc.rxConnUnacked > 0 || len(cc.unackedStreams) > 0)
		cc.rxWinMu.Unlock()

		unread := st.rxPipe.CloseRead()
		if unread > 0 {
			cc.creditRxWindow(nil, unread)
		}

		cc.mu.Lock()
		st.writeClosed = true
		if st.writeErr == nil {
			st.writeErr = io.ErrClosedPipe
		}
		_, inMap := cc.streams[st.id]
		needRST := inMap && !st.peerEndStream
		delete(cc.streams, st.id)
		cc.fcCond.Broadcast()
		shouldClose := !cc.closed && cc.doNotReuse && len(cc.streams) == 0
		cc.mu.Unlock()

		st.closeDone()
		if needRST {
			cc.sendRSTStream(st, http2.ErrCodeCancel)
		}
		if shouldClose {
			cc.closeWithErr(net.ErrClosed)
		}
	})
	return nil
}

// =============================================================================
// h2StreamPipe: Lazy-growing bounded ring buffer (up to 6 MiB Chrome window)
// =============================================================================

type h2StreamPipe struct {
	mu          sync.Mutex
	cond        *sync.Cond
	buf         []byte
	maxCap      int
	r, w        int
	count       int
	writeClosed bool
	readClosed  bool
	writeErr    error
}

func newH2StreamPipe(maxCap int) *h2StreamPipe {
	if maxCap <= 0 {
		maxCap = 64 * 1024
	}
	p := &h2StreamPipe{maxCap: maxCap}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *h2StreamPipe) growLocked(need int) {
	if len(p.buf) >= p.maxCap || p.count+need <= len(p.buf) {
		return
	}
	newCap := len(p.buf)
	if newCap == 0 {
		newCap = 4096
	}
	for newCap < p.count+need && newCap < p.maxCap {
		newCap *= 2
	}
	if newCap > p.maxCap {
		newCap = p.maxCap
	}
	if newCap <= len(p.buf) {
		return
	}
	newBuf := make([]byte, newCap)
	if p.count > 0 {
		first := len(p.buf) - p.r
		if first > p.count {
			first = p.count
		}
		copy(newBuf, p.buf[p.r:p.r+first])
		if p.count > first {
			copy(newBuf[first:], p.buf[:p.count-first])
		}
	}
	p.buf = newBuf
	p.r = 0
	p.w = p.count % newCap
}

func (p *h2StreamPipe) Write(src []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readClosed || p.writeClosed {
		return 0, io.ErrClosedPipe
	}
	if len(src) == 0 {
		return 0, nil
	}
	if p.count+len(src) > p.maxCap {
		return 0, errors.New("xhttp h2: stream rx buffer exceeded")
	}
	p.growLocked(len(src))
	first := len(p.buf) - p.w
	if first > len(src) {
		first = len(src)
	}
	copy(p.buf[p.w:p.w+first], src[:first])
	if len(src) > first {
		copy(p.buf[:len(src)-first], src[first:])
	}
	p.w = (p.w + len(src)) % len(p.buf)
	p.count += len(src)
	p.cond.Broadcast()
	return len(src), nil
}

func (p *h2StreamPipe) Read(dst []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.count == 0 && !p.writeClosed && !p.readClosed {
		p.cond.Wait()
	}
	if p.readClosed {
		return 0, net.ErrClosed
	}
	if p.count == 0 && p.writeClosed {
		if p.writeErr != nil {
			return 0, p.writeErr
		}
		return 0, io.EOF
	}
	n := len(dst)
	if n > p.count {
		n = p.count
	}
	first := len(p.buf) - p.r
	if first > n {
		first = n
	}
	copy(dst[:first], p.buf[p.r:p.r+first])
	if n > first {
		copy(dst[first:n], p.buf[:n-first])
	}
	p.r = (p.r + n) % len(p.buf)
	p.count -= n
	if p.count == 0 {
		p.r = 0
		p.w = 0
		if p.writeClosed || len(p.buf) > 64*1024 {
			p.buf = nil
		}
	}
	return n, nil
}

func (p *h2StreamPipe) CloseWrite(err error) {
	p.mu.Lock()
	if !p.writeClosed {
		p.writeClosed = true
		if err == nil {
			err = io.EOF
		}
		p.writeErr = err
		if p.count == 0 {
			p.buf = nil
		}
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}

// CloseRead marks the reader side closed and returns how many buffered unread bytes
// were discarded so the caller can return them to the HTTP/2 connection receive window.
func (p *h2StreamPipe) CloseRead() int64 {
	p.mu.Lock()
	var unread int64
	if !p.readClosed {
		p.readClosed = true
		unread = int64(p.count)
		p.count = 0
		p.r = 0
		p.w = 0
		p.buf = nil
		p.cond.Broadcast()
	}
	p.mu.Unlock()
	return unread
}
