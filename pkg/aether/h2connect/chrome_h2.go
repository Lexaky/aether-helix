package h2connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/reality"
)

// Chrome Desktop (133+) HTTP/2 Akamai fingerprint constants:
//   SETTINGS:      1:65536;2:0;4:6291456;6:262144
//   WINDOW_UPDATE: 15663105 (stream 0)
//   Pseudo-order:  :method, :authority, :scheme, :path (m,a,s,p)
const (
	ChromeHeaderTableSize   uint32 = 65536
	ChromeEnablePush        uint32 = 0
	ChromeInitialWindowSize uint32 = 6291456
	ChromeMaxHeaderListSize uint32 = 262144
	ChromeConnWindowUpdate  uint32 = 15663105

	chromeStreamID          uint32 = 1
	chromeWindowRefillBatch int64  = 256 * 1024
	// CODE-P0-4: rxPipe capacity MUST be >= ChromeInitialWindowSize (6 MiB) so readLoop
	// NEVER blocks waiting for the consumer while processing WINDOW_UPDATE/PING/RST frames!
	defaultRxPipeSize int = int(ChromeInitialWindowSize)
)

// Chrome HTTP/2 parity timing thresholds (Xray-core@8f05446 / Chromium SpdySession).
// Package-internal vars allow fast deterministic unit tests while preserving Chrome defaults.
var (
	chromeAtRiskOfLoss         = 10 * time.Second
	chromeHungInterval         = 10 * time.Second
	chromeMaxWindowUpdateDelay = 5 * time.Second
)

type h2ResponseHeaders struct {
	status      int
	contentType string
	err         error
}

// chromeH2Stream implements a full-duplex RFC 7540/9113 HTTP/2 single-stream client
// whose wire fingerprint matches Chrome Desktop (SETTINGS 1:65536;2:0;4:6291456;6:262144,
// WINDOW_UPDATE 15663105, pseudo-header order m,a,s,p) with native HTTP/2 DATA frame padding
// (FlagsDataPadded = 0x08) and strict dial-ctx / stream-lifetime decoupling (AUD-03).
type chromeH2Stream struct {
	conn   net.Conn
	bw     *bufio.Writer
	fr     *http2.Framer
	wMu    sync.Mutex
	rxPipe *bufferedPipe

	fcMu               sync.Mutex
	fcCond             *sync.Cond
	connSendWin        int64
	streamSendWin      int64
	peerInitialWinSize uint32
	peerMaxFrameSize   uint32
	closed             bool
	writeErr           error

	atRiskOfLoss         time.Duration
	hungInterval         time.Duration
	maxWindowUpdateDelay time.Duration

	rxWinMu          sync.Mutex
	rxConnUnacked    int64
	rxStrmUnacked    int64
	rxUnackedSinceNs int64
	hasRxUnacked     atomic.Bool

	lastReadNs   atomic.Int64
	readFrameSeq atomic.Uint64
	pingMu       sync.Mutex
	pingSentNs   atomic.Int64
	pingOpaque   [8]byte
	pingTimer    *time.Timer
	pingClosed   bool

	enableDataPadding bool
	writeFrameCnt     atomic.Int64
	rngMu             sync.Mutex
	rng               *mrand.Rand

	headersCh chan h2ResponseHeaders
	readDone  chan struct{}
	closeOnce sync.Once
}

func openChromeH2Stream(ctx context.Context, conn net.Conn, sni, path string, headers http.Header, opts DialOptions) (*chromeH2Stream, error) {
	var sb [8]byte
	_, _ = rand.Read(sb[:])

	bw := bufio.NewWriterSize(conn, 64*1024)
	br := bufio.NewReaderSize(conn, 64*1024)
	fr := http2.NewFramer(bw, br)
	fr.SetMaxReadFrameSize(65536)
	fr.ReadMetaHeaders = hpack.NewDecoder(ChromeHeaderTableSize, nil)
	fr.MaxHeaderListSize = ChromeMaxHeaderListSize

	st := &chromeH2Stream{
		conn:                 conn,
		bw:                   bw,
		fr:                   fr,
		rxPipe:               newBufferedPipe(defaultRxPipeSize),
		connSendWin:          65535,
		streamSendWin:        65535,
		peerInitialWinSize:   65535,
		peerMaxFrameSize:     16384,
		atRiskOfLoss:         chromeAtRiskOfLoss,
		hungInterval:         chromeHungInterval,
		maxWindowUpdateDelay: chromeMaxWindowUpdateDelay,
		enableDataPadding:    opts.EnableDataPadding,
		rng:                  mrand.New(mrand.NewSource(int64(binary.BigEndian.Uint64(sb[:])))),
		headersCh:            make(chan h2ResponseHeaders, 1),
		readDone:             make(chan struct{}),
	}
	st.lastReadNs.Store(time.Now().UnixNano())
	st.fcCond = sync.NewCond(&st.fcMu)

	// AUD-03, AUD-18, CODE-P0-4: Bound ONLY the initial H2 preface + header exchange to dial ctx
	// and HandshakeTimeout using an atomic state machine (0=dialing, 1=established, 2=aborted)
	// so canceling dial ctx after 200 OK can NEVER race to close an established stream!
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	dialDone := make(chan struct{})
	var dialState atomic.Int32
	go func() {
		timer := time.NewTimer(hsTimeout)
		defer timer.Stop()
		select {
		case <-dialDone:
			return
		case <-ctx.Done():
			if dialState.CompareAndSwap(0, 2) {
				_ = st.Close()
			}
		case <-timer.C:
			if dialState.CompareAndSwap(0, 2) {
				_ = st.Close()
			}
		}
	}()

	// Emit Chrome Desktop HTTP/2 client preface + SETTINGS + WINDOW_UPDATE(15663105),
	// flushed separately from Stream 1 HEADERS to match Chrome's 87B c2s[0] record (DPI-P0-8)!
	if err := st.sendClientPrefaceAndHeaders(sni, path, headers); err != nil {
		dialState.Store(2)
		close(dialDone)
		_ = st.Close()
		return nil, fmt.Errorf("h2connect preface: %w", err)
	}

	go st.readLoop()

	// TR-08: Always select on ctx.Done() and st.readDone so openChromeH2Stream can never wedge.
	var hdr h2ResponseHeaders
	select {
	case h, ok := <-st.headersCh:
		if ok {
			hdr = h
		} else {
			hdr = h2ResponseHeaders{err: io.EOF}
		}
	case <-st.readDone:
		select {
		case h, ok := <-st.headersCh:
			if ok {
				hdr = h
			} else {
				hdr = h2ResponseHeaders{err: io.EOF}
			}
		default:
			hdr = h2ResponseHeaders{err: io.EOF}
		}
	case <-ctx.Done():
		dialState.CompareAndSwap(0, 2)
		close(dialDone)
		_ = st.Close()
		return nil, fmt.Errorf("h2connect dial canceled: %w", ctx.Err())
	}
	established := dialState.CompareAndSwap(0, 1)
	close(dialDone)
	if !established {
		_ = st.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("h2connect dial canceled: %w", ctx.Err())
		}
		return nil, errors.New("h2connect handshake timeout")
	}
	if hdr.err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("h2connect roundtrip: %w", hdr.err)
	}
	if hdr.status != http.StatusOK {
		_ = st.Close()
		return nil, fmt.Errorf("h2connect rejected with status %d", hdr.status)
	}
	if !strings.HasPrefix(strings.ToLower(hdr.contentType), "application/octet-stream") {
		_ = st.Close()
		return nil, fmt.Errorf("h2connect rejected: non-tunnel response (%s)", hdr.contentType)
	}
	return st, nil
}

func (s *chromeH2Stream) sendClientPrefaceAndHeaders(sni, path string, headers http.Header) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()

	if _, err := s.bw.WriteString(http2.ClientPreface); err != nil {
		return err
	}
	// Exact Chrome Desktop SETTINGS order & values (NO Go defaults!).
	if err := s.fr.WriteSettings(
		http2.Setting{ID: http2.SettingHeaderTableSize, Val: ChromeHeaderTableSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: ChromeEnablePush},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: ChromeInitialWindowSize},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: ChromeMaxHeaderListSize},
	); err != nil {
		return err
	}
	// Exact Chrome Desktop connection WINDOW_UPDATE (15663105 instead of Go's 1073741824!).
	if err := s.fr.WriteWindowUpdate(0, ChromeConnWindowUpdate); err != nil {
		return err
	}
	// DPI-P0-8 fix: Flush Preface + SETTINGS + WINDOW_UPDATE as its own TLS record (87B, matching
	// real Chrome 133 HTTPS c2s[0]=87B!) instead of coalescing into a telltale 398B monolithic record.
	if err := s.bw.Flush(); err != nil {
		return err
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	// Exact Chrome pseudo-header order: :method, :authority, :scheme, :path (m,a,s,p)
	writeHF := func(name, val string) {
		_ = enc.WriteField(hpack.HeaderField{Name: name, Value: val})
	}
	writeHF(":method", http.MethodPost)
	writeHF(":authority", sni)
	writeHF(":scheme", "https")
	writeHF(":path", path)

	// Emit standard Chrome request headers in deterministic browser-like order.
	orderedKeys := []string{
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
		HeaderProtocol,
		HeaderTimestamp,
		HeaderNonce,
		HeaderAuthToken,
	}
	emitted := make(map[string]bool, len(orderedKeys))
	for _, k := range orderedKeys {
		if v := headers.Get(k); v != "" {
			writeHF(strings.ToLower(k), v)
			emitted[http.CanonicalHeaderKey(k)] = true
		}
	}
	for k, vals := range headers {
		ck := http.CanonicalHeaderKey(k)
		if emitted[ck] || len(vals) == 0 {
			continue
		}
		for _, v := range vals {
			writeHF(strings.ToLower(k), v)
		}
	}

	if err := s.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      chromeStreamID,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		return err
	}
	return s.bw.Flush()
}

func (s *chromeH2Stream) takeRxWindowUpdatesLocked(nowNs int64) (cInc, sInc uint32) {
	agedOut := s.rxUnackedSinceNs > 0 &&
		s.maxWindowUpdateDelay > 0 &&
		nowNs-s.rxUnackedSinceNs >= s.maxWindowUpdateDelay.Nanoseconds()

	if s.rxConnUnacked >= chromeWindowRefillBatch || (agedOut && s.rxConnUnacked > 0) {
		cInc = uint32(s.rxConnUnacked)
		s.rxConnUnacked = 0
	}
	if s.rxStrmUnacked >= chromeWindowRefillBatch || (agedOut && s.rxStrmUnacked > 0) {
		sInc = uint32(s.rxStrmUnacked)
		s.rxStrmUnacked = 0
	}
	if s.rxConnUnacked == 0 && s.rxStrmUnacked == 0 {
		s.rxUnackedSinceNs = 0
		s.hasRxUnacked.Store(false)
	} else {
		s.hasRxUnacked.Store(true)
		if cInc > 0 || sInc > 0 {
			s.rxUnackedSinceNs = nowNs
		}
	}
	return cInc, sInc
}

func (s *chromeH2Stream) takePendingDelayedWindowUpdates() (cInc, sInc uint32) {
	if !s.hasRxUnacked.Load() {
		return 0, 0
	}
	nowNs := time.Now().UnixNano()
	s.rxWinMu.Lock()
	if s.rxConnUnacked > 0 || s.rxStrmUnacked > 0 {
		cInc, sInc = s.takeRxWindowUpdatesLocked(nowNs)
	} else {
		s.hasRxUnacked.Store(false)
	}
	s.rxWinMu.Unlock()
	return cInc, sInc
}

func (s *chromeH2Stream) writeWindowUpdates(cInc, sInc uint32) {
	if cInc == 0 && sInc == 0 {
		return
	}
	s.fcMu.Lock()
	isClosed := s.closed
	s.fcMu.Unlock()
	if isClosed {
		return
	}
	s.wMu.Lock()
	if cInc > 0 {
		_ = s.fr.WriteWindowUpdate(0, cInc)
	}
	if sInc > 0 {
		_ = s.fr.WriteWindowUpdate(chromeStreamID, sInc)
	}
	_ = s.bw.Flush()
	s.wMu.Unlock()
}

func (s *chromeH2Stream) creditRxWindow(n int64) {
	if n <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	s.rxWinMu.Lock()
	if s.rxConnUnacked == 0 && s.rxStrmUnacked == 0 {
		s.rxUnackedSinceNs = nowNs
	}
	s.rxConnUnacked += n
	s.rxStrmUnacked += n
	cInc, sInc := s.takeRxWindowUpdatesLocked(nowNs)
	s.rxWinMu.Unlock()

	if cInc > 0 || sInc > 0 {
		s.writeWindowUpdates(cInc, sInc)
	}
}

func (s *chromeH2Stream) clearPrefacePing() {
	s.pingMu.Lock()
	s.pingSentNs.Store(0)
	if s.pingTimer != nil {
		s.pingTimer.Stop()
		s.pingTimer = nil
	}
	s.pingMu.Unlock()
}

func (s *chromeH2Stream) closePrefacePing() {
	s.pingMu.Lock()
	s.pingClosed = true
	s.pingSentNs.Store(0)
	if s.pingTimer != nil {
		s.pingTimer.Stop()
		s.pingTimer = nil
	}
	s.pingMu.Unlock()
}

// prefacePingLocked implements Chromium's SpdySession prefacePing (Xray-core@8f05446):
// when Write() runs after >= atRiskOfLoss (10s) of read silence and no PING is already
// in flight, it emits an 8-byte random PING frame right before DATA in the same wMu flush
// and arms a one-shot hungInterval (10s) timer. Zero background periodic idle timers!
func (s *chromeH2Stream) prefacePingLocked() error {
	if s.atRiskOfLoss <= 0 || s.pingSentNs.Load() != 0 {
		return nil
	}
	nowNs := time.Now().UnixNano()
	if nowNs-s.lastReadNs.Load() < s.atRiskOfLoss.Nanoseconds() {
		return nil
	}

	var opaque [8]byte
	s.pingMu.Lock()
	if s.pingClosed || s.pingSentNs.Load() != 0 {
		s.pingMu.Unlock()
		return nil
	}
	seqBefore := s.readFrameSeq.Load()
	nowNs = time.Now().UnixNano()
	if nowNs-s.lastReadNs.Load() < s.atRiskOfLoss.Nanoseconds() {
		s.pingMu.Unlock()
		return nil
	}
	_, _ = rand.Read(opaque[:])
	s.pingOpaque = opaque
	s.pingSentNs.Store(nowNs)
	sentAt := nowNs
	if s.hungInterval > 0 {
		s.pingTimer = time.AfterFunc(s.hungInterval, func() {
			s.pingMu.Lock()
			if s.pingSentNs.Load() == sentAt {
				s.pingSentNs.Store(0)
				s.pingTimer = nil
			}
			stillHung := !s.pingClosed && s.readFrameSeq.Load() == seqBefore
			s.pingMu.Unlock()
			if stillHung && s.readFrameSeq.Load() == seqBefore {
				s.markWriteClosed(errors.New("h2connect: connection hung (no response to preface ping)"))
				_ = s.Close()
			}
		})
	}
	s.pingMu.Unlock()

	return s.fr.WritePing(false, opaque)
}

func (s *chromeH2Stream) readLoop() {
	headersSent := false
	deliverHeader := func(h h2ResponseHeaders) {
		if !headersSent {
			headersSent = true
			s.headersCh <- h
		}
	}
	// TR-08: Always guarantee headersCh is signaled/closed on any exit path.
	defer func() {
		s.closePrefacePing()
		deliverHeader(h2ResponseHeaders{err: io.EOF})
		close(s.headersCh)
		close(s.readDone)
	}()

	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			deliverHeader(h2ResponseHeaders{err: err})
			s.markWriteClosed(err)
			_ = s.rxPipe.Close()
			return
		}
		s.readFrameSeq.Add(1)
		s.lastReadNs.Store(time.Now().UnixNano())
		if s.pingSentNs.Load() != 0 {
			s.clearPrefacePing()
		}

		switch fr := f.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				s.fcMu.Lock()
				_ = fr.ForeachSetting(func(st http2.Setting) error {
					switch st.ID {
					case http2.SettingInitialWindowSize:
						delta := int64(st.Val) - int64(s.peerInitialWinSize)
						s.peerInitialWinSize = st.Val
						s.streamSendWin += delta
					case http2.SettingMaxFrameSize:
						if st.Val >= 16384 && st.Val <= 65536 {
							s.peerMaxFrameSize = st.Val
						}
					}
					return nil
				})
				s.fcCond.Broadcast()
				s.fcMu.Unlock()

				s.wMu.Lock()
				_ = s.fr.WriteSettingsAck()
				_ = s.bw.Flush()
				s.wMu.Unlock()
			}

		case *http2.WindowUpdateFrame:
			s.fcMu.Lock()
			if fr.StreamID == 0 {
				s.connSendWin += int64(fr.Increment)
			} else if fr.StreamID == chromeStreamID {
				s.streamSendWin += int64(fr.Increment)
			}
			s.fcCond.Broadcast()
			s.fcMu.Unlock()

		case *http2.PingFrame:
			if !fr.IsAck() {
				s.wMu.Lock()
				_ = s.fr.WritePing(true, fr.Data)
				_ = s.bw.Flush()
				s.wMu.Unlock()
			}

		case *http2.MetaHeadersFrame:
			if fr.StreamID == chromeStreamID {
				status := 0
				ct := ""
				for _, hf := range fr.Fields {
					switch hf.Name {
					case ":status":
						_, _ = fmt.Sscanf(hf.Value, "%d", &status)
					case "content-type":
						ct = hf.Value
					}
				}
				deliverHeader(h2ResponseHeaders{status: status, contentType: ct})
				if fr.StreamEnded() {
					s.markWriteClosed(io.EOF)
					_ = s.rxPipe.Close()
					return
				}
			}

		case *http2.DataFrame:
			if fr.StreamID == chromeStreamID {
				// TR-08: Reject HTTP/2 DATA received before response HEADERS as a protocol error.
				if !headersSent {
					perr := errors.New("h2connect: data frame received before headers")
					deliverHeader(h2ResponseHeaders{err: perr})
					s.markWriteClosed(perr)
					_ = s.rxPipe.Close()
					return
				}
				data := fr.Data()
				if len(data) > 0 {
					if _, werr := s.rxPipe.Write(data); werr != nil {
						deliverHeader(h2ResponseHeaders{err: werr})
						s.markWriteClosed(werr)
						_ = s.rxPipe.Close()
						return
					}
				}
				// CODE-P0-4: Emit WINDOW_UPDATE strictly as consumer Read() drains rxPipe!
				// Credit only non-payload RFC 7540 padding overhead immediately so flow control
				// stays exact even when server sends padded DATA frames.
				if padOverhead := int64(fr.Header().Length) - int64(len(data)); padOverhead > 0 {
					s.creditRxWindow(padOverhead)
				}
				if fr.StreamEnded() {
					deliverHeader(h2ResponseHeaders{err: io.EOF})
					s.markWriteClosed(io.EOF)
					_ = s.rxPipe.Close()
					return
				}
			}

		case *http2.RSTStreamFrame:
			if fr.StreamID == chromeStreamID {
				rerr := fmt.Errorf("h2connect stream reset: %v", fr.ErrCode)
				deliverHeader(h2ResponseHeaders{err: rerr})
				s.markWriteClosed(rerr)
				_ = s.rxPipe.Close()
				return
			}

		case *http2.GoAwayFrame:
			gerr := fmt.Errorf("h2connect server goaway: %v", fr.ErrCode)
			deliverHeader(h2ResponseHeaders{err: gerr})
			s.markWriteClosed(gerr)
			_ = s.rxPipe.Close()
			return
		}
	}
}

func (s *chromeH2Stream) markWriteClosed(err error) {
	s.fcMu.Lock()
	s.closed = true
	if s.writeErr == nil && err != nil {
		s.writeErr = err
	}
	s.fcCond.Broadcast()
	s.fcMu.Unlock()
}

func (s *chromeH2Stream) chooseDataPadLen(frameIdx int64, dataLen int, maxExtra int) int {
	if !s.enableDataPadding || maxExtra < 2 {
		return 0
	}
	// Native HTTP/2 DATA padding (RFC 7540 §6.1 / NaiveProxy style):
	// Always pad the initial 8 frames (obscures inner handshake/preface lengths) and short frames < 1200B,
	// while keeping bulk >= 4KB transfers near-zero overhead!
	var lo, hi int
	switch {
	case frameIdx < 8:
		lo, hi = 16, 128
	case dataLen < 1200:
		lo, hi = 8, 64
	default:
		return 0
	}
	// RFC 7540 DATA padding uses a 1-byte Pad Length field (0..255), occupying 1 + padLen bytes of frame/window.
	maxPad := maxExtra - 1
	if maxPad > 255 {
		maxPad = 255
	}
	if maxPad < 1 {
		return 0
	}
	if hi > maxPad {
		hi = maxPad
	}
	if lo > hi {
		lo = 1
	}
	s.rngMu.Lock()
	padLen := lo
	if hi > lo {
		padLen += s.rng.Intn(hi - lo + 1)
	}
	s.rngMu.Unlock()
	return padLen
}

func (s *chromeH2Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		// Wait for both connection & stream HTTP/2 flow-control windows.
		s.fcMu.Lock()
		for !s.closed && (s.connSendWin <= 0 || s.streamSendWin <= 0) {
			s.fcCond.Wait()
		}
		if s.closed {
			err := s.writeErr
			s.fcMu.Unlock()
			if err == nil {
				err = io.ErrClosedPipe
			}
			return total, err
		}
		avail := s.connSendWin
		if s.streamSendWin < avail {
			avail = s.streamSendWin
		}
		maxFrame := int64(s.peerMaxFrameSize)
		if avail > maxFrame {
			avail = maxFrame
		}

		chunkLen := int64(len(p))
		if chunkLen > avail {
			chunkLen = avail
		}
		frameIdx := s.writeFrameCnt.Add(1) - 1
		if s.enableDataPadding && frameIdx < 8 && avail > 256 && avail-chunkLen < 129 {
			chunkLen = avail - 129
		}
		padLen := s.chooseDataPadLen(frameIdx, int(chunkLen), int(avail-chunkLen))
		flowCost := chunkLen
		if padLen > 0 {
			flowCost += int64(1 + padLen)
		}
		s.connSendWin -= flowCost
		s.streamSendWin -= flowCost
		s.fcMu.Unlock()

		chunk := p[:chunkLen]
		s.wMu.Lock()
		werr := s.prefacePingLocked()
		if werr == nil {
			if padLen > 0 {
				// RFC 7540 §6.1: HTTP/2 DATA padding octets MUST be 0x00 (encrypted by outer TLS 1.3!).
				pad := make([]byte, padLen)
				werr = s.fr.WriteDataPadded(chromeStreamID, false, chunk, pad)
			} else {
				werr = s.fr.WriteData(chromeStreamID, false, chunk)
			}
		}
		if werr == nil {
			if cInc, sInc := s.takePendingDelayedWindowUpdates(); cInc > 0 || sInc > 0 {
				if cInc > 0 {
					werr = s.fr.WriteWindowUpdate(0, cInc)
				}
				if werr == nil && sInc > 0 {
					werr = s.fr.WriteWindowUpdate(chromeStreamID, sInc)
				}
			}
		}
		if werr == nil {
			werr = s.bw.Flush()
		}
		s.wMu.Unlock()
		if werr != nil {
			s.clearPrefacePing()
			s.markWriteClosed(werr)
			return total, werr
		}
		total += int(chunkLen)
		p = p[chunkLen:]
	}
	return total, nil
}

func (s *chromeH2Stream) Read(p []byte) (int, error) {
	if cInc, sInc := s.takePendingDelayedWindowUpdates(); cInc > 0 || sInc > 0 {
		s.writeWindowUpdates(cInc, sInc)
	}
	n, err := s.rxPipe.Read(p)
	if n > 0 {
		s.creditRxWindow(int64(n))
	}
	return n, err
}

func (s *chromeH2Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closePrefacePing()
		s.markWriteClosed(io.ErrClosedPipe)
		_ = s.rxPipe.Close()
		// MEM-P0-3 / CODE-P0-4: ALWAYS close underlying s.conn BEFORE any writer lock so
		// Close() NEVER deadlocks when Write()/Flush() is blocked on a blackholed socket!
		_ = s.conn.Close()
	})
	return nil
}

// NetConn exposes the underlying outer Reality TLS connection for EKM extraction.
func (s *chromeH2Stream) NetConn() net.Conn { return s.conn }

// ExportKeyingMaterial exports RFC 5705 keying material from the outer TLS 1.3 connection.
func (s *chromeH2Stream) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	return reality.ExportKeyingMaterial(s.conn, label, context, length)
}

// HelixChannelBinding satisfies helix_crypto's automatic ChannelBindingProvider interface.
func (s *chromeH2Stream) HelixChannelBinding() ([]byte, error) {
	return reality.ExportKeyingMaterial(s.conn, reality.DefaultEKMLabel, nil, 32)
}
