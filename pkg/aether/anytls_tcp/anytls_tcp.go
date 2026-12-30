package anytls_tcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

// AnyTLS v2 TCP Carrier: High-Speed Full-Duplex HTTP/2 Stealth Transport with
// Declarative Server-Pushed PaddingScheme, Deadlock-Free Close (AUD-17),
// EKM Channel-Bound Auth (AUD-01), and Warmed Idle Session Pool with Heartbeat.

const (
	frameData              byte = 0x01
	framePad               byte = 0x02 // legacy pad frame
	cmdWaste               byte = 0x03 // AnyTLS v2 waste padding frame
	cmdUpdatePaddingScheme byte = 0x04 // AnyTLS v2 server-pushed PaddingScheme update
	cmdHeartRequest        byte = 0x05 // AnyTLS v2 idle pool heartbeat ping
	cmdHeartResponse       byte = 0x06 // AnyTLS v2 idle pool heartbeat pong

	HeaderStreamAuth    = "X-Stream-Auth"
	HeaderStreamAuthV2  = "X-Stream-Auth-V2"
	HeaderStreamNonce   = "X-Stream-Nonce"
	HeaderAnyTLSVersion = "X-AnyTLS-Version"
	HeaderPaddingMD5    = "X-AnyTLS-Padding-MD5"

	maxAnyTLSReadBufBytes = 2 * 1024 * 1024 // CODE-P2-06: strict 2 MiB cap on early readBuf

	anytlsSmallBufCap    = 4096
	anytlsLargeBufCap    = 5 + 32768 + 16384 // 49157B max single AnyTLS frame
	heartRateBurst           = 4
	heartRateRefillNs        = int64(50 * time.Millisecond) // TR-16: max 20 heartbeats/sec per stream
	schemeUpdateMinGapNs     = int64(time.Second)           // TR-16: rate-limit ParsePaddingScheme CPU on client
	defaultServerWriteDL     = 15 * time.Second             // R2-NC-13: bounded H2 write deadline prevents zero-window deadlock
	maxPooledH2Conns         = 16                           // R2-NC-14: allow multiple H2 conns to scale past 250 streams without killing active conns
)

var (
	anytlsSmallFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, anytlsSmallBufCap)
			return &b
		},
	}
	anytlsLargeFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, anytlsLargeBufCap)
			return &b
		},
	}
)

func getAnyTLSFrameBuf(size int) (buf []byte, pool *sync.Pool, ptr *[]byte) {
	if size <= anytlsSmallBufCap {
		p := anytlsSmallFramePool.Get().(*[]byte)
		return (*p)[:size], &anytlsSmallFramePool, p
	}
	if size <= anytlsLargeBufCap {
		p := anytlsLargeFramePool.Get().(*[]byte)
		return (*p)[:size], &anytlsLargeFramePool, p
	}
	return make([]byte, size), nil, nil
}

// AuthToken computes the legacy PSK-derived stream token (kept for backward compatibility).
func AuthToken(psk string) string {
	h := sha256.Sum256([]byte("aether-anytls-tcp-v1-" + psk))
	return hex.EncodeToString(h[:16])
}

// ComputeChannelAuthToken derives an RFC 5705 EKM channel-bound + nonce-bound auth token (AUD-01).
// Prevents static token replay or theft across TLS sessions.
func ComputeChannelAuthToken(psk string, ekm []byte, nonceHex string) string {
	key := blake3.Sum256([]byte("aether-anytls-ekm-v2:" + psk))
	h := blake3.New(32, key[:])
	_, _ = h.Write(ekm)
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(nonceHex))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// paddedStream wraps a full-duplex byte stream with lightweight [1B cmd][2B dlen][2B plen][data][pad] framing.
// Supports AnyTLS v2 PaddingScheme (including ",c,", cmdWaste, cmdUpdatePaddingScheme, and heartbeats)
// and guarantees deadlock-free Close() even while Write() is blocked on an unbuffered pipe (AUD-17).
type paddedStream struct {
	r              io.ReadCloser
	w              io.Writer
	flush          func()
	closeW         func() error
	ctrlMu         sync.Mutex
	rc             *http.ResponseController
	ctrlClosed     bool
	writeDeadline  atomic.Int64
	sessionID      string
	remoteAddr     net.Addr
	wMu            sync.Mutex
	rMu            sync.Mutex
	readBuf        []byte
	writeCnt       atomic.Int32
	rng            *randv2.Rand
	padRng         *randv2.ChaCha8
	closed         atomic.Bool
	isServer       bool
	scheme         atomic.Pointer[PaddingScheme]
	onSchemeUpdate func(*PaddingScheme)
	pongCh         chan struct{}

	// TR-16: Rate limit state for cmdHeartRequest and client cmdUpdatePaddingScheme (accessed under rMu).
	heartTokens     int
	heartLastNs     int64
	schemeUpdCount  int
	schemeUpdLastNs int64
}

// SessionID returns this stream's unique identifier for per-tenant proxy accounting (R2-NC-35).
func (p *paddedStream) SessionID() string {
	return p.sessionID
}

// RemoteAddr returns the remote peer address if available (R2-NC-35).
func (p *paddedStream) RemoteAddr() net.Addr {
	return p.remoteAddr
}

func (p *paddedStream) SetReadDeadline(t time.Time) error {
	if p.isServer {
		p.ctrlMu.Lock()
		defer p.ctrlMu.Unlock()
		if p.ctrlClosed || p.rc == nil {
			return io.ErrClosedPipe
		}
		err := p.rc.SetReadDeadline(t)
		if err == http.ErrNotSupported {
			return nil
		}
		return err
	}
	if dl, ok := p.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (p *paddedStream) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		p.writeDeadline.Store(0)
	} else {
		p.writeDeadline.Store(t.UnixNano())
	}
	if p.isServer {
		p.ctrlMu.Lock()
		defer p.ctrlMu.Unlock()
		if p.ctrlClosed || p.rc == nil {
			return io.ErrClosedPipe
		}
		err := p.rc.SetWriteDeadline(t)
		if err == http.ErrNotSupported {
			return nil
		}
		return err
	}
	if dl, ok := p.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return dl.SetWriteDeadline(t)
	}
	return nil
}

func (p *paddedStream) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}

func (p *paddedStream) armServerWriteDeadline() error {
	if !p.isServer {
		return nil
	}
	p.ctrlMu.Lock()
	defer p.ctrlMu.Unlock()
	if p.ctrlClosed {
		return io.ErrClosedPipe
	}
	if p.rc != nil {
		dl := time.Now().Add(defaultServerWriteDL)
		if wdl := p.writeDeadline.Load(); wdl > 0 {
			userDL := time.Unix(0, wdl)
			if userDL.Before(dl) {
				dl = userDL
			}
		}
		_ = p.rc.SetWriteDeadline(dl)
	}
	return nil
}

func newPaddedStream(r io.ReadCloser, w io.Writer, flush func(), closeW func() error, scheme *PaddingScheme, onSchemeUpdate func(*PaddingScheme)) *paddedStream {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	chacha := randv2.NewChaCha8(seed)
	if scheme == nil {
		scheme = DefaultPaddingScheme()
	}
	ps := &paddedStream{
		r:              r,
		w:              w,
		flush:          flush,
		closeW:         closeW,
		rng:            randv2.New(chacha),
		padRng:         chacha,
		onSchemeUpdate: onSchemeUpdate,
		pongCh:         make(chan struct{}, 4),
	}
	ps.scheme.Store(scheme)
	return ps
}

func (p *paddedStream) writeRawFrame(cmd byte, payload []byte, padLen int) error {
	p.wMu.Lock()
	defer p.wMu.Unlock()
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	return p.writeRawFrameLocked(cmd, payload, padLen, true)
}

func (p *paddedStream) encodeFrameInto(dst []byte, cmd byte, payload []byte, padLen int) {
	dst[0] = cmd
	binary.BigEndian.PutUint16(dst[1:3], uint16(len(payload)))
	binary.BigEndian.PutUint16(dst[3:5], uint16(padLen))
	if len(payload) > 0 {
		copy(dst[5:5+len(payload)], payload)
	}
	if padLen > 0 {
		// M-11 (Perf-F5): Fast cryptographically strong ChaCha8 PRNG (0 syscalls, 0 allocs)
		// for in-TLS padding bytes instead of per-frame crypto/rand.Read!
		_, _ = p.padRng.Read(dst[5+len(payload) : 5+len(payload)+padLen])
	}
}

func (p *paddedStream) writeRawFrameLocked(cmd byte, payload []byte, padLen int, doFlush bool) error {
	if len(payload) > 32768 || padLen > 16384 {
		return fmt.Errorf("anytls frame bounds exceeded: data=%d pad=%d", len(payload), padLen)
	}
	total := 5 + len(payload) + padLen
	frame, pool, bufPtr := getAnyTLSFrameBuf(total)
	if pool != nil {
		defer pool.Put(bufPtr)
	}
	p.encodeFrameInto(frame, cmd, payload, padLen)
	if err := p.armServerWriteDeadline(); err != nil {
		return err
	}
	if _, err := p.w.Write(frame); err != nil {
		return err
	}
	if doFlush && p.flush != nil {
		p.flush()
	}
	return nil
}

func (p *paddedStream) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	p.wMu.Lock()
	defer p.wMu.Unlock()
	if p.closed.Load() {
		return 0, io.ErrClosedPipe
	}

	pktIdx := int(p.writeCnt.Add(1) - 1)
	scheme := p.scheme.Load()
	frames := scheme.planWriteIntN(pktIdx, data, p.rng.IntN)
	if len(frames) == 0 {
		return 0, nil
	}

	// Fast path: single frame (all steady-state writes <= 16 KiB) -> 1 pooled buffer, 1 write, 1 flush!
	if len(frames) == 1 {
		fr := frames[0]
		if err := p.writeRawFrameLocked(fr.cmd, fr.payload, fr.padLen, true); err != nil {
			return 0, err
		}
		if fr.cmd == frameData {
			return len(fr.payload), nil
		}
		return 0, nil
	}

	// Multi-frame path: coalesce into a single pooled buffer write + single flush when total fits!
	totalBytes := 0
	totalData := 0
	validBounds := true
	for _, fr := range frames {
		if len(fr.payload) > 32768 || fr.padLen > 16384 {
			validBounds = false
			break
		}
		totalBytes += 5 + len(fr.payload) + fr.padLen
		if fr.cmd == frameData {
			totalData += len(fr.payload)
		}
	}
	if validBounds && totalBytes <= anytlsLargeBufCap {
		buf, pool, bufPtr := getAnyTLSFrameBuf(totalBytes)
		if pool != nil {
			defer pool.Put(bufPtr)
		}
		off := 0
		for _, fr := range frames {
			n := 5 + len(fr.payload) + fr.padLen
			p.encodeFrameInto(buf[off:off+n], fr.cmd, fr.payload, fr.padLen)
			off += n
		}
		if err := p.armServerWriteDeadline(); err != nil {
			return 0, err
		}
		if _, err := p.w.Write(buf); err != nil {
			return 0, err
		}
		if p.flush != nil {
			p.flush()
		}
		return totalData, nil
	}

	// Large multi-frame write (>49 KiB): write frames using pooled buffers with a SINGLE flush at end!
	written := 0
	for _, fr := range frames {
		if p.closed.Load() {
			return written, io.ErrClosedPipe
		}
		if err := p.writeRawFrameLocked(fr.cmd, fr.payload, fr.padLen, false); err != nil {
			return written, err
		}
		if fr.cmd == frameData {
			written += len(fr.payload)
		}
	}
	if p.flush != nil {
		p.flush()
	}
	return written, nil
}

func (p *paddedStream) Read(dst []byte) (int, error) {
	p.rMu.Lock()
	defer p.rMu.Unlock()
	return p.readLocked(dst, false)
}

// readLocked reads application data while transparently handling AnyTLS v2 control frames
// (cmdWaste, cmdUpdatePaddingScheme, cmdHeartRequest, cmdHeartResponse).
// If stopOnPong is true, returns (0, nil) as soon as cmdHeartResponse is received (for idle pool heartbeat).
func (p *paddedStream) readLocked(dst []byte, stopOnPong bool) (int, error) {
	if !stopOnPong && len(p.readBuf) > 0 {
		n := copy(dst, p.readBuf)
		rem := len(p.readBuf) - n
		if rem == 0 {
			p.readBuf = nil // AUD-29: release backing array immediately when drained
		} else {
			copy(p.readBuf, p.readBuf[n:])
			p.readBuf = p.readBuf[:rem]
		}
		return n, nil
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
			return 0, err
		}
		cmd := hdr[0]
		dlen := int(binary.BigEndian.Uint16(hdr[1:3]))
		plen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if dlen > 32768 || plen > 16384 {
			return 0, fmt.Errorf("anytls bad frame cmd=%d %d/%d", cmd, dlen, plen)
		}
		// Zero-alloc fast path for data frames fitting directly in caller's dst buffer.
		if cmd == frameData && !stopOnPong && dlen > 0 && dlen <= len(dst) {
			if _, err := io.ReadFull(p.r, dst[:dlen]); err != nil {
				return 0, err
			}
			if plen > 0 {
				if _, err := io.CopyN(io.Discard, p.r, int64(plen)); err != nil {
					return 0, err
				}
			}
			return dlen, nil
		}
		var payload []byte
		if dlen > 0 {
			payload = make([]byte, dlen)
			if _, err := io.ReadFull(p.r, payload); err != nil {
				return 0, err
			}
		}
		if plen > 0 {
			if _, err := io.CopyN(io.Discard, p.r, int64(plen)); err != nil {
				return 0, err
			}
		}

		switch cmd {
		case framePad, cmdWaste:
			continue

		case cmdUpdatePaddingScheme:
			// TR-16: Server NEVER accepts client-pushed padding schemes (prevents outbound waste amplification).
			// Client rate-limits ParsePaddingScheme updates to cap CPU cost.
			if p.isServer {
				continue
			}
			nowNs := time.Now().UnixNano()
			if p.schemeUpdCount >= 2 && nowNs-p.schemeUpdLastNs < schemeUpdateMinGapNs {
				continue
			}
			p.schemeUpdCount++
			p.schemeUpdLastNs = nowNs
			if parsed, err := ParsePaddingScheme(string(payload)); err == nil {
				p.scheme.Store(parsed)
				if p.onSchemeUpdate != nil {
					p.onSchemeUpdate(parsed)
				}
			}
			continue

		case cmdHeartRequest:
			// TR-16: Token-bucket rate limit cmdHeartRequest responses to prevent outbound flood amplification.
			nowNs := time.Now().UnixNano()
			if p.heartLastNs == 0 {
				p.heartTokens = heartRateBurst
				p.heartLastNs = nowNs
			} else if elapsed := nowNs - p.heartLastNs; elapsed >= heartRateRefillNs {
				p.heartTokens += int(elapsed / heartRateRefillNs)
				if p.heartTokens > heartRateBurst {
					p.heartTokens = heartRateBurst
				}
				p.heartLastNs = nowNs
			}
			if p.heartTokens <= 0 {
				continue
			}
			p.heartTokens--
			// Reply with bounded randomized-pad cmdHeartResponse (16..47B).
			var pb [1]byte
			_, _ = rand.Read(pb[:])
			padLen := 16 + int(pb[0]%32)
			if err := p.writeRawFrame(cmdHeartResponse, nil, padLen); err != nil {
				return 0, err
			}
			continue

		case cmdHeartResponse:
			select {
			case p.pongCh <- struct{}{}:
			default:
			}
			if stopOnPong {
				return 0, nil
			}
			continue

		case frameData:
			if dlen == 0 {
				continue
			}
			if stopOnPong {
				// Unexpected early application data while waiting for heartbeat pong -> buffer bounded safely!
				if len(p.readBuf)+len(payload) > maxAnyTLSReadBufBytes {
					return 0, errors.New("anytls read buffer limit exceeded")
				}
				p.readBuf = append(p.readBuf, payload...)
				continue
			}
			n := copy(dst, payload)
			if n < len(payload) {
				p.readBuf = append([]byte(nil), payload[n:]...)
			}
			return n, nil

		default:
			// Unknown control frame -> ignore safely for forward compatibility
			continue
		}
	}
}

// sendHeartbeat performs a synchronous ping/pong round-trip on an idle stream (must only be called
// while the caller has exclusive ownership of the stream, e.g., popped from the idle pool).
func (p *paddedStream) sendHeartbeat(timeout time.Duration, stopCh <-chan struct{}) error {
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	var pb [1]byte
	_, _ = rand.Read(pb[:])
	padLen := 24 + int(pb[0]%96) // DPI-P0-8: smooth heartbeat size instead of constant 31B spike
	if err := p.writeRawFrame(cmdHeartRequest, nil, padLen); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		p.rMu.Lock()
		defer p.rMu.Unlock()
		_, err := p.readLocked(nil, true)
		done <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-stopCh:
		_ = p.Close()
		<-done
		return io.ErrClosedPipe
	case <-timer.C:
		_ = p.Close()
		<-done
		return errors.New("anytls heartbeat timeout")
	}
}

// Close closes the stream WITHOUT acquiring p.wMu (AUD-17 deadlock fix!).
// Closing closeW/r immediately unblocks any goroutine blocked inside Write() or Read().
func (p *paddedStream) Close() error {
	if p.closed.Swap(true) {
		return nil
	}
	var e1 error
	if p.closeW != nil {
		e1 = p.closeW()
	}
	var e2 error
	if p.r != nil {
		e2 = p.r.Close()
	}
	if e1 != nil {
		return e1
	}
	return e2
}

// =============================================================================
// SERVER HANDLER (AnyTLS v2 Server-Pushed PaddingScheme + Constant-Time Auth)
// =============================================================================

// ServerOptions configures AnyTLS v2 server behavior.
type ServerOptions struct {
	PaddingScheme                 string           // Optional custom declarative PaddingScheme (defaults to DefaultPaddingSchemeRaw)
	AllowEKMAuth                  bool             // Kept for API compatibility (EKM V2 auth is now enforced by default)
	RequireEKMAuth                bool             // Explicit alias for enforcing EKM V2 auth (default true)
	AllowInsecureLegacyStaticAuth bool             // Explicitly opt out of mandatory EKM V2 auth (legacy/tests only)
	ReplayCache                   *fep.ReplayCache // Optional ReplayCache for EKM nonce anti-replay
}

type Server struct {
	psk        string
	authTok    string
	enforceEKM bool
	onStream   func(io.ReadWriteCloser)
	diagRec    *diag.Recorder
	scheme     atomic.Pointer[PaddingScheme]
	rc         *fep.ReplayCache
}

func NewServer(psk string, onStream func(io.ReadWriteCloser)) *Server {
	return NewServerWithOptions(psk, ServerOptions{AllowEKMAuth: true}, onStream)
}

func NewServerWithOptions(psk string, opts ServerOptions, onStream func(io.ReadWriteCloser)) *Server {
	rc := opts.ReplayCache
	if rc == nil {
		rc = fep.NewReplayCache()
	}
	// TR-02: Never derive a valid authTok when psk == ""; fail closed on empty PSK!
	authTok := ""
	if psk != "" {
		authTok = AuthToken(psk)
	}
	// TR-16: Enforce RFC 5705 EKM V2 auth by default unless explicitly opted out.
	enforceEKM := !opts.AllowInsecureLegacyStaticAuth || opts.RequireEKMAuth
	s := &Server{
		psk:        psk,
		authTok:    authTok,
		enforceEKM: enforceEKM,
		onStream:   onStream,
		rc:         rc,
	}
	scheme := DefaultPaddingScheme()
	if opts.PaddingScheme != "" {
		if parsed, err := ParsePaddingScheme(opts.PaddingScheme); err == nil {
			scheme = parsed
		}
	}
	s.scheme.Store(scheme)
	return s
}

func (s *Server) SetDiag(r *diag.Recorder) { s.diagRec = r }

// SetPaddingScheme atomically updates the server's active AnyTLS v2 PaddingScheme.
// Clients whose X-AnyTLS-Padding-MD5 differs automatically receive cmdUpdatePaddingScheme
// on their next connection/heartbeat without requiring a client or APK rebuild!
func (s *Server) SetPaddingScheme(raw string) error {
	parsed, err := ParsePaddingScheme(raw)
	if err != nil {
		return err
	}
	s.scheme.Store(parsed)
	return nil
}

// PaddingScheme returns the currently active server PaddingScheme.
func (s *Server) PaddingScheme() *PaddingScheme {
	return s.scheme.Load()
}

func (s *Server) verifyAuth(r *http.Request) bool {
	// TR-02: Fail closed immediately when PSK is empty (disabled legacy PSK can never authenticate!).
	if s.psk == "" || r.Method != http.MethodPost {
		return false
	}
	// 1. RFC 5705 EKM channel-bound + single-use nonce token (AUD-01 / CODE-P1-04 / R2-NC-26 / CR-08).
	if tokV2 := r.Header.Get(HeaderStreamAuthV2); tokV2 != "" {
		nonceHex := r.Header.Get(HeaderStreamNonce)
		// R2-NC-26: Bound token & nonce hex lengths strictly before hex.DecodeString!
		if r.TLS == nil || len(tokV2) != 32 || len(nonceHex) != 32 {
			return false
		}
		nb, err := hex.DecodeString(nonceHex)
		if err != nil || len(nb) != 16 {
			return false
		}
		ekm, err := r.TLS.ExportKeyingMaterial(reality.DefaultEKMLabel, nil, 32)
		if err != nil {
			return false
		}
		want := ComputeChannelAuthToken(s.psk, ekm, nonceHex)
		if subtle.ConstantTimeCompare([]byte(tokV2), []byte(want)) != 1 {
			return false
		}
		if s.rc != nil {
			var rkey [16]byte
			copy(rkey[:], nb)
			scopeKey := "anytls:global"
			if h, _, herr := net.SplitHostPort(r.RemoteAddr); herr == nil && h != "" {
				scopeKey = "ip:" + h
			} else if r.RemoteAddr != "" {
				scopeKey = "ip:" + r.RemoteAddr
			}
			if !s.rc.CheckAndAddScoped(scopeKey, rkey, time.Now().Unix()) {
				return false
			}
		}
		return true
	}
	// 2. CODE-P1-04 fix: When AllowEKMAuth / RequireEKMAuth is enabled, REJECT static
	// X-Stream-Auth tokens to close the static-token downgrade vector!
	if s.enforceEKM {
		return false
	}
	// 3. Constant-time legacy X-Stream-Auth fallback ONLY when explicitly allowed.
	got := r.Header.Get(HeaderStreamAuth)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.authTok)) == 1
}

func (s *Server) HandleHTTP(w http.ResponseWriter, r *http.Request, fallback http.Handler) {
	s.HandleHTTPWithHandler(w, r, fallback, s.onStream)
}

// HandleHTTPWithHandler is like HandleHTTP but invokes onStream for this request instead of
// s.onStream, allowing callers (such as ZTB) to propagate request-scoped authenticated user
// identity from r.Context() directly into stream handling (R2-NC-03).
func (s *Server) HandleHTTPWithHandler(w http.ResponseWriter, r *http.Request, fallback http.Handler, onStream func(io.ReadWriteCloser)) {
	if !s.verifyAuth(r) {
		if fallback != nil {
			fallback.ServeHTTP(w, r)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	activeScheme := s.scheme.Load()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	// DPI-P0-8: slight realistic ETag variance avoids constant-length s2c HEADERS spikes.
	var eb [10]byte
	_, _ = rand.Read(eb[:])
	etagLen := 5 + int(eb[0]%6)
	w.Header().Set("ETag", `"`+hex.EncodeToString(eb[:etagLen])+`"`)
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	if s.diagRec != nil {
		s.diagRec.Record(diag.Event{Carrier: "anytls", Kind: "session_ok", Peer: r.RemoteAddr})
	}

	var sidRaw [8]byte
	_, _ = rand.Read(sidRaw[:])
	ps := newPaddedStream(r.Body, w, fl.Flush, nil, activeScheme, nil)
	ps.isServer = true
	ps.rc = http.NewResponseController(w)
	ps.sessionID = "anytls-" + hex.EncodeToString(sidRaw[:])
	if r.RemoteAddr != "" {
		if ta, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err == nil {
			ps.remoteAddr = ta
		}
	}
	// R2-NC-13: Wire closeW via ResponseController.SetWriteDeadline(time.Unix(1,0)) so Close()
	// immediately aborts any zero-window blocked H2 Write/Flush BEFORE HandleHTTP's defer wMu fence!
	ps.closeW = func() error {
		ps.ctrlMu.Lock()
		ps.ctrlClosed = true
		if ps.rc != nil {
			_ = ps.rc.SetWriteDeadline(time.Unix(1, 0))
			_ = ps.rc.SetReadDeadline(time.Unix(1, 0))
		}
		ps.ctrlMu.Unlock()
		return nil
	}
	defer func() {
		_ = ps.Close()
		// Fence in-flight background writers (e.g. conflux txLegLoop) before returning
		// http.ResponseWriter back to net/http2 handlerDone() (eliminates FlushError race).
		ps.wMu.Lock()
		ps.wMu.Unlock()
		ps.ctrlMu.Lock()
		ps.rc = nil
		ps.ctrlMu.Unlock()
	}()

	// AnyTLS v2: If client advertises v2 and its padding-md5 differs from server's active scheme,
	// immediately push cmdUpdatePaddingScheme so client adapts on the fly without APK rebuild!
	clientVer := r.Header.Get(HeaderAnyTLSVersion)
	clientMD5 := r.Header.Get(HeaderPaddingMD5)
	if clientVer == "2" && activeScheme != nil && clientMD5 != activeScheme.MD5Hex() {
		if err := ps.writeRawFrame(cmdUpdatePaddingScheme, []byte(activeScheme.Raw()), 0); err != nil {
			return
		}
	}

	if onStream != nil {
		onStream(ps)
	}
}

// =============================================================================
// CLIENT POOL (AnyTLS v2 Server-Pushed PaddingScheme + Warmed Idle Session Pool)
// =============================================================================

// PoolOptions configures AnyTLS v2 ClientPool.
type PoolOptions struct {
	RealityOpts        reality.DialOptions                                                             // Outer Reality TLS verification & desync options
	InitialScheme      string                                                                          // Optional initial PaddingScheme (defaults to DefaultPaddingSchemeRaw)
	EnableIdlePool     bool                                                                            // Enable background pre-warmed idle session pool with heartbeat
	IdlePoolSize       int                                                                             // Target warmed idle streams when EnableIdlePool is true (default 2)
	IdleSessionTimeout time.Duration                                                                   // Max idle age before eviction (default 60s)
	HeartbeatInterval             time.Duration                                                                   // Heartbeat ping/pong cadence on idle streams (default 20s)
	AllowInsecureLegacyStaticAuth bool                                                                            // Explicitly allow legacy static X-Stream-Auth fallback if EKM fails (default false)
	CustomDialTLS                 func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) // Optional custom TLS dialer (tests)
}

type idleStreamEntry struct {
	ps        *paddedStream
	createdAt time.Time
	lastBeat  time.Time
}

type trackedPoolConn struct {
	net.Conn
	pool *ClientPool
	once sync.Once
}

func (c *trackedPoolConn) NetConn() net.Conn { return c.Conn }

func (c *trackedPoolConn) ExportKeyingMaterial(label string, ctx []byte, length int) ([]byte, error) {
	return reality.ExportKeyingMaterial(c.Conn, label, ctx, length)
}

func (c *trackedPoolConn) Close() error {
	c.once.Do(func() {
		c.pool.untrackConn(c)
	})
	return c.Conn.Close()
}

type h2CCContextKey struct{}

type pinnedCCSlot struct {
	cc   *http2.ClientConn
	used atomic.Bool
}

type pinnedCCPool struct {
	pool *ClientPool
}

type pooledH2Conn struct {
	cc      *http2.ClientConn
	tlsConn net.Conn
	ekm     []byte
}

func (cp *pinnedCCPool) GetClientConn(req *http.Request, _ string) (*http2.ClientConn, error) {
	if slot, ok := req.Context().Value(h2CCContextKey{}).(*pinnedCCSlot); ok && slot != nil {
		if slot.used.CompareAndSwap(false, true) && slot.cc != nil {
			return slot.cc, nil
		}
		return nil, net.ErrClosed
	}
	cp.pool.ccMu.Lock()
	for _, entry := range cp.pool.h2Conns {
		if entry != nil && entry.cc != nil && entry.cc.CanTakeNewRequest() {
			cc := entry.cc
			cp.pool.ccMu.Unlock()
			return cc, nil
		}
	}
	cp.pool.ccMu.Unlock()
	return nil, net.ErrClosed
}

func (cp *pinnedCCPool) MarkDead(cc *http2.ClientConn) {
	// R2-NC-14: Detach cc from new stream routing WITHOUT hard-closing tlsConn while active streams drain!
	cp.pool.detachH2Conn(cc)
}

type ClientPool struct {
	addr         string
	sni          string
	psk          string
	authTok      string
	opts         PoolOptions
	dialFn       func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error)
	tr           *http2.Transport
	activeScheme atomic.Pointer[PaddingScheme]

	// MEM-P0-4, CODE-P1-04 & R2-NC-14: Actively track every underlying TLS conn, serialize dials via dialMu,
	// and pool multiple (*http2.ClientConn, EKM) entries so hitting defaultMaxStreams (250) or GOAWAY
	// opens an additional H2 conn while existing active streams drain gracefully!
	connMu      sync.Mutex
	poolClosed  bool
	activeConns map[net.Conn]struct{}
	dialMu      sync.Mutex
	ccMu        sync.Mutex
	h2Conns     []*pooledH2Conn

	poolCtx    context.Context
	poolCancel context.CancelFunc
	idleCh     chan *idleStreamEntry
	stopCh     chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func NewClientPool(addr, sni, psk string) *ClientPool {
	return NewClientPoolWithOptions(addr, sni, psk, PoolOptions{})
}

func NewClientPoolWithOptions(addr, sni, psk string, opts PoolOptions) *ClientPool {
	if opts.EnableIdlePool {
		if opts.IdlePoolSize <= 0 {
			opts.IdlePoolSize = 2
		}
		if opts.IdleSessionTimeout <= 0 {
			opts.IdleSessionTimeout = 60 * time.Second
		}
		if opts.HeartbeatInterval <= 0 {
			opts.HeartbeatInterval = 20 * time.Second
		}
	}

	rawDialFn := opts.CustomDialTLS
	if rawDialFn == nil {
		rawDialFn = func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return reality.DialRealityWithOptions(ctx, addr, sni, psk, false, opts.RealityOpts)
		}
	}
	pctx, pcancel := context.WithCancel(context.Background())
	// DPI-P0-8 fix: Disable 15s ReadIdleTimeout periodic H2 PING clockwork!
	tr := &http2.Transport{
		MaxReadFrameSize:   65536,
		DisableCompression: true,
	}
	p := &ClientPool{
		addr:        addr,
		sni:         sni,
		psk:         psk,
		authTok:     AuthToken(psk),
		opts:        opts,
		dialFn:      rawDialFn,
		tr:          tr,
		activeConns: make(map[net.Conn]struct{}),
		poolCtx:     pctx,
		poolCancel:  pcancel,
		stopCh:      make(chan struct{}),
	}
	tr.DialTLSContext = p.dialTrackedTLS
	tr.ConnPool = &pinnedCCPool{pool: p}
	scheme := DefaultPaddingScheme()
	if opts.InitialScheme != "" {
		if parsed, err := ParsePaddingScheme(opts.InitialScheme); err == nil {
			scheme = parsed
		}
	}
	p.activeScheme.Store(scheme)

	if opts.EnableIdlePool {
		p.idleCh = make(chan *idleStreamEntry, opts.IdlePoolSize)
		p.wg.Add(1)
		go p.idleManagerLoop()
	}
	return p
}

func (p *ClientPool) trackConn(c net.Conn) (*trackedPoolConn, bool) {
	tc := &trackedPoolConn{Conn: c, pool: p}
	p.connMu.Lock()
	if p.poolClosed {
		p.connMu.Unlock()
		_ = c.Close()
		return nil, false
	}
	p.activeConns[tc] = struct{}{}
	p.connMu.Unlock()
	return tc, true
}

func (p *ClientPool) untrackConn(c net.Conn) {
	p.connMu.Lock()
	delete(p.activeConns, c)
	p.connMu.Unlock()
}

func (p *ClientPool) dialTrackedTLS(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
	select {
	case <-p.stopCh:
		return nil, net.ErrClosed
	default:
	}
	c, err := p.dialFn(ctx, network, addr, cfg)
	if err != nil {
		return nil, err
	}
	tc, ok := p.trackConn(c)
	if !ok {
		return nil, net.ErrClosed
	}
	return tc, nil
}

func (p *ClientPool) pickReadyH2ConnLocked() (*http2.ClientConn, []byte, bool) {
	w := 0
	var pickedCC *http2.ClientConn
	var pickedEKM []byte
	for _, entry := range p.h2Conns {
		if entry == nil || entry.cc == nil {
			continue
		}
		st := entry.cc.State()
		if st.Closed || st.Closing {
			// Drop closed/GOAWAY conns from routing table while letting in-flight streams drain cleanly!
			continue
		}
		p.h2Conns[w] = entry
		w++
		if pickedCC == nil && entry.cc.CanTakeNewRequest() {
			pickedCC = entry.cc
			pickedEKM = entry.ekm
		}
	}
	for i := w; i < len(p.h2Conns); i++ {
		p.h2Conns[i] = nil
	}
	p.h2Conns = p.h2Conns[:w]
	if pickedCC != nil {
		return pickedCC, pickedEKM, true
	}
	return nil, nil, false
}

func (p *ClientPool) getOrDialH2Conn(ctx context.Context) (*http2.ClientConn, []byte, error) {
	p.ccMu.Lock()
	if cc, ekm, ok := p.pickReadyH2ConnLocked(); ok {
		p.ccMu.Unlock()
		return cc, ekm, nil
	}
	p.ccMu.Unlock()

	// Serialize concurrent dials so bursts open only the needed additional H2 conn(s)!
	p.dialMu.Lock()
	defer p.dialMu.Unlock()

	p.ccMu.Lock()
	if cc, ekm, ok := p.pickReadyH2ConnLocked(); ok {
		p.ccMu.Unlock()
		return cc, ekm, nil
	}
	p.ccMu.Unlock()

	select {
	case <-p.stopCh:
		return nil, nil, net.ErrClosed
	default:
	}

	dialCtx := p.poolCtx
	var cancelDial context.CancelFunc
	if ctx != nil && ctx != p.poolCtx {
		dialCtx, cancelDial = context.WithCancel(ctx)
		stopWatch := context.AfterFunc(p.poolCtx, cancelDial)
		defer func() {
			stopWatch()
			cancelDial()
		}()
	}

	tlsConn, err := p.dialTrackedTLS(dialCtx, "tcp", p.addr, &tls.Config{
		ServerName:                  p.sni,
		NextProtos:                  []string{"h2"},
		DynamicRecordSizingDisabled: true,
	})
	if err != nil {
		return nil, nil, err
	}
	// TR-16: Fail closed on ExportKeyingMaterial error instead of silently downgrading to static X-Stream-Auth!
	ekm, ekmErr := reality.ExportKeyingMaterial(tlsConn, reality.DefaultEKMLabel, nil, 32)
	if (ekmErr != nil || len(ekm) != 32) && !p.opts.AllowInsecureLegacyStaticAuth {
		_ = tlsConn.Close()
		if ekmErr == nil {
			ekmErr = errors.New("empty EKM")
		}
		return nil, nil, fmt.Errorf("anytls_tcp: EKM export failed: %w", ekmErr)
	}
	cc, err := p.tr.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}

	p.ccMu.Lock()
	select {
	case <-p.stopCh:
		p.ccMu.Unlock()
		_ = cc.Close()
		_ = tlsConn.Close()
		return nil, nil, net.ErrClosed
	default:
	}
	// R2-NC-14: Append the new H2 conn to the pool instead of hard-closing an existing live conn!
	// If the table exceeds maxPooledH2Conns, only evict an entry from the slice (never force-closing live streams).
	if len(p.h2Conns) >= maxPooledH2Conns {
		copy(p.h2Conns, p.h2Conns[1:])
		p.h2Conns[len(p.h2Conns)-1] = &pooledH2Conn{cc: cc, tlsConn: tlsConn, ekm: ekm}
	} else {
		p.h2Conns = append(p.h2Conns, &pooledH2Conn{cc: cc, tlsConn: tlsConn, ekm: ekm})
	}
	p.ccMu.Unlock()
	return cc, ekm, nil
}

// detachH2Conn removes cc from new-request routing WITHOUT hard-closing its underlying TLS connection
// while active streams are still draining (R2-NC-14).
func (p *ClientPool) detachH2Conn(failed *http2.ClientConn) {
	if failed == nil {
		return
	}
	var closeIfIdle *pooledH2Conn
	p.ccMu.Lock()
	for i, entry := range p.h2Conns {
		if entry != nil && entry.cc == failed {
			p.h2Conns = append(p.h2Conns[:i], p.h2Conns[i+1:]...)
			st := failed.State()
			if st.StreamsActive == 0 {
				closeIfIdle = entry
			}
			break
		}
	}
	p.ccMu.Unlock()
	if closeIfIdle != nil {
		_ = closeIfIdle.cc.Close()
		if closeIfIdle.tlsConn != nil {
			_ = closeIfIdle.tlsConn.Close()
		}
	}
}

// ActivePaddingScheme returns the pool's current AnyTLS v2 PaddingScheme (updated dynamically via server push).
func (p *ClientPool) ActivePaddingScheme() *PaddingScheme {
	return p.activeScheme.Load()
}

// PaddingSchemeMD5 returns the MD5 hex digest of the pool's active PaddingScheme.
func (p *ClientPool) PaddingSchemeMD5() string {
	return p.activeScheme.Load().MD5Hex()
}

// IdleCount returns the current number of pre-warmed idle streams ready for instant checkout.
func (p *ClientPool) IdleCount() int {
	if p.idleCh == nil {
		return 0
	}
	return len(p.idleCh)
}

func (p *ClientPool) idleManagerLoop() {
	defer p.wg.Done()
	defer p.drainIdlePool()

	tickDur := p.opts.HeartbeatInterval
	if tickDur > 2*time.Second {
		tickDur = 2 * time.Second
	}
	if tickDur < 20*time.Millisecond {
		tickDur = 20 * time.Millisecond
	}
	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	warm := func() {
		for len(p.idleCh) < p.opts.IdlePoolSize {
			select {
			case <-p.stopCh:
				return
			default:
			}
			dialCtx, cancel := context.WithTimeout(p.poolCtx, 4*time.Second)
			ps, err := p.dialFreshStream(dialCtx)
			cancel()
			if err != nil {
				return
			}
			// Run warmup heartbeat with randomized pad so stream is live AND adopts any
			// server-pushed cmdUpdatePaddingScheme immediately.
			if err := ps.sendHeartbeat(3*time.Second, p.stopCh); err != nil {
				_ = ps.Close()
				return
			}
			now := time.Now()
			entry := &idleStreamEntry{ps: ps, createdAt: now, lastBeat: now}
			select {
			case p.idleCh <- entry:
			case <-p.stopCh:
				_ = ps.Close()
				return
			default:
				_ = ps.Close()
				return
			}
		}
	}

	warm()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			// Inspect & heartbeat existing idle entries safely (exclusive ownership while popped!).
			n := len(p.idleCh)
			for i := 0; i < n; i++ {
				select {
				case entry := <-p.idleCh:
					now := time.Now()
					if now.Sub(entry.createdAt) > p.opts.IdleSessionTimeout || entry.ps.closed.Load() {
						_ = entry.ps.Close()
						continue
					}
					if now.Sub(entry.lastBeat) >= p.opts.HeartbeatInterval {
						if err := entry.ps.sendHeartbeat(3*time.Second, p.stopCh); err != nil {
							_ = entry.ps.Close()
							continue
						}
						entry.lastBeat = time.Now()
					}
					select {
					case p.idleCh <- entry:
					case <-p.stopCh:
						_ = entry.ps.Close()
						return
					default:
						_ = entry.ps.Close()
					}
				default:
				}
			}
			warm()
		}
	}
}

func (p *ClientPool) drainIdlePool() {
	if p.idleCh == nil {
		return
	}
	for {
		select {
		case entry := <-p.idleCh:
			_ = entry.ps.Close()
		default:
			return
		}
	}
}

func (p *ClientPool) Close() {
	p.closeOnce.Do(func() {
		close(p.stopCh)
		p.poolCancel()

		// MEM-P0-4 fix: Actively close EVERY tracked H2 transport & underlying TLS socket!
		// CloseIdleConnections() alone skips non-idle http2.ClientConns whose RST_STREAM is
		// still queued, leaking +3 goroutines and 2 TLS sockets per pool forever.
		p.ccMu.Lock()
		pooled := p.h2Conns
		p.h2Conns = nil
		p.ccMu.Unlock()
		for _, entry := range pooled {
			if entry == nil {
				continue
			}
			if entry.cc != nil {
				_ = entry.cc.Close()
			}
			if entry.tlsConn != nil {
				_ = entry.tlsConn.Close()
			}
		}

		p.connMu.Lock()
		p.poolClosed = true
		conns := make([]net.Conn, 0, len(p.activeConns))
		for c := range p.activeConns {
			conns = append(conns, c)
		}
		clear(p.activeConns)
		p.connMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	p.wg.Wait()
	p.drainIdlePool()
	if p.tr != nil {
		p.tr.CloseIdleConnections()
	}
	// Final sweep for any conn registered on the close race boundary.
	p.connMu.Lock()
	for c := range p.activeConns {
		_ = c.Close()
		delete(p.activeConns, c)
	}
	p.connMu.Unlock()
}

// OpenStream checks out a pre-warmed idle stream if available, or opens a fresh AnyTLS v2 stream.
// Respects dial ctx during handshake without tying established stream lifetime to dial ctx (AUD-29).
func (p *ClientPool) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if p.idleCh != nil {
		for {
			select {
			case entry := <-p.idleCh:
				if !entry.ps.closed.Load() && time.Since(entry.createdAt) <= p.opts.IdleSessionTimeout {
					return entry.ps, nil
				}
				_ = entry.ps.Close()
			default:
				ps, err := p.dialFreshStream(ctx)
				if err != nil {
					return nil, err
				}
				return ps, nil
			}
		}
	}
	ps, err := p.dialFreshStream(ctx)
	if err != nil {
		return nil, err
	}
	return ps, nil
}

func (p *ClientPool) dialFreshStream(ctx context.Context) (*paddedStream, error) {
	if p.psk == "" {
		return nil, errors.New("anytls_tcp: empty PSK refused")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		cc, ekm, err := p.getOrDialH2Conn(ctx)
		if err != nil {
			return nil, err
		}

		streamCtx, cancel := context.WithCancel(context.WithValue(context.Background(), h2CCContextKey{}, &pinnedCCSlot{cc: cc}))
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, fmt.Sprintf("https://%s/api/v1/stream", p.sni), pr)
		if err != nil {
			cancel()
			_ = pr.Close()
			_ = pw.Close()
			return nil, err
		}
		scheme := p.activeScheme.Load()
		req.Header.Set("Content-Type", "application/octet-stream")
		// CODE-P1-04 / TR-16: Send RFC 5705 EKM V2 channel-bound auth + 16B single-use nonce;
		// fail closed rather than silently downgrading to static X-Stream-Auth!
		if len(ekm) == 32 {
			var nb [16]byte
			_, _ = rand.Read(nb[:])
			nonceHex := hex.EncodeToString(nb[:])
			req.Header.Set(HeaderStreamNonce, nonceHex)
			req.Header.Set(HeaderStreamAuthV2, ComputeChannelAuthToken(p.psk, ekm, nonceHex))
		} else if p.opts.AllowInsecureLegacyStaticAuth {
			req.Header.Set(HeaderStreamAuth, p.authTok)
		} else {
			cancel()
			_ = pr.Close()
			_ = pw.Close()
			return nil, errors.New("anytls_tcp: refusing downgrade to static X-Stream-Auth without EKM")
		}
		req.Header.Set(HeaderAnyTLSVersion, "2")
		if scheme != nil {
			req.Header.Set(HeaderPaddingMD5, scheme.MD5Hex())
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")

		// AUD-29: Respect dial ctx AND 8s header timeout ONLY during RoundTrip; detach immediately after 200 OK!
		dialDone := make(chan struct{})
		var dialState atomic.Int32 // 0=dialing, 1=established, 2=aborted
		go func() {
			timer := time.NewTimer(8 * time.Second)
			defer timer.Stop()
			select {
			case <-dialDone:
				return
			case <-ctx.Done():
				if dialState.CompareAndSwap(0, 2) {
					cancel()
					_ = pw.Close()
				}
			case <-p.stopCh:
				if dialState.CompareAndSwap(0, 2) {
					cancel()
					_ = pw.Close()
				}
			case <-timer.C:
				if dialState.CompareAndSwap(0, 2) {
					cancel()
					_ = pw.Close()
				}
			}
		}()

		resp, err := p.tr.RoundTrip(req)
		established := dialState.CompareAndSwap(0, 1)
		close(dialDone)
		if err != nil {
			cancel()
			_ = pw.Close()
			_ = pr.Close()
			lastErr = err
			// R2-NC-14: NEVER detach/invalidate a healthy shared H2 conn on per-stream ctx cancel/timeout
			// or single-stream RST_STREAM (http2.StreamError)!
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			select {
			case <-p.stopCh:
				return nil, net.ErrClosed
			default:
			}
			var streamErr http2.StreamError
			if !errors.As(err, &streamErr) && !cc.CanTakeNewRequest() {
				p.detachH2Conn(cc)
			}
			continue
		}
		if !established {
			cancel()
			_ = resp.Body.Close()
			_ = pw.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, net.ErrClosed
		}
		if resp.StatusCode != http.StatusOK {
			cancel()
			_ = resp.Body.Close()
			_ = pw.Close()
			return nil, fmt.Errorf("anytls stream status %d", resp.StatusCode)
		}
		return newPaddedStream(resp.Body, pw, nil, func() error {
			err := pw.Close()
			cancel()
			return err
		}, scheme, func(updated *PaddingScheme) {
			if updated != nil {
				p.activeScheme.Store(updated)
			}
		}), nil
	}
	return nil, lastErr
}
