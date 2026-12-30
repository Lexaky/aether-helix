package h2connect

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

// =============================================================================
// N8 v2: HTTP/2 WebTunnel Carrier with Chrome Desktop H2 Parity,
// Disguised Standard Headers, Native H2 DATA Padding, Cover-Site Fallback,
// Mandatory Nonce + ReplayCache (AUD-18), and Decoupled Dial Context (AUD-03).
// =============================================================================

const (
	EndpointPath     = "/wt/v6"
	HeaderProtocol   = "X-Aether-Protocol"
	HeaderAuthToken  = "X-Aether-WT-Auth"
	HeaderTimestamp  = "X-Aether-WT-TS"
	HeaderNonce      = "X-Aether-WT-Nonce" // AUD-18: Mandatory 16B (32 hex) single-use anti-replay nonce!
	ProtocolWebTrans        = "webtransport-h2"
	maxSkewSeconds          = 90
	defaultServerWriteDL    = 15 * time.Second // R2-NC-12: bounded H2 write deadline prevents zero-window lockup

	defaultCoverHTML = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud Edge Service</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;max-width:720px;margin:4rem auto;padding:0 1.25rem;color:#1f2937;line-height:1.6}h1{font-size:1.5rem;margin-bottom:.5rem}.meta{color:#6b7280;font-size:.875rem}</style></head><body><h1>Edge Content Delivery</h1><p>Static edge distribution node is operational. Requested resource is served via regional cache.</p><p class="meta">Status: 200 OK &middot; Cache: HIT</p></body></html>`
)

// DialOptions configures H2Connect client dialing, disguised headers, native DATA padding, and Reality TLS.
type DialOptions struct {
	RealityOpts       reality.DialOptions // Outer Reality TLS verification & desync options
	DisguiseHeaders   bool                // Encode auth metadata inside Authorization / X-Request-Id / Cookie (zero X-Aether-* headers!)
	EnableDataPadding bool                // Enable native RFC 7540 HTTP/2 DATA frame padding (FlagsDataPadded)
	HandshakeTimeout  time.Duration       // Max time to wait for TLS + HTTP/2 200 OK headers (default 10s)
}

// DefaultDialOptions returns the v7.2 recommended client defaults (disguised headers + native H2 DATA padding).
func DefaultDialOptions() DialOptions {
	return DialOptions{
		DisguiseHeaders:   true,
		EnableDataPadding: true,
		HandshakeTimeout:  10 * time.Second,
	}
}

// ServerOptions configures the `/wt/v6` server handler cover-site proxy and replay cache.
type ServerOptions struct {
	CoverHandler        http.Handler                                               // Optional handler for unauthorized requests (e.g., humaSrv cover site)
	CoverUpstream       string                                                     // Optional upstream cover URL (e.g., "https://example.com") reverse-proxied on unauth
	ReplayCache         *fep.ReplayCache                                           // Optional shared ReplayCache (created automatically if nil)
	AcceptLegacyHeaders bool                                                       // Accept legacy X-Aether-WT-* headers alongside disguised standard headers
	UserResolver        func(r *http.Request) ([8]byte, string, bool)              // Optional v8.0 per-user O(1) secret resolver from TLS conn context
}

// ComputeAuthToken derives a time-bound BLAKE3 authentication token (legacy signature).
func ComputeAuthToken(psk string, unixSec int64) string {
	return ComputeAuthTokenWithNonce(psk, unixSec, "")
}

// ComputeAuthTokenWithNonce derives a keyed BLAKE3 authentication token bound to (psk, unixSec, nonceHex)
// (AUD-34 fix: keyed BLAKE3 instead of unkeyed hash concatenation).
func ComputeAuthTokenWithNonce(psk string, unixSec int64, nonceHex string) string {
	key := blake3.Sum256([]byte("aether-n8-h2connect-key-v6:" + psk))
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("aether-n8-h2connect-v6:"))
	_, _ = h.Write([]byte(strconv.FormatInt(unixSec, 10)))
	if nonceHex != "" {
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(strings.ToLower(nonceHex)))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func formatNonceUUID(nonceHex string) string {
	if len(nonceHex) != 32 {
		return nonceHex
	}
	return nonceHex[0:8] + "-" + nonceHex[8:12] + "-" + nonceHex[12:16] + "-" + nonceHex[16:20] + "-" + nonceHex[20:32]
}

func parseUUIDOrHexNonce(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "-", "")))
	if len(s) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// extractAuthMetadata extracts (timestampStr, nonceHex, authToken) from either:
//  1. Disguised standard headers: Authorization: Bearer <tok>, X-Request-Id: <uuid-nonce>, Cookie: __Host-sid=<ts>.<tag>
//  2. Legacy X-Aether-WT-* headers (when acceptLegacy is true, for backward compatibility with Cronet/v7.0)
func extractAuthMetadata(r *http.Request, acceptLegacy bool) (tsStr, nonceHex, tok string, ok bool) {
	// Path 1: Disguised standard browser/API headers (zero X-Aether-* headers on wire!)
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
		candTok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if nHex, validN := parseUUIDOrHexNonce(r.Header.Get("X-Request-Id")); validN && candTok != "" {
			if ts := extractTimestampCookie(r); ts != "" {
				return ts, nHex, candTok, true
			}
		}
	}

	// Path 2: Legacy X-Aether-WT-* headers (backward compatibility)
	if acceptLegacy {
		tsStr = strings.TrimSpace(r.Header.Get(HeaderTimestamp))
		tok = strings.TrimSpace(r.Header.Get(HeaderAuthToken))
		if nHex, validN := parseUUIDOrHexNonce(r.Header.Get(HeaderNonce)); validN && tsStr != "" && tok != "" {
			return tsStr, nHex, tok, true
		}
	}
	return "", "", "", false
}

func extractTimestampCookie(r *http.Request) string {
	for _, c := range r.Cookies() {
		if c.Name == "__Host-sid" || c.Name == "sid" {
			tsPart, _, _ := strings.Cut(c.Value, ".")
			if tsPart != "" {
				return tsPart
			}
		}
	}
	// Fallback manual Cookie header parse in case of synthetic httptest requests
	raw := r.Header.Get("Cookie")
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		for _, pfx := range []string{"__Host-sid=", "sid="} {
			if strings.HasPrefix(part, pfx) {
				val := strings.TrimPrefix(part, pfx)
				tsPart, _, _ := strings.Cut(val, ".")
				if tsPart != "" {
					return tsPart
				}
			}
		}
	}
	return ""
}

// VerifyRequest authenticates an incoming `/wt/v6` HTTP/2 stream request (mandatory 16B nonce, AUD-18).
func VerifyRequest(r *http.Request, psk string) bool {
	return verifyRequestWithReplayScoped(r, psk, nil, true, "")
}

// VerifyRequestWithReplay authenticates an incoming `/wt/v6` request enforcing a mandatory 16-byte nonce
// and single-use verification against rc strictly AFTER constant-time MAC validation (AUD-18).
func VerifyRequestWithReplay(r *http.Request, psk string, rc *fep.ReplayCache) bool {
	return verifyRequestWithReplayScoped(r, psk, rc, true, "")
}

func verifyRequestWithReplay(r *http.Request, psk string, rc *fep.ReplayCache, acceptLegacy bool) bool {
	return verifyRequestWithReplayScoped(r, psk, rc, acceptLegacy, "")
}

func verifyRequestWithReplayScoped(r *http.Request, psk string, rc *fep.ReplayCache, acceptLegacy bool, scopeKey string) bool {
	if psk == "" {
		return false
	}
	tsStr, nonceHex, tok, ok := extractAuthMetadata(r, acceptLegacy)
	if !ok {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	diff := time.Now().Unix() - ts
	if diff < -maxSkewSeconds || diff > maxSkewSeconds {
		return false
	}
	nb, err := hex.DecodeString(nonceHex)
	if err != nil || len(nb) != 16 {
		return false
	}
	want := ComputeAuthTokenWithNonce(psk, ts, nonceHex)
	if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) != 1 {
		return false
	}
	// Strictly AFTER cryptographic MAC check: record nonce in scoped timestamped ReplayCache (CR-08)!
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], nb)
		if scopeKey == "" {
			if h, _, herr := net.SplitHostPort(r.RemoteAddr); herr == nil && h != "" {
				scopeKey = "ip:" + h
			} else if r.RemoteAddr != "" {
				scopeKey = "ip:" + r.RemoteAddr
			} else {
				scopeKey = "h2:global"
			}
		}
		if !rc.CheckAndAddScoped(scopeKey, rkey, ts) {
			return false
		}
	}
	return true
}

// serverStream wraps an HTTP/2 request body + flushing ResponseWriter as a full-duplex io.ReadWriteCloser
// and exposes RFC 5705 EKM from the outer TLS 1.3 connection.
type serverStream struct {
	r          io.ReadCloser
	w          http.ResponseWriter
	flusher    http.Flusher
	tlsState   *tls.ConnectionState
	userID     [8]byte
	userSecret string
	hasUser    bool

	// R2-NC-12: ctrlMu protects rc/ctrlClosed (never held across blocking Write/Flush) so Close()
	// immediately cancels zero-window H2 writes via ResponseController.SetWriteDeadline BEFORE ServeHTTP's wMu fence!
	ctrlMu        sync.Mutex
	rc            *http.ResponseController
	ctrlClosed    bool
	writeDeadline atomic.Int64

	wMu    sync.Mutex
	closed chan struct{}
	once   sync.Once
}

func (s *serverStream) AuthenticatedUser() ([8]byte, string, bool) {
	return s.userID, s.userSecret, s.hasUser
}

func (s *serverStream) SetReadDeadline(t time.Time) error {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	if s.ctrlClosed || s.rc == nil {
		return io.ErrClosedPipe
	}
	err := s.rc.SetReadDeadline(t)
	if err == http.ErrNotSupported {
		return nil
	}
	return err
}

func (s *serverStream) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	if s.ctrlClosed || s.rc == nil {
		return io.ErrClosedPipe
	}
	err := s.rc.SetWriteDeadline(t)
	if err == http.ErrNotSupported {
		return nil
	}
	return err
}

func (s *serverStream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *serverStream) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s *serverStream) Write(p []byte) (int, error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	select {
	case <-s.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	s.ctrlMu.Lock()
	if s.ctrlClosed {
		s.ctrlMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if s.rc != nil {
		dl := time.Now().Add(defaultServerWriteDL)
		if wdl := s.writeDeadline.Load(); wdl > 0 {
			userDL := time.Unix(0, wdl)
			if userDL.Before(dl) {
				dl = userDL
			}
		}
		_ = s.rc.SetWriteDeadline(dl)
	}
	s.ctrlMu.Unlock()
	n, err := s.w.Write(p)
	if err == nil && s.flusher != nil {
		s.flusher.Flush()
	}
	return n, err
}

func (s *serverStream) Close() error {
	s.once.Do(func() {
		close(s.closed)
		// R2-NC-12: Unblock any zero-window H2 Write/Flush BEFORE ServeHTTP's wMu fence!
		s.ctrlMu.Lock()
		s.ctrlClosed = true
		if s.rc != nil {
			_ = s.rc.SetWriteDeadline(time.Unix(1, 0))
			_ = s.rc.SetReadDeadline(time.Unix(1, 0))
		}
		s.ctrlMu.Unlock()
		_ = s.r.Close()
	})
	return nil
}

func (s *serverStream) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if s.tlsState == nil {
		return nil, reality.ErrEKMUnsupported
	}
	if label == "" {
		label = reality.DefaultEKMLabel
	}
	if length <= 0 {
		length = 32
	}
	return s.tlsState.ExportKeyingMaterial(label, context, length)
}

func (s *serverStream) HelixChannelBinding() ([]byte, error) {
	return s.ExportKeyingMaterial(reality.DefaultEKMLabel, nil, 32)
}

func serveDefaultCover(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, defaultCoverHTML)
}

func buildCoverHandler(opts ServerOptions) http.Handler {
	if opts.CoverHandler != nil {
		return opts.CoverHandler
	}
	if strings.TrimSpace(opts.CoverUpstream) != "" {
		if target, err := url.Parse(opts.CoverUpstream); err == nil && (target.Scheme == "http" || target.Scheme == "https") {
			rp := &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					pr.Out.Host = target.Host
					// TR-13: Strip all legacy and disguised auth headers, proxy/IP headers,
					// and request body without calling SetXForwarded() so neither credentials
					// nor real client IPs leak to CoverUpstream.
					pr.Out.Header.Del(HeaderProtocol)
					pr.Out.Header.Del(HeaderAuthToken)
					pr.Out.Header.Del(HeaderTimestamp)
					pr.Out.Header.Del(HeaderNonce)
					pr.Out.Header.Del("Authorization")
					pr.Out.Header.Del("X-Request-Id")
					pr.Out.Header.Del("Cookie")
					pr.Out.Header.Del("X-Forwarded-For")
					pr.Out.Header.Del("Forwarded")
					pr.Out.Header.Del("X-Real-Ip")
					pr.Out.Method = http.MethodGet
					pr.Out.Body = http.NoBody
					pr.Out.GetBody = nil
					pr.Out.ContentLength = 0
					pr.Out.TransferEncoding = nil
				},
				Transport: &http.Transport{
					DialContext:           netutil.NewNoMPTCPDialer(4 * time.Second).DialContext,
					ResponseHeaderTimeout: 5 * time.Second,
					IdleConnTimeout:       30 * time.Second,
				},
				ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
					serveDefaultCover(w, r)
				},
			}
			return rp
		}
	}
	return http.HandlerFunc(serveDefaultCover)
}

// NewServerHandler returns an http.HandlerFunc for `/wt/v6` using realistic cover-site fallback
// (instead of http.NotFound), mandatory 16B nonce + ReplayCache, and backward-compatible headers.
func NewServerHandler(psk string, onStream func(io.ReadWriteCloser)) http.HandlerFunc {
	return NewServerHandlerWithOptions(psk, ServerOptions{AcceptLegacyHeaders: true}, onStream)
}

// NewServerHandlerWithOptions returns an http.HandlerFunc for `/wt/v6` with configurable cover handler/proxy
// and ReplayCache.
func NewServerHandlerWithOptions(psk string, opts ServerOptions, onStream func(io.ReadWriteCloser)) http.HandlerFunc {
	rc := opts.ReplayCache
	if rc == nil {
		rc = fep.NewReplayCache()
	}
	cover := buildCoverHandler(opts)
	acceptLegacy := opts.AcceptLegacyHeaders

	userResolver := opts.UserResolver

	return func(w http.ResponseWriter, r *http.Request) {
		effPSK := psk
		var (
			uid     [8]byte
			hasUser bool
		)
		if userResolver != nil {
			if u, sec, ok := userResolver(r); ok && sec != "" {
				uid, effPSK, hasUser = u, sec, true
			}
		}
		scopeKey := ""
		if hasUser {
			scopeKey = "u:" + hex.EncodeToString(uid[:])
		}
		if effPSK == "" || !verifyRequestWithReplayScoped(r, effPSK, rc, acceptLegacy, scopeKey) {
			cover.ServeHTTP(w, r)
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusHTTPVersionNotSupported)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// DPI-P0-8: realistic variable CDN response metadata smooths constant-length s2c HEADERS spikes.
		var eb [12]byte
		_, _ = rand.Read(eb[:])
		etagLen := 6 + int(eb[0]%7) // 6..12 bytes -> 12..24 hex chars
		w.Header().Set("ETag", `"`+hex.EncodeToString(eb[:etagLen])+`"`)
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		fl.Flush()

		st := &serverStream{
			r:          r.Body,
			w:          w,
			flusher:    fl,
			tlsState:   r.TLS,
			userID:     uid,
			userSecret: effPSK,
			hasUser:    hasUser,
			rc:         http.NewResponseController(w),
			closed:     make(chan struct{}),
		}
		defer func() {
			_ = st.Close()
			// Fence in-flight background writers (e.g. conflux txLegLoop) before returning
			// http.ResponseWriter back to net/http2 handlerDone().
			st.wMu.Lock()
			st.wMu.Unlock()
			st.ctrlMu.Lock()
			st.rc = nil
			st.ctrlMu.Unlock()
		}()
		onStream(st)
	}
}

// =============================================================================
// Bounded Ring Pipe with Deadline Support (AUD-18)
// =============================================================================

type bufferedPipe struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	maxCap   int
	r, w     int
	count    int
	closed   bool
	deadline time.Time
	timer    *time.Timer
}

func newBufferedPipe(size int) *bufferedPipe {
	if size <= 0 {
		size = 64 * 1024
	}
	p := &bufferedPipe{maxCap: size}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *bufferedPipe) growLocked(need int) {
	if len(p.buf) >= p.maxCap || p.count+need <= len(p.buf) {
		return
	}
	newCap := len(p.buf)
	if newCap == 0 {
		newCap = 64 * 1024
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

func (p *bufferedPipe) SetWriteDeadline(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// MEM-P1-4 fix: NEVER create or re-arm a timer on a closed bufferedPipe!
	if p.closed {
		if p.timer != nil {
			p.timer.Stop()
			p.timer = nil
		}
		return
	}
	p.deadline = t
	if t.IsZero() {
		if p.timer != nil {
			p.timer.Stop()
		}
		return
	}
	d := time.Until(t)
	if d <= 0 {
		if p.timer != nil {
			p.timer.Stop()
		}
		p.cond.Broadcast()
		return
	}
	if p.timer != nil {
		p.timer.Reset(d)
	} else {
		p.timer = time.AfterFunc(d, func() {
			p.mu.Lock()
			p.cond.Broadcast()
			p.mu.Unlock()
		})
	}
}

func (p *bufferedPipe) Write(src []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for len(src) > 0 {
		for p.count == p.maxCap && !p.closed {
			if !p.deadline.IsZero() && !time.Now().Before(p.deadline) {
				return total, context.DeadlineExceeded
			}
			p.cond.Wait()
		}
		if p.closed {
			return total, io.ErrClosedPipe
		}
		p.growLocked(len(src))
		free := len(p.buf) - p.count
		n := len(src)
		if n > free {
			n = free
		}
		first := len(p.buf) - p.w
		if first > n {
			first = n
		}
		copy(p.buf[p.w:p.w+first], src[:first])
		if n > first {
			copy(p.buf[:n-first], src[first:n])
		}
		p.w = (p.w + n) % len(p.buf)
		p.count += n
		src = src[n:]
		total += n
		p.cond.Broadcast()
	}
	return total, nil
}

func (p *bufferedPipe) Read(dst []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.count == 0 && !p.closed {
		p.cond.Wait()
	}
	if p.count == 0 && p.closed {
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
		// Release large grown buffer when drained to keep Android memory footprint low.
		if p.closed || len(p.buf) > 256*1024 {
			p.buf = nil
		}
	}
	p.cond.Broadcast()
	return n, nil
}

func (p *bufferedPipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		if p.timer != nil {
			p.timer.Stop()
			p.timer = nil
		}
		if p.count == 0 {
			p.buf = nil
		}
		p.cond.Broadcast()
	}
	p.mu.Unlock()
	return nil
}

// =============================================================================
// CLIENT DIALERS (Chrome Desktop H2 SETTINGS/WINDOW_UPDATE + Native DATA Padding + AUD-03 Fix)
// =============================================================================

func buildClientRequestHeaders(psk string, opts DialOptions) http.Header {
	hdr := make(http.Header)
	ts := time.Now().Unix()
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonceHex := hex.EncodeToString(nb[:])
	tok := ComputeAuthTokenWithNonce(psk, ts, nonceHex)

	hdr.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Accept", "*/*")
	hdr.Set("Accept-Language", "en-US,en;q=0.9")
	hdr.Set("Sec-Fetch-Site", "same-origin")
	hdr.Set("Sec-Fetch-Mode", "cors")
	hdr.Set("Sec-Fetch-Dest", "empty")

	if opts.DisguiseHeaders {
		// Disguise auth metadata cleanly inside standard Authorization + X-Request-Id + Cookie headers!
		// DPI-P0-8: vary benign browser cookie suffix naturally so c2s HEADERS record length isn't a constant spike.
		var rb [10]byte
		_, _ = rand.Read(rb[:])
		extraLen := 2 + int(rb[0]%8) // 2..9 bytes -> 4..18 hex chars
		theme := "light"
		if rb[1]&1 == 1 {
			theme = "system"
		}
		hdr.Set("Authorization", "Bearer "+tok)
		hdr.Set("X-Request-Id", formatNonceUUID(nonceHex))
		hdr.Set("Cookie", fmt.Sprintf("__Host-sid=%d.%s; theme=%s; pref=%s", ts, nonceHex[:8], theme, hex.EncodeToString(rb[1:1+extraLen])))
	} else {
		hdr.Set(HeaderProtocol, ProtocolWebTrans)
		hdr.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
		hdr.Set(HeaderNonce, nonceHex)
		hdr.Set(HeaderAuthToken, tok)
	}
	return hdr
}

// DialWithTLS opens a full-duplex Chrome-parity HTTP/2 bidirectional stream to `/wt/v6`
// over a custom TLS dialer. Stream lifetime is decoupled from dial ctx (AUD-03 fix!).
func DialWithTLS(ctx context.Context, sni, psk string, dialTLS func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error)) (io.ReadWriteCloser, error) {
	return DialWithOptions(ctx, sni, psk, DefaultDialOptions(), dialTLS)
}

// DialWithOptions opens a full-duplex Chrome-parity HTTP/2 stream with explicit DialOptions.
func DialWithOptions(ctx context.Context, sni, psk string, opts DialOptions, dialTLS func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error)) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	dialCtx := ctx
	var dialCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, dialCancel = context.WithTimeout(ctx, opts.HandshakeTimeout)
		defer dialCancel()
	}

	tlsCfg := &tls.Config{
		ServerName:                  sni,
		NextProtos:                  []string{"h2"},
		DynamicRecordSizingDisabled: true,
	}
	conn, err := dialTLS(dialCtx, "tcp", net.JoinHostPort(sni, "443"), tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("h2connect dial: %w", err)
	}

	headers := buildClientRequestHeaders(psk, opts)
	st, err := openChromeH2Stream(dialCtx, conn, sni, EndpointPath, headers, opts)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return st, nil
}

// DialReality opens an N8 v2 HTTP/2 WebTunnel stream over Reality uTLS Chrome 133 with strict peer verification.
func DialReality(ctx context.Context, tcpAddr, sni, psk string) (io.ReadWriteCloser, error) {
	return DialRealityWithOptions(ctx, tcpAddr, sni, psk, DefaultDialOptions())
}

// DialRealityWithOptions opens an N8 v2 HTTP/2 WebTunnel stream over Reality uTLS Chrome 133 with explicit options.
func DialRealityWithOptions(ctx context.Context, tcpAddr, sni, psk string, opts DialOptions) (io.ReadWriteCloser, error) {
	return DialWithOptions(ctx, sni, psk, opts, func(dctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
		return reality.DialRealityWithOptions(dctx, tcpAddr, sni, psk, false, opts.RealityOpts)
	})
}
