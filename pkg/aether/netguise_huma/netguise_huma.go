package netguise_huma

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

// Stage C: NetGuise-Huma v3 — Hardened TCP-Only Stealth Carrier (AUD-04 & AUD-19 fixes)
//
// Security & Concurrency Hardening (v7.1/v7.2):
//  1. AUD-04: ReplayCache.CheckAndAdd is called STRICTLY AFTER XChaCha20-Poly1305 AEAD decryption
//     succeeds — unauthenticated floods NEVER touch ReplayCache!
//  2. AUD-19:
//     - Constant-time XChaCha20-Poly1305 (192-bit nonces) with independent directional c2s/s2c keys.
//     - Atomic lastAtNano eliminates the pushUp/gcLoop data race.
//     - Strict bounds on MaxSessions, MaxPendingPackets, MaxDownBufBytes, MaxUpQueueBytes + slice compaction.
//     - Realistic, valid HTML/CSS/JS/JSON/WebP cover assets served with authentic Content-Type headers.
//     - Clean Server.Close() lifecycle stopping gcLoop and closing all active sessions.

const (
	defaultMaxSessions        = 512
	defaultMaxPendingPackets  = 256
	defaultMaxUpBufBytes      = 2 << 20 // TR-12: 2 MiB per-session uplink cap (pending + upCh)
	defaultMaxDownBufBytes    = 2 << 20 // 2 MiB per session/client downlink cap
	defaultMaxUpQueueBytes    = 2 << 20 // 2 MiB per client uplink cap
	defaultSessionIdleTimeout = 45 * time.Second

	maxSessionCookieBytes  = 8 * 1024   // TR-12: cap session_ctx cookie size <= 8 KiB before base64/AEAD
	maxCookieUpPayloadLen  = 2048       // TR-12: cap per-cookie uplink payload bytes
	maxClientRespBodyBytes = 256 * 1024 // TR-12: cap client HTTP response body read (max cover asset = 57 KiB)

	cookieHeaderLen      = 23  // [8B sid][1B op][4B seq][2B upLen][8B unixSec]
	maxCookieSkewSeconds = 120 // CODE-P1-05: strictly < 5m ReplayCache generation -> 0 post-10m replay!

	idleStatusPath = "/api/v1/status"

	xchachaNonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	xchachaOverhead  = chacha20poly1305.Overhead   // 16 bytes
)

var CoverAssets = []struct {
	Path        string
	ContentType string
	Size        int
}{
	{"/", "text/html; charset=utf-8", 6144},
	{"/assets/styles.css", "text/css; charset=utf-8", 10240},
	{"/assets/app.bundle.js", "application/javascript; charset=utf-8", 36864},
	{"/api/v1/feed.json", "application/json; charset=utf-8", 14336},
	{"/media/hero.webp", "image/webp", 57344},
}

func makeExactHTML(size int) []byte {
	head := `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Edge Static Portal</title><link rel="stylesheet" href="/assets/styles.css"></head><body><main><h1>Regional Status &amp; Documentation</h1><p>Content delivery edge nodes operate with automated cache replication and regional failover.</p><section id="articles">`
	tail := `</section></main><script src="/assets/app.bundle.js" defer></script></body></html>`
	var b bytes.Buffer
	b.WriteString(head)
	idx := 0
	for b.Len()+len(tail)+120 < size {
		fmt.Fprintf(&b, "<article><h2>Release Note %03d</h2><p>Edge cache cluster health nominal across regional points of presence.</p></article>", idx)
		idx++
	}
	rem := size - b.Len() - len(tail)
	if rem >= 7 {
		b.WriteString("<!--")
		b.WriteString(strings.Repeat(" ", rem-7))
		b.WriteString("-->")
	} else if rem > 0 {
		b.WriteString(strings.Repeat(" ", rem))
	}
	b.WriteString(tail)
	out := b.Bytes()
	if len(out) > size {
		out = out[:size]
	}
	for len(out) < size {
		out = append(out, ' ')
	}
	return out
}

func makeExactCSS(size int) []byte {
	var b bytes.Buffer
	b.WriteString(":root{--bg:#f8fafc;--fg:#0f172a;--muted:#475569;--accent:#2563eb;}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif;}main{max-width:760px;margin:3rem auto;padding:0 1.25rem;}\n")
	for i := 0; b.Len()+72 < size; i++ {
		fmt.Fprintf(&b, ".card-%03d{border:1px solid #e2e8f0;border-radius:8px;padding:12px;margin:8px 0;}\n", i)
	}
	rem := size - b.Len()
	if rem >= 4 {
		b.WriteString("/*")
		b.WriteString(strings.Repeat(" ", rem-4))
		b.WriteString("*/")
	} else if rem > 0 {
		b.WriteString(strings.Repeat(" ", rem))
	}
	return b.Bytes()[:size]
}

func makeExactJS(size int) []byte {
	head := `(function(){"use strict";var cfg={region:"edge",cacheTtl:300,retryLimit:3};function noop(x){return x;}`
	tail := `window.__EDGE_CFG__=cfg;})();`
	var b bytes.Buffer
	b.WriteString(head)
	for i := 0; b.Len()+len(tail)+64 < size; i++ {
		fmt.Fprintf(&b, "var _m%04d=noop({id:%d,ok:true,tag:\"edge-cache-v2\"});\n", i, i)
	}
	rem := size - b.Len() - len(tail)
	if rem >= 4 {
		b.WriteString("/*")
		b.WriteString(strings.Repeat(" ", rem-4))
		b.WriteString("*/")
	} else if rem > 0 {
		b.WriteString(strings.Repeat(" ", rem))
	}
	b.WriteString(tail)
	out := b.Bytes()
	if len(out) > size {
		out = out[:size]
	}
	for len(out) < size {
		out = append(out, ' ')
	}
	return out
}

func makeExactJSON(size int) []byte {
	head := `{"status":"ok","service":"edge-feed","items":[`
	tail := `]}`
	var b bytes.Buffer
	b.WriteString(head)
	for i := 0; b.Len()+len(tail)+96 < size; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"title":"Edge node status update","region":"eu-central","healthy":true}`, i)
	}
	rem := size - b.Len() - len(tail)
	if rem > 0 {
		b.WriteString(strings.Repeat(" ", rem))
	}
	b.WriteString(tail)
	out := b.Bytes()
	if len(out) > size {
		out = out[:size]
	}
	for len(out) < size {
		out = append(out, ' ')
	}
	return out
}

func makeExactWebP(size int) []byte {
	// Valid RIFF/WEBP container header followed by deterministic pseudo-image VP8 payload.
	b := make([]byte, size)
	copy(b[0:4], "RIFF")
	binary.LittleEndian.PutUint32(b[4:8], uint32(size-8))
	copy(b[8:12], "WEBP")
	copy(b[12:16], "VP8 ")
	binary.LittleEndian.PutUint32(b[16:20], uint32(size-20))
	// Minimal VP8 keyframe tag bytes
	b[20], b[21], b[22] = 0x10, 0x00, 0x00
	b[23], b[24], b[25] = 0x9d, 0x01, 0x2a // VP8 start code
	rng := mrand.New(mrand.NewSource(20260702))
	for i := 26; i < size; i++ {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func makeBlobs() (map[string][]byte, map[string]string) {
	blobs := make(map[string][]byte, len(CoverAssets))
	ctypes := make(map[string]string, len(CoverAssets))
	for _, a := range CoverAssets {
		ctypes[a.Path] = a.ContentType
		switch a.Path {
		case "/":
			blobs[a.Path] = makeExactHTML(a.Size)
		case "/assets/styles.css":
			blobs[a.Path] = makeExactCSS(a.Size)
		case "/assets/app.bundle.js":
			blobs[a.Path] = makeExactJS(a.Size)
		case "/api/v1/feed.json":
			blobs[a.Path] = makeExactJSON(a.Size)
		case "/media/hero.webp":
			blobs[a.Path] = makeExactWebP(a.Size)
		default:
			blobs[a.Path] = makeExactHTML(a.Size)
		}
	}
	return blobs, ctypes
}

// deriveDirectionalAEADs derives independent constant-time XChaCha20-Poly1305 (192-bit nonce)
// AEAD ciphers for client->server (c2s) and server->client (s2c) directions (AUD-19 fix).
func deriveDirectionalAEADs(psk string) (c2s cipher.AEAD, s2c cipher.AEAD) {
	c2sKey := blake3.Sum256([]byte("aether-netguise-huma-v3-c2s:" + psk))
	s2cKey := blake3.Sum256([]byte("aether-netguise-huma-v3-s2c:" + psk))
	c2s, _ = chacha20poly1305.NewX(c2sKey[:])
	s2c, _ = chacha20poly1305.NewX(s2cKey[:])
	return c2s, s2c
}

func compactBytes(buf []byte, consumed int) []byte {
	if consumed <= 0 {
		return buf
	}
	rem := len(buf) - consumed
	if rem <= 0 {
		return nil
	}
	copy(buf, buf[consumed:])
	return buf[:rem]
}

// =============================================================================
// SERVER (AUD-04 Replay-After-AEAD + AUD-19 Atomic lastAt + Bounded Queues + Close())
// =============================================================================

// ServerOptions configures NetGuise-Huma server bounds and session lifecycle.
type ServerOptions struct {
	MaxSessions        int
	MaxPendingPackets  int
	MaxUpBufBytes      int
	MaxDownBufBytes    int
	SessionIdleTimeout time.Duration
}

type serverSess struct {
	id           string
	pipeW        *io.PipeWriter
	upCh         chan []byte
	upChBytes    atomic.Int64 // TR-12: tracks queued bytes in upCh
	upDone       chan struct{}
	closeOnce    sync.Once
	inMu         sync.Mutex
	nextSeq      uint32
	pending      map[uint32][]byte
	pendingBytes int // TR-12: tracks buffered bytes in pending map
	maxPending   int
	maxUpBuf     int
	downMu       sync.Mutex
	downCond     *sync.Cond
	downBuf      []byte
	maxDownBuf   int
	closed       bool
	lastAtNano   atomic.Int64 // AUD-19: lock-free atomic timestamp (fixes inMu vs s.mu race!)
}

func (s *serverSess) touch() {
	s.lastAtNano.Store(time.Now().UnixNano())
}

func (s *serverSess) closeUp() {
	s.closeOnce.Do(func() {
		close(s.upDone)
		_ = s.pipeW.Close()
		s.downMu.Lock()
		s.closed = true
		if s.downCond != nil {
			s.downCond.Broadcast()
		}
		s.downMu.Unlock()
	})
}

func (s *serverSess) startUplinkWriter() {
	go func() {
		defer s.closeUp()
		for {
			select {
			case <-s.upDone:
				return
			case b := <-s.upCh:
				s.upChBytes.Add(-int64(len(b)))
				if len(b) == 0 {
					continue
				}
				if _, err := s.pipeW.Write(b); err != nil {
					return
				}
			}
		}
	}()
}

func (s *serverSess) pushUp(seq uint32, data []byte) {
	s.pushUpContext(context.Background(), seq, data)
}

func (s *serverSess) pushUpContext(ctx context.Context, seq uint32, data []byte) bool {
	if len(data) == 0 || len(data) > maxCookieUpPayloadLen {
		return false
	}
	s.inMu.Lock()
	if seq < s.nextSeq {
		s.inMu.Unlock()
		return false
	}
	// AUD-19 + TR-12: Strict count AND total byte caps across pending + upCh (prevents 17.4 GiB OOM DoS).
	if seq >= s.nextSeq+uint32(s.maxPending) || len(s.pending) >= s.maxPending {
		s.inMu.Unlock()
		return false
	}
	if _, dup := s.pending[seq]; dup {
		s.inMu.Unlock()
		return false
	}
	maxUp := s.maxUpBuf
	if maxUp <= 0 {
		maxUp = defaultMaxUpBufBytes
	}
	if int64(s.pendingBytes)+s.upChBytes.Load()+int64(len(data)) > int64(maxUp) {
		s.inMu.Unlock()
		return false
	}
	s.pending[seq] = data
	s.pendingBytes += len(data)
	var ordered [][]byte
	for {
		ch, ok := s.pending[s.nextSeq]
		if !ok {
			break
		}
		delete(s.pending, s.nextSeq)
		s.pendingBytes -= len(ch)
		if s.pendingBytes < 0 {
			s.pendingBytes = 0
		}
		s.nextSeq++
		if len(ch) > 0 {
			ordered = append(ordered, ch)
		}
	}
	s.inMu.Unlock()

	if len(ordered) == 0 {
		// Buffered out-of-order within strict bounds; count as active progress.
		s.touch()
		return true
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	for _, ch := range ordered {
		s.upChBytes.Add(int64(len(ch)))
		select {
		case s.upCh <- ch:
			s.touch()
		case <-ctxDone:
			s.upChBytes.Add(-int64(len(ch)))
			return false
		case <-s.upDone:
			s.upChBytes.Add(-int64(len(ch)))
			return false
		}
	}
	return true
}

type srvStream struct {
	r    *io.PipeReader
	sess *serverSess
}

func (s *srvStream) Read(p []byte) (int, error) { return s.r.Read(p) }

// Write appends downlink data subject to strict MaxDownBufBytes backpressure (AUD-19).
func (s *srvStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.sess.downMu.Lock()
	defer s.sess.downMu.Unlock()
	written := 0
	for len(p) > 0 {
		for !s.sess.closed && len(s.sess.downBuf) >= s.sess.maxDownBuf {
			s.sess.downCond.Wait()
		}
		if s.sess.closed {
			return written, io.ErrClosedPipe
		}
		avail := s.sess.maxDownBuf - len(s.sess.downBuf)
		n := len(p)
		if n > avail {
			n = avail
		}
		s.sess.downBuf = append(s.sess.downBuf, p[:n]...)
		p = p[n:]
		written += n
	}
	return written, nil
}

func (s *srvStream) Close() error {
	s.sess.closeUp()
	return s.r.Close()
}

type Server struct {
	psk         string
	c2sAEAD     cipher.AEAD
	s2cAEAD     cipher.AEAD
	blobs       map[string][]byte
	ctypes      map[string]string
	rc          *fep.ReplayCache
	onStream    func(io.ReadWriteCloser)
	diagRec     *diag.Recorder
	maxSessions int
	maxPending  int
	maxUpBuf    int
	maxDownBuf  int
	idleTimeout time.Duration

	mu        sync.Mutex
	sessions  map[string]*serverSess
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func (s *Server) SetDiag(r *diag.Recorder) { s.diagRec = r }

func NewServer(psk string, onStream func(io.ReadWriteCloser)) *Server {
	return NewServerWithOptions(psk, ServerOptions{}, onStream)
}

func NewServerWithOptions(psk string, opts ServerOptions, onStream func(io.ReadWriteCloser)) *Server {
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = defaultMaxSessions
	}
	if opts.MaxPendingPackets <= 0 {
		opts.MaxPendingPackets = defaultMaxPendingPackets
	}
	if opts.MaxUpBufBytes <= 0 {
		opts.MaxUpBufBytes = defaultMaxUpBufBytes
	}
	if opts.MaxDownBufBytes <= 0 {
		opts.MaxDownBufBytes = defaultMaxDownBufBytes
	}
	if opts.SessionIdleTimeout <= 0 {
		opts.SessionIdleTimeout = defaultSessionIdleTimeout
	}
	// TR-02: Never derive AEAD keys from empty psk == "" (fail closed when legacy PSK is disabled!).
	var c2s, s2c cipher.AEAD
	if psk != "" {
		c2s, s2c = deriveDirectionalAEADs(psk)
	}
	blobs, ctypes := makeBlobs()
	s := &Server{
		psk:         psk,
		c2sAEAD:     c2s,
		s2cAEAD:     s2c,
		blobs:       blobs,
		ctypes:      ctypes,
		rc:          fep.NewReplayCache(),
		onStream:    onStream,
		maxSessions: opts.MaxSessions,
		maxPending:  opts.MaxPendingPackets,
		maxUpBuf:    opts.MaxUpBufBytes,
		maxDownBuf:  opts.MaxDownBufBytes,
		idleTimeout: opts.SessionIdleTimeout,
		sessions:    make(map[string]*serverSess),
		stopCh:      make(chan struct{}),
	}
	s.wg.Add(1)
	go s.gcLoop()
	return s
}

// Close cleanly stops gcLoop and tears down all active Huma sessions (AUD-19).
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
	s.mu.Lock()
	for k, sess := range s.sessions {
		sess.closeUp()
		delete(s.sessions, k)
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) gcLoop() {
	defer s.wg.Done()
	interval := s.idleTimeout / 2
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
			cutoff := time.Now().Add(-s.idleTimeout).UnixNano()
			s.mu.Lock()
			for k, sess := range s.sessions {
				if sess.lastAtNano.Load() < cutoff {
					sess.closeUp()
					delete(s.sessions, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) getOrCreate(sid string) *serverSess {
	// TR-12 / CR-15: Fail closed when onStream is nil — NEVER fall back to unguarded common.HandleTunnelStream!
	if s.onStream == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stopCh:
		return nil
	default:
	}
	if sess, ok := s.sessions[sid]; ok {
		return sess
	}
	if len(s.sessions) >= s.maxSessions {
		return nil // AUD-19: strict session cap prevents OOM DoS
	}
	pr, pw := io.Pipe()
	sess := &serverSess{
		id:         sid,
		pipeW:      pw,
		upCh:       make(chan []byte, 256),
		upDone:     make(chan struct{}),
		pending:    make(map[uint32][]byte),
		maxPending: s.maxPending,
		maxUpBuf:   s.maxUpBuf,
		maxDownBuf: s.maxDownBuf,
	}
	sess.downCond = sync.NewCond(&sess.downMu)
	sess.touch()
	sess.startUplinkWriter()
	s.sessions[sid] = sess
	if s.diagRec != nil {
		s.diagRec.Record(diag.Event{Carrier: "huma", Kind: "session_ok", SessionID: sid[:8]})
	}
	go func() {
		st := &srvStream{r: pr, sess: sess}
		s.onStream(st)
		_ = st.Close()
	}()
	return sess
}

func (s *Server) coverForPath(path string) ([]byte, string) {
	blob, ok := s.blobs[path]
	if !ok {
		return s.blobs["/"], s.ctypes["/"]
	}
	return blob, s.ctypes[path]
}

func (s *Server) serveCover(w http.ResponseWriter, path string) {
	blob, ctype := s.coverForPath(path)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	blob, ctype := s.coverForPath(r.URL.Path)

	// TR-02: Fail closed immediately when PSK is empty or onStream is unset (serve cover site only).
	if s.psk == "" || s.c2sAEAD == nil || s.s2cAEAD == nil || s.onStream == nil {
		s.serveCover(w, r.URL.Path)
		return
	}

	ck := r.Header.Get("Cookie")
	const pfx = "session_ctx="
	if len(ck) <= len(pfx) || ck[:len(pfx)] != pfx {
		s.serveCover(w, r.URL.Path)
		return
	}
	val := ck[len(pfx):]
	if semi := strings.IndexByte(val, ';'); semi >= 0 {
		val = val[:semi]
	}
	// TR-12: Cap session_ctx cookie size <= 8 KiB BEFORE base64 decoding or AEAD decryption!
	if len(val) == 0 || len(val) > maxSessionCookieBytes {
		s.serveCover(w, r.URL.Path)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(raw) < xchachaNonceSize+xchachaOverhead+cookieHeaderLen {
		s.serveCover(w, r.URL.Path)
		return
	}

	// AUD-04 CRITICAL FIX: Decrypt & authenticate with constant-time XChaCha20-Poly1305 FIRST!
	// Unauthenticated / random-cookie flood requests fail here and NEVER touch ReplayCache!
	plain, err := s.c2sAEAD.Open(nil, raw[:xchachaNonceSize], raw[xchachaNonceSize:], nil)
	if err != nil || len(plain) < cookieHeaderLen {
		s.serveCover(w, r.URL.Path)
		return
	}

	// Plain format: [8B sid][1B op: 0=poll, 1=data, 2=client-FIN][4B seq][2B upLen][8B unixSec][upLen bytes][padding...]
	sid := hex.EncodeToString(plain[:8])
	op := plain[8]
	seq := binary.BigEndian.Uint32(plain[9:13])
	upLen := int(binary.BigEndian.Uint16(plain[13:15]))
	ts := int64(binary.BigEndian.Uint64(plain[15:23]))
	if upLen > maxCookieUpPayloadLen || cookieHeaderLen+upLen > len(plain) {
		s.serveCover(w, r.URL.Path)
		return
	}
	// CODE-P1-05 + MinInt64 guard: Enforce ts > 0 and ±120s timestamp window safely without int64 wraparound!
	if ts <= 0 {
		s.serveCover(w, r.URL.Path)
		return
	}
	diff := time.Now().Unix() - ts
	if diff < -maxCookieSkewSeconds || diff > maxCookieSkewSeconds {
		s.serveCover(w, r.URL.Path)
		return
	}

	// Strictly AFTER s.c2sAEAD.Open and timestamp validation succeed: check single-use nonce in ReplayCache!
	nonceDigest := blake3.Sum256(raw[:xchachaNonceSize])
	var replayKey [16]byte
	copy(replayKey[:], nonceDigest[:16])
	if !s.rc.CheckAndAdd(replayKey) {
		if s.diagRec != nil {
			s.diagRec.IncExtra("huma", "replay_blocked", 1)
			s.diagRec.Record(diag.Event{Level: "warn", Carrier: "huma", Kind: "replay_rejected", Peer: r.RemoteAddr, ErrClass: "replay_rejected"})
		}
		s.serveCover(w, r.URL.Path)
		return
	}

	if op == 2 {
		s.mu.Lock()
		if existing, ok := s.sessions[sid]; ok {
			existing.closeUp()
			delete(s.sessions, sid)
		}
		s.mu.Unlock()
		s.serveCover(w, r.URL.Path)
		return
	}

	sess := s.getOrCreate(sid)
	if sess == nil {
		s.serveCover(w, r.URL.Path)
		return
	}
	if op == 1 && upLen > 0 {
		if !sess.pushUpContext(r.Context(), seq, append([]byte(nil), plain[cookieHeaderLen:cookieHeaderLen+upLen]...)) {
			if r.Context().Err() != nil {
				return
			}
		}
	} else {
		// Poll request keeps active session alive only when request wasn't blocked in pushUp.
		sess.touch()
	}

	// Determine downlink payload capacity: if client polled idleStatusPath and downlink data
	// became available, carry up to feed.json size so downstream bytes are never stalled.
	respBlob := blob
	respCType := ctype
	if r.URL.Path == idleStatusPath {
		if fb, ok := s.blobs["/api/v1/feed.json"]; ok {
			respBlob = fb
			respCType = "application/json; charset=utf-8"
		}
	}
	maxPay := len(respBlob) - (xchachaNonceSize + 4 + xchachaOverhead)
	var chunk []byte
	var eofFlag byte
	sess.downMu.Lock()
	if len(sess.downBuf) > 0 {
		n := len(sess.downBuf)
		if n > maxPay {
			n = maxPay
		}
		chunk = append([]byte(nil), sess.downBuf[:n]...)
		sess.downBuf = compactBytes(sess.downBuf, n) // AUD-19: compact backing array!
		sess.downCond.Broadcast()
	}
	if sess.closed && len(sess.downBuf) == 0 {
		eofFlag = 1
	}
	sess.downMu.Unlock()

	nonce := make([]byte, xchachaNonceSize)
	_, _ = rand.Read(nonce)
	var outPlain []byte
	if len(chunk) == 0 {
		// DPI-P0-6 fix: Lightweight randomized idle response (128..384B plaintext) when zero
		// downstream tunnel bytes are queued — eliminates 28 MB idle storm!
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		outLen := 128 + int(rb[0]) // 128..383B
		outPlain = make([]byte, outLen)
		outPlain[0] = eofFlag
		binary.BigEndian.PutUint16(outPlain[1:3], 0)
		_, _ = rand.Read(outPlain[4:])
		if r.URL.Path == idleStatusPath {
			respCType = "application/json; charset=utf-8"
		}
	} else {
		// Deferred Traffic Replacement for data-bearing responses: exact len(respBlob) wire size!
		outPlain = make([]byte, len(respBlob)-xchachaNonceSize-xchachaOverhead)
		outPlain[0] = eofFlag
		binary.BigEndian.PutUint16(outPlain[1:3], uint16(len(chunk)))
		copy(outPlain[4:4+len(chunk)], chunk)
		if 4+len(chunk) < len(outPlain) {
			copy(outPlain[4+len(chunk):], respBlob[:len(outPlain)-(4+len(chunk))])
		}
	}
	ct := s.s2cAEAD.Seal(nonce, nonce, outPlain, []byte(sid))

	w.Header().Set("Content-Type", respCType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func ListenAndServe(addr string, cert tls.Certificate, psk string, onStream func(io.ReadWriteCloser)) (*http.Server, error) {
	humaSrv := NewServer(psk, onStream)
	srv := &http.Server{Handler: humaSrv}
	srv.RegisterOnShutdown(func() { _ = humaSrv.Close() })
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		_ = humaSrv.Close()
		return nil, err
	}
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

// =============================================================================
// CLIENT: Target-Conditioned GET-only + Constant-Distribution Cookie + Flow Rotation
// =============================================================================

// ClientOptions configures NetGuise-Huma client Reality TLS options and uplink/downlink bounds.
type ClientOptions struct {
	RealityOpts     reality.DialOptions
	MaxUpQueueBytes int
	MaxDownBufBytes int
	DialTLSContext  func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error)
}

type trackedHumaConn struct {
	net.Conn
	cs   *ClientStream
	once sync.Once
}

func (c *trackedHumaConn) Close() error {
	c.once.Do(func() {
		c.cs.connMu.Lock()
		delete(c.cs.activeConns, c)
		c.cs.connMu.Unlock()
	})
	return c.Conn.Close()
}

type ClientStream struct {
	addr       string
	sni        string
	psk        string
	opts       ClientOptions
	c2sAEAD    cipher.AEAD
	s2cAEAD    cipher.AEAD
	sidRaw     []byte
	sid        string
	maxUpQueue int
	maxDownBuf int

	connMu      sync.Mutex
	connsClosed bool
	activeConns map[net.Conn]struct{}

	upMu      sync.Mutex
	upCond    *sync.Cond
	upQueue   []byte
	upSeq     uint32
	upClosed  bool
	upWake    chan struct{}
	downMu    sync.Mutex
	downBuf   []byte
	downCond  *sync.Cond
	downWake  chan struct{}
	eof       bool
	closed    chan struct{}
	loopCtx   context.Context
	loopStop  context.CancelFunc
	once      sync.Once
	rng       *mrand.Rand
}

func Dial(addr, sni, psk string) *ClientStream {
	return DialWithOptions(addr, sni, psk, ClientOptions{})
}

func DialWithOptions(addr, sni, psk string, opts ClientOptions) *ClientStream {
	if opts.MaxUpQueueBytes <= 0 {
		opts.MaxUpQueueBytes = defaultMaxUpQueueBytes
	}
	if opts.MaxDownBufBytes <= 0 {
		opts.MaxDownBufBytes = defaultMaxDownBufBytes
	}
	sidRaw := make([]byte, 8)
	_, _ = rand.Read(sidRaw)
	var sb [8]byte
	_, _ = rand.Read(sb[:])
	c2s, s2c := deriveDirectionalAEADs(psk)
	lctx, lcancel := context.WithCancel(context.Background())

	c := &ClientStream{
		addr:        addr,
		sni:         sni,
		psk:         psk,
		opts:        opts,
		c2sAEAD:     c2s,
		s2cAEAD:     s2c,
		sidRaw:      sidRaw,
		sid:         hex.EncodeToString(sidRaw),
		maxUpQueue:  opts.MaxUpQueueBytes,
		maxDownBuf:  opts.MaxDownBufBytes,
		activeConns: make(map[net.Conn]struct{}),
		upWake:      make(chan struct{}, 1),
		downWake:    make(chan struct{}, 1),
		closed:      make(chan struct{}),
		loopCtx:     lctx,
		loopStop:    lcancel,
		rng:         mrand.New(mrand.NewSource(int64(binary.BigEndian.Uint64(sb[:])))),
	}
	c.upCond = sync.NewCond(&c.upMu)
	c.downCond = sync.NewCond(&c.downMu)
	if psk == "" {
		// TR-02: Refuse empty PSK on client as well.
		_ = c.Close()
		return c
	}
	go c.browseLoop()
	return c
}

func (c *ClientStream) closeAllConns() {
	c.connMu.Lock()
	c.connsClosed = true
	conns := make([]net.Conn, 0, len(c.activeConns))
	for conn := range c.activeConns {
		conns = append(conns, conn)
	}
	clear(c.activeConns)
	c.connMu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (c *ClientStream) newH2Client() (*http.Client, *http2.Transport) {
	baseDial := c.opts.DialTLSContext
	if baseDial == nil {
		baseDial = func(ctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			return reality.DialRealityWithOptions(ctx, c.addr, c.sni, c.psk, false, c.opts.RealityOpts)
		}
	}
	dialFn := func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
		select {
		case <-c.closed:
			return nil, net.ErrClosed
		default:
		}
		raw, err := baseDial(ctx, network, addr, cfg)
		if err != nil {
			return nil, err
		}
		tc := &trackedHumaConn{Conn: raw, cs: c}
		c.connMu.Lock()
		if c.connsClosed {
			c.connMu.Unlock()
			_ = raw.Close()
			return nil, net.ErrClosed
		}
		c.activeConns[tc] = struct{}{}
		c.connMu.Unlock()
		return tc, nil
	}
	tr := &http2.Transport{
		DialTLSContext:     dialFn,
		MaxReadFrameSize:   65536,
		DisableCompression: true,
	}
	return &http.Client{Transport: tr, Timeout: 12 * time.Second}, tr
}

func buildCookiePlaintext(sidRaw []byte, op byte, seq uint32, unixSec int64, up []byte, targetLen int) []byte {
	if targetLen < cookieHeaderLen+len(up) {
		targetLen = cookieHeaderLen + len(up)
	}
	plain := make([]byte, targetLen)
	copy(plain[:8], sidRaw)
	plain[8] = op
	binary.BigEndian.PutUint32(plain[9:13], seq)
	binary.BigEndian.PutUint16(plain[13:15], uint16(len(up)))
	binary.BigEndian.PutUint64(plain[15:23], uint64(unixSec))
	if len(up) > 0 {
		copy(plain[cookieHeaderLen:cookieHeaderLen+len(up)], up)
	}
	if cookieHeaderLen+len(up) < len(plain) {
		_, _ = rand.Read(plain[cookieHeaderLen+len(up):])
	}
	return plain
}

// nextIdlePollDelay implements exponential idle poll backoff (250ms -> 2s -> 8s -> 15s)
// with ±15% natural jitter to completely eliminate the 30s idle storm (DPI-P0-6).
func (c *ClientStream) nextIdlePollDelay(idleStreak int) time.Duration {
	var base time.Duration
	switch {
	case idleStreak <= 1:
		base = 250 * time.Millisecond
	case idleStreak == 2:
		base = 2 * time.Second
	case idleStreak == 3:
		base = 8 * time.Second
	default:
		base = 15 * time.Second
	}
	// ±15% jitter around base
	jitterSpan := int64(base) * 30 / 100
	if jitterSpan <= 0 {
		return base
	}
	offset := c.rng.Int63n(jitterSpan) - jitterSpan/2
	return base + time.Duration(offset)
}

func (c *ClientStream) browseLoop() {
	cli, tr := c.newH2Client()
	// CODE-P1-05 fix: ALWAYS mark BOTH upClosed AND eof and broadcast BOTH conds on exit
	// so Write() NEVER hangs when browseLoop exits after errors or server EOF!
	defer func() {
		if tr != nil {
			tr.CloseIdleConnections()
		}
		c.closeAllConns()
		c.upMu.Lock()
		c.upClosed = true
		c.upCond.Broadcast()
		c.upMu.Unlock()
		c.downMu.Lock()
		c.eof = true
		c.downCond.Broadcast()
		c.downMu.Unlock()
	}()

	reqSent := 0
	idleStreak := 0
	readScratch := make([]byte, 32*1024)
	var bodyBuf bytes.Buffer

	sendFin := func() {
		if reqSent == 0 {
			return
		}
		finCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		plain := buildCookiePlaintext(c.sidRaw, 2, 0, time.Now().Unix(), nil, 160)
		nonce := make([]byte, xchachaNonceSize)
		_, _ = rand.Read(nonce)
		ct := c.c2sAEAD.Seal(nonce, nonce, plain, nil)
		r2, err := http.NewRequestWithContext(finCtx, http.MethodGet, fmt.Sprintf("https://%s%s", c.sni, idleStatusPath), nil)
		if err == nil {
			r2.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
			if resp2, e2 := cli.Do(r2); e2 == nil {
				_, _ = io.CopyBuffer(io.Discard, io.LimitReader(resp2.Body, maxClientRespBodyBytes), readScratch)
				resp2.Body.Close()
			}
		}
	}

	for {
		select {
		case <-c.closed:
			sendFin()
			return
		default:
		}

		// CODE-P1-05 fix: Enforce strict downBuf memory bound before polling more downlink data!
		// Still allow uplink sends when upQueue has pending bytes; pause pure idle/downlink polls when full.
		for {
			c.upMu.Lock()
			hasPendingUp := len(c.upQueue) > 0
			c.upMu.Unlock()
			c.downMu.Lock()
			downFull := len(c.downBuf) >= c.maxDownBuf
			c.downMu.Unlock()
			if !downFull || hasPendingUp {
				break
			}
			select {
			case <-c.closed:
				sendFin()
				return
			case <-c.downWake:
			case <-c.upWake:
			}
		}

		targetPlainLen := 200 + c.rng.Intn(260)
		maxUp := targetPlainLen - cookieHeaderLen

		c.upMu.Lock()
		var up []byte
		var seq uint32
		hasUp := byte(0)
		if len(c.upQueue) > 0 {
			n := len(c.upQueue)
			if n > maxUp {
				n = maxUp
			}
			up = append([]byte(nil), c.upQueue[:n]...)
			c.upQueue = compactBytes(c.upQueue, n) // AUD-19: compact backing array!
			c.upCond.Broadcast()
			seq = c.upSeq
			c.upSeq++
			hasUp = 1
		}
		moreUp := len(c.upQueue) > 0
		c.upMu.Unlock()

		// DPI-P0-6 fix: Use persistent H2 connection (NO 5-8 GET reconnect storm!),
		// lightweight idle path when idle, and randomized CoverAssets when transferring data!
		reqPath := idleStatusPath
		if hasUp == 1 || idleStreak == 0 {
			reqPath = CoverAssets[c.rng.Intn(len(CoverAssets))].Path
		}
		if idleStreak > 0 && hasUp == 0 {
			reqPath = idleStatusPath
		}

		plain := buildCookiePlaintext(c.sidRaw, hasUp, seq, time.Now().Unix(), up, targetPlainLen)

		var resp *http.Response
		var reqErr error
		for attempt := 0; attempt < 3; attempt++ {
			if c.loopCtx.Err() != nil {
				reqErr = c.loopCtx.Err()
				break
			}
			// Re-stamp timestamp on retry in case backoff crossed a second boundary
			binary.BigEndian.PutUint64(plain[15:23], uint64(time.Now().Unix()))
			nonce := make([]byte, xchachaNonceSize)
			_, _ = rand.Read(nonce)
			ct := c.c2sAEAD.Seal(nonce, nonce, plain, nil)

			req, err := http.NewRequestWithContext(c.loopCtx, http.MethodGet, fmt.Sprintf("https://%s%s", c.sni, reqPath), nil)
			if err != nil {
				reqErr = err
				break
			}
			req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
			resp, reqErr = cli.Do(req)
			if reqErr == nil {
				reqSent++
				break
			}
			tr.CloseIdleConnections()
			retryTimer := time.NewTimer(time.Duration(150*(attempt+1)) * time.Millisecond)
			select {
			case <-c.closed:
				retryTimer.Stop()
				return
			case <-retryTimer.C:
			}
			cli, tr = c.newH2Client()
		}
		if reqErr != nil {
			return
		}
		bodyBuf.Reset()
		// TR-12: Bound client response body read to 256 KiB (max legitimate CoverAsset is 57 KiB) to prevent client OOM.
		_, _ = io.CopyBuffer(&bodyBuf, io.LimitReader(resp.Body, maxClientRespBodyBytes), readScratch)
		resp.Body.Close()
		body := bodyBuf.Bytes()

		gotDown := false
		if len(body) > xchachaNonceSize+xchachaOverhead {
			if dec, err := c.s2cAEAD.Open(nil, body[:xchachaNonceSize], body[xchachaNonceSize:], []byte(c.sid)); err == nil && len(dec) >= 4 {
				eofFlag := dec[0]
				payLen := int(binary.BigEndian.Uint16(dec[1:3]))
				if payLen > 0 {
					gotDown = true
				}
				c.downMu.Lock()
				if payLen > 0 && 4+payLen <= len(dec) {
					// CODE-P1-05 fix: Wait for space under strict maxDownBuf cap (no OOM!).
					for !c.eof && len(c.downBuf) >= c.maxDownBuf {
						c.downCond.Wait()
					}
					if !c.eof {
						c.downBuf = append(c.downBuf, dec[4:4+payLen]...)
					}
				}
				if eofFlag == 1 {
					c.eof = true
				}
				c.downCond.Broadcast()
				c.downMu.Unlock()
				if eofFlag == 1 {
					sendFin()
					return
				}
			}
		}

		if moreUp {
			idleStreak = 0
			continue
		}
		var delay time.Duration
		if gotDown || hasUp == 1 {
			idleStreak = 0
			delay = time.Duration(10+c.rng.Intn(13)) * time.Millisecond
		} else {
			idleStreak++
			delay = c.nextIdlePollDelay(idleStreak)
		}
		timer := time.NewTimer(delay)
		select {
		case <-c.closed:
			timer.Stop()
			sendFin()
			return
		case <-c.upWake:
			timer.Stop()
			idleStreak = 0
		case <-timer.C:
		}
	}
}

// Write enqueues uplink bytes subject to MaxUpQueueBytes backpressure and returns io.ErrClosedPipe if closed (AUD-19).
func (c *ClientStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.upMu.Lock()
	defer c.upMu.Unlock()
	written := 0
	for len(p) > 0 {
		for !c.upClosed && len(c.upQueue) >= c.maxUpQueue {
			c.upCond.Wait()
		}
		if c.upClosed {
			return written, io.ErrClosedPipe
		}
		avail := c.maxUpQueue - len(c.upQueue)
		n := len(p)
		if n > avail {
			n = avail
		}
		c.upQueue = append(c.upQueue, p[:n]...)
		p = p[n:]
		written += n
		select {
		case c.upWake <- struct{}{}:
		default:
		}
	}
	return written, nil
}

func (c *ClientStream) Read(p []byte) (int, error) {
	c.downMu.Lock()
	defer c.downMu.Unlock()
	for len(c.downBuf) == 0 && !c.eof {
		c.downCond.Wait()
	}
	if len(c.downBuf) == 0 && c.eof {
		return 0, io.EOF
	}
	n := copy(p, c.downBuf)
	c.downBuf = compactBytes(c.downBuf, n) // AUD-19: compact backing array!
	if len(c.downBuf) < c.maxDownBuf {
		c.downCond.Broadcast()
		select {
		case c.downWake <- struct{}{}:
		default:
		}
	}
	return n, nil
}

func (c *ClientStream) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.loopStop()
		c.upMu.Lock()
		c.upClosed = true
		c.upCond.Broadcast()
		c.upMu.Unlock()
		c.downMu.Lock()
		c.eof = true
		c.downCond.Broadcast()
		c.downMu.Unlock()
	})
	return nil
}

func (c *ClientStream) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *ClientStream) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *ClientStream) SetDeadline(t time.Time) error      { return nil }
func (c *ClientStream) SetReadDeadline(t time.Time) error  { return nil }
func (c *ClientStream) SetWriteDeadline(t time.Time) error { return nil }
