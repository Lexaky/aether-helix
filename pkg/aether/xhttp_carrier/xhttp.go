package xhttp_carrier

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/fep"
)

// =============================================================================
// Phase D: Helix-XHTTP — CDN-Compatible Split-HTTP Carrier (Cloudflare / Nginx / Fastly)
//
// Borrows the battle-tested Xray XHTTP (SplitHTTP) transport design while upgrading
// security to E2E post-quantum Helix:
//   - Downlink ("stream-down"): long-lived GET <base>/s/<sidHex>?p=<pad> with
//     X-Accel-Buffering: no + Cache-Control: no-store + immediate Flush().
//   - Uplink ("packet-up"): pipelined short completed POST <base>/u/<sidHex>/<seq>?p=<pad>
//     (<=64 KiB each, 200 OK immediately) -> never buffered or timed out by Cloudflare/WAF!
//   - Optional Split-Path: POST uplink to UploadHost, GET downlink from DownloadHost.
//   - xmux HTTP/2 transport rotation + Chrome 133 uTLS WebPKI + clean CDN DialIP override.
//   - O(1) per-user masked-UserID auth in Authorization Bearer (CDN sees ZERO userID,
//     ZERO UserSecret, and ZERO plaintext because E2E HLX9 X-Wing runs inside!).
// =============================================================================

const (
	DefaultBasePath = "/api/v2/xhttp"

	defaultMaxSessions     = 512
	defaultMaxPostBytes    = 256 * 1024 // Hard DoS cap per packet-up POST body
	defaultChunkBytes      = 48 * 1024  // Optimal packet-up POST batch size (<=64 KiB)
	defaultMaxReorderSlots = 32         // Max out-of-order POST sequences per session
	defaultMaxPipeBytes    = 2 << 20    // 2 MiB bounded uplink/downlink buffer per session
	defaultSessionIdle     = 45 * time.Second
	defaultAuthMaxSkewSec  = 120
	defaultXMUXMaxReqs     = 192
	defaultXMUXMaxAge      = 60 * time.Second
)

// ServerOptions configures the Helix-XHTTP server handler.
type ServerOptions struct {
	BasePath         string                                     // URL prefix (default "/api/v2/xhttp")
	ServerStaticPub  []byte                                     // 32B server static pubkey for O(1) masked-UserID unmasking
	ServerStaticPriv *ecdh.PrivateKey                           // Optional server static X25519 private key for R4-wire PQ Bearer auth
	AnonPQRing       *helix_crypto.AnonPQKeyRing                // Optional epoch-rotated ML-KEM-768 ring for R4-wire PQ Bearer auth
	UserLookup       func(userID [8]byte) (string, bool)        // Optional O(1) per-user secret lookup
	CoverHandler     http.Handler                               // Cover site served to unauthenticated probes/scanners
	ReplayCache      *fep.ReplayCache                           // Optional shared ReplayCache (checked strictly AFTER MAC)
	MaxSessions      int
	SessionIdle      time.Duration
}

// Server implements the server side of Helix-XHTTP (mount on http.ServeMux or behind Caddy/Nginx/Cloudflare).
type Server struct {
	psk              string
	basePath         string
	serverStaticPub  []byte
	serverStaticPriv *ecdh.PrivateKey
	anonPQRing       *helix_crypto.AnonPQKeyRing
	userLookup       func([8]byte) (string, bool)
	cover            http.Handler
	rc               *fep.ReplayCache
	maxSessions      int
	sessionIdle      time.Duration
	onStream         func(io.ReadWriteCloser)

	mu        sync.Mutex
	sessions  map[string]*serverSession
	closed    chan struct{}
	closeOnce sync.Once

	SessionsTotal atomic.Int64
	PostsHandled  atomic.Int64
	R4AuthTotal   atomic.Int64
}

type serverSession struct {
	sidHex     string
	userID     [8]byte
	userSecret string
	hasUser    bool

	upMu       sync.Mutex
	upCond     *sync.Cond
	upNext     uint64
	upOOO      map[uint64][]byte
	upOOOBytes int
	upBuf      bytes.Buffer
	upClosed   bool

	downMu     sync.Mutex
	downWriter http.ResponseWriter
	downFlush  http.Flusher
	downReady  chan struct{}
	downDone   chan struct{}
	downClosed bool
	h2wf       *H2WFShaper

	lastActUnix atomic.Int64
	closeOnce   sync.Once
}

func newServerSession(sidHex string, uid [8]byte, sec string, hasUser bool) *serverSession {
	ss := &serverSession{
		sidHex:     sidHex,
		userID:     uid,
		userSecret: sec,
		hasUser:    hasUser,
		upOOO:      make(map[uint64][]byte, 16),
		downReady:  make(chan struct{}),
		downDone:   make(chan struct{}),
		h2wf:       NewH2WFShaper(DefaultH2WFConfig()),
	}
	ss.upCond = sync.NewCond(&ss.upMu)
	ss.lastActUnix.Store(time.Now().Unix())
	return ss
}

func (s *serverSession) AuthenticatedUser() ([8]byte, string, bool) {
	return s.userID, s.userSecret, s.hasUser
}

func (s *serverSession) pushUpload(seq uint64, body []byte) error {
	s.lastActUnix.Store(time.Now().Unix())
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if s.upClosed {
		return io.ErrClosedPipe
	}
	if seq < s.upNext {
		return nil // duplicate POST retry -> idempotent 200 OK
	}
	if seq == s.upNext {
		if s.upBuf.Len()+len(body) > defaultMaxPipeBytes {
			return errors.New("xhttp upload buffer full")
		}
		_, _ = s.upBuf.Write(body)
		s.upNext++
		for {
			nxt, ok := s.upOOO[s.upNext]
			if !ok {
				break
			}
			if s.upBuf.Len()+len(nxt) > defaultMaxPipeBytes {
				break
			}
			delete(s.upOOO, s.upNext)
			s.upOOOBytes -= len(nxt)
			_, _ = s.upBuf.Write(nxt)
			s.upNext++
		}
		s.upCond.Broadcast()
		return nil
	}
	if seq >= s.upNext+uint64(defaultMaxReorderSlots)*2 {
		return errors.New("xhttp sequence far outside reorder window")
	}
	if len(s.upOOO) >= defaultMaxReorderSlots {
		return errors.New("xhttp reorder window exceeded")
	}
	if _, dup := s.upOOO[seq]; !dup {
		if s.upBuf.Len()+s.upOOOBytes+len(body) > defaultMaxPipeBytes {
			return errors.New("xhttp upload buffer full")
		}
		cp := make([]byte, len(body))
		copy(cp, body)
		s.upOOO[seq] = cp
		s.upOOOBytes += len(body)
	}
	return nil
}

func (s *serverSession) Read(p []byte) (int, error) {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	for s.upBuf.Len() == 0 {
		if s.upClosed {
			return 0, io.EOF
		}
		s.upCond.Wait()
	}
	s.lastActUnix.Store(time.Now().Unix())
	return s.upBuf.Read(p)
}

func (s *serverSession) attachDownlink(w http.ResponseWriter, fl http.Flusher) bool {
	s.downMu.Lock()
	if s.downClosed || s.downWriter != nil {
		s.downMu.Unlock()
		return false
	}
	s.downWriter = w
	s.downFlush = fl
	close(s.downReady)
	s.downMu.Unlock()
	return true
}

func (s *serverSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Wait briefly if packet-up arrived slightly before stream-down GET!
	select {
	case <-s.downReady:
	case <-s.downDone:
		return 0, io.ErrClosedPipe
	case <-time.After(8 * time.Second):
		return 0, errors.New("xhttp downlink stream timeout")
	}

	s.downMu.Lock()
	defer s.downMu.Unlock()
	if s.downClosed || s.downWriter == nil {
		return 0, io.ErrClosedPipe
	}
	// v8.1 (arXiv:2609.05119): HTTP/2 native WF-shaping splits early downlink writes into
	// varied DATA sub-chunks with individual Flush() calls mimicking multiplexed H2 resources.
	chunks, delay := s.h2wf.PlanDownlinkChunks(len(p))
	off := 0
	for i, csz := range chunks {
		n, err := s.downWriter.Write(p[off : off+csz])
		off += n
		if err != nil {
			s.lastActUnix.Store(time.Now().Unix())
			return off, err
		}
		if s.downFlush != nil {
			s.downFlush.Flush()
		}
		if delay > 0 && i+1 < len(chunks) {
			time.Sleep(delay)
		}
	}
	s.lastActUnix.Store(time.Now().Unix())
	return off, nil
}

func (s *serverSession) Close() error {
	s.closeOnce.Do(func() {
		s.upMu.Lock()
		s.upClosed = true
		s.upOOO = nil
		s.upOOOBytes = 0
		s.upCond.Broadcast()
		s.upMu.Unlock()

		s.downMu.Lock()
		s.downClosed = true
		s.downWriter = nil
		s.downFlush = nil
		close(s.downDone)
		s.downMu.Unlock()
	})
	return nil
}

// NewServer creates a Helix-XHTTP server handler.
func NewServer(psk string, opts ServerOptions, onStream func(io.ReadWriteCloser)) *Server {
	bp := strings.TrimRight(strings.TrimSpace(opts.BasePath), "/")
	if bp == "" {
		bp = DefaultBasePath
	}
	if !strings.HasPrefix(bp, "/") {
		bp = "/" + bp
	}
	rc := opts.ReplayCache
	if rc == nil {
		rc = fep.NewReplayCache()
	}
	maxSess := opts.MaxSessions
	if maxSess <= 0 {
		maxSess = defaultMaxSessions
	}
	idle := opts.SessionIdle
	if idle <= 0 {
		idle = defaultSessionIdle
	}
	cover := opts.CoverHandler
	if cover == nil {
		cover = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!doctype html><html><body><h1>Edge Service Ready</h1></body></html>"))
		})
	}
	s := &Server{
		psk:              psk,
		basePath:         bp,
		serverStaticPub:  append([]byte(nil), opts.ServerStaticPub...),
		serverStaticPriv: opts.ServerStaticPriv,
		anonPQRing:       opts.AnonPQRing,
		userLookup:       opts.UserLookup,
		cover:            cover,
		rc:               rc,
		maxSessions:      maxSess,
		sessionIdle:      idle,
		onStream:         onStream,
		sessions:         make(map[string]*serverSession),
		closed:           make(chan struct{}),
	}
	go s.gcLoop()
	return s
}

// BasePath returns the normalized XHTTP route prefix (e.g. "/api/v2/xhttp").
func (s *Server) BasePath() string { return s.basePath }

func (s *Server) gcLoop() {
	interval := s.sessionIdle / 2
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	if interval > 10*time.Second {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			cutoff := time.Now().Add(-s.sessionIdle).Unix()
			s.mu.Lock()
			var expired []*serverSession
			for id, ss := range s.sessions {
				if ss.lastActUnix.Load() < cutoff {
					expired = append(expired, ss)
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
			for _, ss := range expired {
				_ = ss.Close()
			}
		}
	}
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.mu.Lock()
		all := make([]*serverSession, 0, len(s.sessions))
		for id, ss := range s.sessions {
			all = append(all, ss)
			delete(s.sessions, id)
		}
		s.mu.Unlock()
		for _, ss := range all {
			_ = ss.Close()
		}
	})
	return nil
}

// --- O(1) Per-User & Single-PSK XHTTP Token Auth (zero userID leak to CDN!) ---

func computeXHTTPUserMask(spub []byte, sidHex, nonceHex string) [8]byte {
	var key [32]byte
	if len(spub) >= 32 {
		copy(key[:], spub[:32])
	}
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("helix-xhttp-uid-v80:"))
	_, _ = h.Write([]byte(sidHex))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(nonceHex))
	var out [8]byte
	copy(out[:], h.Sum(nil)[:8])
	return out
}

func computeXHTTPMAC(secret, sidHex string, ts int64, nonceHex, encUIDHex string) string {
	sk := blake3.Sum256([]byte("helix-xhttp-key-v80:" + secret))
	h := blake3.New(32, sk[:])
	_, _ = h.Write([]byte("helix-xhttp-mac-v80:"))
	_, _ = h.Write([]byte(sidHex))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strconv.FormatInt(ts, 10)))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strings.ToLower(nonceHex)))
	if encUIDHex != "" {
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(strings.ToLower(encUIDHex)))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func computeXHTTPR4Nonce(sidHex string, ts int64, nonceHex string) [32]byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("helix-xhttp-r4-nonce-v82:"))
	_, _ = h.Write([]byte(sidHex))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strconv.FormatInt(ts, 10)))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strings.ToLower(nonceHex)))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildAuthHeaders(hdr http.Header, sidHex, secret string, userID [8]byte, multiUser bool, spub []byte, anonPQEpoch uint64, anonPQEK []byte) {
	ts := time.Now().Unix()
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonceHex := hex.EncodeToString(nb[:])

	var tok string
	if multiUser && userID != ([8]byte{}) && anonPQEpoch > 0 && len(anonPQEK) == mlkem.EncapsulationKeySize768 && len(spub) == 32 {
		// R4-wire PQ Forward-Secret Bearer: CDN edge cannot unmask UserID even knowing spub,
		// and historical requests stay anonymous under Phase-1 CRQC + sk_s compromise once epoch rotates!
		if srvPub, err := ecdh.X25519().NewPublicKey(spub); err == nil {
			if cliX, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
				if ephemSS, err := cliX.ECDH(srvPub); err == nil {
					r4Nonce := computeXHTTPR4Nonce(sidHex, ts, nonceHex)
					if pqID, err := helix_crypto.SealAnonymousAKEMIdentityPQ(
						userID, []byte(secret), ephemSS, cliX.PublicKey().Bytes(), spub,
						anonPQEpoch, anonPQEK, r4Nonce[:],
					); err == nil {
						if wire, err := helix_crypto.MarshalPQMaskedIdentityWithPub(pqID, cliX.PublicKey().Bytes()); err == nil {
							tok = "r4." + base64.RawURLEncoding.EncodeToString(wire)
						}
					}
					clear(ephemSS)
				}
			}
		}
	}
	if tok == "" {
		if multiUser && userID != ([8]byte{}) {
			mask := computeXHTTPUserMask(spub, sidHex, nonceHex)
			var encUID [8]byte
			for i := 0; i < 8; i++ {
				encUID[i] = userID[i] ^ mask[i]
			}
			encUIDHex := hex.EncodeToString(encUID[:])
			mac := computeXHTTPMAC(secret, sidHex, ts, nonceHex, encUIDHex)
			tok = encUIDHex + "." + mac
		} else {
			tok = computeXHTTPMAC(secret, sidHex, ts, nonceHex, "")
		}
	}

	// Standard browser-like headers (zero X-Aether-* headers!)
	hdr.Set("Authorization", "Bearer "+tok)
	hdr.Set("X-Request-Id", nonceHex[0:8]+"-"+nonceHex[8:12]+"-"+nonceHex[12:16]+"-"+nonceHex[16:20]+"-"+nonceHex[20:32])
	hdr.Set("Cookie", fmt.Sprintf("__Host-xts=%d; pref=%s", ts, nonceHex[:6]))
	hdr.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	hdr.Set("Accept", "*/*")
}

func (s *Server) authenticateRequest(r *http.Request, sidHex string) (uid [8]byte, secret string, hasUser bool, ok bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bearer ") {
		return uid, "", false, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	nonceHex := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(r.Header.Get("X-Request-Id")), "-", ""))
	if len(nonceHex) != 32 {
		return uid, "", false, false
	}
	nb, err := hex.DecodeString(nonceHex)
	if err != nil || len(nb) != 16 {
		return uid, "", false, false
	}

	var tsStr string
	for _, c := range r.Cookies() {
		if c.Name == "__Host-xts" {
			tsStr = strings.TrimSpace(c.Value)
			break
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return uid, "", false, false
	}
	diff := time.Now().Unix() - ts
	if diff < -defaultAuthMaxSkewSec || diff > defaultAuthMaxSkewSec {
		return uid, "", false, false
	}

	isR4Auth := false
	const expectedR4TokLen = 3 + 1536 // "r4." + RawURLEncoding(1152B PQMaskedIdentityWithPub)
	if strings.HasPrefix(tok, "r4.") && len(tok) == expectedR4TokLen && s.anonPQRing != nil && s.serverStaticPriv != nil && s.userLookup != nil && len(s.serverStaticPub) == 32 {
		rawWire, berr := base64.RawURLEncoding.DecodeString(tok[3:])
		if berr != nil {
			return [8]byte{}, "", false, false
		}
		pqID, ephemPubBytes, perr := helix_crypto.UnmarshalPQMaskedIdentityWithPub(rawWire)
		if perr != nil {
			return [8]byte{}, "", false, false
		}
		ephemPub, eerr := ecdh.X25519().NewPublicKey(ephemPubBytes)
		if eerr != nil {
			return [8]byte{}, "", false, false
		}
		ephemSS, derr := s.serverStaticPriv.ECDH(ephemPub)
		if derr != nil {
			return [8]byte{}, "", false, false
		}
		defer clear(ephemSS)
		r4Nonce := computeXHTTPR4Nonce(sidHex, ts, nonceHex)
		var resolvedSec string
		gotUID, valid := helix_crypto.OpenAnonymousAKEMIdentityPQ(
			pqID, s.anonPQRing, ephemSS, ephemPubBytes, s.serverStaticPub, r4Nonce[:],
			func(cand [8]byte) ([]byte, bool) {
				sec, found := s.userLookup(cand)
				if !found || sec == "" {
					return nil, false
				}
				resolvedSec = sec
				return []byte(sec), true
			},
		)
		if !valid || resolvedSec == "" {
			return [8]byte{}, "", false, false
		}
		uid = gotUID
		secret = resolvedSec
		hasUser = true
		isR4Auth = true
	} else if dot := strings.IndexByte(tok, '.'); dot == 16 && s.userLookup != nil {
		encUIDHex := tok[:16]
		gotMAC := tok[17:]
		encBytes, derr := hex.DecodeString(encUIDHex)
		if derr != nil || len(encBytes) != 8 {
			return uid, "", false, false
		}
		mask := computeXHTTPUserMask(s.serverStaticPub, sidHex, nonceHex)
		for i := 0; i < 8; i++ {
			uid[i] = encBytes[i] ^ mask[i]
		}
		sec, found := s.userLookup(uid)
		if !found || sec == "" {
			return [8]byte{}, "", false, false
		}
		wantMAC := computeXHTTPMAC(sec, sidHex, ts, nonceHex, encUIDHex)
		if subtle.ConstantTimeCompare([]byte(gotMAC), []byte(wantMAC)) != 1 {
			return [8]byte{}, "", false, false
		}
		secret = sec
		hasUser = true
	} else {
		if s.psk == "" {
			return uid, "", false, false
		}
		wantMAC := computeXHTTPMAC(s.psk, sidHex, ts, nonceHex, "")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(wantMAC)) != 1 {
			return uid, "", false, false
		}
		secret = s.psk
	}

	// AUD-04: ReplayCache updated strictly AFTER MAC/R4 authentication succeeds!
	if s.rc != nil {
		var rkey [16]byte
		copy(rkey[:], nb)
		if !s.rc.CheckAndAdd(rkey) {
			return [8]byte{}, "", false, false
		}
	}
	if isR4Auth {
		s.R4AuthTotal.Add(1)
	}
	return uid, secret, hasUser, true
}

func (s *Server) getOrCreateSession(sidHex string, uid [8]byte, secret string, hasUser bool) (*serverSession, bool, error) {
	s.mu.Lock()
	if ss, exists := s.sessions[sidHex]; exists {
		s.mu.Unlock()
		if ss.hasUser != hasUser || (hasUser && ss.userID != uid) {
			return nil, false, errors.New("xhttp cross-user session mismatch")
		}
		return ss, false, nil
	}
	if len(s.sessions) >= s.maxSessions {
		s.mu.Unlock()
		return nil, false, errors.New("xhttp max sessions reached")
	}
	ss := newServerSession(sidHex, uid, secret, hasUser)
	s.sessions[sidHex] = ss
	s.mu.Unlock()
	s.SessionsTotal.Add(1)
	if s.onStream != nil {
		go func() {
			defer func() {
				_ = ss.Close()
				s.mu.Lock()
				if cur, ok := s.sessions[sidHex]; ok && cur == ss {
					delete(s.sessions, sidHex)
				}
				s.mu.Unlock()
			}()
			s.onStream(ss)
		}()
	}
	return ss, true, nil
}

// ServeHTTP handles both GET <base>/s/<sidHex> (stream-down) and POST <base>/u/<sidHex>/<seq> (packet-up).
// All unauthenticated or malformed requests transparently serve the CoverHandler!
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, s.basePath+"/") {
		s.cover.ServeHTTP(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, s.basePath+"/")
	parts := strings.Split(rel, "/")

	switch {
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "s" && len(parts[1]) == 32:
		sidHex := parts[1]
		uid, sec, hasUser, ok := s.authenticateRequest(r, sidHex)
		if !ok {
			s.cover.ServeHTTP(w, r)
			return
		}
		fl, okFl := w.(http.Flusher)
		if !okFl {
			http.Error(w, "streaming unsupported", http.StatusHTTPVersionNotSupported)
			return
		}
		ss, _, err := s.getOrCreateSession(sidHex, uid, sec, hasUser)
		if err != nil {
			s.cover.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ApplyResponsePaddingHeader(w.Header())
		var eb [8]byte
		_, _ = rand.Read(eb[:])
		w.Header().Set("ETag", `"`+hex.EncodeToString(eb[:])+`"`)
		w.WriteHeader(http.StatusOK)
		fl.Flush()

		if !ss.attachDownlink(w, fl) {
			return
		}
		// Keep GET response handler alive until session closes or client disconnects.
		select {
		case <-ss.downDone:
		case <-r.Context().Done():
			_ = ss.Close()
		case <-s.closed:
			_ = ss.Close()
		}

	case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "u" && len(parts[1]) == 32:
		sidHex := parts[1]
		seq, serr := strconv.ParseUint(parts[2], 10, 64)
		if serr != nil {
			s.cover.ServeHTTP(w, r)
			return
		}
		uid, sec, hasUser, ok := s.authenticateRequest(r, sidHex)
		if !ok {
			s.cover.ServeHTTP(w, r)
			return
		}
		body, rerr := io.ReadAll(io.LimitReader(r.Body, defaultMaxPostBytes+1))
		if rerr != nil || len(body) > defaultMaxPostBytes {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		ss, _, err := s.getOrCreateSession(sidHex, uid, sec, hasUser)
		if err != nil {
			s.cover.ServeHTTP(w, r)
			return
		}
		if err := ss.pushUpload(seq, body); err != nil {
			http.Error(w, "session closed", http.StatusGone)
			return
		}
		s.PostsHandled.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		ApplyResponsePaddingHeader(w.Header())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))

	default:
		s.cover.ServeHTTP(w, r)
	}
}

// =============================================================================
// Client Side: Split-HTTP (packet-up POST + stream-down GET) + xmux + Chrome 133 uTLS
// =============================================================================

// DialOptions configures the Helix-XHTTP client transport.
type DialOptions struct {
	BasePath           string                                                            // Default "/api/v2/xhttp"
	UploadHost         string                                                            // Host:Port for packet-up POSTs (required)
	DownloadHost       string                                                            // Optional separate Host:Port for stream-down GET (Split-Path!)
	SNI                string                                                            // TLS SNI / HTTP Host header (defaults to UploadHost hostname)
	DownSNI            string                                                            // Optional separate SNI for DownloadHost
	DialIP             string                                                            // Optional clean CDN edge IP override (e.g. "104.16.x.x")
	PSK                string                                                            // Per-user secret or legacy PSK
	UserID             [8]byte                                                           // Optional v8.0 O(1) UserID
	MultiUserAuth      bool                                                              // Use v8.0 O(1) masked-UserID Bearer auth (upgrades to R4 PQ when AnonPQEK is set)
	ServerStaticPub    []byte                                                            // Server 32B static pubkey (used for UserID masking)
	AnonPQEpoch        uint64                                                            // Optional R4-wire epoch ID from SignedServerStatement
	AnonPQEK           []byte                                                            // Optional R4-wire 1184B ML-KEM-768 anonymity EK from SignedServerStatement
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) // Optional custom TCP dialer
	InsecureSkipVerify bool                                                              // ONLY for local self-signed mock CDN tests!
	UsePlainHTTP       bool                                                              // Optional plain HTTP/1.1 mode for local origin tests
	HandshakeTimeout   time.Duration                                                     // Default 10s
}

func randomPaddingQuery() string {
	var b [1]byte
	_, _ = rand.Read(b[:])
	// Variable 16..96 byte padding param breaks constant-length POST header fingerprints (XHTTP X-Padding).
	n := 16 + int(b[0]%81)
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)[:n]
}

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (tc *trackedConn) Close() error {
	err := tc.Conn.Close()
	tc.once.Do(func() {
		if tc.onClose != nil {
			tc.onClose()
		}
	})
	return err
}

func makeChromeUTLSHTTPClient(opts DialOptions, sni string) (*http.Client, func()) {
	dialBase := opts.DialContext
	if dialBase == nil {
		d := netutil.NewNoMPTCPDialer(8 * time.Second)
		dialBase = d.DialContext
	}
	dialAddr := func(addr string) string {
		if ip := strings.TrimSpace(opts.DialIP); ip != "" {
			_, port, err := net.SplitHostPort(addr)
			if err == nil && port != "" {
				return net.JoinHostPort(ip, port)
			}
		}
		return addr
	}

	var connMu sync.Mutex
	conns := make(map[*trackedConn]struct{})
	closedAll := false
	track := func(c net.Conn) (net.Conn, error) {
		tc := &trackedConn{Conn: c}
		tc.onClose = func() {
			connMu.Lock()
			delete(conns, tc)
			connMu.Unlock()
		}
		connMu.Lock()
		if closedAll {
			connMu.Unlock()
			_ = c.Close()
			return nil, net.ErrClosed
		}
		conns[tc] = struct{}{}
		connMu.Unlock()
		return tc, nil
	}
	closeTracked := func(closeIdle func()) {
		connMu.Lock()
		closedAll = true
		active := make([]*trackedConn, 0, len(conns))
		for tc := range conns {
			active = append(active, tc)
		}
		clear(conns)
		connMu.Unlock()
		if closeIdle != nil {
			closeIdle()
		}
		for _, tc := range active {
			_ = tc.Close()
		}
	}

	if opts.UsePlainHTTP {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				raw, err := dialBase(ctx, network, dialAddr(addr))
				if err != nil {
					return nil, err
				}
				return track(raw)
			},
		}
		return &http.Client{Transport: tr}, func() { closeTracked(tr.CloseIdleConnections) }
	}

	dialTLS := func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		raw, err := dialBase(ctx, network, dialAddr(addr))
		if err != nil {
			return nil, err
		}
		targetSNI := sni
		if targetSNI == "" {
			targetSNI, _, _ = net.SplitHostPort(addr)
		}
		// Chrome 133 uTLS over WebPKI (disable ECH for Russian ISP compatibility while matching Chrome JA4!).
		uconn := utls.UClient(raw, &utls.Config{
			ServerName:         targetSNI,
			InsecureSkipVerify: opts.InsecureSkipVerify,
			NextProtos:         []string{"h2", "http/1.1"},
		}, utls.HelloChrome_133)
		if err := uconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return track(uconn)
	}

	tr := &http2.Transport{
		DialTLSContext: dialTLS,
		// E6 leak audit: keep ReadIdleTimeout=0 on per-session xhttp transports because x/net/http2's
		// readIdleTimer (time.AfterFunc(ReadIdleTimeout, cc.healthCheck)) pins the closed ClientConn,
		// uTLS UConn, ML-KEM-768 state, and HPACK/Framer buffers (~130 KB/conn) in Go's timer heap
		// until ReadIdleTimeout expires. Liveness is already enforced by per-POST context timeouts,
		// xmux connection rotation, and Conflux keepalives.
		ReadIdleTimeout: 0,
		PingTimeout:     0,
	}
	return &http.Client{Transport: tr}, func() { closeTracked(tr.CloseIdleConnections) }
}

type clientStream struct {
	opts       DialOptions
	sidHex     string
	basePath   string
	scheme     string
	upHost     string
	downHost   string
	upSNI      string
	downSNI    string
	upClient   *http.Client
	upClose    func()
	downClient *http.Client
	downClose  func()
	downBody   io.ReadCloser
	downCancel context.CancelFunc

	xmuxMu      sync.Mutex
	xmuxCreated time.Time
	xmuxReqs    int

	seqMu   sync.Mutex
	nextSeq uint64
	h2wf    *H2WFShaper

	closed    chan struct{}
	closeOnce sync.Once
}

// Dial establishes a Helix-XHTTP Split-HTTP carrier leg (stream-down GET + pipelined packet-up POSTs).
func Dial(ctx context.Context, opts DialOptions) (io.ReadWriteCloser, error) {
	if strings.TrimSpace(opts.UploadHost) == "" {
		return nil, errors.New("xhttp: UploadHost is required")
	}
	bp := strings.TrimRight(strings.TrimSpace(opts.BasePath), "/")
	if bp == "" {
		bp = DefaultBasePath
	}
	if !strings.HasPrefix(bp, "/") {
		bp = "/" + bp
	}
	upHost := strings.TrimSpace(opts.UploadHost)
	downHost := strings.TrimSpace(opts.DownloadHost)
	if downHost == "" {
		downHost = upHost
	}
	upSNI := strings.TrimSpace(opts.SNI)
	if upSNI == "" {
		if h, _, err := net.SplitHostPort(upHost); err == nil {
			upSNI = h
		} else {
			upSNI = upHost
		}
	}
	downSNI := strings.TrimSpace(opts.DownSNI)
	if downSNI == "" {
		if downHost == upHost {
			downSNI = upSNI
		} else if h, _, err := net.SplitHostPort(downHost); err == nil {
			downSNI = h
		} else {
			downSNI = downHost
		}
	}
	scheme := "https"
	if opts.UsePlainHTTP {
		scheme = "http"
	}

	var sidRaw [16]byte
	if _, err := rand.Read(sidRaw[:]); err != nil {
		return nil, err
	}
	sidHex := hex.EncodeToString(sidRaw[:])

	upCli, upClose := makeChromeUTLSHTTPClient(opts, upSNI)
	downCli, downClose := makeChromeUTLSHTTPClient(opts, downSNI)

	// Open long-lived stream-down GET request first so server can start streaming HLX9 responses immediately!
	downCtx, downCancel := context.WithCancel(context.Background())
	getURL := fmt.Sprintf("%s://%s%s/s/%s?p=%s", scheme, downHost, bp, sidHex, randomPaddingQuery())
	req, err := http.NewRequestWithContext(downCtx, http.MethodGet, getURL, nil)
	if err != nil {
		downCancel()
		upClose()
		downClose()
		return nil, err
	}
	if downSNI != "" {
		req.Host = downSNI
	}
	buildAuthHeaders(req.Header, sidHex, opts.PSK, opts.UserID, opts.MultiUserAuth, opts.ServerStaticPub, opts.AnonPQEpoch, opts.AnonPQEK)

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	type respRes struct {
		resp *http.Response
		err  error
	}
	rch := make(chan respRes, 1)
	go func() {
		resp, derr := downCli.Do(req)
		rch <- respRes{resp: resp, err: derr}
	}()

	var resp *http.Response
	timer := time.NewTimer(hsTimeout)
	select {
	case r := <-rch:
		timer.Stop()
		if r.err != nil {
			downCancel()
			upClose()
			downClose()
			return nil, fmt.Errorf("xhttp stream-down GET: %w", r.err)
		}
		resp = r.resp
	case <-timer.C:
		downCancel()
		upClose()
		downClose()
		return nil, errors.New("xhttp stream-down GET handshake timeout")
	case <-ctx.Done():
		timer.Stop()
		downCancel()
		upClose()
		downClose()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		downCancel()
		upClose()
		downClose()
		return nil, fmt.Errorf("xhttp stream-down unexpected HTTP %d", resp.StatusCode)
	}

	return &clientStream{
		opts:        opts,
		sidHex:      sidHex,
		basePath:    bp,
		scheme:      scheme,
		upHost:      upHost,
		downHost:    downHost,
		upSNI:       upSNI,
		downSNI:     downSNI,
		upClient:    upCli,
		upClose:     upClose,
		downClient:  downCli,
		downClose:   downClose,
		downBody:    resp.Body,
		downCancel:  downCancel,
		xmuxCreated: time.Now(),
		h2wf:        NewH2WFShaper(DefaultH2WFConfig()),
		closed:      make(chan struct{}),
	}, nil
}

func (c *clientStream) getUploadClient() *http.Client {
	c.xmuxMu.Lock()
	defer c.xmuxMu.Unlock()
	c.xmuxReqs++
	if c.xmuxReqs >= defaultXMUXMaxReqs || time.Since(c.xmuxCreated) >= defaultXMUXMaxAge {
		oldClose := c.upClose
		c.upClient, c.upClose = makeChromeUTLSHTTPClient(c.opts, c.upSNI)
		c.xmuxCreated = time.Now()
		c.xmuxReqs = 0
		if oldClose != nil {
			go oldClose()
		}
	}
	return c.upClient
}

func (c *clientStream) Read(p []byte) (int, error) {
	return c.downBody.Read(p)
}

// Write splits outgoing bytes into short completed packet-up POST requests (<= 48 KiB each).
func (c *clientStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		select {
		case <-c.closed:
			return written, io.ErrClosedPipe
		default:
		}
		step := c.h2wf.NextUploadChunkSize(len(p)-written, defaultChunkBytes)
		if step <= 0 {
			step = defaultChunkBytes
		}
		end := written + step
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]

		c.seqMu.Lock()
		seq := c.nextSeq
		c.nextSeq++
		c.seqMu.Unlock()

		postURL := fmt.Sprintf("%s://%s%s/u/%s/%d?p=%s", c.scheme, c.upHost, c.basePath, c.sidHex, seq, randomPaddingQuery())
		pCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		req, err := http.NewRequestWithContext(pCtx, http.MethodPost, postURL, bytes.NewReader(chunk))
		if err != nil {
			cancel()
			return written, err
		}
		if c.upSNI != "" {
			req.Host = c.upSNI
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		buildAuthHeaders(req.Header, c.sidHex, c.opts.PSK, c.opts.UserID, c.opts.MultiUserAuth, c.opts.ServerStaticPub, c.opts.AnonPQEpoch, c.opts.AnonPQEK)

		cli := c.getUploadClient()
		resp, err := cli.Do(req)
		if err != nil {
			cancel()
			return written, fmt.Errorf("xhttp packet-up POST seq=%d: %w", seq, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			return written, fmt.Errorf("xhttp packet-up POST seq=%d HTTP %d", seq, resp.StatusCode)
		}
		written = end
	}
	return written, nil
}

func (c *clientStream) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.downCancel != nil {
			c.downCancel()
		}
		if c.downBody != nil {
			_ = c.downBody.Close()
		}
		c.xmuxMu.Lock()
		uc := c.upClose
		c.xmuxMu.Unlock()
		if uc != nil {
			uc()
		}
		if c.downClose != nil {
			c.downClose()
		}
	})
	return nil
}
