package xhttp_carrier

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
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
	defaultDownWriteDL     = 15 * time.Second // R2-NC-11: bounded H2 downlink Write/Flush deadline
	defaultPostReadDL      = 15 * time.Second // R2-NC-20: bounded POST /u/ r.Body read deadline
	maxInFlightPostsGlobal = 512              // R2-NC-20: cap concurrent POST /u/ body reads
	maxInFlightPostsUser   = 32               // R2-NC-20: per-user concurrent POST /u/ cap
	defaultAuthMaxSkewSec  = 120
	defaultXMUXMaxReqs     = 192
	defaultXMUXMaxAge      = 60 * time.Second
)

// ServerOptions configures the Helix-XHTTP server handler.
type ServerOptions struct {
	BasePath             string                              // URL prefix (default "/api/v2/xhttp")
	ServerStaticPub      []byte                              // 32B server static pubkey for O(1) masked-UserID unmasking
	ServerStaticPriv     *ecdh.PrivateKey                    // Optional server static X25519 private key for R4-wire PQ Bearer auth
	PrevServerStaticPub  []byte                              // Optional previous 32B server static pubkey during key rotation (CR-11)
	PrevServerStaticPriv *ecdh.PrivateKey                    // Optional previous server static X25519 private key during key rotation (CR-11)
	AnonPQRing           *helix_crypto.AnonPQKeyRing         // Optional epoch-rotated ML-KEM-768 ring for R4-wire PQ Bearer auth
	RequireR4            bool                                // Reject legacy non-R4 Bearer tokens when AnonPQRing is enabled (TR-10)
	RequireActionBinding bool                                // Reject legacy v1 tokens lacking Method/route/seq binding (TR-10)
	UserLookup           func(userID [8]byte) (string, bool) // Optional O(1) per-user secret lookup
	CoverHandler         http.Handler                        // Cover site served to unauthenticated probes/scanners
	ReplayCache          *fep.ReplayCache                    // Optional shared ReplayCache (checked strictly AFTER MAC)
	MaxSessions          int
	SessionIdle          time.Duration
}

// Server implements the server side of Helix-XHTTP (mount on http.ServeMux or behind Caddy/Nginx/Cloudflare).
type Server struct {
	psk                  string
	basePath             string
	serverStaticPub      []byte
	serverStaticPriv     *ecdh.PrivateKey
	prevServerStaticPub  []byte
	prevServerStaticPriv *ecdh.PrivateKey
	anonPQRing           *helix_crypto.AnonPQKeyRing
	requireR4            bool
	requireActionBinding bool
	dummySecret          string
	userLookup           func([8]byte) (string, bool)
	cover                http.Handler
	rc                   *fep.ReplayCache
	maxSessions          int
	sessionIdle          time.Duration
	onStream             func(io.ReadWriteCloser)

	mu         sync.Mutex
	sessions   map[string]*serverSession
	postSem    chan struct{}
	postMu     sync.Mutex
	postByUser map[[8]byte]int
	closed     chan struct{}
	closeOnce  sync.Once

	SessionsTotal atomic.Int64
	PostsHandled  atomic.Int64
	R4AuthTotal   atomic.Int64
}

type serverSession struct {
	sidHex     string
	userID     [8]byte
	userSecret string
	hasUser    bool

	upMu         sync.Mutex
	upCond       *sync.Cond
	upNext       uint64
	upOOO        map[uint64][]byte
	upOOOBytes   int
	upBuf        bytes.Buffer
	upClosed     bool
	readDeadline atomic.Int64
	readTimer    *time.Timer

	// R2-NC-11: ctrlMu protects downCtrl/downCancel/ctrlClosed and is NEVER held across blocking I/O,
	// so Close() can call SetWriteDeadline(time.Unix(1,0)) BEFORE acquiring downMu!
	ctrlMu        sync.Mutex
	downCtrl      *http.ResponseController
	downCancel    context.CancelFunc
	ctrlClosed    bool
	writeDeadline atomic.Int64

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

// drainUpOOOLocked moves any contiguous out-of-order chunks starting at s.upNext into s.upBuf
// whenever buffer headroom permits (TR-09: prevents stranded upOOO[upNext] upload deadlocks).
func (s *serverSession) drainUpOOOLocked() bool {
	drained := false
	for {
		nxt, ok := s.upOOO[s.upNext]
		if !ok {
			break
		}
		if s.upBuf.Len() > 0 && s.upBuf.Len()+len(nxt) > defaultMaxPipeBytes {
			break
		}
		delete(s.upOOO, s.upNext)
		s.upOOOBytes -= len(nxt)
		if s.upOOOBytes < 0 {
			s.upOOOBytes = 0
		}
		_, _ = s.upBuf.Write(nxt)
		s.upNext++
		drained = true
	}
	return drained
}

func (s *serverSession) pushUpload(seq uint64, body []byte) error {
	// XV-NC-01: Ignore 0-byte POST /u/ bodies before refreshing s.lastActUnix so stalled
	// pre-handshake sessions cannot keep themselves alive indefinitely without sending data.
	if len(body) == 0 {
		return nil
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if s.upClosed {
		return io.ErrClosedPipe
	}
	s.lastActUnix.Store(time.Now().Unix())
	s.drainUpOOOLocked()
	if seq < s.upNext {
		return nil // duplicate POST retry -> idempotent 200 OK
	}
	if seq == s.upNext {
		if s.upBuf.Len() > 0 && s.upBuf.Len()+len(body) > defaultMaxPipeBytes {
			return errors.New("xhttp upload buffer full")
		}
		_, _ = s.upBuf.Write(body)
		s.upNext++
		s.drainUpOOOLocked()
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

func (s *serverSession) SetReadDeadline(t time.Time) error {
	s.upMu.Lock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if t.IsZero() {
		s.readDeadline.Store(0)
	} else {
		s.readDeadline.Store(t.UnixNano())
		d := time.Until(t)
		if d <= 0 {
			s.upCond.Broadcast()
		} else {
			s.readTimer = time.AfterFunc(d, func() {
				s.upMu.Lock()
				s.upCond.Broadcast()
				s.upMu.Unlock()
			})
		}
	}
	s.upMu.Unlock()
	return nil
}

func (s *serverSession) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	s.ctrlMu.Lock()
	if !s.ctrlClosed && s.downCtrl != nil {
		_ = s.downCtrl.SetWriteDeadline(t)
	}
	s.ctrlMu.Unlock()
	return nil
}

func (s *serverSession) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *serverSession) Read(p []byte) (int, error) {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	s.drainUpOOOLocked()
	for s.upBuf.Len() == 0 {
		if dl := s.readDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
			return 0, os.ErrDeadlineExceeded
		}
		if s.upClosed {
			return 0, io.EOF
		}
		s.upCond.Wait()
		s.drainUpOOOLocked()
	}
	n, err := s.upBuf.Read(p)
	// TR-09: Immediately promote any waiting in-order upOOO chunks once upBuf frees space.
	if s.drainUpOOOLocked() {
		s.upCond.Broadcast()
	}
	if n > 0 {
		s.lastActUnix.Store(time.Now().Unix())
	}
	return n, err
}

func (s *serverSession) attachDownlink(w http.ResponseWriter, fl http.Flusher, downCancel context.CancelFunc) bool {
	s.downMu.Lock()
	if s.downClosed || s.downWriter != nil {
		s.downMu.Unlock()
		return false
	}
	s.ctrlMu.Lock()
	if s.ctrlClosed {
		s.ctrlMu.Unlock()
		s.downMu.Unlock()
		return false
	}
	s.downCtrl = http.NewResponseController(w)
	s.downCancel = downCancel
	s.ctrlMu.Unlock()

	s.downWriter = w
	s.downFlush = fl
	close(s.downReady)
	s.downMu.Unlock()
	return true
}

func (s *serverSession) detachDownlink() {
	_ = s.Close()
	// Fence any in-flight Write() before clearing downCtrl and returning w to net/http2.
	s.downMu.Lock()
	s.downWriter = nil
	s.downFlush = nil
	s.downMu.Unlock()

	s.ctrlMu.Lock()
	s.downCtrl = nil
	s.downCancel = nil
	s.ctrlMu.Unlock()
}

func (s *serverSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// TR-17: Fast-path avoids per-Write time.After allocation once downReady is closed;
	// cold-path uses an explicitly stopped timer respecting any writeDeadline.
	select {
	case <-s.downReady:
	default:
		waitDur := 8 * time.Second
		if dl := s.writeDeadline.Load(); dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			if rem < waitDur {
				waitDur = rem
			}
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-s.downReady:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-s.downDone:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return 0, io.ErrClosedPipe
		case <-timer.C:
			if dl := s.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
				return 0, os.ErrDeadlineExceeded
			}
			return 0, errors.New("xhttp downlink stream timeout")
		}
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
		// R2-NC-11: Apply bounded write deadline via ResponseController before blocking H2 Write/Flush.
		s.ctrlMu.Lock()
		if s.ctrlClosed {
			s.ctrlMu.Unlock()
			return off, io.ErrClosedPipe
		}
		if s.downCtrl != nil {
			dl := time.Now().Add(defaultDownWriteDL)
			if wdl := s.writeDeadline.Load(); wdl > 0 {
				userDL := time.Unix(0, wdl)
				if userDL.Before(dl) {
					dl = userDL
				}
			}
			_ = s.downCtrl.SetWriteDeadline(dl)
		}
		s.ctrlMu.Unlock()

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
			dt := time.NewTimer(delay)
			select {
			case <-dt.C:
			case <-s.downDone:
				if !dt.Stop() {
					select {
					case <-dt.C:
					default:
					}
				}
				return off, io.ErrClosedPipe
			}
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
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		s.upCond.Broadcast()
		s.upMu.Unlock()

		// R2-NC-11: Abort any H2 zero-window blocked Write/Flush BEFORE acquiring downMu
		// so Close()/gcLoop/KickUser/OnRevoke/Server.Close() can NEVER deadlock!
		s.ctrlMu.Lock()
		s.ctrlClosed = true
		if s.downCtrl != nil {
			_ = s.downCtrl.SetWriteDeadline(time.Unix(1, 0))
		}
		cancel := s.downCancel
		s.ctrlMu.Unlock()
		if cancel != nil {
			cancel()
		}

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
	var dummyRaw [32]byte
	_, _ = rand.Read(dummyRaw[:])
	prevPub := append([]byte(nil), opts.PrevServerStaticPub...)
	if len(prevPub) != 32 && opts.PrevServerStaticPriv != nil {
		prevPub = append([]byte(nil), opts.PrevServerStaticPriv.PublicKey().Bytes()...)
	}
	s := &Server{
		psk:                  psk,
		basePath:             bp,
		serverStaticPub:      append([]byte(nil), opts.ServerStaticPub...),
		serverStaticPriv:     opts.ServerStaticPriv,
		prevServerStaticPub:  prevPub,
		prevServerStaticPriv: opts.PrevServerStaticPriv,
		anonPQRing:           opts.AnonPQRing,
		requireR4:            opts.RequireR4,
		requireActionBinding: opts.RequireActionBinding,
		dummySecret:          hex.EncodeToString(dummyRaw[:]),
		userLookup:           opts.UserLookup,
		cover:                cover,
		rc:                   rc,
		maxSessions:          maxSess,
		sessionIdle:          idle,
		onStream:             onStream,
		sessions:             make(map[string]*serverSession),
		postSem:              make(chan struct{}, maxInFlightPostsGlobal),
		postByUser:           make(map[[8]byte]int),
		closed:               make(chan struct{}),
	}
	go s.gcLoop()
	return s
}

// KickUser immediately terminates all active XHTTP sessions belonging to uid (XV-CP-02).
func (s *Server) KickUser(uid [8]byte) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	var kicked []*serverSession
	for id, ss := range s.sessions {
		if ss.hasUser && ss.userID == uid {
			kicked = append(kicked, ss)
			delete(s.sessions, id)
		}
	}
	s.mu.Unlock()
	for _, ss := range kicked {
		_ = ss.Close()
	}
	return len(kicked)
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

// computeXHTTPMACV2 binds r.Method, route (/s/ vs /u/), and upload seq via action into the MAC (TR-10).
func computeXHTTPMACV2(secret, sidHex string, ts int64, nonceHex, encUIDHex, action string) string {
	sk := blake3.Sum256([]byte("helix-xhttp-key-v80:" + secret))
	h := blake3.New(32, sk[:])
	_, _ = h.Write([]byte("helix-xhttp-mac-v82:"))
	_, _ = h.Write([]byte(action))
	_, _ = h.Write([]byte(":"))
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

// computeXHTTPR4NonceV2 binds r.Method, route (/s/ vs /u/), and seq via action into the R4 PQ nonce (TR-10).
func computeXHTTPR4NonceV2(sidHex string, ts int64, nonceHex, action string) [32]byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("helix-xhttp-r4-nonce-v83:"))
	_, _ = h.Write([]byte(action))
	_, _ = h.Write([]byte(":"))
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
	buildAuthHeadersForAction(hdr, "", sidHex, secret, userID, multiUser, spub, anonPQEpoch, anonPQEK)
}

func buildAuthHeadersForAction(hdr http.Header, action, sidHex, secret string, userID [8]byte, multiUser bool, spub []byte, anonPQEpoch uint64, anonPQEK []byte) {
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
					var r4Nonce [32]byte
					prefix := "r4."
					if action != "" {
						r4Nonce = computeXHTTPR4NonceV2(sidHex, ts, nonceHex, action)
						prefix = "r4v2."
					} else {
						r4Nonce = computeXHTTPR4Nonce(sidHex, ts, nonceHex)
					}
					if pqID, err := helix_crypto.SealAnonymousAKEMIdentityPQ(
						userID, []byte(secret), ephemSS, cliX.PublicKey().Bytes(), spub,
						anonPQEpoch, anonPQEK, r4Nonce[:],
					); err == nil {
						if wire, err := helix_crypto.MarshalPQMaskedIdentityWithPub(pqID, cliX.PublicKey().Bytes()); err == nil {
							tok = prefix + base64.RawURLEncoding.EncodeToString(wire)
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
			if action != "" {
				mac := computeXHTTPMACV2(secret, sidHex, ts, nonceHex, encUIDHex, action)
				tok = "v2." + encUIDHex + "." + mac
			} else {
				mac := computeXHTTPMAC(secret, sidHex, ts, nonceHex, encUIDHex)
				tok = encUIDHex + "." + mac
			}
		} else {
			if action != "" {
				tok = "v2." + computeXHTTPMACV2(secret, sidHex, ts, nonceHex, "", action)
			} else {
				tok = computeXHTTPMAC(secret, sidHex, ts, nonceHex, "")
			}
		}
	}

	// Standard browser-like headers (zero X-Aether-* headers!)
	hdr.Set("Authorization", "Bearer "+tok)
	hdr.Set("X-Request-Id", nonceHex[0:8]+"-"+nonceHex[8:12]+"-"+nonceHex[12:16]+"-"+nonceHex[16:20]+"-"+nonceHex[20:32])
	hdr.Set("Cookie", fmt.Sprintf("__Host-xts=%d; pref=%s", ts, nonceHex[:6]))
	hdr.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	hdr.Set("Accept", "*/*")
}

func (s *Server) openR4Token(b64Wire string, r4Nonce [32]byte) ([8]byte, string, bool) {
	rawWire, berr := base64.RawURLEncoding.DecodeString(b64Wire)
	if berr != nil {
		return [8]byte{}, "", false
	}
	pqID, ephemPubBytes, perr := helix_crypto.UnmarshalPQMaskedIdentityWithPub(rawWire)
	if perr != nil {
		return [8]byte{}, "", false
	}
	ephemPub, eerr := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if eerr != nil {
		return [8]byte{}, "", false
	}
	tryKey := func(priv *ecdh.PrivateKey, pub []byte) ([8]byte, string, bool) {
		if priv == nil || len(pub) != 32 {
			return [8]byte{}, "", false
		}
		ephemSS, derr := priv.ECDH(ephemPub)
		if derr != nil {
			return [8]byte{}, "", false
		}
		defer clear(ephemSS)
		var resolvedSec string
		gotUID, valid := helix_crypto.OpenAnonymousAKEMIdentityPQ(
			pqID, s.anonPQRing, ephemSS, ephemPubBytes, pub, r4Nonce[:],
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
			return [8]byte{}, "", false
		}
		return gotUID, resolvedSec, true
	}
	if uid, sec, ok := tryKey(s.serverStaticPriv, s.serverStaticPub); ok {
		return uid, sec, true
	}
	// CR-11: Dual-key grace fallback using PrevServerStaticPriv during server static key rotation.
	if s.prevServerStaticPriv != nil {
		return tryKey(s.prevServerStaticPriv, s.prevServerStaticPub)
	}
	return [8]byte{}, "", false
}

func (s *Server) verifyMaskedUserMAC(encUIDHex, gotMAC, sidHex string, ts int64, nonceHex, action string, v2 bool) ([8]byte, string, bool) {
	encBytes, derr := hex.DecodeString(encUIDHex)
	if derr != nil || len(encBytes) != 8 {
		return [8]byte{}, "", false
	}
	checkWithPub := func(spub []byte) ([8]byte, string, bool) {
		var candUID [8]byte
		mask := computeXHTTPUserMask(spub, sidHex, nonceHex)
		for i := 0; i < 8; i++ {
			candUID[i] = encBytes[i] ^ mask[i]
		}
		sec, found := s.userLookup(candUID)
		// CR-07: Always run constant-time MAC computation even on unknown UID to close timing oracle!
		useSec := sec
		if !found || useSec == "" {
			useSec = s.dummySecret
		}
		var wantMAC string
		if v2 {
			wantMAC = computeXHTTPMACV2(useSec, sidHex, ts, nonceHex, encUIDHex, action)
		} else {
			wantMAC = computeXHTTPMAC(useSec, sidHex, ts, nonceHex, encUIDHex)
		}
		match := subtle.ConstantTimeCompare([]byte(gotMAC), []byte(wantMAC)) == 1
		if !found || sec == "" || !match {
			return [8]byte{}, "", false
		}
		return candUID, sec, true
	}
	if uid, sec, ok := checkWithPub(s.serverStaticPub); ok {
		return uid, sec, true
	}
	if len(s.prevServerStaticPub) == 32 {
		return checkWithPub(s.prevServerStaticPub)
	}
	return [8]byte{}, "", false
}

func (s *Server) authenticateRequest(r *http.Request, sidHex, action string) (uid [8]byte, secret string, hasUser bool, ok bool) {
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
	if err != nil || ts <= 0 {
		return uid, "", false, false
	}
	diff := time.Now().Unix() - ts
	if diff < -defaultAuthMaxSkewSec || diff > defaultAuthMaxSkewSec {
		return uid, "", false, false
	}

	isR4Auth := false
	const rawR4B64Len = 1536 // RawURLEncoding(1152B PQMaskedIdentityWithPub)
	if strings.HasPrefix(tok, "r4v2.") && len(tok) == 5+rawR4B64Len && s.anonPQRing != nil && (s.serverStaticPriv != nil || s.prevServerStaticPriv != nil) && s.userLookup != nil {
		r4Nonce := computeXHTTPR4NonceV2(sidHex, ts, nonceHex, action)
		gotUID, resolvedSec, valid := s.openR4Token(tok[5:], r4Nonce)
		if !valid {
			return [8]byte{}, "", false, false
		}
		uid = gotUID
		secret = resolvedSec
		hasUser = true
		isR4Auth = true
	} else if !s.requireActionBinding && strings.HasPrefix(tok, "r4.") && len(tok) == 3+rawR4B64Len && s.anonPQRing != nil && (s.serverStaticPriv != nil || s.prevServerStaticPriv != nil) && s.userLookup != nil {
		r4Nonce := computeXHTTPR4Nonce(sidHex, ts, nonceHex)
		gotUID, resolvedSec, valid := s.openR4Token(tok[3:], r4Nonce)
		if !valid {
			return [8]byte{}, "", false, false
		}
		uid = gotUID
		secret = resolvedSec
		hasUser = true
		isR4Auth = true
	} else if s.requireR4 {
		// TR-10: RequireR4 blocks fallback to CDN-unmaskable encUIDHex.MAC or legacy PSK tokens!
		return [8]byte{}, "", false, false
	} else if strings.HasPrefix(tok, "v2.") {
		rest := tok[3:]
		if dot := strings.IndexByte(rest, '.'); dot == 16 && s.userLookup != nil {
			gotUID, resolvedSec, valid := s.verifyMaskedUserMAC(rest[:16], rest[17:], sidHex, ts, nonceHex, action, true)
			if !valid {
				return [8]byte{}, "", false, false
			}
			uid = gotUID
			secret = resolvedSec
			hasUser = true
		} else {
			if s.psk == "" {
				return uid, "", false, false
			}
			wantMAC := computeXHTTPMACV2(s.psk, sidHex, ts, nonceHex, "", action)
			if subtle.ConstantTimeCompare([]byte(rest), []byte(wantMAC)) != 1 {
				return uid, "", false, false
			}
			secret = s.psk
		}
	} else if !s.requireActionBinding {
		if dot := strings.IndexByte(tok, '.'); dot == 16 && s.userLookup != nil {
			gotUID, resolvedSec, valid := s.verifyMaskedUserMAC(tok[:16], tok[17:], sidHex, ts, nonceHex, "", false)
			if !valid {
				return [8]byte{}, "", false, false
			}
			uid = gotUID
			secret = resolvedSec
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
	} else {
		return [8]byte{}, "", false, false
	}

	// AUD-04 + CR-08: Scoped timestamped ReplayCache updated strictly AFTER MAC/R4 authentication succeeds!
	if s.rc != nil {
		var rkey [16]byte
		copy(rkey[:], nb)
		scopeKey := ""
		if hasUser {
			scopeKey = "u:" + hex.EncodeToString(uid[:])
		} else if h, _, herr := net.SplitHostPort(r.RemoteAddr); herr == nil && h != "" {
			scopeKey = "ip:" + h
		} else if r.RemoteAddr != "" {
			scopeKey = "ip:" + r.RemoteAddr
		} else {
			scopeKey = "s:" + sidHex[:16]
		}
		if !s.rc.CheckAndAddScoped(scopeKey, rkey, ts) {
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

func (s *Server) acquireInFlightPost(uid [8]byte, hasUser bool) bool {
	if hasUser {
		s.postMu.Lock()
		if s.postByUser[uid] >= maxInFlightPostsUser {
			s.postMu.Unlock()
			return false
		}
		s.postByUser[uid]++
		s.postMu.Unlock()
	}
	select {
	case s.postSem <- struct{}{}:
		return true
	default:
		if hasUser {
			s.postMu.Lock()
			if n := s.postByUser[uid] - 1; n <= 0 {
				delete(s.postByUser, uid)
			} else {
				s.postByUser[uid] = n
			}
			s.postMu.Unlock()
		}
		return false
	}
}

func (s *Server) releaseInFlightPost(uid [8]byte, hasUser bool) {
	<-s.postSem
	if hasUser {
		s.postMu.Lock()
		if n := s.postByUser[uid] - 1; n <= 0 {
			delete(s.postByUser, uid)
		} else {
			s.postByUser[uid] = n
		}
		s.postMu.Unlock()
	}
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
		uid, sec, hasUser, ok := s.authenticateRequest(r, sidHex, "GET:s")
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

		downCtx, downCancel := context.WithCancel(r.Context())
		defer downCancel()
		if !ss.attachDownlink(w, fl, downCancel) {
			return
		}
		defer ss.detachDownlink()
		// Keep GET response handler alive until session closes or client disconnects.
		select {
		case <-ss.downDone:
		case <-downCtx.Done():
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
		uid, sec, hasUser, ok := s.authenticateRequest(r, sidHex, "POST:u:"+strconv.FormatUint(seq, 10))
		if !ok {
			s.cover.ServeHTTP(w, r)
			return
		}
		// R2-NC-20: Bound concurrent in-flight POST /u/ body reads & enforce strict 15s read deadline!
		if !s.acquireInFlightPost(uid, hasUser) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		defer s.releaseInFlightPost(uid, hasUser)
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(defaultPostReadDL))
		body, rerr := io.ReadAll(io.LimitReader(r.Body, defaultMaxPostBytes+1))
		_ = rc.SetReadDeadline(time.Time{})
		if rerr != nil {
			http.Error(w, "request body read error", http.StatusRequestTimeout)
			return
		}
		if len(body) > defaultMaxPostBytes {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		// XV-NC-01: Ignore 0-byte POST /u/ bodies so attackers cannot pin sessions or refresh
		// lastActUnix indefinitely without delivering actual protocol payload bytes.
		if len(body) == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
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
	AnonPQProvider     func() (uint64, []byte, bool)                                     // Optional dynamic R4-wire epoch/EK provider (XV-CP-01)
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) // Optional custom TCP dialer
	InsecureSkipVerify bool                                                              // ONLY for local self-signed mock CDN tests (loopback-only)!
	UsePlainHTTP       bool                                                              // Optional plain HTTP/1.1 mode for local origin tests (loopback-only)!
	HandshakeTimeout   time.Duration                                                     // Default 10s
}

// ClientOptions is an alias for DialOptions for caller convenience.
type ClientOptions = DialOptions

func isLoopbackHost(addr string) bool {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func resolveAnonPQ(opts DialOptions) (uint64, []byte) {
	if opts.AnonPQProvider != nil {
		if ep, ek, ok := opts.AnonPQProvider(); ok && ep > 0 && len(ek) == mlkem.EncapsulationKeySize768 {
			return ep, ek
		}
		// R2-NC-21: When AnonPQProvider is set and returns ok==false (e.g. cleared after epoch eviction),
		// NEVER fall back to stale static opts.AnonPQEpoch/opts.AnonPQEK!
		return 0, nil
	}
	return opts.AnonPQEpoch, opts.AnonPQEK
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

func (tc *trackedConn) NetConn() net.Conn { return tc.Conn }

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
				target := dialAddr(addr)
				if !isLoopbackHost(target) {
					return nil, fmt.Errorf("xhttp: UsePlainHTTP refused for non-loopback host %q", target)
				}
				raw, err := dialBase(ctx, network, target)
				if err != nil {
					return nil, err
				}
				return track(raw)
			},
		}
		return &http.Client{Transport: tr}, func() { closeTracked(tr.CloseIdleConnections) }
	}

	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		target := dialAddr(addr)
		if opts.InsecureSkipVerify && !isLoopbackHost(target) {
			return nil, "", fmt.Errorf("xhttp: InsecureSkipVerify refused for non-loopback host %q", target)
		}
		raw, err := dialBase(ctx, network, target)
		if err != nil {
			return nil, "", err
		}
		targetSNI := sni
		if targetSNI == "" {
			targetSNI, _, _ = net.SplitHostPort(addr)
		}
		// Chrome 133 uTLS over WebPKI (disable ECH for Russian ISP compatibility while matching Chrome JA4!).
		uconn := utls.UClient(raw, &utls.Config{
			ServerName:                  targetSNI,
			InsecureSkipVerify:          opts.InsecureSkipVerify,
			NextProtos:                  []string{"h2", "http/1.1"},
			DynamicRecordSizingDisabled: true, // P0-2a: eliminates Go 1186*k+17 record-sizing fingerprint!
		}, utls.HelloChrome_133)
		if err := uconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, "", err
		}
		alpn := uconn.ConnectionState().NegotiatedProtocol
		tracked, err := track(reality.WrapNoCloseNotify(uconn))
		if err != nil {
			return nil, "", err
		}
		return tracked, alpn, nil
	}

	tr := newChromeH2RoundTripper(dialTLS)
	return &http.Client{Transport: tr}, func() {
		tr.CloseAll()
		closeTracked(tr.CloseIdleConnections)
	}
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
	xmuxClosed  bool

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
	// TR-11: Reject test-only InsecureSkipVerify / UsePlainHTTP on non-loopback targets.
	if opts.InsecureSkipVerify || opts.UsePlainHTTP {
		checkUp := upHost
		checkDown := downHost
		if ip := strings.TrimSpace(opts.DialIP); ip != "" {
			checkUp = ip
			checkDown = ip
		}
		if !isLoopbackHost(checkUp) || !isLoopbackHost(checkDown) {
			return nil, fmt.Errorf("xhttp: InsecureSkipVerify/UsePlainHTTP only permitted on loopback hosts (up=%q down=%q)", checkUp, checkDown)
		}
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
	pqEp, pqEK := resolveAnonPQ(opts)
	buildAuthHeadersForAction(req.Header, "GET:s", sidHex, opts.PSK, opts.UserID, opts.MultiUserAuth, opts.ServerStaticPub, pqEp, pqEK)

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
	// R2-NC-21: Validate Content-Type so 200 OK cover HTML (returned on auth/epoch/session rejection)
	// is immediately surfaced as an auth/epoch failure instead of accepted as an open tunnel!
	if ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))); !strings.HasPrefix(ct, "application/octet-stream") {
		_ = resp.Body.Close()
		downCancel()
		upClose()
		downClose()
		return nil, fmt.Errorf("xhttp stream-down rejected (unexpected content-type %q: cover/auth failure)", ct)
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
	if c.xmuxClosed {
		return nil
	}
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
		pqEp, pqEK := resolveAnonPQ(c.opts)
		buildAuthHeadersForAction(req.Header, "POST:u:"+strconv.FormatUint(seq, 10), c.sidHex, c.opts.PSK, c.opts.UserID, c.opts.MultiUserAuth, c.opts.ServerStaticPub, pqEp, pqEK)

		cli := c.getUploadClient()
		if cli == nil {
			cancel()
			return written, io.ErrClosedPipe
		}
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
		// R2-NC-21: Reject 200 OK cover HTML on POST /u/ so silently dropped uploads never advance nextSeq!
		if ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))); !strings.HasPrefix(ct, "application/json") {
			return written, fmt.Errorf("xhttp packet-up POST seq=%d rejected (unexpected content-type %q: cover/auth failure)", seq, ct)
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
		c.xmuxClosed = true
		uc := c.upClose
		c.upClose = nil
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
