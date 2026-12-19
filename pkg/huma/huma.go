package huma

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"proto-lab/pkg/common"
)

// Direction 1: Huma (Kamali & Barradas, NDSS 2026)
// "Huma: Censorship Circumvention via Web Protocol Tunneling with Deferred Traffic Replacement"
//
// Core mechanism:
//   - Server runs a genuine HTTPS cover website serving realistic static assets of fixed sizes.
//   - When an authenticated client sends an HTTP request k containing covert uplink bytes,
//     the server IMMEDIATELY (0ms upstream wait!) returns a response of the exact cover asset size:
//     either pure cover bytes OR previously buffered asynchronous downlink bytes from request k-1.
//   - Upstream dialing & I/O happen completely asynchronously in background goroutines!
//   - Result: Application-layer RTT observed on the wire equals local transport RTT (~0ms extra delay),
//     eliminating NDSS 2025 Cross-layer RTT discrepancies and active probing anomalies.

type coverResource struct {
	Path        string
	ContentType string
	Data        []byte
}

func makeCoverSite() map[string]coverResource {
	rng := mrand.New(mrand.NewSource(42))
	gen := func(n int) []byte {
		b := make([]byte, n)
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \n;{}()=.,-_"
		for i := range b {
			b[i] = chars[rng.Intn(len(chars))]
		}
		return b
	}
	res := []coverResource{
		{Path: "/", ContentType: "text/html; charset=utf-8", Data: gen(8192)},
		{Path: "/assets/app.bundle.js", ContentType: "application/javascript", Data: gen(32768)},
		{Path: "/assets/styles.css", ContentType: "text/css", Data: gen(12288)},
		{Path: "/api/v1/feed.json", ContentType: "application/json", Data: gen(16384)},
		{Path: "/media/hero.webp", ContentType: "image/webp", Data: gen(49152)},
	}
	m := make(map[string]coverResource, len(res))
	for _, r := range res {
		m[r.Path] = r
	}
	return m
}

var CoverPaths = []string{
	"/",
	"/assets/app.bundle.js",
	"/assets/styles.css",
	"/api/v1/feed.json",
	"/media/hero.webp",
}

type humaSession struct {
	id      string
	pipeW   *io.PipeWriter // feeds server-side HandleTunnelStream
	downMu  sync.Mutex
	downBuf []byte // asynchronous downlink queue populated by background goroutine
	closed  bool
}

type Server struct {
	aead     cipher.AEAD
	cover    map[string]coverResource
	mu       sync.Mutex
	sessions map[string]*humaSession
}

func NewServer(psk string) *Server {
	sum := sha256.Sum256([]byte("huma-ndss2026-" + psk))
	aead, _ := chacha20poly1305.New(sum[:])
	return &Server{
		aead:     aead,
		cover:    makeCoverSite(),
		sessions: make(map[string]*humaSession),
	}
}

func (s *Server) getOrCreateSession(sid string) *humaSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sid]; ok {
		return sess
	}
	pr, pw := io.Pipe()
	sess := &humaSession{
		id:    sid,
		pipeW: pw,
	}
	s.sessions[sid] = sess

	// Background goroutine runs the proxied target completely asynchronously from HTTP responses!
	go func() {
		stream := &humaServerStream{r: pr, sess: sess}
		common.HandleTunnelStream(stream)
		sess.downMu.Lock()
		sess.closed = true
		sess.downMu.Unlock()
	}()
	return sess
}

type humaServerStream struct {
	r    *io.PipeReader
	sess *humaSession
}

func (h *humaServerStream) Read(p []byte) (int, error) { return h.r.Read(p) }
func (h *humaServerStream) Write(p []byte) (int, error) {
	h.sess.downMu.Lock()
	h.sess.downBuf = append(h.sess.downBuf, p...)
	h.sess.downMu.Unlock()
	return len(p), nil
}
func (h *humaServerStream) Close() error { return h.r.Close() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	res, ok := s.cover[r.URL.Path]
	if !ok {
		res = s.cover["/"]
	}

	// Check if request carries an authenticated Huma covert cookie/token.
	// Unauthenticated requests & active probes get 100% genuine unmodified web content!
	tok := r.Header.Get("X-Request-Trace")
	if tok == "" {
		w.Header().Set("Content-Type", res.ContentType)
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.Data)
		return
	}

	rawTok, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(rawTok) < 12+chacha20poly1305.Overhead {
		// Invalid probe -> return normal unmodified cover page!
		w.Header().Set("Content-Type", res.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.Data)
		return
	}
	plainTok, err := s.aead.Open(nil, rawTok[:12], rawTok[12:], nil)
	if err != nil || len(plainTok) < 8 {
		w.Header().Set("Content-Type", res.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.Data)
		return
	}
	sid := hex.EncodeToString(plainTok[:8])
	sess := s.getOrCreateSession(sid)

	// Extract optional covert uplink payload from POST body (if present) and feed asynchronously!
	if r.Method == http.MethodPost && r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if len(body) > 12+chacha20poly1305.Overhead {
			if up, err := s.aead.Open(nil, body[:12], body[12:], []byte(sid)); err == nil && len(up) > 0 {
				go func(data []byte) {
					_, _ = sess.pipeW.Write(data)
				}(up)
			}
		}
	}

	// DEFERRED TRAFFIC REPLACEMENT (NDSS 2026):
	// DO NOT WAIT for upstream target! Immediately pop whatever is ALREADY buffered from prior turns,
	// encrypt and pad it to the EXACT length of the cover resource `res.Data`!
	maxPayload := len(res.Data) - (12 + 4 + chacha20poly1305.Overhead)
	var chunk []byte
	var eofFlag byte
	sess.downMu.Lock()
	if len(sess.downBuf) > 0 {
		n := len(sess.downBuf)
		if n > maxPayload {
			n = maxPayload
		}
		chunk = append([]byte(nil), sess.downBuf[:n]...)
		sess.downBuf = sess.downBuf[n:]
	}
	if sess.closed && len(sess.downBuf) == 0 {
		eofFlag = 1
	}
	sess.downMu.Unlock()

	// Build exact-size replacement response matching len(res.Data)!
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	plainSize := len(res.Data) - 12 - chacha20poly1305.Overhead
	plain := make([]byte, plainSize)
	plain[0] = eofFlag
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(chunk)))
	copy(plain[4:4+len(chunk)], chunk)
	// Fill remaining bytes with cover bytes
	if 4+len(chunk) < len(plain) {
		copy(plain[4+len(chunk):], res.Data[:len(plain)-(4+len(chunk))])
	}
	ct := s.aead.Seal(nonce, nonce, plain, []byte(sid))

	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func ListenAndServe(addr string, cert tls.Certificate, psk string) (*http.Server, net.Listener, error) {
	srv := NewServer(psk)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, nil, err
	}
	httpSrv := &http.Server{Handler: srv}
	go func() { _ = httpSrv.Serve(ln) }()
	return httpSrv, ln, nil
}

// ClientStream implements net.Conn-like ReadWriteCloser over Huma Deferred Traffic Replacement.
type ClientStream struct {
	baseURL string
	client  *http.Client
	aead    cipher.AEAD
	sid     string
	sidRaw  []byte

	upMu     sync.Mutex
	upQueue  []byte
	downMu   sync.Mutex
	downBuf  []byte
	downCond *sync.Cond
	eof      bool
	closed   chan struct{}
	once     sync.Once
	rng      *mrand.Rand

	// Telemetry
	RequestsSent int64
	CoverBytesRx int64
	RealBytesRx  int64
}

func DialClient(baseURL, psk string, tlsCfg *tls.Config) *ClientStream {
	sum := sha256.Sum256([]byte("huma-ndss2026-" + psk))
	aead, _ := chacha20poly1305.New(sum[:])
	sidRaw := make([]byte, 8)
	_, _ = rand.Read(sidRaw)

	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		MaxIdleConns:      4,
	}
	cs := &ClientStream{
		baseURL: baseURL,
		client:  &http.Client{Transport: tr, Timeout: 15 * time.Second},
		aead:    aead,
		sidRaw:  sidRaw,
		sid:     hex.EncodeToString(sidRaw),
		closed:  make(chan struct{}),
		rng:     mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}
	cs.downCond = sync.NewCond(&cs.downMu)
	go cs.overtBrowsingLoop()
	return cs
}

func (c *ClientStream) makeAuthHeader() string {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ct := c.aead.Seal(nonce, nonce, c.sidRaw, nil)
	return base64.RawURLEncoding.EncodeToString(ct)
}

// overtBrowsingLoop simulates realistic web browsing cadence, piggybacking queued uplink bytes
// and harvesting deferred downlink bytes from each cover resource fetch!
func (c *ClientStream) overtBrowsingLoop() {
	idx := 0
	for {
		select {
		case <-c.closed:
			return
		default:
		}
		path := CoverPaths[idx%len(CoverPaths)]
		idx++

		c.upMu.Lock()
		var up []byte
		if len(c.upQueue) > 0 {
			n := len(c.upQueue)
			if n > 16384 {
				n = 16384
			}
			up = append([]byte(nil), c.upQueue[:n]...)
			c.upQueue = c.upQueue[n:]
		}
		c.upMu.Unlock()

		var req *http.Request
		var err error
		if len(up) > 0 {
			nonce := make([]byte, 12)
			_, _ = rand.Read(nonce)
			ct := c.aead.Seal(nonce, nonce, up, []byte(c.sid))
			req, err = http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(ct))
		} else {
			req, err = http.NewRequest(http.MethodGet, c.baseURL+path, nil)
		}
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("X-Request-Trace", c.makeAuthHeader())

		resp, err := c.client.Do(req)
		if err != nil {
			c.downMu.Lock()
			c.eof = true
			c.downCond.Broadcast()
			c.downMu.Unlock()
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		c.RequestsSent++
		c.CoverBytesRx += int64(len(body))

		if len(body) > 12+chacha20poly1305.Overhead {
			if plain, err := c.aead.Open(nil, body[:12], body[12:], []byte(c.sid)); err == nil && len(plain) >= 4 {
				eofFlag := plain[0]
				payLen := int(binary.BigEndian.Uint16(plain[1:3]))
				c.downMu.Lock()
				if payLen > 0 && 4+payLen <= len(plain) {
					c.downBuf = append(c.downBuf, plain[4:4+payLen]...)
					c.RealBytesRx += int64(payLen)
				}
				if eofFlag == 1 {
					c.eof = true
				}
				c.downCond.Broadcast()
				c.downMu.Unlock()
				if eofFlag == 1 {
					return
				}
			}
		}

		// Realistic short overt browsing inter-request pacing (25-90ms)
		delay := time.Duration(25+c.rng.Intn(65)) * time.Millisecond
		select {
		case <-c.closed:
			return
		case <-time.After(delay):
		}
	}
}

func (c *ClientStream) Write(p []byte) (int, error) {
	c.upMu.Lock()
	c.upQueue = append(c.upQueue, p...)
	c.upMu.Unlock()
	return len(p), nil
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
	c.downBuf = c.downBuf[n:]
	return n, nil
}

func (c *ClientStream) Close() error {
	c.once.Do(func() {
		close(c.closed)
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

var _ fmt.Stringer = nil
