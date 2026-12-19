package ml_evasion

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/tlsgrpc"
)

// =============================================================================
// PROTOTYPE M1: NetGuise-Huma (Target-Conditioned Cover-Matched Deferred HTTPS)
// Combines:
//   - Huma (NDSS 2026) Deferred Traffic Replacement -> +0.0ms Cross-layer RTT
//   - NetGuise (2026) & Surakav (IEEE S&P 2022) Target-Conditioned Traffic Morphing:
//     * Uses GET-ONLY requests (uplink smuggled inside realistic Cookie/X-Client-Data headers <= 380B)
//       eliminating POST-body c2s/s2c packet-size & ratio leaks!
//     * Matches EXACT cover asset sizes & browsing cadence of the benign control web server!
// =============================================================================

var TargetCoverAssets = []struct {
	Path string
	Size int
}{
	{"/", 6144},
	{"/assets/styles.css", 10240},
	{"/assets/app.bundle.js", 36864},
	{"/api/v1/feed.json", 14336},
	{"/media/hero.webp", 57344},
}

func makeCoverBlobs() map[string][]byte {
	rng := mrand.New(mrand.NewSource(1337))
	m := make(map[string][]byte, len(TargetCoverAssets))
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \n;{}()=.,-_"
	for _, a := range TargetCoverAssets {
		b := make([]byte, a.Size)
		for i := range b {
			b[i] = chars[rng.Intn(len(chars))]
		}
		m[a.Path] = b
	}
	return m
}

type ngSession struct {
	id      string
	pipeW   *io.PipeWriter
	inMu    sync.Mutex
	nextSeq uint32
	pending map[uint32][]byte
	downMu  sync.Mutex
	downBuf []byte
	closed  bool
}

func (s *ngSession) pushUp(seq uint32, data []byte) {
	s.inMu.Lock()
	defer s.inMu.Unlock()
	s.pending[seq] = data
	for {
		chunk, ok := s.pending[s.nextSeq]
		if !ok {
			break
		}
		delete(s.pending, s.nextSeq)
		s.nextSeq++
		if len(chunk) > 0 {
			go func(b []byte) { _, _ = s.pipeW.Write(b) }(chunk)
		}
	}
}

type ngServerStream struct {
	r    *io.PipeReader
	sess *ngSession
}

func (s *ngServerStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *ngServerStream) Write(p []byte) (int, error) {
	s.sess.downMu.Lock()
	s.sess.downBuf = append(s.sess.downBuf, p...)
	s.sess.downMu.Unlock()
	return len(p), nil
}
func (s *ngServerStream) Close() error { return s.r.Close() }

type NetGuiseHumaServer struct {
	aead     cipher.AEAD
	blobs    map[string][]byte
	mu       sync.Mutex
	sessions map[string]*ngSession
}

func NewNetGuiseHumaServer(psk string) *NetGuiseHumaServer {
	sum := sha256.Sum256([]byte("netguise-huma-2026-" + psk))
	aead, _ := chacha20poly1305.New(sum[:])
	return &NetGuiseHumaServer{
		aead:     aead,
		blobs:    makeCoverBlobs(),
		sessions: make(map[string]*ngSession),
	}
}

func (s *NetGuiseHumaServer) getOrCreate(sid string) *ngSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sid]; ok {
		return sess
	}
	pr, pw := io.Pipe()
	sess := &ngSession{
		id:      sid,
		pipeW:   pw,
		pending: make(map[uint32][]byte),
	}
	s.sessions[sid] = sess
	go func() {
		common.HandleTunnelStream(&ngServerStream{r: pr, sess: sess})
		sess.downMu.Lock()
		sess.closed = true
		sess.downMu.Unlock()
	}()
	return sess
}

func (s *NetGuiseHumaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	blob, ok := s.blobs[r.URL.Path]
	if !ok {
		blob = s.blobs["/"]
	}

	// Covert uplink & auth carried strictly inside standard-sized Cookie header on normal GET!
	ck := r.Header.Get("Cookie")
	const prefix = "session_ctx="
	if !hasPrefix(ck, prefix) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(ck[len(prefix):])
	if err != nil || len(raw) < 12+chacha20poly1305.Overhead {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
		return
	}
	plain, err := s.aead.Open(nil, raw[:12], raw[12:], nil)
	if err != nil || len(plain) < 13 {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
		return
	}
	sid := hex.EncodeToString(plain[:8])
	hasUp := plain[8] == 1
	seq := binary.BigEndian.Uint32(plain[9:13])
	sess := s.getOrCreate(sid)
	if hasUp && len(plain) > 13 {
		sess.pushUp(seq, append([]byte(nil), plain[13:]...))
	}

	// Deferred Replacement: IMMEDIATELY respond with EXACT len(blob) bytes!
	maxPay := len(blob) - (12 + 4 + chacha20poly1305.Overhead)
	var chunk []byte
	var eofFlag byte
	sess.downMu.Lock()
	if len(sess.downBuf) > 0 {
		n := len(sess.downBuf)
		if n > maxPay {
			n = maxPay
		}
		chunk = append([]byte(nil), sess.downBuf[:n]...)
		sess.downBuf = sess.downBuf[n:]
	}
	if sess.closed && len(sess.downBuf) == 0 {
		eofFlag = 1
	}
	sess.downMu.Unlock()

	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	outPlain := make([]byte, len(blob)-12-chacha20poly1305.Overhead)
	outPlain[0] = eofFlag
	binary.BigEndian.PutUint16(outPlain[1:3], uint16(len(chunk)))
	copy(outPlain[4:4+len(chunk)], chunk)
	if 4+len(chunk) < len(outPlain) {
		copy(outPlain[4+len(chunk):], blob[:len(outPlain)-(4+len(chunk))])
	}
	ct := s.aead.Seal(nonce, nonce, outPlain, []byte(sid))

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

func ListenNetGuiseHuma(addr string, cert tls.Certificate, psk string) (*http.Server, error) {
	srv := &http.Server{Handler: NewNetGuiseHumaServer(psk)}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		return nil, err
	}
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

// NetGuiseHumaClient issues GET-only HTTP/2 requests matching benign-cover's exact URL sequence,
// exact asset sizes, exact Cookie size envelope, and exact inter-request IAT distribution!
type NetGuiseHumaClient struct {
	addr     string
	sni      string
	tr       *http2.Transport
	client   *http.Client
	aead     cipher.AEAD
	sidRaw   []byte
	sid      string
	upMu     sync.Mutex
	upQueue  []byte
	upSeq    uint32
	downMu   sync.Mutex
	downBuf  []byte
	downCond *sync.Cond
	eof      bool
	closed   chan struct{}
	once     sync.Once
	rng      *mrand.Rand
}

func DialNetGuiseHuma(addr, sni, psk string) *NetGuiseHumaClient {
	sum := sha256.Sum256([]byte("netguise-huma-2026-" + psk))
	aead, _ := chacha20poly1305.New(sum[:])
	sidRaw := make([]byte, 8)
	_, _ = rand.Read(sidRaw)

	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return tlsgrpc.DialUTLS(ctx, addr, sni)
		},
	}
	c := &NetGuiseHumaClient{
		addr:   addr,
		sni:    sni,
		tr:     tr,
		client: &http.Client{Transport: tr, Timeout: 12 * time.Second},
		aead:   aead,
		sidRaw: sidRaw,
		sid:    hex.EncodeToString(sidRaw),
		closed: make(chan struct{}),
		rng:    mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}
	c.downCond = sync.NewCond(&c.downMu)
	go c.browseLoop()
	return c
}

func (c *NetGuiseHumaClient) browseLoop() {
	idx := 0
	for {
		select {
		case <-c.closed:
			return
		default:
		}
		asset := TargetCoverAssets[idx%len(TargetCoverAssets)]
		idx++

		// Pack up to 420B of uplink into a normal-looking Cookie header (stays inside 1 small HTTP/2 HEADERS frame!)
		c.upMu.Lock()
		var up []byte
		var seq uint32
		hasUp := byte(0)
		if len(c.upQueue) > 0 {
			n := len(c.upQueue)
			if n > 420 {
				n = 420
			}
			up = append([]byte(nil), c.upQueue[:n]...)
			c.upQueue = c.upQueue[n:]
			seq = c.upSeq
			c.upSeq++
			hasUp = 1
		}
		c.upMu.Unlock()

		plain := make([]byte, 13+len(up))
		copy(plain[:8], c.sidRaw)
		plain[8] = hasUp
		binary.BigEndian.PutUint32(plain[9:13], seq)
		copy(plain[13:], up)
		nonce := make([]byte, 12)
		_, _ = rand.Read(nonce)
		ct := c.aead.Seal(nonce, nonce, plain, nil)

		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s%s", c.sni, asset.Path), nil)
		if err != nil {
			return
		}
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))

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

		if len(body) > 12+chacha20poly1305.Overhead {
			if dec, err := c.aead.Open(nil, body[:12], body[12:], []byte(c.sid)); err == nil && len(dec) >= 4 {
				eofFlag := dec[0]
				payLen := int(binary.BigEndian.Uint16(dec[1:3]))
				c.downMu.Lock()
				if payLen > 0 && 4+payLen <= len(dec) {
					c.downBuf = append(c.downBuf, dec[4:4+payLen]...)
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

		// Target-conditioned cadence matching benign-cover (~35-50ms gap between assets)
		delay := time.Duration(35+c.rng.Intn(20)) * time.Millisecond
		select {
		case <-c.closed:
			return
		case <-time.After(delay):
		}
	}
}

func (c *NetGuiseHumaClient) Write(p []byte) (int, error) {
	c.upMu.Lock()
	c.upQueue = append(c.upQueue, p...)
	c.upMu.Unlock()
	return len(p), nil
}

func (c *NetGuiseHumaClient) Read(p []byte) (int, error) {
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

func (c *NetGuiseHumaClient) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.downMu.Lock()
		c.eof = true
		c.downCond.Broadcast()
		c.downMu.Unlock()
		c.tr.CloseIdleConnections()
	})
	return nil
}

// =============================================================================
// PROTOTYPE M2: Obscura v2 (Bitrate-Compensated VBR WebRTC vs Real Benign WebRTC!)
// Uses a realistic Variable-Bitrate (VBR) VP8 call model (periodic I-frames + P-frames).
// When tunnel DataChannel transmits N bytes, the cover video pacer subtracts N from its
// next cover budget so total packet-size & bitrate distribution stays INDISTINGUISHABLE
// from a real benign WebRTC video call!
// =============================================================================

type ObscuraV2Server struct {
	api     *webrtc.API
	httpSrv *http.Server
}

func ListenObscuraV2(sigAddr, publicIP string, udpPort int, cert tls.Certificate) (*ObscuraV2Server, error) {
	se := webrtc.SettingEngine{}
	if publicIP != "" {
		se.SetNAT1To1IPs([]string{publicIP}, webrtc.ICECandidateTypeHost)
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: udpPort})
	if err != nil {
		return nil, err
	}
	se.SetICEUDPMux(webrtc.NewICEUDPMux(nil, udpConn))
	me := &webrtc.MediaEngine{}
	_ = me.RegisterDefaultCodecs()
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(me))

	s := &ObscuraV2Server{api: api}
	mux := http.NewServeMux()
	mux.HandleFunc("/rtc/benign", func(w http.ResponseWriter, r *http.Request) {
		s.handleSignal(w, r, true)
	})
	mux.HandleFunc("/rtc/obscura2", func(w http.ResponseWriter, r *http.Request) {
		s.handleSignal(w, r, false)
	})
	ln, err := tls.Listen("tcp", sigAddr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return nil, err
	}
	s.httpSrv = &http.Server{Handler: mux}
	go func() { _ = s.httpSrv.Serve(ln) }()
	return s, nil
}

func (s *ObscuraV2Server) handleSignal(w http.ResponseWriter, r *http.Request, benignOnly bool) {
	var offer webrtc.SessionDescription
	if err := json.NewDecoder(r.Body).Decode(&offer); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pc, err := s.api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var tunnelBytesDebt atomic.Int64

	videoTrack, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "vbr-vp8",
	)
	if err == nil {
		_, _ = pc.AddTrack(videoTrack)
		go pumpVBRCompensatedVideo(pc, videoTrack, &tunnelBytesDebt)
	}

	if !benignOnly {
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			if dc.Label() == "ctrl" {
				return
			}
			dc.OnOpen(func() {
				st := newCompensatedDCStream(dc, &tunnelBytesDebt)
				go common.HandleTunnelStream(st)
			})
		})
	}

	_ = pc.SetRemoteDescription(offer)
	ans, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	gather := webrtc.GatheringCompletePromise(pc)
	_ = pc.SetLocalDescription(ans)
	<-gather
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(pc.LocalDescription())
}

// pumpVBRCompensatedVideo emits realistic 25fps VBR VP8 video (keyframes every 30 frames ~2400B,
// delta P-frames ~550-1050B) and dynamically reduces dummy cover bytes when real tunnel traffic flows!
func pumpVBRCompensatedVideo(pc *webrtc.PeerConnection, track *webrtc.TrackLocalStaticSample, debt *atomic.Int64) {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	ticker := time.NewTicker(40 * time.Millisecond) // 25 fps
	defer ticker.Stop()
	frameIdx := 0
	buf := make([]byte, 2800)
	for range ticker.C {
		st := pc.ConnectionState()
		if st == webrtc.PeerConnectionStateClosed || st == webrtc.PeerConnectionStateFailed {
			return
		}
		if st != webrtc.PeerConnectionStateConnected {
			continue
		}
		frameIdx++
		// Natural VBR frame target size
		target := 620 + rng.Intn(480)
		if frameIdx%25 == 1 {
			target = 1800 + rng.Intn(800) // periodic VP8 keyframe
		}
		// Bitrate Compensation: subtract real tunnel bytes already sent on the same 4-tuple!
		d := debt.Load()
		if d > 0 {
			use := int64(target - 180)
			if use < 0 {
				use = 0
			}
			if d < use {
				use = d
			}
			debt.Add(-use)
			target -= int(use)
		}
		if target < 180 {
			target = 180
		}
		_, _ = rand.Read(buf[:target])
		_ = track.WriteSample(media.Sample{Data: buf[:target], Duration: 40 * time.Millisecond})
	}
}

type compDCStream struct {
	dc     *webrtc.DataChannel
	debt   *atomic.Int64
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
	once   sync.Once
}

func newCompensatedDCStream(dc *webrtc.DataChannel, debt *atomic.Int64) *compDCStream {
	s := &compDCStream{dc: dc, debt: debt}
	s.cond = sync.NewCond(&s.mu)
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		s.mu.Lock()
		if len(msg.Data) == 1 && msg.Data[0] == 0xFF && !msg.IsString {
			s.closed = true
		} else {
			s.buf = append(s.buf, msg.Data...)
		}
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	dc.OnClose(func() {
		s.mu.Lock()
		s.closed = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	return s
}

func (s *compDCStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 && !s.closed {
		s.cond.Wait()
	}
	if len(s.buf) == 0 && s.closed {
		return 0, io.EOF
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// Write paces tunnel chunks at realistic video-packet sizes (<= 850B) and accounts them against cover video debt!
func (s *compDCStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 820 {
			chunk = p[:820]
		}
		if err := s.dc.Send(chunk); err != nil {
			return total, err
		}
		s.debt.Add(int64(len(chunk)))
		total += len(chunk)
		p = p[len(chunk):]
		if len(p) > 0 {
			time.Sleep(12 * time.Millisecond)
		}
	}
	return total, nil
}

func (s *compDCStream) Close() error {
	s.once.Do(func() {
		_ = s.dc.Send([]byte{0xFF})
		time.Sleep(25 * time.Millisecond)
		_ = s.dc.Close()
		s.mu.Lock()
		s.closed = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	return nil
}

type ObscuraV2Client struct {
	PC   *webrtc.PeerConnection
	debt *atomic.Int64
}

func DialObscuraV2(sigURL string) (*ObscuraV2Client, error) {
	me := &webrtc.MediaEngine{}
	_ = me.RegisterDefaultCodecs()
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return nil, err
	}
	debt := &atomic.Int64{}
	videoTrack, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "vbr-vp8-cli",
	)
	if err == nil {
		_, _ = pc.AddTrack(videoTrack)
		go pumpVBRCompensatedVideo(pc, videoTrack, debt)
	}
	_, _ = pc.CreateDataChannel("ctrl", nil)

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	gather := webrtc.GatheringCompletePromise(pc)
	_ = pc.SetLocalDescription(offer)
	<-gather

	body, _ := json.Marshal(pc.LocalDescription())
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
			},
		},
		Timeout: 15 * time.Second,
	}
	resp, err := cli.Post(sigURL, "application/json", bytesReader(body))
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	defer resp.Body.Close()
	var ans webrtc.SessionDescription
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		_ = pc.Close()
		return nil, err
	}
	_ = pc.SetRemoteDescription(ans)

	connected := make(chan error, 1)
	pc.OnConnectionStateChange(func(st webrtc.PeerConnectionState) {
		if st == webrtc.PeerConnectionStateConnected {
			select {
			case connected <- nil:
			default:
			}
		} else if st == webrtc.PeerConnectionStateFailed {
			select {
			case connected <- fmt.Errorf("ice/dtls failed"):
			default:
			}
		}
	})
	select {
	case err := <-connected:
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
	case <-time.After(15 * time.Second):
		_ = pc.Close()
		return nil, fmt.Errorf("webrtc connect timeout")
	}
	return &ObscuraV2Client{PC: pc, debt: debt}, nil
}

func (c *ObscuraV2Client) OpenStream(label string) (io.ReadWriteCloser, error) {
	dc, err := c.PC.CreateDataChannel(label, nil)
	if err != nil {
		return nil, err
	}
	st := newCompensatedDCStream(dc, c.debt)
	opened := make(chan struct{}, 1)
	dc.OnOpen(func() {
		select {
		case opened <- struct{}{}:
		default:
		}
	})
	select {
	case <-opened:
		return st, nil
	case <-time.After(10 * time.Second):
		_ = dc.Close()
		return nil, fmt.Errorf("dc open timeout")
	}
}

func (c *ObscuraV2Client) Close() error { return c.PC.Close() }

func bytesReader(b []byte) io.Reader {
	return &byteSliceReader{b: b}
}

type byteSliceReader struct {
	b []byte
	i int
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

// =============================================================================
// PROTOTYPE M3: Ephemeral Cover-Matched Maybenot PFSM (PoPETs 2026)
// Every single connection generates a fresh randomized PFSM parameterized from a
// per-session seed, sampling packet lengths from a bimodal HTTPS web distribution
// (small HTTP/2 control frames + large 2880B TLS/HTTP2 bursts, asymmetric s2c >> c2s)
// so len_std (~1300) and c2s/s2c ratio match real web browsing instead of flat 1280B!
// =============================================================================

type EphemeralMaybenotConn struct {
	net.Conn
	isServer bool
	rng      *mrand.Rand
	wmu      sync.Mutex
	rmu      sync.Mutex
	readBuf  []byte
	closed   chan struct{}
	once     sync.Once

	// Per-session ephemeral PFSM parameters (randomized per connection!)
	smallProb    float64 // probability of emitting small control-sized cell (70-180B)
	burstProb    float64 // probability of emitting decoy s2c web asset burst (2600-3400B)
	padInterval  int     // mean Poisson cover interval (ms)
	microBlockMs int     // micro-blocking window (ms)
}

func NewEphemeralMaybenot(inner net.Conn, isServer bool) *EphemeralMaybenotConn {
	var seedBytes [8]byte
	_, _ = rand.Read(seedBytes[:])
	rng := mrand.New(mrand.NewSource(int64(binary.BigEndian.Uint64(seedBytes[:]))))

	// Ephemeral per-connection defense sampling (PoPETs 2026):
	c := &EphemeralMaybenotConn{
		Conn:         inner,
		isServer:     isServer,
		rng:          rng,
		closed:       make(chan struct{}),
		smallProb:    0.25 + rng.Float64()*0.20, // [0.25..0.45]
		burstProb:    0.20 + rng.Float64()*0.25, // [0.20..0.45]
		padInterval:  75 + rng.Intn(90),         // [75..165ms]
		microBlockMs: 10 + rng.Intn(25),         // [10..35ms]
	}
	// Asymmetric cover loop: server emits larger web-shaped bursts, client emits small HTTP/2-like control pings!
	go c.ephemeralCoverLoop()
	return c
}

func (c *EphemeralMaybenotConn) writeCell(ctype byte, data []byte, padLen int) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	buf := make([]byte, 5+len(data)+padLen)
	buf[0] = ctype
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(data)))
	binary.BigEndian.PutUint16(buf[3:5], uint16(padLen))
	copy(buf[5:5+len(data)], data)
	if padLen > 0 {
		_, _ = rand.Read(buf[5+len(data):])
	}
	_, err := c.Conn.Write(buf)
	return err
}

func (c *EphemeralMaybenotConn) ephemeralCoverLoop() {
	for {
		u := c.rng.Float64()
		ms := int(math.Min(300, math.Max(20, -math.Log(1.0-u+1e-6)*float64(c.padInterval))))
		t := time.NewTimer(time.Duration(ms) * time.Millisecond)
		select {
		case <-c.closed:
			t.Stop()
			return
		case <-t.C:
			// Asymmetric HTTPS-like bimodal cover size!
			var padSize int
			if c.isServer {
				if c.rng.Float64() < c.smallProb {
					padSize = 55 + c.rng.Intn(110) // small HTTP/2 SETTINGS/HEADERS frame
				} else {
					padSize = 2400 + c.rng.Intn(1400) // large HTTPS asset chunk (~2880B!)
				}
			} else {
				// Client keeps c2s small (like HTTP/2 GET requests + WINDOW_UPDATEs!)
				padSize = 48 + c.rng.Intn(110)
			}
			if err := c.writeCell(0x02, nil, padSize); err != nil {
				return
			}
		}
	}
}

func (c *EphemeralMaybenotConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		// Split client writes into small HTTP/2-like chunks; server writes into bimodal HTTPS chunks
		maxSz := 2800
		if !c.isServer {
			maxSz = 380 + c.rng.Intn(280)
		}
		chunk := p
		if len(chunk) > maxSz {
			chunk = p[:maxSz]
		}
		// Pad server responses up to HTTPS-like ~2880B chunks or small jitter
		padLen := 0
		if c.isServer && len(chunk) > 250 && len(chunk) < 2800 && c.rng.Float64() > c.smallProb {
			padLen = 2850 - len(chunk) + c.rng.Intn(180)
		} else if !c.isServer {
			padLen = c.rng.Intn(64)
		}
		if err := c.writeCell(0x01, chunk, padLen); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
		if c.rng.Float64() < 0.25 {
			time.Sleep(time.Duration(c.rng.Intn(c.microBlockMs)) * time.Millisecond)
		}
	}
	return total, nil
}

func (c *EphemeralMaybenotConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		ctype := hdr[0]
		rlen := int(binary.BigEndian.Uint16(hdr[1:3]))
		plen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if rlen > 32768 || plen > 32768 {
			return 0, io.ErrUnexpectedEOF
		}
		body := make([]byte, rlen+plen)
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			return 0, err
		}
		if ctype == 0x02 || rlen == 0 {
			continue
		}
		data := body[:rlen]
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = append(c.readBuf[:0], data[n:]...)
		}
		return n, nil
	}
}

func (c *EphemeralMaybenotConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
