package xhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/tlsgrpc"
)

// Baseline C + Direction 5: XHTTP (SplitHTTP) & Multi-Path TrafficSliver
// - Asymmetric split transport: uplink sent as sequenced HTTP POSTs ("packet-up"),
//   downlink delivered via independent GET chunked streams ("stream-down").
// - Multi-path mode (TrafficSliver, ACM CCS 2020): distributes uplink chunks AND downlink
//   sub-streams across N independent TLS+uTLS endpoints/ports with randomized chunk scheduling,
//   breaking single-flow ML classifiers and Encapsulated-TLS sequence alignment!

type session struct {
	id      string
	inMu    sync.Mutex
	nextSeq uint64
	pending map[uint64][]byte
	pipeW   *io.PipeWriter

	outMu     sync.Mutex
	downChs   []chan []byte
	rrDown    uint64
	downSeq   uint64
	closed    bool
	closeOnce sync.Once
}

func (s *session) pushUp(seq uint64, data []byte) {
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
			_, _ = s.pipeW.Write(chunk)
		}
	}
}

func (s *session) attachDown() chan []byte {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	ch := make(chan []byte, 128)
	s.downChs = append(s.downChs, ch)
	return ch
}

// pushDown schedules each sequenced downlink chunk across attached downlink paths (TrafficSliver splitting).
func (s *session) pushDown(p []byte) {
	// Wait briefly if no downlink attached yet
	for i := 0; i < 100; i++ {
		s.outMu.Lock()
		n := len(s.downChs)
		s.outMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if s.closed || len(s.downChs) == 0 {
		return
	}
	// Fragment into randomized sub-chunks when multiple paths exist (TrafficSliver)
	rem := p
	for len(rem) > 0 {
		sz := len(rem)
		if len(s.downChs) > 1 && sz > 700 {
			sz = 400 + int(s.downSeq*137)%600
			if sz > len(rem) {
				sz = len(rem)
			}
		}
		seq := s.downSeq
		s.downSeq++
		frame := make([]byte, 12+sz)
		binary.BigEndian.PutUint64(frame[0:8], seq)
		binary.BigEndian.PutUint32(frame[8:12], uint32(sz))
		copy(frame[12:], rem[:sz])
		idx := int(s.rrDown) % len(s.downChs)
		s.rrDown++
		select {
		case s.downChs[idx] <- frame:
		default:
			// Fallback to blocking send on first path
			s.downChs[0] <- frame
		}
		rem = rem[sz:]
	}
}

func (s *session) closeDown() {
	s.closeOnce.Do(func() {
		s.outMu.Lock()
		s.closed = true
		for _, ch := range s.downChs {
			close(ch)
		}
		s.outMu.Unlock()
		_ = s.pipeW.Close()
	})
}

type Hub struct {
	mu       sync.Mutex
	sessions map[string]*session
}

func NewHub() *Hub {
	return &Hub{sessions: make(map[string]*session)}
}

func (h *Hub) getOrCreate(sid string) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.sessions[sid]; ok {
		return s
	}
	pr, pw := io.Pipe()
	s := &session{
		id:      sid,
		pending: make(map[uint64][]byte),
		pipeW:   pw,
	}
	h.sessions[sid] = s
	go func() {
		st := &hubStream{r: pr, sess: s}
		common.HandleTunnelStream(st)
		s.closeDown()
	}()
	return s
}

type hubStream struct {
	r    *io.PipeReader
	sess *session
}

func (hs *hubStream) Read(p []byte) (int, error) { return hs.r.Read(p) }
func (hs *hubStream) Write(p []byte) (int, error) {
	hs.sess.pushDown(p)
	return len(p), nil
}
func (hs *hubStream) Close() error {
	hs.sess.closeDown()
	return hs.r.Close()
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Lab-Auth") != "proto-lab-xhttp" {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><h1>CDN Edge Node</h1></body></html>"))
		return
	}
	sid := r.URL.Query().Get("sid")
	if sid == "" {
		http.Error(w, "missing sid", http.StatusBadRequest)
		return
	}
	sess := h.getOrCreate(sid)

	switch r.Method {
	case http.MethodPost:
		// packet-up: upload sequenced chunk
		seq, _ := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 512*1024))
		sess.pushUp(seq, body)
		w.WriteHeader(http.StatusNoContent)

	case http.MethodGet:
		// stream-down: long-lived chunked HTTP/2 response carrying sequenced frames
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		ch := sess.attachDown()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		for frame := range ch {
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		}
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

// ListenMulti starts one shared XHTTP/TrafficSliver Hub listening across multiple independent TLS ports.
func ListenMulti(addrs []string, cert tls.Certificate) (*Hub, []*http.Server, error) {
	hub := NewHub()
	var servers []*http.Server
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	for _, addr := range addrs {
		srv := &http.Server{Handler: hub}
		_ = http2.ConfigureServer(srv, &http2.Server{})
		ln, err := tls.Listen("tcp", addr, tlsCfg)
		if err != nil {
			return nil, servers, err
		}
		go func(s *http.Server, l net.Listener) { _ = s.Serve(l) }(srv, ln)
		servers = append(servers, srv)
	}
	return hub, servers, nil
}

// ClientStream implements XHTTP (1 path) or Multi-path TrafficSliver (N paths across independent ports/SNIs).
type ClientStream struct {
	sid     string
	paths   []pathEndpoint
	upSeq   uint64
	rng     *mrand.Rand
	wmu     sync.Mutex

	rmu      sync.Mutex
	rcond    *sync.Cond
	nextRead uint64
	reord    map[uint64][]byte
	ready    []byte
	openDown int32
	closed   bool
	once     sync.Once
}

type pathEndpoint struct {
	addr   string
	sni    string
	client *http.Client
}

func DialClient(ctx context.Context, addrs []string, snis []string) (*ClientStream, error) {
	sidB := make([]byte, 8)
	_, _ = rand.Read(sidB)
	sid := hex.EncodeToString(sidB)

	cs := &ClientStream{
		sid:   sid,
		rng:   mrand.New(mrand.NewSource(time.Now().UnixNano())),
		reord: make(map[uint64][]byte),
	}
	cs.rcond = sync.NewCond(&cs.rmu)

	for i, addr := range addrs {
		sni := snis[i%len(snis)]
		a := addr
		s := sni
		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				return tlsgrpc.DialUTLS(ctx, a, s)
			},
		}
		cs.paths = append(cs.paths, pathEndpoint{
			addr:   a,
			sni:    s,
			client: &http.Client{Transport: tr},
		})
	}

	// Open stream-down GET on each downlink path (for 1-path XHTTP: 1 GET; for 3-path TrafficSliver: 2 or 3 GETs)
	downCount := len(cs.paths)
	if downCount > 2 {
		// Asymmetric split: e.g. path 0+1 carry downlink, path 1+2 carry uplink (or all 3 share both!)
		downCount = len(cs.paths)
	}
	atomic.StoreInt32(&cs.openDown, int32(downCount))
	readyCh := make(chan error, downCount)
	for i := 0; i < downCount; i++ {
		ep := cs.paths[i]
		go func(e pathEndpoint) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s/api/stream?sid=%s", e.sni, sid), nil)
			req.Header.Set("X-Lab-Auth", "proto-lab-xhttp")
			resp, err := e.client.Do(req)
			if err != nil {
				readyCh <- err
				if atomic.AddInt32(&cs.openDown, -1) == 0 {
					cs.rmu.Lock()
					cs.closed = true
					cs.rcond.Broadcast()
					cs.rmu.Unlock()
				}
				return
			}
			readyCh <- nil
			defer resp.Body.Close()
			var hdr [12]byte
			for {
				if _, err := io.ReadFull(resp.Body, hdr[:]); err != nil {
					break
				}
				seq := binary.BigEndian.Uint64(hdr[0:8])
				sz := binary.BigEndian.Uint32(hdr[8:12])
				if sz > 1024*1024 {
					break
				}
				payload := make([]byte, sz)
				if _, err := io.ReadFull(resp.Body, payload); err != nil {
					break
				}
				cs.rmu.Lock()
				cs.reord[seq] = payload
				for {
					chunk, ok := cs.reord[cs.nextRead]
					if !ok {
						break
					}
					delete(cs.reord, cs.nextRead)
					cs.nextRead++
					cs.ready = append(cs.ready, chunk...)
				}
				cs.rcond.Broadcast()
				cs.rmu.Unlock()
			}
			if atomic.AddInt32(&cs.openDown, -1) == 0 {
				cs.rmu.Lock()
				cs.closed = true
				cs.rcond.Broadcast()
				cs.rmu.Unlock()
			}
		}(ep)
	}

	// Wait for at least all downlink streams to receive 200 OK
	for i := 0; i < downCount; i++ {
		if err := <-readyCh; err != nil {
			return nil, err
		}
	}
	return cs, nil
}

func (c *ClientStream) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	rem := p
	total := 0
	for len(rem) > 0 {
		// In multi-path mode, split uplink chunks across different paths (breaks Encapsulated TLS ClientHello!)
		sz := len(rem)
		if len(c.paths) > 1 && sz > 350 {
			sz = 200 + c.rng.Intn(300)
			if sz > len(rem) {
				sz = len(rem)
			}
		} else if sz > 16384 {
			sz = 16384
		}
		chunk := rem[:sz]
		seq := c.upSeq
		c.upSeq++
		ep := c.paths[c.rng.Intn(len(c.paths))]
		url := fmt.Sprintf("https://%s/api/upload?sid=%s&seq=%d", ep.sni, c.sid, seq)
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(chunk))
		if err != nil {
			return total, err
		}
		req.Header.Set("X-Lab-Auth", "proto-lab-xhttp")
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := ep.client.Do(req)
		if err != nil {
			return total, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		total += sz
		rem = rem[sz:]
	}
	return total, nil
}

func (c *ClientStream) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.ready) == 0 && !c.closed {
		c.rcond.Wait()
	}
	if len(c.ready) == 0 && c.closed {
		return 0, io.EOF
	}
	n := copy(p, c.ready)
	c.ready = c.ready[n:]
	return n, nil
}

func (c *ClientStream) Close() error {
	c.once.Do(func() {
		c.rmu.Lock()
		c.closed = true
		c.rcond.Broadcast()
		c.rmu.Unlock()
	})
	return nil
}

func (c *ClientStream) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *ClientStream) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *ClientStream) SetDeadline(t time.Time) error      { return nil }
func (c *ClientStream) SetReadDeadline(t time.Time) error  { return nil }
func (c *ClientStream) SetWriteDeadline(t time.Time) error { return nil }
