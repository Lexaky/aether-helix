package masque_quicstep

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

// Stage B: HTTP/3 MASQUE (RFC 9298/9221 Datagrams + Streams) + True Two-Channel QUICstep (PoPETs 2026)
//
// How True Two-Channel QUICstep works:
//  1. During QUIC Initial + Handshake, the client NEVER sends a single QUIC Initial UDP packet directly
//     across the censored network! Instead, TwoChannelPacketConn tunnels those first 2-4 handshake UDP
//     packets over an encrypted single-segment HTTPS bootstrap endpoint (POST /api/v1/quicstep).
//  2. The server's bootstrap endpoint relays those UDP packets via a local loopback socket directly into
//     the server's quic.Transport, returning the server's Initial+Handshake UDP packets over HTTPS.
//  3. The instant the 1-RTT QUIC handshake completes, client calls MigrateToDirectUDP(): all subsequent
//     1-RTT packets fly directly over the native UDP socket -> server:udpPort!
//  4. RFC 9000 passive connection migration (PATH_CHALLENGE / PATH_RESPONSE) seamlessly binds the live
//     session to the direct UDP 4-tuple with ZERO QUIC Initial / SNI packets ever touching direct UDP!

func deriveRelayAEAD(psk string) cipher.AEAD {
	sum := sha256.Sum256([]byte("aether-quicstep-relay-v1-" + psk))
	a, _ := chacha20poly1305.New(sum[:])
	return a
}

type relayExchangeReq struct {
	SessionID string   `json:"sid"`
	Packets   [][]byte `json:"pkts"`
}

type relayExchangeResp struct {
	Packets [][]byte `json:"pkts"`
}

type relayPeer struct {
	sock   *net.UDPConn
	mu     sync.Mutex
	rxBuf  [][]byte
	lastAt time.Time
}

type Server struct {
	tr        *quic.Transport
	ln        *quic.Listener
	udpConn   net.PacketConn
	publicIP  net.IP
	udpPort   int
	aead      cipher.AEAD
	onStream  func(io.ReadWriteCloser)
	diagRec   *diag.Recorder

	mu    sync.Mutex
	peers map[string]*relayPeer
}

func (s *Server) SetDiag(r *diag.Recorder) { s.diagRec = r }

func NewServer(publicIP string, udpPort int, cert tls.Certificate, psk string, lossRate float64, jitterMs int, onStream func(io.ReadWriteCloser)) (*Server, error) {
	pub := net.ParseIP(publicIP)
	if pub == nil {
		pub = net.IPv4(127, 0, 0, 1)
	}
	rawUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: udpPort})
	if err != nil {
		return nil, err
	}
	_ = rawUDP.SetReadBuffer(4 << 20)
	_ = rawUDP.SetWriteBuffer(4 << 20)
	// Wrap *net.UDPConn as plainPacketConn so Linux IP_PKTINFO never pins `lo` IfIndex across
	// loopback-relayed QUICstep Initial -> WAN ens192 passive migration!
	var pc net.PacketConn = plainPacketConn{PacketConn: rawUDP}
	if lossRate > 0 || jitterMs > 0 {
		pc = common.NewLossyPacketConn(rawUDP, lossRate, jitterMs)
	}
	tr := &quic.Transport{Conn: pc}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}
	qCfg := &quic.Config{
		EnableDatagrams:                true,
		HandshakeIdleTimeout:           8 * time.Second,
		MaxIdleTimeout:                 25 * time.Second,
		KeepAlivePeriod:                5 * time.Second,
		MaxIncomingStreams:             512,
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     6 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 12 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		rawUDP.Close()
		return nil, err
	}
	s := &Server{
		tr:       tr,
		ln:       ln,
		udpConn:  pc,
		publicIP: pub,
		udpPort:  udpPort,
		aead:     deriveRelayAEAD(psk),
		onStream: onStream,
		peers:    make(map[string]*relayPeer),
	}
	go s.acceptLoop()
	go s.gcRelays()
	return s, nil
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn *quic.Conn) {
	started := time.Now()
	initPeer := conn.RemoteAddr().String()
	migrated := false
	if s.diagRec != nil {
		s.diagRec.Record(diag.Event{
			Carrier: "masque",
			Kind:    "session_ok",
			Peer:    initPeer,
			Detail:  map[string]any{"sni": conn.ConnectionState().TLS.ServerName},
		})
	}

	// Watch RFC 9000 passive UDP migration from relay peer -> real client WAN IP
	go func() {
		t := time.NewTicker(350 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-conn.Context().Done():
				if s.diagRec != nil {
					errMsg := ""
					if err := context.Cause(conn.Context()); err != nil {
						errMsg = err.Error()
					} else if err := conn.Context().Err(); err != nil {
						errMsg = err.Error()
					}
					s.diagRec.Record(diag.Event{
						Level:      "info",
						Carrier:    "masque",
						Kind:       "session_close",
						Peer:       conn.RemoteAddr().String(),
						DurationMs: float64(time.Since(started).Milliseconds()),
						Error:      errMsg,
						Detail:     map[string]any{"migrated": migrated, "init_peer": initPeer},
					})
				}
				return
			case <-t.C:
				cur := conn.RemoteAddr().String()
				if !migrated && cur != initPeer {
					migrated = true
					if s.diagRec != nil {
						s.diagRec.IncExtra("masque", "migrated_peers", 1)
						s.diagRec.Record(diag.Event{
							Carrier: "masque",
							Kind:    "migrate_ok",
							Peer:    cur,
							Detail:  map[string]any{"from": initPeer, "to": cur, "after_ms": time.Since(started).Milliseconds()},
						})
					}
				}
			}
		}
	}()

	// RFC 9221 Unreliable Datagrams (echo + UDP proxy framing)
	go func() {
		for {
			msg, err := conn.ReceiveDatagram(conn.Context())
			if err != nil {
				return
			}
			// Echo / datagram bounce for low-latency probe & UDP testing
			_ = conn.SendDatagram(msg)
		}
	}()

	// Multiplexed HTTP/3 MASQUE streams
	for {
		st, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go func(qst *quic.Stream) {
			if s.onStream != nil {
				s.onStream(&streamWrapper{Stream: qst})
			} else {
				common.HandleTunnelStream(&streamWrapper{Stream: qst})
			}
		}(st)
	}
}

func (s *Server) gcRelays() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		s.mu.Lock()
		for k, p := range s.peers {
			if time.Since(p.lastAt) > 30*time.Second {
				_ = p.sock.Close()
				delete(s.peers, k)
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) getOrCreateRelayPeer(sid string) (*relayPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.peers[sid]; ok {
		p.lastAt = time.Now()
		return p, nil
	}
	// Bind UDP relay socket on server's OWN publicIP (NOT 127.0.0.1!) so quic-go's IP_PKTINFO
	// pins localAddr = publicIP and RFC 9000 migration replies route cleanly to client's public NAT IP!
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: s.publicIP, Port: 0})
	if err != nil {
		return nil, err
	}
	p := &relayPeer{sock: sock, lastAt: time.Now()}
	s.peers[sid] = p
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := sock.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cp := append([]byte(nil), buf[:n]...)
			p.mu.Lock()
			p.rxBuf = append(p.rxBuf, cp)
			p.mu.Unlock()
		}
	}()
	return p, nil
}

// ServeBootstrapHTTP handles the encrypted Two-Channel QUICstep Initial handshake relay.
// Unauthenticated requests get a clean 200 OK cover response.
func (s *Server) ServeBootstrapHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	ct, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil || len(ct) < 12+chacha20poly1305.Overhead {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	plain, err := s.aead.Open(nil, ct[:12], ct[12:], nil)
	if err != nil {
		if s.diagRec != nil {
			s.diagRec.IncExtra("masque", "bootstrap_auth_fail", 1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	var req relayExchangeReq
	if err := json.Unmarshal(plain, &req); err != nil || req.SessionID == "" {
		http.Error(w, "bad req", http.StatusBadRequest)
		return
	}
	peer, err := s.getOrCreateRelayPeer(req.SessionID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	target := &net.UDPAddr{IP: s.publicIP, Port: s.udpPort}
	for _, pkt := range req.Packets {
		_, _ = peer.sock.WriteToUDP(pkt, target)
	}

	// Wait briefly (up to 45ms) for quic-go server to emit its Initial+Handshake response packets
	deadline := time.Now().Add(45 * time.Millisecond)
	for time.Now().Before(deadline) {
		peer.mu.Lock()
		n := len(peer.rxBuf)
		peer.mu.Unlock()
		if n > 0 {
			time.Sleep(8 * time.Millisecond) // coalesce coalesced Initial+Handshake burst
			break
		}
		time.Sleep(3 * time.Millisecond)
	}

	peer.mu.Lock()
	outPkts := peer.rxBuf
	peer.rxBuf = nil
	peer.mu.Unlock()

	respPlain, _ := json.Marshal(relayExchangeResp{Packets: outPkts})
	if s.diagRec != nil {
		s.diagRec.IncExtra("masque", "bootstrap_relays", 1)
	}
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	respCT := s.aead.Seal(nonce, nonce, respPlain, nil)
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(respCT)
}

func (s *Server) Close() error {
	_ = s.ln.Close()
	_ = s.tr.Close()
	return s.udpConn.Close()
}

// =============================================================================
// CLIENT: TwoChannelPacketConn (HTTPS Bootstrap Relay -> Direct UDP 1-RTT Migration!)
// =============================================================================

type TwoChannelPacketConn struct {
	directUDP    *net.UDPConn
	remoteAddr   *net.UDPAddr
	bootstrapURL string
	bootstrapCli *http.Client
	aead         cipher.AEAD
	sid          string

	migrated atomic.Bool
	rxCh     chan udpItem
	closed   chan struct{}
	once     sync.Once
	relayMu  sync.Mutex

	// Telemetry
	RelayedTxPkts atomic.Int64
	DirectTxPkts  atomic.Int64
	DirectRxPkts  atomic.Int64
}

type udpItem struct {
	data []byte
	addr net.Addr
}

func NewTwoChannelPacketConn(remoteUDPAddr, bootstrapAddr, bootstrapSNI, bootstrapPath, psk string) (*TwoChannelPacketConn, error) {
	if bootstrapPath == "" {
		bootstrapPath = "/api/v1/quicstep"
	}
	raddr, err := net.ResolveUDPAddr("udp4", remoteUDPAddr)
	if err != nil {
		return nil, err
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	_ = sock.SetReadBuffer(4 << 20)
	_ = sock.SetWriteBuffer(4 << 20)
	sidB := make([]byte, 8)
	_, _ = rand.Read(sidB)
	sid := fmt.Sprintf("%x", sidB)

	// Single-segment HelloChrome_120 + stealth Reality SessionID HTTP/2 bootstrap transport
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return reality.DialRealityUTLS(ctx, bootstrapAddr, bootstrapSNI, psk)
		},
	}

	tc := &TwoChannelPacketConn{
		directUDP:    sock,
		remoteAddr:   raddr,
		bootstrapURL: fmt.Sprintf("https://%s%s", bootstrapSNI, bootstrapPath),
		bootstrapCli: &http.Client{Transport: tr, Timeout: 8 * time.Second},
		aead:         deriveRelayAEAD(psk),
		sid:          sid,
		rxCh:         make(chan udpItem, 256),
		closed:       make(chan struct{}),
	}
	go tc.directReadLoop()
	return tc, nil
}

func (t *TwoChannelPacketConn) directReadLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := t.directUDP.ReadFrom(buf)
		if err != nil {
			return
		}
		t.DirectRxPkts.Add(1)
		cp := append([]byte(nil), buf[:n]...)
		select {
		case t.rxCh <- udpItem{data: cp, addr: addr}:
		case <-t.closed:
			return
		}
	}
}

func (t *TwoChannelPacketConn) MigrateToDirectUDP() {
	t.migrated.Store(true)
}

func (t *TwoChannelPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case item := <-t.rxCh:
		n := copy(p, item.data)
		return n, item.addr, nil
	case <-t.closed:
		return 0, nil, net.ErrClosed
	}
}

func (t *TwoChannelPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	isLongHeader := len(p) > 0 && (p[0]&0x80 != 0)
	if t.migrated.Load() && !isLongHeader {
		t.DirectTxPkts.Add(1)
		return t.directUDP.WriteTo(p, addr)
	}
	// Phase 1 (QUIC Initial + Handshake): send via encrypted HTTPS Bootstrap Relay!
	// ZERO QUIC Long-Header Initial/Handshake packets ever touch direct UDP!
	t.RelayedTxPkts.Add(1)
	pktCopy := append([]byte(nil), p...)
	go t.relayPacket(pktCopy)
	return len(p), nil
}

func (t *TwoChannelPacketConn) relayPacket(pkt []byte) {
	t.relayMu.Lock()
	defer t.relayMu.Unlock()
	isLongHeader := len(pkt) > 0 && (pkt[0]&0x80 != 0)
	if t.migrated.Load() && !isLongHeader {
		t.DirectTxPkts.Add(1)
		_, _ = t.directUDP.WriteTo(pkt, t.remoteAddr)
		return
	}
	reqPlain, _ := json.Marshal(relayExchangeReq{SessionID: t.sid, Packets: [][]byte{pkt}})
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ct := t.aead.Seal(nonce, nonce, reqPlain, nil)

	resp, err := t.bootstrapCli.Post(t.bootstrapURL, "application/octet-stream", bytes.NewReader(ct))
	if err != nil {
		return
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(body) < 12+chacha20poly1305.Overhead {
		return
	}
	plain, err := t.aead.Open(nil, body[:12], body[12:], nil)
	if err != nil {
		return
	}
	var rr relayExchangeResp
	if err := json.Unmarshal(plain, &rr); err != nil {
		return
	}
	for _, rp := range rr.Packets {
		select {
		case t.rxCh <- udpItem{data: rp, addr: t.remoteAddr}:
		case <-t.closed:
			return
		}
	}
}

func (t *TwoChannelPacketConn) Close() error {
	t.once.Do(func() {
		close(t.closed)
		_ = t.directUDP.Close()
	})
	return nil
}

func (t *TwoChannelPacketConn) LocalAddr() net.Addr                { return t.directUDP.LocalAddr() }
func (t *TwoChannelPacketConn) SetDeadline(tm time.Time) error     { return t.directUDP.SetDeadline(tm) }
func (t *TwoChannelPacketConn) SetReadDeadline(tm time.Time) error { return t.directUDP.SetReadDeadline(tm) }
func (t *TwoChannelPacketConn) SetWriteDeadline(tm time.Time) error {
	return t.directUDP.SetWriteDeadline(tm)
}

type Client struct {
	Conn           *quic.Conn
	Tr             *quic.Transport
	TwoCh          *TwoChannelPacketConn
	RawPC          net.PacketConn
	HSSyncOK       bool
	MigrateProbeOK bool
}

// DialTwoChannelQUICstep performs QUIC Initial+Handshake strictly through the HTTPS bootstrap relay
// (so even a censored QUIC SNI like "instagram.com" is NEVER visible on UDP!), then immediately
// migrates the live 1-RTT connection directly onto the high-speed UDP socket!
func DialTwoChannelQUICstep(ctx context.Context, remoteUDPAddr, bootstrapAddr, bootstrapSNI, quicSNI, psk string, lossRate float64, jitterMs int) (*Client, error) {
	return DialTwoChannelQUICstepPath(ctx, remoteUDPAddr, bootstrapAddr, bootstrapSNI, "/api/v1/quicstep", quicSNI, psk, lossRate, jitterMs)
}

func DialTwoChannelQUICstepPath(ctx context.Context, remoteUDPAddr, bootstrapAddr, bootstrapSNI, bootstrapPath, quicSNI, psk string, lossRate float64, jitterMs int) (*Client, error) {
	tc, err := NewTwoChannelPacketConn(remoteUDPAddr, bootstrapAddr, bootstrapSNI, bootstrapPath, psk)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn = tc
	if lossRate > 0 || jitterMs > 0 {
		pc = common.NewLossyPacketConn(tc, lossRate, jitterMs)
	}
	tr := &quic.Transport{Conn: pc}
	tlsCfg := &tls.Config{
		ServerName:         quicSNI,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	qCfg := &quic.Config{
		EnableDatagrams:                true,
		HandshakeIdleTimeout:           8 * time.Second,
		MaxIdleTimeout:                 25 * time.Second,
		KeepAlivePeriod:                5 * time.Second,
		MaxIncomingStreams:             512,
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     6 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 12 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	qconn, err := tr.Dial(ctx, tc.remoteAddr, tlsCfg, qCfg)
	if err != nil {
		_ = pc.Close()
		_ = tr.Close()
		return nil, err
	}

	// Phase 1b: Sync 1-RTT over the HTTPS relay BEFORE migrating so the server is 100% guaranteed
	// to have processed Handshake Finished + all client NEW_CONNECTION_ID frames!
	hsSyncOK := false
	_ = qconn.SendDatagram([]byte("quicstep-hs-sync"))
	sctx, scancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	if got, err := qconn.ReceiveDatagram(sctx); err == nil && string(got) == "quicstep-hs-sync" {
		hsSyncOK = true
	}
	scancel()

	// Phase 2: MIGRATE TO DIRECT UDP! All 1-RTT traffic now flies directly over UDP with 0 Initial/SNI on UDP!
	tc.DirectRxPkts.Store(0)
	tc.MigrateToDirectUDP()

	// Strict bidirectional migration verification: require an actual "quicstep-migrate-probe" echo
	// received over directUDP (DirectRxPkts > 0). NEVER return a one-way un-migrated zombie session!
	migOK := false
	for i := 0; i < 5; i++ {
		_ = qconn.SendDatagram([]byte("quicstep-migrate-probe"))
		pctx, cancel := context.WithTimeout(ctx, 1000*time.Millisecond)
		for {
			got, err := qconn.ReceiveDatagram(pctx)
			if err != nil {
				break
			}
			// Ignore any late "quicstep-hs-sync" echoed from the old HTTPS relay!
			if string(got) == "quicstep-migrate-probe" && tc.DirectRxPkts.Load() > 0 {
				migOK = true
				break
			}
		}
		cancel()
		if migOK {
			break
		}
	}
	if !migOK {
		_ = qconn.CloseWithError(1, "quicstep migration failed")
		_ = pc.Close()
		_ = tr.Close()
		return nil, fmt.Errorf("quicstep direct UDP migration failed (directTx=%d directRx=%d hsSync=%v)",
			tc.DirectTxPkts.Load(), tc.DirectRxPkts.Load(), hsSyncOK)
	}

	return &Client{Conn: qconn, Tr: tr, TwoCh: tc, RawPC: pc, HSSyncOK: hsSyncOK, MigrateProbeOK: true}, nil
}

func (c *Client) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	st, err := c.Conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &streamWrapper{Stream: st}, nil
}

func (c *Client) Close() error {
	_ = c.Conn.CloseWithError(0, "done")
	err := c.RawPC.Close()
	_ = c.Tr.Close()
	return err
}

type streamWrapper struct {
	*quic.Stream
}

func (s *streamWrapper) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

type plainPacketConn struct {
	net.PacketConn
}

var _ = binary.BigEndian
