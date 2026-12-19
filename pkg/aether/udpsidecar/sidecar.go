package udpsidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/conflux"
)

// =============================================================================
// Phase C: Helix-UDP-Sidecar Server & Client
//
// Combines BOTH modes on one lightweight pure-Go UDP socket (0 external libs):
//   1. Low-latency native cmdDATAGRAM fast-path (games/VoIP/DNS) with adaptive
//      GF(2^8) 0-RTT FEC and instantaneous 0ms auto-fallback to TCP if TSPU blocks UDP!
//   2. Brutal-like paced reliable UDP BulkStream (OpenBulkStream / OnBulkStream)
//      for high-loss mobile LTE channels!
// =============================================================================

const (
	probeTimeout      = 450 * time.Millisecond
	probeInterval     = 2 * time.Second
	maxMissedProbes   = 3
	udpPeerIdleExpiry = 45 * time.Second
)

type boundServerSession struct {
	sid       [16]byte
	sess      *conflux.Session
	keys      *SessionKeys
	txSeq     atomic.Uint64
	peerMu    sync.RWMutex
	peerAddr  *net.UDPAddr
	peerSeen  atomic.Int64 // unix nanos
	replayMu  sync.Mutex
	replay    replayWindow
	fecEnc    *fecEncoder
	fecDec    *fecDecoder
	rlncEnc   *SWRLNCEncoder
	rlncDec   *SWRLNCDecoder
	dgramCnt  atomic.Uint32
	bulkMu    sync.Mutex
	bulks     map[uint32]*BulkStream
}

func (b *boundServerSession) peer() *net.UDPAddr {
	b.peerMu.RLock()
	a := b.peerAddr
	b.peerMu.RUnlock()
	return a
}

func (b *boundServerSession) setPeer(a *net.UDPAddr) {
	b.peerMu.Lock()
	b.peerAddr = a
	b.peerMu.Unlock()
	b.peerSeen.Store(time.Now().UnixNano())
}

// Server listens on a single shared UDP port and dispatches packets in O(1) to bound Conflux sessions.
type Server struct {
	conn           *net.UDPConn
	obfsSeed       [32]byte
	onBulkStream   func(sess *conflux.Session, st *BulkStream)
	bulkTargetMbps int

	mu        sync.RWMutex
	byToken   map[[8]byte]*boundServerSession
	bySID     map[[16]byte]*boundServerSession
	prevTok   map[[16]byte][8]byte // Grace previous token across HLX9 PQRefreshEvery rotation!
	closed    chan struct{}
	closeOnce sync.Once

	PacketsIn       atomic.Int64
	PacketsOut      atomic.Int64
	PacketsDropped  atomic.Int64
	FECRecovered    atomic.Int64
}

// StartServer starts a single-socket Helix-UDP-Sidecar listener (e.g. ":443").
func StartServer(listenAddr string, serverStaticPub []byte, fallbackKey string, onBulkStream func(*conflux.Session, *BulkStream)) (*Server, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("udpsidecar resolve %s: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("udpsidecar listen %s: %w", listenAddr, err)
	}
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)

	s := &Server{
		conn:           conn,
		obfsSeed:       DeriveObfsSeed(serverStaticPub, fallbackKey),
		onBulkStream:   onBulkStream,
		bulkTargetMbps: 100,
		byToken:        make(map[[8]byte]*boundServerSession),
		bySID:          make(map[[16]byte]*boundServerSession),
		prevTok:        make(map[[16]byte][8]byte),
		closed:         make(chan struct{}),
	}
	go s.readLoop()
	return s, nil
}

// Addr returns the bound UDP listener address.
func (s *Server) Addr() net.Addr {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

// BindSession registers a Conflux session's HLX9 SessionMaster for O(1) UDP fast-path dispatch
// and installs a lock-free server -> client native UDP datagram fast-path hook on sess!
func (s *Server) BindSession(sess *conflux.Session, master [32]byte) error {
	if s == nil || sess == nil {
		return nil
	}
	keys, err := DeriveSessionKeys(master, sess.ID, s.obfsSeed)
	if err != nil {
		return err
	}
	bs := &boundServerSession{
		sid:     sess.ID,
		sess:    sess,
		keys:    keys,
		fecEnc:  newFECEncoder(defaultDgramFECGroupSize),
		fecDec:  newFECDecoder(256),
		rlncEnc: NewSWRLNCEncoder(8),
		rlncDec: NewSWRLNCDecoder(256),
		bulks:   make(map[uint32]*BulkStream),
	}

	s.mu.Lock()
	if old, ok := s.bySID[sess.ID]; ok {
		// If the session is ALREADY bound with an active UDP peer, keep the existing live
		// UDP session keys intact across secondary TCP leg HLX9 PQRefreshEvery rotations so
		// live UDP datagrams/BulkStreams NEVER blackhole when leg #5 rotates SessionMaster!
		// Still index the new token pointing to the active session as a grace alias.
		if old.peer() != nil && old.keys.Token != keys.Token {
			if prev, hasPrev := s.prevTok[sess.ID]; hasPrev && prev != old.keys.Token {
				delete(s.byToken, prev)
			}
			s.prevTok[sess.ID] = keys.Token
			s.byToken[keys.Token] = old
			s.mu.Unlock()
			return nil
		}
		if prev, hasPrev := s.prevTok[sess.ID]; hasPrev {
			delete(s.byToken, prev)
			delete(s.prevTok, sess.ID)
		}
		if old.keys.Token != keys.Token {
			// Retain old token as grace alias pointing to old session keys? No peer yet -> clean replace
			delete(s.byToken, old.keys.Token)
		}
	}
	s.bySID[sess.ID] = bs
	s.byToken[keys.Token] = bs
	s.mu.Unlock()

	// Install server -> client UDP fast-path on sess; automatically returns false (TCP fallback)
	// if client hasn't probed UDP yet or UDP peer went idle!
	sess.SetDatagramFastPath(func(flowID uint32, seq uint32, payload []byte) bool {
		if len(payload) > maxUDPPayload {
			return false
		}
		peer := bs.peer()
		if peer == nil {
			return false
		}
		if time.Now().UnixNano()-bs.peerSeen.Load() > int64(udpPeerIdleExpiry) {
			return false
		}
		if err := s.sendBound(bs, peer, pktDatagram, flowID, seq, payload, true); err != nil {
			return false
		}
		if len(payload) <= maxFECSmallDgramBytes {
			bs.rlncEnc.AddSource(seq, payload)
			if bs.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := bs.rlncEnc.EmitCoded(); ready {
					_ = s.sendBound(bs, peer, pktDatagramRLNC, flowID, seq, coded, false)
				}
			}
		}
		return true
	})
	return nil
}

// UnbindSession removes a closed/revoked session and closes any attached UDP BulkStreams.
func (s *Server) UnbindSession(sid [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	bs, ok := s.bySID[sid]
	if ok {
		delete(s.bySID, sid)
		delete(s.byToken, bs.keys.Token)
		if prev, hasPrev := s.prevTok[sid]; hasPrev {
			delete(s.byToken, prev)
			delete(s.prevTok, sid)
		}
	}
	s.mu.Unlock()
	if ok && bs != nil {
		bs.sess.SetDatagramFastPath(nil)
		bs.bulkMu.Lock()
		for _, st := range bs.bulks {
			_ = st.Close()
		}
		bs.bulks = nil
		bs.bulkMu.Unlock()
	}
}

func (s *Server) sendBound(bs *boundServerSession, peer *net.UDPAddr, pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	seq := bs.txSeq.Add(1)
	wire, err := SealPacket(nil, bs.keys, false, seq, pktType, flowID, subSeq, payload, jitterPad)
	if err != nil {
		return err
	}
	if _, err := s.conn.WriteToUDP(wire, peer); err != nil {
		return err
	}
	s.PacketsOut.Add(1)
	return nil
}

func (s *Server) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				continue
			}
		}
		if n < minPacketLen {
			s.PacketsDropped.Add(1)
			continue
		}
		raw := buf[:n]
		tok, pktSeq, ok := UnmaskHeader(s.obfsSeed, raw)
		if !ok {
			s.PacketsDropped.Add(1)
			continue
		}
		s.mu.RLock()
		bs := s.byToken[tok]
		s.mu.RUnlock()
		if bs == nil || bs.sess.IsClosed() {
			// Silent drop: zero bytes sent back (immune to active probing & amplification!)
			s.PacketsDropped.Add(1)
			continue
		}
		pkt, err := OpenPacket(bs.keys, true, pktSeq, raw)
		if err != nil {
			s.PacketsDropped.Add(1)
			continue
		}
		// AUD-04: Anti-replay window updated strictly AFTER AEAD auth succeeds!
		bs.replayMu.Lock()
		accepted := bs.replay.CheckAndAccept(pktSeq)
		bs.replayMu.Unlock()
		if !accepted {
			s.PacketsDropped.Add(1)
			continue
		}

		// Authenticated packet: update roaming NAT address atomically!
		bs.setPeer(peer)
		s.PacketsIn.Add(1)

		switch pkt.Type {
		case pktProbeReq:
			_ = s.sendBound(bs, peer, pktProbeResp, pkt.FlowID, pkt.SubSeq, pkt.Payload, true)
		case pktMigrateProbe:
			// v8.1 Stork connection migration PATH_CHALLENGE -> PATH_RESPONSE:
			// Peer has already proved possession of HLX9 SessionMaster via AEAD + anti-replay!
			_ = s.sendBound(bs, peer, pktMigrateOK, pkt.FlowID, pkt.SubSeq, pkt.Payload, true)
		case pktDatagram:
			if len(pkt.Payload) <= maxFECSmallDgramBytes {
				bs.fecDec.RecordData(pkt.SubSeq, pkt.Payload)
				for _, rp := range bs.rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
					s.FECRecovered.Add(1)
					bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
				}
			}
			bs.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
		case pktDatagramFEC:
			if recSeq, recPay, ok := bs.fecDec.Recover(pkt.Payload); ok {
				s.FECRecovered.Add(1)
				bs.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
			}
		case pktDatagramRLNC:
			for _, rp := range bs.rlncDec.AddCoded(pkt.Payload) {
				s.FECRecovered.Add(1)
				bs.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
			bs.bulkMu.Lock()
			st := bs.bulks[pkt.FlowID]
			isNew := false
			if st == nil && pkt.Type == pktBulkData && bs.bulks != nil && len(bs.bulks) < 64 {
				fid := pkt.FlowID
				st = NewBulkStream(fid, BulkConfig{
					TargetMbps: s.bulkTargetMbps,
					EnableFEC:  true,
				}, func(pt byte, f uint32, sq uint32, pay []byte) error {
					p := bs.peer()
					if p == nil {
						return io.ErrClosedPipe
					}
					return s.sendBound(bs, p, pt, f, sq, pay, false)
				})
				bs.bulks[fid] = st
				isNew = true
			}
			bs.bulkMu.Unlock()
			if isNew && s.onBulkStream != nil {
				go s.onBulkStream(bs.sess, st)
			}
			if st != nil {
				st.HandlePacket(pkt)
				if pkt.Type == pktBulkClose {
					bs.bulkMu.Lock()
					delete(bs.bulks, pkt.FlowID)
					bs.bulkMu.Unlock()
				}
			}
		}
	}
}

// Close shuts down the UDP listener and unbinds all sessions cleanly.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.conn != nil {
			err = s.conn.Close()
		}
		s.mu.Lock()
		all := make([]*boundServerSession, 0, len(s.bySID))
		for _, bs := range s.bySID {
			all = append(all, bs)
		}
		s.bySID = make(map[[16]byte]*boundServerSession)
		s.byToken = make(map[[8]byte]*boundServerSession)
		s.mu.Unlock()
		for _, bs := range all {
			bs.sess.SetDatagramFastPath(nil)
			bs.bulkMu.Lock()
			for _, st := range bs.bulks {
				_ = st.Close()
			}
			bs.bulks = nil
			bs.bulkMu.Unlock()
		}
	})
	return err
}

// Client attaches a lightweight stateless UDP fast-path + optional Brutal BulkStream to a live Conflux Session.
type Client struct {
	sess      *conflux.Session
	conn      *net.UDPConn
	writeMu   sync.Mutex
	keys      *SessionKeys
	txSeq     atomic.Uint64
	healthy   atomic.Bool
	rttUs     atomic.Int64
	missed    atomic.Int32
	lastUseNs atomic.Int64
	enableFEC bool

	probeMu   sync.Mutex
	probeWait map[uint32]chan time.Time
	probeSeq  atomic.Uint32

	replayMu sync.Mutex
	replay   replayWindow
	fecEnc   *fecEncoder
	fecDec   *fecDecoder
	rlncEnc  *SWRLNCEncoder
	rlncDec  *SWRLNCDecoder
	dgramCnt atomic.Uint32

	migrateMu   sync.Mutex
	migrateWait map[uint32]chan []byte
	migrated    atomic.Bool

	bulkMu    sync.Mutex
	bulks     map[uint32]*BulkStream
	nextBulk  atomic.Uint32

	PacketsIn    atomic.Int64
	PacketsOut   atomic.Int64
	FECRecovered atomic.Int64

	closed    chan struct{}
	closeOnce sync.Once
}

// ClientOptions configures the client-side Helix-UDP-Sidecar.
type ClientOptions struct {
	ServerStaticPub []byte
	FallbackKey     string
	EnableFEC       bool
	SendCPSWarmup   bool // Send 1 benign STUN/CPS warmup packet before probing
	DialUDP         func(ctx context.Context, addr string) (*net.UDPConn, error)
}

// AttachClient opens a UDP-Sidecar channel bound to sess (using its HLX9 SessionMaster),
// probes UDP reachability, and wires automatic 0ms fallback to TCP if UDP is blocked or degrades.
func AttachClient(ctx context.Context, serverUDPAddr string, sess *conflux.Session, opts ClientOptions) (*Client, error) {
	if sess == nil {
		return nil, fmt.Errorf("udpsidecar: nil conflux session")
	}
	master, ok := sess.SessionMaster()
	if !ok {
		return nil, fmt.Errorf("udpsidecar: session master not established yet")
	}
	obfsSeed := DeriveObfsSeed(opts.ServerStaticPub, opts.FallbackKey)
	keys, err := DeriveSessionKeys(master, sess.ID, obfsSeed)
	if err != nil {
		return nil, err
	}

	var conn *net.UDPConn
	if opts.DialUDP != nil {
		conn, err = opts.DialUDP(ctx, serverUDPAddr)
	} else {
		raddr, rerr := net.ResolveUDPAddr("udp", serverUDPAddr)
		if rerr != nil {
			return nil, rerr
		}
		conn, err = net.DialUDP("udp", nil, raddr)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(2 << 20)
	_ = conn.SetWriteBuffer(2 << 20)

	c := &Client{
		sess:        sess,
		conn:        conn,
		keys:        keys,
		enableFEC:   opts.EnableFEC,
		probeWait:   make(map[uint32]chan time.Time),
		migrateWait: make(map[uint32]chan []byte),
		fecEnc:      newFECEncoder(defaultDgramFECGroupSize),
		fecDec:      newFECDecoder(256),
		rlncEnc:     NewSWRLNCEncoder(8),
		rlncDec:     NewSWRLNCDecoder(256),
		bulks:       make(map[uint32]*BulkStream),
		closed:      make(chan struct{}),
	}
	c.lastUseNs.Store(time.Now().UnixNano())
	if opts.SendCPSWarmup {
		_, _ = conn.Write(BuildCPSWarmupPacket())
	}
	go c.readLoop()

	// Probe UDP reachability synchronously (bounded <= 450ms); if TSPU blocks UDP,
	// healthy stays false and TCP cmdDATAGRAM handles everything seamlessly!
	if rtt, perr := c.Probe(ctx); perr == nil {
		c.rttUs.Store(rtt.Microseconds())
		c.healthy.Store(true)
	}

	// Install lock-free datagram fast-path onto Conflux Session.
	sess.SetDatagramFastPath(func(flowID uint32, seq uint32, payload []byte) bool {
		if !c.healthy.Load() || len(payload) > maxUDPPayload {
			return false
		}
		c.lastUseNs.Store(time.Now().UnixNano())
		if err := c.sendPacket(pktDatagram, flowID, seq, payload, true); err != nil {
			c.healthy.Store(false)
			return false
		}
		if c.enableFEC && len(payload) <= maxFECSmallDgramBytes {
			c.rlncEnc.AddSource(seq, payload)
			if c.dgramCnt.Add(1)%4 == 0 {
				if coded, ready := c.rlncEnc.EmitCoded(); ready {
					_ = c.sendPacket(pktDatagramRLNC, flowID, seq, coded, false)
				}
			}
		}
		return true
	})

	go c.healthLoop()
	return c, nil
}

// Healthy reports whether native UDP fast-path is currently active (false = seamless TCP fallback).
func (c *Client) Healthy() bool {
	if c == nil {
		return false
	}
	return c.healthy.Load()
}

// RTT returns the last measured native UDP round-trip latency.
func (c *Client) RTT() time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.rttUs.Load()) * time.Microsecond
}

// Probe performs one lightweight LWO-masked UDP RTT probe.
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	if c == nil {
		return 0, ErrUDPBlocked
	}
	pid := c.probeSeq.Add(1)
	ch := make(chan time.Time, 1)
	c.probeMu.Lock()
	c.probeWait[pid] = ch
	c.probeMu.Unlock()
	defer func() {
		c.probeMu.Lock()
		delete(c.probeWait, pid)
		c.probeMu.Unlock()
	}()

	var tsBuf [8]byte
	t0 := time.Now()
	binary.BigEndian.PutUint64(tsBuf[:], uint64(t0.UnixNano()))
	if err := c.sendPacket(pktProbeReq, 0, pid, tsBuf[:], true); err != nil {
		return 0, err
	}

	timer := time.NewTimer(probeTimeout)
	defer timer.Stop()
	select {
	case t1 := <-ch:
		return t1.Sub(t0), nil
	case <-timer.C:
		return 0, ErrUDPBlocked
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.closed:
		return 0, io.ErrClosedPipe
	}
}

// OpenBulkStream opens a Brutal-paced reliable UDP bulk stream (Mode 2) over this sidecar.
func (c *Client) OpenBulkStream(targetMbps int) (*BulkStream, error) {
	if c == nil || !c.healthy.Load() {
		return nil, ErrUDPBlocked
	}
	fid := c.nextBulk.Add(1)
	st := NewBulkStream(fid, BulkConfig{
		TargetMbps: targetMbps,
		EnableFEC:  true,
	}, func(pt byte, f uint32, sq uint32, pay []byte) error {
		c.lastUseNs.Store(time.Now().UnixNano())
		return c.sendPacket(pt, f, sq, pay, false)
	})
	c.bulkMu.Lock()
	c.bulks[fid] = st
	c.bulkMu.Unlock()
	return st, nil
}

func (c *Client) sendPacket(pktType byte, flowID, subSeq uint32, payload []byte, jitterPad bool) error {
	seq := c.txSeq.Add(1)
	wire, err := SealPacket(nil, c.keys, true, seq, pktType, flowID, subSeq, payload, jitterPad)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_, err = c.conn.Write(wire)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.PacketsOut.Add(1)
	return nil
}

func (c *Client) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
				continue
			}
		}
		if n < minPacketLen {
			continue
		}
		raw := buf[:n]
		tok, pktSeq, ok := UnmaskHeader(c.keys.ObfsSeed, raw)
		if !ok || tok != c.keys.Token {
			continue
		}
		pkt, err := OpenPacket(c.keys, false, pktSeq, raw)
		if err != nil {
			continue
		}
		c.replayMu.Lock()
		accepted := c.replay.CheckAndAccept(pktSeq)
		c.replayMu.Unlock()
		if !accepted {
			continue
		}
		c.PacketsIn.Add(1)

		switch pkt.Type {
		case pktProbeResp:
			c.probeMu.Lock()
			ch := c.probeWait[pkt.SubSeq]
			c.probeMu.Unlock()
			if ch != nil {
				select {
				case ch <- time.Now():
				default:
				}
			}
		case pktMigrateOK:
			c.migrateMu.Lock()
			ch := c.migrateWait[pkt.SubSeq]
			c.migrateMu.Unlock()
			if ch != nil {
				cp := make([]byte, len(pkt.Payload))
				copy(cp, pkt.Payload)
				select {
				case ch <- cp:
				default:
				}
			}
		case pktDatagram:
			if len(pkt.Payload) <= maxFECSmallDgramBytes {
				c.fecDec.RecordData(pkt.SubSeq, pkt.Payload)
				for _, rp := range c.rlncDec.AddSource(pkt.SubSeq, pkt.Payload) {
					c.FECRecovered.Add(1)
					c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
				}
			}
			c.sess.DeliverExternalDatagram(pkt.FlowID, pkt.SubSeq, pkt.Payload)
		case pktDatagramFEC:
			if recSeq, recPay, ok := c.fecDec.Recover(pkt.Payload); ok {
				c.FECRecovered.Add(1)
				c.sess.DeliverExternalDatagram(pkt.FlowID, recSeq, recPay)
			}
		case pktDatagramRLNC:
			for _, rp := range c.rlncDec.AddCoded(pkt.Payload) {
				c.FECRecovered.Add(1)
				c.sess.DeliverExternalDatagram(pkt.FlowID, rp.Seq, rp.Data)
			}
		case pktBulkData, pktBulkACK, pktBulkFEC, pktBulkRLNC, pktBulkClose:
			c.bulkMu.Lock()
			st := c.bulks[pkt.FlowID]
			c.bulkMu.Unlock()
			if st != nil {
				st.HandlePacket(pkt)
			}
		}
	}
}

func (c *Client) healthLoop() {
	t := time.NewTicker(probeInterval)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-c.sess.Closed():
			_ = c.Close()
			return
		case <-t.C:
			// Battery optimization: only probe UDP while UDP datagrams/bulk have been active recently!
			if time.Now().UnixNano()-c.lastUseNs.Load() > int64(25*time.Second) {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			rtt, err := c.Probe(ctx)
			cancel()
			if err == nil {
				c.missed.Store(0)
				c.rttUs.Store(rtt.Microseconds())
				c.healthy.Store(true)
			} else if c.missed.Add(1) >= maxMissedProbes {
				// Auto-disable fast-path -> seamless 0ms fallback to TCP cmdDATAGRAM!
				c.healthy.Store(false)
			}
		}
	}
}

// Close detaches the UDP fast-path and releases the UDP socket cleanly.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.healthy.Store(false)
		if c.sess != nil {
			c.sess.SetDatagramFastPath(nil)
		}
		close(c.closed)
		if c.conn != nil {
			err = c.conn.Close()
		}
		c.bulkMu.Lock()
		for _, st := range c.bulks {
			_ = st.Close()
		}
		c.bulks = nil
		c.bulkMu.Unlock()
	})
	return err
}
