package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"net"
	"sort"
	"sync"
	"time"

	"proto-lab/experiments/v5_lab/track2_coded_conflux/live"
	"proto-lab/experiments/v5_lab/track2_coded_conflux/rlnc"
)

var startMono = time.Now()

func serverMonoNs() int64 {
	return time.Since(startMono).Nanoseconds()
}

type deliveredSample struct {
	sentAtClientNs int64
	deliveredSrvNs int64
	recovered      bool
}

type sessionState struct {
	id         uint64
	totalCells uint32
	createdAt  time.Time

	mu          sync.Mutex
	lastActive  time.Time
	udpAddr     *net.UDPAddr
	decoder     *rlnc.Decoder
	reasm       *rlnc.InOrderReassembler
	hasher      hash.Hash
	firstCellNs int64
	lastCellNs  int64
	samples     []deliveredSample
	doneCh      chan struct{}
	doneClosed  bool
}

func newSessionState(id uint64, totalCells uint32) *sessionState {
	now := time.Now()
	return &sessionState{
		id:         id,
		totalCells: totalCells,
		createdAt:  now,
		lastActive: now,
		decoder:    rlnc.NewDecoder(),
		reasm:      rlnc.NewInOrderReassembler(),
		hasher:     sha256.New(),
		samples:    make([]deliveredSample, 0, totalCells),
		doneCh:     make(chan struct{}),
	}
}

func (s *sessionState) ingestCell(c *rlnc.Cell, udpConn *net.UDPConn, obscura *rlnc.ObscuraUDPCodec) {
	nowNs := serverMonoNs()
	s.mu.Lock()
	s.lastActive = time.Now()
	if s.firstCellNs == 0 {
		s.firstCellNs = nowNs
	}
	decoded := s.decoder.AddCell(c)
	var acks []rlnc.DecodedCell
	for _, dc := range decoded {
		ready := s.reasm.Push(dc)
		for _, rdc := range ready {
			s.hasher.Write(rdc.Payload)
			s.lastCellNs = nowNs
			s.samples = append(s.samples, deliveredSample{
				sentAtClientNs: rdc.SentAtNs,
				deliveredSrvNs: nowNs,
				recovered:      rdc.RecoveredByRLNC,
			})
			acks = append(acks, rdc)
		}
	}
	if s.totalCells > 0 && s.reasm.NextSeq() >= uint64(s.totalCells) && !s.doneClosed {
		s.doneClosed = true
		close(s.doneCh)
	}
	uAddr := s.udpAddr
	s.mu.Unlock()

	// Send lightweight UDP delivery ACK back to client for zero-skew RTT verification
	if uAddr != nil && len(acks) > 0 {
		for _, a := range acks {
			var ackPay [17]byte
			binary.BigEndian.PutUint64(ackPay[0:8], a.GlobalSeq)
			binary.BigEndian.PutUint64(ackPay[8:16], uint64(a.SentAtNs))
			if a.RecoveredByRLNC {
				ackPay[16] = 1
			}
			if dg, err := obscura.Pack(s.id, rlnc.UDPPacketAck, ackPay[:], 64); err == nil {
				_, _ = udpConn.WriteToUDP(dg, uAddr)
			}
		}
	}
}

func (s *sessionState) buildSummary(clockOffsetNs int64) live.ServerSessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.decoder.Stats()
	delivered := uint32(s.reasm.NextSeq())
	shaHex := hex.EncodeToString(s.hasher.Sum(nil))

	lats := make([]float64, 0, len(s.samples))
	for _, smp := range s.samples {
		// Calibrated one-way delivery latency: deliveredSrvNs - (sentAtClientNs + clockOffsetNs)
		latMs := float64(smp.deliveredSrvNs-(smp.sentAtClientNs+clockOffsetNs)) / 1e6
		if latMs < 0.01 {
			latMs = 0.01
		}
		lats = append(lats, latMs)
	}
	p50, p95, p99, mean := calcPct(lats)

	durMs := float64(s.lastCellNs-s.firstCellNs) / 1e6
	if durMs < 0.1 {
		durMs = 0.1
	}
	goodputMbps := (float64(delivered) * rlnc.CellPayloadSize * 8.0) / ((durMs / 1000.0) * 1e6)

	return live.ServerSessionSummary{
		SessionID:             s.id,
		CellsExpected:         s.totalCells,
		CellsDeliveredInOrder: delivered,
		SHA256Hex:             shaHex,
		SystematicReceived:    st.SystematicReceived,
		ParityReceived:        st.ParityReceived,
		RLNCInstantRecoveries: st.RLNCInstantRecoveries,
		DuplicatesIgnored:     st.DuplicatesIgnored,
		RedundantParity:       st.RedundantParity,
		InOrderP50Ms:          round2(p50),
		InOrderP95Ms:          round2(p95),
		InOrderP99Ms:          round2(p99),
		InOrderMeanMs:         round2(mean),
		ServerDurationMs:      round2(durMs),
		ServerGoodputMbps:     round2(goodputMbps),
	}
}

type server struct {
	obscura *rlnc.ObscuraUDPCodec
	udpConn *net.UDPConn
	verbose bool

	mu       sync.Mutex
	sessions map[uint64]*sessionState
}

func (srv *server) getOrCreate(id uint64, totalCells uint32) *sessionState {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	s, ok := srv.sessions[id]
	if !ok {
		s = newSessionState(id, totalCells)
		srv.sessions[id] = s
	} else if totalCells > 0 && s.totalCells == 0 {
		s.mu.Lock()
		s.totalCells = totalCells
		s.mu.Unlock()
	}
	return s
}

func (srv *server) gcLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		cutoff := time.Now().Add(-2 * time.Minute)
		srv.mu.Lock()
		for id, s := range srv.sessions {
			s.mu.Lock()
			stale := s.lastActive.Before(cutoff)
			s.mu.Unlock()
			if stale {
				delete(srv.sessions, id)
			}
		}
		srv.mu.Unlock()
	}
}

func (srv *server) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, raddr, err := srv.udpConn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[udp] read error: %v", err)
			return
		}
		sid, pktType, payload, err := srv.obscura.Unpack(buf[:n])
		if err != nil {
			continue
		}
		switch pktType {
		case rlnc.UDPPacketP0:
			// STORM P0 Real-Time Plane: immediate zero-lock echo back via Obscura UDP!
			if dg, err := srv.obscura.Pack(sid, rlnc.UDPPacketP0Echo, payload, rlnc.UDPP0PadTarget); err == nil {
				_, _ = srv.udpConn.WriteToUDP(dg, raddr)
			}
		case rlnc.UDPPacketProbe:
			// Peekaboo UDP probe/data echo: echo [8B sentNs][4B rxLen]
			if len(payload) >= 8 {
				var rep [12]byte
				copy(rep[0:8], payload[0:8])
				binary.BigEndian.PutUint32(rep[8:12], uint32(len(payload)))
				if dg, err := srv.obscura.Pack(sid, rlnc.UDPPacketEcho, rep[:], 64); err == nil {
					_, _ = srv.udpConn.WriteToUDP(dg, raddr)
				}
			}
		case rlnc.UDPPacketParity:
			sess := srv.getOrCreate(sid, 0)
			sess.mu.Lock()
			sess.udpAddr = raddr
			sess.mu.Unlock()
			cell, err := rlnc.UnmarshalCell(payload)
			if err != nil {
				continue
			}
			sess.ingestCell(cell, srv.udpConn, srv.obscura)
		}
	}
}

func (srv *server) handleTCP(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))

	ft, pay, err := rlnc.ReadTCPFrame(conn)
	if err != nil {
		return
	}
	if ft != rlnc.TCPFrameHello {
		return
	}
	hello, err := live.UnmarshalHello(pay)
	if err != nil {
		return
	}
	sess := srv.getOrCreate(hello.SessionID, hello.TotalCells)

	var okBuf [12]byte
	copy(okBuf[0:4], "A5OK")
	binary.BigEndian.PutUint64(okBuf[4:12], uint64(serverMonoNs()))
	if err := rlnc.WriteTCPFrame(conn, rlnc.TCPFrameHelloOK, okBuf[:]); err != nil {
		return
	}
	if srv.verbose {
		log.Printf("[tcp] attached session=%x leg=%d totalCells=%d from=%s", hello.SessionID, hello.LegID, hello.TotalCells, conn.RemoteAddr())
	}

	var writeMu sync.Mutex
	writeFrame := func(frameType uint8, p []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return rlnc.WriteTCPFrame(conn, frameType, p)
	}

	for {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
		ft, pay, err := rlnc.ReadTCPFrame(conn)
		if err != nil {
			if err != io.EOF && srv.verbose {
				log.Printf("[tcp] session=%x leg=%d closed: %v", hello.SessionID, hello.LegID, err)
			}
			return
		}
		switch ft {
		case rlnc.TCPFramePing:
			if len(pay) >= 8 {
				var pong [16]byte
				copy(pong[0:8], pay[0:8])
				binary.BigEndian.PutUint64(pong[8:16], uint64(serverMonoNs()))
				_ = writeFrame(rlnc.TCPFramePong, pong[:])
			}
		case rlnc.TCPFrameCell:
			cell, err := rlnc.UnmarshalCell(pay)
			if err != nil {
				continue
			}
			sess.ingestCell(cell, srv.udpConn, srv.obscura)
		case rlnc.TCPFrameP0Bulk:
			// WITHOUT STORM baseline: P0 probe multiplexed in-band over TCP bulk pipe -> echo on same TCP!
			_ = writeFrame(rlnc.TCPFrameP0Echo, pay)
		case rlnc.TCPFrameHuma:
			// Peekaboo live TCP / Huma-Fallback burst echo: [8B sentNs][4B rxLen]
			if len(pay) >= 8 {
				var rep [12]byte
				copy(rep[0:8], pay[0:8])
				binary.BigEndian.PutUint32(rep[8:12], uint32(len(pay)))
				_ = writeFrame(rlnc.TCPFrameHuma, rep[:])
			}
		case rlnc.TCPFrameEndTest:
			var offsetNs int64
			if len(pay) >= 8 {
				offsetNs = int64(binary.BigEndian.Uint64(pay[0:8]))
			}
			// Wait for any final in-flight cells if not yet complete (exits instantaneously once doneCh closes)
			select {
			case <-sess.doneCh:
			case <-time.After(2500 * time.Millisecond):
			}
			summary := sess.buildSummary(offsetNs)
			raw, _ := json.Marshal(summary)
			_ = writeFrame(rlnc.TCPFrameSummary, raw)
			if srv.verbose {
				log.Printf("[summary] session=%x delivered=%d/%d rlncRec=%d dups=%d p99=%.1fms mbps=%.2f",
					summary.SessionID, summary.CellsDeliveredInOrder, summary.CellsExpected,
					summary.RLNCInstantRecoveries, summary.DuplicatesIgnored, summary.InOrderP99Ms, summary.ServerGoodputMbps)
			}
			return
		}
	}
}

func calcPct(vals []float64) (p50, p95, p99, mean float64) {
	if len(vals) == 0 {
		return 0, 0, 0, 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	sum := 0.0
	for _, v := range cp {
		sum += v
	}
	mean = sum / float64(len(cp))
	get := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(len(cp)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(cp) {
			idx = len(cp) - 1
		}
		return cp[idx]
	}
	return get(0.50), get(0.95), get(0.99), mean
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func main() {
	tcpFlag := flag.String("tcp", ":"+live.DefaultTCPPort, "TCP listen address (e.g. :18445)")
	udpFlag := flag.String("udp", ":"+live.DefaultUDPPort, "UDP listen address (e.g. :18443)")
	psk := flag.String("psk", live.DefaultPSK, "Obscura UDP pre-shared key")
	verbose := flag.Bool("v", false, "verbose logging")
	flag.Parse()

	tcpAddr := live.NormalizeListenAddr(*tcpFlag)
	udpAddrStr := live.NormalizeListenAddr(*udpFlag)

	uAddr, err := net.ResolveUDPAddr("udp", udpAddrStr)
	if err != nil {
		log.Fatalf("resolve udp %s: %v", udpAddrStr, err)
	}
	udpConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		log.Fatalf("listen udp %s: %v", udpAddrStr, err)
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	tcpLn, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		log.Fatalf("listen tcp %s: %v", tcpAddr, err)
	}

	srv := &server{
		obscura:  rlnc.NewObscuraUDPCodec(*psk),
		udpConn:  udpConn,
		verbose:  *verbose,
		sessions: make(map[uint64]*sessionState),
	}
	go srv.gcLoop()
	go srv.serveUDP()

	fmt.Printf("v5lab_track2_server listening on TCP %s and UDP %s (Obscura zero-QUIC)\n", tcpAddr, udpAddrStr)
	for {
		conn, err := tcpLn.Accept()
		if err != nil {
			log.Printf("tcp accept error: %v", err)
			continue
		}
		go srv.handleTCP(conn)
	}
}
