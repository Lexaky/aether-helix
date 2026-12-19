package whitelist

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// PROTOTYPE 4: HELIX-SLIPSTREAM — MULTIPATH DNS TUNNEL (UDP/53 + RFC 8484 DoH)
//              WITH ADAPTIVE MULTI-RESOLVER SCHEDULER & N2 McEliece-96B BOOTSTRAP
//
// Inspired by EndPositive/slipstream & Mygod/slipstream-rust:
//   - Encodes arbitrary reliable frames into RFC 1035 + EDNS0 (4096B) DNS queries
//     (strictly obeying 63-byte label & 253-byte QNAME limits with unpadded Base32).
//   - Downlink packs raw binary frames inside TXT/NULL RDATA (zero Base32 bloat on downlink!).
//   - Multipath Resolver Pool: stripes concurrent DNS queries across N recursive resolvers
//     (e.g. ISP DNS + Yandex 77.88.8.8 + Yandex 77.88.8.1 + DoH common.dot.dns.yandex.net)
//     with per-resolver EWMA RTT & AIMD congestion pacing!
//   - Single-Query N2 Classic McEliece PDK (96B CT) Bootstrap: fits the entire post-quantum
//     ciphertext (154 Base32 chars across 3 labels) inside ONE single DNS query!
// =============================================================================

var dnsB32 = base32.HexEncoding.WithPadding(base32.NoPadding)

const (
	dnsTypeTXT  uint16 = 16
	dnsTypeNULL uint16 = 10

	dnsWirePoll byte = 0x00 // Empty poll query to pull downlink data
	dnsWireData byte = 0x01 // Uplink datagram carrying ReliableDgramConn packet
	dnsWirePQ   byte = 0x02 // Single-query N2 Classic McEliece 96B PQ bootstrap!

	// Max binary bytes per DNS QNAME uplink given ~20B base domain (e.g. "t.example.org"):
	// ~180 Base32 chars = 112 binary bytes safely inside RFC 1035 253B QNAME limit!
	slipstreamMaxUpPayload   = 92  // 92B + 19B ARQ + 5B header = 116B -> 186 Base32 chars -> 3 labels!
	slipstreamMaxDownPayload = 900 // Fits comfortably in single EDNS0 4096B TXT/NULL response!
)

// EncodeSingleQueryMcElieceBootstrap packs the 96-byte N2 Classic McEliece mceliece348864
// ciphertext + 4B session tag into ONE single RFC 1035 compliant DNS QNAME!
func EncodeSingleQueryMcElieceBootstrap(sessID uint32, mcelieceCT []byte, baseDomain string) (string, error) {
	if len(mcelieceCT) != 96 {
		return "", fmt.Errorf("expected 96B McEliece ciphertext, got %dB", len(mcelieceCT))
	}
	raw := make([]byte, 1+4+96)
	raw[0] = dnsWirePQ
	binary.BigEndian.PutUint32(raw[1:5], sessID)
	copy(raw[5:], mcelieceCT)
	return encodeBytesToDNSQName(raw, baseDomain)
}

// DecodeSingleQueryMcElieceBootstrap extracts (sessID, 96B mcelieceCT) from a single DNS QNAME.
func DecodeSingleQueryMcElieceBootstrap(qname, baseDomain string) (uint32, []byte, error) {
	raw, err := decodeDNSQNameToBytes(qname, baseDomain)
	if err != nil {
		return 0, nil, err
	}
	if len(raw) != 1+4+96 || raw[0] != dnsWirePQ {
		return 0, nil, errors.New("not a valid single-query McEliece PQ bootstrap")
	}
	return binary.BigEndian.Uint32(raw[1:5]), raw[5:], nil
}

func encodeBytesToDNSQName(raw []byte, baseDomain string) (string, error) {
	enc := strings.ToLower(dnsB32.EncodeToString(raw))
	baseDomain = strings.Trim(strings.ToLower(baseDomain), ".")
	var labels []string
	for len(enc) > 0 {
		n := len(enc)
		if n > 60 {
			n = 60
		}
		labels = append(labels, enc[:n])
		enc = enc[n:]
	}
	qname := strings.Join(labels, ".") + "." + baseDomain
	if len(qname) > 253 {
		return "", fmt.Errorf("encoded QNAME length %d exceeds RFC 1035 253B limit", len(qname))
	}
	return qname, nil
}

func decodeDNSQNameToBytes(qname, baseDomain string) ([]byte, error) {
	q := strings.Trim(strings.ToLower(qname), ".")
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	suffix := "." + base
	if !strings.HasSuffix(q, suffix) {
		return nil, errors.New("qname does not match tunnel base domain")
	}
	prefix := strings.TrimSuffix(q, suffix)
	joined := strings.ToUpper(strings.ReplaceAll(prefix, ".", ""))
	if joined == "" {
		return nil, errors.New("empty tunnel payload")
	}
	return dnsB32.DecodeString(joined)
}

// buildSlipstreamDNSQuery builds a full RFC 1035 + EDNS0 (4096B) DNS query packet.
func buildSlipstreamDNSQuery(id uint16, qname string, qtype uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)
	buf.Write(hdr[:])
	writeDNSName(&buf, qname)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qtype)
	binary.BigEndian.PutUint16(qt[2:4], 1) // IN
	buf.Write(qt[:])
	// EDNS0 OPT RR (UDP size = 4096)
	buf.Write([]byte{0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return buf.Bytes()
}

// parseDNSQuestion parses transaction ID, QNAME, QTYPE, and end offset of question section.
func parseDNSQuestion(pkt []byte) (id uint16, qname string, qtype uint16, qEnd int, err error) {
	if len(pkt) < 12 {
		return 0, "", 0, 0, errors.New("dns packet too short")
	}
	id = binary.BigEndian.Uint16(pkt[0:2])
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd < 1 {
		return 0, "", 0, 0, errors.New("dns packet has no questions")
	}
	off := 12
	var parts []string
	for {
		if off >= len(pkt) {
			return 0, "", 0, 0, errors.New("truncated dns qname")
		}
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if (l&0xC0) != 0 || off+l > len(pkt) {
			return 0, "", 0, 0, errors.New("invalid dns label")
		}
		parts = append(parts, string(pkt[off:off+l]))
		off += l
	}
	if off+4 > len(pkt) {
		return 0, "", 0, 0, errors.New("truncated dns qtype")
	}
	qtype = binary.BigEndian.Uint16(pkt[off : off+2])
	qEnd = off + 4
	return id, strings.Join(parts, "."), qtype, qEnd, nil
}

// buildSlipstreamDNSResponse crafts an authoritative TXT response carrying raw binary chunks
// split into <=255B TXT character-strings (zero Base32 overhead on downlink!).
func buildSlipstreamDNSResponse(req []byte, qEnd int, qtype uint16, payload []byte) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	copy(hdr[0:2], req[0:2])                      // echo ID
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400)  // QR=1, AA=1, NOERROR
	binary.BigEndian.PutUint16(hdr[4:6], 1)       // QDCOUNT=1
	if len(payload) > 0 {
		binary.BigEndian.PutUint16(hdr[6:8], 1) // ANCOUNT=1
	}
	binary.BigEndian.PutUint16(hdr[10:12], 1) // ARCOUNT=1 (EDNS0 OPT)
	buf.Write(hdr[:])
	buf.Write(req[12:qEnd]) // echo exact Question section

	if len(payload) > 0 {
		// Pointer to QNAME at offset 12 (0xC00C)
		buf.Write([]byte{0xC0, 0x0C})
		var rr [8]byte
		binary.BigEndian.PutUint16(rr[0:2], qtype)
		binary.BigEndian.PutUint16(rr[2:4], 1) // IN
		binary.BigEndian.PutUint32(rr[4:8], 0) // TTL=0 (never cache!)
		buf.Write(rr[:])

		if qtype == dnsTypeTXT {
			// Split into <=255B TXT strings
			var rdata bytes.Buffer
			for off := 0; off < len(payload); off += 255 {
				end := off + 255
				if end > len(payload) {
					end = len(payload)
				}
				rdata.WriteByte(byte(end - off))
				rdata.Write(payload[off:end])
			}
			var rdl [2]byte
			binary.BigEndian.PutUint16(rdl[:], uint16(rdata.Len()))
			buf.Write(rdl[:])
			buf.Write(rdata.Bytes())
		} else {
			var rdl [2]byte
			binary.BigEndian.PutUint16(rdl[:], uint16(len(payload)))
			buf.Write(rdl[:])
			buf.Write(payload)
		}
	}
	// EDNS0 OPT RR
	buf.Write([]byte{0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return buf.Bytes()
}

// extractSlipstreamResponsePayload extracts raw downlink payload from a TXT or NULL DNS answer.
func extractSlipstreamResponsePayload(resp []byte, expectedID uint16) ([]byte, error) {
	if len(resp) < 12 {
		return nil, errors.New("short dns response")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedID {
		return nil, errors.New("dns txid mismatch")
	}
	if (resp[3] & 0x0F) != 0 {
		return nil, fmt.Errorf("dns rcode=%d", resp[3]&0x0F)
	}
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	if ancount == 0 {
		return nil, nil // valid empty poll response
	}
	_, _, _, off, err := parseDNSQuestion(resp)
	if err != nil {
		return nil, err
	}
	// Skip Answer NAME (pointer or labels)
	for off < len(resp) {
		b := resp[off]
		if b == 0 {
			off++
			break
		}
		if (b & 0xC0) == 0xC0 {
			off += 2
			break
		}
		off += 1 + int(b)
	}
	if off+10 > len(resp) {
		return nil, errors.New("truncated dns answer header")
	}
	atype := binary.BigEndian.Uint16(resp[off : off+2])
	rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
	off += 10
	if off+rdlen > len(resp) {
		return nil, errors.New("truncated dns rdata")
	}
	rdata := resp[off : off+rdlen]
	if atype == dnsTypeTXT {
		var out []byte
		for p := 0; p < len(rdata); {
			segLen := int(rdata[p])
			p++
			if p+segLen > len(rdata) {
				return nil, errors.New("corrupt TXT segment")
			}
			out = append(out, rdata[p:p+segLen]...)
			p += segLen
		}
		return out, nil
	}
	return append([]byte(nil), rdata...), nil
}

// =============================================================================
// MULTIPATH RESOLVER POOL (ADAPTIVE EWMA RTT + AIMD CONGESTION PACING)
// =============================================================================

// DNSResolverEndpoint specifies a recursive UDP or DoH resolver for Slipstream striping.
type DNSResolverEndpoint struct {
	Addr  string // UDP "77.88.8.8:53" OR DoH "https://common.dot.dns.yandex.net/dns-query"
	IsDoH bool
}

type resolverState struct {
	ep       DNSResolverEndpoint
	mu       sync.Mutex
	ewmaRTT  time.Duration
	cwnd     float64 // adaptive concurrent query window
	inflight int
	errors   int
	coolTill time.Time
	httpCli  *http.Client
}

func (rs *resolverState) score(now time.Time) float64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if now.Before(rs.coolTill) {
		return 1e9
	}
	if float64(rs.inflight) >= rs.cwnd {
		return 1e8 + float64(rs.inflight)*1000
	}
	rttMs := float64(rs.ewmaRTT.Microseconds()) / 1000.0
	if rttMs < 1 {
		rttMs = 1
	}
	return rttMs * (1.0 + float64(rs.inflight)/max(rs.cwnd, 1.0))
}

func (rs *resolverState) query(ctx context.Context, wire []byte, id uint16) ([]byte, error) {
	rs.mu.Lock()
	rs.inflight++
	rs.mu.Unlock()
	defer func() {
		rs.mu.Lock()
		rs.inflight--
		rs.mu.Unlock()
	}()

	start := time.Now()
	var resp []byte
	var err error
	if rs.ep.IsDoH {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, rs.ep.Addr, bytes.NewReader(wire))
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		hresp, herr := rs.httpCli.Do(req)
		if herr == nil {
			resp, err = io.ReadAll(io.LimitReader(hresp.Body, 8192))
			_ = hresp.Body.Close()
			if err == nil && hresp.StatusCode != http.StatusOK {
				err = fmt.Errorf("doh http %d", hresp.StatusCode)
			}
		} else {
			err = herr
		}
	} else {
		var d net.Dialer
		c, derr := d.DialContext(ctx, "udp", rs.ep.Addr)
		if derr != nil {
			err = derr
		} else {
			if dl, ok := ctx.Deadline(); ok {
				_ = c.SetDeadline(dl)
			}
			if _, werr := c.Write(wire); werr != nil {
				err = werr
			} else {
				buf := make([]byte, 4096)
				n, rerr := c.Read(buf)
				if rerr != nil {
					err = rerr
				} else {
					resp = buf[:n]
				}
			}
			_ = c.Close()
		}
	}

	rtt := time.Since(start)
	rs.mu.Lock()
	if err != nil {
		rs.errors++
		rs.cwnd = max(1.0, rs.cwnd*0.5) // Multiplicative decrease on timeout/rate-limit
		if rs.errors >= 3 {
			rs.coolTill = time.Now().Add(2 * time.Second)
		}
	} else {
		rs.errors = 0
		if rs.ewmaRTT == 0 {
			rs.ewmaRTT = rtt
		} else {
			rs.ewmaRTT = (rs.ewmaRTT*7 + rtt) / 8
		}
		if rs.cwnd < 16 {
			rs.cwnd += 0.25 // Additive increase
		}
	}
	rs.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return extractSlipstreamResponsePayload(resp, id)
}

// SlipstreamConfig configures the Multipath QUIC-inspired DNS client.
type SlipstreamConfig struct {
	BaseDomain   string                // Authoritative delegated zone, e.g. "t.helix.local"
	Resolvers    []DNSResolverEndpoint // Pool of UDP/DoH recursive resolvers to stripe across
	PollInterval time.Duration         // Downlink polling cadence (default 20ms)
	QueryTimeout time.Duration         // Per-DNS-query timeout (default 2s)
	ParityEvery  int                   // Optional GF(2^8) parity cadence (default 0; ARQ handles loss)
}

// SlipstreamConn is a Multipath DNS tunnel exposing a reliable ordered net.Conn.
type SlipstreamConn struct {
	cfg       SlipstreamConfig
	sessID    uint32
	resolvers []*resolverState
	rd        *ReliableDgramConn
	txSeq     atomic.Uint32
	sem       chan struct{} // bounds concurrent DNS in-flight goroutines (max 32)
	stopCh    chan struct{}
	closeOnce sync.Once

	QueriesSent   atomic.Int64
	MultipathHits atomic.Int64
}

func DialSlipstreamDNS(cfg SlipstreamConfig) (*SlipstreamConn, error) {
	if cfg.BaseDomain == "" || len(cfg.Resolvers) == 0 {
		return nil, errors.New("slipstream: BaseDomain and at least one resolver required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 20 * time.Millisecond
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 2 * time.Second
	}
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	sid := binary.BigEndian.Uint32(sb[:])
	if sid == 0 {
		sid = 1
	}

	rStates := make([]*resolverState, len(cfg.Resolvers))
	for i, ep := range cfg.Resolvers {
		rStates[i] = &resolverState{
			ep:      ep,
			ewmaRTT: 40 * time.Millisecond,
			cwnd:    8.0,
			httpCli: &http.Client{Timeout: cfg.QueryTimeout},
		}
	}

	sc := &SlipstreamConn{
		cfg:       cfg,
		sessID:    sid,
		resolvers: rStates,
		sem:       make(chan struct{}, 32),
		stopCh:    make(chan struct{}),
	}
	sc.rd = NewReliableDgramConn(ReliableDgramConfig{
		MaxPayload:  slipstreamMaxUpPayload,
		WindowSize:  32,
		InitialRTO:  250 * time.Millisecond,
		ParityEvery: cfg.ParityEvery,
		LocalAddr:   wlAddr{"slipstream-dns", "client"},
		RemoteAddr:  wlAddr{"slipstream-dns", cfg.BaseDomain},
		SendDatagram: func(dgram []byte) error {
			go sc.dispatchQuery(dnsWireData, dgram)
			return nil
		},
		OnClose: func() error {
			sc.closeOnce.Do(func() { close(sc.stopCh) })
			return nil
		},
	})
	go sc.pollLoop()
	return sc, nil
}

func (sc *SlipstreamConn) pickBestResolver() *resolverState {
	now := time.Now()
	best := sc.resolvers[0]
	bestScore := best.score(now)
	for _, r := range sc.resolvers[1:] {
		s := r.score(now)
		if s < bestScore {
			best = r
			bestScore = s
		}
	}
	if len(sc.resolvers) > 1 {
		sc.MultipathHits.Add(1)
	}
	return best
}

func (sc *SlipstreamConn) dispatchQuery(kind byte, payload []byte) {
	select {
	case sc.sem <- struct{}{}:
		defer func() { <-sc.sem }()
	case <-sc.stopCh:
		return
	default:
		if kind == dnsWirePoll {
			return // Drop redundant poll when 32 queries are already in flight!
		}
		select {
		case sc.sem <- struct{}{}:
			defer func() { <-sc.sem }()
		case <-sc.stopCh:
			return
		}
	}
	nonce := uint16(sc.txSeq.Add(1))
	// Packet header inside QNAME: [1B kind][4B sessID][2B uniqueNonce][payload...]
	raw := make([]byte, 7+len(payload))
	raw[0] = kind
	binary.BigEndian.PutUint32(raw[1:5], sc.sessID)
	binary.BigEndian.PutUint16(raw[5:7], nonce)
	copy(raw[7:], payload)

	qname, err := encodeBytesToDNSQName(raw, sc.cfg.BaseDomain)
	if err != nil {
		return
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	wire := buildSlipstreamDNSQuery(id, qname, dnsTypeTXT)

	rs := sc.pickBestResolver()
	ctx, cancel := context.WithTimeout(context.Background(), sc.cfg.QueryTimeout)
	defer cancel()
	sc.QueriesSent.Add(1)
	down, err := rs.query(ctx, wire, id)
	if err != nil || len(down) == 0 {
		return
	}
	// Downlink TXT response may pack 1 or more length-prefixed datagrams: [2B len][dgram]...
	for off := 0; off+2 <= len(down); {
		n := int(binary.BigEndian.Uint16(down[off : off+2]))
		off += 2
		if n == 0 || off+n > len(down) {
			break
		}
		sc.rd.FeedDatagram(down[off : off+n])
		off += n
	}
}

func (sc *SlipstreamConn) pollLoop() {
	ticker := time.NewTicker(sc.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-sc.stopCh:
			return
		case <-ticker.C:
			go sc.dispatchQuery(dnsWirePoll, nil)
		}
	}
}

func (sc *SlipstreamConn) Read(p []byte) (int, error)         { return sc.rd.Read(p) }
func (sc *SlipstreamConn) Write(p []byte) (int, error)        { return sc.rd.Write(p) }
func (sc *SlipstreamConn) Close() error                       { return sc.rd.Close() }
func (sc *SlipstreamConn) LocalAddr() net.Addr                { return sc.rd.LocalAddr() }
func (sc *SlipstreamConn) RemoteAddr() net.Addr               { return sc.rd.RemoteAddr() }
func (sc *SlipstreamConn) SetDeadline(t time.Time) error      { return sc.rd.SetDeadline(t) }
func (sc *SlipstreamConn) SetReadDeadline(t time.Time) error  { return sc.rd.SetReadDeadline(t) }
func (sc *SlipstreamConn) SetWriteDeadline(t time.Time) error { return sc.rd.SetWriteDeadline(t) }

// =============================================================================
// AUTHORITATIVE SLIPSTREAM DNS SERVER (RUNS ON NL VPS :53 OR CUSTOM PORT)
// =============================================================================

type slipstreamServerSess struct {
	id     uint32
	rd     *ReliableDgramConn
	outMu  sync.Mutex
	outQ   [][]byte
}

func (s *slipstreamServerSess) enqueueDown(dgram []byte) {
	cp := append([]byte(nil), dgram...)
	s.outMu.Lock()
	if len(s.outQ) < 512 {
		s.outQ = append(s.outQ, cp)
	}
	s.outMu.Unlock()
}

func (s *slipstreamServerSess) popDownBatch(maxBytes int) []byte {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if len(s.outQ) == 0 {
		return nil
	}
	var out []byte
	for len(s.outQ) > 0 {
		next := s.outQ[0]
		if len(out) > 0 && len(out)+2+len(next) > maxBytes {
			break
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(next)))
		out = append(out, lb[:]...)
		out = append(out, next...)
		s.outQ = s.outQ[1:]
	}
	return out
}

type AuthoritativeDNSServer struct {
	baseDomain string
	pc         net.PacketConn
	onSession  func(net.Conn)
	onPQBoot   func(sessID uint32, mcelieceCT []byte) []byte
	mu         sync.Mutex
	sessions   map[uint32]*slipstreamServerSess
	closed     atomic.Bool
}

func StartAuthoritativeDNSServer(listenAddr, baseDomain string, onSession func(net.Conn)) (*AuthoritativeDNSServer, error) {
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		return nil, err
	}
	srv := &AuthoritativeDNSServer{
		baseDomain: strings.Trim(strings.ToLower(baseDomain), "."),
		pc:         pc,
		onSession:  onSession,
		sessions:   make(map[uint32]*slipstreamServerSess),
	}
	go srv.serveLoop()
	return srv, nil
}

func (s *AuthoritativeDNSServer) Addr() string { return s.pc.LocalAddr().String() }
func (s *AuthoritativeDNSServer) SetPQBootstrapHandler(fn func(sessID uint32, ct []byte) []byte) {
	s.mu.Lock()
	s.onPQBoot = fn
	s.mu.Unlock()
}

func (s *AuthoritativeDNSServer) Close() error {
	s.closed.Store(true)
	err := s.pc.Close()
	s.mu.Lock()
	snap := make([]*slipstreamServerSess, 0, len(s.sessions))
	for _, sess := range s.sessions {
		snap = append(snap, sess)
	}
	s.sessions = make(map[uint32]*slipstreamServerSess)
	s.mu.Unlock()
	for _, sess := range snap {
		_ = sess.rd.Close()
	}
	return err
}

func (s *AuthoritativeDNSServer) serveLoop() {
	buf := make([]byte, 4096)
	for {
		n, peer, err := s.pc.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.handlePacket(pkt, peer)
	}
}

func (s *AuthoritativeDNSServer) handlePacket(pkt []byte, peer net.Addr) {
	_, qname, qtype, qEnd, err := parseDNSQuestion(pkt)
	if err != nil {
		return
	}
	raw, err := decodeDNSQNameToBytes(qname, s.baseDomain)
	if err != nil || len(raw) < 5 {
		return
	}
	kind := raw[0]
	sid := binary.BigEndian.Uint32(raw[1:5])

	if kind == dnsWirePQ && len(raw) == 1+4+96 {
		s.mu.Lock()
		h := s.onPQBoot
		s.mu.Unlock()
		var reply []byte
		if h != nil {
			reply = h(sid, raw[5:])
		}
		resp := buildSlipstreamDNSResponse(pkt, qEnd, qtype, reply)
		_, _ = s.pc.WriteTo(resp, peer)
		return
	}
	if len(raw) < 7 {
		return
	}
	payload := raw[7:]

	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok {
		sess = &slipstreamServerSess{id: sid}
		sess.rd = NewReliableDgramConn(ReliableDgramConfig{
			MaxPayload: slipstreamMaxDownPayload - 40,
			WindowSize: 32,
			InitialRTO: 250 * time.Millisecond,
			LocalAddr:  wlAddr{"slipstream-dns", s.baseDomain},
			RemoteAddr: peer,
			SendDatagram: func(d []byte) error {
				sess.enqueueDown(d)
				return nil
			},
			OnClose: func() error {
				// Allow trailing queued downlink datagrams to be polled before removing session!
				deadline := time.Now().Add(500 * time.Millisecond)
				for time.Now().Before(deadline) {
					sess.outMu.Lock()
					empty := len(sess.outQ) == 0
					sess.outMu.Unlock()
					if empty {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				s.mu.Lock()
				delete(s.sessions, sid)
				s.mu.Unlock()
				return nil
			},
		})
		s.sessions[sid] = sess
		s.mu.Unlock()
		if s.onSession != nil {
			go s.onSession(sess.rd)
		}
	} else {
		s.mu.Unlock()
	}

	if kind == dnsWireData && len(payload) > 0 {
		sess.rd.FeedDatagram(payload)
	}
	downBatch := sess.popDownBatch(slipstreamMaxDownPayload)
	resp := buildSlipstreamDNSResponse(pkt, qEnd, qtype, downBatch)
	_, _ = s.pc.WriteTo(resp, peer)
}
