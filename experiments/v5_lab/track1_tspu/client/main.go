package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	magicProbe    uint32 = 0x51535450
	magicBulkReq  uint32 = 0x5142554C
	magicBulkData uint32 = 0x51444154
	magicRelay    uint32 = 0x51524C59
)

// ==================== STRUCTS FOR RESULTS ====================

type QUICDirectResult struct {
	Port       int     `json:"port"`
	SNI        string  `json:"sni"`
	Connected  bool    `json:"connected"`
	BytesRecv  int     `json:"bytes_recv"`
	ElapsedMs  float64 `json:"elapsed_ms"`
	Mbps       float64 `json:"mbps"`
	Error      string  `json:"error,omitempty"`
}

type ShortHdrProbeResult struct {
	Port              int     `json:"port"`
	ProbesSent        int     `json:"probes_sent"`
	ProbesRecv        int     `json:"probes_recv"`
	LossPct           float64 `json:"loss_pct"`
	P50RTTMs          float64 `json:"p50_rtt_ms"`
	P95RTTMs          float64 `json:"p95_rtt_ms"`
	DownBulkPktsSent  int     `json:"down_bulk_pkts_requested"`
	DownBulkPktsRecv  int     `json:"down_bulk_pkts_recv"`
	DownBulkBytesRecv int     `json:"down_bulk_bytes_recv"`
	DownBulkMbps      float64 `json:"down_bulk_mbps"`
	DownBulkLossPct   float64 `json:"down_bulk_loss_pct"`
	Survived16KB      bool    `json:"survived_16kb"`
	Survived1MB       bool    `json:"survived_1mb"`
	MigrationOK       bool    `json:"migration_ok"`
	MigrationRecv     int     `json:"migration_recv"`
	MigrationSent     int     `json:"migration_sent"`
}

type QUICstepLiveResult struct {
	Port           int     `json:"port"`
	SNI            string  `json:"sni"`
	HandshakeOK    bool    `json:"handshake_ok"`
	HandshakeMs    float64 `json:"handshake_ms"`
	MigratedDirect bool    `json:"migrated_direct"`
	BytesRecv      int     `json:"bytes_recv"`
	TransferMs     float64 `json:"transfer_ms"`
	DirectMbps     float64 `json:"direct_mbps"`
	DirectUDPPkts  int64   `json:"direct_udp_rx_pkts"`
	RelayUDPPkts   int64   `json:"relay_udp_rx_pkts"`
	Error          string  `json:"error,omitempty"`
}

type TLOResult struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Target          string  `json:"target"`
	SNI             string  `json:"sni"`
	PassedHandshake bool    `json:"passed_handshake"`
	Survived64KB    bool    `json:"survived_64kb"`
	BytesRecv       int     `json:"bytes_recv"`
	ServerRecords   int     `json:"server_records,omitempty"`
	ServerParsedSNI string  `json:"server_parsed_sni,omitempty"`
	ElapsedMs       float64 `json:"elapsed_ms"`
	Error           string  `json:"error,omitempty"`
}

type Track1Report struct {
	Timestamp          string                `json:"timestamp"`
	VPS                string                `json:"vps"`
	DirectQUICControl  []QUICDirectResult    `json:"direct_quic_control"`
	Synthetic1RTT      []ShortHdrProbeResult `json:"synthetic_1rtt_short_header"`
	RealQUICstepLive   []QUICstepLiveResult  `json:"real_quicstep_live"`
	TLOVsVPS           []TLOResult           `json:"tlo_vs_vps_18444"`
	TLOVsRealInstagram []TLOResult           `json:"tlo_vs_real_instagram_443"`
}

// ==================== PART 1A: DIRECT QUIC CONTROL ====================

func testDirectQUIC(host string, port int, sni string, downloadBytes int) QUICDirectResult {
	res := QUICDirectResult{Port: port, SNI: sni}
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3", "v5lab-quic"},
	}
	qCfg := &quic.Config{
		HandshakeIdleTimeout: 4 * time.Second,
		MaxIdleTimeout:       10 * time.Second,
	}
	conn, err := quic.DialAddr(ctx, fmt.Sprintf("%s:%d", host, port), tlsCfg, qCfg)
	if err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = err.Error()
		return res
	}
	defer conn.CloseWithError(0, "done")
	res.Connected = true

	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], magicBulkReq)
	binary.BigEndian.PutUint32(req[4:8], uint32(downloadBytes))
	_, _ = st.Write(req[:])

	tStart := time.Now()
	buf := make([]byte, 32768)
	total := 0
	for {
		n, rerr := st.Read(buf)
		total += n
		if rerr != nil {
			if rerr != io.EOF {
				res.Error = rerr.Error()
			}
			break
		}
	}
	dur := time.Since(tStart).Seconds()
	res.BytesRecv = total
	res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
	if dur > 0 && total > 0 {
		res.Mbps = float64(total*8) / (dur * 1e6)
	}
	return res
}

// ==================== PART 1B: PURE 1-RTT SHORT HEADER (ZERO INITIAL!) ====================

func testSynthetic1RTT(host string, port int) ShortHdrProbeResult {
	res := ShortHdrProbeResult{Port: port, ProbesSent: 20, DownBulkPktsSent: 2000, MigrationSent: 15}
	remote := &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return res
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(8 * 1024 * 1024)

	var dcid [8]byte
	_, _ = rand.Read(dcid[:])
	dcidMask := binary.BigEndian.Uint32(dcid[0:4])

	// 1. RTT Probes (pure 1-RTT Short Header packets, ZERO QUIC Initial ever sent!)
	var rtts []float64
	rxBuf := make([]byte, 2048)
	for i := 0; i < res.ProbesSent; i++ {
		pkt := make([]byte, 1200)
		_, _ = rand.Read(pkt)
		pkt[0] = 0x43 | byte((i&1)<<5) // RFC 9000 Short Header
		copy(pkt[1:9], dcid[:])
		binary.BigEndian.PutUint32(pkt[9:13], uint32(i+1))
		binary.BigEndian.PutUint32(pkt[13:17], magicProbe^dcidMask)
		binary.BigEndian.PutUint32(pkt[17:21], uint32(i)^dcidMask)

		t0 := time.Now()
		_, _ = conn.WriteToUDP(pkt, remote)
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, _, rerr := conn.ReadFromUDP(rxBuf)
		if rerr == nil && n >= 21 {
			m := binary.BigEndian.Uint32(rxBuf[13:17]) ^ dcidMask
			seq := binary.BigEndian.Uint32(rxBuf[17:21]) ^ dcidMask
			if m == magicProbe && int(seq) == i {
				rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	res.ProbesRecv = len(rtts)
	res.LossPct = float64(res.ProbesSent-res.ProbesRecv) * 100.0 / float64(res.ProbesSent)
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		res.P50RTTMs = rtts[len(rtts)/2]
		idx95 := int(float64(len(rtts)-1) * 0.95)
		res.P95RTTMs = rtts[idx95]
	}

	// 2. Sustained 2.4 MB Bulk Burst (2000 x 1200B) — tests >16KB and >1MB TSPU thresholds!
	if res.ProbesRecv > 0 {
		req := make([]byte, 128)
		_, _ = rand.Read(req)
		req[0] = 0x43
		copy(req[1:9], dcid[:])
		binary.BigEndian.PutUint32(req[9:13], 999)
		binary.BigEndian.PutUint32(req[13:17], magicBulkReq^dcidMask)
		binary.BigEndian.PutUint32(req[17:21], uint32(res.DownBulkPktsSent)^dcidMask)
		binary.BigEndian.PutUint32(req[21:25], uint32(1200)^dcidMask)
		_, _ = conn.WriteToUDP(req, remote)

		var firstPkt, lastPkt time.Time
		recvPkts := 0
		recvBytes := 0
		for {
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			n, _, rerr := conn.ReadFromUDP(rxBuf)
			if rerr != nil {
				break
			}
			if n >= 25 && (rxBuf[0]&0xC0) == 0x40 {
				m := binary.BigEndian.Uint32(rxBuf[13:17]) ^ dcidMask
				seq := binary.BigEndian.Uint32(rxBuf[17:21]) ^ dcidMask
				if m == magicBulkData {
					if recvPkts == 0 {
						firstPkt = time.Now()
					}
					lastPkt = time.Now()
					recvPkts++
					recvBytes += n
					if int(seq) == res.DownBulkPktsSent-1 || recvPkts >= res.DownBulkPktsSent {
						break
					}
				}
			}
		}
		res.DownBulkPktsRecv = recvPkts
		res.DownBulkBytesRecv = recvBytes
		res.DownBulkLossPct = float64(res.DownBulkPktsSent-recvPkts) * 100.0 / float64(res.DownBulkPktsSent)
		res.Survived16KB = recvBytes > 16384
		res.Survived1MB = recvBytes > 1024*1024
		dur := lastPkt.Sub(firstPkt).Seconds()
		if dur > 0.01 && recvBytes > 0 {
			res.DownBulkMbps = float64(recvBytes*8) / (dur * 1e6)
		}
	}

	// 3. Active Migration Simulation (new local ephemeral UDP socket + rotated DCID mid-session!)
	migConn, err := net.ListenUDP("udp4", nil)
	if err == nil {
		defer migConn.Close()
		var dcid2 [8]byte
		_, _ = rand.Read(dcid2[:])
		mask2 := binary.BigEndian.Uint32(dcid2[0:4])
		migOK := 0
		for i := 0; i < res.MigrationSent; i++ {
			pkt := make([]byte, 1200)
			_, _ = rand.Read(pkt)
			pkt[0] = 0x43 | 0x20
			copy(pkt[1:9], dcid2[:])
			binary.BigEndian.PutUint32(pkt[9:13], uint32(5000+i))
			binary.BigEndian.PutUint32(pkt[13:17], magicProbe^mask2)
			binary.BigEndian.PutUint32(pkt[17:21], uint32(i)^mask2)
			_, _ = migConn.WriteToUDP(pkt, remote)
			_ = migConn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			n, _, rerr := migConn.ReadFromUDP(rxBuf)
			if rerr == nil && n >= 21 && (binary.BigEndian.Uint32(rxBuf[13:17])^mask2) == magicProbe {
				migOK++
			}
			time.Sleep(20 * time.Millisecond)
		}
		res.MigrationRecv = migOK
		res.MigrationOK = migOK >= 12
	}
	return res
}

// ==================== PART 1C: REAL TWO-CHANNEL QUICSTEP LIVE TEST ====================

type twoChannelConn struct {
	udpConn    *net.UDPConn
	relayConn  net.Conn
	remoteAddr *net.UDPAddr

	migrated  atomic.Bool
	rxCh      chan udpMsg
	closed    chan struct{}
	closeOnce sync.Once
	wmu       sync.Mutex

	relayRx  atomic.Int64
	directRx atomic.Int64
}

type udpMsg struct {
	data []byte
	addr net.Addr
}

func newTwoChannelConn(host string, tcpRelayPort, udpPort int) (*twoChannelConn, error) {
	u, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	_ = u.SetReadBuffer(8 * 1024 * 1024)
	_ = u.SetWriteBuffer(8 * 1024 * 1024)

	tc, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, tcpRelayPort), 5*time.Second)
	if err != nil {
		u.Close()
		return nil, err
	}
	var hdr [6]byte
	binary.BigEndian.PutUint32(hdr[0:4], magicRelay)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(udpPort))
	if _, err := tc.Write(hdr[:]); err != nil {
		tc.Close()
		u.Close()
		return nil, err
	}

	c := &twoChannelConn{
		udpConn:    u,
		relayConn:  tc,
		remoteAddr: &net.UDPAddr{IP: net.ParseIP(host), Port: udpPort},
		rxCh:       make(chan udpMsg, 2048),
		closed:     make(chan struct{}),
	}
	go c.readRelayLoop()
	go c.readDirectUDPLoop()
	return c, nil
}

func (c *twoChannelConn) readRelayLoop() {
	var lb [2]byte
	for {
		if _, err := io.ReadFull(c.relayConn, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n == 0 || n > 4096 {
			return
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(c.relayConn, pkt); err != nil {
			return
		}
		c.relayRx.Add(1)
		select {
		case c.rxCh <- udpMsg{data: pkt, addr: c.remoteAddr}:
		case <-c.closed:
			return
		}
	}
}

func (c *twoChannelConn) readDirectUDPLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		c.directRx.Add(1)
		select {
		case c.rxCh <- udpMsg{data: pkt, addr: addr}:
		case <-c.closed:
			return
		}
	}
}

func (c *twoChannelConn) MigrateToDirectUDP() {
	c.migrated.Store(true)
	// Close TCP relay so 100% of subsequent traffic MUST flow over native direct UDP!
	c.wmu.Lock()
	var z [2]byte
	_, _ = c.relayConn.Write(z[:])
	_ = c.relayConn.Close()
	c.wmu.Unlock()
}

func (c *twoChannelConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case m := <-c.rxCh:
		n := copy(p, m.data)
		return n, m.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *twoChannelConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.migrated.Load() {
		return c.udpConn.WriteTo(p, c.remoteAddr)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
	if _, err := c.relayConn.Write(lb[:]); err != nil {
		return 0, err
	}
	if _, err := c.relayConn.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *twoChannelConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.relayConn.Close()
		_ = c.udpConn.Close()
	})
	return nil
}
func (c *twoChannelConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *twoChannelConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *twoChannelConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *twoChannelConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

func testRealQUICstep(host string, tcpRelayPort, udpPort int, sni string, downloadBytes int) QUICstepLiveResult {
	res := QUICstepLiveResult{Port: udpPort, SNI: sni}
	pc, err := newTwoChannelConn(host, tcpRelayPort, udpPort)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	tr := &quic.Transport{Conn: pc}
	defer func() {
		_ = pc.Close()
		_ = tr.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	t0 := time.Now()
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3", "v5lab-quic"},
	}
	qCfg := &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 6 * time.Second,
		MaxIdleTimeout:       12 * time.Second,
		KeepAlivePeriod:      2 * time.Second,
	}
	conn, err := tr.Dial(ctx, pc.remoteAddr, tlsCfg, qCfg)
	if err != nil {
		res.HandshakeMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "handshake: " + err.Error()
		res.RelayUDPPkts = pc.relayRx.Load()
		return res
	}
	defer conn.CloseWithError(0, "done")
	res.HandshakeOK = true
	res.HandshakeMs = float64(time.Since(t0).Microseconds()) / 1000.0

	// NOW MIGRATE TO DIRECT UDP! ZERO QUIC Initial packets EVER touched direct UDP!
	pc.MigrateToDirectUDP()
	res.MigratedDirect = true

	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		res.Error = "open stream: " + err.Error()
		return res
	}
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], magicBulkReq)
	binary.BigEndian.PutUint32(req[4:8], uint32(downloadBytes))
	_, _ = st.Write(req[:])

	tStart := time.Now()
	buf := make([]byte, 32768)
	total := 0
	for {
		n, rerr := st.Read(buf)
		total += n
		if rerr != nil {
			if rerr != io.EOF {
				res.Error = rerr.Error()
			}
			break
		}
	}
	dur := time.Since(tStart)
	res.BytesRecv = total
	res.TransferMs = float64(dur.Microseconds()) / 1000.0
	res.DirectUDPPkts = pc.directRx.Load()
	res.RelayUDPPkts = pc.relayRx.Load()
	if dur.Seconds() > 0 && total > 0 {
		res.DirectMbps = float64(total*8) / (dur.Seconds() * 1e6)
	}
	return res
}

// ==================== PART 1D: IEEE S&P 2025 TRANSPORT LAYER OBSCURITY (TLO) ====================

type tloOptions struct {
	SNI               string
	PadBeforeSNI      int
	PQKeyShareBefore  bool
	RecordVersion     uint16 // 0x0301 default, can test 0x0300, 0x0303, 0x0304
	SplitMode         string // "none", "1byte", "mid_sni", "micro2", "coalesced_mid_sni", "ccs_prefix_split"
}

func buildTLS13ClientHelloBody(opt tloOptions) (hsBytes []byte, sniOffset int) {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	// Cipher suites (Chrome TLS 1.3 + 1.2)
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8}
	body = append(body, byte(len(ciphers)*2>>8), byte(len(ciphers)*2))
	for _, c := range ciphers {
		body = append(body, byte(c>>8), byte(c))
	}
	body = append(body, 0x01, 0x00) // legacy_compression_methods = null

	var exts []byte
	appendExt := func(extType uint16, data []byte) {
		exts = append(exts, byte(extType>>8), byte(extType), byte(len(data)>>8), byte(len(data)))
		exts = append(exts, data...)
	}

	// Optional RFC 7685 Padding Extension BEFORE SNI (pushes SNI offset deep into buffer!)
	if opt.PadBeforeSNI > 0 {
		pad := make([]byte, opt.PadBeforeSNI)
		appendExt(0x0015, pad)
	}

	// Optional Post-Quantum Chrome X25519MLKEM768 KeyShare (1216B) BEFORE SNI!
	if opt.PQKeyShareBefore {
		var ks []byte
		// X25519MLKEM768 group = 0x11ec (1184B + 32B = 1216B) + X25519 group = 0x001d (32B)
		pqKey := make([]byte, 1216)
		_, _ = rand.Read(pqKey)
		xKey := make([]byte, 32)
		_, _ = rand.Read(xKey)
		var entries []byte
		entries = append(entries, 0x11, 0xec, byte(len(pqKey)>>8), byte(len(pqKey)))
		entries = append(entries, pqKey...)
		entries = append(entries, 0x00, 0x1d, 0x00, 0x20)
		entries = append(entries, xKey...)
		ks = append(ks, byte(len(entries)>>8), byte(len(entries)))
		ks = append(ks, entries...)
		appendExt(0x0033, ks)
	}

	// Server Name Indication (0x0000)
	sniBytes := []byte(opt.SNI)
	var sniData []byte
	listLen := 3 + len(sniBytes)
	sniData = append(sniData, byte(listLen>>8), byte(listLen), 0x00, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	sniData = append(sniData, sniBytes...)
	sniRelInExts := len(exts) + 4 + 5
	appendExt(0x0000, sniData)

	// supported_versions (TLS 1.3 + TLS 1.2)
	appendExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	// supported_groups
	if opt.PQKeyShareBefore {
		appendExt(0x000a, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17})
	} else {
		appendExt(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
		// standard X25519 key_share after SNI
		xKey := make([]byte, 32)
		_, _ = rand.Read(xKey)
		ks := append([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}, xKey...)
		appendExt(0x0033, ks)
	}
	// signature_algorithms
	appendExt(0x000d, []byte{0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03})
	// alpn (h2, http/1.1)
	appendExt(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	// Wrap extensions
	extStartInBody := len(body) + 2
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	// Wrap Handshake message header: [0x01][3B len]
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	return hs, 4 + extStartInBody + sniRelInExts
}

func makeTLSRecord(recType byte, ver uint16, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = recType
	out[1] = byte(ver >> 8)
	out[2] = byte(ver)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func sendTLOClientHello(conn net.Conn, opt tloOptions) error {
	ver := opt.RecordVersion
	if ver == 0 {
		ver = 0x0301
	}
	hs, sniOff := buildTLS13ClientHelloBody(opt)
	midSNI := sniOff + len(opt.SNI)/2
	if midSNI <= 1 || midSNI >= len(hs) {
		midSNI = len(hs) / 2
	}

	writeChunk := func(b []byte, pause bool) error {
		if _, err := conn.Write(b); err != nil {
			return err
		}
		if pause {
			time.Sleep(15 * time.Millisecond)
		}
		return nil
	}

	switch opt.SplitMode {
	case "none":
		return writeChunk(makeTLSRecord(0x16, ver, hs), false)
	case "1byte":
		if err := writeChunk(makeTLSRecord(0x16, ver, hs[:1]), true); err != nil {
			return err
		}
		return writeChunk(makeTLSRecord(0x16, ver, hs[1:]), false)
	case "mid_sni":
		if err := writeChunk(makeTLSRecord(0x16, ver, hs[:midSNI]), true); err != nil {
			return err
		}
		return writeChunk(makeTLSRecord(0x16, ver, hs[midSNI:]), false)
	case "coalesced_mid_sni":
		// TWO separate RFC 8446 TLS records written in ONE SINGLE TCP write() (pure TLS-layer split, NO TCP fragmentation!)
		r1 := makeTLSRecord(0x16, ver, hs[:midSNI])
		r2 := makeTLSRecord(0x16, ver, hs[midSNI:])
		return writeChunk(append(r1, r2...), false)
	case "micro2":
		// Split ClientHello into 16-byte TLS records coalesced + paused mid-SNI
		var all []byte
		for i := 0; i < len(hs); i += 16 {
			end := i + 16
			if end > len(hs) {
				end = len(hs)
			}
			all = append(all, makeTLSRecord(0x16, ver, hs[i:end])...)
		}
		return writeChunk(all, false)
	case "ccs_prefix_split":
		// Pre-handshake ChangeCipherSpec record + mid-SNI TLS record split
		ccs := makeTLSRecord(0x14, 0x0303, []byte{0x01})
		r1 := makeTLSRecord(0x16, ver, hs[:midSNI])
		r2 := makeTLSRecord(0x16, ver, hs[midSNI:])
		if err := writeChunk(append(ccs, r1...), true); err != nil {
			return err
		}
		return writeChunk(r2, false)
	default:
		return writeChunk(makeTLSRecord(0x16, ver, hs), false)
	}
}

func runSingleTLOVsVPS(addr, id, name string, opt tloOptions) TLOResult {
	res := TLOResult{ID: id, Name: name, Target: addr, SNI: opt.SNI}
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "dial: " + err.Error()
		return res
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := sendTLOClientHello(conn, opt); err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "write: " + err.Error()
		return res
	}

	// Read TLS Record 1 (JSON metadata from our RFC 8446 TLO server)
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "read_resp_hdr: " + err.Error()
		return res
	}
	rLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	metaBytes := make([]byte, rLen)
	if _, err := io.ReadFull(conn, metaBytes); err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "read_meta: " + err.Error()
		return res
	}
	res.PassedHandshake = true
	var meta struct {
		ReceivedRecords int    `json:"received_records"`
		ParsedSNI       string `json:"parsed_sni"`
	}
	_ = json.Unmarshal(metaBytes, &meta)
	res.ServerRecords = meta.ReceivedRecords
	res.ServerParsedSNI = meta.ParsedSNI

	// Read remaining 64 KB of TLS AppData records (detects TSPU 16KB stateful cutoff!)
	total := 5 + rLen
	buf := make([]byte, 8192)
	for {
		n, rerr := conn.Read(buf)
		total += n
		if rerr != nil {
			if rerr != io.EOF {
				res.Error = "read_64k: " + rerr.Error()
			}
			break
		}
		if total >= 65536 {
			break
		}
	}
	res.BytesRecv = total
	res.Survived64KB = total >= 65536
	res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
	return res
}

func runSingleTLOVsRealHost(hostPort, id, name string, opt tloOptions) TLOResult {
	res := TLOResult{ID: id, Name: name, Target: hostPort, SNI: opt.SNI}
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", hostPort, 4*time.Second)
	if err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "dial: " + err.Error()
		return res
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if err := sendTLOClientHello(conn, opt); err != nil {
		res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
		res.Error = "write: " + err.Error()
		return res
	}

	// Read real ServerHello + Certificate records from real Instagram/Meta edge!
	buf := make([]byte, 16384)
	n, rerr := conn.Read(buf)
	res.BytesRecv = n
	res.ElapsedMs = float64(time.Since(t0).Microseconds()) / 1000.0
	if n >= 6 && buf[0] == 0x16 && buf[5] == 0x02 { // TLS Handshake (0x16) -> ServerHello (0x02)!
		res.PassedHandshake = true
	} else if rerr != nil {
		res.Error = rerr.Error()
	} else if n >= 7 && buf[0] == 0x15 {
		res.Error = fmt.Sprintf("TLS Alert level=%d desc=%d", buf[5], buf[6])
	} else {
		res.Error = fmt.Sprintf("unexpected %dB firstByte=0x%02x", n, buf[0])
	}
	return res
}

func main() {
	host := flag.String("host", "2.26.137.58", "VPS IP")
	tcpPort := flag.Int("tcp", 18444, "VPS TCP test port")
	outPath := flag.String("out", "experiments/v5_lab/track1_tspu/results.json", "Output JSON path")
	flag.Parse()

	report := Track1Report{
		Timestamp: time.Now().Format(time.RFC3339),
		VPS:       *host,
	}

	fmt.Println("=== [1A] DIRECT QUIC v1 CONTROL vs TSPU (:443/udp and :18443/udp) ===")
	for _, tc := range []struct {
		port int
		sni  string
	}{
		{443, "instagram.com"},
		{443, "github.com"},
		{18443, "instagram.com"},
		{18443, "github.com"},
	} {
		r := testDirectQUIC(*host, tc.port, tc.sni, 1024*1024)
		report.DirectQUICControl = append(report.DirectQUICControl, r)
		fmt.Printf("  Direct QUIC :%d SNI=%-14s -> connected=%v bytes=%d mbps=%.2f ms=%.1f err=%s\n",
			r.Port, r.SNI, r.Connected, r.BytesRecv, r.Mbps, r.ElapsedMs, r.Error)
	}

	fmt.Println("\n=== [1B] HELIX-QUICSTEP PURE 1-RTT SHORT HEADER (ZERO QUIC INITIAL!) ===")
	for _, port := range []int{443, 18443} {
		r := testSynthetic1RTT(*host, port)
		report.Synthetic1RTT = append(report.Synthetic1RTT, r)
		fmt.Printf("  1-RTT ShortHdr :%d -> probes=%d/%d (loss=%.1f%%, p50=%.1fms) | bulk=%d/%d (%.2f MB, %.2f Mbps, >16KB=%v, >1MB=%v) | mig=%d/%d (%v)\n",
			r.Port, r.ProbesRecv, r.ProbesSent, r.LossPct, r.P50RTTMs,
			r.DownBulkPktsRecv, r.DownBulkPktsSent, float64(r.DownBulkBytesRecv)/(1024*1024),
			r.DownBulkMbps, r.Survived16KB, r.Survived1MB, r.MigrationRecv, r.MigrationSent, r.MigrationOK)
	}

	fmt.Println("\n=== [1C] REAL RFC 9000 TWO-CHANNEL QUICSTEP LIVE MIGRATION (4 MB DOWNLOAD!) ===")
	for _, tc := range []struct {
		port int
		sni  string
	}{
		{443, "github.com"},
		{443, "instagram.com"},
		{18443, "instagram.com"},
	} {
		r := testRealQUICstep(*host, *tcpPort, tc.port, tc.sni, 4*1024*1024)
		report.RealQUICstepLive = append(report.RealQUICstepLive, r)
		fmt.Printf("  Real QUICstep :%d SNI=%-14s -> hsOK=%v (%.1fms) | directBytes=%.2f MB | directMbps=%.2f | directUDPPkts=%d relayPkts=%d err=%s\n",
			r.Port, r.SNI, r.HandshakeOK, r.HandshakeMs, float64(r.BytesRecv)/(1024*1024),
			r.DirectMbps, r.DirectUDPPkts, r.RelayUDPPkts, r.Error)
	}

	fmt.Println("\n=== [1D] IEEE S&P 2025 TRANSPORT LAYER OBSCURITY (14 TLS-LAYER TECHNIQUES) ===")
	tloCases := []struct {
		id, name string
		opt      tloOptions
		realTest bool
	}{
		{"TLO-00", "Control: Plain ClientHello (SNI=instagram.com)", tloOptions{SNI: "instagram.com", SplitMode: "none"}, true},
		{"TLO-01", "Control: Plain ClientHello (SNI=github.com)", tloOptions{SNI: "github.com", SplitMode: "none"}, false},
		{"TLO-02", "TLS Record Split: 1B + rest (RFC 8446)", tloOptions{SNI: "instagram.com", SplitMode: "1byte"}, true},
		{"TLO-03", "TLS Record Split: Mid-SNI w/ 15ms pause", tloOptions{SNI: "instagram.com", SplitMode: "mid_sni"}, true},
		{"TLO-04", "TLS Record Split: 16B Micro-Records (single TCP write)", tloOptions{SNI: "instagram.com", SplitMode: "micro2"}, true},
		{"TLO-05", "TLS Record Split: Coalesced Mid-SNI (1 TCP pkt, 2 TLS recs!)", tloOptions{SNI: "instagram.com", SplitMode: "coalesced_mid_sni"}, true},
		{"TLO-06", "Record Version Discrepancy: 0x0300 (SSLv3 hdr)", tloOptions{SNI: "instagram.com", RecordVersion: 0x0300, SplitMode: "none"}, true},
		{"TLO-07", "Record Version 0x0300 + Coalesced Mid-SNI", tloOptions{SNI: "instagram.com", RecordVersion: 0x0300, SplitMode: "coalesced_mid_sni"}, true},
		{"TLO-08", "RFC 7685 Padding 1200B BEFORE SNI (SNI offset >1300B)", tloOptions{SNI: "instagram.com", PadBeforeSNI: 1200, SplitMode: "none"}, true},
		{"TLO-09", "RFC 7685 Padding 3200B BEFORE SNI (SNI in TCP seg #3)", tloOptions{SNI: "instagram.com", PadBeforeSNI: 3200, SplitMode: "none"}, true},
		{"TLO-10", "Chrome PQ X25519MLKEM768 KeyShare (1216B) BEFORE SNI", tloOptions{SNI: "instagram.com", PQKeyShareBefore: true, SplitMode: "none"}, true},
		{"TLO-11", "Pre-Handshake ChangeCipherSpec + Mid-SNI Split", tloOptions{SNI: "instagram.com", SplitMode: "ccs_prefix_split"}, true},
		{"TLO-12", "SNI Case Discrepancy: InStAgRaM.CoM", tloOptions{SNI: "InStAgRaM.CoM", SplitMode: "none"}, true},
		{"TLO-13", "SNI Trailing Dot: instagram.com.", tloOptions{SNI: "instagram.com.", SplitMode: "none"}, true},
	}

	vpsTCP := fmt.Sprintf("%s:%d", *host, *tcpPort)
	fmt.Println("  --- Against VPS :18444 (verifies TSPU bypass + 64 KB post-handshake survival) ---")
	for _, tc := range tloCases {
		r := runSingleTLOVsVPS(vpsTCP, tc.id, tc.name, tc.opt)
		report.TLOVsVPS = append(report.TLOVsVPS, r)
		fmt.Printf("  %-6s %-56s -> hs=%-5v 64KB=%-5v bytes=%-5d recs=%-2d ms=%5.1f err=%s\n",
			r.ID, r.Name, r.PassedHandshake, r.Survived64KB, r.BytesRecv, r.ServerRecords, r.ElapsedMs, r.Error)
		time.Sleep(100 * time.Millisecond)
	}

	fmt.Println("\n  --- Against REAL instagram.com:443 (verifies genuine Meta TLS 1.3 compatibility + TSPU bypass!) ---")
	for _, tc := range tloCases {
		if !tc.realTest {
			continue
		}
		r := runSingleTLOVsRealHost("instagram.com:443", tc.id, tc.name, tc.opt)
		report.TLOVsRealInstagram = append(report.TLOVsRealInstagram, r)
		fmt.Printf("  %-6s %-56s -> ServerHello=%-5v bytes=%-4d ms=%5.1f err=%s\n",
			r.ID, r.Name, r.PassedHandshake, r.BytesRecv, r.ElapsedMs, r.Error)
		time.Sleep(150 * time.Millisecond)
	}

	b, _ := json.MarshalIndent(report, "", "  ")
	_ = os.WriteFile(*outPath, b, 0644)
	fmt.Printf("\nSaved Track 1 empirical report to %s\n", *outPath)
}
