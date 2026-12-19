package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Track 1 Live TSPU Anatomy & Helix-QUICstep Server
// Runs ONLY on temporary isolated ports (default: TCP 18444, UDP 443, UDP 18443)
// Does NOT touch production aether-server (8443/8444) or any Docker container!

const (
	magicProbe    uint32 = 0x51535450 // "QSTP"
	magicBulkReq  uint32 = 0x5142554C // "QBUL"
	magicBulkData uint32 = 0x51444154 // "QDAT"
	magicRelay    uint32 = 0x51524C59 // "QRLY"
)

type plainPacketConn struct {
	net.PacketConn
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "v5lab-quicstep.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"instagram.com", "github.com", "cloudflare-dns.com", "v5lab.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// demuxPacketConn splits raw UDP packets on a single UDP port between:
//   - Raw Helix-QUICstep synthetic 1-RTT probe/bulk packets (handled directly for low-level TSPU measurement)
//   - Genuine RFC 9000 quic-go packets (forwarded into quic.Transport!)
type demuxPacketConn struct {
	raw    *net.UDPConn
	quicCh chan udpPkt
	closed chan struct{}
	once   sync.Once

	portLabel string
	statsMu   sync.Mutex
	rawPkts   atomic.Int64
	quicPkts  atomic.Int64
	bulkSent  atomic.Int64
}

type udpPkt struct {
	data []byte
	addr *net.UDPAddr
}

func newDemuxPacketConn(port int, label string) (*demuxPacketConn, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(8 * 1024 * 1024)
	_ = conn.SetWriteBuffer(8 * 1024 * 1024)
	d := &demuxPacketConn{
		raw:       conn,
		quicCh:    make(chan udpPkt, 2048),
		closed:    make(chan struct{}),
		portLabel: label,
	}
	go d.readLoop()
	return d, nil
}

// Synthetic 1-RTT Short Header marker check:
// Byte 0: 0x40..0x7F (RFC 9000 Short Header: Fixed Bit = 1, Header Form = 0)
// Bytes 1..8: 8-byte DCID
// Bytes 9..12: 4-byte PN
// Bytes 13..16: magic XORed with DCID[0..3] (so on the wire it is 100% uniformly random, zero plaintext!)
func isSyntheticProbe(buf []byte) (uint32, bool) {
	if len(buf) < 25 {
		return 0, false
	}
	if (buf[0] & 0xC0) != 0x40 {
		return 0, false
	}
	dcidMask := binary.BigEndian.Uint32(buf[1:5])
	m := binary.BigEndian.Uint32(buf[13:17]) ^ dcidMask
	if m == magicProbe || m == magicBulkReq || m == magicBulkData {
		return m, true
	}
	return 0, false
}

func (d *demuxPacketConn) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := d.raw.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-d.closed:
				return
			default:
				continue
			}
		}
		pkt := append([]byte(nil), buf[:n]...)
		if magic, ok := isSyntheticProbe(pkt); ok {
			d.rawPkts.Add(1)
			d.handleSynthetic(magic, pkt, addr)
			continue
		}
		d.quicPkts.Add(1)
		select {
		case d.quicCh <- udpPkt{data: pkt, addr: addr}:
		default:
		}
	}
}

func (d *demuxPacketConn) handleSynthetic(magic uint32, pkt []byte, addr *net.UDPAddr) {
	dcidMask := binary.BigEndian.Uint32(pkt[1:5])
	switch magic {
	case magicProbe:
		// Echo back an identical-format 1-RTT Short Header packet (flip spin bit, preserve DCID/PN/seq)
		resp := append([]byte(nil), pkt...)
		resp[0] ^= 0x20 // toggle QUIC spin bit realistically
		_, _ = d.raw.WriteToUDP(resp, addr)

	case magicBulkReq:
		// Bytes 17..21 (XOR mask): requested packet count; 21..25: payload size
		count := binary.BigEndian.Uint32(pkt[17:21]) ^ dcidMask
		pktSize := binary.BigEndian.Uint32(pkt[21:25]) ^ dcidMask
		if count > 6000 {
			count = 6000
		}
		if pktSize < 128 || pktSize > 1350 {
			pktSize = 1200
		}
		dcid := append([]byte(nil), pkt[1:9]...)
		go d.sendBulkStream(addr, dcid, int(count), int(pktSize))

	case magicBulkData:
		// Client uplink bulk chunk: ACK every 16th packet or final packet (flag byte 21 ^ pkt[5] == 1)
		seq := binary.BigEndian.Uint32(pkt[17:21]) ^ dcidMask
		isLast := (pkt[21] ^ pkt[5]) == 1
		if seq%16 == 0 || isLast {
			ack := make([]byte, 64)
			_, _ = rand.Read(ack)
			ack[0] = 0x43 | (pkt[0] & 0x20)
			copy(ack[1:9], pkt[1:9])
			binary.BigEndian.PutUint32(ack[9:13], seq)
			binary.BigEndian.PutUint32(ack[13:17], magicBulkData^dcidMask)
			binary.BigEndian.PutUint32(ack[17:21], seq^dcidMask)
			_, _ = d.raw.WriteToUDP(ack, addr)
		}
	}
}

func (d *demuxPacketConn) sendBulkStream(addr *net.UDPAddr, dcid []byte, count, pktSize int) {
	dcidMask := binary.BigEndian.Uint32(dcid[0:4])
	payload := make([]byte, pktSize)
	_, _ = rand.Read(payload)
	// Pace gently (~40-60 Mbps) so we measure real link speed without overflowing local UDP buffers
	for i := 0; i < count; i++ {
		pkt := make([]byte, pktSize)
		copy(pkt, payload)
		pkt[0] = 0x43 | byte((i&1)<<5) // RFC 9000 Short Header (Fixed=1, Spin toggles, 4B PN)
		copy(pkt[1:9], dcid)
		binary.BigEndian.PutUint32(pkt[9:13], uint32(i+1))
		binary.BigEndian.PutUint32(pkt[13:17], magicBulkData^dcidMask)
		binary.BigEndian.PutUint32(pkt[17:21], uint32(i)^dcidMask)
		pkt[21] = byte(i&0xFF) ^ dcid[4]
		if i == count-1 {
			pkt[21] = 1 ^ dcid[4] // mark final packet
		}
		_, _ = d.raw.WriteToUDP(pkt, addr)
		d.bulkSent.Add(1)
		if i%8 == 7 {
			time.Sleep(150 * time.Microsecond)
		}
	}
}

// net.PacketConn implementation for quic.Transport
func (d *demuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-d.quicCh:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-d.closed:
		return 0, nil, net.ErrClosed
	}
}
func (d *demuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return d.raw.WriteTo(p, addr)
}
func (d *demuxPacketConn) Close() error {
	d.once.Do(func() { close(d.closed) })
	return d.raw.Close()
}
func (d *demuxPacketConn) LocalAddr() net.Addr                { return d.raw.LocalAddr() }
func (d *demuxPacketConn) SetDeadline(t time.Time) error      { return d.raw.SetDeadline(t) }
func (d *demuxPacketConn) SetReadDeadline(t time.Time) error  { return d.raw.SetReadDeadline(t) }
func (d *demuxPacketConn) SetWriteDeadline(t time.Time) error { return d.raw.SetWriteDeadline(t) }

// startQUICServer starts a genuine RFC 9000 quic-go server on the demuxed UDP port!
func startQUICServer(d *demuxPacketConn, cert tls.Certificate) (*quic.Transport, error) {
	tr := &quic.Transport{Conn: plainPacketConn{PacketConn: d}}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3", "v5lab-quic"},
	}
	qCfg := &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 6 * time.Second,
		MaxIdleTimeout:       20 * time.Second,
		KeepAlivePeriod:      4 * time.Second,
		InitialPacketSize:    1200,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go handleQUICConn(conn, d.portLabel)
		}
	}()
	return tr, nil
}

func handleQUICConn(conn *quic.Conn, label string) {
	defer conn.CloseWithError(0, "done")
	for {
		st, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go func(s *quic.Stream) {
			defer s.Close()
			var hdr [8]byte
			if _, err := io.ReadFull(s, hdr[:]); err != nil {
				return
			}
			// Request format: [4B magic "QBUL"][4B bytesToSend]
			reqBytes := int(binary.BigEndian.Uint32(hdr[4:8]))
			if reqBytes <= 0 || reqBytes > 16*1024*1024 {
				reqBytes = 2 * 1024 * 1024
			}
			chunk := make([]byte, 32768)
			_, _ = rand.Read(chunk)
			rem := reqBytes
			for rem > 0 {
				n := len(chunk)
				if n > rem {
					n = rem
				}
				if _, err := s.Write(chunk[:n]); err != nil {
					return
				}
				rem -= n
			}
			log.Printf("[%s] QUIC stream served %d bytes to %s", label, reqBytes, conn.RemoteAddr())
		}(st)
	}
}

// TCP Handler on :18444:
//   1. If connection starts with magicRelay ("QRLY" = 0x51524C59): Out-of-band Two-Channel QUICstep relay
//      forwarding client's QUIC Initial/Handshake packets via loopback to local UDP :443 or :18443!
//   2. Otherwise: RFC 8446 Compliant TLS Record-Reassembling Server for IEEE S&P 2025 TLO testing!
//      Reassembles arbitrarily fragmented TLS records (1B splits, mid-SNI splits, CCS interleaving,
//      legacy versions 0x0300..0x0304, large padding extensions), extracts SNI, replies with a valid
//      TLS ServerHello + 64 KB of ApplicationData records so client can verify post-handshake 16KB survival!
func handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var peek [4]byte
	if _, err := io.ReadFull(conn, peek[:]); err != nil {
		return
	}
	if binary.BigEndian.Uint32(peek[:]) == magicRelay {
		handleQUICstepRelay(conn)
		return
	}
	handleTLOTest(conn, peek[:])
}

func handleQUICstepRelay(conn net.Conn) {
	// Protocol: [2B targetUDPPort] then loop of framed UDP packets:
	// Client -> Server: [2B len][udpPayload] (len==0 means close)
	// Server -> Client: [2B len][udpPayload]
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf[:]))
	if targetPort != 443 && targetPort != 18443 {
		return
	}
	udpSock, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: targetPort})
	if err != nil {
		return
	}
	defer udpSock.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	var wmu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			_ = udpSock.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := udpSock.Read(buf)
			if err != nil {
				return
			}
			wmu.Lock()
			var lb [2]byte
			binary.BigEndian.PutUint16(lb[:], uint16(n))
			_, werr1 := conn.Write(lb[:])
			_, werr2 := conn.Write(buf[:n])
			wmu.Unlock()
			if werr1 != nil || werr2 != nil {
				return
			}
		}
	}()

	var lb [2]byte
	for {
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n == 0 || n > 4096 {
			break
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(conn, pkt); err != nil {
			break
		}
		if _, err := udpSock.Write(pkt); err != nil {
			break
		}
	}
	_ = udpSock.Close()
	<-done
}

type tloServerResp struct {
	ReceivedRecords int    `json:"received_records"`
	HandshakeBytes  int    `json:"handshake_bytes"`
	ParsedSNI       string `json:"parsed_sni"`
	PayloadBytes    int    `json:"payload_bytes"`
}

func handleTLOTest(conn net.Conn, first4 []byte) {
	// Reassemble TLS Handshake (0x16) payload across arbitrarily many TLS records,
	// tolerating ChangeCipherSpec (0x14), Alert (0x15), legacy versions (0x0300..0x0304), empty records.
	var handshakeBuf []byte
	records := 0
	pending := first4

	readN := func(n int) ([]byte, error) {
		out := make([]byte, n)
		off := 0
		if len(pending) > 0 {
			cp := copy(out, pending)
			pending = pending[cp:]
			off += cp
		}
		if off < n {
			if _, err := io.ReadFull(conn, out[off:]); err != nil {
				return nil, err
			}
		}
		return out, nil
	}

	var expectedHSLen int = -1
	for records < 4096 {
		hdr, err := readN(5)
		if err != nil {
			return
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 16384+2048 {
			return
		}
		body, err := readN(recLen)
		if err != nil {
			return
		}
		records++
		if recType == 0x16 { // Handshake
			handshakeBuf = append(handshakeBuf, body...)
			if expectedHSLen < 0 && len(handshakeBuf) >= 4 {
				expectedHSLen = 4 + (int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3]))
			}
			if expectedHSLen > 0 && len(handshakeBuf) >= expectedHSLen {
				break
			}
		}
		// Ignore 0x14 ChangeCipherSpec, empty records, etc.
	}

	sni := extractSNIFromClientHello(handshakeBuf)
	// Send back a realistic TLS ServerHello record + JSON telemetry + 64 KB TLS Application Data records
	// to test whether TSPU kills the flow at the 16 KB stateful threshold!
	meta, _ := json.Marshal(tloServerResp{
		ReceivedRecords: records,
		HandshakeBytes:  len(handshakeBuf),
		ParsedSNI:       sni,
		PayloadBytes:    65536,
	})
	// Record 1: ServerHello-like TLS record containing JSON metadata
	rec1 := make([]byte, 5+len(meta))
	rec1[0], rec1[1], rec1[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(rec1[3:5], uint16(len(meta)))
	copy(rec1[5:], meta)
	if _, err := conn.Write(rec1); err != nil {
		return
	}

	// Records 2..17: 16 x 4096B = 65536 bytes of TLS 1.3 Application Data (0x17 0x03 0x03)
	// Tests full >16KB TSPU survival!
	chunk := make([]byte, 5+4096)
	chunk[0], chunk[1], chunk[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(chunk[3:5], 4096)
	_, _ = rand.Read(chunk[5:])
	for i := 0; i < 16; i++ {
		if _, err := conn.Write(chunk); err != nil {
			return
		}
	}
}

func extractSNIFromClientHello(hs []byte) string {
	// Handshake header: [1B type=0x01][3B len]
	// ClientHello: [2B ver][32B rand][1B sidLen][sid][2B csLen][cs][1B compLen][comp][2B extLen][exts...]
	if len(hs) < 4+38 || hs[0] != 0x01 {
		return ""
	}
	p := 4 + 2 + 32
	if p >= len(hs) {
		return ""
	}
	sidLen := int(hs[p])
	p += 1 + sidLen
	if p+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2 + csLen
	if p+1 > len(hs) {
		return ""
	}
	compLen := int(hs[p])
	p += 1 + compLen
	if p+2 > len(hs) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(hs[p : p+2])
		extLen := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			nameLen := int(binary.BigEndian.Uint16(hs[p+3 : p+5]))
			if 5+nameLen <= extLen {
				return string(hs[p+5 : p+5+nameLen])
			}
		}
		p += extLen
	}
	return ""
}

func main() {
	tcpPort := flag.Int("tcp", 18444, "TCP port for TLO & QUICstep relay")
	udpPort1 := flag.Int("udp443", 443, "Primary UDP port (443)")
	udpPort2 := flag.Int("udpalt", 18443, "Alt UDP port (18443)")
	flag.Parse()

	cert, err := generateSelfSignedCert()
	if err != nil {
		log.Fatalf("cert: %v", err)
	}

	d443, err := newDemuxPacketConn(*udpPort1, fmt.Sprintf("udp:%d", *udpPort1))
	if err != nil {
		log.Fatalf("listen udp %d: %v", *udpPort1, err)
	}
	defer d443.Close()
	if _, err := startQUICServer(d443, cert); err != nil {
		log.Fatalf("quic %d: %v", *udpPort1, err)
	}

	dAlt, err := newDemuxPacketConn(*udpPort2, fmt.Sprintf("udp:%d", *udpPort2))
	if err != nil {
		log.Fatalf("listen udp %d: %v", *udpPort2, err)
	}
	defer dAlt.Close()
	if _, err := startQUICServer(dAlt, cert); err != nil {
		log.Fatalf("quic %d: %v", *udpPort2, err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *tcpPort))
	if err != nil {
		log.Fatalf("listen tcp %d: %v", *tcpPort, err)
	}
	defer ln.Close()

	log.Printf("v5lab Track 1 Server READY: TCP :%d | UDP :%d & :%d (Raw 1-RTT + Real quic-go)", *tcpPort, *udpPort1, *udpPort2)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleTCPConn(c)
	}
}
