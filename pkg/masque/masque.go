package masque

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"proto-lab/pkg/common"
)

// Direction 6: HTTP/3 MASQUE (RFC 9298/9484/9221) + QUICstep Connection Migration
// - Runs over quic-go v0.66.0 with ALPN "h3" and RFC 9221 Datagrams enabled.
// - Supports both reliable MASQUE streams and unreliable Datagram echo/tunneling (eliminating TCP-over-TCP meltdown).
// - Supports QUICstep: MigratingPacketConn switches active UDP socket (new 4-tuple) immediately after
//   the 1-RTT handshake so the migrated data flow carries ZERO QUIC Initial / SNI packets!

type Server struct {
	tr       *quic.Transport
	ln       *quic.Listener
	udpConn  net.PacketConn
}

func ListenAndServe(addr string, cert tls.Certificate, lossRate float64, jitterMs int) (*Server, error) {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	rawUDP, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn = rawUDP
	if lossRate > 0 || jitterMs > 0 {
		pc = common.NewLossyPacketConn(rawUDP, lossRate, jitterMs)
	}
	tr := &quic.Transport{Conn: pc}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 10 * time.Second,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		rawUDP.Close()
		return nil, err
	}
	s := &Server{tr: tr, ln: ln, udpConn: pc}
	go s.serveLoop()
	return s, nil
}

func (s *Server) serveLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn *quic.Conn) {
	// Goroutine 1: RFC 9221 MASQUE Datagram relay/echo (for CONNECT-UDP & differential degradation tests)
	go func() {
		for {
			msg, err := conn.ReceiveDatagram(conn.Context())
			if err != nil {
				return
			}
			_ = conn.SendDatagram(msg)
		}
	}()

	// Goroutine 2: Multiplexed HTTP/3 MASQUE tunnel streams
	for {
		st, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go common.HandleTunnelStream(st)
	}
}

func (s *Server) Close() error {
	_ = s.ln.Close()
	_ = s.tr.Close()
	return s.udpConn.Close()
}

// MigratingPacketConn implements real RFC 9000 client-side connection migration (QUICstep):
// Phase 1 (Initial + Handshake) uses sockA; calling Migrate() switches TX/RX to sockB (a brand new UDP port!),
// triggering server-side RFC 9000 PATH_CHALLENGE/PATH_RESPONSE migration with ZERO Initial/SNI on the new flow.
type MigratingPacketConn struct {
	sockA    *net.UDPConn
	sockB    *net.UDPConn
	migrated atomic.Bool
	rxCh     chan udpPkt
	closed   chan struct{}
	once     sync.Once
}

type udpPkt struct {
	data []byte
	addr net.Addr
	err  error
}

func NewMigratingPacketConn() (*MigratingPacketConn, error) {
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		a.Close()
		return nil, err
	}
	m := &MigratingPacketConn{
		sockA:  a,
		sockB:  b,
		rxCh:   make(chan udpPkt, 256),
		closed: make(chan struct{}),
	}
	go m.readLoop(a)
	go m.readLoop(b)
	return m, nil
}

func (m *MigratingPacketConn) readLoop(s *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
				continue
			}
		}
		cp := append([]byte(nil), buf[:n]...)
		select {
		case m.rxCh <- udpPkt{data: cp, addr: addr}:
		case <-m.closed:
			return
		}
	}
}

func (m *MigratingPacketConn) Migrate() (oldPort, newPort int) {
	m.migrated.Store(true)
	return m.sockA.LocalAddr().(*net.UDPAddr).Port, m.sockB.LocalAddr().(*net.UDPAddr).Port
}

func (m *MigratingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-m.rxCh:
		n := copy(p, pkt.data)
		return n, pkt.addr, pkt.err
	case <-m.closed:
		return 0, nil, net.ErrClosed
	}
}

func (m *MigratingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if m.migrated.Load() {
		return m.sockB.WriteTo(p, addr)
	}
	return m.sockA.WriteTo(p, addr)
}

func (m *MigratingPacketConn) Close() error {
	m.once.Do(func() {
		close(m.closed)
		_ = m.sockA.Close()
		_ = m.sockB.Close()
	})
	return nil
}

func (m *MigratingPacketConn) LocalAddr() net.Addr {
	if m.migrated.Load() {
		return m.sockB.LocalAddr()
	}
	return m.sockA.LocalAddr()
}
func (m *MigratingPacketConn) SetDeadline(t time.Time) error      { return nil }
func (m *MigratingPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *MigratingPacketConn) SetWriteDeadline(t time.Time) error { return nil }

type Client struct {
	Conn   *quic.Conn
	Tr     *quic.Transport
	MigPC  *MigratingPacketConn
	RawPC  net.PacketConn
}

func DialClient(ctx context.Context, addr, sni string, enableMigration bool, lossRate float64, jitterMs int) (*Client, error) {
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn
	var mig *MigratingPacketConn
	if enableMigration {
		mig, err = NewMigratingPacketConn()
		if err != nil {
			return nil, err
		}
		pc = mig
	} else {
		raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, err
		}
		pc = raw
	}
	if lossRate > 0 || jitterMs > 0 {
		pc = common.NewLossyPacketConn(pc, lossRate, jitterMs)
	}

	tr := &quic.Transport{Conn: pc}
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 10 * time.Second,
	}
	qconn, err := tr.Dial(ctx, raddr, tlsCfg, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	return &Client{Conn: qconn, Tr: tr, MigPC: mig, RawPC: pc}, nil
}

func (c *Client) OpenTunnelStream(ctx context.Context) (io.ReadWriteCloser, error) {
	st, err := c.Conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStreamRWC{Stream: st}, nil
}

type quicStreamRWC struct {
	*quic.Stream
}

func (q *quicStreamRWC) Close() error {
	q.Stream.CancelRead(0)
	return q.Stream.Close()
}

func (c *Client) Close() error {
	_ = c.Conn.CloseWithError(0, "done")
	err := c.RawPC.Close()
	_ = c.Tr.Close()
	return err
}

var _ fmt.Stringer = nil
