package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
)

// UDP-over-Helix framed datagram constants (CmdRelayUDP = 0x06):
//
//	Stream handshake:
//	  Client -> Server: [CmdRelayUDP(0x06), 0x00, 0x00]
//	  Server -> Client: [0x00] (OK) or [0x01] (rejected)
//
//	Bidirectional datagram framing:
//	  [1B atyp (1=IPv4, 3=Domain, 4=IPv6)][addr][2B port][2B payloadLen][payload]
const (
	UDPAtypIPv4   byte = 0x01
	UDPAtypDomain byte = 0x03
	UDPAtypIPv6   byte = 0x04

	// MaxUDPPayloadSize is the maximum IPv4 UDP datagram payload size (65535 - 20 - 8).
	MaxUDPPayloadSize = 65507

	// DefaultClientUDPIdleTimeout is the default idle timeout for client UDP bridges (e.g., TUN).
	DefaultClientUDPIdleTimeout = 30 * time.Second

	udpRelayMaxDNSCacheEntries = 64
	udpRelayDNSCacheTTL        = 30 * time.Second
	udpRelayNegDNSCacheTTL     = 5 * time.Second
	udpRelayDNSTimeout         = 2 * time.Second
	udpRelayAllowedPeersCap    = 256
	maxConfluxDatagramPayload  = 15750 // matches conflux.maxMuxPayload (single 16KB Helix cell)
	udpDatagramDupThreshold    = 300   // duplicate small voice/game datagrams <= 300B across 2 legs
	serverDatagramQueueCap     = 64
)

// Server-side UDP relay resource bounds & lifetimes (vars so unit tests can exercise limits deterministically).
var (
	udpRelayServerIdleTimeout = 60 * time.Second
	udpRelayServerMaxLifetime = 10 * time.Minute
	udpRelayMaxGlobal         int64 = 512
	udpRelayMaxPerSession     int64 = 64
)

var (
	ErrUDPInvalidFrame    = errors.New("udp relay: malformed datagram frame")
	ErrUDPPayloadTooBig   = errors.New("udp relay: datagram payload exceeds 65507 bytes")
	ErrUDPPacketOversized = errors.New("udp relay: packet exceeds interface MTU")
	ErrUDPRelayDisabled   = errors.New("udp relay: disabled in config")
	ErrUDPSessionClosed   = errors.New("udp relay: session closed")
	ErrUDPRelayLimit      = errors.New("udp relay: concurrency limit exceeded")
)

var udpFrameBufPool = sync.Pool{
	New: func() any {
		// 1B atyp + 1B domainLen + 255B domain + 2B port + 2B payloadLen + 65507B payload = 65768B
		b := make([]byte, 66*1024)
		return &b
	},
}

var udpPayloadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

// UDPAddr represents a UDP endpoint addressed either by IP:Port or Domain:Port.
type UDPAddr struct {
	Addr netip.Addr
	Host string
	Port uint16
}

// UDPAddrFromAddrPort builds a UDPAddr from a netip.AddrPort (unmapping IPv4-in-IPv6).
func UDPAddrFromAddrPort(ap netip.AddrPort) UDPAddr {
	if !ap.IsValid() || ap.Port() == 0 {
		return UDPAddr{}
	}
	return UDPAddr{
		Addr: ap.Addr().Unmap(),
		Port: ap.Port(),
	}
}

// UDPAddrFromHostPort builds a UDPAddr from a hostname or IP string and port.
// IP literals are parsed into Addr so they serialize compactly as IPv4/IPv6.
func UDPAddrFromHostPort(host string, port uint16) UDPAddr {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if host == "" || port == 0 {
		return UDPAddr{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return UDPAddr{
			Addr: ip.Unmap(),
			Port: port,
		}
	}
	return UDPAddr{
		Host: host,
		Port: port,
	}
}

// ParseUDPAddr parses a "host:port" or "[ipv6]:port" string into a UDPAddr.
func ParseUDPAddr(target string) (UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host == "" || portStr == "" {
		return UDPAddr{}, fmt.Errorf("%w: invalid address %q", ErrUDPInvalidFrame, target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return UDPAddr{}, fmt.Errorf("%w: invalid port %q", ErrUDPInvalidFrame, portStr)
	}
	a := UDPAddrFromHostPort(host, uint16(port))
	if !a.IsValid() {
		return UDPAddr{}, fmt.Errorf("%w: invalid target %q", ErrUDPInvalidFrame, target)
	}
	return a, nil
}

// IsValid reports whether a has a valid port and either a valid IP address or non-empty hostname <= 255 bytes.
func (a UDPAddr) IsValid() bool {
	if a.Port == 0 {
		return false
	}
	if a.Addr.IsValid() {
		return true
	}
	return len(a.Host) > 0 && len(a.Host) <= 255 && !strings.ContainsRune(a.Host, 0)
}

// AddrPort returns the IP:Port if a holds a literal IP address.
func (a UDPAddr) AddrPort() (netip.AddrPort, bool) {
	if !a.Addr.IsValid() || a.Port == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Addr, a.Port), true
}

// String formats a as "ip:port", "[ipv6]:port", or "host:port".
func (a UDPAddr) String() string {
	if a.Port == 0 {
		return ""
	}
	if a.Addr.IsValid() {
		return netip.AddrPortFrom(a.Addr, a.Port).String()
	}
	if a.Host != "" {
		return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
	}
	return ""
}

// WriteRelayUDPHeader writes the 3-byte CmdRelayUDP stream initiation header `[0x06, 0x00, 0x00]`.
func WriteRelayUDPHeader(w io.Writer) error {
	return writeFullBytes(w, []byte{CmdRelayUDP, 0x00, 0x00})
}

func writeFullBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		nw, err := w.Write(data)
		if err != nil {
			return err
		}
		if nw <= 0 {
			return io.ErrShortWrite
		}
		data = data[nw:]
	}
	return nil
}

func encodeUDPDatagram(dst []byte, target UDPAddr, payload []byte) ([]byte, error) {
	if len(payload) > MaxUDPPayloadSize {
		return nil, ErrUDPPayloadTooBig
	}
	if !target.IsValid() {
		return nil, ErrUDPInvalidFrame
	}
	var hdrLen int
	if target.Addr.IsValid() {
		if target.Addr.Is4() {
			hdrLen = 1 + 4 + 2 + 2
		} else {
			hdrLen = 1 + 16 + 2 + 2
		}
	} else {
		hdrLen = 1 + 1 + len(target.Host) + 2 + 2
	}
	need := hdrLen + len(payload)
	if len(dst) < need {
		return nil, io.ErrShortBuffer
	}
	off := 0
	if target.Addr.IsValid() {
		if target.Addr.Is4() {
			dst[0] = UDPAtypIPv4
			as4 := target.Addr.As4()
			copy(dst[1:5], as4[:])
			off = 5
		} else {
			dst[0] = UDPAtypIPv6
			as16 := target.Addr.As16()
			copy(dst[1:17], as16[:])
			off = 17
		}
	} else {
		dst[0] = UDPAtypDomain
		dst[1] = byte(len(target.Host))
		copy(dst[2:2+len(target.Host)], target.Host)
		off = 2 + len(target.Host)
	}
	binary.BigEndian.PutUint16(dst[off:off+2], target.Port)
	off += 2
	binary.BigEndian.PutUint16(dst[off:off+2], uint16(len(payload)))
	off += 2
	copy(dst[off:off+len(payload)], payload)
	off += len(payload)
	return dst[:off], nil
}

// decodeUDPDatagramBytes parses one framed UDP datagram directly from a byte slice (used by cmdDATAGRAM).
// IPv6 addresses are intentionally preserved un-unmapped so server SSRF checks see ::ffff:0:0/96 directly.
func decodeUDPDatagramBytes(raw []byte) (UDPAddr, []byte, error) {
	if len(raw) < 7 {
		return UDPAddr{}, nil, ErrUDPInvalidFrame
	}
	var addr UDPAddr
	off := 1
	switch raw[0] {
	case UDPAtypIPv4:
		if len(raw) < off+4+4 {
			return UDPAddr{}, nil, ErrUDPInvalidFrame
		}
		var ip4 [4]byte
		copy(ip4[:], raw[off:off+4])
		addr.Addr = netip.AddrFrom4(ip4)
		off += 4
	case UDPAtypDomain:
		dlen := int(raw[off])
		off++
		if dlen == 0 || len(raw) < off+dlen+4 {
			return UDPAddr{}, nil, ErrUDPInvalidFrame
		}
		host := strings.TrimSpace(string(raw[off : off+dlen]))
		if host == "" || strings.ContainsRune(host, 0) {
			return UDPAddr{}, nil, fmt.Errorf("%w: invalid domain", ErrUDPInvalidFrame)
		}
		addr.Host = host
		off += dlen
	case UDPAtypIPv6:
		if len(raw) < off+16+4 {
			return UDPAddr{}, nil, ErrUDPInvalidFrame
		}
		var ip16 [16]byte
		copy(ip16[:], raw[off:off+16])
		addr.Addr = netip.AddrFrom16(ip16)
		off += 16
	default:
		return UDPAddr{}, nil, fmt.Errorf("%w: unsupported atyp 0x%02x", ErrUDPInvalidFrame, raw[0])
	}
	port := binary.BigEndian.Uint16(raw[off : off+2])
	plen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
	off += 4
	if port == 0 {
		return UDPAddr{}, nil, fmt.Errorf("%w: zero port", ErrUDPInvalidFrame)
	}
	if plen > MaxUDPPayloadSize {
		return UDPAddr{}, nil, fmt.Errorf("%w: %d bytes", ErrUDPPayloadTooBig, plen)
	}
	if off+plen != len(raw) {
		return UDPAddr{}, nil, fmt.Errorf("%w: payload length mismatch (%d != %d)", ErrUDPInvalidFrame, len(raw)-off, plen)
	}
	addr.Port = port
	return addr, raw[off : off+plen], nil
}

// WriteUDPDatagram writes one framed UDP datagram to w in a single serialized write.
func WriteUDPDatagram(w io.Writer, target UDPAddr, payload []byte) error {
	bp := udpFrameBufPool.Get().(*[]byte)
	defer udpFrameBufPool.Put(bp)
	frame, err := encodeUDPDatagram(*bp, target, payload)
	if err != nil {
		return err
	}
	return writeFullBytes(w, frame)
}

// ReadUDPDatagram reads one framed UDP datagram from r.
// IPv6 addresses are intentionally preserved un-unmapped so server SSRF checks see ::ffff:0:0/96 directly.
func ReadUDPDatagram(r io.Reader, payloadBuf []byte) (UDPAddr, []byte, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return UDPAddr{}, nil, err
	}

	var addr UDPAddr
	switch atyp[0] {
	case UDPAtypIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(r, ip4[:]); err != nil {
			return UDPAddr{}, nil, err
		}
		addr.Addr = netip.AddrFrom4(ip4)
	case UDPAtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return UDPAddr{}, nil, err
		}
		if dlen[0] == 0 {
			return UDPAddr{}, nil, fmt.Errorf("%w: empty domain", ErrUDPInvalidFrame)
		}
		var dom [255]byte
		if _, err := io.ReadFull(r, dom[:dlen[0]]); err != nil {
			return UDPAddr{}, nil, err
		}
		host := strings.TrimSpace(string(dom[:dlen[0]]))
		if host == "" || strings.ContainsRune(host, 0) {
			return UDPAddr{}, nil, fmt.Errorf("%w: invalid domain", ErrUDPInvalidFrame)
		}
		addr.Host = host
	case UDPAtypIPv6:
		var ip16 [16]byte
		if _, err := io.ReadFull(r, ip16[:]); err != nil {
			return UDPAddr{}, nil, err
		}
		addr.Addr = netip.AddrFrom16(ip16)
	default:
		return UDPAddr{}, nil, fmt.Errorf("%w: unsupported atyp 0x%02x", ErrUDPInvalidFrame, atyp[0])
	}

	var meta [4]byte
	if _, err := io.ReadFull(r, meta[:]); err != nil {
		return UDPAddr{}, nil, err
	}
	port := binary.BigEndian.Uint16(meta[0:2])
	plen := int(binary.BigEndian.Uint16(meta[2:4]))
	if port == 0 {
		return UDPAddr{}, nil, fmt.Errorf("%w: zero port", ErrUDPInvalidFrame)
	}
	if plen > MaxUDPPayloadSize {
		return UDPAddr{}, nil, fmt.Errorf("%w: %d bytes", ErrUDPPayloadTooBig, plen)
	}
	addr.Port = port

	if plen == 0 {
		if payloadBuf != nil {
			return addr, payloadBuf[:0], nil
		}
		return addr, []byte{}, nil
	}

	var out []byte
	if len(payloadBuf) >= plen {
		out = payloadBuf[:plen]
	} else {
		out = make([]byte, plen)
	}
	if _, err := io.ReadFull(r, out); err != nil {
		return UDPAddr{}, nil, err
	}
	return addr, out, nil
}

// PacketRelay abstracts a local bidirectional datagram channel (such as sing-tun N.PacketConn
// or a SOCKS5 UDP ASSOCIATE socket) for ClientEngine.BridgeUDP / BridgeUDPDirect / BridgeUDPWithRoute.
type PacketRelay interface {
	ReadPacket(buf []byte) (n int, dst UDPAddr, err error)
	WritePacket(payload []byte, src UDPAddr) error
	Close() error
}

// UDPRelaySession represents one authenticated client-side UDP relay over Helix/Aether,
// backed either by unreliable Conflux cmdDATAGRAM (0x0B) or a CmdRelayUDP (0x06) fallback stream.
type UDPRelaySession struct {
	stream     io.ReadWriteCloser
	br         *bufio.Reader
	dgFlow     *conflux.DatagramFlow
	recvCtx    context.Context
	recvCancel context.CancelFunc
	rMu        sync.Mutex
	wMu        sync.Mutex
	closed     atomic.Bool
}

// NewUDPRelaySession wraps an already-handshaked CmdRelayUDP (0x06) stream.
func NewUDPRelaySession(stream io.ReadWriteCloser) *UDPRelaySession {
	return &UDPRelaySession{
		stream: stream,
		br:     bufio.NewReaderSize(stream, 64*1024),
	}
}

// NewUDPDatagramRelaySession wraps a Conflux unreliable cmdDATAGRAM (0x0B) flow (M-10).
func NewUDPDatagramRelaySession(flow *conflux.DatagramFlow) *UDPRelaySession {
	ctx, cancel := context.WithCancel(context.Background())
	return &UDPRelaySession{
		dgFlow:     flow,
		recvCtx:    ctx,
		recvCancel: cancel,
	}
}

// Send writes one framed UDP datagram to the remote server relay.
func (s *UDPRelaySession) Send(dst UDPAddr, payload []byte) error {
	if s == nil || s.closed.Load() {
		return ErrUDPSessionClosed
	}
	if s.dgFlow != nil {
		bp := udpFrameBufPool.Get().(*[]byte)
		frame, err := encodeUDPDatagram(*bp, dst, payload)
		if err != nil {
			udpFrameBufPool.Put(bp)
			return err
		}
		if len(frame) > maxConfluxDatagramPayload {
			udpFrameBufPool.Put(bp)
			return ErrUDPPacketOversized
		}
		// Copy into a right-sized slice so Conflux async TX queues never alias our pooled buffer.
		wire := make([]byte, len(frame))
		copy(wire, frame)
		udpFrameBufPool.Put(bp)
		if s.closed.Load() {
			return ErrUDPSessionClosed
		}
		return s.dgFlow.Send(wire)
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return ErrUDPSessionClosed
	}
	return WriteUDPDatagram(s.stream, dst, payload)
}

// Recv reads one framed UDP datagram reply from the remote server relay into buf.
func (s *UDPRelaySession) Recv(buf []byte) (int, UDPAddr, error) {
	if s == nil || s.closed.Load() {
		return 0, UDPAddr{}, ErrUDPSessionClosed
	}
	if s.dgFlow != nil {
		for {
			raw, err := s.dgFlow.Recv(s.recvCtx)
			if err != nil {
				return 0, UDPAddr{}, err
			}
			src, payload, derr := decodeUDPDatagramBytes(raw)
			if derr != nil {
				continue // drop malformed unreliable datagram without tearing down session
			}
			if src.Addr.IsValid() {
				src.Addr = src.Addr.Unmap()
			}
			if len(payload) > len(buf) {
				return 0, UDPAddr{}, ErrUDPPacketOversized
			}
			copy(buf, payload)
			return len(payload), src, nil
		}
	}
	s.rMu.Lock()
	defer s.rMu.Unlock()
	if s.closed.Load() {
		return 0, UDPAddr{}, ErrUDPSessionClosed
	}
	src, payload, err := ReadUDPDatagram(s.br, buf)
	if err != nil {
		return 0, UDPAddr{}, err
	}
	if src.Addr.IsValid() {
		src.Addr = src.Addr.Unmap()
	}
	if len(payload) > len(buf) {
		return 0, UDPAddr{}, ErrUDPPacketOversized
	}
	return len(payload), src, nil
}

// Close closes the underlying stream/datagram flow and unblocks any concurrent Send/Recv calls.
func (s *UDPRelaySession) Close() error {
	if s == nil {
		return nil
	}
	if s.closed.CompareAndSwap(false, true) {
		if s.recvCancel != nil {
			s.recvCancel()
		}
		if s.dgFlow != nil {
			return s.dgFlow.Close()
		}
		if s.stream != nil {
			return s.stream.Close()
		}
	}
	return nil
}

// Closed reports whether Close() has been called.
func (s *UDPRelaySession) Closed() bool {
	return s == nil || s.closed.Load()
}

// =============================================================================
// SERVER-SIDE UDP RELAY (CmdRelayUDP = 0x06 & Conflux cmdDATAGRAM = 0x0B)
// =============================================================================

// udpRelaySlotTracker enforces global (512) and per-session (64) UDP relay concurrency caps (M-09 / Code-F-04).
type udpRelaySlotTracker struct {
	mu         sync.Mutex
	global     int64
	perSession map[string]int64
}

var serverUDPRelaySlots = &udpRelaySlotTracker{
	perSession: make(map[string]int64, 64),
}

func (t *udpRelaySlotTracker) acquire(sessionKey string) (func(), bool) {
	t.mu.Lock()
	if t.global >= udpRelayMaxGlobal {
		t.mu.Unlock()
		return nil, false
	}
	if sessionKey != "" && t.perSession[sessionKey] >= udpRelayMaxPerSession {
		t.mu.Unlock()
		return nil, false
	}
	t.global++
	if sessionKey != "" {
		t.perSession[sessionKey]++
	}
	t.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			t.global--
			if sessionKey != "" {
				if n := t.perSession[sessionKey] - 1; n <= 0 {
					delete(t.perSession, sessionKey)
				} else {
					t.perSession[sessionKey] = n
				}
			}
			t.mu.Unlock()
		})
	}, true
}

func (t *udpRelaySlotTracker) stats(sessionKey string) (global, sess int64) {
	t.mu.Lock()
	global = t.global
	if sessionKey != "" {
		sess = t.perSession[sessionKey]
	}
	t.mu.Unlock()
	return global, sess
}

func udpRelaySessionKey(stream io.ReadWriteCloser, carrier string, opts ProxyOptions) string {
	if opts.SessionKey != "" {
		return opts.SessionKey
	}
	// CO-04: Prefer per-user identity, then per-session conflux.Stream.SessionID(), fixing "carrier:helix" collision.
	if up, ok := stream.(interface{ UserID() ([8]byte, bool) }); ok {
		if uid, has := up.UserID(); has && uid != ([8]byte{}) {
			return "user:" + hex.EncodeToString(uid[:])
		}
	}
	if sp, ok := stream.(interface{ SessionID() string }); ok {
		if id := sp.SessionID(); id != "" {
			return "sess:" + id
		}
	}
	if ra, ok := stream.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := ra.RemoteAddr(); addr != nil {
			switch a := addr.(type) {
			case *net.TCPAddr:
				if len(a.IP) > 0 && !a.IP.IsUnspecified() {
					return "peer:" + a.IP.String()
				}
			default:
				if s := addr.String(); s != "" && s != "<nil>" && s != ":0" {
					if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
						return "peer:" + host
					}
					return "peer:" + s
				}
			}
		}
	}
	return "carrier:" + carrier
}

// allowedUDPPeerLRU implements an O(1) bounded LRU set of destination IPs contacted by the client
// to enforce Address-Restricted Cone NAT on server UDP relays (M-09 / Code-F-11).
type peerLRUNode struct {
	ip   netip.Addr
	prev *peerLRUNode
	next *peerLRUNode
}

type allowedUDPPeerLRU struct {
	mu    sync.Mutex
	cap   int
	items map[netip.Addr]*peerLRUNode
	head  *peerLRUNode
	tail  *peerLRUNode
}

func newAllowedUDPPeerLRU(capacity int) *allowedUDPPeerLRU {
	if capacity <= 0 {
		capacity = udpRelayAllowedPeersCap
	}
	return &allowedUDPPeerLRU{
		cap:   capacity,
		items: make(map[netip.Addr]*peerLRUNode, min(capacity, 32)),
	}
}

func (l *allowedUDPPeerLRU) moveToFrontLocked(n *peerLRUNode) {
	if l.head == n {
		return
	}
	if n.prev != nil {
		n.prev.next = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	}
	if l.tail == n {
		l.tail = n.prev
	}
	n.prev = nil
	n.next = l.head
	if l.head != nil {
		l.head.prev = n
	}
	l.head = n
	if l.tail == nil {
		l.tail = n
	}
}

func (l *allowedUDPPeerLRU) Allow(ip netip.Addr) {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if n, ok := l.items[ip]; ok {
		l.moveToFrontLocked(n)
		return
	}
	n := &peerLRUNode{ip: ip, next: l.head}
	if l.head != nil {
		l.head.prev = n
	}
	l.head = n
	if l.tail == nil {
		l.tail = n
	}
	l.items[ip] = n
	for len(l.items) > l.cap && l.tail != nil {
		old := l.tail
		delete(l.items, old.ip)
		l.tail = old.prev
		if l.tail != nil {
			l.tail.next = nil
		} else {
			l.head = nil
		}
		old.prev = nil
		old.next = nil
	}
}

func (l *allowedUDPPeerLRU) Contains(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n, ok := l.items[ip]
	if !ok {
		return false
	}
	l.moveToFrontLocked(n)
	return true
}

// relayUDPSocketPair manages dedicated udp4 and udp6 sockets so Linux kernels with
// net.ipv6.bindv6only=1 route both IPv4 and IPv6 UDP reliably without dual-stack EINVAL (M-09 / Code-F-11).
type relayUDPSocketPair struct {
	mu      sync.Mutex
	v4      *net.UDPConn
	v6      *net.UDPConn
	closed  bool
	onRx    func(*net.UDPConn)
	v4Tried bool
	v6Tried bool
}

func newRelayUDPSocketPair(onRx func(*net.UDPConn)) (*relayUDPSocketPair, error) {
	p := &relayUDPSocketPair{onRx: onRx}
	c4, err4 := net.ListenUDP("udp4", nil)
	if err4 == nil {
		p.v4 = c4
		p.v4Tried = true
		if onRx != nil {
			onRx(c4)
		}
		return p, nil
	}
	p.v4Tried = true
	c6, err6 := net.ListenUDP("udp6", nil)
	if err6 == nil {
		p.v6 = c6
		p.v6Tried = true
		if onRx != nil {
			onRx(c6)
		}
		return p, nil
	}
	p.v6Tried = true
	return nil, err4
}

func (p *relayUDPSocketPair) socketFor(isV4 bool) (*net.UDPConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	if isV4 && p.v4 != nil {
		c := p.v4
		p.mu.Unlock()
		return c, nil
	}
	if !isV4 && p.v6 != nil {
		c := p.v6
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()

	network := "udp6"
	if isV4 {
		network = "udp4"
	}
	c, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	if isV4 {
		if p.v4 != nil {
			existing := p.v4
			p.mu.Unlock()
			_ = c.Close()
			return existing, nil
		}
		p.v4 = c
		p.v4Tried = true
	} else {
		if p.v6 != nil {
			existing := p.v6
			p.mu.Unlock()
			_ = c.Close()
			return existing, nil
		}
		p.v6 = c
		p.v6Tried = true
	}
	onRx := p.onRx
	p.mu.Unlock()

	if onRx != nil {
		onRx(c)
	}
	return c, nil
}

func (p *relayUDPSocketPair) WriteTo(payload []byte, dst netip.AddrPort) (int, error) {
	ip := dst.Addr().Unmap()
	c, err := p.socketFor(ip.Is4())
	if err != nil {
		return 0, err
	}
	return c.WriteToUDPAddrPort(payload, netip.AddrPortFrom(ip, dst.Port()))
}

func (p *relayUDPSocketPair) Close() {
	p.mu.Lock()
	p.closed = true
	c4 := p.v4
	c6 := p.v6
	p.v4 = nil
	p.v6 = nil
	p.mu.Unlock()
	if c4 != nil {
		_ = c4.Close()
	}
	if c6 != nil {
		_ = c6.Close()
	}
}

type cachedUDPIP struct {
	addr    netip.Addr
	negErr  error
	expires time.Time
}

func isTransientUDPError(err error) bool {
	if runtime.GOOS == "windows" {
		// Winsock SIO_UDP_CONNRESET reports ICMP Port Unreachable as WSAECONNRESET (10054) on unconnected UDP sockets.
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == 10054 {
			return true
		}
	}
	return false
}

func isOversizedUDPError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUDPPacketOversized) || errors.Is(err, ErrUDPPayloadTooBig) || errors.Is(err, syscall.EMSGSIZE) {
		return true
	}
	if runtime.GOOS == "windows" {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == 10040 { // WSAEMSGSIZE
			return true
		}
	}
	return false
}

func storeUDPDNSCache(cache map[string]cachedUDPIP, key string, entry cachedUDPIP, now time.Time) {
	if cache == nil {
		return
	}
	if len(cache) >= udpRelayMaxDNSCacheEntries {
		for k, v := range cache {
			if now.After(v.expires) {
				delete(cache, k)
			}
		}
		if len(cache) >= udpRelayMaxDNSCacheEntries {
			clear(cache)
		}
	}
	cache[key] = entry
}

func resolveAndCheckUDPTarget(ctx context.Context, target UDPAddr, allowPrivate bool, isV4Only bool, cache map[string]cachedUDPIP) (netip.AddrPort, error) {
	if !target.IsValid() {
		return netip.AddrPort{}, ErrUDPInvalidFrame
	}
	bypassSSRF := allowPrivate || AllowPrivateForTest.Load()

	// Case 1: Literal IPv4 or IPv6 (check IsBlockedUpstreamIP BEFORE Unmap so ::ffff:0:0/96 is blocked!).
	if target.Addr.IsValid() {
		if !bypassSSRF && IsBlockedUpstreamIP(target.Addr) {
			return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrSSRFBlocked, target.Addr.String())
		}
		ip := target.Addr.Unmap()
		if isV4Only && !ip.Is4() {
			return netip.AddrPort{}, fmt.Errorf("udp relay: ipv6 destination %s unsupported on ipv4-only socket", ip)
		}
		return netip.AddrPortFrom(ip, target.Port), nil
	}

	// Case 2: Domain (ATYP=3). Check if hostname is actually an IP literal first.
	host := strings.TrimSpace(target.Host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if ip, err := netip.ParseAddr(host); err == nil {
		if !bypassSSRF && IsBlockedUpstreamIP(ip) {
			return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrSSRFBlocked, ip.String())
		}
		ip = ip.Unmap()
		if isV4Only && !ip.Is4() {
			return netip.AddrPort{}, fmt.Errorf("udp relay: ipv6 destination %s unsupported on ipv4-only socket", ip)
		}
		return netip.AddrPortFrom(ip, target.Port), nil
	}

	key := strings.ToLower(host)
	now := time.Now()
	if cache != nil {
		if entry, ok := cache[key]; ok && now.Before(entry.expires) {
			if entry.negErr != nil {
				return netip.AddrPort{}, entry.negErr
			}
			if !bypassSSRF && IsBlockedUpstreamIP(entry.addr) {
				delete(cache, key)
				return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrSSRFBlocked, entry.addr.String())
			}
			ip := entry.addr.Unmap()
			if !isV4Only || ip.Is4() {
				return netip.AddrPortFrom(ip, target.Port), nil
			}
		}
	}

	rctx, rcancel := context.WithTimeout(ctx, udpRelayDNSTimeout)
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	rcancel()
	if err != nil {
		if ctx.Err() == nil {
			storeUDPDNSCache(cache, key, cachedUDPIP{negErr: err, expires: now.Add(udpRelayNegDNSCacheTTL)}, now)
		}
		return netip.AddrPort{}, err
	}
	if len(ips) == 0 {
		noIPErr := fmt.Errorf("udp relay: no IP addresses for %q", host)
		storeUDPDNSCache(cache, key, cachedUDPIP{negErr: noIPErr, expires: now.Add(udpRelayNegDNSCacheTTL)}, now)
		return netip.AddrPort{}, noIPErr
	}

	var chosen netip.Addr
	for _, rawIP := range ips {
		if !bypassSSRF && IsBlockedUpstreamIP(rawIP) {
			ssrfErr := fmt.Errorf("%w: %s -> %s", ErrSSRFBlocked, host, rawIP.String())
			storeUDPDNSCache(cache, key, cachedUDPIP{negErr: ssrfErr, expires: now.Add(udpRelayNegDNSCacheTTL)}, now)
			return netip.AddrPort{}, ssrfErr
		}
		ip := rawIP.Unmap()
		if isV4Only && !ip.Is4() {
			continue
		}
		if !chosen.IsValid() || (ip.Is4() && !chosen.Is4()) {
			chosen = ip
		}
	}
	if !chosen.IsValid() {
		incompatErr := fmt.Errorf("udp relay: no compatible IP address for %q", host)
		storeUDPDNSCache(cache, key, cachedUDPIP{negErr: incompatErr, expires: now.Add(udpRelayNegDNSCacheTTL)}, now)
		return netip.AddrPort{}, incompatErr
	}

	// Final mandatory SSRF verification immediately prior to returning for WriteToUDP.
	if !bypassSSRF && IsBlockedUpstreamIP(chosen) {
		ssrfErr := fmt.Errorf("%w: %s", ErrSSRFBlocked, chosen.String())
		storeUDPDNSCache(cache, key, cachedUDPIP{negErr: ssrfErr, expires: now.Add(udpRelayNegDNSCacheTTL)}, now)
		return netip.AddrPort{}, ssrfErr
	}
	storeUDPDNSCache(cache, key, cachedUDPIP{addr: chosen, expires: now.Add(udpRelayDNSCacheTTL)}, now)
	return netip.AddrPortFrom(chosen, target.Port), nil
}

func startIdleWatchdog(ctx context.Context, cancel context.CancelFunc, idleTimeout time.Duration, lastAct *atomic.Int64) func() {
	return startIdleWatchdogWithCheck(ctx, cancel, idleTimeout, lastAct, nil)
}

func startIdleWatchdogWithCheck(ctx context.Context, cancel context.CancelFunc, idleTimeout time.Duration, lastAct *atomic.Int64, shouldStop func() bool) func() {
	if idleTimeout <= 0 && shouldStop == nil {
		return func() {}
	}
	var (
		mu       sync.Mutex
		finished bool
		timer    *time.Timer
	)
	nextInterval := func(rem time.Duration) time.Duration {
		if rem < 10*time.Millisecond {
			rem = 10 * time.Millisecond
		}
		if shouldStop != nil && rem > 500*time.Millisecond {
			rem = 500 * time.Millisecond
		}
		return rem
	}
	var check func()
	check = func() {
		mu.Lock()
		if finished || ctx.Err() != nil {
			mu.Unlock()
			return
		}
		if shouldStop != nil && shouldStop() {
			finished = true
			timer = nil
			mu.Unlock()
			cancel()
			return
		}
		if idleTimeout > 0 {
			idle := time.Since(time.Unix(0, lastAct.Load()))
			if idle >= idleTimeout {
				finished = true
				timer = nil
				mu.Unlock()
				cancel()
				return
			}
			timer = time.AfterFunc(nextInterval(idleTimeout-idle), check)
		} else {
			timer = time.AfterFunc(500*time.Millisecond, check)
		}
		mu.Unlock()
	}
	initWait := idleTimeout
	if initWait <= 0 {
		initWait = 500 * time.Millisecond
	}
	mu.Lock()
	timer = time.AfterFunc(nextInterval(initWait), check)
	mu.Unlock()

	return func() {
		mu.Lock()
		finished = true
		if timer != nil {
			timer.Stop()
			timer = nil
		}
		mu.Unlock()
	}
}

// handleServerUDPRelay services one authenticated CmdRelayUDP (0x06) stream inside HandleServerStreamFullWithOptions.
// Enforces global (512) + per-session (64) concurrency caps, Address-Restricted Cone (256-IP LRU),
// SSRF filtering on both TX and RX, bindv6only=1 safe dual sockets, 60s idle deadline, and hard 10m max lifetime.
func handleServerUDPRelay(parentCtx context.Context, stream io.ReadWriteCloser, carrier string, rec *diag.Recorder, opts ProxyOptions, t0 time.Time, headerAddrLen uint16) {
	if headerAddrLen != 0 {
		_, _ = stream.Write([]byte{0x01})
		if rec != nil {
			rec.Record(diag.Event{Level: "error", Carrier: carrier, Kind: "stream_err", Target: "UDP_RELAY", ErrClass: "proxy_header_err", Error: fmt.Sprintf("non-zero udp relay header len %d", headerAddrLen)})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done", Target: "UDP_RELAY"})
		}
		return
	}

	sessKey := udpRelaySessionKey(stream, carrier, opts)
	releaseSlot, ok := serverUDPRelaySlots.acquire(sessKey)
	if !ok {
		_, _ = stream.Write([]byte{0x01})
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: "UDP_RELAY", ErrClass: "udp_limit_exceeded", Error: ErrUDPRelayLimit.Error()})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done", Target: "UDP_RELAY"})
		}
		return
	}
	defer releaseSlot()

	var (
		relayCtx    context.Context
		relayCancel context.CancelFunc
	)
	if udpRelayServerMaxLifetime > 0 {
		relayCtx, relayCancel = context.WithTimeout(parentCtx, udpRelayServerMaxLifetime)
	} else {
		relayCtx, relayCancel = context.WithCancel(parentCtx)
	}
	defer relayCancel()

	var (
		lastAct      atomic.Int64
		txBytes      atomic.Int64
		rxBytes      atomic.Int64
		errMu        sync.Mutex
		errUp        error
		errDown      error
		wg           sync.WaitGroup
		writeMu      sync.Mutex
		allowedPeers = newAllowedUDPPeerLRU(udpRelayAllowedPeersCap)
		bypassSSRF   = opts.AllowPrivateForTest || AllowPrivateForTest.Load()
	)
	uid, hasUID := proxyUserID(stream, opts)
	lastAct.Store(time.Now().UnixNano())

	startRxReader := func(conn *net.UDPConn) {
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			bp := udpPayloadBufPool.Get().(*[]byte)
			defer udpPayloadBufPool.Put(bp)
			readBuf := *bp

			for {
				n, from, rerr := c.ReadFromUDPAddrPort(readBuf)
				if rerr != nil {
					if relayCtx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
						return
					}
					if isTransientUDPError(rerr) {
						continue
					}
					errMu.Lock()
					if errDown == nil {
						errDown = rerr
					}
					errMu.Unlock()
					relayCancel()
					return
				}
				// M-09: Block SSRF sources and enforce Address-Restricted Cone (drop unsolicited peers WITHOUT updating lastAct!).
				if !bypassSSRF && IsBlockedUpstreamIP(from.Addr()) {
					continue
				}
				if !allowedPeers.Contains(from.Addr().Unmap()) {
					continue
				}
				lastAct.Store(time.Now().UnixNano())
				src := UDPAddrFromAddrPort(from)
				if !src.IsValid() {
					continue
				}
				writeMu.Lock()
				werr := WriteUDPDatagram(stream, src, readBuf[:n])
				writeMu.Unlock()
				if werr != nil {
					if relayCtx.Err() == nil {
						errMu.Lock()
						if errDown == nil {
							errDown = werr
						}
						errMu.Unlock()
					}
					relayCancel()
					return
				}
				rxBytes.Add(int64(n))
				if hasUID && opts.RecordTraffic != nil && n > 0 {
					opts.RecordTraffic(uid, 0, int64(n))
				}
			}
		}(conn)
	}

	socks, err := newRelayUDPSocketPair(nil)
	if err != nil {
		_, _ = stream.Write([]byte{0x01})
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: "UDP_RELAY", Error: "listen udp: " + err.Error()})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done", Target: "UDP_RELAY"})
		}
		return
	}
	defer socks.Close()

	if err := writeFullBytes(stream, []byte{0x00}); err != nil {
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: carrier, Kind: "stream_err", Target: "UDP_RELAY", Error: "write udp ok: " + err.Error()})
			rec.Record(diag.Event{Carrier: carrier, Kind: "stream_done", Target: "UDP_RELAY"})
		}
		return
	}
	if rec != nil {
		rec.Record(diag.Event{Carrier: carrier, Kind: "stream_ok", Target: "UDP_RELAY", DurationMs: float64(time.Since(t0).Milliseconds())})
	}

	// Start RX readers for initial bound socket(s) and wire lazy socket creation (e.g. udp6 on bindv6only=1).
	socks.mu.Lock()
	socks.onRx = startRxReader
	initV4, initV6 := socks.v4, socks.v6
	socks.mu.Unlock()
	if initV4 != nil {
		startRxReader(initV4)
	}
	if initV6 != nil {
		startRxReader(initV6)
	}

	stopCtxWatch := context.AfterFunc(relayCtx, func() {
		_ = stream.Close()
		socks.Close()
	})
	defer stopCtxWatch()

	stopIdle := startIdleWatchdog(relayCtx, relayCancel, udpRelayServerIdleTimeout, &lastAct)
	defer stopIdle()

	// Goroutine 1: Helix stream -> upstream UDP (with mandatory SSRF check + Address-Restricted Cone allow-listing).
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer relayCancel()
		br := bufio.NewReaderSize(stream, 64*1024)
		bp := udpPayloadBufPool.Get().(*[]byte)
		defer udpPayloadBufPool.Put(bp)
		payloadBuf := *bp
		dnsCache := make(map[string]cachedUDPIP, 16)

		for {
			dst, payload, rerr := ReadUDPDatagram(br, payloadBuf)
			if rerr != nil {
				if rerr != io.EOF && relayCtx.Err() == nil {
					errMu.Lock()
					errUp = rerr
					errMu.Unlock()
				}
				return
			}
			lastAct.Store(time.Now().UnixNano())

			dstAP, derr := resolveAndCheckUDPTarget(relayCtx, dst, opts.AllowPrivateForTest, false, dnsCache)
			if derr != nil {
				if errors.Is(derr, ErrSSRFBlocked) && rec != nil {
					rec.Record(diag.Event{
						Level:    "warn",
						Carrier:  carrier,
						Kind:     "stream_err",
						Target:   dst.String(),
						ErrClass: "ssrf_blocked",
						Error:    ErrSSRFBlocked.Error(),
					})
				}
				if relayCtx.Err() != nil {
					return
				}
				continue
			}

			allowedPeers.Allow(dstAP.Addr())
			nw, werr := socks.WriteTo(payload, dstAP)
			if werr != nil {
				if relayCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
					return
				}
				continue
			}
			txBytes.Add(int64(nw))
			if hasUID && opts.RecordTraffic != nil && nw > 0 {
				opts.RecordTraffic(uid, int64(nw), 0)
			}
		}
	}()

	wg.Wait()
	stopIdle()

	if rec != nil {
		lvl := "info"
		var parts []string
		errMu.Lock()
		eu, ed := errUp, errDown
		errMu.Unlock()
		if eu != nil {
			parts = append(parts, "up:"+diag.SanitizeError(eu))
			lvl = "warn"
		}
		if ed != nil {
			parts = append(parts, "down:"+diag.SanitizeError(ed))
			lvl = "warn"
		}
		rec.Record(diag.Event{
			Level:      lvl,
			Carrier:    carrier,
			Kind:       "stream_done",
			Target:     "UDP_RELAY",
			TxBytes:    txBytes.Load(),
			RxBytes:    rxBytes.Load(),
			DurationMs: float64(time.Since(t0).Milliseconds()),
			Error:      strings.Join(parts, "; "),
		})
	}
}

// =============================================================================
// SERVER-SIDE CONFLUX cmdDATAGRAM (0x0B) UDP RELAY (M-09 + M-10)
// =============================================================================

type serverDatagramFlowKey struct {
	sess   *conflux.Session
	flowID uint32
}

type serverUDPDatagramFlow struct {
	key         serverDatagramFlowKey
	parentCtx   context.Context
	sess        *conflux.Session
	flowID      uint32
	rec         *diag.Recorder
	opts        ProxyOptions
	releaseSlot func()
	inCh        chan []byte
	t0          time.Time
}

var serverDatagramFlows = struct {
	mu    sync.Mutex
	flows map[serverDatagramFlowKey]*serverUDPDatagramFlow
}{
	flows: make(map[serverDatagramFlowKey]*serverUDPDatagramFlow, 64),
}

func enqueueDatagramDropOldest(ch chan []byte, pkt []byte) {
	select {
	case ch <- pkt:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- pkt:
	default:
	}
}

// handleServerUDPDatagram services unreliable Conflux cmdDATAGRAM (0x0B) UDP flows (M-09 / M-10).
// Non-blocking on the Conflux RX goroutine: routes subsequent datagrams for (sess, flowID) to the
// existing flow worker, enforces global (512) + per-session (64) caps, Address-Restricted Cone
// (256-IP LRU), SSRF checks on TX and RX, 5s negative DNS cache, bindv6only=1 dual sockets,
// 60s idle timeout, hard 10m max lifetime, and sends replies via sess.SendDatagram(..., len <= 300).
func handleServerUDPDatagram(parentCtx context.Context, sess *conflux.Session, flowID uint32, firstPayload []byte, rec *diag.Recorder, opts ProxyOptions) {
	if sess == nil || len(firstPayload) == 0 {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil || sess.IsClosed() {
		return
	}

	// CO-04: Validate framed datagram syntax (and literal SSRF) BEFORE allocating map entry, channel, goroutine, or UDP socket!
	dst, _, derr := decodeUDPDatagramBytes(firstPayload)
	if derr != nil || !dst.IsValid() {
		return
	}
	bypassSSRF := opts.AllowPrivateForTest || AllowPrivateForTest.Load()
	if !bypassSSRF && dst.Addr.IsValid() && IsBlockedUpstreamIP(dst.Addr) {
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "stream_err", Target: dst.String(), ErrClass: "ssrf_blocked", Error: ErrSSRFBlocked.Error()})
		}
		return
	}

	pkt := make([]byte, len(firstPayload))
	copy(pkt, firstPayload)
	key := serverDatagramFlowKey{sess: sess, flowID: flowID}

	serverDatagramFlows.mu.Lock()
	if existing := serverDatagramFlows.flows[key]; existing != nil {
		serverDatagramFlows.mu.Unlock()
		enqueueDatagramDropOldest(existing.inCh, pkt)
		return
	}

	// CO-04: Key slot quotas per-user (user:<hex>) when authenticated, else per-session.
	sessKey := opts.SessionKey
	if sessKey == "" {
		if uid, ok := sess.UserID(); ok && uid != ([8]byte{}) {
			sessKey = "user:" + hex.EncodeToString(uid[:])
		} else {
			sessKey = "conflux:" + sess.IDHex
		}
	}
	releaseSlot, ok := serverUDPRelaySlots.acquire(sessKey)
	if !ok {
		serverDatagramFlows.mu.Unlock()
		if rec != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "stream_err", Target: "UDP_DATAGRAM", ErrClass: "udp_limit_exceeded", Error: ErrUDPRelayLimit.Error()})
		}
		return
	}

	flow := &serverUDPDatagramFlow{
		key:         key,
		parentCtx:   parentCtx,
		sess:        sess,
		flowID:      flowID,
		rec:         rec,
		opts:        opts,
		releaseSlot: releaseSlot,
		inCh:        make(chan []byte, serverDatagramQueueCap),
		t0:          time.Now(),
	}
	flow.inCh <- pkt
	serverDatagramFlows.flows[key] = flow
	serverDatagramFlows.mu.Unlock()

	go flow.run()
}

func (f *serverUDPDatagramFlow) run() {
	defer func() {
		serverDatagramFlows.mu.Lock()
		if cur := serverDatagramFlows.flows[f.key]; cur == f {
			delete(serverDatagramFlows.flows, f.key)
		}
		serverDatagramFlows.mu.Unlock()
		f.releaseSlot()
	}()

	var (
		relayCtx    context.Context
		relayCancel context.CancelFunc
	)
	if udpRelayServerMaxLifetime > 0 {
		relayCtx, relayCancel = context.WithTimeout(f.parentCtx, udpRelayServerMaxLifetime)
	} else {
		relayCtx, relayCancel = context.WithCancel(f.parentCtx)
	}
	defer relayCancel()

	var (
		lastAct      atomic.Int64
		txBytes      atomic.Int64
		rxBytes      atomic.Int64
		wg           sync.WaitGroup
		allowedPeers = newAllowedUDPPeerLRU(udpRelayAllowedPeersCap)
		bypassSSRF   = f.opts.AllowPrivateForTest || AllowPrivateForTest.Load()
	)
	uid, hasUID := f.sess.UserID()
	if (!hasUID || uid == ([8]byte{})) && f.opts.UserID != ([8]byte{}) {
		uid, hasUID = f.opts.UserID, true
	}
	lastAct.Store(time.Now().UnixNano())

	startRxReader := func(conn *net.UDPConn) {
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			bp := udpPayloadBufPool.Get().(*[]byte)
			defer udpPayloadBufPool.Put(bp)
			readBuf := *bp

			frameBP := udpFrameBufPool.Get().(*[]byte)
			defer udpFrameBufPool.Put(frameBP)

			for {
				n, from, rerr := c.ReadFromUDPAddrPort(readBuf)
				if rerr != nil {
					if relayCtx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
						return
					}
					if isTransientUDPError(rerr) {
						continue
					}
					relayCancel()
					return
				}
				if !bypassSSRF && IsBlockedUpstreamIP(from.Addr()) {
					continue
				}
				if !allowedPeers.Contains(from.Addr().Unmap()) {
					continue
				}
				lastAct.Store(time.Now().UnixNano())
				src := UDPAddrFromAddrPort(from)
				if !src.IsValid() {
					continue
				}
				encoded, encErr := encodeUDPDatagram(*frameBP, src, readBuf[:n])
				if encErr != nil || len(encoded) > maxConfluxDatagramPayload {
					continue // M-23: drop single oversized reply without closing flow
				}
				replyPkt := make([]byte, len(encoded))
				copy(replyPkt, encoded)
				if serr := f.sess.SendDatagram(f.flowID, replyPkt, len(replyPkt) <= udpDatagramDupThreshold); serr != nil {
					if f.sess.IsClosed() || relayCtx.Err() != nil {
						relayCancel()
						return
					}
					continue
				}
				rxBytes.Add(int64(n))
				if hasUID && f.opts.RecordTraffic != nil && n > 0 {
					f.opts.RecordTraffic(uid, 0, int64(n))
				}
			}
		}(conn)
	}

	socks, err := newRelayUDPSocketPair(nil)
	if err != nil {
		if f.rec != nil {
			f.rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "stream_err", Target: "UDP_DATAGRAM", Error: "listen udp: " + err.Error()})
		}
		return
	}
	defer socks.Close()

	socks.mu.Lock()
	socks.onRx = startRxReader
	initV4, initV6 := socks.v4, socks.v6
	socks.mu.Unlock()
	if initV4 != nil {
		startRxReader(initV4)
	}
	if initV6 != nil {
		startRxReader(initV6)
	}

	if f.rec != nil {
		f.rec.Record(diag.Event{Carrier: "helix", Kind: "stream_ok", Target: "UDP_DATAGRAM"})
	}

	stopCtxWatch := context.AfterFunc(relayCtx, func() {
		socks.Close()
	})
	defer stopCtxWatch()

	stopIdle := startIdleWatchdogWithCheck(relayCtx, relayCancel, udpRelayServerIdleTimeout, &lastAct, f.sess.IsClosed)
	defer stopIdle()

	// TX loop: process client datagrams for this flowID.
	dnsCache := make(map[string]cachedUDPIP, 16)
txLoop:
	for {
		select {
		case <-relayCtx.Done():
			break txLoop
		case rawPkt := <-f.inCh:
			if f.sess.IsClosed() {
				relayCancel()
				break txLoop
			}
			dst, payload, derr := decodeUDPDatagramBytes(rawPkt)
			if derr != nil {
				continue
			}
			lastAct.Store(time.Now().UnixNano())

			dstAP, rerr := resolveAndCheckUDPTarget(relayCtx, dst, f.opts.AllowPrivateForTest, false, dnsCache)
			if rerr != nil {
				if errors.Is(rerr, ErrSSRFBlocked) && f.rec != nil {
					f.rec.Record(diag.Event{
						Level:    "warn",
						Carrier:  "helix",
						Kind:     "stream_err",
						Target:   dst.String(),
						ErrClass: "ssrf_blocked",
						Error:    ErrSSRFBlocked.Error(),
					})
				}
				if relayCtx.Err() != nil {
					break txLoop
				}
				continue
			}

			allowedPeers.Allow(dstAP.Addr())
			nw, werr := socks.WriteTo(payload, dstAP)
			if werr != nil {
				if relayCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
					break txLoop
				}
				continue
			}
			txBytes.Add(int64(nw))
			if hasUID && f.opts.RecordTraffic != nil && nw > 0 {
				f.opts.RecordTraffic(uid, int64(nw), 0)
			}
		}
	}

	relayCancel()
	socks.Close()
	stopIdle()
	wg.Wait()

	if f.rec != nil {
		f.rec.Record(diag.Event{
			Level:      "info",
			Carrier:    "helix",
			Kind:       "stream_done",
			Target:     "UDP_DATAGRAM",
			TxBytes:    txBytes.Load(),
			RxBytes:    rxBytes.Load(),
			DurationMs: float64(time.Since(f.t0).Milliseconds()),
		})
	}
}

// =============================================================================
// CLIENT-SIDE UDP RELAY & BRIDGE (PC SOCKS5, Android sing-tun, Windows sing-tun)
// =============================================================================

// UDPRelayEnabled reports whether UDP-over-Helix is enabled on the engine (lock-free, safe in JudgeFlow).
func (e *ClientEngine) UDPRelayEnabled() bool {
	return e != nil && e.udpRelayEnabled.Load()
}

// OpenUDPRelay opens an authenticated UDP relay over the active carrier:
//   - On Conflux (CarrierHelix): opens a 0-RTT unreliable cmdDATAGRAM (0x0B) flow with dupSmall=true (M-10).
//   - On non-Conflux carriers (AnyTLS/Huma/Masque/Obscura): seamlessly falls back to CmdRelayUDP (0x06) stream.
func (e *ClientEngine) OpenUDPRelay(ctx context.Context) (*UDPRelaySession, error) {
	if !e.UDPRelayEnabled() {
		return nil, ErrUDPRelayDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	e.mu.Lock()
	carrier := e.activeCarrier
	runCtx := e.runCtx
	e.mu.Unlock()

	if carrier == "" || carrier == CarrierAuto || carrier == CarrierCronet {
		carrier = CarrierHelix
	}

	openCtx, openCancel := context.WithCancel(ctx)
	defer openCancel()
	if runCtx != nil {
		if runCtx.Err() != nil {
			return nil, runCtx.Err()
		}
		stopRunWatch := context.AfterFunc(runCtx, openCancel)
		defer stopRunWatch()
	}

	t0 := time.Now()
	// M-10: Use unreliable Conflux cmdDATAGRAM (0x0B) with dupSmall=true when running on Conflux!
	if carrier == CarrierHelix {
		openDatagram := func() (*conflux.DatagramFlow, error) {
			if openCtx.Err() != nil {
				return nil, openCtx.Err()
			}
			hs, derr := e.ensureHelixContext(openCtx)
			if derr != nil {
				return nil, derr
			}
			if openCtx.Err() != nil {
				return nil, openCtx.Err()
			}
			flowID := hs.AllocDatagramFlowID()
			flow, err := hs.OpenDatagramFlow(flowID, true)
			if err != nil {
				e.sessMu.Lock()
				if e.helixSess == hs {
					_ = hs.Close()
					e.helixSess = nil
				}
				e.sessMu.Unlock()
				return nil, err
			}
			return flow, nil
		}
		flow, err := openDatagram()
		if err != nil && openCtx.Err() == nil {
			flow, err = openDatagram()
		}
		if err != nil {
			if e.Diag != nil {
				e.Diag.Record(diag.Event{Level: "warn", Carrier: string(carrier), Kind: "stream_err", Target: "UDP_DATAGRAM", DurationMs: float64(time.Since(t0).Milliseconds()), Error: err.Error()})
			}
			return nil, err
		}
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Carrier: string(carrier), Kind: "stream_ok", Target: "UDP_DATAGRAM", DurationMs: float64(time.Since(t0).Milliseconds())})
		}
		return NewUDPDatagramRelaySession(flow), nil
	}

	openRaw := func(c CarrierMode) (io.ReadWriteCloser, error) {
		if openCtx.Err() != nil {
			return nil, openCtx.Err()
		}
		switch c {
		case CarrierMasque, CarrierObscura, CarrierAnyTLS, CarrierHuma:
			return e.openOptUDPRelayStream(openCtx, c)

		default:
			return nil, fmt.Errorf("unknown carrier %s", c)
		}
	}

	st, err := openRaw(carrier)
	if err != nil {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: string(carrier), Kind: "stream_err", Target: "UDP_RELAY", DurationMs: float64(time.Since(t0).Milliseconds()), Error: err.Error()})
		}
		return nil, err
	}

	deadline := 8 * time.Second
	if carrier == CarrierHuma {
		deadline = 12 * time.Second
	}
	if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dl.SetDeadline(time.Now().Add(deadline))
	}
	stopClose := context.AfterFunc(openCtx, func() { _ = st.Close() })
	wd := time.AfterFunc(deadline, func() { _ = st.Close() })
	err = WriteRelayUDPHeader(st)
	if err == nil {
		err = ReadConnectReply(st)
	}
	wd.Stop()
	stopClose()
	if err == nil && openCtx.Err() != nil {
		err = openCtx.Err()
	}
	if err != nil {
		_ = st.Close()
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: string(carrier), Kind: "stream_err", Target: "UDP_RELAY", DurationMs: float64(time.Since(t0).Milliseconds()), Error: err.Error()})
		}
		return nil, err
	}
	if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dl.SetDeadline(time.Time{})
	}
	if e.Diag != nil {
		e.Diag.Record(diag.Event{Carrier: string(carrier), Kind: "stream_ok", Target: "UDP_RELAY", DurationMs: float64(time.Since(t0).Milliseconds())})
	}
	return NewUDPRelaySession(st), nil
}

// BridgeUDP bridges a local PacketRelay over Helix UDP relay with automatic Split Tunneling
// (LAN/private IPs & RU direct domains go directly; foreign/Telegram UDP goes via CmdRelayUDP)
// and DefaultClientUDPIdleTimeout (30s) idle teardown.
func (e *ClientEngine) BridgeUDP(ctx context.Context, local PacketRelay) error {
	return e.BridgeUDPWithRoute(ctx, local, nil, DefaultClientUDPIdleTimeout)
}

// BridgeUDPDirect bridges a local PacketRelay directly over local UDP (bypassing Helix)
// with DefaultClientUDPIdleTimeout (30s) idle teardown.
func (e *ClientEngine) BridgeUDPDirect(ctx context.Context, local PacketRelay) error {
	return e.BridgeUDPWithRoute(ctx, local, func(UDPAddr) bool { return true }, DefaultClientUDPIdleTimeout)
}

// BridgeUDPWithRoute bridges a local PacketRelay, choosing direct local UDP vs Helix CmdRelayUDP
// per datagram using isDirect (when nil, defaults to e.SplitRouter()).
// If idleTimeout > 0, the session closes cleanly after idleTimeout of inactivity.
// If idleTimeout <= 0, session lifetime is governed strictly by ctx, e.Stop(), and local.Close().
func (e *ClientEngine) BridgeUDPWithRoute(ctx context.Context, local PacketRelay, isDirect func(UDPAddr) bool, idleTimeout time.Duration) error {
	if local == nil {
		return nil
	}
	defer local.Close()
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx != nil && runCtx.Err() != nil {
		return runCtx.Err()
	}

	if isDirect == nil {
		isDirect = func(dst UDPAddr) bool {
			sr := e.splitRouter.Load()
			if sr == nil || !sr.Enabled() {
				return false
			}
			if ap, ok := dst.AddrPort(); ok {
				return sr.MatchIP(ap.Addr().Unmap()) == RouteDirect
			}
			return sr.MatchDomain(dst.Host) == RouteDirect
		}
	}

	bridgeCtx, bridgeCancel := context.WithCancel(ctx)
	defer bridgeCancel()
	if runCtx != nil {
		stopRunWatch := context.AfterFunc(runCtx, bridgeCancel)
		defer stopRunWatch()
	}

	e.totalConns.Add(1)
	e.activeConns.Add(1)
	e.udpActiveSessions.Add(1)
	defer func() {
		e.activeConns.Add(-1)
		e.udpActiveSessions.Add(-1)
	}()

	const directOuterUDPMaxConns = 64
	var (
		stateMu            sync.Mutex
		localWriteMu       sync.Mutex
		relaySess          *UDPRelaySession
		directSocks        *relayUDPSocketPair
		directOuterConns   map[string]net.Conn
		directOuterOrder   []string
		directCache        map[string]cachedUDPIP
		directAllowedPeers = newAllowedUDPPeerLRU(udpRelayAllowedPeersCap) // CO-12: filter unsolicited direct UDP RX
		closed             bool
		wg                 sync.WaitGroup
		lastAct            atomic.Int64
	)
	lastAct.Store(time.Now().UnixNano())

	closeAll := func() {
		stateMu.Lock()
		closed = true
		rs := relaySess
		ds := directSocks
		var outerToClose []net.Conn
		for k, oc := range directOuterConns {
			outerToClose = append(outerToClose, oc)
			delete(directOuterConns, k)
		}
		directOuterOrder = nil
		relaySess = nil
		directSocks = nil
		stateMu.Unlock()
		_ = local.Close()
		if rs != nil {
			_ = rs.Close()
		}
		if ds != nil {
			ds.Close()
		}
		for _, oc := range outerToClose {
			_ = oc.Close()
		}
	}
	stopCtxWatch := context.AfterFunc(bridgeCtx, closeAll)
	defer stopCtxWatch()

	stopIdle := startIdleWatchdog(bridgeCtx, bridgeCancel, idleTimeout, &lastAct)
	defer stopIdle()

	writeLocal := func(payload []byte, src UDPAddr) error {
		localWriteMu.Lock()
		defer localWriteMu.Unlock()
		return local.WritePacket(payload, src)
	}

	startDirectRx := func(conn *net.UDPConn) {
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			bp := udpPayloadBufPool.Get().(*[]byte)
			defer udpPayloadBufPool.Put(bp)
			buf := *bp
			for {
				n, from, rerr := c.ReadFromUDPAddrPort(buf)
				if rerr != nil {
					if bridgeCtx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
						return
					}
					if isTransientUDPError(rerr) {
						continue
					}
					return
				}
				// CO-12: Enforce Address-Restricted Cone filtering on client direct UDP RX (drop unsolicited peers without refreshing lastAct).
				if !directAllowedPeers.Contains(from.Addr().Unmap()) {
					continue
				}
				lastAct.Store(time.Now().UnixNano())
				src := UDPAddrFromAddrPort(from)
				if !src.IsValid() {
					continue
				}
				if werr := writeLocal(buf[:n], src); werr != nil {
					if isOversizedUDPError(werr) {
						continue // M-23: drop single oversized reply without tearing down session
					}
					bridgeCancel()
					return
				}
				e.rxBytes.Add(int64(n))
			}
		}(conn)
	}

	// R2-NC-34: When outerDialer is installed (e.g. Windows WinTun / Android VpnService.protect),
	// route split-tunnel direct UDP through outerDialer("udp", dst) to prevent TUN routing loops.
	sendDirectViaOuter := func(outer func(context.Context, string, string) (net.Conn, error), dst UDPAddr, payload []byte) error {
		dstKey := dst.String()
		stateMu.Lock()
		if closed || bridgeCtx.Err() != nil {
			stateMu.Unlock()
			return ErrUDPSessionClosed
		}
		conn := directOuterConns[dstKey]
		stateMu.Unlock()

		if conn == nil {
			dctx, dcancel := context.WithTimeout(bridgeCtx, 5*time.Second)
			nc, derr := outer(dctx, "udp", dstKey)
			dcancel()
			if derr != nil {
				return derr
			}
			srcAddr := dst
			if ua, ok := nc.RemoteAddr().(*net.UDPAddr); ok && ua != nil {
				if ap := ua.AddrPort(); ap.IsValid() {
					srcAddr = UDPAddrFromAddrPort(ap)
				}
			}
			var evicted net.Conn
			stateMu.Lock()
			if closed || bridgeCtx.Err() != nil {
				stateMu.Unlock()
				_ = nc.Close()
				return ErrUDPSessionClosed
			}
			if directOuterConns == nil {
				directOuterConns = make(map[string]net.Conn, 8)
			}
			if existing := directOuterConns[dstKey]; existing != nil {
				stateMu.Unlock()
				_ = nc.Close()
				conn = existing
			} else {
				for len(directOuterConns) >= directOuterUDPMaxConns && len(directOuterOrder) > 0 {
					oldKey := directOuterOrder[0]
					directOuterOrder = directOuterOrder[1:]
					if oc, ok := directOuterConns[oldKey]; ok {
						delete(directOuterConns, oldKey)
						evicted = oc
						break
					}
				}
				directOuterConns[dstKey] = nc
				directOuterOrder = append(directOuterOrder, dstKey)
				e.directConns.Add(1)
				wg.Add(1)
				conn = nc
				stateMu.Unlock()

				if evicted != nil {
					_ = evicted.Close()
				}
				go func(key string, c net.Conn, src UDPAddr) {
					defer wg.Done()
					defer func() {
						stateMu.Lock()
						if directOuterConns[key] == c {
							delete(directOuterConns, key)
						}
						stateMu.Unlock()
						_ = c.Close()
					}()
					bp := udpPayloadBufPool.Get().(*[]byte)
					defer udpPayloadBufPool.Put(bp)
					buf := *bp
					for {
						n, rerr := c.Read(buf)
						if rerr != nil {
							if bridgeCtx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
								return
							}
							if isTransientUDPError(rerr) {
								continue
							}
							return
						}
						lastAct.Store(time.Now().UnixNano())
						if werr := writeLocal(buf[:n], src); werr != nil {
							if isOversizedUDPError(werr) {
								continue
							}
							bridgeCancel()
							return
						}
						e.rxBytes.Add(int64(n))
					}
				}(dstKey, nc, srcAddr)
			}
		}

		nw, werr := conn.Write(payload)
		if werr != nil {
			stateMu.Lock()
			if directOuterConns[dstKey] == conn {
				delete(directOuterConns, dstKey)
			}
			stateMu.Unlock()
			_ = conn.Close()
			return werr
		}
		e.txBytes.Add(int64(nw))
		return nil
	}

	ensureDirectSocks := func() (*relayUDPSocketPair, error) {
		stateMu.Lock()
		if closed || bridgeCtx.Err() != nil {
			stateMu.Unlock()
			return nil, ErrUDPSessionClosed
		}
		if directSocks != nil {
			ds := directSocks
			stateMu.Unlock()
			return ds, nil
		}
		stateMu.Unlock()

		ds, err := newRelayUDPSocketPair(nil)
		if err != nil {
			return nil, err
		}

		stateMu.Lock()
		if closed || bridgeCtx.Err() != nil {
			stateMu.Unlock()
			ds.Close()
			return nil, ErrUDPSessionClosed
		}
		if directSocks != nil {
			existing := directSocks
			stateMu.Unlock()
			ds.Close()
			return existing, nil
		}
		directSocks = ds
		directCache = make(map[string]cachedUDPIP, 16)
		e.directConns.Add(1)
		stateMu.Unlock()

		ds.mu.Lock()
		ds.onRx = startDirectRx
		initV4, initV6 := ds.v4, ds.v6
		ds.mu.Unlock()
		if initV4 != nil {
			startDirectRx(initV4)
		}
		if initV6 != nil {
			startDirectRx(initV6)
		}

		return ds, nil
	}

	ensureRelaySess := func() (*UDPRelaySession, error) {
		stateMu.Lock()
		if closed || bridgeCtx.Err() != nil {
			stateMu.Unlock()
			return nil, ErrUDPSessionClosed
		}
		if relaySess != nil && !relaySess.Closed() {
			rs := relaySess
			stateMu.Unlock()
			return rs, nil
		}
		stateMu.Unlock()

		rs, err := e.OpenUDPRelay(bridgeCtx)
		if err != nil {
			return nil, err
		}

		stateMu.Lock()
		if closed || bridgeCtx.Err() != nil {
			stateMu.Unlock()
			_ = rs.Close()
			return nil, ErrUDPSessionClosed
		}
		if relaySess != nil && !relaySess.Closed() {
			existing := relaySess
			stateMu.Unlock()
			_ = rs.Close()
			return existing, nil
		}
		relaySess = rs
		wg.Add(1)
		stateMu.Unlock()

		go func(sess *UDPRelaySession) {
			defer wg.Done()
			bp := udpPayloadBufPool.Get().(*[]byte)
			defer udpPayloadBufPool.Put(bp)
			buf := *bp
			for {
				n, src, rerr := sess.Recv(buf)
				if rerr != nil {
					if isOversizedUDPError(rerr) {
						continue // M-23: drop single oversized reply without tearing down session
					}
					stateMu.Lock()
					if relaySess == sess {
						relaySess = nil
					}
					hasDirect := directSocks != nil
					stateMu.Unlock()
					_ = sess.Close()
					if idleTimeout > 0 && !hasDirect {
						bridgeCancel()
					}
					return
				}
				lastAct.Store(time.Now().UnixNano())
				if werr := writeLocal(buf[:n], src); werr != nil {
					if isOversizedUDPError(werr) {
						continue // M-23: drop single oversized reply without tearing down session
					}
					bridgeCancel()
					return
				}
				e.rxBytes.Add(int64(n))
			}
		}(rs)

		return rs, nil
	}

	bp := udpPayloadBufPool.Get().(*[]byte)
	defer udpPayloadBufPool.Put(bp)
	readBuf := *bp

	var firstErr error
	for {
		n, dst, rerr := local.ReadPacket(readBuf)
		if rerr != nil {
			if bridgeCtx.Err() == nil && rerr != io.EOF {
				firstErr = rerr
			}
			break
		}
		if !dst.IsValid() {
			continue
		}
		lastAct.Store(time.Now().UnixNano())

		if isDirect(dst) {
			if outer := e.getOuterDialer(); outer != nil {
				if werr := sendDirectViaOuter(outer, dst, readBuf[:n]); werr != nil {
					if bridgeCtx.Err() != nil {
						break
					}
				}
				continue
			}
			ds, derr := ensureDirectSocks()
			if derr != nil {
				if bridgeCtx.Err() != nil {
					break
				}
				continue
			}
			stateMu.Lock()
			cache := directCache
			stateMu.Unlock()
			dstAP, rerr := resolveAndCheckUDPTarget(bridgeCtx, dst, true, false, cache)
			if rerr != nil {
				if bridgeCtx.Err() != nil {
					break
				}
				continue
			}
			directAllowedPeers.Allow(dstAP.Addr())
			nw, werr := ds.WriteTo(readBuf[:n], dstAP)
			if werr != nil {
				if bridgeCtx.Err() != nil {
					break
				}
				continue
			}
			e.txBytes.Add(int64(nw))
			continue
		}

		if !e.UDPRelayEnabled() {
			continue
		}
		rs, oerr := ensureRelaySess()
		if oerr != nil {
			if bridgeCtx.Err() != nil {
				break
			}
			if idleTimeout > 0 {
				firstErr = oerr
				break
			}
			continue
		}
		if serr := rs.Send(dst, readBuf[:n]); serr != nil {
			if isOversizedUDPError(serr) {
				continue // M-23: drop single oversized TX packet without closing relay session
			}
			_ = rs.Close()
			stateMu.Lock()
			if relaySess == rs {
				relaySess = nil
			}
			stateMu.Unlock()
			if bridgeCtx.Err() != nil {
				break
			}
			// For long-lived SOCKS5 associations (idleTimeout <= 0), transparently re-open once if server idle-closed the relay.
			if idleTimeout <= 0 {
				if rs2, oerr2 := ensureRelaySess(); oerr2 == nil {
					if serr2 := rs2.Send(dst, readBuf[:n]); serr2 == nil {
						e.txBytes.Add(int64(n))
						continue
					}
				}
			}
			continue
		}
		e.txBytes.Add(int64(n))
	}

	bridgeCancel()
	closeAll()
	stopIdle()
	wg.Wait()
	return firstErr
}

// =============================================================================
// RFC 1928 SOCKS5 UDP ASSOCIATE (0x03) LOCAL PACKET ADAPTER
// =============================================================================

type socks5UDPRelay struct {
	conn           *net.UDPConn
	expectedClient netip.AddrPort // Optional explicit client IP:Port from UDP ASSOCIATE request (if port != 0)
	clientMu       sync.RWMutex
	clientAddr     netip.AddrPort
	hasClient      bool
}

func newSOCKS5UDPRelay(conn *net.UDPConn, expectedClient netip.AddrPort) *socks5UDPRelay {
	r := &socks5UDPRelay{
		conn:           conn,
		expectedClient: expectedClient,
	}
	if expectedClient.IsValid() && expectedClient.Addr().IsLoopback() && expectedClient.Port() != 0 {
		r.clientAddr = expectedClient
		r.hasClient = true
	}
	return r
}

func parseSOCKS5UDPHeader(pkt []byte) (dst UDPAddr, payload []byte, ok bool) {
	// RFC 1928 Section 7: [RSV(2)][FRAG(1)][ATYP(1)][DST.ADDR][DST.PORT(2)][DATA]
	if len(pkt) < 4 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return UDPAddr{}, nil, false
	}
	off := 4
	switch pkt[3] {
	case UDPAtypIPv4:
		if len(pkt) < off+4+2 {
			return UDPAddr{}, nil, false
		}
		var ip4 [4]byte
		copy(ip4[:], pkt[off:off+4])
		dst.Addr = netip.AddrFrom4(ip4)
		off += 4
	case UDPAtypDomain:
		if len(pkt) < off+1 {
			return UDPAddr{}, nil, false
		}
		dlen := int(pkt[off])
		off++
		if dlen == 0 || len(pkt) < off+dlen+2 {
			return UDPAddr{}, nil, false
		}
		host := strings.TrimSpace(string(pkt[off : off+dlen]))
		if host == "" || strings.ContainsRune(host, 0) {
			return UDPAddr{}, nil, false
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			dst.Addr = ip.Unmap()
		} else {
			dst.Host = host
		}
		off += dlen
	case UDPAtypIPv6:
		if len(pkt) < off+16+2 {
			return UDPAddr{}, nil, false
		}
		var ip16 [16]byte
		copy(ip16[:], pkt[off:off+16])
		dst.Addr = netip.AddrFrom16(ip16).Unmap()
		off += 16
	default:
		return UDPAddr{}, nil, false
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	if port == 0 {
		return UDPAddr{}, nil, false
	}
	dst.Port = port
	return dst, pkt[off:], true
}

func encodeSOCKS5UDPPacket(dst []byte, src UDPAddr, payload []byte) ([]byte, error) {
	if !src.IsValid() {
		return nil, ErrUDPInvalidFrame
	}
	var hdrLen int
	if src.Addr.IsValid() {
		if src.Addr.Unmap().Is4() {
			hdrLen = 4 + 4 + 2
		} else {
			hdrLen = 4 + 16 + 2
		}
	} else {
		hdrLen = 4 + 1 + len(src.Host) + 2
	}
	if hdrLen+len(payload) > len(dst) {
		return nil, ErrUDPPayloadTooBig
	}
	dst[0], dst[1], dst[2] = 0x00, 0x00, 0x00
	off := 4
	if src.Addr.IsValid() {
		ip := src.Addr.Unmap()
		if ip.Is4() {
			dst[3] = UDPAtypIPv4
			as4 := ip.As4()
			copy(dst[4:8], as4[:])
			off = 8
		} else {
			dst[3] = UDPAtypIPv6
			as16 := ip.As16()
			copy(dst[4:20], as16[:])
			off = 20
		}
	} else {
		dst[3] = UDPAtypDomain
		dst[4] = byte(len(src.Host))
		copy(dst[5:5+len(src.Host)], src.Host)
		off = 5 + len(src.Host)
	}
	binary.BigEndian.PutUint16(dst[off:off+2], src.Port)
	off += 2
	copy(dst[off:off+len(payload)], payload)
	off += len(payload)
	return dst[:off], nil
}

func (r *socks5UDPRelay) ReadPacket(out []byte) (int, UDPAddr, error) {
	bp := udpFrameBufPool.Get().(*[]byte)
	defer udpFrameBufPool.Put(bp)
	pktBuf := *bp

	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(pktBuf)
		if err != nil {
			if isTransientUDPError(err) {
				continue
			}
			return 0, UDPAddr{}, err
		}
		fromIP := from.Addr().Unmap()
		// Loopback-only enforcement: reject any non-loopback UDP peer.
		if !fromIP.IsLoopback() {
			continue
		}
		fromClean := netip.AddrPortFrom(fromIP, from.Port())

		r.clientMu.Lock()
		if !r.hasClient {
			r.clientAddr = fromClean
			r.hasClient = true
		} else if r.clientAddr != fromClean {
			r.clientMu.Unlock()
			continue
		}
		r.clientMu.Unlock()

		dst, payload, ok := parseSOCKS5UDPHeader(pktBuf[:n])
		if !ok || len(payload) > len(out) {
			continue
		}
		copy(out, payload)
		return len(payload), dst, nil
	}
}

func (r *socks5UDPRelay) WritePacket(payload []byte, src UDPAddr) error {
	r.clientMu.RLock()
	has := r.hasClient
	client := r.clientAddr
	r.clientMu.RUnlock()
	if !has {
		return nil
	}
	bp := udpFrameBufPool.Get().(*[]byte)
	defer udpFrameBufPool.Put(bp)
	pkt, err := encodeSOCKS5UDPPacket(*bp, src, payload)
	if err != nil {
		return err
	}
	_, err = r.conn.WriteToUDP(pkt, net.UDPAddrFromAddrPort(client))
	return err
}

func (r *socks5UDPRelay) Close() error {
	return r.conn.Close()
}
