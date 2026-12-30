package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/netip"
	"proto-lab/pkg/aether/netutil"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// CR-15 + R2-CR-11: Bounded maximum simulated delay, idle timeout, and half-close grace for HandleTunnelStream.
	maxTunnelDelayMs     = 5000
	maxTunnelChunkDelay  = 250 * time.Millisecond
	tunnelIdleTimeout    = 2 * time.Minute
	tunnelDialTimeout    = 10 * time.Second
	tunnelHalfCloseGrace = 2 * time.Second
)

// GenerateSelfSignedCert creates a clean in-memory ECDSA P-256 certificate for host without
// hardcoded DPI-fingerprintable SANs, organizations, or public IPs (CR-12).
func GenerateSelfSignedCert(host string) (tls.Certificate, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "example.invalid"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("common: generate cert serial: %w", err)
	}
	if serial.Sign() <= 0 {
		serial = big.NewInt(1)
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// ProxyCommand is a compact binary header sent inside any tunnel to instruct the server
// to either dial a real remote TCP target (mode 0x01) or run a built-in bulk/echo benchmark (mode 0x02 / 0x03).
// Format: [1B mode][2B targetLen][target bytes]
const (
	ModeDialTCP  byte = 0x01 // dial remote host:port (for genuine TLS-in-TLS & Cross-layer RTT tests)
	ModeBulkDown byte = 0x02 // server streams N bytes back (target = decimal byte count)
	ModeEcho     byte = 0x03 // echo frames for interactive RTT measurement
	ModeDelayDial byte = 0x04 // dial remote host:port with optional extra simulated upstream RTT (target = "delayMs|host:port")
)

func WriteProxyHeader(w io.Writer, mode byte, target string) error {
	tb := []byte(target)
	if len(tb) > 65535 {
		return fmt.Errorf("target too long")
	}
	hdr := make([]byte, 3+len(tb))
	hdr[0] = mode
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(tb)))
	copy(hdr[3:], tb)
	_, err := w.Write(hdr)
	return err
}

func ReadProxyHeader(r io.Reader) (byte, string, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	n := binary.BigEndian.Uint16(hdr[1:3])
	if n > 1024 {
		return 0, "", fmt.Errorf("invalid target length: %d", n)
	}
	tb := make([]byte, n)
	if _, err := io.ReadFull(r, tb); err != nil {
		return 0, "", err
	}
	return hdr[0], string(tb), nil
}

// HandleTunnelStream executes the requested proxy mode on an already-authenticated tunnel stream.
func HandleTunnelStream(stream io.ReadWriteCloser) {
	defer stream.Close()
	mode, target, err := ReadProxyHeader(stream)
	if err != nil {
		return
	}
	switch mode {
	case ModeDialTCP:
		handleDial(stream, target, 0)
	case ModeDelayDial:
		var delayMs int
		var addr string
		if _, err := fmt.Sscanf(target, "%d|%s", &delayMs, &addr); err != nil {
			return
		}
		// CR-15: Bound peer-controlled delayMs to prevent goroutine exhaustion DoS!
		if delayMs < 0 {
			return
		}
		if delayMs > maxTunnelDelayMs {
			delayMs = maxTunnelDelayMs
		}
		handleDial(stream, addr, time.Duration(delayMs)*time.Millisecond)
	case ModeBulkDown:
		var total int64
		fmt.Sscanf(target, "%d", &total)
		if total <= 0 || total > 50*1024*1024 {
			total = 2 * 1024 * 1024
		}
		chunk := make([]byte, 32*1024)
		for i := range chunk {
			chunk[i] = byte((i*31 + 17) & 0xff)
		}
		rem := total
		for rem > 0 {
			n := int64(len(chunk))
			if rem < n {
				n = rem
			}
			if _, err := stream.Write(chunk[:n]); err != nil {
				return
			}
			rem -= n
		}
	case ModeEcho:
		buf := make([]byte, 4096)
		for {
			n, err := stream.Read(buf)
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
}

// IsBlockedTunnelIP reports whether ip belongs to loopback, private/RFC1918, link-local
// (including cloud metadata 169.254.169.254), CGNAT, multicast, unspecified, transition
// (NAT64, 6to4, Teredo, SIIT, ::/96, fec0::/10), local host interface, or reserved ranges
// by delegating to netutil.IsBlockedUpstreamIP (CR-15 / R2-CR-11).
func IsBlockedTunnelIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	var (
		addr netip.Addr
		ok   bool
	)
	if v4 := ip.To4(); v4 != nil {
		addr, ok = netip.AddrFromSlice(v4)
	} else {
		addr, ok = netip.AddrFromSlice(ip)
	}
	if !ok {
		return true
	}
	return netutil.IsBlockedUpstreamIP(addr)
}

// safeTunnelDialControl rejects post-DNS connections to private/loopback/link-local/metadata/
// transition/local-interface IPs via netutil.SafeDialControl (CR-15 / R2-CR-11).
func safeTunnelDialControl(network string, address string, c syscall.RawConn) error {
	if err := netutil.SafeDialControl(false)(network, address, c); err != nil {
		return fmt.Errorf("common: %w", err)
	}
	return nil
}

type deadlineSetter interface {
	SetDeadline(time.Time) error
}

func handleDial(stream io.ReadWriteCloser, addr string, extraDelay time.Duration) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		return
	}
	// Fast pre-DNS check for literal IPs (blocks IPv4-mapped IPv6, zones, NAT64, 6to4, Teredo, local IF).
	if parsed, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
		if netutil.IsBlockedUpstreamIP(parsed) {
			return
		}
	} else if ip := net.ParseIP(host); ip != nil && IsBlockedTunnelIP(ip) {
		return
	}
	if extraDelay > time.Duration(maxTunnelDelayMs)*time.Millisecond {
		extraDelay = time.Duration(maxTunnelDelayMs) * time.Millisecond
	}
	if extraDelay > 0 {
		time.Sleep(extraDelay / 2)
	}
	d := netutil.NewSafeNoMPTCPDialer(tunnelDialTimeout, false)
	remote, err := d.Dial("tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		return
	}
	defer remote.Close()

	streamDL, _ := stream.(deadlineSetter)
	initDL := time.Now().Add(tunnelIdleTimeout)
	_ = remote.SetDeadline(initDL)
	if streamDL != nil {
		_ = streamDL.SetDeadline(initDL)
	}

	chunkDelay := extraDelay / 2
	if chunkDelay > maxTunnelChunkDelay {
		chunkDelay = maxTunnelChunkDelay
	}

	done1 := make(chan error, 1)
	done2 := make(chan error, 1)
	go func() {
		var cerr error
		if chunkDelay > 0 {
			cerr = copyWithDelay(remote, stream, chunkDelay, remote, streamDL)
		} else {
			cerr = copyWithIdleDeadline(remote, stream, remote, streamDL)
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done1 <- cerr
	}()
	go func() {
		var cerr error
		if chunkDelay > 0 {
			cerr = copyWithDelay(stream, remote, chunkDelay, remote, streamDL)
		} else {
			cerr = copyWithIdleDeadline(stream, remote, remote, streamDL)
		}
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done2 <- cerr
	}()

	// R2-CR-11: Guarantee both goroutines terminate even if stream stalls without EOF after
	// remote closes or times out (zero goroutine/FD leak).
	select {
	case err1 := <-done1:
		if err1 != nil && !errors.Is(err1, io.EOF) {
			_ = remote.Close()
			_ = stream.Close()
		}
		<-done2
	case err2 := <-done2:
		if err2 != nil && !errors.Is(err2, io.EOF) {
			_ = stream.Close()
			_ = remote.Close()
			<-done1
			return
		}
		if streamDL != nil {
			_ = streamDL.SetDeadline(time.Now().Add(tunnelHalfCloseGrace))
		}
		grace := time.NewTimer(tunnelHalfCloseGrace)
		select {
		case <-done1:
			grace.Stop()
		case <-grace.C:
			_ = stream.Close()
			_ = remote.Close()
			<-done1
		}
	}
}

func refreshTunnelDeadlines(dl1, dl2 deadlineSetter) {
	dl := time.Now().Add(tunnelIdleTimeout)
	if dl1 != nil {
		_ = dl1.SetDeadline(dl)
	}
	if dl2 != nil {
		_ = dl2.SetDeadline(dl)
	}
}

func copyWithIdleDeadline(dst io.Writer, src io.Reader, dl1, dl2 deadlineSetter) error {
	buf := make([]byte, 16*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			refreshTunnelDeadlines(dl1, dl2)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
	}
}

func copyWithDelay(dst io.Writer, src io.Reader, d time.Duration, dl1, dl2 deadlineSetter) error {
	buf := make([]byte, 16*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			refreshTunnelDeadlines(dl1, dl2)
			time.Sleep(d)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
	}
}

// LossyPacketConn wraps a net.PacketConn to simulate differential degradation (packet loss + jitter)
// safely in userspace without touching host tc/qdisc on ens192!
type LossyPacketConn struct {
	net.PacketConn
	LossRate float64
	JitterMs int
	mu       sync.Mutex
	rng      *mrand.Rand
}

func NewLossyPacketConn(inner net.PacketConn, lossRate float64, jitterMs int) *LossyPacketConn {
	return &LossyPacketConn{
		PacketConn: inner,
		LossRate:   lossRate,
		JitterMs:   jitterMs,
		rng:        mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}
}

func (l *LossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	l.mu.Lock()
	drop := l.LossRate > 0 && l.rng.Float64() < l.LossRate
	var jitter time.Duration
	if l.JitterMs > 0 {
		jitter = time.Duration(l.rng.Intn(l.JitterMs)) * time.Millisecond
	}
	l.mu.Unlock()
	if drop {
		return len(p), nil // silently drop packet like congested/degraded network
	}
	if jitter > 0 {
		time.Sleep(jitter)
	}
	return l.PacketConn.WriteTo(p, addr)
}

// CountingConn wraps a net.Conn to record exact wire-level TX/RX bytes and write/read call counts.
type CountingConn struct {
	net.Conn
	mu        sync.Mutex
	TxBytes   int64
	RxBytes   int64
	TxPackets int64
	RxPackets int64
}

func (c *CountingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.RxBytes += int64(n)
		c.RxPackets++
		c.mu.Unlock()
	}
	return n, err
}

func (c *CountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.mu.Lock()
		c.TxBytes += int64(n)
		c.TxPackets++
		c.mu.Unlock()
	}
	return n, err
}

func (c *CountingConn) Stats() (txB, rxB, txP, rxP int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.TxBytes, c.RxBytes, c.TxPackets, c.RxPackets
}
