package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"sync"
	"time"
)

// GenerateSelfSignedCert creates an in-memory ECDSA P-256 certificate realistic enough for TLS 1.3 / QUIC tests.
func GenerateSelfSignedCert(host string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"CloudEdge CDN"},
			CommonName:   host,
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host, "cdn.example.net", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("2.26.137.58")},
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

func handleDial(stream io.ReadWriteCloser, addr string, extraDelay time.Duration) {
	if extraDelay > 0 {
		time.Sleep(extraDelay / 2)
	}
	remote, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return
	}
	defer remote.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if extraDelay > 0 {
			copyWithDelay(remote, stream, extraDelay/2)
		} else {
			_, _ = io.Copy(remote, stream)
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		if extraDelay > 0 {
			copyWithDelay(stream, remote, extraDelay/2)
		} else {
			_, _ = io.Copy(stream, remote)
		}
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func copyWithDelay(dst io.Writer, src io.Reader, d time.Duration) {
	buf := make([]byte, 16*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			time.Sleep(d)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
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
