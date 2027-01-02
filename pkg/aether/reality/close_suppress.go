package reality

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// noCloseNotifyConn wraps a *utls.UConn to suppress Go/uTLS's telltale TLS alertCloseNotify
// record on Close() (Xray-core@881d5ab #7661). Chrome tears down sockets via TCP FIN/RST
// without emitting Go's predictable CloseNotify alert pattern on every teardown.
//
// It intentionally does NOT embed *utls.UConn so promoted *utls.Conn.CloseWrite() cannot
// trigger alertCloseNotify via half-close interfaces, and intentionally implements NEITHER
// HelixChannelBinding() NOR HelixOuterPQ() — matching raw *utls.UConn's exact interface
// surface so callers (ZTB v2 TierBridge, h2connect, direct) keep EKM/OuterPQ opt-in strictly
// controlled via reality.WrapEKMConn(conn). Meanwhile it exposes NetConn() -> *utls.UConn,
// ConnectionState(), and ExportKeyingMaterial() so reality.ExportKeyingMaterial and
// reality.IsOuterPQConn unwrap seamlessly.
type noCloseNotifyConn struct {
	uconn     *utls.UConn
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// WrapNoCloseNotify wraps uconn so Close() closes uconn.NetConn() directly (idempotently),
// skipping uconn.Close()'s TLS alertCloseNotify write. Returns nil when uconn is nil.
func WrapNoCloseNotify(uconn *utls.UConn) net.Conn {
	if uconn == nil {
		return nil
	}
	return &noCloseNotifyConn{uconn: uconn}
}

func (c *noCloseNotifyConn) Read(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.uconn.Read(b)
}

func (c *noCloseNotifyConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.uconn.Write(b)
}

func (c *noCloseNotifyConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if raw := c.uconn.NetConn(); raw != nil {
			c.closeErr = raw.Close()
		} else {
			c.closeErr = c.uconn.Close()
		}
	})
	return c.closeErr
}

func (c *noCloseNotifyConn) LocalAddr() net.Addr                { return c.uconn.LocalAddr() }
func (c *noCloseNotifyConn) RemoteAddr() net.Addr               { return c.uconn.RemoteAddr() }
func (c *noCloseNotifyConn) SetDeadline(t time.Time) error      { return c.uconn.SetDeadline(t) }
func (c *noCloseNotifyConn) SetReadDeadline(t time.Time) error  { return c.uconn.SetReadDeadline(t) }
func (c *noCloseNotifyConn) SetWriteDeadline(t time.Time) error { return c.uconn.SetWriteDeadline(t) }

// NetConn returns the wrapped *utls.UConn so reality.ExportKeyingMaterial and
// reality.IsOuterPQConn continue unwrapping cleanly.
func (c *noCloseNotifyConn) NetConn() net.Conn { return c.uconn }

// ConnectionState returns the TLS connection state of the wrapped *utls.UConn.
func (c *noCloseNotifyConn) ConnectionState() utls.ConnectionState {
	return c.uconn.ConnectionState()
}

// ExportKeyingMaterial exports RFC 5705 keying material from the wrapped *utls.UConn.
func (c *noCloseNotifyConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	return ExportKeyingMaterial(c.uconn, label, context, length)
}
