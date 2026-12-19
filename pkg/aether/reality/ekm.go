package reality

import (
	"crypto/tls"
	utls "github.com/refraction-networking/utls"
	"net"
)

// =============================================================================
// RFC 5705 ExportKeyingMaterial (EKM) Channel Binding
// =============================================================================

type ekmProvider interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

type outerPQProvider interface {
	HelixOuterPQ() bool
}

type netConnUnwrapper interface {
	NetConn() net.Conn
}

type underlyingConnUnwrapper interface {
	UnderlyingConn() net.Conn
}

// IsOuterPQConn reports true STRICTLY when conn is (or wraps) a completed TLS 1.3 connection
// that negotiated hybrid post-quantum key exchange X25519MLKEM768 (0x11ec).
// Used by helix_crypto (M-06 / OC-03) to gate HLC8-Compact on genuine outer PQ security.
func IsOuterPQConn(conn net.Conn) bool {
	cur := conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if p, ok := cur.(outerPQProvider); ok {
			return p.HelixOuterPQ()
		}
		switch c := cur.(type) {
		case *tls.Conn:
			cs := c.ConnectionState()
			return cs.HandshakeComplete && cs.Version == tls.VersionTLS13 && cs.CurveID == tls.X25519MLKEM768
		case *utls.UConn:
			cs := c.ConnectionState()
			return cs.HandshakeComplete && cs.Version == utls.VersionTLS13 &&
				c.HandshakeState.ServerHello != nil &&
				c.HandshakeState.ServerHello.ServerShare.Group == utls.X25519MLKEM768
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(underlyingConnUnwrapper); ok {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return false
}

// ExportKeyingMaterial extracts RFC 5705 / RFC 8446 §7.5 exporter keying material from any
// completed TLS 1.3 connection (*utls.UConn, *utls.Conn, *tls.Conn, or wrapped Reality conn).
func ExportKeyingMaterial(conn net.Conn, label string, context []byte, length int) ([]byte, error) {
	if conn == nil {
		return nil, ErrEKMUnsupported
	}
	if label == "" {
		label = DefaultEKMLabel
	}
	if length <= 0 {
		length = 32
	}
	cur := conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if p, ok := cur.(ekmProvider); ok {
			return p.ExportKeyingMaterial(label, context, length)
		}
		switch c := cur.(type) {
		case *utls.UConn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		case *utls.Conn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		case *tls.Conn:
			cs := c.ConnectionState()
			return cs.ExportKeyingMaterial(label, context, length)
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(underlyingConnUnwrapper); ok {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return nil, ErrEKMUnsupported
}

// AuthenticatedUserConn is implemented by connections carrying an O(1) authenticated per-user identity.
type AuthenticatedUserConn interface {
	AuthenticatedUser() (userID [8]byte, userSecret string, ok bool)
}

// ExtractAuthenticatedUser walks conn wrappers to retrieve per-user authentication metadata, if any.
func ExtractAuthenticatedUser(conn any) (userID [8]byte, userSecret string, ok bool) {
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if a, hit := cur.(AuthenticatedUserConn); hit {
			if uid, sec, valid := a.AuthenticatedUser(); valid {
				return uid, sec, true
			}
		}
		if u, hit := cur.(netConnUnwrapper); hit {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, hit := cur.(underlyingConnUnwrapper); hit {
			next := u.UnderlyingConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return [8]byte{}, "", false
}

type ekmWrappedConn struct {
	net.Conn
	userID     [8]byte
	userSecret string
	hasUser    bool
}

func (e *ekmWrappedConn) NetConn() net.Conn { return e.Conn }

func (e *ekmWrappedConn) AuthenticatedUser() ([8]byte, string, bool) {
	return e.userID, e.userSecret, e.hasUser
}

func (e *ekmWrappedConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	return ExportKeyingMaterial(e.Conn, label, context, length)
}

// HelixChannelBinding satisfies helix_crypto's automatic ChannelBindingProvider interface
// using the standardized DefaultEKMLabel ("EXPORTER-aether-helix-v72-ekm").
func (e *ekmWrappedConn) HelixChannelBinding() ([]byte, error) {
	return ExportKeyingMaterial(e.Conn, DefaultEKMLabel, nil, 32)
}

// HelixOuterPQ satisfies helix_crypto's OuterPQProvider interface (M-06 / OC-03),
// returning true STRICTLY when outer TLS negotiated CurveID == tls.X25519MLKEM768 (0x11ec).
func (e *ekmWrappedConn) HelixOuterPQ() bool {
	return IsOuterPQConn(e.Conn)
}

// bridgeRelayWrappedConn tags a Hop-2 ZTB v2 connection so Exit servers skip outer Hop-2 EKM binding
// while preserving full E2E HLX9 X-Wing ML-KEM-768 + optional per-user authentication.
type bridgeRelayWrappedConn struct {
	net.Conn
	userID     [8]byte
	userSecret string
	hasUser    bool
}

func (b *bridgeRelayWrappedConn) NetConn() net.Conn   { return b.Conn }
func (b *bridgeRelayWrappedConn) IsBridgeRelay() bool { return true }
func (b *bridgeRelayWrappedConn) AuthenticatedUser() ([8]byte, string, bool) {
	return b.userID, b.userSecret, b.hasUser
}

// IsBridgeRelayConn reports whether conn arrived via a ZTB v2 Zero-Trust Domestic Bridge Hop-2 relay.
func IsBridgeRelayConn(conn any) bool {
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if b, ok := cur.(interface{ IsBridgeRelay() bool }); ok && b.IsBridgeRelay() {
			return true
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		break
	}
	return false
}

// WrapEKMConn wraps a TLS net.Conn so helix_crypto automatically extracts its RFC 5705 EKM channel binding
// (preserving any attached per-user authentication metadata).
func WrapEKMConn(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	if _, ok := conn.(*ekmWrappedConn); ok {
		return conn
	}
	uid, sec, hasUser := ExtractAuthenticatedUser(conn)
	return &ekmWrappedConn{Conn: conn, userID: uid, userSecret: sec, hasUser: hasUser}
}

// WrapEKMConnWithUser wraps a TLS net.Conn with explicit per-user authentication metadata and EKM binding.
func WrapEKMConnWithUser(conn net.Conn, userID [8]byte, userSecret string) net.Conn {
	if conn == nil {
		return nil
	}
	if ew, ok := conn.(*ekmWrappedConn); ok {
		return &ekmWrappedConn{Conn: ew.Conn, userID: userID, userSecret: userSecret, hasUser: userID != ([8]byte{}) && userSecret != ""}
	}
	return &ekmWrappedConn{Conn: conn, userID: userID, userSecret: userSecret, hasUser: userID != ([8]byte{}) && userSecret != ""}
}
