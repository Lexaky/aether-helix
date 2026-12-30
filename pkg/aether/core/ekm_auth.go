package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

const (
	// DiagEKMLabel is the RFC 5705 TLS exporter label used to bind /api/v1/diag authentication
	// to the verified outer Reality TLS 1.3 session (AUD-01).
	DiagEKMLabel = "EXPORTER-aether-diag-v71"

	// HelixEKMLabel is the RFC 5705 TLS exporter label binding outer Reality TLS 1.3
	// to the inner HLX8 handshake transcript & key schedule (Stage 2).
	HelixEKMLabel = "EXPORTER-aether-helix-v72-ekm"
)

// ErrEKMUnavailable is returned when a connection cannot export RFC 5705 TLS keying material.
var ErrEKMUnavailable = errors.New("ekm: tls connection state unavailable")

// ComputeDiagEKMHMAC computes the channel-bound + nonce-bound HMAC for /api/v1/diag.
func ComputeDiagEKMHMAC(psk string, ekm []byte, nonceHex, method, path string) string {
	key := sha256.Sum256([]byte("aether-diag-ekm-v71:" + psk))
	mac := hmac.New(sha256.New, key[:])
	mac.Write(ekm)
	mac.Write([]byte("|"))
	mac.Write([]byte(nonceHex))
	mac.Write([]byte("|"))
	mac.Write([]byte(method))
	mac.Write([]byte("|"))
	mac.Write([]byte(path))
	return hex.EncodeToString(mac.Sum(nil))
}

// GenerateDiagNonce generates a fresh 128-bit hex nonce for a single diag request.
func GenerateDiagNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func httpRequestScopeKey(r *http.Request) string {
	if r == nil {
		return "diag"
	}
	if v, ok := r.Context().Value(httpConnUserKey{}).(httpConnUserVal); ok && v.userID != ([8]byte{}) {
		return "user:" + hex.EncodeToString(v.userID[:])
	}
	if ra := strings.TrimSpace(r.RemoteAddr); ra != "" {
		if host, _, err := net.SplitHostPort(ra); err == nil && host != "" {
			return "ip:" + host
		}
		return "ip:" + ra
	}
	return "diag"
}

// VerifyDiagEKMRequest verifies an EKM+nonce-bound /api/v1/diag request strictly in constant time
// and records the nonce in rc ONLY after HMAC verification succeeds (AUD-01, AUD-04, AUD-20, CR-08).
func VerifyDiagEKMRequest(r *http.Request, psk string, rc *fep.ReplayCache) bool {
	if r == nil || r.TLS == nil || strings.TrimSpace(psk) == "" {
		return false
	}
	nonceHex := strings.TrimSpace(r.Header.Get("X-Aether-Diag-Nonce"))
	gotMAC := strings.TrimSpace(r.Header.Get("X-Aether-Diag-HMAC"))
	if len(nonceHex) != 32 || len(gotMAC) != 64 {
		return false
	}
	nonceBytes, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonceBytes) != 16 {
		return false
	}
	ekm, err := r.TLS.ExportKeyingMaterial(DiagEKMLabel, nil, 32)
	if err != nil || len(ekm) != 32 {
		return false
	}
	wantMAC := ComputeDiagEKMHMAC(psk, ekm, nonceHex, r.Method, r.URL.Path)
	if subtle.ConstantTimeCompare([]byte(gotMAC), []byte(wantMAC)) != 1 {
		return false
	}
	if rc != nil {
		var rk [16]byte
		copy(rk[:], nonceBytes)
		if !rc.CheckAndAddScoped(httpRequestScopeKey(r), rk, time.Now().Unix()) {
			return false
		}
	}
	return true
}

// extractConnEKM extracts 32-byte RFC 5705 EKM from a Reality uTLS conn, stdlib *tls.Conn,
// or any wrapper implementing ExportKeyingMaterial / ConnectionState.
func extractConnEKM(conn any, label string, ctx []byte, length int) ([]byte, error) {
	if conn == nil {
		return nil, ErrEKMUnavailable
	}
	if nc, ok := conn.(net.Conn); ok {
		if ekm, err := reality.ExportKeyingMaterial(nc, label, ctx, length); err == nil && len(ekm) == length {
			return ekm, nil
		}
	}
	if ex, ok := conn.(interface {
		ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
	}); ok {
		return ex.ExportKeyingMaterial(label, ctx, length)
	}
	if tc, ok := conn.(*tls.Conn); ok {
		cs := tc.ConnectionState()
		return cs.ExportKeyingMaterial(label, ctx, length)
	}
	if csProv, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		cs := csProv.ConnectionState()
		return cs.ExportKeyingMaterial(label, ctx, length)
	}
	if u, ok := conn.(interface{ NetConn() net.Conn }); ok {
		return extractConnEKM(u.NetConn(), label, ctx, length)
	}
	return nil, ErrEKMUnavailable
}

// ekmBoundStream wraps a physical carrier stream to expose its outer TLS 1.3 RFC 5705 EKM
// and outer PQ key-exchange attestation to helix_crypto via HelixChannelBinding() and HelixOuterPQ().
type ekmBoundStream struct {
	io.ReadWriteCloser
	ekm     []byte
	outerPQ bool
}

func isOuterPQAny(conn any) bool {
	if conn == nil {
		return false
	}
	if p, ok := conn.(interface{ HelixOuterPQ() bool }); ok {
		return p.HelixOuterPQ()
	}
	if nc, ok := conn.(net.Conn); ok {
		return reality.IsOuterPQConn(nc)
	}
	if u, ok := conn.(interface{ NetConn() net.Conn }); ok {
		return reality.IsOuterPQConn(u.NetConn())
	}
	if u, ok := conn.(interface{ Unwrap() io.ReadWriteCloser }); ok {
		return isOuterPQAny(u.Unwrap())
	}
	return false
}

func wrapWithEKM(rwc io.ReadWriteCloser, ekm []byte) io.ReadWriteCloser {
	return wrapWithEKMAndPQ(rwc, ekm, isOuterPQAny(rwc))
}

func wrapWithEKMAndPQ(rwc io.ReadWriteCloser, ekm []byte, outerPQ bool) io.ReadWriteCloser {
	if rwc == nil || len(ekm) == 0 {
		return rwc
	}
	cp := make([]byte, len(ekm))
	copy(cp, ekm)
	return &ekmBoundStream{ReadWriteCloser: rwc, ekm: cp, outerPQ: outerPQ}
}

func (s *ekmBoundStream) HelixChannelBinding() ([]byte, error) {
	if len(s.ekm) == 0 {
		return nil, ErrEKMUnavailable
	}
	out := make([]byte, len(s.ekm))
	copy(out, s.ekm)
	return out, nil
}

// HelixOuterPQ satisfies helix_crypto.OuterPQProvider (M-06 / OC-03), returning true
// STRICTLY when the outer TLS 1.3 connection negotiated CurveID == tls.X25519MLKEM768 (0x11ec).
func (s *ekmBoundStream) HelixOuterPQ() bool {
	if s == nil {
		return false
	}
	if s.outerPQ {
		return true
	}
	return isOuterPQAny(s.ReadWriteCloser)
}

func (s *ekmBoundStream) Unwrap() io.ReadWriteCloser {
	return s.ReadWriteCloser
}

func (s *ekmBoundStream) SetDeadline(t time.Time) error {
	if dl, ok := s.ReadWriteCloser.(interface{ SetDeadline(time.Time) error }); ok {
		return dl.SetDeadline(t)
	}
	return nil
}

func (s *ekmBoundStream) SetReadDeadline(t time.Time) error {
	if dl, ok := s.ReadWriteCloser.(interface{ SetReadDeadline(time.Time) error }); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (s *ekmBoundStream) SetWriteDeadline(t time.Time) error {
	if dl, ok := s.ReadWriteCloser.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return dl.SetWriteDeadline(t)
	}
	return nil
}
