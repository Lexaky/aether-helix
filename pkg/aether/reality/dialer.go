package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	utls "github.com/refraction-networking/utls"
	"net"
	"proto-lab/pkg/aether/netutil"
	"sync/atomic"
	"time"
)

// DialPhase identifies which stage of a Reality TLS dial failed (v8.2.8, IMPROVEMENT_PLAN §2.2)
// so callers never blame SNI/desync/OuterPQ when raw TCP connect itself timed out before ClientHello.
type DialPhase string

const (
	DialPhaseTCPConnect          DialPhase = "tcp_connect"
	DialPhaseClientHelloSent     DialPhase = "client_hello_sent"
	DialPhaseServerHelloReceived DialPhase = "server_hello_received"
)

// DialPhaseError wraps a Reality dial error with the exact handshake phase reached.
type DialPhaseError struct {
	Phase DialPhase
	Err   error
}

func (e *DialPhaseError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *DialPhaseError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ErrorDialPhase extracts the DialPhase attached to err, if any.
func ErrorDialPhase(err error) (DialPhase, bool) {
	var pe *DialPhaseError
	if errors.As(err, &pe) && pe != nil && pe.Phase != "" {
		return pe.Phase, true
	}
	return "", false
}

type dialPhaseConn struct {
	net.Conn
	wroteCH atomic.Bool
	readSH  atomic.Bool
}

func (c *dialPhaseConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.wroteCH.Store(true)
	}
	return n, err
}

func (c *dialPhaseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.wroteCH.Load() {
		c.readSH.Store(true)
	}
	return n, err
}

func (c *dialPhaseConn) Unwrap() net.Conn { return c.Conn }

// =============================================================================
// CLIENT DIALERS (Zero Blind InsecureSkipVerify, Chrome 133, No Windows JA4T Distortion)
// =============================================================================

// DialRealityUTLS connects using OS-matched Chrome 133 uTLS (ALPS 17613) with HTTP/2 Reality
// SessionID auth and strict cryptographic peer certificate verification (AUD-01).
func DialRealityUTLS(ctx context.Context, addr, sni, psk string) (net.Conn, error) {
	return DialRealityWithOptions(ctx, addr, sni, psk, false, DialOptions{})
}

// DialRealityDirectUTLS connects using OS-matched Chrome 133 uTLS (ALPS 17613) with Helix-Direct
// raw TLS 1.3 auth and strict cryptographic peer certificate verification (AUD-01).
func DialRealityDirectUTLS(ctx context.Context, addr, sni, psk string) (net.Conn, error) {
	return DialRealityWithOptions(ctx, addr, sni, psk, true, DialOptions{})
}

// DialRealityWithOptions connects to a Reality listener with configurable cert pinning,
// ServerStaticPub X25519 verification, OS profile selection, and userspace no-root desync.
func DialRealityWithOptions(ctx context.Context, addr, sni, psk string, direct bool, opts DialOptions) (net.Conn, error) {
	spec, _, err := ChooseClientHelloSpecForMode(opts.OSProfile, opts.DisableOuterPQ)
	if err != nil {
		return nil, &DialPhaseError{Phase: DialPhaseTCPConnect, Err: err}
	}
	return dialRealitySpec(ctx, addr, sni, psk, direct, spec, opts)
}

func dialRealityMode(ctx context.Context, addr, sni, psk string, direct bool, helloID utls.ClientHelloID) (net.Conn, error) {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		spec, _, err = ChooseClientHelloSpec(OSProfileAuto)
		if err != nil {
			return nil, err
		}
	}
	return dialRealitySpec(ctx, addr, sni, psk, direct, spec, DialOptions{})
}

func dialRealitySpec(ctx context.Context, addr, sni, psk string, direct bool, spec utls.ClientHelloSpec, opts DialOptions) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	var (
		raw net.Conn
		err error
	)
	if opts.DialContext != nil {
		dialCtx := ctx
		var dialCancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			dialCtx, dialCancel = context.WithTimeout(ctx, hsTimeout)
			defer dialCancel()
		}
		raw, err = opts.DialContext(dialCtx, "tcp", addr)
	} else {
		d := netutil.NewNoMPTCPDialer(hsTimeout)
		raw, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, &DialPhaseError{Phase: DialPhaseTCPConnect, Err: err}
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// AUD-16 / JA4T Fix: NEVER override SetReadBuffer / SetWriteBuffer on Windows or Linux!
		// Overriding SO_RCVBUF/SO_SNDBUF distorts Windows TCP initial window (JA4T) and disables Linux autotuning.
	}

	if opts.WrapWireConn != nil {
		if wrapped := opts.WrapWireConn(raw, WireDialInfo{
			Addr:       addr,
			SNI:        sni,
			Direct:     direct,
			DesyncMode: opts.DesyncMode,
			OuterPQ:    !opts.DisableOuterPQ,
		}); wrapped != nil {
			raw = wrapped
		}
	}

	// Optional userspace no-root desync (strictly for --auto=torst / StallBreaker fallback).
	// Place phaseConn directly around raw (underneath DesyncConn) so even if a peer RSTs mid-way
	// through a multi-fragment ClientHello write, fragment 1 already flips wroteCH=true.
	phaseConn := &dialPhaseConn{Conn: raw}
	wireConn := NewDesyncConn(phaseConn, opts.DesyncMode, opts.DesyncSplitBytes, opts.DesyncSplitDelay)

	var (
		clientRandom [32]byte
		sid          [32]byte
		cliEcdheKey  *ecdh.PrivateKey
		srvStaticPub *ecdh.PublicKey
		ecdhShared   []byte
	)
	defer func() {
		if len(ecdhShared) > 0 {
			clear(ecdhShared)
		}
	}()
	if len(opts.ServerStaticPub) > 0 {
		if len(opts.ServerStaticPub) != 32 {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: invalid ServerStaticPub length %d (want 32)", len(opts.ServerStaticPub))
		}
		pub, err := ecdh.X25519().NewPublicKey(opts.ServerStaticPub)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: invalid ServerStaticPub: %w", err)
		}
		srvStaticPub = pub
	}
	if opts.ServerCertPin != "" {
		if _, err := parsePinList(opts.ServerCertPin); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}

	// AUD-01 + M-01 / M-18: Mandatory cryptographic peer verification!
	// InsecureSkipVerify bypasses WebPKI CA chains (Reality uses ephemeral donor-sized certs),
	// while VerifyPeerCertificate ALWAYS enforces cryptographic peer authentication BEFORE
	// HandshakeContext succeeds — active MITM fails BEFORE any H2/AnyTLS/Helix bytes or headers are sent!
	verifyPeer := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrPeerVerificationFailed
		}
		if opts.ServerCertPin != "" {
			if err := VerifyCertPin(rawCerts[0], opts.ServerCertPin); err != nil {
				return fmt.Errorf("%w: cert pin mismatch", ErrPeerVerificationFailed)
			}
			// If ONLY cert pin was configured (no ServerStaticPub), pin match is cryptographically sufficient.
			if srvStaticPub == nil {
				return nil
			}
		}

		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("%w: invalid peer cert: %v", ErrPeerVerificationFailed, err)
		}
		payload, ok := extractRealityProofPayload(leaf)
		if !ok {
			return fmt.Errorf("%w: missing reality auth proof", ErrPeerVerificationFailed)
		}
		serialBytes := leaf.SerialNumber.Bytes()

		if srvStaticPub != nil {
			if len(ecdhShared) != 32 || len(payload) < 64 {
				return fmt.Errorf("%w: missing X25519 keyshare proof", ErrPeerVerificationFailed)
			}
			wantX := computeCertX25519Proof(ecdhShared, clientRandom[:], sid[:], leaf.RawSubjectPublicKeyInfo, serialBytes)
			if subtle.ConstantTimeCompare(payload[32:64], wantX[:]) != 1 {
				return fmt.Errorf("%w: X25519 server static key proof mismatch", ErrPeerVerificationFailed)
			}
			return nil
		}

		if psk == "" {
			return fmt.Errorf("%w: no PSK, ServerStaticPub, or ServerCertPin configured", ErrPeerVerificationFailed)
		}
		wantPSK := computeCertPSKProof(psk, clientRandom[:], sid[:], leaf.RawSubjectPublicKeyInfo, serialBytes)
		if subtle.ConstantTimeCompare(payload[:32], wantPSK[:]) != 1 {
			return fmt.Errorf("%w: PSK reality proof mismatch", ErrPeerVerificationFailed)
		}
		return nil
	}

	utlsCfg := &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true, // WebPKI CA skipped only; strict VerifyPeerCertificate enforced below!
		VerifyPeerCertificate:       verifyPeer,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true, // H3: eliminates Go 1186*k+17 dynamic record sizing fingerprint!
	}
	uconn := utls.UClient(wireConn, utlsCfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if len(uconn.HandshakeState.Hello.SessionId) != 32 || len(uconn.HandshakeState.Hello.Raw) < 71 {
		uconn.HandshakeState.Hello.SessionId = make([]byte, 32)
		if err := uconn.MarshalClientHello(); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}

	copy(clientRandom[:], uconn.HandshakeState.Hello.Random)
	cliEcdheKey = selectClientX25519Key(uconn)

	// Inject 32-byte stealth Reality auth token into legacy_session_id (100% uniform random to DPI!).
	// M-01 (OC-01/OC-02): When ServerStaticPub is configured, STRICTLY seal ECDH-bound SessionID
	// bound to ECDH(cli_ephemeral_x25519_priv, spub) + ClientHello.Random + ShortID + full ClientHello AAD!
	if srvStaticPub != nil {
		if cliEcdheKey == nil {
			_ = raw.Close()
			return nil, errors.New("reality: missing client X25519 ephemeral key for ECDH-bound SessionID")
		}
		ss, err := cliEcdheKey.ECDH(srvStaticPub)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("reality: X25519 ECDH failed: %w", err)
		}
		ecdhShared = ss
		aad, ok := zeroClientHelloSID(uconn.HandshakeState.Hello.Raw)
		if !ok {
			_ = raw.Close()
			return nil, errors.New("reality: failed to build ClientHello AAD for ECDH-bound SessionID")
		}
		mode := byte(AuthHTTP)
		if direct {
			mode = byte(AuthDirect)
		}
		var sidFlags byte
		if opts.BridgeRelay {
			sidFlags |= FlagBridgeRelay
		}
		if opts.MultiUserAuth && opts.ShortID != ([8]byte{}) {
			sid, err = sealO1UserSessionIDWithFlags(psk, ecdhShared, clientRandom[:], opts.ShortID, mode, sidFlags, aad, time.Now().Unix())
		} else {
			sid, err = sealECDHBoundSessionIDWithFlags(psk, ecdhShared, clientRandom[:], opts.ShortID, mode, sidFlags, aad, time.Now().Unix())
		}
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	} else if direct {
		sid = GenerateDirectSessionID(psk)
	} else {
		sid = GenerateSessionID(psk)
	}
	uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)

	if err := uconn.MarshalClientHello(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// Chrome 133's RenegotiationInfoExtension sets utlsCfg.Renegotiation=RenegotiateOnceAsClient,
	// which blocks RFC 5705 ExportKeyingMaterial in TLS 1.3 (even though TLS 1.3 has no renegotiation).
	// Resetting after MarshalClientHello keeps 0xff01 intact on the wire while enabling EKM!
	utlsCfg.Renegotiation = utls.RenegotiateNever

	hsCtx := ctx
	var hsCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		hsCtx, hsCancel = context.WithTimeout(ctx, hsTimeout)
		defer hsCancel()
	}
	if err := uconn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		phase := DialPhaseTCPConnect
		if phaseConn.readSH.Load() || errors.Is(err, ErrPeerVerificationFailed) {
			phase = DialPhaseServerHelloReceived
		} else if phaseConn.wroteCH.Load() {
			phase = DialPhaseClientHelloSent
		}
		return nil, &DialPhaseError{Phase: phase, Err: err}
	}
	return WrapNoCloseNotify(uconn), nil
}
