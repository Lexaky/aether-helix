package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/h2connect"
)

// cronetBridge dials live HTTP/2 BidirectionalStream legs through Android 14+ CronetCarrier
// hosted inside the :vpn AetherVpnService process over a private Unix Domain Socket
// (chmod 0600, SO_PEERCRED same-UID verified + AETHER_API_TOKEN authenticated).
type cronetBridge struct {
	sockPath    string
	apiToken    string
	expectedUID uint32
}

type cronetOpenReq struct {
	Token    string `json:"token"`
	URL      string `json:"url"`
	Protocol string `json:"protocol"`
	TS       int64  `json:"ts"`
	Nonce    string `json:"nonce"`
	Auth     string `json:"auth"`
	Host     string `json:"host"`
	SNI      string `json:"sni"`
	Port     int    `json:"port"`
	CertPin  string `json:"cert_pin,omitempty"`
}

func newCronetBridge(sockPath, apiToken string) *cronetBridge {
	return &cronetBridge{
		sockPath:    strings.TrimSpace(sockPath),
		apiToken:    apiToken,
		expectedUID: uint32(os.Getuid()),
	}
}

func (b *cronetBridge) Available() bool {
	if b == nil || b.sockPath == "" {
		return false
	}
	fi, err := os.Stat(b.sockPath)
	return err == nil && (fi.Mode()&os.ModeSocket != 0)
}

func (b *cronetBridge) AttachToEngine(engine *core.ClientEngine) bool {
	if b == nil || b.sockPath == "" || engine == nil {
		return false
	}
	engine.SetExternalLegDialer("cronet", b.DialLeg)
	return true
}

// DialLeg asks the :vpn process CronetCarrier to open an authenticated Chromium HttpEngine
// BidirectionalStream to `/wt/v6` with X-Aether-Protocol + X-Aether-WT-Nonce and HTTP 200 verification.
func (b *cronetBridge) DialLeg(ctx context.Context, cfg core.Config) (io.ReadWriteCloser, error) {
	if b == nil || b.sockPath == "" {
		return nil, errors.New("cronet bridge socket not configured")
	}
	if cfg.ServerHost == "" || cfg.PSK == "" {
		return nil, errors.New("cronet bridge missing server host or psk")
	}
	// CODE-P0-06: Strictly gate Cronet to eligible WebPKI domain/CDN endpoints.
	// Never fire Android HttpEngine against raw-IP Reality self-signed servers (which always fail
	// Android CA verification, leak raw-IP SNI, cause HLX8 EKM mismatch, and waste Happy Eyeballs slots).
	if !core.IsCronetEligible(cfg) {
		return nil, fmt.Errorf("cronet bridge disabled for non-WebPKI endpoint %q (raw IP or self-signed Reality cert_pin)", cfg.ServerHost)
	}

	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "unix", b.sockPath)
	if err != nil {
		return nil, fmt.Errorf("cronet unix dial: %w", err)
	}
	uc, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("cronet bridge expected unix conn")
	}
	if err := verifyUnixPeerUID(uc, b.expectedUID); err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("cronet bridge peer cred: %w", err)
	}

	var nonceRaw [16]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("cronet nonce: %w", err)
	}
	nonceHex := hex.EncodeToString(nonceRaw[:])
	ts := time.Now().Unix()
	authTok := h2connect.ComputeAuthTokenWithNonce(cfg.PSK, ts, nonceHex)

	port := cfg.TCPPort
	if port <= 0 {
		port = core.DefaultTCPPort
	}
	targetHost := strings.TrimSpace(cfg.ServerHost)
	// Always use the validated WebPKI domain hostname in both URL authority and SNI (never a raw IP).
	authority := targetHost
	if port != 443 {
		authority = net.JoinHostPort(targetHost, fmt.Sprintf("%d", port))
	}
	endpointURL := fmt.Sprintf("https://%s%s", authority, h2connect.EndpointPath)

	req := cronetOpenReq{
		Token:    b.apiToken,
		URL:      endpointURL,
		Protocol: h2connect.ProtocolWebTrans,
		TS:       ts,
		Nonce:    nonceHex,
		Auth:     authTok,
		Host:     targetHost,
		SNI:      targetHost,
		Port:     port,
		CertPin:  strings.TrimSpace(cfg.ServerCertPin),
	}
	payload, err := json.Marshal(req)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	payload = append(payload, '\n')

	dl := time.Now().Add(8 * time.Second)
	if ctxDL, hasDL := ctx.Deadline(); hasDL && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = uc.SetDeadline(dl)

	// Unblock handshake I/O promptly if ctx is canceled by Happy Eyeballs.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = uc.SetDeadline(time.Unix(1, 0))
	})

	if _, err := uc.Write(payload); err != nil {
		stopWatch()
		_ = uc.Close()
		return nil, fmt.Errorf("cronet bridge write req: %w", err)
	}

	br := bufio.NewReaderSize(uc, 256)
	statusByte, err := br.ReadByte()
	if err != nil {
		stopWatch()
		_ = uc.Close()
		return nil, fmt.Errorf("cronet bridge handshake ack: %w", err)
	}
	if statusByte != 1 {
		errLine, _ := br.ReadString('\n')
		stopWatch()
		_ = uc.Close()
		errLine = strings.TrimSpace(errLine)
		if errLine == "" {
			errLine = "rejected (non-200 or handshake failure)"
		}
		return nil, fmt.Errorf("cronet bridge failed: %s", errLine)
	}
	stopWatch()
	if ctx.Err() != nil {
		_ = uc.Close()
		return nil, ctx.Err()
	}
	_ = uc.SetDeadline(time.Time{})

	// Preserve any buffered bytes already read into br alongside the raw UnixConn.
	if br.Buffered() > 0 {
		return &bufferedUnixConn{UnixConn: uc, r: br}, nil
	}
	return uc, nil
}

type bufferedUnixConn struct {
	*net.UnixConn
	r io.Reader
}

func (c *bufferedUnixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
