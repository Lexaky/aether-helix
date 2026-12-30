package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Yandex Cloud Functions Zero-Trust CensorLess Stateless HTTP POST Bridge Handler (OHTTP pattern).
// Holds ZERO Helix E2E keys (forwards only opaque HLX9/HLXA/HLXB post-quantum ciphertext).
//
// Security hardening (OP-03):
//   - Fails closed (HTTP 500) when BRIDGE_TOKEN (< 32 chars), UPSTREAM_URL (non-https / invalid /
//     private-IP), or UPSTREAM_CERT_SHA256 (non-empty malformed hex / != 32 bytes) is misconfigured.
//   - Case-insensitive header lookup with constant-time token comparison.
//   - Ignores any client-supplied target-override headers (no arbitrary SSRF).
//   - Disables HTTP redirects and blocks DNS-rebinding to private/loopback/link-local IPs.
//   - Bounds both request base64 decoding and upstream response reads to 4 MiB.

const (
	minBridgeTokenLen   = 32
	maxBodyBytes        = 4 * 1024 * 1024 // 4 MiB cap on decoded request & upstream response
	maxHeaderValueBytes = 256
	upstreamTimeout     = 30 * time.Second
)

// allowLoopbackUpstream is strictly a test hook for httptest.NewTLSServer in handler_test.go.
var allowLoopbackUpstream bool

type ycRequest struct {
	HTTPMethod      string            `json:"httpMethod"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
	RequestContext  struct {
		ConnectionID string `json:"connectionId"`
		EventType    string `json:"eventType"` // CONNECT | MESSAGE | DISCONNECT
	} `json:"requestContext"`
}

type ycResponse struct {
	StatusCode      int               `json:"statusCode"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	IsBase64Encoded bool              `json:"isBase64Encoded,omitempty"`
}

// getHeaderCI performs a case-insensitive lookup over API Gateway header maps.
func getHeaderCI(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func sanitizeHeaderVal(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxHeaderValueBytes {
		return "", false
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", false
	}
	return v, true
}

func isDisallowedIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	if allowLoopback && ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Block IPv4 CGNAT 100.64.0.0/10 and cloud metadata 169.254.0.0/16 explicitly.
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && (v4[1]&0xC0) == 64 {
			return true
		}
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
	}
	return false
}

func validateUpstreamURL(raw string, allowLoopback bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("missing UPSTREAM_URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid UPSTREAM_URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("UPSTREAM_URL must use https scheme")
	}
	if u.User != nil {
		return nil, errors.New("UPSTREAM_URL must not embed credentials")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("UPSTREAM_URL missing host")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "metadata.google.internal" || lowerHost == "metadata" {
		return nil, errors.New("UPSTREAM_URL points to forbidden metadata host")
	}
	if !allowLoopback && (lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost")) {
		return nil, errors.New("UPSTREAM_URL points to forbidden loopback host")
	}
	if ip := net.ParseIP(host); ip != nil && isDisallowedIP(ip, allowLoopback) {
		return nil, errors.New("UPSTREAM_URL points to disallowed IP range")
	}
	return u, nil
}

func parseUpstreamCertPin(raw string) ([]byte, error) {
	pin := strings.TrimSpace(raw)
	if pin == "" {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(pin), "sha256:") {
		pin = pin[len("sha256:"):]
	}
	pin = strings.ReplaceAll(pin, ":", "")
	pinBytes, err := hex.DecodeString(pin)
	if err != nil || len(pinBytes) != 32 {
		return nil, errors.New("UPSTREAM_CERT_SHA256 must be a valid 64-hex-character SHA-256 digest")
	}
	return pinBytes, nil
}

func buildUpstreamTLSConfig(pinRaw string) (*tls.Config, error) {
	pinBytes, err := parseUpstreamCertPin(pinRaw)
	if err != nil {
		return nil, err
	}
	if len(pinBytes) == 0 {
		return &tls.Config{MinVersion: tls.VersionTLS13}, nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Self-signed / Reality origin certs are authenticated strictly via the pinned SHA-256
		// leaf DER or SPKI digest below; fail closed on missing or mismatched certificates.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("upstream presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse upstream certificate: %w", err)
			}
			leafSum := sha256.Sum256(rawCerts[0])
			spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(leafSum[:], pinBytes) != 1 &&
				subtle.ConstantTimeCompare(spkiSum[:], pinBytes) != 1 {
				return errors.New("upstream certificate SHA-256 pin mismatch")
			}
			return nil
		},
	}, nil
}

func safeDialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve upstream %q: %w", host, err)
		}
		var allowed []net.IP
		for _, ipAddr := range ips {
			if !isDisallowedIP(ipAddr.IP, allowLoopback) {
				allowed = append(allowed, ipAddr.IP)
			}
		}
		if len(allowed) == 0 {
			return nil, errors.New("upstream resolved exclusively to disallowed IP addresses")
		}
		var lastErr error
		for _, ip := range allowed {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

type cachedClientState struct {
	mu            sync.Mutex
	pinRaw        string
	allowLoopback bool
	client        *http.Client
}

var upstreamCache cachedClientState

func getUpstreamClient(pinRaw string, allowLoopback bool) (*http.Client, error) {
	upstreamCache.mu.Lock()
	defer upstreamCache.mu.Unlock()
	if upstreamCache.client != nil &&
		upstreamCache.pinRaw == pinRaw &&
		upstreamCache.allowLoopback == allowLoopback {
		return upstreamCache.client, nil
	}
	tlsCfg, err := buildUpstreamTLSConfig(pinRaw)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: upstreamTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:           safeDialContext(allowLoopback),
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       45 * time.Second,
		},
	}
	upstreamCache.pinRaw = pinRaw
	upstreamCache.allowLoopback = allowLoopback
	upstreamCache.client = client
	return client, nil
}

// Handler is the Yandex Cloud Functions entrypoint (`handler.Handler`).
func Handler(ctx context.Context, req ycRequest) (ycResponse, error) {
	expectedToken := strings.TrimSpace(os.Getenv("BRIDGE_TOKEN"))
	if len(expectedToken) < minBridgeTokenLen {
		return ycResponse{StatusCode: 500, Body: "bridge misconfigured"}, nil
	}

	upstreamURL, err := validateUpstreamURL(os.Getenv("UPSTREAM_URL"), allowLoopbackUpstream)
	if err != nil {
		return ycResponse{StatusCode: 500, Body: "bridge misconfigured"}, nil
	}

	client, err := getUpstreamClient(os.Getenv("UPSTREAM_CERT_SHA256"), allowLoopbackUpstream)
	if err != nil {
		return ycResponse{StatusCode: 500, Body: "bridge misconfigured"}, nil
	}

	gotToken := getHeaderCI(req.Headers, "X-Censorless-Token")
	if gotToken == "" || subtle.ConstantTimeCompare([]byte(gotToken), []byte(expectedToken)) != 1 {
		return ycResponse{StatusCode: 404, Body: "not found"}, nil
	}

	// Reject any client-supplied target override attempts rather than silently ignoring SSRF probes.
	if getHeaderCI(req.Headers, "X-Aether-Target") != "" {
		return ycResponse{StatusCode: 400, Body: "target override forbidden"}, nil
	}

	// R2-CO-14: This bridge is strictly a stateless HTTPS POST (/sync) relay because Yandex API Gateway
	// omits HTTP auth headers on WebSocket MESSAGE/DISCONNECT frames; fail closed on WebSocket events.
	if req.RequestContext.EventType != "" {
		return ycResponse{StatusCode: 404, Body: "not found"}, nil
	}

	var payload []byte
	if req.IsBase64Encoded {
		if len(req.Body) > base64.StdEncoding.EncodedLen(maxBodyBytes) {
			return ycResponse{StatusCode: 413, Body: "payload too large"}, nil
		}
		dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(req.Body))
		b, derr := io.ReadAll(io.LimitReader(dec, maxBodyBytes+1))
		if derr != nil {
			return ycResponse{StatusCode: 400, Body: "bad base64"}, nil
		}
		if len(b) > maxBodyBytes {
			return ycResponse{StatusCode: 413, Body: "payload too large"}, nil
		}
		payload = b
	} else {
		if len(req.Body) > maxBodyBytes {
			return ycResponse{StatusCode: 413, Body: "payload too large"}, nil
		}
		payload = []byte(req.Body)
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL.String(), bytes.NewReader(payload))
	if err != nil {
		return ycResponse{StatusCode: 502}, nil
	}
	upReq.Header.Set("Content-Type", "application/octet-stream")
	if sid, ok := sanitizeHeaderVal(getHeaderCI(req.Headers, "X-Censorless-Session")); ok {
		upReq.Header.Set("X-CensorLess-Session", sid)
	}
	if cid, ok := sanitizeHeaderVal(req.RequestContext.ConnectionID); ok {
		upReq.Header.Set("X-YC-Conn-ID", cid)
	}

	resp, err := client.Do(upReq)
	if err != nil {
		return ycResponse{StatusCode: 502}, nil
	}
	defer resp.Body.Close()

	// Never follow redirects or expose redirect locations to callers.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return ycResponse{StatusCode: 502}, nil
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil || len(respBytes) > maxBodyBytes {
		return ycResponse{StatusCode: 502}, nil
	}
	return ycResponse{
		StatusCode:      resp.StatusCode,
		Headers:         map[string]string{"Content-Type": "application/octet-stream"},
		Body:            base64.StdEncoding.EncodeToString(respBytes),
		IsBase64Encoded: true,
	}, nil
}

func main() {
	// Allows local smoke verification (`echo '{}' | go run handler.go`).
	var req ycRequest
	_ = json.NewDecoder(os.Stdin).Decode(&req)
	res, _ := Handler(context.Background(), req)
	_ = json.NewEncoder(os.Stdout).Encode(res)
}
