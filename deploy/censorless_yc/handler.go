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
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Yandex Cloud Functions Zero-Trust CensorLess Stateless HTTP POST Bridge Handler (OHTTP pattern).
// Holds ZERO Helix E2E keys (forwards only opaque HLX7/HLX8 post-quantum ciphertext).
// Wave C Fix: Pure stateless HTTP POST request/response (compatible with Yandex Cloud Functions
// without async API GW WebSocket push; pair with client MaxInFlight <= 8 under 10-worker quota!).
// S2 Audit Fix: Enforces optional SHA-256 leaf certificate pinning via UPSTREAM_CERT_SHA256!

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

func buildUpstreamTLSConfig() *tls.Config {
	pinHex := strings.TrimSpace(os.Getenv("UPSTREAM_CERT_SHA256"))
	if pinHex == "" {
		return &tls.Config{MinVersion: tls.VersionTLS13}
	}
	pinBytes, err := hex.DecodeString(pinHex)
	if err != nil || len(pinBytes) != 32 {
		return &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Verified strictly by SHA-256 leaf cert pin below!
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("upstream presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], pinBytes) != 1 {
				return errors.New("upstream certificate SHA-256 pin mismatch")
			}
			return nil
		},
	}
}

var upstreamClient = &http.Client{
	Timeout: 12 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     buildUpstreamTLSConfig(),
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     45 * time.Second,
	},
}

// Handler is the Yandex Cloud Functions entrypoint (`handler.Handler`).
func Handler(ctx context.Context, req ycRequest) (ycResponse, error) {
	expectedToken := os.Getenv("BRIDGE_TOKEN")
	upstreamURL := os.Getenv("UPSTREAM_URL")
	if upstreamURL == "" {
		return ycResponse{StatusCode: 500, Body: "missing UPSTREAM_URL"}, nil
	}
	if expectedToken != "" {
		got := req.Headers["X-Censorless-Token"]
		if got == "" {
			got = req.Headers["X-CensorLess-Token"]
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) != 1 {
			return ycResponse{StatusCode: 404, Body: "not found"}, nil
		}
	}

	if req.RequestContext.EventType == "CONNECT" || req.RequestContext.EventType == "DISCONNECT" {
		return ycResponse{StatusCode: 200}, nil
	}

	var payload []byte
	if req.IsBase64Encoded {
		b, err := base64.StdEncoding.DecodeString(req.Body)
		if err != nil {
			return ycResponse{StatusCode: 400, Body: "bad base64"}, nil
		}
		payload = b
	} else {
		payload = []byte(req.Body)
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(payload))
	if err != nil {
		return ycResponse{StatusCode: 502}, nil
	}
	upReq.Header.Set("Content-Type", "application/octet-stream")
	if sid := req.Headers["X-Censorless-Session"]; sid != "" {
		upReq.Header.Set("X-CensorLess-Session", sid)
	}
	if req.RequestContext.ConnectionID != "" {
		upReq.Header.Set("X-YC-Conn-ID", req.RequestContext.ConnectionID)
	}

	resp, err := upstreamClient.Do(upReq)
	if err != nil {
		return ycResponse{StatusCode: 502}, nil
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 120*1024))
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
