package carrier

import (
	"context"
	"time"
)

// Direction indicates traffic flow direction supported by a carrier leg.
type Direction uint8

const (
	DirectionDuplex       Direction = 0
	DirectionUplinkOnly   Direction = 1
	DirectionDownlinkOnly Direction = 2
)

// Caps describes the physical & anti-abuse envelope of a pluggable transport carrier.
// Core layers use Caps to disable redundant ARQ/RLNC on reliable carriers, cap in-flight
// requests under FaaS quotas, and pace batching below platform anti-abuse thresholds.
type Caps struct {
	Name             string
	MaxFrameBytes    int           // e.g. 6144 (Telemost DC), 1050 (VP8 RTP), 90000 (FaaS POST), 15600 (Direct TCP)
	Reliable         bool          // true -> disable redundant RLNC/ARQ; false -> enable unified GF(2^8) RLNC
	Stateless        bool          // true -> use random-nonce XChaCha20-Poly1305 & Exchange()
	MaxInFlight      int           // e.g. 8 (Yandex Cloud 10-worker quota), 0 = unlimited
	MinBatchInterval time.Duration // e.g. 20ms (FaaS coalescing) or 350ms (WebDAV anti-429)
	MaxBitrateKbps   int           // platform anti-abuse bitrate cap (e.g. 3000 for SFU VP8)
	RotateTTL        time.Duration // planned room/session rotation against Proteus & anti-abuse
	Direction        Direction
}

// FrameCarrier is the minimal message-native contract for duplex whitelist/direct carriers.
type FrameCarrier interface {
	Caps() Caps
	SendFrame(ctx context.Context, frame []byte) error
	RecvFrame(ctx context.Context) ([]byte, error)
	Close() error
}

// ExchangeCarrier is the request/response contract for stateless HTTP carriers
// (OHTTP/FaaS POST, XHTTP packet-up, WebDAV/S3 PUT-GET).
type ExchangeCarrier interface {
	Caps() Caps
	Exchange(ctx context.Context, txBatch []byte) (rxBatch []byte, err error)
	Close() error
}

// IsReliableTransportName returns true when the underlying physical carrier already guarantees
// ordered, loss-free delivery (TCP, TLS, HTTP/2, SCTP DataChannel, WebSocket, Storage).
// Running Cross-Path RLNC on reliable carriers wastes 12.5% bandwidth and CPU without benefit.
func IsReliableTransportName(name string) bool {
	switch name {
	case "direct", "h2connect", "anytls", "huma", "xhttp", "cronet", "censorless", "storage", "imap", "mail", "mail-imap", "sfu-dc", "ztb-direct", "ztb-anytls":
		return true
	default:
		// Also treat suffixed reliable legs (e.g., "anytls-leg2", "direct-2", "ztb-*") as reliable.
		if len(name) >= 4 && name[:4] == "ztb-" {
			return true
		}
		if len(name) >= 6 && (name[:6] == "direct" || name[:6] == "anytls") {
			return true
		}
		if len(name) >= 4 && name[:4] == "huma" {
			return true
		}
		if len(name) >= 9 && name[:9] == "h2connect" {
			return true
		}
		return false
	}
}
