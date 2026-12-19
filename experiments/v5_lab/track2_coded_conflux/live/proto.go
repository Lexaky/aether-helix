package live

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Shared protocol structures for v5lab_track2_server_linux and v5lab_track2_client.exe.

const (
	DefaultPSK     = "aether-v5-track2"
	DefaultTCPPort = "18445"
	DefaultUDPPort = "18443"
)

type HelloMsg struct {
	SessionID  uint64
	LegID      uint8
	TotalCells uint32
}

const HelloMsgSize = 4 + 8 + 1 + 4 // "A5T2" + sid(8) + leg(1) + totalCells(4) = 17B

func MarshalHello(h HelloMsg) []byte {
	b := make([]byte, HelloMsgSize)
	copy(b[0:4], "A5T2")
	binary.BigEndian.PutUint64(b[4:12], h.SessionID)
	b[12] = h.LegID
	binary.BigEndian.PutUint32(b[13:17], h.TotalCells)
	return b
}

func UnmarshalHello(b []byte) (HelloMsg, error) {
	if len(b) < HelloMsgSize || string(b[0:4]) != "A5T2" {
		return HelloMsg{}, fmt.Errorf("invalid hello message (len=%d)", len(b))
	}
	return HelloMsg{
		SessionID:  binary.BigEndian.Uint64(b[4:12]),
		LegID:      b[12],
		TotalCells: binary.BigEndian.Uint32(b[13:17]),
	}, nil
}

// ServerSessionSummary is returned by server over TCP at TCPFrameEndTest.
type ServerSessionSummary struct {
	SessionID             uint64  `json:"session_id"`
	CellsExpected         uint32  `json:"cells_expected"`
	CellsDeliveredInOrder uint32  `json:"cells_delivered_inorder"`
	SHA256Hex             string  `json:"sha256_hex"`
	SystematicReceived    int64   `json:"systematic_received"`
	ParityReceived        int64   `json:"parity_received"`
	RLNCInstantRecoveries int64   `json:"rlnc_instant_recoveries"`
	DuplicatesIgnored     int64   `json:"duplicates_ignored"`
	RedundantParity       int64   `json:"redundant_parity"`
	InOrderP50Ms          float64 `json:"inorder_p50_ms"`
	InOrderP95Ms          float64 `json:"inorder_p95_ms"`
	InOrderP99Ms          float64 `json:"inorder_p99_ms"`
	InOrderMeanMs         float64 `json:"inorder_mean_ms"`
	ServerDurationMs      float64 `json:"server_duration_ms"`
	ServerGoodputMbps     float64 `json:"server_goodput_mbps"`
}

// NormalizeListenAddr turns "18445" into ":18445" and preserves ":18445" or "0.0.0.0:18445".
func NormalizeListenAddr(flagVal string) string {
	s := strings.TrimSpace(flagVal)
	if !strings.Contains(s, ":") {
		return ":" + s
	}
	return s
}

// NormalizePort strips a leading colon if present (e.g. ":18445" -> "18445").
func NormalizePort(flagVal string) string {
	return strings.TrimPrefix(strings.TrimSpace(flagVal), ":")
}
