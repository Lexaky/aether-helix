package xhttp_carrier

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// =============================================================================
// Helix v8.1 P1.4b: HTTP/2 Native Website-Fingerprinting Defense
//   (Cebere, Kumar, Chatel, Lueks, Rossow — arXiv:2609.05119 / ACM CCS 2026)
//
// Adapts FRONT/Tamaraw-style WF countermeasures strictly onto standard HTTP/2
// primitives so Cloudflare / Nginx / Fastly CDNs see 100% compliant browser H2:
//   1. Non-uniform early-burst `packet-up` POST chunking ([4 KiB .. 48 KiB])
//      breaking uniform-chunk fingerprint spikes during initial page fetches.
//   2. Stream-down sub-chunk framing & controlled Flush pacing ([1.2..14 KiB])
//      emulating natural HTTP/2 multiplexed resource interleaving & WINDOW_UPDATE
//      cadence without non-standard extensions.
//   3. Variable-length benign HTTP/2 response/request headers (`X-Edge-Pad`,
//      `X-Trace-Pad`) within strict BWO cap to equalize early header/DATA lengths.
// =============================================================================

// H2WFConfig configures HTTP/2 native WF-shaping on Helix-XHTTP streams.
type H2WFConfig struct {
	Enabled         bool // Enable HTTP/2 native WF-shaping (default true in v8.1)
	EarlyBursts     int  // Number of initial uploads/downloads with FRONT-like jittered chunking (default 10)
	MinDownChunk    int  // Min stream-down sub-chunk size during early window (default 1400B)
	MaxDownChunk    int  // Max stream-down sub-chunk size during early window (default 12288B)
	MaxEarlyDelayMs int  // Bounded micro-pacing delay during early window (0 in balanced, <=6ms in adaptive/daita)
}

// DefaultH2WFConfig returns a high-throughput low-overhead HTTP/2 WF-shaping profile.
func DefaultH2WFConfig() H2WFConfig {
	return H2WFConfig{
		Enabled:         true,
		EarlyBursts:     10,
		MinDownChunk:    1400,
		MaxDownChunk:    12288,
		MaxEarlyDelayMs: 0, // Zero added latency by default; set 4..6ms for adaptive/daita-max!
	}
}

// H2WFShaper tracks per-session HTTP/2 native WF-shaping state.
type H2WFShaper struct {
	mu          sync.Mutex
	cfg         H2WFConfig
	upCount     int
	downCount   int
	padBytesOut int64
}

// NewH2WFShaper constructs an HTTP/2 native WF-shaper.
func NewH2WFShaper(cfg H2WFConfig) *H2WFShaper {
	if cfg.EarlyBursts <= 0 {
		cfg.EarlyBursts = 10
	}
	if cfg.MinDownChunk <= 0 {
		cfg.MinDownChunk = 1400
	}
	if cfg.MaxDownChunk < cfg.MinDownChunk {
		cfg.MaxDownChunk = cfg.MinDownChunk * 4
	}
	return &H2WFShaper{cfg: cfg}
}

func wfRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

// NextUploadChunkSize chooses a non-uniform HTTP/2 packet-up POST chunk boundary
// during the early FRONT window (preventing constant 48 KiB POST fingerprints),
// then returns full maxChunk (48 KiB) for bulk throughput!
func (w *H2WFShaper) NextUploadChunkSize(avail int, maxChunk int) int {
	if w == nil || !w.cfg.Enabled || avail <= 0 {
		if avail > maxChunk {
			return maxChunk
		}
		return avail
	}
	w.mu.Lock()
	idx := w.upCount
	w.upCount++
	w.mu.Unlock()

	if idx >= w.cfg.EarlyBursts {
		if avail > maxChunk {
			return maxChunk
		}
		return avail
	}
	// Early FRONT-like HTTP/2 POST sizing: draw randomly across [4 KiB .. min(28 KiB, maxChunk)]
	lo := 4096
	hi := 28672
	if hi > maxChunk {
		hi = maxChunk
	}
	if lo > hi {
		lo = hi
	}
	capSz := lo + wfRandIntn(hi-lo+1)
	if avail < capSz {
		return avail
	}
	return capSz
}

// PlanDownlinkChunks splits a server stream-down write into HTTP/2-native interleaved
// DATA sub-chunks during the early classification window (arXiv:2609.05119), returning
// slice chunk lengths and optional micro-pacing delay per chunk.
func (w *H2WFShaper) PlanDownlinkChunks(totalLen int) (chunks []int, perChunkDelay time.Duration) {
	if totalLen <= 0 {
		return nil, 0
	}
	if w == nil || !w.cfg.Enabled {
		return []int{totalLen}, 0
	}
	w.mu.Lock()
	idx := w.downCount
	w.downCount++
	cfg := w.cfg
	w.mu.Unlock()

	if idx >= cfg.EarlyBursts || totalLen <= cfg.MinDownChunk {
		return []int{totalLen}, 0
	}
	rem := totalLen
	for rem > 0 {
		if rem <= cfg.MinDownChunk {
			chunks = append(chunks, rem)
			break
		}
		span := cfg.MaxDownChunk - cfg.MinDownChunk + 1
		sz := cfg.MinDownChunk + wfRandIntn(span)
		if sz > rem {
			sz = rem
		}
		// Avoid leaving tiny trailing crumbs < 256B
		if rem-sz > 0 && rem-sz < 256 {
			sz = rem
		}
		chunks = append(chunks, sz)
		rem -= sz
	}
	if cfg.MaxEarlyDelayMs > 0 && len(chunks) > 1 {
		perChunkDelay = time.Duration(1+wfRandIntn(cfg.MaxEarlyDelayMs)) * time.Millisecond
	}
	return chunks, perChunkDelay
}

// ApplyResponsePaddingHeader attaches a compliant variable-length CDN-style HTTP/2 header
// (`X-Edge-Pad`) on 200 OK responses to obscure exact header frame sizes (arXiv:2609.05119).
func ApplyResponsePaddingHeader(hdr http.Header) int {
	if hdr == nil {
		return 0
	}
	nBytes := 16 + wfRandIntn(96) // 32..224 hex chars (realistic edge trace/cache header length)
	raw := make([]byte, nBytes)
	_, _ = rand.Read(raw)
	val := hex.EncodeToString(raw)
	hdr.Set("X-Edge-Pad", val)
	return len(val)
}
