package conflux

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"proto-lab/pkg/aether/helix_crypto"
	"sync"
	"sync/atomic"
	"time"
)

// Helix-Conflux v7.2 — Credit-Based Flow Control + RTO + PONG Watchdog + StallBreaker (16KB Curtain) +
// Anti-Siberian XMUX Pacing + Ephemeral Maybenot-v2 (2048 4-8-State Machines) + LW-MTS Front-Burst
// Multipath Splitting + BBRv3 Congestion Control + Adaptive Sliding-Window RLNC + Idle Contraction!

const (
	opAttach        byte = 0xA1 // Legacy 33B attach (kept for backward compatibility on server read)
	opAttachOK      byte = 0xA2 // Legacy 17B attach reply
	opAttachV2      byte = 0xA3 // v7.3 43B+pad attach: [1B op][16B sid][8B lastRx][8B rxConsumed][4B stWin][4B sessWin][2B padLen][pad]
	opAttachOKV2    byte = 0xA4 // v7.3 27B+pad reply:  [1B op][8B lastRx][8B rxConsumed][4B stWin][4B sessWin][2B padLen][pad]
	opAttachExpired byte = 0xA5 // v8.1.1: Authenticated server signal that SID was evicted/restarted -> client auto-resets session!

	cmdSYN          byte = 0x01 // payload = optional UTF-8 targetAddr ("host:port")
	cmdDATA         byte = 0x02
	cmdFIN          byte = 0x03
	cmdRST          byte = 0x04
	cmdACK          byte = 0x05
	cmdPING         byte = 0x06 // payload = 8B sender UnixMicro timestamp [+ optional stochastic pad]
	cmdSYNData      byte = 0x07 // payload = [2B targetLen][target][firstData] -> 1-cell SYN+ClientHello!
	cmdPONG         byte = 0x08 // echoes 8B timestamp back on SAME leg [+ optional stochastic pad]
	cmdParity       byte = 0x09 // Cross-Path Systematic GF(2^8) RLNC parity frame sent on alternate leg
	cmdWindowUpdate byte = 0x0A // AUD-05: Credit-based flow control (win==0 acts as Zero-Window Probe!)
	cmdDATAGRAM     byte = 0x0B // v7.5 (M-10): Unreliable session-level UDP datagram [streamID=flowID, seq=0]
	CmdManifest     byte = 0x0E // v8.1 (Swell ePrint 2026/2924): Signed Server Statement (auto-updating pool/SNI manifest)
	CmdUDPMigrate   byte = 0x0F // v8.1 (Stork arXiv:2610.06179): Authenticated direct-UDP migration offer from Exit-VPS

	muxHdrSize                = 1 + 4 + 4 + 8 + 8 + 2 // 27 bytes: cmd(1) + streamID(4) + streamSeq(4) + seq(8) + ack(8) + len(2)
	maxMuxPayload             = 15750                 // 27 + 15750 = 15777 <= 15935B -> fits in 1 exact 16000B Helix-Cell!
	maxUnackedFrames          = 4096                  // 64MB upper in-flight frame cap
	maxLegTxQueue             = 256                   // Bounded per-leg data TX ring queue (also BDP byte-bounded!)
	maxLegCtrlQueue           = 16                    // M-05: Dedicated per-leg priority control lane (never drops behind bulk!)
	maxServerLegs             = 8
	maxStreamReorder          = 2048           // S1 DoS cap: bounds per-stream out-of-order map
	maxSessionRxSeen          = 8192           // S1 DoS cap: bounds session dedup map
	maxConcurrentStreams      = 4096           // S1 DoS cap: bounds concurrent logical streams
	maxClosedStreamTombstones = 8192           // MEM-P0-1: bounded closed-stream tombstone cache preventing zombie resurrection
	closedStreamTTLSec        = 120            // MEM-P0-1: 2-minute TTL for closed-stream tombstones (backed by closedPeerFloor)
	maxAttachPadBytes         = 1200           // DPI-P0-3: upper bound for stochastic opAttach/opAttachOK padding
	attachV2FlagAuth          = uint16(0x8000) // M-19: high bit in opAttachV2 padLen signals [16B attachNonce][32B attachTag]
	attachNonceLen            = 16
	attachTagLen              = 32
	legacyAttachReadTimeout   = 10 * time.Second // M-22: strict read deadline on fallback wire opAttach/opAttachV2
	maxConnectTargetLen            = 512              // CF-09: cap 0-RTT CONNECT target length (consistent with server proxy)
	maxCtrlExtManifestPayload      = 12 * 1024        // CF-08: matches helix_crypto.maxManifestWireBytes
	maxCtrlExtUDPMigratePayload    = 256              // CF-08: bounds CmdUDPMigrate payload size
	defaultPreHandshakeTimeout     = 15 * time.Second // XV-NC-01: pre-handshake deadline for TCP/H2/XHTTP
	defaultPreHandshakeMailTimeout = 30 * time.Second // XV-NC-01: pre-handshake deadline for high-latency mail
	maxPreHandshakeGlobal          = 512              // XV-NC-01: global concurrent pre-handshake cap
	maxPreHandshakePerUser         = 16               // XV-NC-01: per-user concurrent pre-handshake cap
	defaultMaxSessionsPerUser      = 32               // CF-15: default per-user session cap in ServerRegistry
	maxRegistrySessions            = 1024             // S5 DoS cap: bounds server registry session map

	sackMagic     byte = 'K' // M-11: wire-compatible optional SACK payload inside cmdACK
	maxSACKBlocks      = 4

	defaultStreamReceiveWindow       = 4 * 1024 * 1024  // 4 MiB initial per desktop/server stream (auto-tunes up to 16 MiB!)
	defaultStreamReceiveWindowLowMem = 2 * 1024 * 1024  // 2 MiB initial per LowMemoryMode stream (Android RSS neutral; auto-tunes up to 8 MiB!)
	defaultSessionReceiveWindow      = 16 * 1024 * 1024 // 16 MiB initial desktop session (8 MiB initial low-mem)
	defaultMaxSessionRxDesktop  = 32 * 1024 * 1024 // M-07: hard 32 MiB RX backing-slab cap on desktop/server
	defaultMaxSessionRxLowMem   = 16 * 1024 * 1024 // M-07: hard 16 MiB RX backing-slab cap in LowMemoryMode
	maxAutoTuneStreamDesktop    = 16 * 1024 * 1024 // M-04: desktop/server max auto-tuned stream window
	maxAutoTuneSessionDesktop   = 32 * 1024 * 1024 // M-04: desktop/server max auto-tuned session window
	maxAutoTuneStreamLowMem     = 8 * 1024 * 1024  // M-04: LowMemoryMode max auto-tuned stream window
	maxAutoTuneSessionLowMem    = 16 * 1024 * 1024 // M-04: LowMemoryMode max auto-tuned session window
	minReceiveWindow            = 64 * 1024        // 64 KiB floor
	defaultRTOMin               = 300 * time.Millisecond
	defaultPongTimeout          = 8 * time.Second
	defaultStallTimeout         = 2 * time.Second
	defaultStallMinBytes        = 8 * 1024
	defaultStallMaxBytes        = 32 * 1024
	defaultFrontSplitFrames     = 30
	defaultIdleContractAfter    = 90 * time.Second
	defaultServerIdleTimeout    = 1800 * time.Second
	defaultServerZeroLegTimeout = 180 * time.Second
	idleKeepaliveMinDelay       = 45 * time.Second // DPI-P0-1: strictly silent during 30s idle (matches real HTTPS/H2!)
	idleKeepaliveMaxDelay       = 75 * time.Second
)

// ErrSessionExpired is returned when the server confirms (inside an authenticated HLX9 handshake)
// that a returning client's SessionID was evicted or lost across a restart, prompting instant auto-reset.
var ErrSessionExpired = errors.New("conflux: session expired on server")

// isInnerTLSHandshakeRecord detects an embedded TLS Handshake record (0x16 0x03 0x00..0x04)
// so Conflux can smooth/fragment inner TLS ClientHello & ServerHello+Cert flights (USENIX'24 DPI-P0-7).
func isInnerTLSHandshakeRecord(p []byte) bool {
	return len(p) >= 5 && p[0] == 0x16 && p[1] == 0x03 && p[2] <= 0x04
}

func randIntRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return lo + int(binary.BigEndian.Uint64(b[:])%uint64(hi-lo+1))
}

func atomicMaxUint64(dst *atomic.Uint64, val uint64) {
	for {
		old := dst.Load()
		if val <= old || dst.CompareAndSwap(old, val) {
			return
		}
	}
}

// sampleAttachPadLen returns a stochastic HTTP/2-like padding length for fallback wire opAttachV2/opAttachOKV2
// so attach control messages never collapse into constant 87B/103B/343B/359B DPI spikes (DPI-P0-3).
func sampleAttachPadLen(isClient bool, disableQuantize bool) int {
	if disableQuantize {
		return 0
	}
	// Mix small HTTP/2 control/request sizes and medium response/header sizes across Palette-like bands.
	bucket := randIntRange(0, 99)
	if isClient {
		switch {
		case bucket < 35:
			return randIntRange(0, 64)
		case bucket < 75:
			return randIntRange(65, 290)
		default:
			return randIntRange(291, 680)
		}
	}
	switch {
	case bucket < 30:
		return randIntRange(0, 96)
	case bucket < 70:
		return randIntRange(97, 460)
	default:
		return randIntRange(461, 1080)
	}
}

// chooseStartupTLSChunkCap detects inner TLS-in-TLS ClientHello (~480..2600B) and ServerHello+Cert
// (~1400..12000B) bursts during the first few frames of a new stream and returns a randomized
// fragment cap to disrupt 1:1 outer TLS record sizing (DPI-P0-7 / USENIX'24).
func chooseStartupTLSChunkCap(isServer bool, seqHint uint32, p []byte, enableMaybenot bool) (capN int, smoothed bool) {
	isTLS := isInnerTLSHandshakeRecord(p)
	if !isServer {
		// Client startup: ClientHello (~517B classical or ~1759B Chrome PQ)
		if seqHint <= 3 && ((isTLS && len(p) >= 260) || (enableMaybenot && seqHint <= 2 && len(p) >= 420 && len(p) <= 2800)) {
			if len(p) > 360 {
				lo, hi := 220, 560
				if len(p) > 1200 {
					lo, hi = 280, 740
				}
				c := randIntRange(lo, hi)
				if c < len(p) {
					return c, true
				}
			}
			return len(p), isTLS
		}
		return 0, false
	}
	// Server startup: ServerHello + Certificate + CertVerify + Finished (~1.8KB..12KB)
	if seqHint <= 4 && ((isTLS && len(p) >= 900) || (enableMaybenot && seqHint <= 3 && len(p) >= 1500 && len(p) <= 12500)) {
		if len(p) > 850 {
			lo, hi := 680, 2100
			if len(p) > 6000 {
				lo, hi = 900, 2800
			}
			c := randIntRange(lo, hi)
			if c < len(p) {
				return c, true
			}
		}
		return len(p), isTLS
	}
	return 0, false
}

var muxFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, muxHdrSize+maxMuxPayload+64)
		return &b
	},
}

type muxFrame struct {
	cmd          byte
	streamID     uint32
	streamSeq    uint32 // monotonic per-stream starting at 1 -> ZERO Cross-Stream HoL blocking! (or dgram dedup seq for cmdDATAGRAM)
	seq          uint64 // monotonic per-session -> zero-drop multi-leg replay! (0 for unreliable control/cmdDATAGRAM)
	payload      []byte
	pb           *pooledBuf // ref-counted pooled backing buffer (nil for non-pooled small control payloads)
	avoidLegID   uint64     // internal RTO hint: prefer alternate leg != avoidLegID (not serialized on wire)
	earlyFlush   bool       // internal anti-ML hint: flush as distinct outer TLS record (not serialized on wire)
	decoyPadSize uint16     // internal anti-ML hint: emit small <120B encrypted cover cell after frame (not serialized on wire)
	enqueuedAtNs int64      // internal TX AQM timestamp for cmdDATAGRAM >200ms drop (not serialized on wire)
}

func writeMuxFrameTo(w func([]byte) (int, error), f muxFrame, ackSeq uint64) error {
	if len(f.payload) > maxMuxPayload+4096 {
		return fmt.Errorf("conflux tx payload len %d exceeds max %d", len(f.payload), maxMuxPayload+4096)
	}
	need := muxHdrSize + len(f.payload)
	// M-11: Zero-copy fast path using the 27-byte mux-header headroom reserved in pooledBuf!
	// Guarded by pb.hdrBusy CAS so rare concurrent writers (STORM mirror / dupSmall / RTO) are 100% -race safe.
	if f.pb != nil && f.pb.bp != nil && len(f.payload) > 0 {
		backing := *f.pb.bp
		if len(backing) >= need && &f.payload[0] == &backing[muxHdrSize] && f.pb.hdrBusy.CompareAndSwap(false, true) {
			defer f.pb.hdrBusy.Store(false)
			buf := backing[:need]
			buf[0] = f.cmd
			binary.BigEndian.PutUint32(buf[1:5], f.streamID)
			binary.BigEndian.PutUint32(buf[5:9], f.streamSeq)
			binary.BigEndian.PutUint64(buf[9:17], f.seq)
			binary.BigEndian.PutUint64(buf[17:25], ackSeq)
			binary.BigEndian.PutUint16(buf[25:27], uint16(len(f.payload)))
			_, err := w(buf)
			return err
		}
	}

	var buf []byte
	var pooled *[]byte
	if need <= muxHdrSize+maxMuxPayload+64 {
		pooled = muxFrameBufPool.Get().(*[]byte)
		buf = (*pooled)[:need]
		defer muxFrameBufPool.Put(pooled)
	} else {
		buf = make([]byte, need)
	}
	buf[0] = f.cmd
	binary.BigEndian.PutUint32(buf[1:5], f.streamID)
	binary.BigEndian.PutUint32(buf[5:9], f.streamSeq)
	binary.BigEndian.PutUint64(buf[9:17], f.seq)
	binary.BigEndian.PutUint64(buf[17:25], ackSeq)
	binary.BigEndian.PutUint16(buf[25:27], uint16(len(f.payload)))
	copy(buf[muxHdrSize:], f.payload)
	_, err := w(buf)
	return err
}

func writeMuxFrameBufferedEarly(hs *helix_crypto.Stream, f muxFrame, ackSeq uint64, shapeEarly bool) error {
	return writeMuxFrameTo(func(b []byte) (int, error) {
		return hs.WriteBufferedEarly(b, shapeEarly)
	}, f, ackSeq)
}

func writeMuxFrameBuffered(hs *helix_crypto.Stream, f muxFrame, ackSeq uint64) error {
	return writeMuxFrameBufferedEarly(hs, f, ackSeq, false)
}

func readMuxFrame(r io.Reader) (muxFrame, uint64, error) {
	var hdr [muxHdrSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return muxFrame{}, 0, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	sseq := binary.BigEndian.Uint32(hdr[5:9])
	seq := binary.BigEndian.Uint64(hdr[9:17])
	ackSeq := binary.BigEndian.Uint64(hdr[17:25])
	plen := int(binary.BigEndian.Uint16(hdr[25:27]))
	if plen > maxMuxPayload+4096 {
		return muxFrame{}, 0, fmt.Errorf("conflux bad payload len %d", plen)
	}
	var pay []byte
	var pb *pooledBuf
	if plen > 0 {
		pay, pb = allocPooledPayload(plen)
		if _, err := io.ReadFull(r, pay); err != nil {
			pb.release()
			return muxFrame{}, 0, err
		}
	}
	return muxFrame{cmd: cmd, streamID: sid, streamSeq: sseq, seq: seq, payload: pay, pb: pb}, ackSeq, nil
}
