package conflux

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/carrier"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/fep"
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
	maxStreamReorder          = 2048 // S1 DoS cap: bounds per-stream out-of-order map
	maxSessionRxSeen          = 8192 // S1 DoS cap: bounds session dedup map
	maxConcurrentStreams      = 4096 // S1 DoS cap: bounds concurrent logical streams
	maxClosedStreamTombstones = 8192 // MEM-P0-1: bounded closed-stream tombstone cache preventing zombie resurrection
	closedStreamTTLSec        = 120  // MEM-P0-1: 2-minute TTL for closed-stream tombstones (backed by closedPeerFloor)
	maxAttachPadBytes         = 1200 // DPI-P0-3: upper bound for stochastic opAttach/opAttachOK padding
	attachV2FlagAuth          = uint16(0x8000) // M-19: high bit in opAttachV2 padLen signals [16B attachNonce][32B attachTag]
	attachNonceLen            = 16
	attachTagLen              = 32
	legacyAttachReadTimeout   = 10 * time.Second // M-22: strict read deadline on fallback wire opAttach/opAttachV2
	maxRegistrySessions       = 1024             // S5 DoS cap: bounds server registry session map

	sackMagic     byte = 'K' // M-11: wire-compatible optional SACK payload inside cmdACK
	maxSACKBlocks      = 4

	defaultStreamReceiveWindow     = 2 * 1024 * 1024  // 2 MiB initial per stream (auto-tunes up to 16 MiB desktop / 8 MiB low-mem!)
	defaultSessionReceiveWindow    = 16 * 1024 * 1024 // 16 MiB initial desktop session (8 MiB initial low-mem)
	defaultMaxSessionRxDesktop     = 32 * 1024 * 1024 // M-07: hard 32 MiB RX backing-slab cap on desktop/server
	defaultMaxSessionRxLowMem      = 16 * 1024 * 1024 // M-07: hard 16 MiB RX backing-slab cap in LowMemoryMode
	maxAutoTuneStreamDesktop       = 16 * 1024 * 1024 // M-04: desktop/server max auto-tuned stream window
	maxAutoTuneSessionDesktop      = 32 * 1024 * 1024 // M-04: desktop/server max auto-tuned session window
	maxAutoTuneStreamLowMem        = 8 * 1024 * 1024  // M-04: LowMemoryMode max auto-tuned stream window
	maxAutoTuneSessionLowMem       = 16 * 1024 * 1024 // M-04: LowMemoryMode max auto-tuned session window
	minReceiveWindow               = 64 * 1024        // 64 KiB floor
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

// =============================================================================
// PER-STREAM ORDERED LOGICAL STREAM (Flow Control + Real Deadlines + Zero-HoL!)
// =============================================================================

type rxChunk struct {
	data      []byte
	pb        *pooledBuf
	slabBytes int64 // M-07: exact backing slab cap(pb.buf) charged against maxSessionRxBytes
}

type Stream struct {
	sess          *Session
	id            uint32
	ConnectTarget string // Immutable once accepted=true (AUD-14 zero-race guarantee)

	txMu          sync.Mutex
	txNextSeq     uint32 // starts at 1
	txSeqHint     atomic.Uint32
	synPending    bool // true during 3ms coalescing window waiting for first Write(ClientHello)!
	synTarget     string
	synTimer      *time.Timer
	txClosed      bool
	synSessionSeq atomic.Uint64 // M-07 multipath order guard: session seq of cmdSYN/cmdSYNData
	synLegID      atomic.Uint64 // M-07 multipath order guard: leg carrying unacked cmdSYN/cmdSYNData

	// Item 3: Per-stream early-stream adaptive shaping state (first ~4 KiB or 5 data writes,
	// active on both client and server sides; lock-free atomics for -race safety).
	earlyDataWrites atomic.Uint32
	earlyDataBytes  atomic.Uint64
	earlyDecoysSent atomic.Uint32

	// AUD-05 & AUD-07: Per-stream TX flow control credit & real WriteDeadline!
	txWinMu             sync.Mutex
	txWinCond           *sync.Cond
	txSentBytes         uint64
	txPeerMaxOffset     uint64
	txPeerWinSeen       bool
	txWinClosed         bool
	writeDeadline       time.Time
	writeDeadlineNs     atomic.Int64 // Lock-free mirror of writeDeadline.UnixNano() (0 when cleared)
	writeDeadlineTimer  *time.Timer
	writeTimedOut       bool
	writeTimedOutAtomic atomic.Bool
	txClosedAtomic      atomic.Bool
	txWinBlocked        atomic.Int32 // CODE-P0-3: non-zero when writer is blocked waiting for stream credit (drives ZWP)

	// AUD-05 & AUD-07: Bounded RX chunks, credit tracking, auto-tuning & real ReadDeadline!
	rxMu              sync.Mutex
	rxNext            uint32 // next contiguous per-stream seq expected (starts at 1!)
	rxBufMap          map[uint32]muxFrame
	rxChunks          []rxChunk // O2 zero-copy chunk queue
	rxChunkHead       int
	rxChunkOff        int
	rxCond            *sync.Cond
	rxClosed          bool
	rxEOFSeen         bool // true on clean peer cmdFIN
	rxReset           bool // true on cmdRST or abrupt local/Session teardown (MEM-P1-3)
	accepted          bool
	rxWindow          uint32
	rxMaxWindow       uint32 // M-04: dynamic auto-tuning upper bound (16 MiB desktop / 8 MiB LowMemoryMode)
	rxWinEpochStartNs int64  // M-04: start timestamp of current consumption window epoch
	rxWinEpochBytes   uint64 // M-04: bytes consumed since rxWinEpochStartNs
	rxBufferedBytes   int64
	rxSlabBytes       int64 // M-07: actual backing slab bytes held in rxChunks + rxBufMap
	rxConsumed        uint64
	rxLastAdvertised  uint64
	rxWinDirty        bool  // CODE-P0-3: true when threshold-triggered sendStreamWindowUpdate failed to enqueue
	rxWinSyncRetries  int32 // CODE-P0-3: bounded follow-up re-advertisements after threshold window update
	rxWinNextSyncNs   int64
	readDeadline      time.Time
	readDeadlineTimer *time.Timer
	readTimedOut      bool

	closeOnce sync.Once
}

func newStream(sess *Session, id uint32, target string, fromRemote bool) *Stream {
	initPeerWin := uint64(sess.peerStreamInitWin.Load())
	if initPeerWin < minReceiveWindow {
		initPeerWin = uint64(sess.cfg.StreamReceiveWindow)
	}
	rxWin := uint32(sess.cfg.StreamReceiveWindow)
	maxWin := sess.maxAutoTuneStreamWin
	if maxWin < rxWin {
		maxWin = rxWin
	}
	st := &Stream{
		sess:            sess,
		id:              id,
		ConnectTarget:   target,
		txNextSeq:       1,
		txPeerMaxOffset: initPeerWin,
		rxNext:          1,
		rxBufMap:        make(map[uint32]muxFrame),
		rxChunks:        make([]rxChunk, 0, 16),
		rxWindow:        rxWin,
		rxMaxWindow:     maxWin,
	}
	st.rxCond = sync.NewCond(&st.rxMu)
	st.txWinCond = sync.NewCond(&st.txWinMu)
	return st
}

// ZeroRTTTarget exposes the embedded 0-RTT CONNECT destination on server-accepted streams.
func (st *Stream) ZeroRTTTarget() string { return st.ConnectTarget }

// RxBufferedBytes returns the exact payload bytes currently buffered in this stream's RX queues.
func (st *Stream) RxBufferedBytes() int64 {
	st.rxMu.Lock()
	n := st.rxBufferedBytes
	st.rxMu.Unlock()
	return n
}

// RxWindow returns the stream's current (auto-tuned) receive window in bytes.
func (st *Stream) RxWindow() uint32 {
	st.rxMu.Lock()
	w := st.rxWindow
	st.rxMu.Unlock()
	return w
}

func frameDataLen(f muxFrame) int64 {
	switch f.cmd {
	case cmdDATA:
		return int64(len(f.payload))
	case cmdSYNData:
		if len(f.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
			if 2+tlen < len(f.payload) {
				return int64(len(f.payload) - 2 - tlen)
			}
		}
	}
	return 0
}

func (st *Stream) rxHardCapBytes() int64 {
	// Safety cap against misbehaving peers that ignore cmdWindowUpdate.
	c := int64(st.rxWindow) + 4*maxMuxPayload
	if c < int64(st.rxWindow)*2 {
		c = int64(st.rxWindow) * 2
	}
	return c
}

func (st *Stream) appendRxFrameLocked(nf muxFrame, alreadyCounted bool) (woke bool, exceededCap bool) {
	switch nf.cmd {
	case cmdSYN:
		nf.release()
		return false, false
	case cmdSYNData:
		dl := frameDataLen(nf)
		slab := frameSlabBytes(nf)
		if slab < dl {
			slab = dl
		}
		if len(nf.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(nf.payload[:2]))
			if 2+tlen < len(nf.payload) && !st.rxClosed {
				data := nf.payload[2+tlen:]
				if !alreadyCounted {
					// M-07: Enforce hard session-level backing slab cap BEFORE admitting into rxChunks!
					if !st.sess.tryReserveRxSlab(slab) {
						nf.release()
						return false, true
					}
					if st.rxBufferedBytes+int64(len(data)) > st.rxHardCapBytes() {
						st.sess.releaseRxSlab(slab)
						nf.release()
						return false, false
					}
					st.rxBufferedBytes += int64(len(data))
					st.rxSlabBytes += slab
					st.sess.rxBufferedBytes.Add(int64(len(data)))
				}
				st.rxChunks = append(st.rxChunks, rxChunk{data: data, pb: nf.pb, slabBytes: slab})
				return true, false
			}
		}
		if alreadyCounted {
			st.rxBufferedBytes -= dl
			if st.rxBufferedBytes < 0 {
				st.rxBufferedBytes = 0
			}
			st.rxSlabBytes -= slab
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			st.sess.rxBufferedBytes.Add(-dl)
			st.sess.releaseRxSlab(slab)
		}
		nf.release()
		return false, false
	case cmdDATA:
		dl := int64(len(nf.payload))
		slab := frameSlabBytes(nf)
		if slab < dl {
			slab = dl
		}
		if !st.rxClosed && dl > 0 {
			if !alreadyCounted {
				// M-07: Enforce hard session-level backing slab cap BEFORE admitting into rxChunks!
				if !st.sess.tryReserveRxSlab(slab) {
					nf.release()
					return false, true
				}
				if st.rxBufferedBytes+dl > st.rxHardCapBytes() {
					st.sess.releaseRxSlab(slab)
					nf.release()
					return false, false
				}
				st.rxBufferedBytes += dl
				st.rxSlabBytes += slab
				st.sess.rxBufferedBytes.Add(dl)
			}
			st.rxChunks = append(st.rxChunks, rxChunk{data: nf.payload, pb: nf.pb, slabBytes: slab})
			return true, false
		}
		if alreadyCounted {
			st.rxBufferedBytes -= dl
			if st.rxBufferedBytes < 0 {
				st.rxBufferedBytes = 0
			}
			st.rxSlabBytes -= slab
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			st.sess.rxBufferedBytes.Add(-dl)
			st.sess.releaseRxSlab(slab)
		}
		nf.release()
		return false, false
	case cmdFIN:
		nf.release()
		st.rxClosed = true
		st.rxEOFSeen = true
		return true, false
	case cmdRST:
		nf.release()
		st.rxClosed = true
		if !st.rxEOFSeen {
			st.rxReset = true
		}
		return true, false
	default:
		nf.release()
		return false, false
	}
}

// deliverOrdered inserts a per-stream frame with a zero-map in-order fast path (99.9% of TCP frames!).
func (st *Stream) deliverOrdered(f muxFrame) {
	st.rxMu.Lock()
	// AUD-13 fix #3: NEVER insert into rxChunks or rxBufMap after Stream.Close()!
	if st.rxClosed {
		dl := frameDataLen(f)
		f.release()
		st.rxMu.Unlock()
		if dl > 0 {
			st.sess.onRxBytesConsumed(dl, false)
		}
		return
	}
	if f.streamSeq == 0 {
		woke, exceeded := st.appendRxFrameLocked(f, false)
		if woke {
			st.rxCond.Broadcast()
		}
		st.rxMu.Unlock()
		if exceeded {
			_ = st.sess.Close()
		}
		return
	}
	if f.streamSeq < st.rxNext {
		f.release()
		st.rxMu.Unlock()
		return
	}
	// Compact chunk queue head lazily if needed
	if st.rxChunkHead > 32 {
		rem := copy(st.rxChunks, st.rxChunks[st.rxChunkHead:])
		clear(st.rxChunks[rem:])
		st.rxChunks = st.rxChunks[:rem]
		st.rxChunkHead = 0
	}
	// O2 Fast Path: exact in-order arrival skips rxBufMap insert/lookup/delete completely!
	if f.streamSeq == st.rxNext {
		st.rxNext++
		woke, exceeded := st.appendRxFrameLocked(f, false)
		if exceeded {
			st.rxMu.Unlock()
			_ = st.sess.Close()
			return
		}
		for len(st.rxBufMap) > 0 {
			nf, ok := st.rxBufMap[st.rxNext]
			if !ok {
				break
			}
			delete(st.rxBufMap, st.rxNext)
			st.rxNext++
			w, _ := st.appendRxFrameLocked(nf, true)
			if w {
				woke = true
			}
		}
		if woke {
			st.rxCond.Broadcast()
		}
		st.rxMu.Unlock()
		return
	}
	// Out-of-order frame -> stash in bounded reorder map (bounded by BOTH maxSessionRxBytes slab cap & rxHardCapBytes!)
	if _, dup := st.rxBufMap[f.streamSeq]; !dup && len(st.rxBufMap) < maxStreamReorder {
		dl := frameDataLen(f)
		slab := frameSlabBytes(f)
		if slab < dl {
			slab = dl
		}
		if !st.sess.tryReserveRxSlab(slab) {
			f.release()
			st.rxMu.Unlock()
			_ = st.sess.Close()
			return
		}
		if st.rxBufferedBytes+dl <= st.rxHardCapBytes() {
			st.rxBufferedBytes += dl
			st.rxSlabBytes += slab
			st.sess.rxBufferedBytes.Add(dl)
			st.rxBufMap[f.streamSeq] = f
		} else {
			st.sess.releaseRxSlab(slab)
			f.release()
		}
	} else {
		f.release()
	}
	st.rxMu.Unlock()
}

func (st *Stream) markRxEOF() {
	st.rxMu.Lock()
	st.rxClosed = true
	st.rxCond.Broadcast()
	st.rxMu.Unlock()
}

func (st *Stream) onPeerWindowUpdate(consumed uint64, win uint32) {
	if win < minReceiveWindow {
		win = minReceiveWindow
	}
	newMax := consumed + uint64(win)
	st.txWinMu.Lock()
	if !st.txPeerWinSeen {
		st.txPeerWinSeen = true
		st.txPeerMaxOffset = newMax
		st.txWinCond.Broadcast()
	} else if newMax > st.txPeerMaxOffset {
		st.txPeerMaxOffset = newMax
		st.txWinCond.Broadcast()
	}
	st.txWinMu.Unlock()
}

func (st *Stream) reserveTxCredit(want int) (int, error) {
	if want <= 0 {
		return 0, nil
	}
	// Step 1: Per-stream flow control credit
	st.txWinMu.Lock()
	for {
		if st.txWinClosed || st.sess.IsClosed() {
			st.txWinMu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if st.writeTimedOut || (!st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline)) {
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
			st.txWinMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if st.txSentBytes < st.txPeerMaxOffset {
			avail := st.txPeerMaxOffset - st.txSentBytes
			grant := uint64(want)
			if grant > avail {
				grant = avail
			}
			st.txSentBytes += grant
			st.txWinMu.Unlock()

			// Step 2: Session-level flow control credit (QUIC MAX_DATA style OOM ceiling!)
			sessGrant, err := st.sess.reserveSessionTxCredit(st, int(grant))
			if err != nil {
				// Return unused stream credit cleanly
				st.txWinMu.Lock()
				st.txSentBytes -= grant
				st.txWinCond.Broadcast()
				st.txWinMu.Unlock()
				return 0, err
			}
			if uint64(sessGrant) < grant {
				st.txWinMu.Lock()
				st.txSentBytes -= (grant - uint64(sessGrant))
				st.txWinMu.Unlock()
			}
			return sessGrant, nil
		}
		st.txWinBlocked.Add(1)
		if st.sess.txAnyStreamBlocked.Add(1) == 1 {
			st.sess.wakeRTOLoop()
		}
		st.txWinCond.Wait()
		st.sess.txAnyStreamBlocked.Add(-1)
		st.txWinBlocked.Add(-1)
	}
}

func (st *Stream) refundTxCredit(n int) {
	if n <= 0 {
		return
	}
	st.txWinMu.Lock()
	if uint64(n) <= st.txSentBytes {
		st.txSentBytes -= uint64(n)
	}
	st.txWinCond.Broadcast()
	st.txWinMu.Unlock()
	st.sess.refundSessionTxCredit(n)
}

func (st *Stream) flushPendingSYN() {
	_ = st.sess.enqueueStreamPendingSYN(st)
}

// sleepDAITAPacing performs a bounded, interruptible inter-fragment pacing wait strictly
// in DAITA-Max profile to break TLS-in-TLS <15ms burst coalescing (strictly 0ms in Balanced!).
func (st *Stream) sleepDAITAPacing(d time.Duration) {
	if d <= 0 || st.sess.cfg.StealthProfile != StealthProfileDAITAMax {
		return
	}
	if st.txClosedAtomic.Load() || st.sess.IsClosed() || st.isWriteDeadlineExpired() {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-st.sess.closed:
	case <-t.C:
	}
}

func (st *Stream) isWriteDeadlineExpired() bool {
	if st.writeTimedOutAtomic.Load() {
		return true
	}
	if dl := st.writeDeadlineNs.Load(); dl > 0 && time.Now().UnixNano() >= dl {
		st.writeTimedOutAtomic.Store(true)
		return true
	}
	return false
}

func (st *Stream) Read(p []byte) (int, error) {
	st.rxMu.Lock()
	for {
		// AUD-07: honor real ReadDeadline immediately!
		if st.readTimedOut || (!st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline)) {
			st.readTimedOut = true
			st.rxMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if st.rxChunkHead < len(st.rxChunks) || st.rxClosed {
			break
		}
		st.rxCond.Wait()
	}
	if st.rxChunkHead >= len(st.rxChunks) && st.rxClosed {
		reset := st.rxReset && !st.rxEOFSeen
		st.rxMu.Unlock()
		if reset {
			return 0, io.ErrClosedPipe
		}
		return 0, io.EOF
	}
	total := 0
	var freedSlab int64
	for total < len(p) && st.rxChunkHead < len(st.rxChunks) {
		ch := &st.rxChunks[st.rxChunkHead]
		n := copy(p[total:], ch.data[st.rxChunkOff:])
		total += n
		st.rxChunkOff += n
		if st.rxChunkOff >= len(ch.data) {
			freedSlab += ch.slabBytes
			st.rxSlabBytes -= ch.slabBytes
			if st.rxSlabBytes < 0 {
				st.rxSlabBytes = 0
			}
			ch.pb.release()
			*ch = rxChunk{}
			st.rxChunkHead++
			st.rxChunkOff = 0
		}
	}
	if st.rxChunkHead >= len(st.rxChunks) {
		if cap(st.rxChunks) > 128 {
			st.rxChunks = make([]rxChunk, 0, 16)
		} else {
			st.rxChunks = st.rxChunks[:0]
		}
		st.rxChunkHead = 0
		st.rxChunkOff = 0
	}
	var sendStreamWin bool
	var advConsumed uint64
	var advWin uint32
	var grownWin uint32
	var nowNs int64
	if total > 0 {
		nowNs = time.Now().UnixNano()
		st.rxBufferedBytes -= int64(total)
		if st.rxBufferedBytes < 0 {
			st.rxBufferedBytes = 0
		}
		st.rxConsumed += uint64(total)

		// M-04 (Perf-F2): QUIC/quic-go dynamic receive-window auto-tuning (2 -> 16 MiB desktop / 8 MiB LowMemoryMode).
		// If half the current window is consumed faster than 2*sRTT (or a quarter faster than sRTT/2 for fast RTT-1 ramp)
		// and session slab usage is healthy (<50% cap), double rxWindow up to rxMaxWindow and immediately advertise via cmdWindowUpdate!
		if st.rxWinEpochStartNs == 0 {
			st.rxWinEpochStartNs = nowNs
		}
		st.rxWinEpochBytes += uint64(total)
		if !st.rxClosed && st.rxWindow < st.rxMaxWindow {
			quarter := uint64(st.rxWindow) / 4
			half := uint64(st.rxWindow) / 2
			if st.rxWinEpochBytes >= quarter {
				elapsedNs := nowNs - st.rxWinEpochStartNs
				rttNs := st.sess.currentSRTTNs()
				fastQuarter := st.rxWinEpochBytes < half && elapsedNs <= rttNs/2
				fullHalf := st.rxWinEpochBytes >= half
				if fastQuarter || fullHalf {
					st.rxWinEpochStartNs = nowNs
					st.rxWinEpochBytes = 0
					if (fastQuarter || elapsedNs <= 2*rttNs) && st.sess.rxSlabBytes.Load() < st.sess.maxSessionRxBytes/2 {
						nextWin := uint64(st.rxWindow) * 2
						if nextWin > uint64(st.rxMaxWindow) {
							nextWin = uint64(st.rxMaxWindow)
						}
						if uint32(nextWin) > st.rxWindow {
							st.rxWindow = uint32(nextWin)
							grownWin = st.rxWindow
							advConsumed = st.rxConsumed
							advWin = st.rxWindow
							sendStreamWin = true
							st.rxWinSyncRetries = 2
							st.rxWinNextSyncNs = nowNs + int64(250*time.Millisecond)
						}
					}
				}
			}
		}

		threshold := uint64(st.rxWindow) / 4
		if threshold < 16384 {
			threshold = 16384
		}
		if threshold > 1024*1024 {
			threshold = 1024 * 1024
		}
		if !st.rxClosed && !sendStreamWin && st.rxConsumed-st.rxLastAdvertised >= threshold {
			advConsumed = st.rxConsumed
			advWin = st.rxWindow
			sendStreamWin = true
			// CODE-P0-3: Arm 2 fast follow-up retries (250ms, 600ms) ONLY when threshold crossed
			// so dropped window updates recover rapidly while tiny idle exchanges emit 0 chatter!
			st.rxWinSyncRetries = 2
			st.rxWinNextSyncNs = nowNs + int64(250*time.Millisecond)
		}
	}
	st.rxMu.Unlock()

	if freedSlab > 0 {
		st.sess.releaseRxSlab(freedSlab)
	}
	if grownWin > 0 {
		st.sess.maybeGrowSessionWindow(grownWin, nowNs)
	}
	if total > 0 {
		st.sess.onRxBytesConsumed(int64(total), true)
		if sendStreamWin {
			st.sess.wakeAckLoop()
			// CODE-P0-3: Advance rxLastAdvertised ONLY when dispatchControlFrame actually succeeds!
			if st.sess.sendStreamWindowUpdate(st.id, advConsumed, advWin) {
				st.rxMu.Lock()
				if advConsumed > st.rxLastAdvertised {
					st.rxLastAdvertised = advConsumed
				}
				st.rxWinDirty = false
				st.rxMu.Unlock()
			} else {
				st.rxMu.Lock()
				st.rxWinDirty = true
				st.rxMu.Unlock()
			}
		}
	}
	return total, nil
}

func (st *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		st.txWinMu.Lock()
		closed := st.txWinClosed || st.sess.IsClosed()
		timedOut := st.writeTimedOut || (!st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline))
		if timedOut {
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
		}
		st.txWinMu.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		if timedOut {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, nil
	}

	total := 0
	// Item 3: Per-stream early-stream adaptive shaping (first ~4096 B or 5 data writes on
	// both client and server sides) breaks 1:1 inner-TLS ClientHello/ServerHello cell sizing,
	// then immediately reverts to full-MTU zero-overhead Balanced framing for bulk transfers.
	earlyShaping := st.sess.earlyShapingEnabled() &&
		st.earlyDataWrites.Load() < earlyStreamMaxWrites &&
		st.earlyDataBytes.Load() < earlyStreamMaxBytes
	isSplitOpeningWrite := earlyShaping && len(p) >= earlyStreamMinSplit
	innerTLSAtStart := isInnerTLSHandshakeRecord(p)
	countedEarlyWrite := false
	chunkIdx := 0

	// Coalesce cmdSYN(target) + first Write(ClientHello) into ONE single cmdSYNData Helix-Cell!
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	synPend := st.synPending
	synTarget := st.synTarget
	st.txMu.Unlock()

	if synPend {
		maxFirst := maxMuxPayload - 2 - len(synTarget)
		if maxFirst < 1 {
			maxFirst = 1
		}
		want := len(p)
		if want > maxFirst {
			want = maxFirst
		}
		isEarlyCell := false
		var decoyPad uint16
		tlsSmoothed := false
		if earlyShaping {
			if cEarly, ok := chooseEarlyStreamChunk(st.sess.isServer, len(p), st.earlyDataBytes.Load(), chunkIdx, maxFirst); ok {
				want = cEarly
				isEarlyCell = true
				tlsSmoothed = innerTLSAtStart || isSplitOpeningWrite
				decoyPad = st.maybeClaimEarlyDecoy(isSplitOpeningWrite, chunkIdx)
			} else {
				earlyShaping = false
			}
		} else if capTLS, sm := chooseStartupTLSChunkCap(st.sess.isServer, 1, p[:want], st.sess.cfg.EnableMaybenot); sm && capTLS > 0 && capTLS < want {
			want = capTLS
			tlsSmoothed = true
		} else if sm {
			tlsSmoothed = true
		}
		grant, err := st.reserveTxCredit(want)
		if err != nil {
			return 0, err
		}

		// CODE-P1-02: Allocate txNextSeq atomically inside enqueueStreamSYNDataOpt AFTER passing
		// capacity & WriteDeadline checks so an expired deadline NEVER leaves a txNextSeq gap!
		sent, usedSYN, err := st.sess.enqueueStreamSYNDataOpt(st, p[:grant], isEarlyCell, decoyPad)
		if err != nil {
			st.refundTxCredit(grant)
			return 0, err
		}
		if usedSYN {
			if sent < grant {
				st.refundTxCredit(grant - sent)
			}
			st.sess.SYNCoalesced.Add(1)
			st.earlyDataBytes.Add(uint64(sent))
			if earlyShaping && !countedEarlyWrite {
				st.earlyDataWrites.Add(1)
				countedEarlyWrite = true
			}
			if innerTLSAtStart && st.sess.cfg.EnableMaybenot && chunkIdx == 0 {
				st.sess.stepMaybenot(MaybenotEventTLSHandshake, sent)
			}
			chunkIdx++
			p = p[sent:]
			total += sent
			if len(p) == 0 {
				return total, nil
			}
			if tlsSmoothed && st.sess.cfg.StealthProfile == StealthProfileDAITAMax {
				st.sleepDAITAPacing(randDurationRange(16*time.Millisecond, 28*time.Millisecond))
			}
		} else {
			// Another goroutine or synTimer already flushed cmdSYN -> refund and fall through to cmdDATA loop
			st.refundTxCredit(grant)
		}
	}

	for len(p) > 0 {
		if st.txClosedAtomic.Load() {
			return total, io.ErrClosedPipe
		}
		want := len(p)
		isEarlyCell := false
		var decoyPad uint16
		tlsSmoothed := false
		if earlyShaping {
			if cEarly, ok := chooseEarlyStreamChunk(st.sess.isServer, len(p), st.earlyDataBytes.Load(), chunkIdx, maxMuxPayload); ok {
				want = cEarly
				isEarlyCell = true
				tlsSmoothed = innerTLSAtStart || isSplitOpeningWrite
				decoyPad = st.maybeClaimEarlyDecoy(isSplitOpeningWrite, chunkIdx)
			} else {
				// Opening ~4 KiB budget exhausted: immediately revert to full-MTU zero-overhead Balanced framing!
				earlyShaping = false
			}
		}
		if !isEarlyCell {
			// Full-MTU Balanced framing (15750 B payload + 27 B muxHdr = 15777 B -> exact 16384 B TLS record
			// with minimal ~3.5% top-up in StreamMorpher, keeping 1 MiB bulk overhead <= 5% and full WAN speed!).
			capN := maxMuxPayload
			if want > capN {
				if want-capN < 4096 {
					want = want / 2
					if want > capN {
						want = capN
					}
				} else {
					want = capN
				}
			}
		}

		// AUD-05 & AUD-07: reserve flow-control credit BEFORE allocating pooled buffer or assigning seq!
		n, err := st.reserveTxCredit(want)
		if err != nil {
			return total, err
		}

		chunk, pb := allocPooledPayload(n)
		copy(chunk, p[:n])

		// CODE-P1-02: Assign st.txNextSeq atomically under s.txMu -> st.txMu ONLY after
		// unacked capacity & WriteDeadline checks succeed (0 permanent txNextSeq gaps!).
		if err := st.sess.enqueueReliableForStreamOpt(st, cmdDATA, chunk, pb, isEarlyCell, decoyPad); err != nil {
			st.refundTxCredit(n)
			return total, err
		}
		st.earlyDataBytes.Add(uint64(n))
		if earlyShaping && !countedEarlyWrite {
			st.earlyDataWrites.Add(1)
			countedEarlyWrite = true
		}
		if innerTLSAtStart && st.sess.cfg.EnableMaybenot && chunkIdx == 0 {
			st.sess.stepMaybenot(MaybenotEventTLSHandshake, n)
		}
		chunkIdx++
		p = p[n:]
		total += n
		if tlsSmoothed && len(p) > 0 && st.sess.cfg.StealthProfile == StealthProfileDAITAMax {
			st.sleepDAITAPacing(randDurationRange(16*time.Millisecond, 28*time.Millisecond))
		}
	}
	return total, nil
}

func (st *Stream) CloseWrite() error {
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		return nil
	}
	needSYN := st.synPending
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	target := st.synTarget
	var synSeq uint32
	if needSYN {
		synSeq = st.txNextSeq
		st.txNextSeq++
	}
	finSeq := st.txNextSeq
	st.txNextSeq++
	st.txClosed = true
	st.txClosedAtomic.Store(true)
	st.txMu.Unlock()

	st.txWinMu.Lock()
	st.txWinClosed = true
	if st.writeDeadlineTimer != nil {
		st.writeDeadlineTimer.Stop()
		st.writeDeadlineTimer = nil
	}
	st.txWinCond.Broadcast()
	st.txWinMu.Unlock()
	st.sess.wakeTxWaiters()

	if needSYN {
		_ = st.sess.enqueueReliable(cmdSYN, st.id, synSeq, []byte(target), nil, nil)
	}
	_ = st.sess.enqueueReliable(cmdFIN, st.id, finSeq, nil, nil, nil)
	return nil
}

// closeLocal releases all local stream resources & pooled buffers without sending cmdFIN on the wire.
// Used by Session.Close() and acceptCh overflow cleanup (AUD-13 fixes #4 and #5!).
func (st *Stream) closeLocal() {
	st.closeOnce.Do(func() {
		st.txMu.Lock()
		st.synPending = false
		if st.synTimer != nil {
			st.synTimer.Stop()
			st.synTimer = nil
		}
		st.txClosed = true
		st.txClosedAtomic.Store(true)
		st.txMu.Unlock()

		st.txWinMu.Lock()
		st.txWinClosed = true
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
			st.writeDeadlineTimer = nil
		}
		st.txWinCond.Broadcast()
		st.txWinMu.Unlock()

		discarded := st.drainRxLocked(true)
		if discarded > 0 {
			st.sess.onRxBytesConsumed(discarded, true)
		}
		st.sess.wakeTxWaiters()
	})
}

func (st *Stream) drainRxLocked(reset bool) int64 {
	st.rxMu.Lock()
	st.rxClosed = true
	if reset && !st.rxEOFSeen {
		st.rxReset = true
	}
	if st.readDeadlineTimer != nil {
		st.readDeadlineTimer.Stop()
		st.readDeadlineTimer = nil
	}
	st.rxWinSyncRetries = 0
	discarded := st.rxBufferedBytes
	st.rxBufferedBytes = 0
	freedSlab := st.rxSlabBytes
	st.rxSlabBytes = 0
	for i := st.rxChunkHead; i < len(st.rxChunks); i++ {
		st.rxChunks[i].pb.release()
		st.rxChunks[i] = rxChunk{}
	}
	st.rxChunks = nil
	st.rxChunkHead = 0
	st.rxChunkOff = 0
	for k, f := range st.rxBufMap {
		f.release()
		delete(st.rxBufMap, k)
	}
	st.rxCond.Broadcast()
	st.rxMu.Unlock()
	if freedSlab > 0 {
		st.sess.releaseRxSlab(freedSlab)
	}
	return discarded
}

func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		_ = st.CloseWrite()
		discarded := st.drainRxLocked(true)
		if discarded > 0 {
			st.sess.onRxBytesConsumed(discarded, true)
		}
		st.sess.removeStream(st.id)
	})
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (st *Stream) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// SetDeadline sets both read and write deadlines on the stream (AUD-07).
func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	_ = st.SetWriteDeadline(t)
	return nil
}

// SetReadDeadline sets a real read deadline that immediately wakes blocked Read calls with os.ErrDeadlineExceeded (AUD-07).
// MEM-P1-4 / CODE-P3-01: Never allocates a timer after Close(); reuses existing *time.Timer via Reset() while open.
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.rxMu.Lock()
	if st.rxClosed {
		if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Stop()
			st.readDeadlineTimer = nil
		}
		st.rxMu.Unlock()
		return nil
	}
	st.readDeadline = t
	st.readTimedOut = false
	if t.IsZero() {
		if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Stop()
		}
	} else {
		d := time.Until(t)
		if d <= 0 {
			if st.readDeadlineTimer != nil {
				st.readDeadlineTimer.Stop()
			}
			st.readTimedOut = true
			st.rxCond.Broadcast()
		} else if st.readDeadlineTimer != nil {
			st.readDeadlineTimer.Reset(d)
		} else {
			st.readDeadlineTimer = time.AfterFunc(d, func() {
				st.rxMu.Lock()
				if !st.rxClosed && !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
					st.readTimedOut = true
					st.rxCond.Broadcast()
				}
				st.rxMu.Unlock()
			})
		}
	}
	st.rxMu.Unlock()
	return nil
}

// SetWriteDeadline sets a real write deadline that immediately wakes blocked Write calls with os.ErrDeadlineExceeded (AUD-07).
// MEM-P1-4 / CODE-P3-01: Never allocates a timer after Close(); reuses existing *time.Timer via Reset() while open.
func (st *Stream) SetWriteDeadline(t time.Time) error {
	wakeNow := false
	st.txWinMu.Lock()
	if st.txWinClosed || st.sess.IsClosed() {
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
			st.writeDeadlineTimer = nil
		}
		st.txWinMu.Unlock()
		return nil
	}
	st.writeDeadline = t
	if t.IsZero() {
		st.writeDeadlineNs.Store(0)
	} else {
		st.writeDeadlineNs.Store(t.UnixNano())
	}
	st.writeTimedOut = false
	st.writeTimedOutAtomic.Store(false)
	if t.IsZero() {
		if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Stop()
		}
	} else {
		d := time.Until(t)
		if d <= 0 {
			if st.writeDeadlineTimer != nil {
				st.writeDeadlineTimer.Stop()
			}
			st.writeTimedOut = true
			st.writeTimedOutAtomic.Store(true)
			st.txWinCond.Broadcast()
			wakeNow = true
		} else if st.writeDeadlineTimer != nil {
			st.writeDeadlineTimer.Reset(d)
		} else {
			st.writeDeadlineTimer = time.AfterFunc(d, func() {
				fired := false
				st.txWinMu.Lock()
				if !st.txWinClosed && !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
					st.writeTimedOut = true
					st.writeTimedOutAtomic.Store(true)
					st.txWinCond.Broadcast()
					fired = true
				}
				st.txWinMu.Unlock()
				if fired {
					st.sess.wakeTxWaiters()
				}
			})
		}
	}
	st.txWinMu.Unlock()
	if wakeNow {
		st.sess.wakeTxWaiters()
	}
	return nil
}

// =============================================================================
// SESSION (Flow Control + RTO + StallBreaker + XMUX + Maybenot-v2 + LW-MTS + BBRv3)
// =============================================================================

type LegDialFunc func() (io.ReadWriteCloser, string, error)

// MultiPathConfig is the exported v7.5 alias for SessionConfig.
type MultiPathConfig = SessionConfig

type SessionConfig struct {
	TargetLegs          int           // Base simultaneous active legs (default 1 under XMUX pacing!)
	MaxLegs             int           // Dynamic burst ceiling under sustained load (default 4)
	RotateInterval      time.Duration // Ephem-Legs max age before make-before-break rotation (XMUX uses 90-240s jitter)
	RotateBytes         int64         // Ephem-Legs max TX bytes per leg before rotation (default 128MB)
	EnableMaybenot      bool          // Ephemeral Maybenot-v2 / DAITA v2 probabilistic 4-8 state machine cover
	EnableSplitPath     bool          // Asymmetric Split-Path for control frames after LW-MTS front burst
	EnableSYNCoalesce   bool          // 3ms SYN+FirstData single-cell coalescing
	EnableCrossPathRLNC bool          // Adaptive Sliding-Window GF(2^8) RLNC parity on lossy legs
	EnableSTORM         bool          // STORM Dual-Plane P0/P1 + N20 First-16KB priority & proactive redundancy
	PQRefreshEvery      int           // Full 1-RTT ObfuKEM every N legs for Post-Compromise Security (default 5)

	// Stage 1 (v7.1) & Stage 2 (v7.2) additions:
	StealthProfile       string           // "balanced" (default, <=15% BWO, 0ms delay) or "daita-max" (~2.0-2.4x BWO)
	FrontSplitFrames     int              // LW-MTS: probabilistically split first K=20..40 frames per stream (default 30; <0 disables)
	StreamReceiveWindow  int              // AUD-05: per-stream credit receive window in bytes (default 2 MiB)
	SessionReceiveWindow int              // AUD-05: per-session aggregate receive window in bytes (default 16 MiB)
	RTOMin               time.Duration    // AUD-05: minimum RTO retransmission timer (default 300ms)
	PongTimeout          time.Duration    // AUD-05: PONG watchdog timeout working even for len(legs)==1 (default 8s)
	StallTimeout         time.Duration    // StallBreaker: silent stall trigger window (default 2s, 1.5-2.5s range)
	StallMinBytes        int64            // StallBreaker: min TX bytes on leg before stall triggers (default 8 KiB)
	StallMaxBytes        int64            // StallBreaker: upper bound for 16KB curtain classification (default 32 KiB)
	OnStall              func(StallEvent) // StallBreaker callback for core escalation to desync/SNI switch
	XMUX                 XMUXConfig       // Anti-Siberian XMUX pacing config
	IdleContractAfter    time.Duration    // AUD-26: idle time before actively contracting excess legs back to TargetLegs (default 30s)

	// v7.5 (M-04, M-07, M-10) additions:
	MaxSessionRxBytes int64                                            // Hard session RX slab cap (0 = 32 MiB desktop / 16 MiB LowMemoryMode)
	LowMemoryMode     bool                                             // Android low-RAM mode: 8 MiB stream / 16 MiB session auto-tune caps
	OnDatagram        func(sess *Session, flowID uint32, payload []byte) // Invoked on incoming cmdDATAGRAM without a registered *DatagramFlow
	// v8.1 (P1.1 UniProxy, ACM CoNEXT 2026 Best Paper): disable unified cross-flow scheduler (enabled by default!)
	DisableUniProxy bool
}

func (c SessionConfig) withDefaults() SessionConfig {
	if c.TargetLegs <= 0 {
		c.TargetLegs = 1
	}
	if c.MaxLegs < c.TargetLegs {
		c.MaxLegs = c.TargetLegs
	}
	if c.PQRefreshEvery <= 0 {
		c.PQRefreshEvery = 5
	}
	c.StealthProfile = NormalizeStealthProfile(c.StealthProfile)
	if c.FrontSplitFrames == 0 {
		c.FrontSplitFrames = defaultFrontSplitFrames
	} else if c.FrontSplitFrames < 0 {
		c.FrontSplitFrames = 0
	}
	if c.StreamReceiveWindow <= 0 {
		c.StreamReceiveWindow = defaultStreamReceiveWindow
	} else if c.StreamReceiveWindow < minReceiveWindow {
		c.StreamReceiveWindow = minReceiveWindow
	}
	if c.SessionReceiveWindow <= 0 {
		if c.LowMemoryMode {
			c.SessionReceiveWindow = 8 * 1024 * 1024
		} else {
			c.SessionReceiveWindow = defaultSessionReceiveWindow
		}
	}
	if c.SessionReceiveWindow < c.StreamReceiveWindow {
		c.SessionReceiveWindow = c.StreamReceiveWindow
	}
	if c.MaxSessionRxBytes <= 0 {
		if c.LowMemoryMode {
			c.MaxSessionRxBytes = defaultMaxSessionRxLowMem
		} else {
			c.MaxSessionRxBytes = defaultMaxSessionRxDesktop
		}
	}
	if c.RTOMin <= 0 {
		c.RTOMin = defaultRTOMin
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = defaultPongTimeout
	}
	if c.StallTimeout <= 0 {
		c.StallTimeout = defaultStallTimeout
	}
	if c.StallMinBytes <= 0 {
		c.StallMinBytes = defaultStallMinBytes
	}
	if c.StallMaxBytes < c.StallMinBytes {
		c.StallMaxBytes = max(defaultStallMaxBytes, c.StallMinBytes)
	}
	if c.IdleContractAfter <= 0 {
		c.IdleContractAfter = defaultIdleContractAfter
	}
	c.XMUX = c.XMUX.withDefaults()
	return c
}

func DefaultMultiPathConfig() SessionConfig {
	return SessionConfig{
		TargetLegs:           1, // Anti-Siberian XMUX: start with 1 leg; scale 2..4 staggered 1.5-6s under real load!
		MaxLegs:              4,
		RotateInterval:       240 * time.Second,
		RotateBytes:          128 * 1024 * 1024,
		EnableMaybenot:       true,
		StealthProfile:       StealthProfileBalanced,
		FrontSplitFrames:     defaultFrontSplitFrames,
		EnableSplitPath:      true,
		EnableSYNCoalesce:    true,
		EnableCrossPathRLNC:  true,
		EnableSTORM:          true,
		PQRefreshEvery:       5,
		StreamReceiveWindow:  defaultStreamReceiveWindow,
		SessionReceiveWindow: defaultSessionReceiveWindow,
		RTOMin:               defaultRTOMin,
		PongTimeout:          defaultPongTimeout,
		StallTimeout:         defaultStallTimeout,
		StallMinBytes:        defaultStallMinBytes,
		StallMaxBytes:        defaultStallMaxBytes,
		XMUX:                 DefaultXMUXConfig(),
		IdleContractAfter:    defaultIdleContractAfter,
	}
}

type activeLeg struct {
	id                uint64
	hs                *helix_crypto.Stream
	carrier           string
	zeroRTT           bool
	pendingResSecret  [32]byte    // v8.1.1: 0-RTT ratcheted secret held until 1st authenticated server RX confirms leg
	hasPendingRes     atomic.Bool // true while pendingResSecret awaits first server RX frame
	confirmedRx       atomic.Bool // true once rxLegLoop has read >=1 authenticated frame on this leg
	createdAt         time.Time
	rotateAt          time.Time
	ewmaRTTUs         atomic.Int64 // Live EWMA RTT in microseconds
	ewmaJitterUs      atomic.Int64 // Live EWMA RTT jitter in microseconds
	cachedBanditMilli atomic.Int64 // Cached LinUCB score * 1000 updated on PONG
	txBytes           atomic.Int64 // Bytes flushed to hs
	txQueuedBytes     atomic.Int64 // Bytes dispatched onto this leg (catches blocked Write stalls too!)
	txFrames          atomic.Int64
	ackedBytes        atomic.Int64 // Bytes acknowledged on this leg (StallBreaker 8-32KB curtain check!)
	inflightBytes     atomic.Int64
	inflightFrames    atomic.Int32
	firstUnackedNs    atomic.Int64
	lastAckProgressNs   atomic.Int64
	lastPongNs          atomic.Int64
	lastRxNs            atomic.Int64
	probeSentNs         atomic.Int64 // DPI-P0-1: non-zero ONLY when an explicit active PING probe is awaiting response
	lastBanditUpdateNs  atomic.Int64 // Passive RTT bandit update throttle
	nextIdleKeepaliveNs atomic.Int64 // DPI-P0-1: heavily jittered >=45-75s idle silence window
	streamsUsed         atomic.Int32 // XMUX cMaxReuseTimes counter
	stalled             atomic.Bool
	retiring            atomic.Bool

	// Server-side AUD-15 lazy prekey trickle schedule (>2.5-5s after connect, 1 at a time!)
	prekeyReadyAtNs atomic.Int64
	prekeysSent     atomic.Int32

	// BBRv3 per-leg congestion controller
	bbr          *legBBRv3
	rttMeasured  atomic.Bool  // M-05: snap first real RTT sample cleanly instead of blending synthetic 50ms placeholder
	pacingNextNs atomic.Int64 // M-05: WAN bulk pacing release deadline (UnixNano; 0 on loopback/LAN <15ms!)

	// AUD-13 fix #1 + M-05: Dedicated priority ctrlQueue (16 slots, drained FIRST) +
	// BDP-bounded data txQueue (keeps backlog at session level where STORM routes around congested legs!).
	txMu         sync.Mutex
	ctrlQueue    frameRing
	txQueue      frameRing
	txCond       *sync.Cond
	txClosed     bool
	ctrlQueueLen atomic.Int32
	txQueueLen   atomic.Int32
	txQueueBytes atomic.Int64

	done      chan struct{}
	closeOnce sync.Once
}

func newActiveLeg(id uint64, hs *helix_crypto.Stream, carrierName string, zeroRTT bool, now time.Time, rotateAt time.Time, initRTTUs int64, isServer bool) *activeLeg {
	measuredInit := !isServer && initRTTUs > 0
	if initRTTUs <= 0 {
		initRTTUs = 50_000
	} else if initRTTUs < 500 {
		initRTTUs = 500
	}
	nowNs := now.UnixNano()
	al := &activeLeg{
		id:        id,
		hs:        hs,
		carrier:   carrierName,
		zeroRTT:   zeroRTT,
		createdAt: now,
		rotateAt:  rotateAt,
		bbr:       newLegBBRv3WithMeasured(initRTTUs, measuredInit, nowNs),
		done:      make(chan struct{}),
	}
	al.ewmaRTTUs.Store(initRTTUs)
	if measuredInit {
		al.rttMeasured.Store(true)
	}
	al.lastPongNs.Store(nowNs)
	al.lastRxNs.Store(nowNs)
	al.lastAckProgressNs.Store(nowNs)
	al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
	if isServer {
		// AUD-15: never burst prekeys on connect; emit 1 lazily strictly after initial 2.5-5s handshake prefix!
		al.prekeyReadyAtNs.Store(now.Add(randDurationRange(2500*time.Millisecond, 5000*time.Millisecond)).UnixNano())
	}
	al.txCond = sync.NewCond(&al.txMu)
	return al
}

func (al *activeLeg) closeDone() {
	al.closeOnce.Do(func() {
		al.closeTx()
		close(al.done)
	})
}

func (al *activeLeg) closeTx() {
	al.txMu.Lock()
	if !al.txClosed {
		al.txClosed = true
		al.ctrlQueue.clearRelease()
		al.txQueue.clearRelease()
		al.ctrlQueueLen.Store(0)
		al.txQueueLen.Store(0)
		al.txQueueBytes.Store(0)
		al.txCond.Broadcast()
	}
	al.txMu.Unlock()
}

// tryEnqueueCtrl inserts a high-priority control frame (cmdWindowUpdate, cmdACK, cmdPONG, cmdPING, cmdRST)
// into al's dedicated 16-slot ctrlQueue (drained FIRST in popBatch, NEVER dropped behind saturated bulk TX!).
func (al *activeLeg) tryEnqueueCtrl(f muxFrame) bool {
	al.txMu.Lock()
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	if f.cmd == cmdACK {
		if al.ctrlQueue.replaceACK(f) {
			al.txCond.Signal()
			al.txMu.Unlock()
			return true
		}
	} else if f.cmd == cmdWindowUpdate {
		isZWP := len(f.payload) >= 12 &&
			f.payload[8] == 0 && f.payload[9] == 0 && f.payload[10] == 0 && f.payload[11] == 0
		if al.ctrlQueue.replaceWindowUpdate(f, isZWP) {
			al.txCond.Signal()
			al.txMu.Unlock()
			return true
		}
	}
	if al.ctrlQueue.len() >= maxLegCtrlQueue {
		al.txMu.Unlock()
		return false
	}
	al.ctrlQueue.push(f)
	al.ctrlQueueLen.Store(int32(al.ctrlQueue.len()))
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

func (al *activeLeg) dataQueueFullLocked() bool {
	if al.txQueue.len() >= maxLegTxQueue {
		return true
	}
	if al.txQueue.len() > 0 && al.txQueueBytes.Load() >= al.bbr.LegQueueCapBytes() {
		return true
	}
	return false
}

// tryEnqueue attempts non-blocking insertion into al's BDP-bounded data TX ring; returns false if closed or full (caller must release f!).
func (al *activeLeg) tryEnqueue(f muxFrame) bool {
	al.txMu.Lock()
	if al.txClosed || al.dataQueueFullLocked() {
		al.txMu.Unlock()
		return false
	}
	fBytes := int64(muxHdrSize + len(f.payload))
	al.txQueue.push(f)
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(fBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

// tryEnqueueDatagram attempts non-blocking insertion for an unreliable cmdDATAGRAM frame.
func (al *activeLeg) tryEnqueueDatagram(f muxFrame) bool {
	return al.tryEnqueue(f)
}

// enqueueBlocking waits for space in al's BDP-bounded data TX ring unless al closes (returns false -> caller retries another leg).
func (al *activeLeg) enqueueBlocking(f muxFrame) bool {
	al.txMu.Lock()
	for !al.txClosed && al.dataQueueFullLocked() {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	fBytes := int64(muxHdrSize + len(f.payload))
	al.txQueue.push(f)
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(fBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

// enqueueBatchBlocking inserts a batch of bulk frames in ONE mutex acquisition & ONE signal,
// drastically reducing per-frame lock & WSASend fragmentation overhead for small (1400 B) writes!
func (al *activeLeg) enqueueBatchBlocking(frames []muxFrame) bool {
	if len(frames) == 0 {
		return true
	}
	al.txMu.Lock()
	for !al.txClosed && al.dataQueueFullLocked() {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return false
	}
	var totalBytes int64
	for i := range frames {
		al.txQueue.push(frames[i])
		totalBytes += int64(muxHdrSize + len(frames[i].payload))
	}
	al.txQueueLen.Store(int32(al.txQueue.len()))
	al.txQueueBytes.Add(totalBytes)
	al.txCond.Signal()
	al.txMu.Unlock()
	return true
}

func (al *activeLeg) hasPendingTx() bool {
	return al.ctrlQueueLen.Load() > 0 || al.txQueueLen.Load() > 0
}

func (al *activeLeg) popBatchLocked(out []muxFrame) int {
	n := 0
	for n < len(out) && al.ctrlQueue.len() > 0 {
		f, _ := al.ctrlQueue.pop()
		out[n] = f
		n++
	}
	al.ctrlQueueLen.Store(int32(al.ctrlQueue.len()))
	var poppedBytes int64
	for n < len(out) && al.txQueue.len() > 0 {
		f, _ := al.txQueue.pop()
		poppedBytes += int64(muxHdrSize + len(f.payload))
		out[n] = f
		n++
	}
	remLen := al.txQueue.len()
	al.txQueueLen.Store(int32(remLen))
	if remLen == 0 {
		al.txQueueBytes.Store(0)
	} else if poppedBytes > 0 {
		if rem := al.txQueueBytes.Add(-poppedBytes); rem < 0 {
			al.txQueueBytes.Store(0)
		}
	}
	al.txCond.Broadcast()
	return n
}

// popBatch waits for at least 1 frame and pops up to len(out) frames in ONE mutex acquisition,
// ALWAYS draining the priority ctrlQueue FIRST before bulk data frames!
func (al *activeLeg) popBatch(out []muxFrame) int {
	al.txMu.Lock()
	for !al.txClosed && al.ctrlQueue.len() == 0 && al.txQueue.len() == 0 {
		al.txCond.Wait()
	}
	if al.txClosed {
		al.txMu.Unlock()
		return 0
	}
	n := al.popBatchLocked(out)
	al.txMu.Unlock()
	return n
}

// tryPopBatch non-blockingly drains additional ready frames into out inside an active cork scope (0 added latency!).
func (al *activeLeg) tryPopBatch(out []muxFrame) int {
	al.txMu.Lock()
	if al.txClosed || (al.ctrlQueue.len() == 0 && al.txQueue.len() == 0) {
		al.txMu.Unlock()
		return 0
	}
	n := al.popBatchLocked(out)
	al.txMu.Unlock()
	return n
}

func (al *activeLeg) onBulkPaced(wireBytes int64, nowNs int64) {
	if wireBytes <= 0 || !al.bbr.BwMeasured() || al.bbr.MinRTTUs() < 15_000 {
		return
	}
	paceBps := al.bbr.PacingBps()
	if paceBps <= 0 {
		return
	}
	durNs := int64(float64(wireBytes) / float64(paceBps) * 1e9)
	if durNs <= 0 {
		return
	}
	// Preserve timer-overshoot credit across active pacing wakes (up to 12ms) so coarse OS timer
	// granularity (Windows 1-15ms) never throws away bandwidth on high-BDP links, while resetting
	// cleanly after >50ms idle gaps so idle links never emit bursts!
	const maxCarryNs = int64(12 * time.Millisecond)
	const idleResetNs = int64(50 * time.Millisecond)
	for {
		cur := al.pacingNextNs.Load()
		var base int64
		if cur == 0 || nowNs-cur > idleResetNs {
			base = nowNs
		} else if nowNs-cur > maxCarryNs {
			base = nowNs - maxCarryNs
		} else {
			base = cur
		}
		nxt := base + durNs
		maxAhead := nowNs + int64(40*time.Millisecond)
		if nxt > maxAhead {
			nxt = maxAhead
		}
		if al.pacingNextNs.CompareAndSwap(cur, nxt) {
			return
		}
	}
}

func (al *activeLeg) onFrameDispatched(payLen int, nowNs int64) {
	al.txQueuedBytes.Add(int64(muxHdrSize + payLen))
	al.inflightBytes.Add(int64(muxHdrSize + payLen))
	al.inflightFrames.Add(1)
	al.firstUnackedNs.CompareAndSwap(0, nowNs)
}

func (al *activeLeg) onFrameReassignedAway(payLen int) {
	if rem := al.inflightBytes.Add(-int64(muxHdrSize + payLen)); rem < 0 {
		al.inflightBytes.Store(0)
	}
	if rem := al.inflightFrames.Add(-1); rem <= 0 {
		al.inflightFrames.Store(0)
		al.firstUnackedNs.Store(0)
	}
}

func (al *activeLeg) onFramesAcked(count int32, bytes int64, sampleRTTUs int64, nowNs int64) {
	al.ackedBytes.Add(bytes)
	al.lastAckProgressNs.Store(nowNs)
	remBytes := al.inflightBytes.Add(-bytes)
	if remBytes < 0 {
		al.inflightBytes.Store(0)
		remBytes = 0
	}
	remFrames := al.inflightFrames.Add(-count)
	if remFrames <= 0 {
		al.inflightFrames.Store(0)
		al.firstUnackedNs.Store(0)
	}
	if sampleRTTUs > 0 {
		al.updateRTT(sampleRTTUs)
		al.lastPongNs.Store(nowNs)
		al.probeSentNs.Store(0)
	}
	if sampleRTTUs <= 0 {
		sampleRTTUs = al.ewmaRTTUs.Load()
	}
	al.bbr.OnAck(bytes, sampleRTTUs, remBytes, false, nowNs)
}

func (al *activeLeg) onFrameLost(payLen int, nowNs int64) {
	al.bbr.OnLoss(int64(muxHdrSize+payLen), al.inflightBytes.Load(), nowNs)
}

func (al *activeLeg) updateRTT(sampleUs int64) {
	if sampleUs < 500 {
		sampleUs = 500
	}
	if sampleUs > 5_000_000 {
		sampleUs = 5_000_000
	}
	if al.rttMeasured.CompareAndSwap(false, true) {
		al.ewmaRTTUs.Store(sampleUs)
		return
	}
	old := al.ewmaRTTUs.Load()
	if old <= 0 {
		al.ewmaRTTUs.Store(sampleUs)
		return
	}
	diff := sampleUs - old
	if diff < 0 {
		diff = -diff
	}
	oldJ := al.ewmaJitterUs.Load()
	al.ewmaJitterUs.Store((oldJ*3 + diff) / 4)
	al.ewmaRTTUs.Store((old*3 + sampleUs) / 4)
}

// lwmtsStreamState tracks zero-alloc per-stream LW-MTS front-burst multipath splitting (first K=20..40 frames).
type lwmtsStreamState struct {
	streamID uint32
	seed     uint64
	counts   [maxServerLegs]uint16
	total    uint16
}

type coverReq struct {
	size    int
	delayUs uint32
}

type closedStreamEntry struct {
	id         uint32
	closedUnix int64
}

type Session struct {
	ID       [16]byte
	IDHex    string
	isServer bool
	psk      string
	opts     helix_crypto.Options
	cfg      SessionConfig

	// Active physical legs (protected by legMu)
	legMu                sync.Mutex
	legs                 []*activeLeg
	legsClosed           bool // MEM-P0-2: guarded under legMu so registerLeg() NEVER adds legs after Close()!
	nextLegID            uint64
	totalLegsEver        uint64
	resSecret            [32]byte
	hasResSecret         bool
	resSecretRing        [4][32]byte // v8.1.1: newest-first recent valid 0-RTT secrets (prevents SPQR/concurrent-leg desync!)
	resSecretRingLen     int
	sessionMaster        [32]byte // N27/M-19 shared session secret for attachTag & Maybenot-v2 rotation
	hasSessionMaster     bool
	prevSessionMaster    [32]byte // M-19: previous sessionMaster kept across 1-RTT rotation overlap
	hasPrevSessionMaster bool
	dialLegMu            sync.Mutex  // v8.1.1: serializes client attachClientLegMode 0-RTT ratchets
	forceFullHandshake   atomic.Bool // v8.1.1: set after an unconfirmed 0-RTT leg EOF -> instant 1-RTT heal on next dial
	sessionExpired       atomic.Bool // v8.1.1: set when server confirms SID expired via authenticated opAttachExpired
	manifestSentEpoch    atomic.Uint64
	udpOfferSent         atomic.Bool
	acceptStarted        atomic.Bool // M-22: guards AcceptStream pump against concurrent folded-attach race
	maybenotReseeded     atomic.Bool // M-22: ensures deterministic initial Maybenot reseed runs once
	legCond              *sync.Cond
	lastActiveUnix       atomic.Int64 // Lock-free unix seconds updated in rxLegLoop
	hasLossyLeg          atomic.Bool  // true ONLY when at least 1 active leg is lossy UDP/VP8/DNS
	dialLeg              LegDialFunc
	ensuring             bool
	rrCursor             uint64
	dynTargetLegs        atomic.Int32
	recentBytes          atomic.Int64
	lwmtsSlots           [64]lwmtsStreamState // protected by legMu (zero alloc!)
	lwmtsBaseSeed        uint64

	// AUD-14: Single-flight TriggerNetworkHandover
	handoverRunning atomic.Bool
	handoverPending atomic.Bool

	// Anti-Siberian XMUX pacer
	xmux *xmuxPacer

	// AUD-05 + M-04 + M-07: Session-level flow control, dynamic window auto-tuning & hard slab cap
	peerStreamInitWin     atomic.Uint32
	peerSessionWin        atomic.Uint32
	txSessWinMu           sync.Mutex
	txSessWinCond         *sync.Cond
	txSessionSent         uint64
	txSessionMaxOffset    uint64
	txSessionWinSeen      bool // CODE-P0-2: distinguishes initial window adoption from strictly monotonic updates
	txSessWinBlocked      atomic.Int32
	txAnyStreamBlocked    atomic.Int32
	lastSessZWPProbeNs    atomic.Int64
	lastStreamZWPProbeNs  atomic.Int64
	rxBufferedBytes       atomic.Int64
	rxSlabBytes           atomic.Int64 // M-07: actual backing slab capacity buffered across all streams & datagrams
	maxSessionRxBytes     int64        // M-07: hard session RX slab cap (session closes cleanly on violation!)
	rxSessionWindow       atomic.Uint32 // M-04: dynamic session receive window (auto-tuned up to maxAutoTuneSessionWin)
	maxAutoTuneStreamWin  uint32        // M-04: 16 MiB desktop / 8 MiB LowMemoryMode (bounded by maxSessionRxBytes)
	maxAutoTuneSessionWin uint32        // M-04: 32 MiB desktop / 16 MiB LowMemoryMode (bounded by maxSessionRxBytes)
	rxSessWinEpochStartNs atomic.Int64
	rxSessWinEpochBytes   atomic.Uint64
	rxSessionConsumed     atomic.Uint64
	rxSessionAdvertised   atomic.Uint64
	winSyncNeeded         atomic.Bool
	sessWinSyncRetries    atomic.Int32
	sessWinNextSyncNs     atomic.Int64

	// Reliable frame resend queue & session-level ACK tracker (circular ring -> AUD-26 zero shift!)
	txMu        sync.Mutex
	nextSeq     uint64 // starts at 1
	unacked     unackedRing
	unackedLen  atomic.Int32 // Lock-free mirror of unacked.len() for O(1) idle check
	pendingP0   frameRing
	pendingOut  frameRing
	txCond      *sync.Cond
	bulkWaiting atomic.Bool // M-05: true when txPumpLoop is waiting on BBRv3 bulk inflight/queue capacity
	lastPeerAck atomic.Uint64

	// Stage 2: Adaptive Sliding-Window RLNC + LinUCB + Ephemeral Maybenot-v2 / DAITA v2 Engine
	rlncEnc    *rlncEncoder
	rlncDec    *rlncDecoder
	bandit     *linUCBBandit
	maybenot   *MaybenotEngine
	coverReqCh chan coverReq

	rxMu              sync.Mutex
	rxNext            uint64        // highest contiguous session seq received
	rxNextAtomic      atomic.Uint64 // lock-free mirror of rxNext-1
	rxSeen            map[uint64]struct{}
	rxSinceAck        atomic.Int32
	ackDirty          atomic.Bool
	lastUserTrafficNs atomic.Int64

	// M-11: Battery-saving idle wake channels for 15ms ackTickerLoop & 100ms rtoWatchdogLoop
	ackWakeCh chan struct{}
	rtoWakeCh chan struct{}

	// Multiplexed per-stream state
	stMu              sync.Mutex
	streams           map[uint32]*Stream
	closedStreams     map[uint32]int64 // MEM-P0-1: bounded closed-stream tombstone map (id -> closedUnix)
	closedRing        []closedStreamEntry
	closedRingHead    int
	closedPeerFloor   uint32 // MEM-P0-1: highest evicted peer stream ID so very old closed IDs stay dead
	activeStreamCount atomic.Int32
	nextStID          uint32
	acceptCh          chan *Stream

	// M-05: Fast-path atomic indicating at least one leg has measured WAN RTT (>=15ms)
	// requiring BBRv3 bulk inflight/pacing checks in txPumpLoop (0 overhead on loopback/LAN!).
	wanBulkGate atomic.Bool

	// M-10: Unreliable cmdDATAGRAM (0x0B) state
	dgramMu              sync.Mutex
	dgramFlows           map[uint32]*DatagramFlow
	dgramTxSeq           map[uint32]uint32
	dgramDedup           map[uint32]*dgramDedupRing
	nextDgramFlowID      uint32
	activeDgramFlowCount atomic.Int32

	// v8.0 Phase A/C: Per-user identity, lifecycle hooks, and optional UDP fast-path hook.
	userID  [8]byte
	hasUser bool
	onClose func()
	// Optional fast-path outgoing datagram sender (Phase C Helix-UDP-Sidecar);
	// returns true if sent over native UDP fast-path, false to fall back to TCP cmdDATAGRAM.
	dgramFastPath atomic.Pointer[func(flowID uint32, seq uint32, payload []byte) bool]
	// v8.1: Control-plane extension handler (CmdManifest 0x0E, CmdUDPMigrate 0x0F) + early arrival/TX buffers.
	ctrlExtHandler   atomic.Pointer[func(sess *Session, cmd byte, payload []byte)]
	ctrlExtMu        sync.Mutex
	pendingCtrlExt   []struct {
		cmd     byte
		payload []byte
	}
	pendingTxCtrlExt []muxFrame

	// Unexported test hooks (always nil in production -> zero overhead)
	testDropRxFrame      func(muxFrame) bool
	testDropWindowUpdate func(muxFrame) bool

	// Telemetry
	Handovers                 atomic.Int64
	Rotations                 atomic.Int64
	ZeroRTTResumes            atomic.Int64
	FramesReplayed            atomic.Int64
	RTORetransmits            atomic.Int64
	RACKRetransmits           atomic.Int64
	StallEvents               atomic.Int64
	WindowUpdatesSent         atomic.Int64
	CoverCellsSent            atomic.Int64
	SYNCoalesced              atomic.Int64
	RLNCRecovered             atomic.Int64
	UniProxyInteractiveRouted atomic.Int64
	UniProxyBulkStriped       atomic.Int64
	STORMP0Mirrored     atomic.Int64
	DatagramsSent       atomic.Int64
	DatagramsRecv       atomic.Int64
	DatagramsDuplicated atomic.Int64
	DatagramsDeduped    atomic.Int64
	DatagramsDroppedAQM atomic.Int64
	AckTickerWakeups    atomic.Int64
	RTOTickerWakeups    atomic.Int64
	PQEpochs            atomic.Uint32
	SPQREpochs          atomic.Uint32

	closed    chan struct{}
	closeOnce sync.Once
}

func newSession(id [16]byte, isServer bool, psk string, opts helix_crypto.Options, cfg SessionConfig, dialLeg LegDialFunc) *Session {
	cfg = cfg.withDefaults()
	if opts.StealthProfile == "" {
		opts.StealthProfile = cfg.StealthProfile
	}
	if !isServer && opts.PrekeyPool == nil {
		opts.PrekeyPool = helix_crypto.NewPrekeyPool()
	}
	var seedBuf [8]byte
	_, _ = rand.Read(seedBuf[:])
	baseSeed := binary.BigEndian.Uint64(seedBuf[:])
	if baseSeed == 0 {
		baseSeed = 0x9E3779B97F4A7C15
	}

	maxRxCap := cfg.MaxSessionRxBytes
	var maxStWin, maxSeWin uint32
	if cfg.StreamReceiveWindow < defaultStreamReceiveWindow {
		// Explicit small custom window (e.g. tight backpressure tests): honor configured cap strictly!
		maxStWin = uint32(cfg.StreamReceiveWindow)
		maxSeWin = uint32(cfg.SessionReceiveWindow)
	} else {
		if cfg.LowMemoryMode {
			maxStWin = maxAutoTuneStreamLowMem
			maxSeWin = maxAutoTuneSessionLowMem
		} else {
			maxStWin = maxAutoTuneStreamDesktop
			maxSeWin = maxAutoTuneSessionDesktop
		}
		if uint32(cfg.StreamReceiveWindow) > maxStWin {
			maxStWin = uint32(cfg.StreamReceiveWindow)
		}
		if uint32(cfg.SessionReceiveWindow) > maxSeWin {
			maxSeWin = uint32(cfg.SessionReceiveWindow)
		}
	}
	// M-04 × M-07: Auto-tuning MUST NEVER exceed hard maxSessionRxBytes!
	if maxRxCap > 0 && maxRxCap < int64(maxSeWin) {
		if maxRxCap < minReceiveWindow {
			maxSeWin = minReceiveWindow
		} else {
			maxSeWin = uint32(maxRxCap)
		}
	}
	if maxStWin > maxSeWin {
		maxStWin = maxSeWin
	}

	s := &Session{
		ID:                    id,
		IDHex:                 hex.EncodeToString(id[:]),
		isServer:              isServer,
		psk:                   psk,
		opts:                  opts,
		cfg:                   cfg,
		dialLeg:               dialLeg,
		lwmtsBaseSeed:         baseSeed,
		xmux:                  newXMUXPacer(cfg.XMUX),
		txSessionMaxOffset:    uint64(cfg.SessionReceiveWindow),
		maxSessionRxBytes:     maxRxCap,
		maxAutoTuneStreamWin:  maxStWin,
		maxAutoTuneSessionWin: maxSeWin,
		nextSeq:               1,
		rlncEnc:               newRLNCEncoder(),
		rlncDec:               newRLNCDecoder(),
		bandit:                newLinUCBBandit(),
		maybenot:              NewMaybenotEngine([32]byte{}, id, isServer, cfg.StealthProfile),
		rxNext:                1,
		rxSeen:                make(map[uint64]struct{}, 256),
		ackWakeCh:             make(chan struct{}, 1),
		rtoWakeCh:             make(chan struct{}, 1),
		streams:               make(map[uint32]*Stream),
		closedStreams:         make(map[uint32]int64, 64),
		dgramFlows:            make(map[uint32]*DatagramFlow),
		dgramTxSeq:            make(map[uint32]uint32),
		dgramDedup:            make(map[uint32]*dgramDedupRing),
		nextStID:              1,
		nextDgramFlowID:       1,
		acceptCh:              make(chan *Stream, 256),
		closed:                make(chan struct{}),
	}
	s.rxSessionWindow.Store(uint32(cfg.SessionReceiveWindow))
	s.peerStreamInitWin.Store(uint32(cfg.StreamReceiveWindow))
	s.peerSessionWin.Store(uint32(cfg.SessionReceiveWindow))
	s.lastActiveUnix.Store(time.Now().Unix())
	s.dynTargetLegs.Store(int32(cfg.TargetLegs))
	if isServer {
		s.nextStID = 2
		s.nextDgramFlowID = 2
	}
	s.legCond = sync.NewCond(&s.legMu)
	s.txCond = sync.NewCond(&s.txMu)
	s.txSessWinCond = sync.NewCond(&s.txSessWinMu)

	if cfg.EnableMaybenot {
		s.coverReqCh = make(chan coverReq, 32)
		go s.maybenotLoop()
	}

	go s.txPumpLoop()
	go s.ackTickerLoop()
	go s.rtoWatchdogLoop()
	go s.rttProbeLoop()
	if !isServer && dialLeg != nil {
		go s.ephemRotatorLoop()
	}
	return s
}

// NewClientSession creates a single-leg Helix-Conflux session with automatic zero-drop handover.
func NewClientSession(psk string, opts helix_crypto.Options, dialLeg LegDialFunc) (*Session, error) {
	return NewClientSessionWithConfig(psk, opts, SessionConfig{TargetLegs: 1}, dialLeg)
}

// NewClientSessionWithConfig creates a Helix-Conflux v7.2 session.
func NewClientSessionWithConfig(psk string, opts helix_crypto.Options, cfg SessionConfig, dialLeg LegDialFunc) (*Session, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	s := newSession(id, false, psk, opts, cfg, dialLeg)
	if dialLeg != nil {
		if err := s.dialAndAddLeg(false, false); err != nil {
			_ = s.Close()
			return nil, err
		}
		if s.cfg.TargetLegs > 1 {
			s.triggerEnsureTargetLegs()
		}
	}
	return s, nil
}

// CurrentMaybenotMachineID returns the active deterministic Ephemeral Maybenot-v2 machine ID (0..2047).
func (s *Session) CurrentMaybenotMachineID() uint32 {
	if s.maybenot == nil {
		return 0
	}
	return s.maybenot.MachineID()
}

// MaybenotStats returns cumulative realBytes, coverBytes, total wire multiplier, machine ID, and state count.
func (s *Session) MaybenotStats() (realBytes, coverBytes int64, totalMult float64, machineID uint32, numStates int) {
	if s.maybenot == nil {
		return 0, 0, 1.0, 0, 0
	}
	return s.maybenot.Stats()
}

// RxBufferedBytes returns the exact aggregate payload bytes currently buffered across all streams.
func (s *Session) RxBufferedBytes() int64 {
	return s.rxBufferedBytes.Load()
}

func (s *Session) ActiveCarrier() string {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) == 0 {
		return ""
	}
	if len(s.legs) == 1 {
		return s.legs[0].carrier
	}
	counts := make(map[string]int, 3)
	order := make([]string, 0, 3)
	for _, al := range s.legs {
		if counts[al.carrier] == 0 {
			order = append(order, al.carrier)
		}
		counts[al.carrier]++
	}
	out := ""
	for i, name := range order {
		if i > 0 {
			out += "+"
		}
		if counts[name] > 1 {
			out += fmt.Sprintf("%s×%d", name, counts[name])
		} else {
			out += name
		}
	}
	return out
}

func (s *Session) ActiveLegCount() int {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	return len(s.legs)
}

func (s *Session) IsClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Closed returns a channel that is closed when the session shuts down.
func (s *Session) Closed() <-chan struct{} {
	return s.closed
}

func (s *Session) wakeTxWaiters() {
	s.txSessWinMu.Lock()
	s.txSessWinCond.Broadcast()
	s.txSessWinMu.Unlock()

	s.txMu.Lock()
	s.txCond.Broadcast()
	s.txMu.Unlock()
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.legMu.Lock()
		s.legsClosed = true
		oldLegs := s.legs
		s.legs = nil
		clear(s.resSecret[:])
		for i := range s.resSecretRing {
			clear(s.resSecretRing[i][:])
		}
		s.resSecretRingLen = 0
		s.hasResSecret = false
		clear(s.sessionMaster[:])
		clear(s.prevSessionMaster[:])
		s.legCond.Broadcast()
		s.legMu.Unlock()
		for _, al := range oldLegs {
			al.closeDone()
			if al.hs != nil {
				_ = al.hs.Close()
			}
		}

		s.txSessWinMu.Lock()
		s.txSessWinCond.Broadcast()
		s.txSessWinMu.Unlock()

		s.txMu.Lock()
		s.unacked.clearRelease()
		s.unackedLen.Store(0)
		s.pendingP0.clearRelease()
		s.pendingOut.clearRelease()
		s.txCond.Broadcast()
		s.txMu.Unlock()

		// AUD-13 fix #4: fully close ALL streams (including unaccepted / pre-allocated streams)
		// to release every pooledBuf in rxChunks & rxBufMap and stop all timers!
		s.stMu.Lock()
		allStreams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			allStreams = append(allStreams, st)
		}
		s.streams = make(map[uint32]*Stream)
		s.closedStreams = nil
		s.closedRing = nil
		s.closedRingHead = 0
		s.activeStreamCount.Store(0)
		s.stMu.Unlock()
		for _, st := range allStreams {
			st.closeLocal()
		}

		// M-10: Close all registered DatagramFlows cleanly so zero pooledBufs leak and Recv unblocks!
		s.dgramMu.Lock()
		allFlows := make([]*DatagramFlow, 0, len(s.dgramFlows))
		for _, df := range s.dgramFlows {
			allFlows = append(allFlows, df)
		}
		s.dgramFlows = make(map[uint32]*DatagramFlow)
		s.dgramTxSeq = nil
		s.dgramDedup = nil
		s.activeDgramFlowCount.Store(0)
		s.dgramMu.Unlock()
		for _, df := range allFlows {
			df.closeLocal()
		}

		for {
			select {
			case st := <-s.acceptCh:
				if st != nil {
					st.closeLocal()
				}
			default:
				if s.onClose != nil {
					s.onClose()
				}
				return
			}
		}
	})
	return nil
}

// SessionExpired reports whether this session closed because the server confirmed its SID had expired.
func (s *Session) SessionExpired() bool {
	if s == nil {
		return false
	}
	return s.sessionExpired.Load()
}

// MarkManifestPushed atomically records that signed manifest `epoch` has been pushed on this session,
// returning false if this epoch (or newer) was already pushed (prevents Leg 5/10/15 spam).
func (s *Session) MarkManifestPushed(epoch uint64) bool {
	if s == nil || epoch == 0 {
		return false
	}
	for {
		cur := s.manifestSentEpoch.Load()
		if epoch <= cur {
			return false
		}
		if s.manifestSentEpoch.CompareAndSwap(cur, epoch) {
			return true
		}
	}
}

// MarkUDPMigrateOffered atomically records that a Stork CmdUDPMigrate offer has been sent on this session.
func (s *Session) MarkUDPMigrateOffered() bool {
	if s == nil {
		return false
	}
	return s.udpOfferSent.CompareAndSwap(false, true)
}

// setResSecretLocked updates s.resSecret and inserts sec at the head of the bounded 4-slot
// history ring (newest-first, deduplicated). Caller MUST hold s.legMu.
func (s *Session) setResSecretLocked(sec [32]byte) {
	if sec == ([32]byte{}) {
		return
	}
	s.resSecret = sec
	s.hasResSecret = true
	for i := 0; i < s.resSecretRingLen; i++ {
		if s.resSecretRing[i] == sec {
			for j := i; j > 0; j-- {
				s.resSecretRing[j] = s.resSecretRing[j-1]
			}
			s.resSecretRing[0] = sec
			return
		}
	}
	n := s.resSecretRingLen
	if n >= len(s.resSecretRing) {
		n = len(s.resSecretRing) - 1
	} else {
		s.resSecretRingLen++
	}
	for j := n; j > 0; j-- {
		s.resSecretRing[j] = s.resSecretRing[j-1]
	}
	s.resSecretRing[0] = sec
}

// UserID returns the authenticated v8.0 per-user ID associated with this session, if any.
func (s *Session) UserID() ([8]byte, bool) {
	if s == nil {
		return [8]byte{}, false
	}
	return s.userID, s.hasUser
}

// SessionMaster returns the active HLX9/HLC9 session master secret (used for secondary attach
// verification and Phase C UDP-Sidecar stateless key derivation).
func (s *Session) SessionMaster() ([32]byte, bool) {
	if s == nil {
		return [32]byte{}, false
	}
	s.legMu.Lock()
	defer s.legMu.Unlock()
	return s.sessionMaster, s.hasSessionMaster
}

// SetDatagramFastPath installs or clears a lock-free native UDP fast-path hook (Phase C).
func (s *Session) SetDatagramFastPath(fn func(flowID uint32, seq uint32, payload []byte) bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.dgramFastPath.Store(nil)
		return
	}
	f := fn
	s.dgramFastPath.Store(&f)
}

// SetControlExtensionHandler installs a callback for v8.1 session control-plane extensions
// (CmdManifest 0x0E for Signed Server Statements and CmdUDPMigrate 0x0F for Stork UDP offers)
// and immediately replays any early frames that arrived during the initial attach handshake!
func (s *Session) SetControlExtensionHandler(fn func(sess *Session, cmd byte, payload []byte)) {
	if s == nil {
		return
	}
	if fn == nil {
		s.ctrlExtHandler.Store(nil)
		return
	}
	f := fn
	s.ctrlExtMu.Lock()
	s.ctrlExtHandler.Store(&f)
	pending := s.pendingCtrlExt
	s.pendingCtrlExt = nil
	s.ctrlExtMu.Unlock()
	for _, p := range pending {
		go f(s, p.cmd, p.payload)
	}
}

// SendControlExtension emits a v8.1 session control-plane extension frame (CmdManifest / CmdUDPMigrate)
// over the priority control lane. If invoked before the first leg finishes attaching (e.g. inside
// onSessionMaster), it buffers cleanly and flushes immediately once registerLeg attaches the leg.
func (s *Session) SendControlExtension(cmd byte, payload []byte) bool {
	if s == nil || s.IsClosed() || len(payload) > maxMuxPayload {
		return false
	}
	if cmd != CmdManifest && cmd != CmdUDPMigrate {
		return false
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	f := muxFrame{cmd: cmd, streamID: 0, payload: cp}
	if s.dispatchControlFrame(f) {
		return true
	}
	s.ctrlExtMu.Lock()
	if len(s.pendingTxCtrlExt) < 8 {
		s.pendingTxCtrlExt = append(s.pendingTxCtrlExt, f)
		s.ctrlExtMu.Unlock()
		return true
	}
	s.ctrlExtMu.Unlock()
	return false
}

// DeliverExternalDatagram injects a decrypted datagram received on an external UDP fast-path
// directly into the session's per-flow DatagramFlow / OnDatagram handler with dedup & AQM.
func (s *Session) DeliverExternalDatagram(flowID uint32, seq uint32, payload []byte) {
	if s == nil || s.IsClosed() || len(payload) == 0 || len(payload) > maxMuxPayload {
		return
	}
	nowNs := time.Now().UnixNano()
	s.lastActiveUnix.Store(nowNs / int64(time.Second))
	pay, pb := allocPooledPayload(len(payload))
	copy(pay, payload)
	f := muxFrame{
		cmd:       cmdDATAGRAM,
		streamID:  flowID,
		streamSeq: seq,
		seq:       0,
		payload:   pay,
		pb:        pb,
	}
	s.handleDatagramFrame(f, nowNs)
}

// RxSlabBytes returns the exact aggregate backing-slab bytes currently buffered across the session (M-07).
func (s *Session) RxSlabBytes() int64 {
	return s.rxSlabBytes.Load()
}

// RxSessionWindow returns the current (auto-tuned) session-level receive window in bytes (M-04).
func (s *Session) RxSessionWindow() uint32 {
	return s.rxSessionWindow.Load()
}

func (s *Session) tryReserveRxSlab(slab int64) bool {
	if slab <= 0 {
		return true
	}
	limit := s.maxSessionRxBytes
	if limit <= 0 {
		return true
	}
	for {
		cur := s.rxSlabBytes.Load()
		if cur+slab > limit {
			return false
		}
		if s.rxSlabBytes.CompareAndSwap(cur, cur+slab) {
			return true
		}
	}
}

func (s *Session) releaseRxSlab(slab int64) {
	if slab <= 0 {
		return
	}
	if rem := s.rxSlabBytes.Add(-slab); rem < 0 {
		s.rxSlabBytes.Store(0)
	}
}

// currentSRTTNs returns the smoothed RTT in nanoseconds across active legs (floored at 10ms for auto-tuning stability).
func (s *Session) currentSRTTNs() int64 {
	var minUs int64 = 1 << 60
	s.legMu.Lock()
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minUs {
			minUs = r
		}
	}
	if minUs == int64(1<<60) && len(s.legs) > 0 {
		minUs = s.legs[0].ewmaRTTUs.Load()
	}
	s.legMu.Unlock()
	if minUs == int64(1<<60) || minUs < 25_000 {
		return int64(25 * time.Millisecond)
	}
	return minUs * 1000
}

// maybeGrowSessionWindow raises the dynamic session receive window whenever a stream auto-tunes upward
// or session consumption drains faster than 2*sRTT, strictly bounded by maxAutoTuneSessionWin <= maxSessionRxBytes.
func (s *Session) maybeGrowSessionWindow(streamWin uint32, nowNs int64) {
	if s.rxSlabBytes.Load() >= s.maxSessionRxBytes/2 {
		return
	}
	maxSe := s.maxAutoTuneSessionWin
	for {
		cur := s.rxSessionWindow.Load()
		if cur >= maxSe {
			return
		}
		target := cur
		if streamWin > target {
			target = streamWin
		}
		if uint64(streamWin)*2 > uint64(target) {
			doubled := uint64(streamWin) * 2
			if doubled > uint64(maxSe) {
				doubled = uint64(maxSe)
			}
			target = uint32(doubled)
		}
		if target <= cur {
			return
		}
		if s.rxSessionWindow.CompareAndSwap(cur, target) {
			curCons := s.rxSessionConsumed.Load()
			s.sessWinSyncRetries.Store(2)
			s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
			s.wakeAckLoop()
			if s.sendSessionWindowUpdate(curCons) {
				atomicMaxUint64(&s.rxSessionAdvertised, curCons)
			}
			return
		}
	}
}

func (s *Session) isCompletelyIdle() bool {
	return s.activeStreamCount.Load() == 0 &&
		s.unackedLen.Load() == 0 &&
		s.activeDgramFlowCount.Load() == 0 &&
		!s.ackDirty.Load() &&
		!s.winSyncNeeded.Load() &&
		s.sessWinSyncRetries.Load() == 0 &&
		s.txSessWinBlocked.Load() == 0 &&
		s.txAnyStreamBlocked.Load() == 0
}

func (s *Session) wakeAckLoop() {
	select {
	case s.ackWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) wakeRTOLoop() {
	select {
	case s.rtoWakeCh <- struct{}{}:
	default:
	}
}

func (s *Session) reserveSessionTxCredit(st *Stream, want int) (int, error) {
	s.txSessWinMu.Lock()
	defer s.txSessWinMu.Unlock()
	for {
		if s.IsClosed() || st.txClosedAtomic.Load() {
			return 0, io.ErrClosedPipe
		}
		if st.isWriteDeadlineExpired() {
			return 0, os.ErrDeadlineExceeded
		}
		if s.txSessionSent < s.txSessionMaxOffset {
			avail := s.txSessionMaxOffset - s.txSessionSent
			grant := uint64(want)
			if grant > avail {
				grant = avail
			}
			s.txSessionSent += grant
			return int(grant), nil
		}
		if s.txSessWinBlocked.Add(1) == 1 {
			s.wakeRTOLoop()
		}
		s.txSessWinCond.Wait()
		s.txSessWinBlocked.Add(-1)
	}
}

func (s *Session) refundSessionTxCredit(n int) {
	if n <= 0 {
		return
	}
	s.txSessWinMu.Lock()
	if uint64(n) <= s.txSessionSent {
		s.txSessionSent -= uint64(n)
	}
	s.txSessWinCond.Broadcast()
	s.txSessWinMu.Unlock()
}

func (s *Session) onPeerSessionWindowUpdate(consumed uint64, sessWin uint32, streamWin uint32) {
	if sessWin < minReceiveWindow {
		sessWin = minReceiveWindow
	}
	if streamWin >= minReceiveWindow {
		s.peerStreamInitWin.Store(streamWin)
	}
	s.peerSessionWin.Store(sessWin)
	newMax := consumed + uint64(sessWin)
	if newMax < consumed {
		newMax = math.MaxUint64 // guard uint64 wraparound
	}
	s.txSessWinMu.Lock()
	if !s.txSessionWinSeen {
		s.txSessionWinSeen = true
		// First window update: adopt peer's advertised ceiling (never shrinking below already-sent bytes).
		if newMax < s.txSessionSent {
			newMax = s.txSessionSent
		}
		s.txSessionMaxOffset = newMax
		s.txSessWinCond.Broadcast()
	} else if newMax > s.txSessionMaxOffset {
		// CODE-P0-2: Strictly monotonic after initial window adoption — NEVER roll back txSessionMaxOffset!
		s.txSessionMaxOffset = newMax
		s.txSessWinCond.Broadcast()
	}
	s.txSessWinMu.Unlock()
}

func (s *Session) onRxBytesConsumed(n int64, wasBuffered bool) {
	if n <= 0 {
		return
	}
	if wasBuffered {
		if rem := s.rxBufferedBytes.Add(-n); rem < 0 {
			s.rxBufferedBytes.Store(0)
		}
	}
	cur := s.rxSessionConsumed.Add(uint64(n))
	nowNs := time.Now().UnixNano()

	// M-04: Dynamic session-level receive window auto-tuning (16 -> 32 MiB desktop / 8 -> 16 MiB LowMemoryMode).
	curWin := s.rxSessionWindow.Load()
	if curWin < s.maxAutoTuneSessionWin {
		s.rxSessWinEpochStartNs.CompareAndSwap(0, nowNs)
		eb := s.rxSessWinEpochBytes.Add(uint64(n))
		if eb >= uint64(curWin)/2 {
			startNs := s.rxSessWinEpochStartNs.Swap(nowNs)
			s.rxSessWinEpochBytes.Store(0)
			if startNs > 0 && nowNs-startNs <= 2*s.currentSRTTNs() && s.rxSlabBytes.Load() < s.maxSessionRxBytes/2 {
				nextWin := uint64(curWin) * 2
				if nextWin > uint64(s.maxAutoTuneSessionWin) {
					nextWin = uint64(s.maxAutoTuneSessionWin)
				}
				if uint32(nextWin) > curWin && s.rxSessionWindow.CompareAndSwap(curWin, uint32(nextWin)) {
					curWin = uint32(nextWin)
					s.sessWinSyncRetries.Store(2)
					s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
					s.wakeAckLoop()
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
					return
				}
			}
		}
	}

	adv := s.rxSessionAdvertised.Load()
	thresh := uint64(curWin) / 4
	if thresh < 32768 {
		thresh = 32768
	}
	if thresh > 1024*1024 {
		thresh = 1024 * 1024
	}
	if cur >= adv && cur-adv >= thresh {
		s.sessWinSyncRetries.Store(2)
		s.sessWinNextSyncNs.Store(nowNs + int64(250*time.Millisecond))
		s.wakeAckLoop()
		// CODE-P0-3: Advance rxSessionAdvertised ONLY when sendSessionWindowUpdate succeeds!
		if s.sendSessionWindowUpdate(cur) {
			atomicMaxUint64(&s.rxSessionAdvertised, cur)
		}
	}
}

func (s *Session) sendStreamWindowUpdate(streamID uint32, consumed uint64, win uint32) bool {
	if s.IsClosed() {
		return false
	}
	pay, pb := allocPooledPayload(12)
	binary.BigEndian.PutUint64(pay[0:8], consumed)
	binary.BigEndian.PutUint32(pay[8:12], win)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: streamID, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
		return false
	}
	if win > 0 {
		s.WindowUpdatesSent.Add(1)
	}
	return true
}

func (s *Session) sendSessionWindowUpdate(consumed uint64) bool {
	if s.IsClosed() {
		return false
	}
	pay, pb := allocPooledPayload(16)
	binary.BigEndian.PutUint64(pay[0:8], consumed)
	binary.BigEndian.PutUint32(pay[8:12], s.rxSessionWindow.Load())
	binary.BigEndian.PutUint32(pay[12:16], uint32(s.cfg.StreamReceiveWindow))
	f := muxFrame{cmd: cmdWindowUpdate, streamID: 0, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
		return false
	}
	s.WindowUpdatesSent.Add(1)
	return true
}

func (s *Session) sendSessionZeroWindowProbe() {
	if s.IsClosed() {
		return
	}
	pay, pb := allocPooledPayload(16)
	binary.BigEndian.PutUint64(pay[0:8], 0)
	binary.BigEndian.PutUint32(pay[8:12], 0) // win==0 sentinel: Zero-Window Probe (CODE-P0-3)
	binary.BigEndian.PutUint32(pay[12:16], 0)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: 0, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

func (s *Session) sendStreamZeroWindowProbe(streamID uint32) {
	if s.IsClosed() || streamID == 0 {
		return
	}
	pay, pb := allocPooledPayload(12)
	binary.BigEndian.PutUint64(pay[0:8], 0)
	binary.BigEndian.PutUint32(pay[8:12], 0) // win==0 sentinel: Zero-Window Probe (CODE-P0-3)
	f := muxFrame{cmd: cmdWindowUpdate, streamID: streamID, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

// dispatchControlFrame routes high-priority control frames (cmdWindowUpdate, cmdACK, cmdPONG, cmdPING, cmdRST)
// strictly into a leg's priority ctrlQueue (NEVER queued behind bulk data!).
func (s *Session) dispatchControlFrame(f muxFrame) bool {
	var cands [maxServerLegs]*activeLeg
	nCand := 0
	s.legMu.Lock()
	if len(s.legs) > 0 {
		s.rrCursor++
		start := int(s.rrCursor % uint64(len(s.legs)))
		// Healthy non-retiring, non-stalled legs first
		for i := 0; i < len(s.legs) && nCand < len(cands); i++ {
			cand := s.legs[(start+i)%len(s.legs)]
			if !cand.retiring.Load() && !cand.stalled.Load() {
				cands[nCand] = cand
				nCand++
			}
		}
		if nCand == 0 {
			cands[0] = s.legs[0]
			nCand = 1
		}
	}
	s.legMu.Unlock()
	for i := 0; i < nCand; i++ {
		if cands[i].tryEnqueueCtrl(f) {
			return true
		}
	}
	return false
}

func (s *Session) broadcastAllWindowUpdates() bool {
	allOK := true
	curSess := s.rxSessionConsumed.Load()
	if curSess > 0 || int(s.rxSessionWindow.Load()) != defaultSessionReceiveWindow {
		if s.sendSessionWindowUpdate(curSess) {
			atomicMaxUint64(&s.rxSessionAdvertised, curSess)
		} else {
			allOK = false
		}
	}
	s.stMu.Lock()
	type winSnap struct {
		st       *Stream
		id       uint32
		consumed uint64
		win      uint32
	}
	var snaps []winSnap
	for _, st := range s.streams {
		st.rxMu.Lock()
		if !st.rxClosed && (st.rxConsumed > 0 || st.rxWindow != defaultStreamReceiveWindow) {
			snaps = append(snaps, winSnap{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow})
		}
		st.rxMu.Unlock()
	}
	s.stMu.Unlock()
	for _, sn := range snaps {
		if s.sendStreamWindowUpdate(sn.id, sn.consumed, sn.win) {
			sn.st.rxMu.Lock()
			if sn.consumed > sn.st.rxLastAdvertised {
				sn.st.rxLastAdvertised = sn.consumed
			}
			sn.st.rxMu.Unlock()
		} else {
			allOK = false
		}
	}
	return allOK
}

func (s *Session) OpenStream() (*Stream, error) {
	return s.OpenStreamWithTarget("")
}

// OpenStreamWithTarget opens a logical stream using 0-RTT SYN_CONNECT (and 3ms SYN+FirstData coalescing when enabled!).
func (s *Session) OpenStreamWithTarget(target string) (*Stream, error) {
	if s.IsClosed() {
		return nil, io.ErrClosedPipe
	}
	s.stMu.Lock()
	if s.IsClosed() {
		s.stMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	id := s.nextStID
	s.nextStID += 2
	st := newStream(s, id, target, false)
	s.streams[id] = st
	s.activeStreamCount.Store(int32(len(s.streams)))
	s.stMu.Unlock()
	s.wakeAckLoop()
	s.wakeRTOLoop()

	if s.cfg.EnableSYNCoalesce && target != "" {
		st.txMu.Lock()
		st.synPending = true
		st.synTarget = target
		st.synTimer = time.AfterFunc(3*time.Millisecond, st.flushPendingSYN)
		st.txMu.Unlock()
	} else {
		st.txMu.Lock()
		sseq := st.txNextSeq
		st.txNextSeq++
		st.txMu.Unlock()
		var meta []byte
		if target != "" {
			meta = []byte(target)
		}
		if err := s.enqueueReliable(cmdSYN, id, sseq, meta, nil, st); err != nil {
			s.removeStream(id)
			st.closeLocal()
			return nil, err
		}
	}
	if s.cfg.EnableMaybenot {
		s.stepMaybenot(MaybenotEventStreamOpen, len(target))
	}
	return st, nil
}

func (s *Session) stepMaybenot(ev MaybenotEvent, payloadBytes int) {
	if !s.cfg.EnableMaybenot || s.maybenot == nil || s.coverReqCh == nil {
		return
	}
	sizes, n, delayUs := s.maybenot.OnEvent(ev, payloadBytes)
	for i := 0; i < n; i++ {
		d := delayUs
		if i > 0 {
			d = delayUs/2 + uint32(i*1500)
		}
		select {
		case s.coverReqCh <- coverReq{size: sizes[i], delayUs: d}:
		default:
			return
		}
	}
}

func (s *Session) maybenotLoop() {
	var timer *time.Timer
	for {
		select {
		case <-s.closed:
			if timer != nil {
				timer.Stop()
			}
			return
		case req := <-s.coverReqCh:
			if req.delayUs > 0 {
				d := time.Duration(req.delayUs) * time.Microsecond
				if timer == nil {
					timer = time.NewTimer(d)
				} else {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(d)
				}
				select {
				case <-s.closed:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			s.legMu.Lock()
			var target *activeLeg
			if len(s.legs) > 0 {
				s.rrCursor++
				for i := 0; i < len(s.legs); i++ {
					cand := s.legs[(s.rrCursor+uint64(i))%uint64(len(s.legs))]
					if !cand.retiring.Load() && !cand.stalled.Load() {
						target = cand
						break
					}
				}
			}
			s.legMu.Unlock()
			if target == nil {
				continue
			}
			if err := target.hs.SendCoverCell(req.size); err == nil {
				s.CoverCellsSent.Add(1)
			}
		}
	}
}

func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.EOF
	}
}

func (s *Session) isLocalStreamID(id uint32) bool {
	if id == 0 {
		return false
	}
	return (id%2 == 0) == s.isServer
}

// recordClosedStreamLocked adds id to the bounded tombstone cache (cap + TTL) so late frames
// arriving after Stream.Close() are immediately released and dropped (MEM-P0-1).
// Caller MUST hold s.stMu.
func (s *Session) recordClosedStreamLocked(id uint32, nowUnix int64) {
	// Locally-initiated stream IDs missing from s.streams are already rejected unconditionally
	// by isLocalStreamID(), so tombstones only need to track peer-initiated stream IDs.
	if id == 0 || s.isLocalStreamID(id) || s.IsClosed() {
		return
	}
	if s.closedStreams == nil {
		s.closedStreams = make(map[uint32]int64, 64)
	}
	// Compact head lazily
	if s.closedRingHead > 1024 && s.closedRingHead*2 >= len(s.closedRing) {
		rem := copy(s.closedRing, s.closedRing[s.closedRingHead:])
		s.closedRing = s.closedRing[:rem]
		s.closedRingHead = 0
	}
	// Evict expired or over-cap tombstones from ring head
	for s.closedRingHead < len(s.closedRing) {
		ent := s.closedRing[s.closedRingHead]
		overCap := len(s.closedStreams) >= maxClosedStreamTombstones
		expired := nowUnix-ent.closedUnix >= closedStreamTTLSec
		if !overCap && !expired {
			break
		}
		s.closedRingHead++
		if ts, ok := s.closedStreams[ent.id]; ok && ts == ent.closedUnix {
			delete(s.closedStreams, ent.id)
			if !s.isLocalStreamID(ent.id) && ent.id > s.closedPeerFloor {
				s.closedPeerFloor = ent.id
			}
		}
	}
	if s.closedRingHead >= len(s.closedRing) {
		s.closedRing = s.closedRing[:0]
		s.closedRingHead = 0
	}
	s.closedStreams[id] = nowUnix
	s.closedRing = append(s.closedRing, closedStreamEntry{id: id, closedUnix: nowUnix})
}

// isStreamClosedLocked reports whether id has already been closed (caller MUST hold s.stMu).
func (s *Session) isStreamClosedLocked(id uint32) bool {
	if id == 0 {
		return true
	}
	if s.closedStreams != nil {
		if _, closed := s.closedStreams[id]; closed {
			return true
		}
	}
	if !s.isLocalStreamID(id) && id <= s.closedPeerFloor {
		return true
	}
	return false
}

func (s *Session) removeStream(id uint32) {
	nowUnix := time.Now().Unix()
	s.stMu.Lock()
	delete(s.streams, id)
	s.activeStreamCount.Store(int32(len(s.streams)))
	s.recordClosedStreamLocked(id, nowUnix)
	s.stMu.Unlock()
}

func (s *Session) lastContiguousRx() uint64 {
	return s.rxNextAtomic.Load()
}

func isP0PriorityFrame(f muxFrame) bool {
	return f.cmd == cmdSYN || f.cmd == cmdSYNData || f.earlyFlush || (f.cmd == cmdDATA && (f.streamSeq <= 3 || len(f.payload) <= 320))
}

func (s *Session) pushReliableLocked(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf) uint64 {
	return s.pushReliableLockedOpt(cmd, streamID, streamSeq, payload, pb, false, 0)
}

func (s *Session) pushReliableLockedOpt(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf, earlyFlush bool, decoyPadSize uint16) uint64 {
	seq := s.nextSeq
	f := muxFrame{
		cmd:          cmd,
		streamID:     streamID,
		streamSeq:    streamSeq,
		seq:          seq,
		payload:      payload,
		pb:           pb,
		earlyFlush:   earlyFlush,
		decoyPadSize: decoyPadSize,
	}
	s.nextSeq++
	// unacked owns 1 ref (without decoyPadSize so RTO replays never duplicate decoys);
	// pending queue retains a 2nd ref released after txLegLoop writes the frame!
	unackedFrame := f
	unackedFrame.decoyPadSize = 0
	s.unacked.push(unackedEntry{frame: unackedFrame})
	newUnacked := int32(s.unacked.len())
	s.unackedLen.Store(newUnacked)
	f.retain()
	if s.cfg.EnableSTORM && isP0PriorityFrame(f) {
		s.pendingP0.push(f)
	} else {
		s.pendingOut.push(f)
	}
	if cmd == cmdDATA || cmd == cmdSYNData || cmd == cmdSYN || cmd == cmdFIN {
		s.lastUserTrafficNs.Store(time.Now().UnixNano())
	}
	s.recentBytes.Add(int64(len(payload)))
	s.txCond.Broadcast()
	if newUnacked == 1 {
		s.wakeRTOLoop()
	}
	return seq
}

func (s *Session) waitReliableSlotLocked(st *Stream) error {
	for s.unacked.len() >= maxUnackedFrames && !s.IsClosed() {
		if st != nil {
			if st.txClosedAtomic.Load() {
				return io.ErrClosedPipe
			}
			if st.isWriteDeadlineExpired() {
				return os.ErrDeadlineExceeded
			}
		}
		s.txCond.Wait()
	}
	if s.IsClosed() {
		return io.ErrClosedPipe
	}
	if st != nil {
		if st.txClosedAtomic.Load() {
			return io.ErrClosedPipe
		}
		if st.isWriteDeadlineExpired() {
			return os.ErrDeadlineExceeded
		}
	}
	return nil
}

// enqueueReliableForStream atomically checks unacked capacity & WriteDeadline, allocates st.txNextSeq
// under strict lock order (s.txMu -> st.txMu), and pushes the frame so an expired deadline NEVER
// leaves a permanent txNextSeq gap (CODE-P1-02!).
func (s *Session) enqueueReliableForStream(st *Stream, cmd byte, payload []byte, pb *pooledBuf) error {
	return s.enqueueReliableForStreamOpt(st, cmd, payload, pb, false, 0)
}

func (s *Session) enqueueReliableForStreamOpt(st *Stream, cmd byte, payload []byte, pb *pooledBuf, earlyFlush bool, decoyPadSize uint16) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		pb.release()
		return err
	}
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		pb.release()
		return io.ErrClosedPipe
	}
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	st.txMu.Unlock()

	s.pushReliableLockedOpt(cmd, st.id, sseq, payload, pb, earlyFlush, decoyPadSize)
	s.txMu.Unlock()
	return nil
}

// enqueueStreamSYNData atomically coalesces cmdSYN + first payload under (s.txMu -> st.txMu)
// so WriteDeadline expiration NEVER clears synPending or leaves a txNextSeq gap (CODE-P1-02!).
func (s *Session) enqueueStreamSYNData(st *Stream, data []byte) (sent int, usedSYN bool, err error) {
	return s.enqueueStreamSYNDataOpt(st, data, false, 0)
}

func (s *Session) enqueueStreamSYNDataOpt(st *Stream, data []byte, earlyFlush bool, decoyPadSize uint16) (sent int, usedSYN bool, err error) {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		return 0, false, err
	}
	st.txMu.Lock()
	if st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return 0, false, io.ErrClosedPipe
	}
	if !st.synPending {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return 0, false, nil
	}
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	tb := []byte(st.synTarget)
	n := len(data)
	if n > maxMuxPayload-2-len(tb) {
		n = maxMuxPayload - 2 - len(tb)
	}
	pay, pb := allocPooledPayload(2 + len(tb) + n)
	binary.BigEndian.PutUint16(pay[:2], uint16(len(tb)))
	copy(pay[2:2+len(tb)], tb)
	copy(pay[2+len(tb):], data[:n])
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	st.txMu.Unlock()

	seq := s.pushReliableLockedOpt(cmdSYNData, st.id, sseq, pay, pb, earlyFlush, decoyPadSize)
	st.synSessionSeq.Store(seq)
	s.txMu.Unlock()
	return n, true, nil
}

// enqueueStreamPendingSYN flushes a timed-out synPending under (s.txMu -> st.txMu) so cmdSYN (sseq=1)
// is strictly ordered before any concurrent cmdDATA (sseq=2).
func (s *Session) enqueueStreamPendingSYN(st *Stream) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(nil); err != nil {
		s.txMu.Unlock()
		return err
	}
	st.txMu.Lock()
	if !st.synPending || st.txClosed {
		st.txMu.Unlock()
		s.txMu.Unlock()
		return nil
	}
	st.synPending = false
	if st.synTimer != nil {
		st.synTimer.Stop()
		st.synTimer = nil
	}
	sseq := st.txNextSeq
	st.txNextSeq++
	st.txSeqHint.Store(st.txNextSeq)
	target := st.synTarget
	st.txMu.Unlock()

	var meta []byte
	if target != "" {
		meta = []byte(target)
	}
	seq := s.pushReliableLocked(cmdSYN, st.id, sseq, meta, nil)
	st.synSessionSeq.Store(seq)
	s.txMu.Unlock()
	return nil
}

func (s *Session) enqueueReliable(cmd byte, streamID uint32, streamSeq uint32, payload []byte, pb *pooledBuf, st *Stream) error {
	s.txMu.Lock()
	if err := s.waitReliableSlotLocked(st); err != nil {
		s.txMu.Unlock()
		pb.release()
		return err
	}
	seq := s.pushReliableLocked(cmd, streamID, streamSeq, payload, pb)
	if st != nil && (cmd == cmdSYN || cmd == cmdSYNData) {
		st.synSessionSeq.Store(seq)
	}
	s.txMu.Unlock()
	return nil
}

type legAckDelta struct {
	legID       uint64
	count       int32
	bytes       int64
	sampleRTTUs int64
}

// processAck pops acknowledged entries from circular unackedRing (O(1), 0 backing-array shift!)
// and feeds per-leg ACK & BBRv3 delivery stats without holding txMu across legMu!
func (s *Session) processAck(ackSeq uint64) {
	if ackSeq == 0 || ackSeq <= s.lastPeerAck.Load() {
		return
	}
	nowNs := time.Now().UnixNano()
	var deltas [maxServerLegs]legAckDelta
	nDeltas := 0
	dropped := 0

	s.txMu.Lock()
	for s.unacked.len() > 0 {
		front := s.unacked.front()
		if front.frame.seq > ackSeq {
			break
		}
		e, _ := s.unacked.popFront()
		wireBytes := int64(muxHdrSize + len(e.frame.payload))
		e.frame.release()
		dropped++

		if e.legID != 0 {
			var rttUs int64
			if e.retransmits == 0 && e.firstSentNs > 0 && nowNs >= e.firstSentNs {
				rttUs = (nowNs - e.firstSentNs) / 1000
				if rttUs < 500 {
					rttUs = 500
				}
			}
			found := false
			for i := 0; i < nDeltas; i++ {
				if deltas[i].legID == e.legID {
					deltas[i].count++
					deltas[i].bytes += wireBytes
					if rttUs > 0 && (deltas[i].sampleRTTUs == 0 || rttUs < deltas[i].sampleRTTUs) {
						deltas[i].sampleRTTUs = rttUs
					}
					found = true
					break
				}
			}
			if !found && nDeltas < len(deltas) {
				deltas[nDeltas] = legAckDelta{legID: e.legID, count: 1, bytes: wireBytes, sampleRTTUs: rttUs}
				nDeltas++
			}
		}
	}
	if dropped > 0 {
		s.unackedLen.Store(int32(s.unacked.len()))
		for {
			old := s.lastPeerAck.Load()
			if ackSeq <= old || s.lastPeerAck.CompareAndSwap(old, ackSeq) {
				break
			}
		}
		s.txCond.Broadcast()
	}
	s.txMu.Unlock()

	if nDeltas > 0 {
		var banditLegs [maxServerLegs]*activeLeg
		nBandit := 0
		s.legMu.Lock()
		for i := 0; i < nDeltas; i++ {
			d := deltas[i]
			for _, al := range s.legs {
				if al.id == d.legID {
					al.onFramesAcked(d.count, d.bytes, d.sampleRTTUs, nowNs)
					if !s.wanBulkGate.Load() && al.bbr.MinRTTMeasured() && al.bbr.MinRTTUs() >= 15_000 {
						s.wanBulkGate.Store(true)
					}
					if d.sampleRTTUs > 0 && nowNs-al.lastBanditUpdateNs.Load() >= 2_000_000_000 {
						al.lastBanditUpdateNs.Store(nowNs)
						if nBandit < len(banditLegs) {
							banditLegs[nBandit] = al
							nBandit++
						}
					}
					break
				}
			}
		}
		s.legMu.Unlock()
		// Update LinUCB bandit passively from active data/ACK RTT samples (DPI-P0-1: zero idle PINGs needed!).
		for i := 0; i < nBandit; i++ {
			al := banditLegs[i]
			rttMs := float64(al.ewmaRTTUs.Load()) / 1000.0
			jitMs := float64(al.ewmaJitterUs.Load()) / 1000.0
			reward := 1.0/(1.0+rttMs/150.0+jitMs/100.0) - 0.1*float64(al.txQueueLen.Load())/float64(maxLegTxQueue)
			ctxVec := legContext(al)
			s.bandit.Update(al.id, ctxVec, reward)
			al.cachedBanditMilli.Store(int64(s.bandit.Score(al.id, ctxVec) * 1000.0))
		}
		// M-05: Wake txPumpLoop if it was waiting for BBRv3 bulk inflight capacity to free up!
		if s.bulkWaiting.Load() {
			s.txMu.Lock()
			s.txCond.Broadcast()
			s.txMu.Unlock()
		}
	}
}

func (s *Session) requeueUnackedLocked() {
	replayed := int64(s.unacked.len())
	if replayed == 0 {
		return
	}
	s.pendingOut.clearRelease()
	for i := 0; i < s.unacked.len(); i++ {
		e := s.unacked.at(i)
		f := e.frame
		f.avoidLegID = 0
		f.retain()
		s.pendingOut.push(f)
	}
	s.txCond.Broadcast()
	s.FramesReplayed.Add(replayed)
}

func (s *Session) AttachClientLeg(raw io.ReadWriteCloser, carrierName string) error {
	return s.attachClientLegMode(raw, carrierName, true, false)
}

func (s *Session) AddClientLeg(raw io.ReadWriteCloser, carrierName string, allowZeroRTT bool) error {
	return s.attachClientLegMode(raw, carrierName, false, allowZeroRTT)
}

func resolveLegCB(raw io.ReadWriteCloser, opts helix_crypto.Options) []byte {
	if len(opts.ChannelBinding) > 0 {
		return opts.ChannelBinding
	}
	if opts.ChannelBindingFunc != nil {
		if cb, err := opts.ChannelBindingFunc(raw); err == nil && len(cb) > 0 {
			return cb
		}
	}
	if p, ok := raw.(helix_crypto.ChannelBindingProvider); ok {
		if cb, err := p.HelixChannelBinding(); err == nil && len(cb) > 0 {
			return cb
		}
	}
	return nil
}

func encodeAttachV2(sid [16]byte, lastRx uint64, rxConsumed uint64, streamWin uint32, sessWin uint32, padLen int) []byte {
	return encodeAttachV2Auth(sid, lastRx, rxConsumed, streamWin, sessWin, padLen, false, [attachNonceLen]byte{}, [attachTagLen]byte{})
}

func encodeAttachV2Auth(
	sid [16]byte,
	lastRx uint64,
	rxConsumed uint64,
	streamWin uint32,
	sessWin uint32,
	padLen int,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
) []byte {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > maxAttachPadBytes {
		padLen = maxAttachPadBytes
	}
	extra := 0
	rawPadField := uint16(padLen)
	if hasAuth {
		extra = attachNonceLen + attachTagLen
		rawPadField |= attachV2FlagAuth
	}
	msg := make([]byte, 43+extra+padLen)
	msg[0] = opAttachV2
	copy(msg[1:17], sid[:])
	binary.BigEndian.PutUint64(msg[17:25], lastRx)
	binary.BigEndian.PutUint64(msg[25:33], rxConsumed)
	binary.BigEndian.PutUint32(msg[33:37], streamWin)
	binary.BigEndian.PutUint32(msg[37:41], sessWin)
	binary.BigEndian.PutUint16(msg[41:43], rawPadField)
	off := 43
	if hasAuth {
		copy(msg[off:off+attachNonceLen], attachNonce[:])
		off += attachNonceLen
		copy(msg[off:off+attachTagLen], attachTag[:])
		off += attachTagLen
	}
	if padLen > 0 {
		_, _ = rand.Read(msg[off:])
	}
	return msg
}

func encodeAttachOKV2(lastRx uint64, rxConsumed uint64, streamWin uint32, sessWin uint32, padLen int) []byte {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > maxAttachPadBytes {
		padLen = maxAttachPadBytes
	}
	rep := make([]byte, 27+padLen)
	rep[0] = opAttachOKV2
	binary.BigEndian.PutUint64(rep[1:9], lastRx)
	binary.BigEndian.PutUint64(rep[9:17], rxConsumed)
	binary.BigEndian.PutUint32(rep[17:21], streamWin)
	binary.BigEndian.PutUint32(rep[21:25], sessWin)
	binary.BigEndian.PutUint16(rep[25:27], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(rep[27:])
	}
	return rep
}

func decodeAttachOKV2Payload(b []byte) (peerAck, peerConsumed uint64, peerStreamWin, peerSessWin uint32, ok bool) {
	if len(b) < 27 || b[0] != opAttachOKV2 {
		return 0, 0, 0, 0, false
	}
	padLen := int(binary.BigEndian.Uint16(b[25:27]))
	if padLen > maxAttachPadBytes || len(b) < 27+padLen {
		return 0, 0, 0, 0, false
	}
	return binary.BigEndian.Uint64(b[1:9]),
		binary.BigEndian.Uint64(b[9:17]),
		binary.BigEndian.Uint32(b[17:21]),
		binary.BigEndian.Uint32(b[21:25]),
		true
}

func decodeAttachV2Payload(b []byte) (
	sid [16]byte,
	lastRx, rxConsumed uint64,
	streamWin, sessWin uint32,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
	ok bool,
) {
	if len(b) < 43 || b[0] != opAttachV2 {
		return sid, 0, 0, 0, 0, false, attachNonce, attachTag, false
	}
	rawPad := binary.BigEndian.Uint16(b[41:43])
	hasAuth = (rawPad & attachV2FlagAuth) != 0
	padLen := int(rawPad &^ attachV2FlagAuth)
	extra := 0
	if hasAuth {
		extra = attachNonceLen + attachTagLen
	}
	if padLen > maxAttachPadBytes || len(b) < 43+extra+padLen {
		return sid, 0, 0, 0, 0, false, attachNonce, attachTag, false
	}
	copy(sid[:], b[1:17])
	if hasAuth {
		copy(attachNonce[:], b[43:43+attachNonceLen])
		copy(attachTag[:], b[43+attachNonceLen:43+attachNonceLen+attachTagLen])
	}
	return sid,
		binary.BigEndian.Uint64(b[17:25]),
		binary.BigEndian.Uint64(b[25:33]),
		binary.BigEndian.Uint32(b[33:37]),
		binary.BigEndian.Uint32(b[37:41]),
		hasAuth,
		attachNonce,
		attachTag,
		true
}

func (s *Session) attachClientLegMode(raw io.ReadWriteCloser, carrierName string, replaceAll bool, allowZeroRTT bool) error {
	if s.IsClosed() {
		_ = raw.Close()
		return io.ErrClosedPipe
	}
	// Serialize client leg attach ratchets so concurrent dials (ensureTargetLegs / ephemRotatorLoop /
	// TriggerNetworkHandover) never race s.resSecret or emit conflicting 0-RTT legs.
	s.dialLegMu.Lock()
	defer s.dialLegMu.Unlock()
	if s.IsClosed() {
		_ = raw.Close()
		return io.ErrClosedPipe
	}

	s.legMu.Lock()
	hasRes := s.hasResSecret
	resSecret := s.resSecret
	legsSoFar := s.totalLegsEver
	hasMaster := s.hasSessionMaster
	masterSecret := s.sessionMaster
	s.legMu.Unlock()

	forceFull := s.forceFullHandshake.Swap(false)
	use0RTT := allowZeroRTT && !forceFull && hasRes && (legsSoFar%uint64(s.cfg.PQRefreshEvery) != 0)
	if use0RTT {
		hs, err := helix_crypto.ClientResume0RTT(raw, s.psk, s.ID, resSecret, s.opts)
		if err != nil {
			_ = raw.Close()
			return err
		}
		// v8.1.1: Do NOT optimistically overwrite s.resSecret before the server confirms the 0-RTT leg!
		// Hold nextRes on the activeLeg and commit it in rxLegLoop upon the first authenticated server frame;
		// if this leg dies with 0 RX frames (e.g. TSPU drop or 0-rtt auth/session reject), rxLegLoop sets
		// forceFullHandshake so the very next dial heals immediately in 1-RTT instead of 4x 0-RTT failures!
		pendingRes := hs.GetResumptionSecret()
		s.ZeroRTTResumes.Add(1)
		_ = s.registerLegWithPendingRes(hs, carrierName, true, 0, replaceAll, 60_000, pendingRes)
		return nil
	}

	t0 := time.Now()
	legCB := resolveLegCB(raw, s.opts)
	var attachNonce [attachNonceLen]byte
	var attachTag [attachTagLen]byte
	if hasMaster {
		if _, err := rand.Read(attachNonce[:]); err != nil {
			_ = raw.Close()
			return err
		}
		attachTag = helix_crypto.ComputeAttachTag(masterSecret, s.ID, attachNonce[:], legCB)
	}

	// DPI-P0-3 + M-19: Fold authenticated opAttachV2 directly into HLX8/HLC8 ClientHello
	// so there is ZERO standalone 2nd-RTT attach round-trip and secondary legs prove SessionMaster!
	hsOpts := s.opts
	if !hsOpts.DisableV6StreamHS {
		hsOpts.HandshakePayload = encodeAttachV2Auth(
			s.ID,
			s.lastContiguousRx(),
			s.rxSessionConsumed.Load(),
			uint32(s.cfg.StreamReceiveWindow),
			s.rxSessionWindow.Load(),
			0,
			hasMaster,
			attachNonce,
			attachTag,
		)
	}
	hs, err := helix_crypto.ClientHandshake(raw, s.psk, hsOpts)
	if err != nil {
		_ = raw.Close()
		return err
	}
	if s.IsClosed() {
		_ = hs.Close()
		return io.ErrClosedPipe
	}
	initRTTUs := time.Since(t0).Microseconds()

	var peerAck, peerConsumed uint64
	var peerStreamWin, peerSessWin uint32
	if rep := hs.PeerHandshakePayload(); len(rep) > 0 {
		if rep[0] == opAttachExpired {
			_ = hs.Close()
			s.sessionExpired.Store(true)
			_ = s.Close()
			return ErrSessionExpired
		}
		var ok bool
		peerAck, peerConsumed, peerStreamWin, peerSessWin, ok = decodeAttachOKV2Payload(rep)
		if !ok {
			_ = hs.Close()
			return fmt.Errorf("conflux bad folded attach reply (len=%d)", len(rep))
		}
	} else {
		// Fallback wire opAttachV2 (43B [+ 48B auth] + stochastic pad) when non-HLX8 handshake is used.
		padLen := sampleAttachPadLen(true, s.opts.DisableCellQuantize)
		wireCB := hs.ChannelBinding()
		if len(wireCB) == 0 {
			wireCB = legCB
		}
		if hasMaster {
			if _, err := rand.Read(attachNonce[:]); err != nil {
				_ = hs.Close()
				return err
			}
			attachTag = helix_crypto.ComputeAttachTag(masterSecret, s.ID, attachNonce[:], wireCB)
		}
		attachMsg := encodeAttachV2Auth(
			s.ID,
			s.lastContiguousRx(),
			s.rxSessionConsumed.Load(),
			uint32(s.cfg.StreamReceiveWindow),
			s.rxSessionWindow.Load(),
			padLen,
			hasMaster,
			attachNonce,
			attachTag,
		)
		if _, err := hs.Write(attachMsg); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach write: %w", err)
		}
		// opAttachOKV2 (27B + pad): [1B op][8B lastRx][8B rxConsumed][4B streamRxWin][4B sessionRxWin][2B padLen][pad]
		// or opAttachExpired (1B): [0xA5]
		var opRep [1]byte
		if _, err := io.ReadFull(hs, opRep[:]); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply: %w", err)
		}
		if opRep[0] == opAttachExpired {
			_ = hs.Close()
			s.sessionExpired.Store(true)
			_ = s.Close()
			return ErrSessionExpired
		}
		if opRep[0] != opAttachOKV2 {
			_ = hs.Close()
			return fmt.Errorf("conflux bad attach reply 0x%x", opRep[0])
		}
		var repHdr [26]byte
		if _, err := io.ReadFull(hs, repHdr[:]); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply body: %w", err)
		}
		repPadLen := int(binary.BigEndian.Uint16(repHdr[24:26]))
		if repPadLen > maxAttachPadBytes {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply pad too large: %d", repPadLen)
		}
		if repPadLen > 0 {
			var discard [maxAttachPadBytes]byte
			if _, err := io.ReadFull(hs, discard[:repPadLen]); err != nil {
				_ = hs.Close()
				return fmt.Errorf("conflux attach reply pad: %w", err)
			}
		}
		peerAck = binary.BigEndian.Uint64(repHdr[0:8])
		peerConsumed = binary.BigEndian.Uint64(repHdr[8:16])
		peerStreamWin = binary.BigEndian.Uint32(repHdr[16:20])
		peerSessWin = binary.BigEndian.Uint32(repHdr[20:24])
	}
	// v8.1.1 Safety guard for older servers without opAttachExpired: if this returning session
	// already exchanged frames (lastPeerAck>0 or rxNext>0) yet the server reports zero state
	// (peerAck==0 && peerConsumed==0), the server evicted/restarted this SID -> auto-reset
	// immediately instead of entering a permanent sequence-number deadlock!
	if hasMaster && peerAck == 0 && peerConsumed == 0 && (s.lastPeerAck.Load() > 0 || s.rxNextAtomic.Load() > 0) {
		_ = hs.Close()
		s.sessionExpired.Store(true)
		_ = s.Close()
		return ErrSessionExpired
	}
	if peerStreamWin >= minReceiveWindow && peerSessWin >= minReceiveWindow {
		s.onPeerSessionWindowUpdate(peerConsumed, peerSessWin, peerStreamWin)
	}

	newRes := hs.GetResumptionSecret()
	newMaster := hs.GetSessionMaster()
	if newMaster == ([32]byte{}) {
		newMaster = newRes
	}
	s.legMu.Lock()
	s.setResSecretLocked(newRes)
	if newMaster != ([32]byte{}) {
		if s.hasSessionMaster && s.sessionMaster != newMaster {
			s.prevSessionMaster = s.sessionMaster
			s.hasPrevSessionMaster = true
		}
		s.sessionMaster = newMaster
		s.hasSessionMaster = true
	}
	master := s.sessionMaster
	s.legMu.Unlock()

	if s.maybenot != nil && s.maybenotReseeded.CompareAndSwap(false, true) {
		s.maybenot.Reseed(master, s.ID)
	}

	_ = s.registerLeg(hs, carrierName, false, peerAck, replaceAll, initRTTUs)
	return nil
}

func (s *Session) registerLeg(hs *helix_crypto.Stream, carrierName string, zeroRTT bool, peerAck uint64, replaceAll bool, initRTTUs int64) <-chan struct{} {
	return s.registerLegWithPendingRes(hs, carrierName, zeroRTT, peerAck, replaceAll, initRTTUs, [32]byte{})
}

func (s *Session) registerLegWithPendingRes(hs *helix_crypto.Stream, carrierName string, zeroRTT bool, peerAck uint64, replaceAll bool, initRTTUs int64, pendingRes [32]byte) <-chan struct{} {
	if peerAck > 0 {
		s.processAck(peerAck)
	}

	now := time.Now()
	var rotateAt time.Time
	if rotDur := s.xmux.NextRotateInterval(s.cfg.RotateInterval); rotDur > 0 {
		rotateAt = now.Add(rotDur)
	}

	hsMaster := hs.GetSessionMaster()
	s.legMu.Lock()
	// MEM-P0-2: Atomic check under legMu against Session.Close() -> 0 leaked legs/goroutines/sockets!
	if s.legsClosed || s.IsClosed() {
		s.legMu.Unlock()
		_ = hs.Close()
		done := make(chan struct{})
		close(done)
		return done
	}
	s.nextLegID++
	s.totalLegsEver++
	legNum := s.totalLegsEver
	if hsMaster != ([32]byte{}) && !s.hasSessionMaster {
		s.sessionMaster = hsMaster
		s.hasSessionMaster = true
	}
	master := s.sessionMaster

	al := newActiveLeg(s.nextLegID, hs, carrierName, zeroRTT, now, rotateAt, initRTTUs, s.isServer)
	if zeroRTT && pendingRes != ([32]byte{}) {
		al.pendingResSecret = pendingRes
		al.hasPendingRes.Store(true)
	}

	var toClose []*activeLeg
	wasEmpty := len(s.legs) == 0
	if replaceAll && len(s.legs) > 0 {
		toClose = append(toClose, s.legs...)
		s.legs = []*activeLeg{al}
		s.Handovers.Add(1)
	} else {
		if wasEmpty && legNum > 1 {
			s.Handovers.Add(1)
		}
		s.legs = append(s.legs, al)
		if al.bbr.MinRTTMeasured() && al.bbr.MinRTTUs() >= 15_000 {
			s.wanBulkGate.Store(true)
		}
		if s.isServer && len(s.legs) > maxServerLegs {
			toClose = append(toClose, s.legs[0])
			s.legs = s.legs[1:]
		}
	}
	curLegCount := len(s.legs)
	s.lastActiveUnix.Store(now.Unix())
	s.refreshHasLossyLocked()
	s.legCond.Broadcast()
	s.legMu.Unlock()

	// Stage 2: Rotate Ephemeral Maybenot-v2 machine pair deterministically via N27 seed on every new leg rotation!
	if s.maybenot != nil && legNum > 1 {
		s.maybenot.Rotate(master, s.ID)
	}

	for _, old := range toClose {
		s.bandit.Remove(old.id)
		old.closeDone()
		_ = old.hs.Close()
	}

	if wasEmpty || replaceAll {
		s.txMu.Lock()
		s.requeueUnackedLocked()
		s.txMu.Unlock()
	} else if s.bulkWaiting.Load() {
		s.txMu.Lock()
		s.txCond.Broadcast()
		s.txMu.Unlock()
	}

	go s.txLegLoop(al)
	go s.rxLegLoop(al)

	// v8.1.1: On secondary client 0-RTT legs (when >=1 confirmed leg already exists), send one
	// lightweight cmdPING so the server confirms the 0-RTT leg and we measure real RTT in 1 RTT
	// before UniProxy / LW-MTS steers traffic onto it!
	if zeroRTT && !s.isServer && curLegCount >= 2 {
		_ = s.sendLegPing(al, now)
	}

	// v8.1: Flush any queued CmdManifest / CmdUDPMigrate control extensions pushed during onSessionMaster!
	s.ctrlExtMu.Lock()
	pendingTx := s.pendingTxCtrlExt
	s.pendingTxCtrlExt = nil
	s.ctrlExtMu.Unlock()
	for _, pf := range pendingTx {
		_ = al.tryEnqueueCtrl(pf)
	}

	// Re-announce flow-control windows after handover/new leg so dropped window updates never stall!
	if legNum > 1 {
		if !s.broadcastAllWindowUpdates() {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
	return al.done
}

func (s *Session) refreshHasLossyLocked() {
	lossy := false
	for _, al := range s.legs {
		if !carrier.IsReliableTransportName(al.carrier) {
			lossy = true
			break
		}
	}
	s.hasLossyLeg.Store(lossy)
}

func (s *Session) maxLossyLegLossRate() float64 {
	s.legMu.Lock()
	maxRate := 0.0
	for _, al := range s.legs {
		if !carrier.IsReliableTransportName(al.carrier) {
			if r := al.bbr.LossRate(); r > maxRate {
				maxRate = r
			}
		}
	}
	s.legMu.Unlock()
	return maxRate
}

// triggerEnsureTargetLegs is the single-flight entry point replacing raw `go s.ensureTargetLegs()` calls (AUD-14).
func (s *Session) triggerEnsureTargetLegs() {
	if s.isServer || s.dialLeg == nil || s.IsClosed() {
		return
	}
	s.legMu.Lock()
	target := int(s.dynTargetLegs.Load())
	need := len(s.legs) < target && !s.ensuring && !s.IsClosed()
	if need {
		s.ensuring = true
	}
	s.legMu.Unlock()
	if need {
		go s.ensureTargetLegs()
	}
}

// TriggerNetworkHandover proactively dials a fresh physical leg and retires stale sockets
// on mobile Wi-Fi <-> LTE transitions. Single-flight / atomic-coalesced (AUD-14)!
func (s *Session) TriggerNetworkHandover() {
	if s.isServer || s.dialLeg == nil || s.IsClosed() {
		return
	}
	if !s.handoverRunning.CompareAndSwap(false, true) {
		s.handoverPending.Store(true)
		return
	}
	go func() {
		for {
			s.handoverPending.Store(false)
			if s.IsClosed() {
				s.handoverRunning.Store(false)
				return
			}
			s.legMu.Lock()
			oldIDs := make([]uint64, 0, len(s.legs))
			for _, al := range s.legs {
				al.retiring.Store(true)
				oldIDs = append(oldIDs, al.id)
			}
			s.legMu.Unlock()

			if err := s.dialAndAddLeg(false, true); err == nil {
				s.Handovers.Add(1)
				// Remove all old legs with broken=false so we requeue unacked EXACTLY ONCE (AUD-14)!
				for _, id := range oldIDs {
					s.removeLegNoRequeue(id)
				}
				s.txMu.Lock()
				s.requeueUnackedLocked()
				s.txMu.Unlock()
				s.triggerEnsureTargetLegs()
			} else {
				s.legMu.Lock()
				for _, id := range oldIDs {
					for _, al := range s.legs {
						if al.id == id {
							al.retiring.Store(false)
							break
						}
					}
				}
				s.legMu.Unlock()
			}

			if !s.handoverPending.Swap(false) {
				s.handoverRunning.Store(false)
				if !s.handoverPending.Load() || !s.handoverRunning.CompareAndSwap(false, true) {
					return
				}
			}
		}
	}()
}

func (s *Session) removeLegNoRequeue(legID uint64) {
	s.legMu.Lock()
	var removed *activeLeg
	for i, al := range s.legs {
		if al.id == legID {
			removed = al
			s.legs = append(s.legs[:i], s.legs[i+1:]...)
			break
		}
	}
	s.refreshHasLossyLocked()
	s.legMu.Unlock()

	if removed != nil {
		s.bandit.Remove(removed.id)
		removed.closeDone()
		_ = removed.hs.Close()
		s.wakeBulkTx()
		if !s.IsClosed() && (s.rxSessionConsumed.Load() > 0 || s.activeStreamCount.Load() > 0) {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
}

func (s *Session) removeLeg(legID uint64, broken bool) {
	s.legMu.Lock()
	var removed *activeLeg
	for i, al := range s.legs {
		if al.id == legID {
			removed = al
			s.legs = append(s.legs[:i], s.legs[i+1:]...)
			break
		}
	}
	s.refreshHasLossyLocked()
	target := int(s.dynTargetLegs.Load())
	needEnsure := !s.isServer && s.dialLeg != nil && len(s.legs) < target && !s.ensuring && !s.IsClosed()
	if needEnsure {
		s.ensuring = true
	}
	s.legMu.Unlock()

	if removed != nil {
		s.bandit.Remove(removed.id)
		removed.closeDone()
		_ = removed.hs.Close()
		if broken {
			s.txMu.Lock()
			s.requeueUnackedLocked()
			s.txMu.Unlock()
		} else {
			s.wakeBulkTx()
		}
		// CODE-P0-3: Any cmdWindowUpdate queued on the dying leg may be lost -> trigger window re-sync!
		if !s.IsClosed() && (s.rxSessionConsumed.Load() > 0 || s.activeStreamCount.Load() > 0) {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
	if needEnsure {
		go s.ensureTargetLegs()
	}
}

// drainAndRemoveLeg gracefully drains inflight & queued frames from a retiring leg (up to 2*RTT,
// capped at 500ms) before closing it, falling back to broken=true requeue if still busy (CODE-P2-03).
func (s *Session) drainAndRemoveLeg(al *activeLeg) {
	if al == nil {
		return
	}
	if al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0 {
		budget := time.Duration(al.ewmaRTTUs.Load()*2) * time.Microsecond
		if budget < 150*time.Millisecond {
			budget = 150 * time.Millisecond
		}
		if budget > 500*time.Millisecond {
			budget = 500 * time.Millisecond
		}
		deadline := time.Now().Add(budget)
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0 {
			if !time.Now().Before(deadline) {
				break
			}
			select {
			case <-s.closed:
				return
			case <-al.done:
				return
			case <-t.C:
			}
		}
	}
	if s.IsClosed() {
		return
	}
	stillBusy := al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0
	s.removeLeg(al.id, stillBusy)
}

func (s *Session) dialAndAddLeg(replaceAll bool, allowZeroRTT bool) error {
	// Anti-Siberian XMUX rate-limit check (never bypasses initial Leg 1 if session has 0 legs unless hard-limited)
	for {
		allowed, wait := s.xmux.AllowHandshake(time.Now())
		if allowed {
			break
		}
		select {
		case <-s.closed:
			return io.ErrClosedPipe
		case <-time.After(wait):
		}
	}
	raw, carrierName, err := s.dialLeg()
	if err != nil {
		return err
	}
	if err := s.attachClientLegMode(raw, carrierName, replaceAll, allowZeroRTT); err != nil {
		return err
	}
	s.xmux.OnDialSuccess()
	return nil
}

func (s *Session) ensureTargetLegs() {
	defer func() {
		s.legMu.Lock()
		s.ensuring = false
		s.legMu.Unlock()
	}()
	for !s.IsClosed() {
		target := int(s.dynTargetLegs.Load())
		s.legMu.Lock()
		cur := len(s.legs)
		s.legMu.Unlock()
		if cur >= target {
			return
		}
		// Anti-Siberian XMUX staggered ramp-up: when scaling legs 2..4 (cur >= 1), stagger by 1.5-6 s!
		// Emergency failover when cur == 0 dials IMMEDIATELY (0 delay) for < 3s StallBreaker recovery!
		if cur >= 1 && s.cfg.XMUX.Enabled {
			rampDelay := s.xmux.NextRampDelay()
			if rampDelay > 0 {
				select {
				case <-s.closed:
					return
				case <-time.After(rampDelay):
				}
				// Re-check target after stagger sleep in case load subsided!
				s.legMu.Lock()
				cur2 := len(s.legs)
				s.legMu.Unlock()
				if cur2 >= int(s.dynTargetLegs.Load()) {
					return
				}
			}
		}
		if err := s.dialAndAddLeg(false, true); err == nil {
			continue
		} else if errors.Is(err, ErrSessionExpired) {
			return
		}
		backoff := s.xmux.OnDialFailure()
		select {
		case <-s.closed:
			return
		case <-time.After(backoff):
		}
	}
}

// ephemRotatorLoop handles:
//  1. Anti-Siberian staggered 1 -> 2 -> 3 -> 4 leg scaling under real throughput demand (>128KB/s)
//  2. AUD-26 active idle contraction (4 -> 1) + frameRing/unackedRing capacity shrinking!
//  3. Proactive Ephem-Legs make-before-break rotation (jittered 90-240s, RotateBytes, XMUX cMaxReuseTimes)
func (s *Session) ephemRotatorLoop() {
	poll := 1 * time.Second
	if s.cfg.RotateInterval > 0 && !s.cfg.XMUX.Enabled && s.cfg.RotateInterval/3 < poll {
		poll = s.cfg.RotateInterval / 3
	}
	if s.cfg.IdleContractAfter > 0 && s.cfg.IdleContractAfter/3 < poll {
		poll = s.cfg.IdleContractAfter / 3
	}
	if poll < 50*time.Millisecond {
		poll = 50 * time.Millisecond
	}
	t := time.NewTicker(poll)
	defer t.Stop()

	var idleDur time.Duration
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			rb := s.recentBytes.Swap(0)
			// Normalize throughput demand to bytes/sec so short test poll intervals behave identically
			scaleThreshold := int64(512 * 1024)
			if poll < time.Second {
				scaleThreshold = max(int64(16*1024), int64(512*1024)*int64(poll)/int64(time.Second))
			}

			if rb >= scaleThreshold {
				idleDur = 0
				if s.cfg.MaxLegs > s.cfg.TargetLegs {
					curTarget := int(s.dynTargetLegs.Load())
					if curTarget < s.cfg.MaxLegs {
						// Anti-Siberian incremental step: +1 leg at a time instead of simultaneous 1->4 burst!
						nextTarget := curTarget + 1
						if !s.cfg.XMUX.Enabled {
							nextTarget = s.cfg.MaxLegs
						}
						s.dynTargetLegs.Store(int32(nextTarget))
						s.triggerEnsureTargetLegs()
					}
				}
			} else if rb < 16*1024 {
				idleDur += poll
				if idleDur >= s.cfg.IdleContractAfter {
					// AUD-26: Shrink dynTargetLegs back toward TargetLegs AND actively close excess legs!
					if int(s.dynTargetLegs.Load()) > s.cfg.TargetLegs {
						s.dynTargetLegs.Store(int32(s.cfg.TargetLegs))
					}
					var excessLeg *activeLeg
					s.legMu.Lock()
					target := int(s.dynTargetLegs.Load())
					if len(s.legs) > target {
						// Pick oldest non-retiring excess leg (keep freshest leg alive!)
						for _, al := range s.legs {
							if !al.retiring.Load() {
								al.retiring.Store(true)
								excessLeg = al
								break
							}
						}
					}
					s.legMu.Unlock()
					if excessLeg != nil {
						go s.drainAndRemoveLeg(excessLeg)
					}

					// AUD-26: Shrink idle frameRing & unackedRing capacity to reclaim Android RAM!
					s.txMu.Lock()
					s.pendingP0.shrinkIdle()
					s.pendingOut.shrinkIdle()
					s.unacked.shrinkIdle()
					s.txMu.Unlock()
				}
			} else {
				idleDur = 0
			}

			// Proactive Ephem-Legs rotation (timeUp || bytesUp || XMUX cMaxReuseTimes)
			s.legMu.Lock()
			var aged *activeLeg
			curLegs := len(s.legs)
			dynTarget := int(s.dynTargetLegs.Load())
			now := time.Now()
			for _, al := range s.legs {
				if al.retiring.Load() {
					continue
				}
				timeUp := !al.rotateAt.IsZero() && now.After(al.rotateAt)
				bytesUp := s.cfg.RotateBytes > 0 && al.txBytes.Load() >= s.cfg.RotateBytes
				reuseUp := s.cfg.XMUX.Enabled && s.cfg.XMUX.MaxReuseTimes > 0 && int(al.streamsUsed.Load()) >= s.cfg.XMUX.MaxReuseTimes
				if timeUp || bytesUp || reuseUp {
					aged = al
					al.retiring.Store(true)
					break
				}
			}
			s.legMu.Unlock()
			if aged == nil {
				continue
			}
			// AUD-26: if we already have more legs than dynTarget, retire aged leg gracefully WITHOUT dialing a replacement!
			if curLegs > dynTarget {
				go s.drainAndRemoveLeg(aged)
				continue
			}
			if err := s.dialAndAddLeg(false, true); err == nil {
				s.Rotations.Add(1)
				go s.drainAndRemoveLeg(aged)
			} else {
				aged.retiring.Store(false)
			}
		}
	}
}

// rtoWatchdogLoop implements:
//  1. AUD-05 + M-11: Multipath RTO / RACK-TLP retransmission timer (skips SACKed frames, disables useless
//     same-leg RTO when activeLegs <= 1 on reliable TCP, and sleeps completely when idle for Android battery!).
//  2. Stage 1 Req 5: Per-leg StallBreaker monitor (16 KB TSPU curtain detector, 1.5-2.5 s -> OnStall + failover < 3 s!).
func (s *Session) rtoWatchdogLoop() {
	poll := 100 * time.Millisecond
	if s.cfg.RTOMin/3 < poll {
		poll = s.cfg.RTOMin / 3
	}
	if s.cfg.StallTimeout/4 < poll {
		poll = s.cfg.StallTimeout / 4
	}
	if poll < 25*time.Millisecond {
		poll = 25 * time.Millisecond
	}
	t := time.NewTimer(poll)
	defer t.Stop()

	type lostInfo struct {
		legID  uint64
		payLen int
	}

	for {
		// M-11: Pause 100ms ticker completely when session is idle (0 streams, 0 unacked, 0 datagram flows, 0 blocked writers)!
		if s.unackedLen.Load() == 0 &&
			s.txSessWinBlocked.Load() == 0 &&
			s.txAnyStreamBlocked.Load() == 0 &&
			s.activeStreamCount.Load() == 0 &&
			s.activeDgramFlowCount.Load() == 0 {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			select {
			case <-s.closed:
				return
			case <-s.rtoWakeCh:
				t.Reset(poll)
			}
			continue
		}

		select {
		case <-s.closed:
			return
		case <-s.rtoWakeCh:
			continue
		case <-t.C:
			t.Reset(poll)
			s.RTOTickerWakeups.Add(1)
			nowNs := time.Now().UnixNano()

			// Compute current minRTT and healthy leg count across active legs.
			minRTTUs := int64(1 << 60)
			healthyLegs := 0
			s.legMu.Lock()
			legsSnap := make([]*activeLeg, len(s.legs))
			copy(legsSnap, s.legs)
			for _, al := range s.legs {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				healthyLegs++
				if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTTUs {
					minRTTUs = r
				}
			}
			s.legMu.Unlock()

			baseRTO := s.cfg.RTOMin
			if minRTTUs < int64(1<<60) {
				if rtt3 := time.Duration(minRTTUs*3) * time.Microsecond; rtt3 > baseRTO {
					baseRTO = rtt3
				}
			}
			if baseRTO > 1200*time.Millisecond {
				baseRTO = 1200 * time.Millisecond
			}

			// TLP (Tail Loss Probe, RFC 8985): max(2*minRTT, 1.5*minRTT + 15ms), capped at baseRTO.
			tlpDelay := baseRTO
			if minRTTUs < int64(1<<60) {
				d1 := time.Duration(minRTTUs*2) * time.Microsecond
				d2 := time.Duration(minRTTUs*3/2)*time.Microsecond + 15*time.Millisecond
				if d2 > d1 {
					d1 = d2
				}
				if d1 < tlpDelay && d1 >= 50*time.Millisecond {
					tlpDelay = d1
				}
			}

			// 1. AUD-05 + M-11 RTO / TLP Retransmission Scan:
			// Disable useless same-leg RTO when healthyLegs <= 1 on reliable TCP (outer TCP already handles retransmission;
			// StallBreaker / PONG watchdog handle dead/blackholed single legs!).
			allowRTO := healthyLegs >= 2 || s.hasLossyLeg.Load()
			var lostEvents [32]lostInfo
			nLost := 0
			retransmitted := 0
			var headLegID uint64

			s.txMu.Lock()
			if front := s.unacked.front(); front != nil {
				headLegID = front.legID
			}
			if allowRTO {
				scanLimit := s.unacked.len()
				if scanLimit > 32 {
					scanLimit = 32
				}
				tlpSentThisTick := false
				for i := 0; i < scanLimit; i++ {
					e := s.unacked.at(i)
					if e.sentAtNs == 0 || e.sacked {
						continue
					}
					shift := e.retransmits
					if shift > 2 {
						shift = 2
					}
					entryRTO := baseRTO << shift
					if entryRTO > 2500*time.Millisecond {
						entryRTO = 2500 * time.Millisecond
					}
					ageNs := nowNs - e.sentAtNs
					fireRTO := ageNs >= int64(entryRTO)
					fireTLP := !fireRTO && healthyLegs >= 2 && !tlpSentThisTick && !e.tlpSent && e.retransmits == 0 && ageNs >= int64(tlpDelay)
					if fireRTO || fireTLP {
						e.sentAtNs = nowNs
						if fireTLP {
							e.tlpSent = true
							tlpSentThisTick = true
						}
						if e.retransmits < 255 {
							e.retransmits++
						}
						if fireRTO && e.legID != 0 && nLost < len(lostEvents) {
							lostEvents[nLost] = lostInfo{legID: e.legID, payLen: len(e.frame.payload)}
							nLost++
						}
						rf := e.frame
						rf.avoidLegID = e.legID
						rf.retain()
						s.pendingP0.push(rf)
						retransmitted++
					}
				}
				if retransmitted > 0 {
					s.txCond.Broadcast()
				}
			}
			s.txMu.Unlock()

			if retransmitted > 0 {
				s.RTORetransmits.Add(int64(retransmitted))
				s.FramesReplayed.Add(int64(retransmitted))
			}
			if nLost > 0 {
				for i := 0; i < nLost; i++ {
					li := lostEvents[i]
					for _, al := range legsSnap {
						if al.id == li.legID {
							al.onFrameLost(li.payLen, nowNs)
							break
						}
					}
				}
			}

			// 1b. CODE-P0-3: Zero-Window Probe (ZWP) when a writer is blocked waiting for peer credit!
			// Emits 0 frames when idle; recovers dropped cmdWindowUpdate in ~300ms even under 100% control loss.
			if s.txSessWinBlocked.Load() > 0 {
				if prev := s.lastSessZWPProbeNs.Load(); nowNs-prev >= int64(300*time.Millisecond) {
					if s.lastSessZWPProbeNs.CompareAndSwap(prev, nowNs) {
						s.sendSessionZeroWindowProbe()
					}
				}
			}
			if s.txAnyStreamBlocked.Load() > 0 {
				if prev := s.lastStreamZWPProbeNs.Load(); nowNs-prev >= int64(300*time.Millisecond) {
					if s.lastStreamZWPProbeNs.CompareAndSwap(prev, nowNs) {
						var blockedIDs []uint32
						s.stMu.Lock()
						for id, st := range s.streams {
							if st.txWinBlocked.Load() > 0 {
								blockedIDs = append(blockedIDs, id)
							}
						}
						s.stMu.Unlock()
						for _, id := range blockedIDs {
							s.sendStreamZeroWindowProbe(id)
						}
					}
				}
			}

			// 2. Per-Leg StallBreaker Monitor (16 KB TSPU Curtain Detector!)
			if s.cfg.StallTimeout <= 0 {
				continue
			}
			for _, al := range legsSnap {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				inflight := al.inflightFrames.Load()
				if inflight <= 0 {
					continue
				}
				txB := al.txBytes.Load()
				if qb := al.txQueuedBytes.Load(); qb > txB {
					txB = qb
				}
				if txB < s.cfg.StallMinBytes {
					continue
				}
				firstUnacked := al.firstUnackedNs.Load()
				if firstUnacked == 0 {
					continue
				}
				stallSince := firstUnacked
				if prog := al.lastAckProgressNs.Load(); prog > stallSince {
					stallSince = prog
				}
				// CODE-P2-04: Scale StallTimeout with 4*ewmaRTT + queueDrainBudget to prevent
				// false positives on high-RTT/queued paths, and avoid cross-contaminating healthy legs
				// when cumulative ACK is held back by a different leg's missing seq!
				stallThresh := s.cfg.StallTimeout
				rttUs := al.ewmaRTTUs.Load()
				adaptive := time.Duration(rttUs*4) * time.Microsecond
				if qBytes := al.txQueueBytes.Load(); qBytes > 0 && al.txQueueLen.Load() > 4 {
					pacing := al.bbr.PacingBps()
					if pacing > 0 {
						qDrain := time.Duration(float64(qBytes) / float64(pacing) * float64(time.Second))
						if qDrain > 2*time.Second {
							qDrain = 2 * time.Second
						}
						adaptive += qDrain
					}
				}
				if adaptive > stallThresh {
					stallThresh = adaptive
				}
				stallDur := time.Duration(nowNs - stallSince)
				if stallDur < stallThresh {
					continue
				}
				if len(legsSnap) > 1 && headLegID != 0 && headLegID != al.id && nowNs-al.lastRxNs.Load() < int64(stallThresh) {
					continue
				}
				if !al.stalled.CompareAndSwap(false, true) {
					continue
				}
				al.retiring.Store(true)
				totalStalls := s.StallEvents.Add(1)
				ackedB := al.ackedBytes.Load()
				curtain := (txB >= s.cfg.StallMinBytes && txB <= s.cfg.StallMaxBytes*2) || (ackedB <= s.cfg.StallMaxBytes)
				ev := StallEvent{
					LegID:           al.id,
					Carrier:         al.carrier,
					TxBytes:         txB,
					InflightFrames:  int(inflight),
					StallDuration:   stallDur,
					CurtainDetected: curtain,
					TotalStalls:     totalStalls,
				}
				// Call OnStall synchronously (with NO locks held!) BEFORE removeLeg triggers replacement dial,
				// so core-pc-dev's escalation to desync/SNI switch takes effect immediately on the next dial!
				if s.cfg.OnStall != nil {
					s.cfg.OnStall(ev)
				}
				s.removeLeg(al.id, true)
			}
		}
	}
}

func (s *Session) sendLegPing(al *activeLeg, now time.Time) bool {
	padLen := 0
	if !s.opts.DisableCellQuantize {
		padLen = randIntRange(0, 48)
	}
	pay, pb := allocPooledPayload(8 + padLen)
	binary.BigEndian.PutUint64(pay[:8], uint64(now.UnixMicro()))
	if padLen > 0 {
		_, _ = rand.Read(pay[8:])
	}
	f := muxFrame{cmd: cmdPING, payload: pay, pb: pb}
	if !al.tryEnqueueCtrl(f) {
		f.release()
		return false
	}
	return true
}

// rttProbeLoop enforces the PONG watchdog strictly when unacked inflight traffic or an explicit
// active probe is outstanding, measures RTT passively from data/ACK frames during active transfers,
// and stays STRICTLY SILENT during idle periods (DPI-P0-1: zero 2.000s clockwork PING/PONG probes!).
func (s *Session) rttProbeLoop() {
	aggressiveWatchdog := s.cfg.PongTimeout < 4*time.Second
	nextPoll := func() time.Duration {
		if aggressiveWatchdog {
			lo := s.cfg.PongTimeout / 5
			hi := s.cfg.PongTimeout / 3
			if lo < 35*time.Millisecond {
				lo = 35 * time.Millisecond
			}
			if hi < 60*time.Millisecond {
				hi = 60 * time.Millisecond
			}
			return randDurationRange(lo, hi)
		}
		if s.isCompletelyIdle() {
			return randDurationRange(15*time.Second, 25*time.Second)
		}
		return randDurationRange(750*time.Millisecond, 1450*time.Millisecond)
	}

	t := time.NewTimer(nextPoll())
	defer t.Stop()
	nextMaybenotRotNs := time.Now().Add(randDurationRange(150*time.Second, 240*time.Second)).UnixNano()
	var lastRotTrafficNs int64

	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			t.Reset(nextPoll())
			now := time.Now()
			nowNs := now.UnixNano()

			// Rotate Maybenot-v2 drift machine only after randomized 150-240s intervals AND active traffic.
			if s.maybenot != nil && nowNs >= nextMaybenotRotNs {
				nextMaybenotRotNs = now.Add(randDurationRange(150*time.Second, 240*time.Second)).UnixNano()
				if curTraffic := s.lastUserTrafficNs.Load(); curTraffic > lastRotTrafficNs {
					lastRotTrafficNs = curTraffic
					s.legMu.Lock()
					master := s.sessionMaster
					s.legMu.Unlock()
					s.maybenot.Rotate(master, s.ID)
				}
			}
			if s.isServer {
				continue
			}

			s.legMu.Lock()
			legs := append([]*activeLeg(nil), s.legs...)
			s.legMu.Unlock()
			if len(legs) == 0 {
				continue
			}

			sessUnacked := s.unackedLen.Load()
			activeStreams := s.activeStreamCount.Load()

			for _, al := range legs {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				pongLimit := s.cfg.PongTimeout
				if pongLimit >= 4*time.Second {
					rttTerm := time.Duration(al.ewmaRTTUs.Load()*3)*time.Microsecond + 4*time.Second
					if rttTerm > pongLimit {
						pongLimit = rttTerm
					}
				}

				hasInflight := al.inflightFrames.Load() > 0 || sessUnacked > 0
				lastRx := al.lastRxNs.Load()

				if aggressiveWatchdog {
					// Explicit short PongTimeout (<4s): probe only while streams or inflight frames are active.
					if !hasInflight && activeStreams == 0 {
						al.probeSentNs.Store(0)
						continue
					}
					if sent := al.probeSentNs.Load(); sent > 0 && lastRx < sent && nowNs-sent >= int64(pongLimit) {
						if al.stalled.CompareAndSwap(false, true) {
							al.retiring.Store(true)
							s.removeLeg(al.id, true)
						}
						continue
					}
					probeGap := s.cfg.PongTimeout / 3
					if probeGap < 60*time.Millisecond {
						probeGap = 60 * time.Millisecond
					}
					if nowNs-lastRx >= int64(probeGap) {
						if s.sendLegPing(al, now) {
							al.probeSentNs.CompareAndSwap(0, nowNs)
						}
					}
					continue
				}

				// Production mode (PongTimeout >= 4s):
				// 1. Check watchdog ONLY if an explicit active probe is currently awaiting response!
				if sent := al.probeSentNs.Load(); sent > 0 {
					if lastRx >= sent {
						al.probeSentNs.Store(0)
					} else if nowNs-sent >= int64(pongLimit) {
						if al.stalled.CompareAndSwap(false, true) {
							al.retiring.Store(true)
							s.removeLeg(al.id, true)
						}
						continue
					}
				}

				// 2. When session has ZERO unacked inflight traffic -> STRICTLY IDLE SILENCE (>= 45-75s)!
				// Zero 2.000s clockwork PING/PONG probes (matches real idle browser HTTPS/H2: 0.00 dB FFT SNR!).
				if !hasInflight {
					if al.probeSentNs.Load() == 0 {
						nextKA := al.nextIdleKeepaliveNs.Load()
						if nextKA == 0 {
							al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
						} else if activeStreams > 0 && nowNs >= nextKA && nowNs-lastRx >= int64(idleKeepaliveMinDelay) {
							// Optional heavily jittered >=45-75s keepalive strictly when a long-lived stream is open.
							al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
							if s.sendLegPing(al, now) {
								al.probeSentNs.CompareAndSwap(0, nowNs)
							}
						}
					}
					continue
				}

				// 3. Unacked inflight traffic exists: measure RTT passively via data/ACK frames;
				// emit ONE active probe ONLY if peer has been silent for >= max(2.5s, 3*ewmaRTT) + jitter!
				activeGap := 2500 * time.Millisecond
				if rtt3 := time.Duration(al.ewmaRTTUs.Load()*3) * time.Microsecond; rtt3 > activeGap {
					activeGap = rtt3
				}
				if al.probeSentNs.Load() == 0 && nowNs-lastRx >= int64(activeGap) {
					if s.sendLegPing(al, now) {
						al.probeSentNs.CompareAndSwap(0, nowNs)
					}
				}
			}
		}
	}
}

// pickLegLWMTSSplitLocked performs Stage 2 LW-MTS probabilistic front-burst splitting across eligible
// active legs for the first K=20..40 frames of each new stream (streamSeq <= FrontSplitFrames).
// Caller MUST hold s.legMu.
func (s *Session) pickLegLWMTSSplitLocked(f muxFrame, minRTT int64) *activeLeg {
	if s.cfg.FrontSplitFrames <= 0 || f.streamID == 0 || f.streamSeq == 0 || int(f.streamSeq) > s.cfg.FrontSplitFrames {
		return nil
	}
	if len(s.legs) < 2 {
		return nil
	}

	var elig [maxServerLegs]*activeLeg
	var weights [maxServerLegs]float64
	nElig := 0
	sumW := 0.0

	// Guard against truly stalled/dead legs (>4x minRTT AND >100ms slower) while keeping
	// realistic heterogeneous pairs like 30ms vs 65ms (2.17x) fully eligible!
	maxAllowedRTT := minRTT * 4
	if minRTT+100_000 > maxAllowedRTT {
		maxAllowedRTT = minRTT + 100_000
	}

	for _, al := range s.legs {
		if nElig >= maxServerLegs {
			break
		}
		if al.retiring.Load() || al.stalled.Load() || isUnconfirmedZeroRTT(al) || al.txQueueLen.Load() >= maxLegTxQueue-8 {
			continue
		}
		rttUs := al.ewmaRTTUs.Load()
		if rttUs <= 0 {
			rttUs = 50_000
		}
		if rttUs > maxAllowedRTT {
			continue
		}
		rttMs := float64(rttUs) / 1000.0
		if rttMs < 1.0 {
			rttMs = 1.0
		}
		// Smooth inverse-sqrt-RTT weight: for 30ms vs 65ms gives leg2 share = 40.45% (dead-center of 30-50%!)
		w := 1.0 / math.Sqrt(rttMs)
		elig[nElig] = al
		weights[nElig] = w
		sumW += w
		nElig++
	}
	if nElig < 2 || sumW <= 0 {
		return nil
	}

	slot := &s.lwmtsSlots[f.streamID&63]
	if slot.streamID != f.streamID {
		slot.streamID = f.streamID
		slot.counts = [maxServerLegs]uint16{}
		slot.total = 0
		s.lwmtsBaseSeed += 0x9E3779B97F4A7C15
		slot.seed = s.lwmtsBaseSeed ^ uint64(f.streamID)*0xBF58476D1CE4E5B9
	}

	// Negative-correlation soft-deficit probabilistic draw:
	// Every single frame is drawn probabilistically from a crypto-seeded PRNG (anti-WF),
	// while tightly keeping 30-frame leg-2 share inside [30%..50%] with zero test flakiness!
	var adj [maxServerLegs]float64
	sumAdj := 0.0
	nextTotal := float64(slot.total + 1)
	for i := 0; i < nElig; i++ {
		p := weights[i] / sumW
		exp := p * nextTotal
		act := float64(slot.counts[i])
		factor := 1.0 + 0.85*(exp-act)
		if factor < 0.05 {
			factor = 0.05
		}
		a := weights[i] * factor
		adj[i] = a
		sumAdj += a
	}

	rng := splitmix64{state: slot.seed}
	u := (float64(rng.next()>>11) / float64(1<<53)) * sumAdj
	slot.seed = rng.state

	chosenIdx := nElig - 1
	acc := 0.0
	for i := 0; i < nElig; i++ {
		acc += adj[i]
		if u <= acc {
			chosenIdx = i
			break
		}
	}
	slot.counts[chosenIdx]++
	slot.total++
	return elig[chosenIdx]
}

func (s *Session) unackedSynLegID(streamID uint32) uint64 {
	if streamID == 0 {
		return 0
	}
	s.stMu.Lock()
	st := s.streams[streamID]
	s.stMu.Unlock()
	if st == nil {
		return 0
	}
	synSeq := st.synSessionSeq.Load()
	if synSeq == 0 || s.lastPeerAck.Load() >= synSeq {
		return 0
	}
	return st.synLegID.Load()
}

// pickLegBLEST combines RTO leg-avoidance + LW-MTS Front-Burst Splitting (streamSeq <= K) +
// Asymmetric Split-Path + BLEST/ECF RTT estimation + cached LinUCB + BBRv3 congestion penalty!
func (s *Session) pickLegBLEST(f muxFrame) *activeLeg {
	// M-07 multipath order guard: while a newly opened stream's cmdSYN/cmdSYNData is still unacked,
	// keep its initial cmdDATA on the same TCP leg so cmdDATA never overtakes cmdSYN across legs!
	var synPinLegID uint64
	if f.streamID != 0 && f.cmd != cmdSYN && f.cmd != cmdSYNData && f.avoidLegID == 0 {
		synPinLegID = s.unackedSynLegID(f.streamID)
	}

	s.legMu.Lock()
	defer s.legMu.Unlock()
	for len(s.legs) == 0 && !s.IsClosed() {
		s.legCond.Wait()
	}
	if s.IsClosed() || len(s.legs) == 0 {
		return nil
	}
	if len(s.legs) == 1 {
		return s.legs[0]
	}

	if synPinLegID != 0 {
		for _, cand := range s.legs {
			if cand.id == synPinLegID && !cand.retiring.Load() && !cand.stalled.Load() {
				return cand
			}
		}
	}

	// RTO retransmission: prefer an alternate healthy leg != f.avoidLegID!
	if f.avoidLegID != 0 {
		var bestAlt *activeLeg
		bestScore := -1e18
		for _, cand := range s.legs {
			if cand.id == f.avoidLegID || cand.retiring.Load() || cand.stalled.Load() {
				continue
			}
			qLen := float64(cand.txQueueLen.Load())
			rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
			pen := cand.bbr.congestionPenaltyMs(cand.inflightBytes.Load())
			score := -(rttMs + qLen*2.5 + pen)
			if score > bestScore {
				bestScore = score
				bestAlt = cand
			}
		}
		if bestAlt != nil {
			return bestAlt
		}
	}

	// Compute minRTT across non-retiring, non-stalled legs
	minRTT := int64(1 << 60)
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTT {
			minRTT = r
		}
	}
	if minRTT == int64(1<<60) {
		minRTT = 50_000
	}

	// Stage 2: LW-MTS Front-Burst Multipath Splitting (first K=20..40 frames of each new stream)
	if lwCand := s.pickLegLWMTSSplitLocked(f, minRTT); lwCand != nil {
		return lwCand
	}

	// v8.1 P1.1: UniProxy Unified Cross-Flow Multipath Scheduler (ACM CoNEXT 2026 Best Paper)
	// Isolates interactive/short flows from bulk queueing while striping bulk across unqueued BDP!
	if !s.cfg.DisableUniProxy {
		return s.pickLegUniProxyLocked(f)
	}

	// Asymmetric Split-Path for small control frames when LW-MTS is disabled or not applicable
	if s.cfg.EnableSplitPath && s.cfg.FrontSplitFrames == 0 && len(s.legs) >= 2 && (f.cmd == cmdSYN || f.cmd == cmdSYNData || (f.streamSeq <= 3 && len(f.payload) < 2048)) {
		idx := 0
		if s.isServer {
			idx = 1
		}
		cand := s.legs[idx]
		if !cand.retiring.Load() && !cand.stalled.Load() && cand.txQueueLen.Load() < maxLegTxQueue-8 && cand.ewmaRTTUs.Load() <= minRTT*18/10 {
			return cand
		}
	}

	// Bulk tail: Combined BLEST/ECF + cached 2s LinUCB + BBRv3 congestion headroom (0 locks, 0 allocs!)
	var best *activeLeg
	bestScore := -1e18
	n := len(s.legs)
	start := int(s.rrCursor % uint64(n))
	s.rrCursor++
	for off := 0; off < n; off++ {
		cand := s.legs[(start+off)%n]
		if cand.retiring.Load() || cand.stalled.Load() {
			continue
		}
		qLen := float64(cand.txQueueLen.Load())
		qBytes := cand.txQueueBytes.Load()
		inflight := cand.inflightBytes.Load()
		rttMs := float64(cand.ewmaRTTUs.Load()) / 1000.0
		bbrPen := cand.bbr.congestionPenaltyMs(inflight)
		if qCap := cand.bbr.LegQueueCapBytes(); qCap > 0 && qBytes >= qCap {
			bbrPen += 60.0
		}
		if infCap := cand.bbr.BulkInflightCapBytes(); infCap > 0 && inflight >= infCap {
			bbrPen += 60.0
		}
		qDrainMs := qLen * 2.5
		if qBytes > 0 {
			if paceBps := cand.bbr.PacingBps(); paceBps > 0 {
				estMs := (float64(qBytes) / float64(paceBps)) * 1000.0
				if estMs > qDrainMs {
					qDrainMs = estMs
				}
			}
		}
		blestEstMs := rttMs + qDrainMs + bbrPen
		ucb := float64(cand.cachedBanditMilli.Load()) / 1000.0
		score := -blestEstMs/100.0 + 0.35*ucb
		if score > bestScore {
			bestScore = score
			best = cand
		}
	}
	if best == nil {
		return s.legs[0]
	}
	return best
}

func (s *Session) pickAlternateLeg(excludeID uint64) *activeLeg {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) < 2 {
		return nil
	}
	var best *activeLeg
	var bestScore int64 = 1 << 62
	for _, al := range s.legs {
		if al.id == excludeID || al.retiring.Load() || al.stalled.Load() || al.txQueueLen.Load() >= maxLegTxQueue-16 {
			continue
		}
		score := al.ewmaRTTUs.Load() + int64(al.txQueueLen.Load())*2500
		if al.carrier == "quicstep" || al.carrier == "obscura" {
			score -= 15_000
		}
		if score < bestScore {
			bestScore = score
			best = al
		}
	}
	return best
}

// markDispatched binds a frame to its chosen leg for StallBreaker/inflight accounting.
// M-05: sentAtNs and firstSentNs are intentionally NOT stamped here — txLegLoop stamps them
// at actual leg write time so RTT samples exclude leg-queue wait time!
func (s *Session) markDispatched(seq uint64, chosen *activeLeg, payLen int) {
	if seq == 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	var prevLegID uint64

	s.txMu.Lock()
	if e := s.unacked.bySeq(seq); e != nil {
		if e.legID == 0 {
			e.legID = chosen.id
			chosen.onFrameDispatched(payLen, nowNs)
		} else if e.legID != chosen.id {
			prevLegID = e.legID
			e.legID = chosen.id
			chosen.onFrameDispatched(payLen, nowNs)
		}
	}
	s.txMu.Unlock()

	if prevLegID != 0 {
		s.legMu.Lock()
		for _, al := range s.legs {
			if al.id == prevLegID {
				al.onFrameReassignedAway(payLen)
				break
			}
		}
		s.legMu.Unlock()
	}
}

func (s *Session) markDispatchedBatch(frames []muxFrame, chosen *activeLeg) {
	nowNs := time.Now().UnixNano()
	type prevDelta struct {
		legID  uint64
		payLen int
	}
	var prevs [32]prevDelta
	nPrev := 0

	s.txMu.Lock()
	for i := range frames {
		seq := frames[i].seq
		if seq == 0 {
			continue
		}
		payLen := len(frames[i].payload)
		if e := s.unacked.bySeq(seq); e != nil {
			if e.legID == 0 {
				e.legID = chosen.id
				chosen.onFrameDispatched(payLen, nowNs)
			} else if e.legID != chosen.id {
				if nPrev < len(prevs) {
					prevs[nPrev] = prevDelta{legID: e.legID, payLen: payLen}
					nPrev++
				}
				e.legID = chosen.id
				chosen.onFrameDispatched(payLen, nowNs)
			}
		}
	}
	s.txMu.Unlock()

	if nPrev > 0 {
		s.legMu.Lock()
		for i := 0; i < nPrev; i++ {
			for _, al := range s.legs {
				if al.id == prevs[i].legID {
					al.onFrameReassignedAway(prevs[i].payLen)
					break
				}
			}
		}
		s.legMu.Unlock()
	}
}

func (s *Session) wakeBulkTx() {
	if s.bulkWaiting.Load() {
		s.txMu.Lock()
		s.bulkWaiting.Store(false)
		s.txCond.Broadcast()
		s.txMu.Unlock()
	}
}

// checkBulkCapacity reports whether at least one active leg has room below its BBRv3 bulk inflight,
// BDP leg-queue, and WAN pacing bounds (keeping excess backlog in session-level pendingOut so P0 & STORM work!).
// Also returns smallBatch=true on slow WAN links (<64 Mbit/s, e.g. LTE) so bulk releases 1 frame (~6ms) at a time
// instead of 48 KiB micro-bursts!
func (s *Session) checkBulkCapacity() (ready bool, waitDur time.Duration, smallBatch bool) {
	s.legMu.Lock()
	defer s.legMu.Unlock()
	if len(s.legs) == 0 {
		return true, 0, false // let pickLegBLEST wait for a leg
	}
	var nowNs int64
	anyHealthy := false
	var minWait time.Duration
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		anyHealthy = true
		inflight := al.inflightBytes.Load()
		qBytes := al.txQueueBytes.Load()
		if inflight > 0 && (inflight >= al.bbr.BulkInflightCapBytes() || qBytes >= al.bbr.LegQueueCapBytes()) {
			continue
		}
		if al.bbr.BwMeasured() && al.bbr.MinRTTUs() >= 15_000 {
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			paceBps := al.bbr.PacingBps()
			burstNs := int64(8 * time.Millisecond)
			if paceBps < 8*1024*1024 {
				smallBatch = true
				burstNs = int64(4 * time.Millisecond)
			}
			if nxt := al.pacingNextNs.Load(); nxt-nowNs > burstNs {
				w := time.Duration(nxt - nowNs - burstNs/2)
				if w < time.Millisecond {
					w = time.Millisecond
				}
				if w > 25*time.Millisecond {
					w = 25 * time.Millisecond
				}
				if minWait == 0 || w < minWait {
					minWait = w
				}
				continue
			}
		}
		return true, 0, smallBatch
	}
	if !anyHealthy {
		return true, 0, false
	}
	return false, minWait, smallBatch
}

func (s *Session) txPumpLoop() {
	var bulkBatch [32]muxFrame
	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			paceTimer.Stop()
		}
	}()
	for {
		var f muxFrame
		isP0 := false
		var bulkDepth int
		nb := 0

		for {
			s.txMu.Lock()
			for s.pendingP0.len() == 0 && s.pendingOut.len() == 0 && !s.IsClosed() {
				s.txCond.Wait()
			}
			if s.IsClosed() {
				s.txMu.Unlock()
				return
			}
			if s.pendingP0.len() > 0 {
				bulkDepth = s.pendingOut.len()
				f, _ = s.pendingP0.pop()
				isP0 = true
				s.txMu.Unlock()
				break
			}
			// Fast path on loopback/LAN (<15ms RTT): pop bulk batch immediately under the already-held txMu!
			if !s.wanBulkGate.Load() {
				batchBytes := 0
				for nb < len(bulkBatch) && s.pendingOut.len() > 0 && s.pendingP0.len() == 0 {
					cand, _ := s.pendingOut.pop()
					bulkBatch[nb] = cand
					nb++
					batchBytes += len(cand.payload)
					if cand.cmd == cmdSYN || cand.cmd == cmdSYNData || cand.earlyFlush || batchBytes >= 48*1024 {
						break
					}
				}
				bulkDepth = s.pendingOut.len()
				isP0 = false
				s.txMu.Unlock()
				break
			}
			// WAN (>=15ms RTT): verify BBRv3 bulk capacity & WAN pacing WITHOUT nesting legMu inside txMu!
			s.bulkWaiting.Store(true)
			s.txMu.Unlock()

			ready, waitDur, smallBatch := s.checkBulkCapacity()
			if ready {
				s.txMu.Lock()
				s.bulkWaiting.Store(false)
				if s.IsClosed() {
					s.txMu.Unlock()
					return
				}
				if s.pendingP0.len() > 0 {
					bulkDepth = s.pendingOut.len()
					f, _ = s.pendingP0.pop()
					isP0 = true
					s.txMu.Unlock()
					break
				}
				if s.pendingOut.len() > 0 {
					maxFrames := len(bulkBatch)
					maxBytes := 48 * 1024
					if smallBatch {
						maxFrames = 1
						maxBytes = maxMuxPayload
					}
					batchBytes := 0
					for nb < maxFrames && s.pendingOut.len() > 0 && s.pendingP0.len() == 0 {
						cand, _ := s.pendingOut.pop()
						bulkBatch[nb] = cand
						nb++
						batchBytes += len(cand.payload)
						if cand.cmd == cmdSYN || cand.cmd == cmdSYNData || cand.earlyFlush || batchBytes >= maxBytes {
							break
						}
					}
					bulkDepth = s.pendingOut.len()
					isP0 = false
					s.txMu.Unlock()
					break
				}
				s.txMu.Unlock()
				continue
			}

			s.txMu.Lock()
			if s.IsClosed() {
				s.bulkWaiting.Store(false)
				s.txMu.Unlock()
				return
			}
			if s.pendingP0.len() == 0 && s.bulkWaiting.Load() {
				if waitDur > 0 {
					if paceTimer == nil {
						paceTimer = time.AfterFunc(waitDur, func() {
							s.wakeBulkTx()
						})
					} else {
						paceTimer.Reset(waitDur)
					}
				}
				s.txCond.Wait()
				if paceTimer != nil {
					paceTimer.Stop()
				}
			}
			s.bulkWaiting.Store(false)
			s.txMu.Unlock()
		}

		// Fast batched bulk dispatch path (eliminates 6x/frame lock churn & 1-frame WSASend stalls on 1400B writes!):
		if !isP0 && nb > 0 {
			lossy := s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load()
			if nb > 1 && !lossy {
				// Fast check: if all frames in the batch have no SYN/earlyFlush and route to 1 healthy leg,
				// mark & enqueue the ENTIRE batch under 1 txMu + 1 leg.txMu + 1 Signal!
				canCoalesce := true
				for i := 0; i < nb; i++ {
					if bulkBatch[i].cmd == cmdSYN || bulkBatch[i].cmd == cmdSYNData || bulkBatch[i].earlyFlush {
						canCoalesce = false
						break
					}
				}
				if canCoalesce {
					var sameLeg *activeLeg
					allSame := true
					for i := 0; i < nb; i++ {
						al := s.pickLegBLEST(bulkBatch[i])
						if al == nil {
							for j := 0; j < nb; j++ {
								bulkBatch[j].release()
								bulkBatch[j] = muxFrame{}
							}
							return
						}
						if i == 0 {
							sameLeg = al
						} else if al != sameLeg {
							allSame = false
							break
						}
					}
					if allSame && sameLeg != nil {
						var totPay int
						var totWire int64
						for i := 0; i < nb; i++ {
							totPay += len(bulkBatch[i].payload)
							totWire += int64(muxHdrSize + len(bulkBatch[i].payload))
						}
						for {
							s.markDispatchedBatch(bulkBatch[:nb], sameLeg)
							if sameLeg.enqueueBatchBlocking(bulkBatch[:nb]) {
								sameLeg.onBulkPaced(totWire, time.Now().UnixNano())
								if s.cfg.EnableMaybenot && totPay > 0 {
									s.stepMaybenot(MaybenotEventNormalSent, totPay)
								}
								for i := 0; i < nb; i++ {
									bulkBatch[i] = muxFrame{}
								}
								break
							}
							if s.IsClosed() {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								return
							}
							sameLeg = s.pickLegBLEST(bulkBatch[0])
							if sameLeg == nil {
								for i := 0; i < nb; i++ {
									bulkBatch[i].release()
									bulkBatch[i] = muxFrame{}
								}
								return
							}
						}
						continue
					}
				}
			}

			// General per-frame bulk dispatch (single frame, multipath split, SYN, or lossy RLNC carrier):
			for idx := 0; idx < nb; idx++ {
				bf := bulkBatch[idx]
				bulkBatch[idx] = muxFrame{}
				if !s.dispatchOnePumpFrame(bf, false, bulkDepth) {
					for j := idx + 1; j < nb; j++ {
						bulkBatch[j].release()
						bulkBatch[j] = muxFrame{}
					}
					return
				}
			}
			continue
		}

		// P0 single-frame instant dispatch (strict preemption + STORM mirror):
		if !s.dispatchOnePumpFrame(f, isP0, bulkDepth) {
			return
		}
	}
}

func (s *Session) dispatchOnePumpFrame(f muxFrame, isP0 bool, bulkDepth int) bool {
	payLen := len(f.payload)
	frameSeq := f.seq
	isNewStream := f.cmd == cmdSYN || f.cmd == cmdSYNData
	streamID := f.streamID

	// Stage 2 Adaptive Sliding-Window RLNC:
	// 0% FEC on reliable TCP/HTTPS or when loss < 0.3%; ramps 1/16 -> 1/8 -> 1/4 only under real loss!
	var parities [][]byte
	if s.cfg.EnableCrossPathRLNC && s.hasLossyLeg.Load() {
		emitEvery := AdaptiveRLNCEmitInterval(true, s.maxLossyLegLossRate())
		if emitEvery > 0 {
			parities = s.rlncEnc.ObserveWithInterval(f, emitEvery, 1)
		}
	}

	// Capture P0 mirror eligibility before dispatching f (txLegLoop releases f after writing!)
	wantMirror := s.cfg.EnableSTORM && isP0 && bulkDepth > 8 && payLen <= 512
	var mirrorCopy muxFrame
	if wantMirror {
		mirrorCopy = f
		mirrorCopy.decoyPadSize = 0
		mirrorCopy.retain()
	}

	var chosen *activeLeg
	for {
		al := s.pickLegBLEST(f)
		if al == nil {
			f.release()
			if wantMirror {
				mirrorCopy.release()
			}
			return false
		}
		// Mark dispatched BEFORE enqueue so StallBreaker catches blocked-write stalls too!
		s.markDispatched(frameSeq, al, payLen)
		if isNewStream && streamID != 0 {
			s.stMu.Lock()
			if st := s.streams[streamID]; st != nil {
				st.synLegID.Store(al.id)
			}
			s.stMu.Unlock()
		}
		if al.enqueueBlocking(f) {
			chosen = al
			if !isP0 {
				al.onBulkPaced(int64(muxHdrSize+payLen), time.Now().UnixNano())
			}
			if isNewStream {
				al.streamsUsed.Add(1)
			}
			break
		}
		// Leg closed concurrently -> loop and pick another leg!
		if s.IsClosed() {
			f.release()
			if wantMirror {
				mirrorCopy.release()
			}
			return false
		}
	}

	// Step Maybenot-v2 / DAITA v2 machine on dispatched normal data (0 allocs!)
	if s.cfg.EnableMaybenot && payLen > 0 {
		s.stepMaybenot(MaybenotEventNormalSent, payLen)
	}

	if wantMirror {
		if chosen != nil {
			if alt := s.pickAlternateLeg(chosen.id); alt != nil {
				if alt.tryEnqueue(mirrorCopy) {
					s.STORMP0Mirrored.Add(1)
				} else {
					mirrorCopy.release()
				}
			} else {
				mirrorCopy.release()
			}
		} else {
			mirrorCopy.release()
		}
	}
	if len(parities) > 0 && chosen != nil {
		if alt := s.pickAlternateLeg(chosen.id); alt != nil {
			for _, pData := range parities {
				_ = alt.tryEnqueue(muxFrame{cmd: cmdParity, payload: pData})
			}
		}
	}
	return true
}

func (s *Session) txLegLoop(al *activeLeg) {
	defer al.closeTx()
	var batch [32]muxFrame
	const maxCorkBytes = 48 * 1024
	for {
		n := al.popBatch(batch[:])
		if n == 0 {
			return
		}
		s.wakeBulkTx()

		sentData := false
		corked := false
		corkedBytes := 0
		ensureCork := func() {
			if !corked {
				al.hs.BeginBatch()
				corked = true
				corkedBytes = 0
			}
		}
		endCork := func() error {
			corkedBytes = 0
			if corked {
				corked = false
				return al.hs.FlushBatch()
			}
			return al.hs.Flush()
		}

		for n > 0 {
			// M-05: Stamp sentAtNs / firstSentNs at ACTUAL leg write time (ONE lock per batch!)
			nowNs := time.Now().UnixNano()
			hasReliable := false
			for i := 0; i < n; i++ {
				if batch[i].seq != 0 {
					hasReliable = true
					break
				}
			}
			if hasReliable {
				s.txMu.Lock()
				for i := 0; i < n; i++ {
					if seq := batch[i].seq; seq != 0 {
						if e := s.unacked.bySeq(seq); e != nil {
							e.sentAtNs = nowNs
							if e.firstSentNs == 0 {
								e.firstSentNs = nowNs
							}
							e.legID = al.id
						}
					}
				}
				s.txMu.Unlock()
			}

			for i := 0; i < n; i++ {
				f := batch[i]
				batch[i] = muxFrame{}

				// M-10 TX AQM: Drop stale outgoing cmdDATAGRAM frames older than 200ms!
				if f.cmd == cmdDATAGRAM && f.enqueuedAtNs > 0 && nowNs-f.enqueuedAtNs > int64(dgramTxAQMMaxAge) {
					f.release()
					s.DatagramsDroppedAQM.Add(1)
					continue
				}

				s.ackDirty.Store(false)
				payLen := len(f.payload)
				if f.cmd == cmdDATA || f.cmd == cmdSYNData {
					sentData = true
				}
				earlyFlush := f.earlyFlush && f.cmd != cmdDATAGRAM
				decoyPad := int(f.decoyPadSize)
				var err error
				if earlyFlush {
					// M-03 + Item 3: Flush any prior corked frames first so early-stream opening cells
					// emit as distinct outer TLS 1.3 records with shapeEarly=true!
					if err = endCork(); err == nil {
						if err = writeMuxFrameBufferedEarly(al.hs, f, s.lastContiguousRx(), true); err == nil {
							err = al.hs.Flush()
						}
					}
				} else {
					// M-03 + M-11: Steady-state bulk, control, and cmdDATAGRAM use shapeEarly=false
					// inside a BeginBatch/FlushBatch corking scope to minimize WSASend/write syscalls!
					ensureCork()
					err = writeMuxFrameBufferedEarly(al.hs, f, s.lastContiguousRx(), false)
					corkedBytes += muxHdrSize + payLen
				}
				f.release()
				if err != nil {
					if corked {
						_ = al.hs.FlushBatch()
						corked = false
					}
					for j := i + 1; j < n; j++ {
						batch[j].release()
						batch[j] = muxFrame{}
					}
					s.removeLeg(al.id, true)
					return
				}
				al.txBytes.Add(int64(muxHdrSize + payLen))
				al.txFrames.Add(1)
				if decoyPad > 0 {
					allowDecoy := true
					if m := al.hs.Morpher(); m != nil && s.cfg.StealthProfile != StealthProfileDAITAMax {
						ms := m.Stats()
						// Strictly enforce <= 15% BWO ceiling on steady-state sessions (> 16 KiB)
						// while always permitting lightweight opening decoys on the first 16 KiB.
						if ms.PayloadBytes >= 16*1024 {
							projBWO := float64(ms.WireBytes+int64(decoyPad)-ms.PayloadBytes) / float64(ms.PayloadBytes)
							if projBWO > 0.135 {
								allowDecoy = false
							}
						}
					}
					if allowDecoy {
						if err = endCork(); err != nil {
							for j := i + 1; j < n; j++ {
								batch[j].release()
								batch[j] = muxFrame{}
							}
							s.removeLeg(al.id, true)
							return
						}
						if cerr := al.hs.SendCoverCell(decoyPad); cerr != nil {
							for j := i + 1; j < n; j++ {
								batch[j].release()
								batch[j] = muxFrame{}
							}
							s.removeLeg(al.id, true)
							return
						}
						s.CoverCellsSent.Add(1)
					}
				}
			}

			// M-11: Opportunistically drain already-queued frames into the SAME BeginBatch/FlushBatch
			// cork window up to 48 KiB (0 added latency when idle/interactive; cuts WSASend 4x-8x on 1400B bulk!).
			if corked && corkedBytes < maxCorkBytes && al.hasPendingTx() {
				n = al.tryPopBatch(batch[:])
				if n > 0 {
					s.wakeBulkTx()
					continue
				}
			}
			break
		}
		if err := endCork(); err != nil {
			s.removeLeg(al.id, true)
			return
		}
		s.PQEpochs.Store(al.hs.TxEpochCur.Load())
		if spqrEp := al.hs.SPQREpochs.Load(); spqrEp > s.SPQREpochs.Load() {
			s.SPQREpochs.Store(spqrEp)
			if s.isServer || !al.zeroRTT || al.confirmedRx.Load() {
				if nextRes := al.hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
					s.legMu.Lock()
					s.setResSecretLocked(nextRes)
					s.legMu.Unlock()
				}
			}
		}

		// AUD-15: Server-side lazy prekey trickle — emit 1 prekey ONLY after initial >2.5-5s handshake prefix
		// inside regular morphed cmdDATA traffic (ZERO startup burst of 4 prekeys!).
		if s.isServer && sentData && s.opts.PrekeyStore != nil && al.prekeysSent.Load() < 2 {
			readyAt := al.prekeyReadyAtNs.Load()
			now := time.Now()
			if readyAt > 0 && now.UnixNano() > readyAt {
				al.prekeyReadyAtNs.Store(now.Add(randDurationRange(4*time.Second, 8*time.Second)).UnixNano())
				if batchPK, berr := s.opts.PrekeyStore.MintBatchForSession(s.ID, 1); berr == nil && len(batchPK) > 0 {
					if err := al.hs.SendPrekeys(batchPK); err == nil {
						al.prekeysSent.Add(1)
					}
				}
			}
		}
	}
}

type sackBlock struct {
	startOff uint32
	endOff   uint32
}

// buildSACKPayload constructs up to maxSACKBlocks compact relative-offset SACK ranges
// when out-of-order frames exist in s.rxSeen (0 bytes when strictly in-order!).
func (s *Session) buildSACKPayload() ([]byte, *pooledBuf) {
	s.rxMu.Lock()
	if len(s.rxSeen) == 0 {
		s.rxMu.Unlock()
		return nil, nil
	}
	cumAck := s.rxNext - 1
	var seqsBuf [64]uint64
	seqs := seqsBuf[:0]
	for seq := range s.rxSeen {
		if seq > cumAck && seq-cumAck <= math.MaxUint32 {
			seqs = append(seqs, seq)
			if len(seqs) >= cap(seqsBuf) {
				break
			}
		}
	}
	s.rxMu.Unlock()
	if len(seqs) == 0 {
		return nil, nil
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	var blocks [maxSACKBlocks]sackBlock
	nb := 0
	curStart := seqs[0]
	curEnd := seqs[0]
	for i := 1; i < len(seqs); i++ {
		if seqs[i] == curEnd+1 {
			curEnd = seqs[i]
		} else {
			if nb < maxSACKBlocks {
				blocks[nb] = sackBlock{startOff: uint32(curStart - cumAck), endOff: uint32(curEnd - cumAck)}
				nb++
			}
			curStart = seqs[i]
			curEnd = seqs[i]
		}
	}
	if nb < maxSACKBlocks {
		blocks[nb] = sackBlock{startOff: uint32(curStart - cumAck), endOff: uint32(curEnd - cumAck)}
		nb++
	}
	if nb == 0 {
		return nil, nil
	}
	pay, pb := allocPooledPayload(2 + nb*8)
	pay[0] = sackMagic
	pay[1] = byte(nb)
	for i := 0; i < nb; i++ {
		off := 2 + i*8
		binary.BigEndian.PutUint32(pay[off:off+4], blocks[i].startOff)
		binary.BigEndian.PutUint32(pay[off+4:off+8], blocks[i].endOff)
	}
	return pay, pb
}

// processSACK marks selectively-acknowledged frames in unackedRing and performs RFC 8985 RACK
// fast-loss recovery onto alternate legs when newer frames on the same leg are already SACKed!
func (s *Session) processSACK(cumAck uint64, pay []byte) {
	if len(pay) < 10 || pay[0] != sackMagic {
		return
	}
	nb := int(pay[1])
	if nb <= 0 || nb > maxSACKBlocks || len(pay) < 2+nb*8 {
		return
	}

	nowNs := time.Now().UnixNano()
	var healthyLegs int
	var minRTTUs int64 = 1 << 60
	s.legMu.Lock()
	for _, al := range s.legs {
		if al.retiring.Load() || al.stalled.Load() {
			continue
		}
		healthyLegs++
		if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTTUs {
			minRTTUs = r
		}
	}
	s.legMu.Unlock()
	if minRTTUs == int64(1<<60) {
		minRTTUs = 50_000
	}
	reorderWinNs := (minRTTUs * 1000) / 4
	if reorderWinNs < int64(10*time.Millisecond) {
		reorderWinNs = int64(10 * time.Millisecond)
	}

	type legNewest struct {
		legID  uint64
		sentNs int64
	}
	var newest [maxServerLegs]legNewest
	nNewest := 0
	rackRetrans := 0

	s.txMu.Lock()
	for i := 0; i < nb; i++ {
		off := 2 + i*8
		sOff := uint64(binary.BigEndian.Uint32(pay[off : off+4]))
		eOff := uint64(binary.BigEndian.Uint32(pay[off+4 : off+8]))
		if sOff == 0 || eOff < sOff {
			continue
		}
		if eOff-sOff > maxUnackedFrames {
			eOff = sOff + maxUnackedFrames
		}
		for seq := cumAck + sOff; seq <= cumAck+eOff; seq++ {
			e := s.unacked.bySeq(seq)
			if e == nil {
				continue
			}
			e.sacked = true
			if e.legID != 0 && e.sentAtNs > 0 {
				found := false
				for k := 0; k < nNewest; k++ {
					if newest[k].legID == e.legID {
						if e.sentAtNs > newest[k].sentNs {
							newest[k].sentNs = e.sentAtNs
						}
						found = true
						break
					}
				}
				if !found && nNewest < len(newest) {
					newest[nNewest] = legNewest{legID: e.legID, sentNs: e.sentAtNs}
					nNewest++
				}
			}
		}
	}

	// RFC 8985 RACK fast-loss trigger (multipath or lossy carrier only; never same-leg TCP!):
	if (healthyLegs >= 2 || s.hasLossyLeg.Load()) && nNewest > 0 {
		scanLimit := s.unacked.len()
		if scanLimit > 32 {
			scanLimit = 32
		}
		for i := 0; i < scanLimit; i++ {
			e := s.unacked.at(i)
			if e.sacked || e.sentAtNs == 0 || e.legID == 0 {
				continue
			}
			var maxLegSent int64
			for k := 0; k < nNewest; k++ {
				if newest[k].legID == e.legID {
					maxLegSent = newest[k].sentNs
					break
				}
			}
			if maxLegSent > e.sentAtNs && nowNs-e.sentAtNs >= reorderWinNs {
				e.sentAtNs = nowNs
				if e.retransmits < 255 {
					e.retransmits++
				}
				rf := e.frame
				rf.avoidLegID = e.legID
				rf.retain()
				s.pendingP0.push(rf)
				rackRetrans++
			}
		}
		if rackRetrans > 0 {
			s.txCond.Broadcast()
		}
	}
	s.txMu.Unlock()

	if rackRetrans > 0 {
		s.RACKRetransmits.Add(int64(rackRetrans))
		s.RTORetransmits.Add(int64(rackRetrans))
		s.FramesReplayed.Add(int64(rackRetrans))
	}
}

func (s *Session) emitAckNow() {
	if !s.ackDirty.Swap(false) {
		return
	}
	pay, pb := s.buildSACKPayload()
	f := muxFrame{cmd: cmdACK, payload: pay, pb: pb}
	if !s.dispatchControlFrame(f) {
		f.release()
	}
}

func (s *Session) ackTickerLoop() {
	const tickInt = 15 * time.Millisecond
	t := time.NewTimer(tickInt)
	defer t.Stop()
	ticks := 0
	for {
		// M-11: Completely pause the 15ms ticker when session is idle (0 wakeups/sec on Android battery!).
		if s.isCompletelyIdle() {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			select {
			case <-s.closed:
				return
			case <-s.ackWakeCh:
				t.Reset(tickInt)
			}
			continue
		}

		select {
		case <-s.closed:
			return
		case <-s.ackWakeCh:
			continue
		case <-t.C:
			t.Reset(tickInt)
			s.AckTickerWakeups.Add(1)
			s.emitAckNow()
			ticks++
			// CODE-P0-3: Reliable window synchronization without idle wire chatter!
			// Retries unadvertised credit, syncs after leg loss, and performs bounded follow-ups
			// (~1.2s after last read -> strictly 0 frames during 30s idle!).
			if ticks%20 == 0 {
				nowNs := time.Now().UnixNano()
				if s.winSyncNeeded.Swap(false) {
					if !s.broadcastAllWindowUpdates() {
						s.winSyncNeeded.Store(true)
					}
				}
				cur := s.rxSessionConsumed.Load()
				adv := s.rxSessionAdvertised.Load()
				sessThresh := uint64(s.rxSessionWindow.Load()) / 4
				if sessThresh < 32768 {
					sessThresh = 32768
				}
				if sessThresh > 1024*1024 {
					sessThresh = 1024 * 1024
				}
				if cur >= adv && cur-adv >= sessThresh {
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
				} else if cur > 0 {
					if retries := s.sessWinSyncRetries.Load(); retries > 0 && nowNs >= s.sessWinNextSyncNs.Load() {
						if s.sendSessionWindowUpdate(cur) {
							s.sessWinSyncRetries.Add(-1)
							s.sessWinNextSyncNs.Store(nowNs + int64(350*time.Millisecond))
						}
					}
				}
				if s.activeStreamCount.Load() > 0 {
					type streamWinRetry struct {
						st       *Stream
						id       uint32
						consumed uint64
						win      uint32
						isFollow bool
					}
					var retries []streamWinRetry
					s.stMu.Lock()
					for _, st := range s.streams {
						st.rxMu.Lock()
						if !st.rxClosed && st.rxConsumed > 0 {
							stThresh := uint64(st.rxWindow) / 4
							if stThresh < 16384 {
								stThresh = 16384
							}
							if stThresh > 1024*1024 {
								stThresh = 1024 * 1024
							}
							if st.rxWinDirty || (st.rxConsumed >= st.rxLastAdvertised && st.rxConsumed-st.rxLastAdvertised >= stThresh) {
								retries = append(retries, streamWinRetry{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow})
							} else if st.rxWinSyncRetries > 0 && nowNs >= st.rxWinNextSyncNs {
								retries = append(retries, streamWinRetry{st: st, id: st.id, consumed: st.rxConsumed, win: st.rxWindow, isFollow: true})
							}
						}
						st.rxMu.Unlock()
					}
					s.stMu.Unlock()
					for _, r := range retries {
						if s.sendStreamWindowUpdate(r.id, r.consumed, r.win) {
							r.st.rxMu.Lock()
							if r.consumed > r.st.rxLastAdvertised {
								r.st.rxLastAdvertised = r.consumed
							}
							r.st.rxWinDirty = false
							if r.isFollow && r.st.rxWinSyncRetries > 0 {
								r.st.rxWinSyncRetries--
								r.st.rxWinNextSyncNs = nowNs + int64(350*time.Millisecond)
							}
							r.st.rxMu.Unlock()
						}
					}
				}
			}
		}
	}
}

func (s *Session) rxLegLoop(al *activeLeg) {
	defer func() {
		// v8.1.1: If a client 0-RTT leg dies before receiving a single authenticated server frame
		// (e.g. 0-rtt auth failed / unknown session), immediately force 1-RTT on the very next dial
		// to resync resSecret or receive authenticated opAttachExpired in 1 step instead of 4 retries!
		if !s.isServer && al.zeroRTT && !al.confirmedRx.Load() && !s.IsClosed() {
			s.forceFullHandshake.Store(true)
		}
		s.removeLeg(al.id, true)
	}()
	var framesRead uint64
	for {
		f, peerAck, err := readMuxFrame(al.hs)
		if err != nil {
			return
		}
		framesRead++
		if framesRead == 1 {
			al.confirmedRx.Store(true)
			if al.hasPendingRes.Swap(false) && al.pendingResSecret != ([32]byte{}) {
				s.legMu.Lock()
				s.setResSecretLocked(al.pendingResSecret)
				s.legMu.Unlock()
				clear(al.pendingResSecret[:])
			}
		}
		nowNs := time.Now().UnixNano()
		al.lastRxNs.Store(nowNs)
		al.probeSentNs.Store(0)
		if (framesRead & 15) == 1 {
			s.lastActiveUnix.Store(nowNs / 1_000_000_000)
			// Fast zero-alloc jittered idle keepalive reschedule in [45s..75s]
			jitterSec := int64((framesRead * 2654435761) % 31)
			al.nextIdleKeepaliveNs.Store(nowNs + int64(idleKeepaliveMinDelay) + jitterSec*1_000_000_000)
		}

		s.processAck(peerAck)

		if f.cmd == cmdPING {
			if len(f.payload) >= 8 {
				// Reply PONG on the SAME leg with independent stochastic padding (DPI-P0-1: no fixed 105B echo!)
				padLen := 0
				if !s.opts.DisableCellQuantize {
					padLen = randIntRange(0, 48)
				}
				pay, pb := allocPooledPayload(8 + padLen)
				copy(pay[:8], f.payload[:8])
				if padLen > 0 {
					_, _ = rand.Read(pay[8:])
				}
				f.release()
				pong := muxFrame{cmd: cmdPONG, payload: pay, pb: pb}
				if !al.tryEnqueueCtrl(pong) {
					pong.release()
				}
			} else {
				f.release()
			}
			continue
		}
		if f.cmd == cmdPONG {
			al.lastPongNs.Store(nowNs)
			al.probeSentNs.Store(0)
			if len(f.payload) >= 8 {
				sentUs := int64(binary.BigEndian.Uint64(f.payload[:8]))
				rttUs := (nowNs / 1000) - sentUs
				al.updateRTT(rttUs)
				rttMs := float64(al.ewmaRTTUs.Load()) / 1000.0
				jitMs := float64(al.ewmaJitterUs.Load()) / 1000.0
				reward := 1.0/(1.0+rttMs/150.0+jitMs/100.0) - 0.1*float64(al.txQueueLen.Load())/float64(maxLegTxQueue)
				ctxVec := legContext(al)
				s.bandit.Update(al.id, ctxVec, reward)
				al.cachedBanditMilli.Store(int64(s.bandit.Score(al.id, ctxVec) * 1000.0))
			}
			f.release()
			continue
		}
		if f.cmd == cmdWindowUpdate {
			if s.testDropWindowUpdate != nil && s.testDropWindowUpdate(f) {
				f.release()
				continue
			}
			if f.streamID == 0 && len(f.payload) >= 16 {
				consumed := binary.BigEndian.Uint64(f.payload[0:8])
				sessWin := binary.BigEndian.Uint32(f.payload[8:12])
				streamWin := binary.BigEndian.Uint32(f.payload[12:16])
				if sessWin == 0 {
					// CODE-P0-3: Peer Zero-Window Probe -> immediately re-advertise real session window!
					cur := s.rxSessionConsumed.Load()
					if s.sendSessionWindowUpdate(cur) {
						atomicMaxUint64(&s.rxSessionAdvertised, cur)
					}
				} else {
					s.onPeerSessionWindowUpdate(consumed, sessWin, streamWin)
				}
			} else if f.streamID > 0 && len(f.payload) >= 12 {
				consumed := binary.BigEndian.Uint64(f.payload[0:8])
				win := binary.BigEndian.Uint32(f.payload[8:12])
				s.stMu.Lock()
				st := s.streams[f.streamID]
				s.stMu.Unlock()
				if st != nil {
					if win == 0 {
						// CODE-P0-3: Peer Zero-Window Probe -> immediately re-advertise real stream window!
						st.rxMu.Lock()
						rxClosed := st.rxClosed
						rxCons := st.rxConsumed
						rxWin := st.rxWindow
						st.rxMu.Unlock()
						if !rxClosed {
							if s.sendStreamWindowUpdate(st.id, rxCons, rxWin) {
								st.rxMu.Lock()
								if rxCons > st.rxLastAdvertised {
									st.rxLastAdvertised = rxCons
								}
								st.rxMu.Unlock()
							}
						}
					} else {
						st.onPeerWindowUpdate(consumed, win)
					}
				}
			}
			f.release()
			continue
		}
		if f.cmd == cmdDATAGRAM {
			s.handleDatagramFrame(f, nowNs)
			continue
		}
		if f.cmd == cmdParity {
			if recovered := s.rlncDec.ObserveParity(f.payload); len(recovered) > 0 {
				for _, rf := range recovered {
					s.ingestReceivedFrame(rf, true)
				}
			}
			f.release()
			continue
		}
		if f.cmd == cmdACK {
			if len(f.payload) >= 10 && f.payload[0] == sackMagic {
				s.processSACK(peerAck, f.payload)
			}
			f.release()
			continue
		}
		if f.cmd == CmdManifest || f.cmd == CmdUDPMigrate {
			cp := make([]byte, len(f.payload))
			copy(cp, f.payload)
			s.ctrlExtMu.Lock()
			hp := s.ctrlExtHandler.Load()
			if hp != nil && *hp != nil {
				fn := *hp
				s.ctrlExtMu.Unlock()
				go fn(s, f.cmd, cp)
			} else {
				if len(s.pendingCtrlExt) < 8 {
					s.pendingCtrlExt = append(s.pendingCtrlExt, struct {
						cmd     byte
						payload []byte
					}{cmd: f.cmd, payload: cp})
				}
				s.ctrlExtMu.Unlock()
			}
			f.release()
			continue
		}
		if f.seq == 0 {
			f.release()
			continue
		}
		if s.testDropRxFrame != nil && s.testDropRxFrame(f) {
			f.release()
			continue
		}
		if spqrEp := al.hs.SPQREpochs.Load(); spqrEp > s.SPQREpochs.Load() {
			s.SPQREpochs.Store(spqrEp)
			if s.isServer || !al.zeroRTT || al.confirmedRx.Load() {
				if nextRes := al.hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
					s.legMu.Lock()
					s.setResSecretLocked(nextRes)
					s.legMu.Unlock()
				}
			}
		}

		if s.cfg.EnableMaybenot && len(f.payload) > 0 {
			s.stepMaybenot(MaybenotEventNormalRecv, len(f.payload))
		}

		// Conditional RLNC: observe systematic frame ONLY if a lossy leg is active (BEFORE handing f to Stream.Read!)
		var rlncRecovered []muxFrame
		if s.hasLossyLeg.Load() {
			rlncRecovered = s.rlncDec.ObserveSystematic(f)
		}
		s.ingestReceivedFrame(f, false)
		for _, rf := range rlncRecovered {
			s.ingestReceivedFrame(rf, true)
		}
	}
}

func (s *Session) ingestReceivedFrame(f muxFrame, viaRLNC bool) {
	isNew := false
	hasGap := false
	s.rxMu.Lock()
	if f.seq >= s.rxNext {
		if _, dup := s.rxSeen[f.seq]; !dup {
			if len(s.rxSeen) < maxSessionRxSeen || f.seq == s.rxNext {
				s.rxSeen[f.seq] = struct{}{}
				isNew = true
				for {
					if _, ok := s.rxSeen[s.rxNext]; !ok {
						break
					}
					delete(s.rxSeen, s.rxNext)
					s.rxNext++
				}
				s.rxNextAtomic.Store(s.rxNext - 1)
			}
		}
	}
	hasGap = len(s.rxSeen) > 0
	s.rxMu.Unlock()

	if !s.ackDirty.Swap(true) {
		s.wakeAckLoop()
	}
	ackThreshold := int32(16)
	if hasGap && isNew {
		ackThreshold = 2 // M-11: prompt SACK feedback when an out-of-order gap exists!
	}
	if s.rxSinceAck.Add(1) >= ackThreshold {
		s.rxSinceAck.Store(0)
		s.emitAckNow()
	}
	if !isNew {
		f.release()
		return
	}
	if viaRLNC {
		s.RLNCRecovered.Add(1)
	}
	s.recentBytes.Add(int64(len(f.payload)))
	s.lastUserTrafficNs.Store(time.Now().UnixNano())
	s.deliverFramePerStream(f)
}

func (s *Session) deliverFramePerStream(f muxFrame) {
	if f.streamID == 0 || s.IsClosed() {
		dl := frameDataLen(f)
		f.release()
		if dl > 0 {
			s.onRxBytesConsumed(dl, false)
		}
		return
	}

	// DPI-P0-7 (USENIX'24 TLS-in-TLS defense): inspect incoming stream-startup payload before
	// handing off f to deliverOrdered so we can inject an immediate asymmetric Maybenot-v2 decoy echo!
	triggerTLSCoverLen := 0
	if s.cfg.EnableMaybenot && f.streamSeq <= 2 {
		switch f.cmd {
		case cmdSYNData:
			if len(f.payload) >= 2 {
				tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
				if 2+tlen < len(f.payload) {
					inner := f.payload[2+tlen:]
					if isInnerTLSHandshakeRecord(inner) {
						triggerTLSCoverLen = len(inner)
					}
				}
			}
		case cmdDATA:
			if isInnerTLSHandshakeRecord(f.payload) {
				triggerTLSCoverLen = len(f.payload)
			}
		}
	}

	if f.cmd == cmdSYN || f.cmd == cmdSYNData {
		var target string
		if f.cmd == cmdSYN {
			target = string(f.payload)
		} else if len(f.payload) >= 2 {
			tlen := int(binary.BigEndian.Uint16(f.payload[:2]))
			if 2+tlen <= len(f.payload) {
				target = string(f.payload[2 : 2+tlen])
			}
		}

		s.stMu.Lock()
		if s.IsClosed() {
			s.stMu.Unlock()
			f.release()
			return
		}
		st, exists := s.streams[f.streamID]
		if !exists {
			// MEM-P0-1: Reject late/duplicate SYN for already-closed or locally-owned stream IDs!
			if s.isLocalStreamID(f.streamID) || s.isStreamClosedLocked(f.streamID) || len(s.streams) >= maxConcurrentStreams {
				s.stMu.Unlock()
				dl := frameDataLen(f)
				f.release()
				if dl > 0 {
					s.onRxBytesConsumed(dl, false)
				}
				return
			}
			st = newStream(s, f.streamID, target, true)
			s.streams[f.streamID] = st
			s.activeStreamCount.Store(int32(len(s.streams)))
		} else if !st.accepted && st.ConnectTarget == "" && target != "" {
			// AUD-14 fix: ONLY write ConnectTarget BEFORE st.accepted=true (before sending on acceptCh)!
			st.ConnectTarget = target
		}
		shouldAccept := !st.accepted
		st.accepted = true
		s.stMu.Unlock()
		if shouldAccept {
			s.wakeAckLoop()
			s.wakeRTOLoop()
		}

		st.deliverOrdered(f)
		if triggerTLSCoverLen > 0 {
			s.stepMaybenot(MaybenotEventTLSHandshake, triggerTLSCoverLen)
		}
		if shouldAccept {
			select {
			case s.acceptCh <- st:
			default:
				// AUD-13 fix #5: on acceptCh overflow, clean up stream, remove from map, and send cmdRST!
				s.removeStream(st.id)
				st.closeLocal()
				_ = s.enqueueReliable(cmdRST, st.id, 0, nil, nil, nil)
			}
		}
		return
	}

	s.stMu.Lock()
	if s.IsClosed() {
		s.stMu.Unlock()
		f.release()
		return
	}
	st, ok := s.streams[f.streamID]
	if !ok {
		// M-07 (Code-F-02) + MEM-P0-1: STRICTLY FORBID auto-creating phantom *Stream on cmdDATA/cmdFIN
		// for unknown streamIDs! Drop payload immediately, release pooledBuf cleanly, credit session
		// consumption if applicable, and send cmdRST for unknown non-tombstoned peer streamIDs!
		alreadyKnownClosed := s.isLocalStreamID(f.streamID) || s.isStreamClosedLocked(f.streamID)
		if f.cmd == cmdRST {
			s.recordClosedStreamLocked(f.streamID, time.Now().Unix())
		}
		streamID := f.streamID
		cmd := f.cmd
		s.stMu.Unlock()
		dl := frameDataLen(f)
		f.release()
		if dl > 0 {
			s.onRxBytesConsumed(dl, false)
		}
		if !alreadyKnownClosed && cmd != cmdRST {
			_ = s.dispatchControlFrame(muxFrame{cmd: cmdRST, streamID: streamID})
		}
		return
	}
	s.stMu.Unlock()

	st.deliverOrdered(f)
	if triggerTLSCoverLen > 0 {
		s.stepMaybenot(MaybenotEventTLSHandshake, triggerTLSCoverLen)
	}
}

// =============================================================================
// SERVER REGISTRY (Idle Session/Leg Eviction + Clean Close() — AUD-14 & AUD-20!)
// =============================================================================

type ServerRegistry struct {
	psk            string
	rc             *fep.ReplayCache
	opts           helix_crypto.Options
	cfg            SessionConfig
	onStream       func(io.ReadWriteCloser)
	idleTimeout    time.Duration
	zeroLegTimeout time.Duration

	mu              sync.Mutex
	sessions        map[[16]byte]*Session
	onUserAcquire   func([8]byte) bool
	onUserRelease   func([8]byte)
	onSessionMaster func(sess *Session, master [32]byte)
	onSessionClose  func(sid [16]byte)
	gcResetCh       chan struct{} // MEM-P2-3: wakes gcLoop immediately on SetIdleTimeouts()
	closed          chan struct{}
	closeOnce       sync.Once
}

type authenticatedUserProvider interface {
	AuthenticatedUser() (userID [8]byte, userSecret string, ok bool)
}

func extractAuthenticatedUser(raw any) ([8]byte, string, bool) {
	cur := raw
	for i := 0; i < 8 && cur != nil; i++ {
		if a, ok := cur.(authenticatedUserProvider); ok {
			if uid, sec, valid := a.AuthenticatedUser(); valid {
				return uid, sec, true
			}
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if u, ok := cur.(interface{ UnderlyingConn() net.Conn }); ok {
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

// SetUserCallbacks configures per-user session acquisition (quota check) and release hooks.
func (r *ServerRegistry) SetUserCallbacks(acquire func([8]byte) bool, release func([8]byte)) {
	r.mu.Lock()
	r.onUserAcquire = acquire
	r.onUserRelease = release
	r.mu.Unlock()
}

// SetSessionLifecycleHooks configures optional hooks fired when a session establishes/rotates its
// SessionMaster and when a session closes (used by Phase C UDP-Sidecar token binding).
func (r *ServerRegistry) SetSessionLifecycleHooks(onMaster func(*Session, [32]byte), onClose func([16]byte)) {
	r.mu.Lock()
	r.onSessionMaster = onMaster
	r.onSessionClose = onClose
	r.mu.Unlock()
}

// KickUser immediately disconnects and evicts all active Conflux sessions belonging to userID.
func (r *ServerRegistry) KickUser(userID [8]byte) int {
	if r == nil || userID == ([8]byte{}) {
		return 0
	}
	r.mu.Lock()
	var victims []*Session
	for id, s := range r.sessions {
		if s.hasUser && s.userID == userID {
			victims = append(victims, s)
			delete(r.sessions, id)
		}
	}
	r.mu.Unlock()
	for _, s := range victims {
		_ = s.Close()
	}
	return len(victims)
}

// UserSessionCount returns the number of active Conflux sessions currently owned by userID.
func (r *ServerRegistry) UserSessionCount(userID [8]byte) int {
	if r == nil || userID == ([8]byte{}) {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.sessions {
		if s.hasUser && s.userID == userID && !s.IsClosed() {
			n++
		}
	}
	return n
}

func NewServerRegistry(psk string, opts helix_crypto.Options, onStream func(io.ReadWriteCloser)) *ServerRegistry {
	return NewServerRegistryWithConfig(psk, opts, SessionConfig{
		TargetLegs:          1,
		EnableSplitPath:     true,
		EnableCrossPathRLNC: true,
		EnableSTORM:         true,
	}, onStream)
}

// NewServerRegistryWithConfig creates a ServerRegistry with custom SessionConfig (e.g. StealthProfile, ReceiveWindows).
func NewServerRegistryWithConfig(psk string, opts helix_crypto.Options, cfg SessionConfig, onStream func(io.ReadWriteCloser)) *ServerRegistry {
	if opts.PrekeyStore == nil {
		opts.PrekeyStore = helix_crypto.NewPrekeyStore(4096)
	}
	cfg = cfg.withDefaults()
	if opts.StealthProfile == "" {
		opts.StealthProfile = cfg.StealthProfile
	}
	reg := &ServerRegistry{
		psk:            psk,
		rc:             fep.NewReplayCache(),
		opts:           opts,
		cfg:            cfg,
		onStream:       onStream,
		idleTimeout:    defaultServerIdleTimeout,
		zeroLegTimeout: defaultServerZeroLegTimeout,
		sessions:       make(map[[16]byte]*Session),
		gcResetCh:      make(chan struct{}, 1),
		closed:         make(chan struct{}),
	}
	go reg.gcLoop()
	return reg
}

// Close stops gcLoop and cleanly closes all active sessions in the registry (AUD-14 & AUD-20!).
func (r *ServerRegistry) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.mu.Lock()
		all := make([]*Session, 0, len(r.sessions))
		for id, s := range r.sessions {
			all = append(all, s)
			delete(r.sessions, id)
		}
		r.mu.Unlock()
		for _, s := range all {
			_ = s.Close()
		}
	})
	return nil
}

// SessionCount returns the number of active sessions tracked in the registry.
func (r *ServerRegistry) SessionCount() int {
	r.mu.Lock()
	n := len(r.sessions)
	r.mu.Unlock()
	return n
}

func (r *ServerRegistry) lookupResumeSecret(sid [16]byte) ([32]byte, bool) {
	r.mu.Lock()
	sess, ok := r.sessions[sid]
	r.mu.Unlock()
	if !ok || sess.IsClosed() {
		return [32]byte{}, false
	}
	sess.legMu.Lock()
	defer sess.legMu.Unlock()
	return sess.resSecret, sess.hasResSecret
}

func (r *ServerRegistry) lookupResumeSecrets(sid [16]byte) ([][32]byte, bool) {
	r.mu.Lock()
	sess, ok := r.sessions[sid]
	r.mu.Unlock()
	if !ok || sess.IsClosed() {
		return nil, false
	}
	sess.legMu.Lock()
	defer sess.legMu.Unlock()
	if !sess.hasResSecret {
		return nil, false
	}
	if sess.resSecretRingLen > 0 {
		out := make([][32]byte, sess.resSecretRingLen)
		copy(out, sess.resSecretRing[:sess.resSecretRingLen])
		return out, true
	}
	return [][32]byte{sess.resSecret}, true
}

// evictIdleLocked removes closed and idle sessions (EVEN WHEN len(s.legs) > 0, preventing 1024-idle-leg DoS!).
// Caller MUST hold r.mu.
func (r *ServerRegistry) evictIdleLocked(nowUnix int64) []*Session {
	zeroSec := int64(r.zeroLegTimeout.Seconds())
	if zeroSec < 1 {
		zeroSec = 1
	}
	idleSec := int64(r.idleTimeout.Seconds())
	if idleSec < 1 {
		idleSec = 1
	}
	var toClose []*Session
	for id, s := range r.sessions {
		last := s.lastActiveUnix.Load()
		age := nowUnix - last
		s.legMu.Lock()
		nLegs := len(s.legs)
		s.legMu.Unlock()
		evict := s.IsClosed() || (nLegs == 0 && age >= zeroSec) || (age >= idleSec)
		if evict {
			toClose = append(toClose, s)
			delete(r.sessions, id)
		}
	}
	return toClose
}

func (r *ServerRegistry) gcIntervalLocked() time.Duration {
	interval := 20 * time.Second
	if r.idleTimeout > 0 && r.idleTimeout/2 < interval {
		interval = r.idleTimeout / 2
	}
	if r.zeroLegTimeout > 0 && r.zeroLegTimeout/2 < interval {
		interval = r.zeroLegTimeout / 2
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	return interval
}

// SetIdleTimeouts configures idle session eviction intervals safely (under lock) and wakes gcLoop (MEM-P2-3!).
func (r *ServerRegistry) SetIdleTimeouts(idle, zeroLeg time.Duration) {
	r.mu.Lock()
	if idle > 0 {
		r.idleTimeout = idle
	}
	if zeroLeg > 0 {
		r.zeroLegTimeout = zeroLeg
	}
	r.mu.Unlock()
	select {
	case r.gcResetCh <- struct{}{}:
	default:
	}
}

func (r *ServerRegistry) gcLoop() {
	r.mu.Lock()
	interval := r.gcIntervalLocked()
	r.mu.Unlock()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-r.gcResetCh:
			r.mu.Lock()
			nextInt := r.gcIntervalLocked()
			toClose := r.evictIdleLocked(time.Now().Unix())
			r.mu.Unlock()
			t.Reset(nextInt)
			for _, s := range toClose {
				_ = s.Close()
			}
		case <-t.C:
			r.mu.Lock()
			toClose := r.evictIdleLocked(time.Now().Unix())
			r.mu.Unlock()
			for _, s := range toClose {
				_ = s.Close()
			}
		}
	}
}

func (r *ServerRegistry) verifyAndAttachSession(
	sid [16]byte,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
	cb []byte,
	uid [8]byte,
	hasUser bool,
	effectivePSK string,
) (*Session, bool, error) {
	var evicted []*Session
	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		return nil, false, io.ErrClosedPipe
	default:
	}
	sess, exists := r.sessions[sid]
	if exists {
		r.mu.Unlock()
		if sess.IsClosed() {
			return nil, true, io.ErrClosedPipe
		}
		// v8.0 Phase A: Enforce strict cross-user session isolation on secondary leg attach!
		if sess.hasUser != hasUser || (hasUser && sess.userID != uid) {
			return nil, true, fmt.Errorf("conflux secondary leg cross-user attach rejected")
		}
		// M-19 (OC-04): Secondary leg attach MUST prove knowledge of existing session's SessionMaster
		// in constant time! Rejects bearer-SID hijacking even by an attacker holding the shared PSK.
		if !hasAuth {
			return nil, true, fmt.Errorf("conflux secondary leg attach missing attachTag")
		}
		sess.legMu.Lock()
		hasMaster := sess.hasSessionMaster
		master := sess.sessionMaster
		hasPrev := sess.hasPrevSessionMaster
		prevMaster := sess.prevSessionMaster
		sess.legMu.Unlock()
		if !hasMaster {
			return nil, true, fmt.Errorf("conflux secondary leg attach before session master established")
		}
		want := helix_crypto.ComputeAttachTag(master, sid, attachNonce[:], cb)
		valid := subtle.ConstantTimeCompare(attachTag[:], want[:]) == 1
		if !valid && hasPrev {
			wantPrev := helix_crypto.ComputeAttachTag(prevMaster, sid, attachNonce[:], cb)
			valid = subtle.ConstantTimeCompare(attachTag[:], wantPrev[:]) == 1
		}
		if !valid {
			return nil, true, fmt.Errorf("conflux secondary leg attachTag verification failed")
		}
		if r.rc != nil && !r.rc.CheckAndAdd(attachNonce) {
			return nil, true, fmt.Errorf("conflux secondary leg attachNonce replay rejected")
		}
		return sess, true, nil
	}

	// v8.1.1: If the client explicitly set attachV2FlagAuth (proving it expects an EXISTING session,
	// i.e., Leg 2+ after a temporary drop or server restart/eviction), NEVER silently create a brand-new
	// session at rxNext=1! Signal ErrSessionExpired so the client immediately auto-resets to a clean session.
	if hasAuth {
		r.mu.Unlock()
		return nil, false, ErrSessionExpired
	}

	if len(r.sessions) >= maxRegistrySessions {
		evicted = r.evictIdleLocked(time.Now().Unix())
	}
	// v8.1.1: If the client explicitly set attachV2FlagAuth (proving it expects an EXISTING session,
	// i.e., Leg 2+ after a temporary drop or server restart/eviction), NEVER silently create a brand-new
	// session at rxNext=1! Signal ErrSessionExpired so the client immediately auto-resets to a clean session.
	if hasAuth {
		r.mu.Unlock()
		return nil, false, ErrSessionExpired
	}

	if len(r.sessions) >= maxRegistrySessions {
		r.mu.Unlock()
		for _, s := range evicted {
			_ = s.Close()
		}
		return nil, false, fmt.Errorf("conflux server session limit (%d) reached", maxRegistrySessions)
	}
	acquireFn := r.onUserAcquire
	releaseFn := r.onUserRelease
	onCloseFn := r.onSessionClose
	if hasUser && acquireFn != nil && !acquireFn(uid) {
		r.mu.Unlock()
		for _, s := range evicted {
			_ = s.Close()
		}
		return nil, false, fmt.Errorf("conflux per-user session limit reached")
	}
	sessPSK := effectivePSK
	if sessPSK == "" {
		sessPSK = r.psk
	}
	sess = newSession(sid, true, sessPSK, r.opts, r.cfg, nil)
	sess.userID = uid
	sess.hasUser = hasUser
	sess.onClose = func() {
		if hasUser && releaseFn != nil {
			releaseFn(uid)
		}
		if onCloseFn != nil {
			onCloseFn(sid)
		}
	}
	r.sessions[sid] = sess
	r.mu.Unlock()
	for _, s := range evicted {
		_ = s.Close()
	}
	return sess, false, nil
}

func (r *ServerRegistry) startAcceptPumpOnce(sess *Session) {
	if r.onStream != nil && sess.acceptStarted.CompareAndSwap(false, true) {
		go func(s *Session) {
			for {
				st, err := s.AcceptStream()
				if err != nil {
					return
				}
				go r.onStream(st)
			}
		}(sess)
	}
}

func (r *ServerRegistry) HandleCarrierLeg(raw io.ReadWriteCloser, carrierName string) error {
	select {
	case <-r.closed:
		_ = raw.Close()
		return io.ErrClosedPipe
	default:
	}

	legCB := resolveLegCB(raw, r.opts)
	authUID, authSecret, hasAuthUser := extractAuthenticatedUser(raw)
	effectivePSK := r.psk
	if hasAuthUser && authSecret != "" {
		effectivePSK = authSecret
	}

	// DPI-P0-3 + M-19: Handle authenticated opAttachV2 folded directly inside HLX8/HLC8 ClientHello ->
	// embed opAttachOKV2 directly inside ServerHello (ZERO 2nd-RTT attach fingerprint!).
	var (
		foldedDone    bool
		foldedExists  bool
		foldedExpired bool
		foldedSID     [16]byte
		foldedLastRx  uint64
		foldedSess    *Session
	)
	hsOpts := r.opts
	hsOpts.OnHandshakePayload = func(cliPay []byte) ([]byte, error) {
		sid, cliLastRx, cliConsumed, cliStreamWin, cliSessWin, hasAuth, attachNonce, attachTag, ok := decodeAttachV2Payload(cliPay)
		if !ok {
			return nil, nil
		}
		sess, exists, aerr := r.verifyAndAttachSession(sid, hasAuth, attachNonce, attachTag, legCB, authUID, hasAuthUser, effectivePSK)
		if aerr != nil {
			if errors.Is(aerr, ErrSessionExpired) {
				foldedExpired = true
				return []byte{opAttachExpired}, nil
			}
			return nil, aerr
		}
		if cliStreamWin >= minReceiveWindow && cliSessWin >= minReceiveWindow {
			sess.onPeerSessionWindowUpdate(cliConsumed, cliSessWin, cliStreamWin)
		}
		foldedDone = true
		foldedExists = exists
		foldedSID = sid
		foldedLastRx = cliLastRx
		foldedSess = sess
		return encodeAttachOKV2(
			sess.lastContiguousRx(),
			sess.rxSessionConsumed.Load(),
			uint32(sess.cfg.StreamReceiveWindow),
			sess.rxSessionWindow.Load(),
			0,
		), nil
	}

	hs, resumedSID, isZeroRTT, err := helix_crypto.ServerHandshakeOrResumeMulti(raw, effectivePSK, r.rc, r.lookupResumeSecrets, hsOpts)
	if err != nil {
		// Clean up newly created session if HLX8 ServerHello write failed before leg registration.
		if foldedDone && !foldedExists && foldedSess != nil && foldedSess.ActiveLegCount() == 0 {
			r.mu.Lock()
			if cur, ok := r.sessions[foldedSID]; ok && cur == foldedSess && cur.ActiveLegCount() == 0 {
				delete(r.sessions, foldedSID)
			} else {
				foldedSess = nil
			}
			r.mu.Unlock()
			if foldedSess != nil {
				_ = foldedSess.Close()
			}
		}
		_ = raw.Close()
		return err
	}
	if foldedExpired {
		_ = hs.Close()
		return ErrSessionExpired
	}

	if isZeroRTT {
		r.mu.Lock()
		sess, exists := r.sessions[resumedSID]
		r.mu.Unlock()
		if !exists || sess.IsClosed() {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt session expired")
		}
		if sess.hasUser != hasAuthUser || (hasAuthUser && sess.userID != authUID) {
			_ = hs.Close()
			return fmt.Errorf("conflux 0-rtt cross-user resume rejected")
		}
		// M-20 + v8.1.1: Push ratcheted resumption secret into bounded 4-slot ring!
		if nextRes := hs.GetResumptionSecret(); nextRes != ([32]byte{}) {
			sess.legMu.Lock()
			sess.setResSecretLocked(nextRes)
			sess.legMu.Unlock()
		}
		// AUD-15: NO immediate SendPrekeys burst on 0-RTT leg attach! Prekeys trickle lazily after >2.5-5s in txLegLoop.
		sess.ZeroRTTResumes.Add(1)
		r.startAcceptPumpOnce(sess)
		legDone := sess.registerLeg(hs, carrierName, true, 0, false, 50_000)
		<-legDone
		return nil
	}

	if foldedDone && foldedSess != nil {
		sess := foldedSess
		newRes := hs.GetResumptionSecret()
		newMaster := hs.GetSessionMaster()
		if newMaster == ([32]byte{}) {
			newMaster = newRes
		}
		sess.legMu.Lock()
		sess.setResSecretLocked(newRes)
		if newMaster != ([32]byte{}) {
			if sess.hasSessionMaster && sess.sessionMaster != newMaster {
				sess.prevSessionMaster = sess.sessionMaster
				sess.hasPrevSessionMaster = true
			}
			sess.sessionMaster = newMaster
			sess.hasSessionMaster = true
		}
		master := sess.sessionMaster
		sess.legMu.Unlock()
		r.mu.Lock()
		onMasterFn := r.onSessionMaster
		r.mu.Unlock()
		if onMasterFn != nil && master != ([32]byte{}) {
			onMasterFn(sess, master)
		}

		if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
			sess.maybenot.Reseed(master, foldedSID)
		}
		// M-22: Use atomic acceptStarted so concurrent folded-attach legs NEVER drop or double-start AcceptStream!
		r.startAcceptPumpOnce(sess)
		legDone := sess.registerLeg(hs, carrierName, false, foldedLastRx, false, 50_000)
		<-legDone
		return nil
	}

	// Fallback wire path: read opAttachV2 (0xA3) or legacy opAttach (0xA1) under strict 10s read deadline (M-22)!
	dlConn, hasDL := raw.(interface{ SetReadDeadline(time.Time) error })
	if hasDL {
		_ = dlConn.SetReadDeadline(time.Now().Add(legacyAttachReadTimeout))
	}
	clearAttachDeadline := func() {
		if hasDL {
			_ = dlConn.SetReadDeadline(time.Time{})
		}
	}

	var opByte [1]byte
	if _, err := io.ReadFull(hs, opByte[:]); err != nil {
		clearAttachDeadline()
		_ = hs.Close()
		return fmt.Errorf("conflux server read attach: %w", err)
	}
	var sid [16]byte
	var cliLastRx, cliConsumed uint64
	var cliStreamWin, cliSessWin uint32
	var hasAuth bool
	var attachNonce [attachNonceLen]byte
	var attachTag [attachTagLen]byte
	isAttachV2 := false
	switch opByte[0] {
	case opAttachV2:
		isAttachV2 = true
		var body [42]byte
		if _, err := io.ReadFull(hs, body[:]); err != nil {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux server read attach v2: %w", err)
		}
		copy(sid[:], body[0:16])
		cliLastRx = binary.BigEndian.Uint64(body[16:24])
		cliConsumed = binary.BigEndian.Uint64(body[24:32])
		cliStreamWin = binary.BigEndian.Uint32(body[32:36])
		cliSessWin = binary.BigEndian.Uint32(body[36:40])
		rawPad := binary.BigEndian.Uint16(body[40:42])
		hasAuth = (rawPad & attachV2FlagAuth) != 0
		padLen := int(rawPad &^ attachV2FlagAuth)
		if padLen > maxAttachPadBytes {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux attach v2 pad too large: %d", padLen)
		}
		if hasAuth {
			var authBuf [attachNonceLen + attachTagLen]byte
			if _, err := io.ReadFull(hs, authBuf[:]); err != nil {
				clearAttachDeadline()
				_ = hs.Close()
				return fmt.Errorf("conflux server read attach v2 auth: %w", err)
			}
			copy(attachNonce[:], authBuf[:attachNonceLen])
			copy(attachTag[:], authBuf[attachNonceLen:])
		}
		if padLen > 0 {
			var discard [maxAttachPadBytes]byte
			if _, err := io.ReadFull(hs, discard[:padLen]); err != nil {
				clearAttachDeadline()
				_ = hs.Close()
				return fmt.Errorf("conflux server read attach v2 pad: %w", err)
			}
		}
	case opAttach:
		var body [32]byte
		if _, err := io.ReadFull(hs, body[:]); err != nil {
			clearAttachDeadline()
			_ = hs.Close()
			return fmt.Errorf("conflux server read attach v1: %w", err)
		}
		copy(sid[:], body[0:16])
		cliLastRx = binary.BigEndian.Uint64(body[16:24])
		cliStreamWin = binary.BigEndian.Uint32(body[24:28])
		cliSessWin = binary.BigEndian.Uint32(body[28:32])
	default:
		clearAttachDeadline()
		_ = hs.Close()
		return fmt.Errorf("conflux bad attach op 0x%x", opByte[0])
	}
	clearAttachDeadline()

	wireCB := hs.ChannelBinding()
	if len(wireCB) == 0 {
		wireCB = legCB
	}
	sess, _, aerr := r.verifyAndAttachSession(sid, hasAuth, attachNonce, attachTag, wireCB, authUID, hasAuthUser, effectivePSK)
	if aerr != nil {
		if errors.Is(aerr, ErrSessionExpired) {
			_, _ = hs.Write([]byte{opAttachExpired})
		}
		_ = hs.Close()
		return aerr
	}

	if cliStreamWin >= minReceiveWindow && cliSessWin >= minReceiveWindow {
		sess.onPeerSessionWindowUpdate(cliConsumed, cliSessWin, cliStreamWin)
	}

	newRes := hs.GetResumptionSecret()
	newMaster := hs.GetSessionMaster()
	if newMaster == ([32]byte{}) {
		newMaster = newRes
	}
	sess.legMu.Lock()
	sess.setResSecretLocked(newRes)
	if newMaster != ([32]byte{}) {
		if sess.hasSessionMaster && sess.sessionMaster != newMaster {
			sess.prevSessionMaster = sess.sessionMaster
			sess.hasPrevSessionMaster = true
		}
		sess.sessionMaster = newMaster
		sess.hasSessionMaster = true
	}
	master := sess.sessionMaster
	sess.legMu.Unlock()
	r.mu.Lock()
	onMasterFn := r.onSessionMaster
	r.mu.Unlock()
	if onMasterFn != nil && master != ([32]byte{}) {
		onMasterFn(sess, master)
	}

	if sess.maybenot != nil && sess.maybenotReseeded.CompareAndSwap(false, true) {
		sess.maybenot.Reseed(master, sid)
	}

	r.startAcceptPumpOnce(sess)

	if isAttachV2 {
		repPad := sampleAttachPadLen(false, r.opts.DisableCellQuantize)
		rep := encodeAttachOKV2(
			sess.lastContiguousRx(),
			sess.rxSessionConsumed.Load(),
			uint32(sess.cfg.StreamReceiveWindow),
			sess.rxSessionWindow.Load(),
			repPad,
		)
		if _, err := hs.Write(rep); err != nil {
			_ = hs.Close()
			return err
		}
	} else {
		// Legacy opAttachOK (17B): [1B op][8B lastRx][4B streamRxWin][4B sessionRxWin]
		var rep [1 + 8 + 4 + 4]byte
		rep[0] = opAttachOK
		binary.BigEndian.PutUint64(rep[1:9], sess.lastContiguousRx())
		binary.BigEndian.PutUint32(rep[9:13], uint32(sess.cfg.StreamReceiveWindow))
		binary.BigEndian.PutUint32(rep[13:17], sess.rxSessionWindow.Load())
		if _, err := hs.Write(rep[:]); err != nil {
			_ = hs.Close()
			return err
		}
	}
	// AUD-15: Removed immediate burst of 4 unmorphed SendPrekeys on connect!
	// Server legs emit 1 prekey lazily inside regular morphed cmdDATA traffic strictly after >2.5-5s prefix.

	legDone := sess.registerLeg(hs, carrierName, false, cliLastRx, false, 50_000)
	<-legDone
	return nil
}
