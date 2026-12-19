package helix_crypto

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
)

// Module 1: Aether-Helix v7.1 / v7.2 Cryptographic Stream Core
//
// Security & Stealth Hardening (AUD-08..12, AUD-15, AUD-24, Stage 2 EKM + Palette/SAC):
//  1. AUD-08: Explicit ServerStaticSeed (server) & ServerStaticPub (client) decoupling from PSK,
//     with RequireExplicitServerKey strict mode.
//  2. AUD-09: HLR6 0-RTT verifies wantAuth BEFORE consuming N1 prekeys or mutating ReplayCache,
//     plus thread-safe ResSecret() / SetResSecret() persistence getters/setters.
//  3. AUD-10: Retired non-constant-time Classic McEliece PDK (returns ErrPDKDisabled); HLX8 X-Wing default.
//  4. AUD-11: Fixed DisableCellQuantize + InitialPadMax slice panic, raised StatelessCMTSize=32B,
//     and enabled O(1) 256-bit per-frame Bellare-Hoang CTX commitment (1 BLAKE3 block, 0 allocs).
//  5. AUD-12: Guarded txEpoch/rxEpoch wrap (ErrEpochExhausted) and txSeq>=1<<28 forced ratchet;
//     removed (txFrames&63)==0 bug so idle sessions always run time-based ratchets; explicit
//     ErrSPQREpochMissing on missing SPQR secret; disjoint Cauchy matrix idx<128 in spqr_v5.go.
//  6. AUD-15: Removed sharp txFrames<12 buffering cliff; smooth randomized TLS record coalescing
//     prevents 64KB bufio.Writer -> 4x16384B chopping; FRUGAL s2c[0..2] alignment.
//  7. Stage 2: Optional RFC 5705 EKM ChannelBinding & StealthProfile ("balanced" | "daita-max").

const (
	magicV5    = "HLX5" // v5.0 Legacy 1-RTT ObfuKEM (ChaCha20+InPlaceCTX)
	magicResV5 = "HLR5" // v5.0 Legacy 0-RTT
	magicV51   = "HLX6" // v5.1 1-RTT: H9 Kemeleon EK + CPU-Adaptive AEAD + RFC9001 AES-HP + O(1) CTX
	magicRes51 = "HLR6" // v5.1 0-RTT: N1 One-Time ML-KEM Seed + CPU-Adaptive Cipher + O(1) CTX

	cipherAES256GCM        byte = 0x01
	cipherChaCha20Poly1305 byte = 0x02

	flagData            byte = 0x01
	flagRatchet         byte = 0x02 // payload: optional [4B spqrEpoch] mixing fresh SPQR PQ-PCS secret
	flagCover           byte = 0x04 // Encrypted dummy cover cell (invisible to ZTB bridge / DPI!)
	flagPrekeyReplenish byte = 0x08 // Server -> Client in-band N1 one-time prekey [8B ID][1184B EK]
	flagSPQRMask        byte = 0x80 // Bitmask OR'd onto flags when last 70B of pad carry an SPQR shard!

	// Wire overhead:
	// - Modern streams (!useLegacyCTX): 2B maskedLen + 3B plainMeta + 16B AEAD tag + 32B O(1) CTX = 53 bytes
	// - Legacy v5.0 streams (useLegacyCTX): 2B maskedLen + 3B plainMeta + 16B XOR-CTX tag = 21 bytes
	wireLenSize         = 2
	plainMetaSize       = 3 // [1B flags][2B padLen]
	ctxTagSize          = 32 // AUD-11: 256-bit Bellare-Hoang O(1) per-frame CTX commitment (128-bit CMT-4 bound)
	legacyFrameOverhead = wireLenSize + plainMetaSize + chacha20poly1305.Overhead              // 21 bytes
	frameOverhead       = wireLenSize + plainMetaSize + chacha20poly1305.Overhead + ctxTagSize // 53 bytes
	// DPI-P0-2: Full TLS 1.3 maximum record plaintext (16384B -> 16401B TLS wire) eliminates
	// the artificial <15,750B bulk coalesce cliff!
	maxCellSize     = 16384
	maxFramePayload = maxCellSize - frameOverhead // 16331 bytes -> exact 16384B TLS 1.3 record plaintext

	// AUD-12: Force symmetric ratchet well before AES-GCM 2^32 per-key message limit.
	maxSeqPerEpoch uint64 = 1 << 28

	// MEM-P2-2: Strict upper bound on unratcheted pending SPQR PQ epoch secrets per stream.
	maxPendingPQEpochs = 8

	spqrWireSize           = 6 + spqrShardPayload // 70 bytes
	maxClockSkewSec int64  = 60
	minHSPad               = 64
	maxHSPad               = 384

	DefaultRatchetBytes    int64         = 64 * 1024 * 1024 // 64 MB
	DefaultRatchetInterval time.Duration = 120 * time.Second
	// DefaultSPQRPCSDeadline is the maximum time an open SPQR epoch may stall while traffic flows
	// before proactive compact cover-shard frames are emitted to guarantee bounded PCS (M-20 / OC-06).
	DefaultSPQRPCSDeadline time.Duration = 20 * time.Second
)

var (
	// ErrEpochExhausted is returned if a stream reaches uint32 epoch wrap (AUD-12).
	ErrEpochExhausted = errors.New("helix_crypto: epoch counter exhausted, re-handshake required")
	// ErrSPQREpochMissing is returned if peer commits an SPQR ratchet epoch whose PQ secret is absent (AUD-12).
	ErrSPQREpochMissing = errors.New("helix_crypto: spqr ratchet epoch secret missing")
	// ErrSPQREpochMACMismatch is returned when an SPQR v2 ratchet epoch-MAC verification fails (M-20 / OC-06).
	ErrSPQREpochMACMismatch = errors.New("helix_crypto: spqr epoch-MAC verification failed")
	// ErrStreamCorrupted is returned on subsequent Read calls after a sticky AEAD/CTX/framing failure (M-25 / OC-15).
	ErrStreamCorrupted = errors.New("helix_crypto: stream permanently failed after authentication error")
	// ErrLegacyHandshakeDisabled is returned when a peer attempts legacy HLX5/HLX6/HLR5 handshake
	// without explicit AllowLegacyV5 opt-in or attempts to bypass EKM/256-bit CTX (CODE-P0-01).
	ErrLegacyHandshakeDisabled = errors.New("helix_crypto: legacy HLX5/HLX6/HLR5 handshake disabled (use HLC8/HLX8/HLR6 with 256-bit CTX & EKM)")
	// ErrCompactRequiresEKM is returned when HLC8 (HLX8-Compact) is attempted without a >=32B RFC 5705 EKM binding.
	ErrCompactRequiresEKM = errors.New("helix_crypto: HLC8 compact handshake requires >=32B RFC 5705 EKM channel binding")
	// ErrCompactRequiresOuterPQ is returned when HLC8/HLC9 compact handshake is attempted over a classical outer TLS key exchange (M-06 / OC-03).
	ErrCompactRequiresOuterPQ = errors.New("helix_crypto: HLC8/HLC9 compact handshake requires post-quantum outer TLS key exchange")
	// ErrV76CanonicalRequired is returned when RequireV76CanonicalKEM is set on the server and
	// a legacy v7.5 HLX8/HLC8 client attempts to connect instead of canonical HLX9/HLC9 (PQLint).
	ErrV76CanonicalRequired = errors.New("helix_crypto: server requires canonical v7.6 HLX9/HLC9 X-Wing combiner")
)

// Options configures Helix v7.1/v7.2 crypto stream behavior.
type Options struct {
	RatchetBytes        int64
	RatchetInterval     time.Duration
	InitialPadMax       int  // Optional legacy random padding when DisableCellQuantize is true
	DisableCellQuantize bool // Default false -> Palette + INT8 SAC + FRUGAL morphing ENABLED
	DisableSPQR         bool // Default false -> SPQR-Helix background PQ-PCS ENABLED
	ForceChaCha20       bool // Optional override to force ChaCha20-Poly1305 instead of HW AES-256-GCM
	PreferAEGIS256      bool // Optional constant-time XChaCha20-Poly1305 (192-bit nonce) cipher suite
	DisableV6StreamHS   bool // Default false -> v7 "HLX8" X-Wing Stream HS

	// AUD-08: Explicit static server X25519 identity decoupling from PSK.
	// When omitted and RequireExplicitServerKey is false, falls back to PSK derivation for compat.
	ServerStaticSeed         []byte // Server-side >=32B seed for static X25519 identity
	ServerStaticPub          []byte // Client-side pinned 32B server static X25519 public key
	RequireExplicitServerKey bool   // Reject PSK-derived server key fallback when true

	// AUD-10: Retired Classic McEliece PDK fields (kept for compile compatibility; fail closed with ErrPDKDisabled).
	McElieceServerPriv *McEliecePrivateKey
	McElieceServerPub  *McEliecePublicKey

	// N1: Optional one-time ML-KEM-768 seed prekey stores for true 0-RTT PQ Forward Secrecy.
	PrekeyStore *PrekeyStore // Server-side 64B seed store
	PrekeyPool  *PrekeyPool  // Client-side prekey pool (auto-populated from in-band replenish frames)

	// Stage 2 (v7.2): Optional RFC 5705 EKM Channel Binding tying inner HLX8 to outer Reality TLS 1.3.
	// Zero breakage when nil; ChannelBindingFunc / ChannelBindingProvider enable per-leg EKM binding.
	ChannelBinding     []byte
	ChannelBindingFunc func(io.ReadWriteCloser) ([]byte, error)

	// Stage 2 (v7.2): Stealth shaping profile ("balanced" default <=15% BWO / 0ms delay, or "daita-max" <=2.4x BWO).
	StealthProfile string

	// CODE-P0-01: Legacy HLX5/HLX6/HLR5 handshakes are rejected fail-closed by default.
	// Only set true for explicit backwards-compat tests; HLX5/HLR5 (128-bit CTX downgrade)
	// remain unconditionally rejected whenever RFC 5705 EKM channel binding is present.
	AllowLegacyV5 bool

	// DPI-P0-3: Optional encrypted application payload folded inside HLX8 / HLC8 handshake
	// (e.g. Conflux opAttach / opAttachOK) to eliminate the fingerprintable 2nd RTT.
	HandshakePayload   []byte
	OnHandshakePayload func(cliPayload []byte) ([]byte, error)

	// v7.3 (DPI-P0-5): DisableCompactInit forces full ~1.5KB HLX8 X-Wing init even when outer
	// Reality TLS 1.3 provides >=32B RFC 5705 EKM + PQ key exchange.
	DisableCompactInit bool

	// v7.5 (M-06 / OC-03): Optional explicit override of outer TLS PQ status for isolated unit
	// tests. In production, leave nil so Helix queries raw.(OuterPQProvider).HelixOuterPQ()
	// (failing closed to false -> full HLX8 if outer PQ cannot be attested).
	OuterPQ *bool

	// v7.5 (M-20 / OC-06): Maximum time an open SPQR epoch may remain stalled while traffic
	// flows before proactive cover shards are emitted to complete the epoch (default 20s).
	SPQRPCSDeadline time.Duration

	// v7.6 (PQLint ePrint 2026/3182): Reject legacy v7.5 HLX8/HLC8 handshakes on the server
	// and require canonical length-prefixed X-Wing combiner (HLX9/HLC9).
	RequireV76CanonicalKEM bool
	// v7.6 test/compat flag: force client to emit v7.5 HLX8/HLC8 wire format.
	ForceLegacyHLX8 bool
	// v7.6 KEM Agility (FIPS 203 ML-KEM-768/1024 + pluggable FIPS 207 HQC-128):
	// selects the PQ KEM suite used by the background SPQR v2 ratchet (default: ML-KEM-768).
	SPQRKEMSuite KEMSuiteID

	// v7.6 P2-A (obfsgen, arXiv:2611.15019): Enable schedule-driven slot pacer that decouples
	// wire transmission timing and record sizes from inner application Write() calls in
	// DAITA-Max (continuous) and Balanced early-window mode (exiting into 0-delay bulk).
	EnableScheduleDriven bool
	ScheduleConfig       morph.ScheduleConfig

	// Internal handoff from handshake to newStream so st.morpher is immutable before pacer start.
	initialMorpher *morph.StreamMorpher
}

func (o Options) withDefaults() Options {
	if o.RatchetBytes <= 0 {
		o.RatchetBytes = DefaultRatchetBytes
	}
	if o.RatchetInterval <= 0 {
		o.RatchetInterval = DefaultRatchetInterval
	}
	if o.SPQRPCSDeadline <= 0 {
		o.SPQRPCSDeadline = DefaultSPQRPCSDeadline
	}
	return o
}

// blake3KeyedLenPrefixed computes an unambiguous TupleHash-style length-prefixed BLAKE3-256
// keyed hash: H_key(be32(|domain|)||domain || be32(len(parts)) || be32(|p_0|)||p_0 || ...).
// Eliminates variable-length concatenation ambiguities in v7.5 KDF paths (M-20 / OC-14).
func blake3KeyedLenPrefixed(key []byte, domain string, parts ...[]byte) [32]byte {
	var k32 [32]byte
	if len(key) == 32 {
		copy(k32[:], key)
	} else {
		k32 = blake3.Sum256(key)
	}
	defer wipe(k32[:])
	h := blake3.New(32, k32[:])
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(domain)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write([]byte(domain))
	binary.BigEndian.PutUint32(lb[:], uint32(len(parts)))
	_, _ = h.Write(lb[:])
	for _, p := range parts {
		binary.BigEndian.PutUint32(lb[:], uint32(len(p)))
		_, _ = h.Write(lb[:])
		if len(p) > 0 {
			_, _ = h.Write(p)
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func blake3Keyed(key []byte, parts ...[]byte) [32]byte {
	var k32 [32]byte
	if len(key) == 32 {
		copy(k32[:], key)
	} else {
		k32 = blake3.Sum256(key)
	}
	defer wipe(k32[:])
	h := blake3.New(32, k32[:])
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func blake3XOF(key []byte, outLen int, parts ...[]byte) []byte {
	var k32 [32]byte
	if len(key) == 32 {
		copy(k32[:], key)
	} else {
		k32 = blake3.Sum256(key)
	}
	defer wipe(k32[:])
	h := blake3.New(32, k32[:])
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	out := make([]byte, outLen)
	_, _ = io.ReadFull(h.XOF(), out)
	return out
}

func xorBytes(dst, src, mask []byte) {
	for i := range src {
		dst[i] = src[i] ^ mask[i]
	}
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	span := maxVal - minVal + 1
	return minVal + int(binary.BigEndian.Uint16(rb[:]))%span
}

func chooseCellPadV5(payloadLen int) int {
	need := frameOverhead + payloadLen
	if need >= maxCellSize {
		return 0
	}
	var target int
	switch {
	case need <= 384:
		target = randRange(420, 1460)
	case need <= 1200:
		target = randRange(need+64, need+640)
	case need <= 4096:
		target = randRange(need+32, need+512)
	default:
		const maxBulkCell = 15820
		if need >= maxBulkCell {
			return 0
		}
		maxAdd := 255
		if maxBulkCell-need < maxAdd {
			maxAdd = maxBulkCell - need
		}
		return randRange(0, maxAdd)
	}
	if target > maxCellSize {
		target = maxCellSize
	}
	if target <= need {
		return 0
	}
	return target - need
}

func derivePSKKey(psk string) [32]byte {
	return blake3.Sum256([]byte("aether-helix-psk-v5:" + psk))
}

func deriveHPKey(streamKey [32]byte) [32]byte {
	return blake3Keyed(streamKey[:], []byte("helix-hp-v5"))
}

func deriveCTXKey(streamKey [32]byte) [32]byte {
	return blake3Keyed(streamKey[:], []byte("helix-ctx-key-v71"))
}

func ratchetKey(cur [32]byte, epoch uint32, pqMix []byte) [32]byte {
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	if len(pqMix) > 0 {
		return blake3Keyed(cur[:], []byte("helix-ratchet-spqr-v5"), eb[:], pqMix)
	}
	return blake3Keyed(cur[:], []byte("helix-ratchet-v5"), eb[:])
}

// ratchetKeyWithMAC mixes the SPQR v2 epoch secret AND its chained 32-byte epoch-MAC into the
// next traffic key using unambiguous length-prefixed framing (M-20 / OC-06 / OC-14).
func ratchetKeyWithMAC(cur [32]byte, epoch uint32, pqMix []byte, epochMAC []byte) [32]byte {
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	if len(pqMix) > 0 && len(epochMAC) > 0 {
		return blake3KeyedLenPrefixed(cur[:], "helix-ratchet-spqr-v75", eb[:], pqMix, epochMAC)
	}
	return ratchetKey(cur, epoch, pqMix)
}

func deriveRatchetResSecret(cur [32]byte, cliNonce []byte) [32]byte {
	return blake3Keyed(cur[:], []byte("helix-0rtt-next-v5"), cliNonce)
}

func selectPreferredCipher(opts Options) byte {
	if opts.PreferAEGIS256 {
		return cipherAEGIS256
	}
	if opts.ForceChaCha20 {
		return cipherChaCha20Poly1305
	}
	if cpu.X86.HasAES || cpu.ARM64.HasAES {
		return cipherAES256GCM
	}
	return cipherChaCha20Poly1305
}

func cipherName(id byte) string {
	switch id {
	case cipherAES256GCM:
		return "AES-256-GCM"
	case cipherXChaCha20:
		return "XChaCha20-Poly1305"
	default:
		return "ChaCha20-Poly1305"
	}
}

func newDataAEAD(cipherID byte, key [32]byte) (cipher.AEAD, error) {
	switch cipherID {
	case cipherAES256GCM:
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case cipherXChaCha20:
		return NewStatelessAEAD(key[:])
	default:
		return chacha20poly1305.New(key[:])
	}
}

func computeLenMask(hpKey [32]byte, epoch uint32, seq uint64) uint16 {
	var in [12]byte
	binary.BigEndian.PutUint32(in[0:4], epoch)
	binary.BigEndian.PutUint64(in[4:12], seq)
	sum := blake3Keyed(hpKey[:], []byte("helix-lenmask-v5"), in[:])
	return binary.BigEndian.Uint16(sum[:2])
}

func computeLenMaskAESInto(blk cipher.Block, in, out *[16]byte, epoch uint32, seq uint64) uint16 {
	binary.BigEndian.PutUint32(in[0:4], epoch)
	binary.BigEndian.PutUint64(in[4:12], seq)
	clear(in[12:16])
	blk.Encrypt(out[:], in[:])
	return binary.BigEndian.Uint16(out[:2])
}

func computeInPlaceCTXMask(key [32]byte, aad, ctBody []byte) [16]byte {
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("helix-ctx-v5"))
	_, _ = h.Write(aad)
	_, _ = h.Write(ctBody)
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

//go:noinline
func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// HandshakeInfo records negotiated post-quantum session parameters for diagnostics.
type HandshakeInfo struct {
	CipherSuite    string `json:"cipher_suite"`
	PQAlgo         string `json:"pq_algo"`
	ZeroRTT        bool   `json:"zero_rtt"`
	ZeroRTTPQFS    bool   `json:"zero_rtt_pq_fs"`
	HandshakeMs    int64  `json:"handshake_ms"`
	ChannelBound   bool   `json:"channel_bound,omitempty"`
	StealthProfile string `json:"stealth_profile,omitempty"`
}

type rawBatchCorker interface {
	BeginBatch()
	FlushBatch() error
}

func resolveRawCorker(raw io.ReadWriteCloser) rawBatchCorker {
	cur := any(raw)
	for depth := 0; cur != nil && depth < 8; depth++ {
		if c, ok := cur.(rawBatchCorker); ok {
			return c
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			nxt := u.Unwrap()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			nxt := u.NetConn()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		break
	}
	return nil
}

// Stream is a full-duplex Aether-Helix v7.1/v7.5 stream with:
// hidden headers, counter nonces, O(1) 256-bit per-frame Bellare-Hoang CTX,
// Palette+SAC morphing, SPQR v2 background PQ-PCS, batch corking, and N1 prekey replenishment.
type Stream struct {
	raw                  io.ReadWriteCloser
	rawCorker            rawBatchCorker
	opts                 Options
	info                 HandshakeInfo
	isClient             bool
	cipherID             byte
	useLegacyCTX         bool
	resMu                sync.Mutex
	ResumptionSecret     [32]byte
	SessionMaster        [32]byte // N27: Ticketless multipath leg binding secret (SPQR v2 ratcheted)
	channelBinding       []byte   // Negotiated RFC 5705 EKM channel binding (M-19 attachTag)
	lastMixedSessionSPQR uint32   // Monotonic guard preventing duplicate SPQR mixing into SessionMaster/ResumptionSecret
	peerHSPayload        []byte   // Optional encrypted HLX8 handshake payload from peer (DPI-P0-3)
	morpher              *morph.StreamMorpher
	pacer                *streamSlotPacer

	wMu               sync.Mutex
	bw                *bufio.Writer
	batchDepth        int // M-11: outer-TLS batch corking nesting depth
	recordCoalesceCap int // AUD-15: randomized per-flush TLS record coalesce cap (<15750B)
	txKey             [32]byte
	txHPKey           [32]byte
	txHPBlock         cipher.Block
	txCTXKey          [32]byte
	txCTXHasher       *blake3.Hasher // AUD-11: reused per-epoch O(1) CTX hasher (0 allocs/frame!)
	txAEAD            cipher.AEAD
	txHPIn            [16]byte
	txHPOut           [16]byte
	txNonce           [24]byte
	txAAD             [14]byte
	txEpoch           uint32
	txSeq             uint64
	txEpochBytes      int64
	txEpochAt         time.Time
	txFrames          int64

	rMu         sync.Mutex
	br          *bufio.Reader
	rxBroken    atomic.Bool // M-25 (OC-15): sticky fail-closed latch on AEAD/CTX/framing errors
	rxErr       error       // guarded by rMu; permanently latched once rxBroken is set
	rxKey       [32]byte
	rxHPKey     [32]byte
	rxHPBlock   cipher.Block
	rxCTXKey    [32]byte
	rxCTXHasher *blake3.Hasher // AUD-11: reused per-epoch O(1) CTX verifier (0 allocs/frame!)
	rxCTXBuf    [ctxTagSize]byte
	rxAEAD      cipher.AEAD
	rxHPIn      [16]byte
	rxHPOut     [16]byte
	rxNonce     [24]byte
	rxAAD       [14]byte
	rxLenBuf    [wireLenSize]byte
	rxEpoch     uint32
	rxSeq       uint64
	rxBuf       []byte
	rxOff       int

	// Track 3A SPQR v2 continuous PQ-PCS state (with M-20 epoch-MAC chaining)
	spqr              *SPQRBraid
	spqrMu            sync.Mutex
	pendingPQTx       map[uint32][]byte
	pendingPQRx       map[uint32][]byte
	pendingPQTxMAC    map[uint32][32]byte
	pendingPQRxMAC    map[uint32][32]byte
	lastAppliedSPQRTx uint32
	lastAppliedSPQRRx uint32

	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once

	TotalTxBytes      atomic.Int64
	TotalRxBytes      atomic.Int64
	CoverCellsSent    atomic.Int64
	SACDelaysApplied  atomic.Int64
	SACCoverCellsSent   atomic.Int64
	SPQRPCSCoverSent    atomic.Int64
	ScheduledDataSlots  atomic.Int64
	ScheduledCoverSlots atomic.Int64
	TxEpochCur          atomic.Uint32
	RxEpochCur        atomic.Uint32
	SPQREpochs        atomic.Uint32
	PrekeysRecv       atomic.Int64
}

func newStream(raw io.ReadWriteCloser, isClient bool, cipherID byte, legacyCTX bool, txKey, rxKey, resSecret [32]byte, opts Options, info HandshakeInfo) (*Stream, error) {
	opts = opts.withDefaults()
	txA, err := newDataAEAD(cipherID, txKey)
	if err != nil {
		return nil, err
	}
	rxA, err := newDataAEAD(cipherID, rxKey)
	if err != nil {
		return nil, err
	}
	txHP := deriveHPKey(txKey)
	rxHP := deriveHPKey(rxKey)
	txHPBlk, err := aes.NewCipher(txHP[:])
	if err != nil {
		return nil, err
	}
	rxHPBlk, err := aes.NewCipher(rxHP[:])
	if err != nil {
		return nil, err
	}
	txCTXKey := deriveCTXKey(txKey)
	rxCTXKey := deriveCTXKey(rxKey)

	st := &Stream{
		raw:              raw,
		rawCorker:        resolveRawCorker(raw),
		opts:             opts,
		info:             info,
		isClient:         isClient,
		cipherID:         cipherID,
		useLegacyCTX:     legacyCTX,
		ResumptionSecret: resSecret,
		txKey:            txKey,
		txHPKey:          txHP,
		txHPBlock:        txHPBlk,
		txCTXKey:         txCTXKey,
		txCTXHasher:      blake3.New(ctxTagSize, txCTXKey[:]),
		txAEAD:           txA,
		txEpochAt:        time.Now(),
		bw:               bufio.NewWriterSize(raw, 64*1024),
		br:               bufio.NewReaderSize(raw, 64*1024),
		rxKey:            rxKey,
		rxHPKey:          rxHP,
		rxHPBlock:        rxHPBlk,
		rxCTXKey:         rxCTXKey,
		rxCTXHasher:      blake3.New(ctxTagSize, rxCTXKey[:]),
		rxAEAD:           rxA,
		pendingPQTx:      make(map[uint32][]byte),
		pendingPQRx:      make(map[uint32][]byte),
		pendingPQTxMAC:   make(map[uint32][32]byte),
		pendingPQRxMAC:   make(map[uint32][32]byte),
		closeCh:          make(chan struct{}),
	}
	if !opts.DisableSPQR {
		braid, berr := NewSPQRBraidWithSuite(isClient, opts.SPQRKEMSuite)
		if berr != nil {
			wipe(txKey[:])
			wipe(rxKey[:])
			wipe(resSecret[:])
			return nil, berr
		}
		st.spqr = braid
	}
	if !opts.DisableCellQuantize {
		if opts.initialMorpher != nil {
			st.morpher = opts.initialMorpher
		} else {
			st.morpher = morph.NewStreamMorpherWithProfile(isClient, morph.NormalizeProfile(opts.StealthProfile))
		}
		st.recordCoalesceCap = st.morpher.NextRecordCoalesceCap()
		if opts.EnableScheduleDriven {
			st.pacer = newStreamSlotPacer(st, opts.ScheduleConfig)
		}
	}
	return st, nil
}

func (s *Stream) Info() HandshakeInfo { return s.info }

// PeerHandshakePayload returns a copy of any optional application payload embedded by
// the peer inside the HLX8 handshake (e.g. folded Conflux opAttach/opAttachOK), or nil.
func (s *Stream) PeerHandshakePayload() []byte {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if len(s.peerHSPayload) == 0 {
		return nil
	}
	return append([]byte(nil), s.peerHSPayload...)
}

func (s *Stream) sleepCancellable(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	t := time.NewTimer(d)
	select {
	case <-t.C:
		return nil
	case <-s.closeCh:
		t.Stop()
		return io.ErrClosedPipe
	}
}

func storeBoundedPQEpochLocked(m map[uint32][]byte, macMap map[uint32][32]byte, ep uint32, sec []byte, mac [32]byte, hasMAC bool, limit int) {
	if old, ok := m[ep]; ok {
		wipe(old)
	}
	m[ep] = sec
	if macMap != nil {
		if hasMAC {
			macMap[ep] = mac
		} else {
			delete(macMap, ep)
		}
	}
	for len(m) > limit {
		var minEp uint32
		first := true
		for k := range m {
			if first || k < minEp {
				minEp = k
				first = false
			}
		}
		if !first {
			wipe(m[minEp])
			delete(m, minEp)
			if macMap != nil {
				if mv, ok := macMap[minEp]; ok {
					wipe(mv[:])
					delete(macMap, minEp)
				}
			}
		} else {
			break
		}
	}
}

func (s *Stream) setSessionMaster(master [32]byte) {
	s.resMu.Lock()
	s.SessionMaster = master
	s.resMu.Unlock()
	if s.spqr != nil {
		s.spqr.InitEpochChain(master)
	}
}

func (s *Stream) setChannelBinding(cb []byte) {
	if len(cb) == 0 {
		return
	}
	cp := make([]byte, len(cb))
	copy(cp, cb)
	s.resMu.Lock()
	s.channelBinding = cp
	s.resMu.Unlock()
}

// mixSPQRIntoSessionSecrets ratchets BOTH SessionMaster and ResumptionSecret with a completed
// SPQR v2 ML-KEM-768 epoch secret under resMu so 0-RTT legs and Conflux attachTag inherit fresh
// post-quantum entropy and rotate nextRes forward (M-20 / OC-03 / OC-06).
func (s *Stream) mixSPQRIntoSessionSecrets(spqrEp uint32, pqMix []byte) {
	if spqrEp == 0 || len(pqMix) == 0 {
		return
	}
	var epB [4]byte
	binary.BigEndian.PutUint32(epB[:], spqrEp)
	s.resMu.Lock()
	if !s.closed.Load() && spqrEp > s.lastMixedSessionSPQR {
		s.lastMixedSessionSPQR = spqrEp
		newMaster := blake3KeyedLenPrefixed(s.SessionMaster[:], "helix-spqr-master-v75", epB[:], pqMix)
		newRes := blake3KeyedLenPrefixed(s.ResumptionSecret[:], "helix-spqr-resume-v75", epB[:], pqMix)
		wipe(s.SessionMaster[:])
		wipe(s.ResumptionSecret[:])
		s.SessionMaster = newMaster
		s.ResumptionSecret = newRes
	}
	s.resMu.Unlock()
}

// GetSessionMaster returns a thread-safe snapshot of the stream's current SessionMaster under resMu.
func (s *Stream) GetSessionMaster() [32]byte {
	s.resMu.Lock()
	out := s.SessionMaster
	s.resMu.Unlock()
	return out
}

// GetResumptionSecret returns a thread-safe snapshot of the stream's current ResumptionSecret under resMu.
func (s *Stream) GetResumptionSecret() [32]byte {
	s.resMu.Lock()
	out := s.ResumptionSecret
	s.resMu.Unlock()
	return out
}

// ChannelBinding returns a defensive copy of the stream's negotiated RFC 5705 EKM channel binding,
// or nil if this leg did not negotiate channel binding (used by M-19 Conflux ComputeAttachTag).
func (s *Stream) ChannelBinding() []byte {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	if len(s.channelBinding) == 0 {
		return nil
	}
	out := make([]byte, len(s.channelBinding))
	copy(out, s.channelBinding)
	return out
}

// ResSecret returns the stream's current ratcheted 0-RTT resumption secret (AUD-09).
func (s *Stream) ResSecret() [32]byte {
	return s.GetResumptionSecret()
}

// SetResSecret updates the stream's 0-RTT resumption secret for ratchet persistence (AUD-09).
func (s *Stream) SetResSecret(secret [32]byte) {
	s.resMu.Lock()
	s.ResumptionSecret = secret
	s.resMu.Unlock()
}

// SetStealthProfile switches the stream's Palette+SAC shaping profile at runtime ("balanced" | "daita-max").
func (s *Stream) SetStealthProfile(profile string) {
	p := morph.NormalizeProfile(profile)
	s.wMu.Lock()
	s.opts.StealthProfile = string(p)
	if s.morpher != nil {
		s.morpher.SetProfile(p)
	}
	s.wMu.Unlock()
}

// StealthProfile returns the active shaping profile name ("balanced" | "daita-max").
func (s *Stream) StealthProfile() string {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.morpher != nil {
		return string(s.morpher.Profile())
	}
	return string(morph.NormalizeProfile(s.opts.StealthProfile))
}

// Morpher exposes the underlying Palette+SAC StreamMorpher (nil when DisableCellQuantize is true).
func (s *Stream) Morpher() *morph.StreamMorpher {
	return s.morpher
}

func (s *Stream) activeOverhead() int {
	if s.useLegacyCTX {
		return legacyFrameOverhead
	}
	return frameOverhead
}

func (s *Stream) activeMaxPayload() int {
	return maxCellSize - s.activeOverhead()
}

// SendPrekeys delivers fresh N1 one-time ML-KEM-768 encapsulation keys in-band over the encrypted stream.
// AUD-15: shapes padding via StreamMorpher when enabled instead of emitting fixed ~1340B unmorphed bursts.
func (s *Stream) SendPrekeys(entries []PrekeyEntry) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	ov := s.activeOverhead()
	maxPay := maxCellSize - ov
	for _, e := range entries {
		if err := s.maybeRatchetLocked(); err != nil {
			return err
		}
		pay := SerializePrekeyEntry(e)
		pad := randRange(32, 224)
		if !s.opts.DisableCellQuantize && s.morpher != nil {
			_, pad = s.morpher.ChooseDataSlot(len(pay), ov, maxPay)
		}
		if err := s.writeFrameLocked(flagPrekeyReplenish, pay, pad); err != nil {
			return err
		}
		s.txFrames++
		s.txEpochBytes += int64(len(pay))
	}
	return nil
}

// =============================================================================
// AUD-08: Explicit Static Server Key Resolution (Decoupled from PSK)
// =============================================================================

func resolveServerStaticKey(psk string, opts Options) (*ecdh.PrivateKey, error) {
	if len(opts.ServerStaticSeed) > 0 {
		return DeriveServerStaticKeyFromSeed(opts.ServerStaticSeed)
	}
	if opts.RequireExplicitServerKey {
		return nil, ErrExplicitServerKeyRequired
	}
	return DeriveServerStaticKey(psk, nil)
}

func resolveClientServerStaticPub(psk string, opts Options) (*ecdh.PublicKey, error) {
	if len(opts.ServerStaticPub) > 0 {
		if len(opts.ServerStaticPub) != 32 {
			return nil, fmt.Errorf("helix_crypto: ServerStaticPub must be 32 bytes (got %d)", len(opts.ServerStaticPub))
		}
		return ecdh.X25519().NewPublicKey(opts.ServerStaticPub)
	}
	if opts.RequireExplicitServerKey {
		return nil, ErrExplicitServerKeyRequired
	}
	if len(opts.ServerStaticSeed) > 0 {
		pubBytes, err := DeriveServerStaticPubFromSeed(opts.ServerStaticSeed)
		if err != nil {
			return nil, err
		}
		return ecdh.X25519().NewPublicKey(pubBytes)
	}
	pubBytes, err := DeriveServerStaticPub(psk, nil)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(pubBytes)
}

// =============================================================================
// FULL 1-RTT HANDSHAKE (Default: "HLX8" X-Wing; Fallback: "HLX6")
// =============================================================================

func ClientHandshake(raw io.ReadWriteCloser, psk string, opts Options) (*Stream, error) {
	if !opts.DisableV6StreamHS {
		return clientHandshakeV6(raw, psk, opts)
	}
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}

	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, fmt.Errorf("helix server static pub: %w", err)
	}
	cliX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES, err := cliX.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES)

	cliPQ, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ekBytes := cliPQ.EncapsulationKey().Bytes()
	cliPubX := cliX.PublicKey().Bytes()
	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}

	ekWire, err := KemeleonEncodeEK768Checked(ekBytes)
	if err != nil {
		return nil, fmt.Errorf("helix v5.1 kemeleon encode: %w", err)
	}
	cipherID := selectPreferredCipher(opts)

	hsPad := randRange(minHSPad, maxHSPad)
	plainLen := 4 + 8 + 2 + 1 + 32 + len(ekWire) + hsPad
	plainBody := make([]byte, plainLen)
	copy(plainBody[0:4], magicV51)
	binary.BigEndian.PutUint64(plainBody[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plainBody[12:14], uint16(hsPad))
	plainBody[14] = cipherID
	copy(plainBody[15:47], cliPubX)
	copy(plainBody[47:47+len(ekWire)], ekWire)
	if hsPad > 0 {
		_, _ = rand.Read(plainBody[47+len(ekWire):])
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce[:])
	authTag := blake3KeyedWithOptionalCB(pskKey[:], cb, []byte("helix-cli-auth-v5"), ssES, plainBody, cliNonce[:])

	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[0:32], cliNonce[:])
	xorBytes(cliMsg[32:32+plainLen], plainBody, c2sMask)
	copy(cliMsg[32+plainLen:], authTag[:])

	if _, err := raw.Write(cliMsg); err != nil {
		return nil, fmt.Errorf("helix v5 client write hello: %w", err)
	}

	var srvHdr [34]byte
	if _, err := io.ReadFull(raw, srvHdr[:]); err != nil {
		return nil, fmt.Errorf("helix v5 client read server prefix: %w", err)
	}
	srvNonce := srvHdr[:32]
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce[:], srvNonce)
	var unmaskedPad [2]byte
	xorBytes(unmaskedPad[:], srvHdr[32:34], padLenMask)
	srvPad := int(binary.BigEndian.Uint16(unmaskedPad[:]))
	if srvPad > 2048 {
		return nil, fmt.Errorf("helix v5 invalid server pad %d", srvPad)
	}

	srvPlainLen := 32 + mlkem.CiphertextSize768 + srvPad
	srvRest := make([]byte, srvPlainLen+32)
	if _, err := io.ReadFull(raw, srvRest); err != nil {
		return nil, fmt.Errorf("helix v5 client read server hello: %w", err)
	}
	maskedSrvBody := srvRest[:srvPlainLen]
	srvConfirm := srvRest[srvPlainLen:]

	s2cMask := blake3XOF(pskKey[:], srvPlainLen, []byte("helix-obfukem-s2c-v5"), cliNonce[:], srvNonce)
	srvBody := make([]byte, srvPlainLen)
	xorBytes(srvBody, maskedSrvBody, s2cMask)
	srvPubXBytes := srvBody[:32]
	ctPQ := srvBody[32 : 32+mlkem.CiphertextSize768]

	srvPubX, err := ecdh.X25519().NewPublicKey(srvPubXBytes)
	if err != nil {
		return nil, fmt.Errorf("helix v5 invalid server x25519: %w", err)
	}
	ssEE, err := cliX.ECDH(srvPubX)
	if err != nil {
		return nil, fmt.Errorf("helix v5 x25519 ecdh: %w", err)
	}
	ssPQ, err := cliPQ.Decapsulate(ctPQ)
	if err != nil {
		wipe(ssEE)
		return nil, fmt.Errorf("helix v5 mlkem768 decapsulate: %w", err)
	}
	defer wipe(ssEE)
	defer wipe(ssPQ)

	th := blake3KeyedWithOptionalCB(pskKey[:], cb, []byte("helix-th-v5"), cliMsg, srvHdr[:], maskedSrvBody)
	master := blake3Keyed(pskKey[:], []byte("helix-master-v5"), ssEE, ssES, ssPQ, th[:])

	wantConfirm := blake3Keyed(master[:], []byte("helix-srv-confirm-v5"), th[:])
	if subtle.ConstantTimeCompare(srvConfirm, wantConfirm[:]) != 1 {
		wipe(master[:])
		return nil, errors.New("helix v5 server confirm MAC mismatch (possible MITM!)")
	}

	c2sKey := blake3Keyed(master[:], []byte("helix-c2s-v5"), th[:])
	s2cKey := blake3Keyed(master[:], []byte("helix-s2c-v5"), th[:])
	resSecret := blake3Keyed(master[:], []byte("helix-resume-v5"), th[:])
	st, err := newStream(raw, true, cipherID, false, c2sKey, s2cKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         "Kemeleon-ObfuKEM-v5.1(X25519-EE+ES+ML-KEM-768)",
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(master[:])
		return nil, err
	}
	st.setSessionMaster(master) // AUD-24: always populate SessionMaster
	st.setChannelBinding(cb)
	return st, nil
}

// =============================================================================
// 0-RTT RESUMPTION ("HLR6"): N1 One-Time ML-KEM-768 Prekey + Ratcheted Fallback
// =============================================================================

func ClientResume0RTT(raw io.ReadWriteCloser, psk string, sessionID [16]byte, resSecret [32]byte, opts Options) (*Stream, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, err
	}

	srvStaticPub, err := resolveClientServerStaticPub(psk, opts)
	if err != nil {
		return nil, err
	}
	cliX0, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssES0, err := cliX0.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}
	defer wipe(ssES0)

	var cliNonce [32]byte
	if _, err := rand.Read(cliNonce[:]); err != nil {
		return nil, err
	}

	var hasPQPrekey byte
	var prekeyID [PrekeyIDSize]byte
	var ctPQ0 []byte
	var ssPQ0 []byte
	if opts.PrekeyPool != nil {
		if pk, ok := opts.PrekeyPool.Pop(); ok {
			if ek, err := mlkem.NewEncapsulationKey768(pk.EK); err == nil {
				ssPQ0, ctPQ0 = ek.Encapsulate()
				defer wipe(ssPQ0)
				hasPQPrekey = 1
				prekeyID = pk.ID
			}
		}
	}

	cipherID := selectPreferredCipher(opts)
	hsPad := randRange(48, 256)
	plainLen := 63 + hsPad
	if hasPQPrekey == 1 {
		plainLen += PrekeyIDSize + len(ctPQ0)
	}
	plain := make([]byte, plainLen)
	copy(plain[0:4], magicRes51)
	binary.BigEndian.PutUint64(plain[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plain[12:14], uint16(hsPad))
	plain[14] = hasPQPrekey | (cipherID << 4)
	copy(plain[15:31], sessionID[:])
	copy(plain[31:63], cliX0.PublicKey().Bytes())
	off := 63
	if hasPQPrekey == 1 {
		copy(plain[off:off+PrekeyIDSize], prekeyID[:])
		off += PrekeyIDSize
		copy(plain[off:off+len(ctPQ0)], ctPQ0)
		off += len(ctPQ0)
	}
	if hsPad > 0 {
		_, _ = rand.Read(plain[off:])
	}

	mask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce[:])
	ticketAuth := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-auth-v5"), ssES0, ssPQ0, plain, cliNonce[:])

	wire := make([]byte, 32+plainLen+32)
	copy(wire[0:32], cliNonce[:])
	xorBytes(wire[32:32+plainLen], plain, mask)
	copy(wire[32+plainLen:], ticketAuth[:])
	if _, err := raw.Write(wire); err != nil {
		return nil, fmt.Errorf("helix v5 0-rtt write: %w", err)
	}

	legMaster := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-master-v5"), ssES0, ssPQ0, sessionID[:], cliNonce[:])
	c2sKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-c2s-v5"), cliNonce[:])
	s2cKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-s2c-v5"), cliNonce[:])
	nextRes := deriveRatchetResSecret(resSecret, cliNonce[:])

	pqAlgo := "0RTT-X25519-FS-Ratcheted"
	if hasPQPrekey == 1 {
		pqAlgo = "0RTT-N1-OneTime-ML-KEM-768-PQFS"
	}
	st, err := newStream(raw, true, cipherID, false, c2sKey, s2cKey, nextRes, opts, HandshakeInfo{
		CipherSuite:    "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR",
		PQAlgo:         pqAlgo,
		ZeroRTT:        true,
		ZeroRTTPQFS:    hasPQPrekey == 1,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(legMaster[:])
		return nil, err
	}
	st.setSessionMaster(legMaster) // AUD-24: always populate SessionMaster
	st.setChannelBinding(cb)
	return st, nil
}

// =============================================================================
// SERVER HANDSHAKE & 0-RTT ACCEPTOR ("HLX8", "HLX6", "HLR6")
// =============================================================================

func ServerHandshake(raw io.ReadWriteCloser, psk string, rc *fep.ReplayCache, opts Options) (*Stream, error) {
	st, _, _, err := ServerHandshakeOrResume(raw, psk, rc, nil, opts)
	return st, err
}

func ServerHandshakeOrResume(
	raw io.ReadWriteCloser,
	psk string,
	rc *fep.ReplayCache,
	lookupResume func([16]byte) ([32]byte, bool),
	opts Options,
) (*Stream, [16]byte, bool, error) {
	var multi func([16]byte) ([][32]byte, bool)
	if lookupResume != nil {
		multi = func(sid [16]byte) ([][32]byte, bool) {
			sec, ok := lookupResume(sid)
			if !ok {
				return nil, false
			}
			return [][32]byte{sec}, true
		}
	}
	return ServerHandshakeOrResumeMulti(raw, psk, rc, multi, opts)
}

// ServerHandshakeOrResumeMulti accepts a bounded ring of recent valid 0-RTT resumption secrets
// per session so in-flight SPQR or concurrent-leg ratchets never cause false 0-rtt auth failures.
// Replay immunity remains strictly enforced by ReplayCache (per-cliNonce) and one-time PrekeyStore.
func ServerHandshakeOrResumeMulti(
	raw io.ReadWriteCloser,
	psk string,
	rc *fep.ReplayCache,
	lookupResume func([16]byte) ([][32]byte, bool),
	opts Options,
) (*Stream, [16]byte, bool, error) {
	t0 := time.Now()
	pskKey := derivePSKKey(psk)
	defer wipe(pskKey[:])

	srvStaticKey, err := resolveServerStaticKey(psk, opts)
	if err != nil {
		return nil, [16]byte{}, false, err
	}

	// CODE-P0-01: Resolve RFC 5705 EKM channel binding ONCE up front before magic dispatch
	// so NO handshake path (HLX8, HLR6, or legacy HLX6/HLX5/HLR5) can bypass EKM!
	cb, err := resolveChannelBinding(raw, opts)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	outerPQ := resolveOuterPQ(raw, opts)

	var prefix [47]byte
	if _, err := io.ReadFull(raw, prefix[:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 server read prefix: %w", err)
	}
	cliNonce := prefix[:32]
	preMask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), cliNonce)
	var prePlain [15]byte
	xorBytes(prePlain[:], prefix[32:47], preMask)

	magic := string(prePlain[0:4])
	tsSec := int64(binary.BigEndian.Uint64(prePlain[4:12]))
	hsPad := int(binary.BigEndian.Uint16(prePlain[12:14]))
	if hsPad > 2048 {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 bad hsPad %d", hsPad)
	}
	nowSec := time.Now().Unix()
	if nowSec-tsSec > maxClockSkewSec || tsSec-nowSec > maxClockSkewSec {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 timestamp skew rejected (%ds)", nowSec-tsSec)
	}

	// -------------------- PATH 0: v7.6 CANONICAL ("HLC9"/"HLX9"), v7.5 COMPAT ("HLC8"/"HLX8") & RETIRED PDK ("HLX7") --------------------
	if magic == magicV76Compact {
		return serverHandshakeV7Compact(raw, pskKey, srvStaticKey, rc, cb, outerPQ, prefix, prePlain, hsPad, true, opts, t0)
	}
	if magic == magicV76XWing {
		return serverHandshakeV7XWing(raw, pskKey, srvStaticKey, rc, cb, prefix, prePlain, hsPad, true, opts, t0)
	}
	if magic == magicV7Compact {
		if opts.RequireV76CanonicalKEM {
			return nil, [16]byte{}, false, ErrV76CanonicalRequired
		}
		return serverHandshakeV7Compact(raw, pskKey, srvStaticKey, rc, cb, outerPQ, prefix, prePlain, hsPad, false, opts, t0)
	}
	if magic == magicV7XWing {
		if opts.RequireV76CanonicalKEM {
			return nil, [16]byte{}, false, ErrV76CanonicalRequired
		}
		return serverHandshakeV7XWing(raw, pskKey, srvStaticKey, rc, cb, prefix, prePlain, hsPad, false, opts, t0)
	}
	if magic == magicV6 {
		return serverHandshakeV6(raw, psk, pskKey, srvStaticKey, rc, prefix, prePlain, hsPad, opts, t0)
	}

	// -------------------- PATH A: 0-RTT RESUMPTION ("HLR6" + "HLR5" compat) --------------------
	if magic == magicRes51 || magic == magicResV5 {
		if lookupResume == nil {
			return nil, [16]byte{}, false, errors.New("helix v5 0-rtt resumption not enabled")
		}
		isV51 := (magic == magicRes51)
		// CODE-P0-01: Reject HLR5 (128-bit legacy CTX downgrade) fail-closed by default
		// AND unconditionally whenever EKM channel binding is present!
		if !isV51 && (!opts.AllowLegacyV5 || len(cb) > 0) {
			return nil, [16]byte{}, false, ErrLegacyHandshakeDisabled
		}
		var hasPQPrekey byte
		var cipherID byte = cipherChaCha20Poly1305
		if isV51 {
			hasPQPrekey = prePlain[14] & 0x01
			cipherID = prePlain[14] >> 4
			if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherAEGIS256 {
				return nil, [16]byte{}, false, errors.New("helix v5.1 invalid 0-rtt cipher")
			}
		} else {
			hasPQPrekey = prePlain[14]
			if hasPQPrekey != 0 && hasPQPrekey != 1 {
				return nil, [16]byte{}, false, errors.New("helix v5 invalid 0-rtt flag")
			}
		}
		plainLen := 63 + hsPad
		if hasPQPrekey == 1 {
			plainLen += PrekeyIDSize + mlkem.CiphertextSize768
		}
		restLen := (plainLen - 15) + 32
		rest := make([]byte, restLen)
		if _, err := io.ReadFull(raw, rest); err != nil {
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 server read 0-rtt body: %w", err)
		}
		fullMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce)
		plain := make([]byte, plainLen)
		copy(plain[:15], prePlain[:])
		xorBytes(plain[15:], rest[:plainLen-15], fullMask[15:])
		gotAuth := rest[plainLen-15:]

		var sid [16]byte
		copy(sid[:], plain[15:31])
		cliPubX0, err := ecdh.X25519().NewPublicKey(plain[31:63])
		if err != nil {
			return nil, [16]byte{}, false, fmt.Errorf("helix v5 0-rtt bad x25519: %w", err)
		}
		ssES0, err := srvStaticKey.ECDH(cliPubX0)
		if err != nil {
			return nil, [16]byte{}, false, err
		}
		defer wipe(ssES0)

		resCandidates, ok := lookupResume(sid)
		if !ok || len(resCandidates) == 0 {
			return nil, [16]byte{}, false, errors.New("helix v5 0-rtt unknown session")
		}

		// AUD-09 FIX: Peek prekey WITHOUT consuming it yet, verify wantAuth FIRST,
		// and ONLY AFTER authentication passes consume the prekey and record in ReplayCache!
		// Prevents active unauthenticated attackers from exhausting prekeys or poisoning ReplayCache.
		var ssPQ0 []byte
		var pid [PrekeyIDSize]byte
		if hasPQPrekey == 1 {
			if opts.PrekeyStore == nil {
				return nil, [16]byte{}, false, errors.New("helix v5 N1 prekey store missing on server")
			}
			copy(pid[:], plain[63:63+PrekeyIDSize])
			ctPQ0 := plain[63+PrekeyIDSize : 63+PrekeyIDSize+mlkem.CiphertextSize768]
			ssPQ0, err = opts.PrekeyStore.DecapsulatePeekForSession(sid, pid, ctPQ0)
			if err != nil {
				return nil, [16]byte{}, false, err
			}
			defer wipe(ssPQ0)
		}

		var resSecret [32]byte
		matched := false
		for i := range resCandidates {
			cand := resCandidates[i]
			wantAuth := blake3KeyedWithOptionalCB(cand[:], cb, []byte("helix-0rtt-auth-v5"), ssES0, ssPQ0, plain, cliNonce)
			if subtle.ConstantTimeCompare(gotAuth, wantAuth[:]) == 1 && !matched {
				resSecret = cand
				matched = true
			}
		}
		for i := range resCandidates {
			wipe(resCandidates[i][:])
		}
		defer wipe(resSecret[:])
		if !matched {
			return nil, [16]byte{}, false, errors.New("helix v5 0-rtt auth failed")
		}

		// Auth succeeded! NOW atomically consume & zero the one-time N1 seed AND record ReplayCache!
		if hasPQPrekey == 1 {
			if !opts.PrekeyStore.Consume(pid) {
				return nil, [16]byte{}, false, errors.New("helix N1 prekey already consumed (0-RTT replay)")
			}
		}
		if rc != nil {
			var rkey [16]byte
			copy(rkey[:], cliNonce[:16])
			if !rc.CheckAndAdd(rkey) {
				return nil, [16]byte{}, false, errors.New("helix v5 0-rtt replay rejected")
			}
		}

		legMaster := blake3KeyedWithOptionalCB(resSecret[:], cb, []byte("helix-0rtt-master-v5"), ssES0, ssPQ0, sid[:], cliNonce)
		c2sKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-c2s-v5"), cliNonce)
		s2cKey := blake3Keyed(legMaster[:], []byte("helix-0rtt-s2c-v5"), cliNonce)
		nextRes := deriveRatchetResSecret(resSecret, cliNonce)

		pqAlgo := "0RTT-X25519-FS-Ratcheted"
		if hasPQPrekey == 1 {
			pqAlgo = "0RTT-N1-OneTime-ML-KEM-768-PQFS"
		}
		csName := "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR"
		if !isV51 {
			csName = "H14-HiddenHdr-InPlaceCTX-ChaCha20Poly1305+SPQR"
		}
		st, err := newStream(raw, false, cipherID, !isV51, s2cKey, c2sKey, nextRes, opts, HandshakeInfo{
			CipherSuite:    csName,
			PQAlgo:         pqAlgo,
			ZeroRTT:        true,
			ZeroRTTPQFS:    hasPQPrekey == 1,
			HandshakeMs:    time.Since(t0).Milliseconds(),
			ChannelBound:   len(cb) > 0,
			StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
		})
		if err != nil {
			wipe(legMaster[:])
			return nil, [16]byte{}, false, err
		}
		st.setSessionMaster(legMaster) // AUD-24: always populate SessionMaster
		st.setChannelBinding(cb)
		return st, sid, true, nil
	}

	// -------------------- PATH B: FULL 1-RTT LEGACY HANDSHAKE ("HLX6" v5.1 + "HLX5" v5.0 compat) --------------------
	if magic != magicV51 && magic != magicV5 {
		return nil, [16]byte{}, false, errors.New("helix v5 bad magic / PSK")
	}
	isV51 := (magic == magicV51)
	// CODE-P0-01: Close HLX5/HLX6 EKM bypass & 128-bit CTX downgrade fail-closed!
	// By default reject both HLX6 and HLX5; even under explicit AllowLegacyV5,
	// HLX5 (128-bit legacy CTX) is strictly forbidden whenever EKM channel binding is present.
	if !opts.AllowLegacyV5 || (!isV51 && len(cb) > 0) {
		return nil, [16]byte{}, false, ErrLegacyHandshakeDisabled
	}
	var cipherID byte = cipherChaCha20Poly1305
	hdrExtra := 0
	if isV51 {
		cipherID = prePlain[14]
		if cipherID != cipherAES256GCM && cipherID != cipherChaCha20Poly1305 && cipherID != cipherAEGIS256 {
			return nil, [16]byte{}, false, errors.New("helix v5.1 invalid cipherID")
		}
		hdrExtra = 1
	}
	plainLen := 4 + 8 + 2 + hdrExtra + 32 + mlkem.EncapsulationKeySize768 + hsPad
	cliMsg := make([]byte, 32+plainLen+32)
	copy(cliMsg[:47], prefix[:])
	if _, err := io.ReadFull(raw, cliMsg[47:]); err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 server read hello body: %w", err)
	}

	c2sMask := blake3XOF(pskKey[:], plainLen, []byte("helix-obfukem-c2s-v5"), cliNonce)
	plainBody := make([]byte, plainLen)
	xorBytes(plainBody, cliMsg[32:32+plainLen], c2sMask)

	pubOff := 14 + hdrExtra
	cliPubXBytes := plainBody[pubOff : pubOff+32]
	ekRaw := plainBody[pubOff+32 : pubOff+32+mlkem.EncapsulationKeySize768]
	ekBytes := ekRaw
	if isV51 {
		ekBytes = KemeleonDecodeEK768(ekRaw)
	}
	cliAuth := cliMsg[32+plainLen:]

	cliPubX, err := ecdh.X25519().NewPublicKey(cliPubXBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 invalid client x25519: %w", err)
	}
	ssES, err := srvStaticKey.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	defer wipe(ssES)

	wantAuth := blake3KeyedWithOptionalCB(pskKey[:], cb, []byte("helix-cli-auth-v5"), ssES, plainBody, cliNonce)
	if subtle.ConstantTimeCompare(cliAuth, wantAuth[:]) != 1 {
		return nil, [16]byte{}, false, errors.New("helix v5 client auth failed")
	}
	if rc != nil {
		var rkey [16]byte
		copy(rkey[:], cliNonce[:16])
		if !rc.CheckAndAdd(rkey) {
			return nil, [16]byte{}, false, errors.New("helix v5 replay rejected")
		}
	}

	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 invalid mlkem768 ek: %w", err)
	}
	srvX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	ssEE, err := srvX.ECDH(cliPubX)
	if err != nil {
		return nil, [16]byte{}, false, err
	}
	ssPQ, ctPQ := ek.Encapsulate()
	defer wipe(ssEE)
	defer wipe(ssPQ)

	var srvNonce [32]byte
	if _, err := rand.Read(srvNonce[:]); err != nil {
		return nil, [16]byte{}, false, err
	}
	srvPad := randRange(minHSPad, maxHSPad)
	var srvHdr [34]byte
	copy(srvHdr[:32], srvNonce[:])
	var rawPadLen [2]byte
	binary.BigEndian.PutUint16(rawPadLen[:], uint16(srvPad))
	padLenMask := blake3XOF(pskKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce, srvNonce[:])
	xorBytes(srvHdr[32:34], rawPadLen[:], padLenMask)

	srvPlain := make([]byte, 32+len(ctPQ)+srvPad)
	copy(srvPlain[:32], srvX.PublicKey().Bytes())
	copy(srvPlain[32:32+len(ctPQ)], ctPQ)
	if srvPad > 0 {
		_, _ = rand.Read(srvPlain[32+len(ctPQ):])
	}
	s2cMask := blake3XOF(pskKey[:], len(srvPlain), []byte("helix-obfukem-s2c-v5"), cliNonce, srvNonce[:])
	maskedSrvBody := make([]byte, len(srvPlain))
	xorBytes(maskedSrvBody, srvPlain, s2cMask)

	th := blake3KeyedWithOptionalCB(pskKey[:], cb, []byte("helix-th-v5"), cliMsg, srvHdr[:], maskedSrvBody)
	master := blake3Keyed(pskKey[:], []byte("helix-master-v5"), ssEE, ssES, ssPQ, th[:])

	confirm := blake3Keyed(master[:], []byte("helix-srv-confirm-v5"), th[:])
	srvMsg := make([]byte, 34+len(maskedSrvBody)+32)
	copy(srvMsg[0:34], srvHdr[:])
	copy(srvMsg[34:34+len(maskedSrvBody)], maskedSrvBody)
	copy(srvMsg[34+len(maskedSrvBody):], confirm[:])

	if _, err := raw.Write(srvMsg); err != nil {
		wipe(master[:])
		return nil, [16]byte{}, false, fmt.Errorf("helix v5 server write hello: %w", err)
	}

	c2sKey := blake3Keyed(master[:], []byte("helix-c2s-v5"), th[:])
	s2cKey := blake3Keyed(master[:], []byte("helix-s2c-v5"), th[:])
	resSecret := blake3Keyed(master[:], []byte("helix-resume-v5"), th[:])
	csName := "H14-HiddenHdr-AESHP-" + cipherName(cipherID) + "+CMT4+SPQR"
	pqName := "Kemeleon-ObfuKEM-v5.1(X25519-EE+ES+ML-KEM-768)"
	if !isV51 {
		csName = "H14-HiddenHdr-InPlaceCTX-ChaCha20Poly1305+SPQR"
		pqName = "ObfuKEM-v5(X25519-EE+ES+ML-KEM-768)"
	}
	st, err := newStream(raw, false, cipherID, !isV51, s2cKey, c2sKey, resSecret, opts, HandshakeInfo{
		CipherSuite:    csName,
		PQAlgo:         pqName,
		HandshakeMs:    time.Since(t0).Milliseconds(),
		ChannelBound:   len(cb) > 0,
		StealthProfile: string(morph.NormalizeProfile(opts.StealthProfile)),
	})
	if err != nil {
		wipe(master[:])
		return nil, [16]byte{}, false, err
	}
	st.setSessionMaster(master) // AUD-24: always populate SessionMaster
	st.setChannelBinding(cb)
	return st, [16]byte{}, false, nil
}

// =============================================================================
// H14 ZERO-LEAKAGE FRAMING + O(1) 256-BIT PER-FRAME CTX + SPQR PIGGYBACK
// =============================================================================

var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxCellSize+128)
		return &b
	},
}

func (s *Stream) writeFrameLocked(flags byte, payload []byte, padLen int) error {
	return s.writeFrameLockedMode(flags, payload, padLen, true)
}

func (s *Stream) writeFrameLockedMode(flags byte, payload []byte, padLen int, flushNow bool) error {
	// CODE-P1-01 FIX: Reserve sequence slot (maxSeqPerEpoch - 1) strictly for flagRatchet
	// so hitting the per-epoch sequence cap triggers a clean ratchet instead of permanently
	// bricking the stream with ErrEpochExhausted!
	baseFlag := flags &^ flagSPQRMask
	if baseFlag == flagRatchet {
		if s.txSeq >= maxSeqPerEpoch {
			return ErrEpochExhausted
		}
	} else {
		if s.txSeq >= maxSeqPerEpoch-1 {
			return ErrEpochExhausted
		}
	}
	maxPay := s.activeMaxPayload()
	if len(payload) > maxPay {
		return fmt.Errorf("helix frame payload %d exceeds max %d", len(payload), maxPay)
	}
	// AUD-11: Defensively clamp padLen so plainLen + overhead NEVER exceeds maxCellSize or panics!
	if padLen < 0 {
		padLen = 0
	}
	if maxPad := maxPay - len(payload); padLen > maxPad {
		padLen = maxPad
	}

	wirePtr := frameBufPool.Get().(*[]byte)
	defer frameBufPool.Put(wirePtr)

	// Track 3A SPQR-Helix: whenever padding slack >= 70B, piggyback a 70B ML-KEM-768 erasure shard at 0B wire burst!
	var spqrShard []byte
	if s.spqr != nil && padLen >= spqrWireSize && (flags == flagData || flags == flagCover) {
		if sh, ok := s.spqr.NextOutboundShard(); ok {
			spqrShard = sh
			flags |= flagSPQRMask
		}
	}

	// Zero-Alloc In-Place AEAD: write plaintext directly at wire[2:] and Seal in-place!
	plainLen := plainMetaSize + len(payload) + padLen
	wire := (*wirePtr)[:wireLenSize+plainLen]
	plain := wire[wireLenSize : wireLenSize+plainLen]
	plain[0] = flags
	binary.BigEndian.PutUint16(plain[1:3], uint16(padLen))
	copy(plain[3:3+len(payload)], payload)
	if padLen > 0 {
		padStart := 3 + len(payload)
		if len(spqrShard) > 0 {
			zeroPrefix := padLen - len(spqrShard)
			if zeroPrefix > 0 {
				clear(plain[padStart : padStart+zeroPrefix])
			}
			copy(plain[padStart+zeroPrefix:plainLen], spqrShard)
		} else {
			clear(plain[padStart:plainLen])
		}
	}

	aeadCipherLen := plainLen + chacha20poly1305.Overhead
	cipherLen := aeadCipherLen
	if !s.useLegacyCTX {
		cipherLen += ctxTagSize // AUD-11: append 32B O(1) 256-bit Bellare-Hoang CTX tag!
	}

	nonce := fillFrameNonce(&s.txNonce, s.cipherID, s.txEpoch, s.txSeq)
	copy(s.txAAD[0:12], nonce[:12])
	binary.BigEndian.PutUint16(s.txAAD[12:14], uint16(cipherLen))

	var lenMask uint16
	if s.useLegacyCTX {
		lenMask = computeLenMask(s.txHPKey, s.txEpoch, s.txSeq)
	} else {
		lenMask = computeLenMaskAESInto(s.txHPBlock, &s.txHPIn, &s.txHPOut, s.txEpoch, s.txSeq)
	}
	binary.BigEndian.PutUint16(wire[0:2], uint16(cipherLen)^lenMask)

	// Exact-overlap in-place Seal: dst ends at &wire[2], plaintext starts at &wire[2]!
	wire = s.txAEAD.Seal(wire[:wireLenSize], nonce, plain, s.txAAD[:])

	if s.useLegacyCTX {
		ctBody := wire[wireLenSize : wireLenSize+plainLen]
		tagSlice := wire[wireLenSize+plainLen:]
		commitMask := computeInPlaceCTXMask(s.txKey, s.txAAD[:], ctBody)
		for i := 0; i < 16; i++ {
			tagSlice[i] ^= commitMask[i]
		}
	} else {
		// AUD-11: O(1) 256-bit per-frame Bellare-Hoang CTX commitment over (K, N, AAD, AEAD_Tag).
		// Single 64-byte BLAKE3 compression block independent of payload size, 0 heap allocs!
		aeadTag := wire[wireLenSize+plainLen : wireLenSize+aeadCipherLen]
		s.txCTXHasher.Reset()
		_, _ = s.txCTXHasher.Write(s.txAAD[:])
		if len(nonce) > 12 {
			_, _ = s.txCTXHasher.Write(nonce[12:])
		}
		_, _ = s.txCTXHasher.Write(aeadTag)
		wire = s.txCTXHasher.Sum(wire)
	}

	s.txSeq++

	// DPI-P0-2 + M-11: Allow natural full-size TLS 1.3 records (16384B plaintext / 16401B wire)
	// mixed organically with HTTP/2 CDN chunks via morpher.NextRecordCoalesceCap().
	// When BeginBatch() is active (s.batchDepth > 0 && !flushNow), coalesce full 16384B TLS-aligned
	// cells up to 64 KiB (4 records) and steady-state non-splitFlush frames in s.bw to cut WSASend/write
	// syscalls WITHOUT distorting outer TLS 1.3 record boundaries!
	if flushNow && s.bw.Buffered() == 0 {
		_, err := s.raw.Write(wire)
		return err
	}
	if !s.opts.DisableCellQuantize {
		capLim := s.recordCoalesceCap
		if capLim <= 0 {
			capLim = maxCellSize
		}
		if s.batchDepth > 0 && !flushNow {
			if len(wire) == maxCellSize {
				// Full 16384B TLS record: never merge onto a non-multiple partial record!
				if s.bw.Buffered() > 0 && (s.bw.Buffered()%maxCellSize != 0 || s.bw.Available() < len(wire)) {
					if err := s.bw.Flush(); err != nil {
						return err
					}
					if s.morpher != nil {
						s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
					}
				}
				if _, err := s.bw.Write(wire); err != nil {
					return err
				}
				return nil
			}
			// Non-full steady-state frame inside batch: preserve tail <= capLim and buffer bounds.
			if s.bw.Buffered() > 0 {
				tail := s.bw.Buffered() % maxCellSize
				if s.bw.Available() < len(wire) || (tail > 0 && tail+len(wire) > capLim) {
					if err := s.bw.Flush(); err != nil {
						return err
					}
					if s.morpher != nil {
						s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
					}
				}
			}
			if _, err := s.bw.Write(wire); err != nil {
				return err
			}
			return nil
		}
		if s.bw.Buffered() > 0 && s.bw.Buffered()+len(wire) > capLim {
			if err := s.bw.Flush(); err != nil {
				return err
			}
			if s.morpher != nil {
				s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
			}
		}
		if s.bw.Buffered() == 0 && (flushNow || len(wire) >= capLim) {
			_, err := s.raw.Write(wire)
			if err == nil && s.morpher != nil && len(wire) >= capLim {
				s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
			}
			return err
		}
	}
	if _, err := s.bw.Write(wire); err != nil {
		return err
	}
	if flushNow {
		return s.bw.Flush()
	}
	return nil
}

func (s *Stream) maybeRatchetLocked() error {
	// Fast path check BEFORE allocating any ratchet state (0 allocs/frame on hot path!).
	hasPendingSPQR := false
	if s.spqr != nil {
		s.spqrMu.Lock()
		hasPendingSPQR = len(s.pendingPQTx) > 0
		s.spqrMu.Unlock()
	}
	// CODE-P1-01 + AUD-12: Trigger forced ratchet at maxSeqPerEpoch-1 so the flagRatchet
	// frame itself cleanly occupies seq=(maxSeqPerEpoch-1) before rolling over to seq=0!
	dueBytesOrTime := s.txEpochBytes >= s.opts.RatchetBytes ||
		s.txSeq >= maxSeqPerEpoch-1 ||
		time.Since(s.txEpochAt) >= s.opts.RatchetInterval
	if !hasPendingSPQR && !dueBytesOrTime {
		return nil
	}
	return s.executeRatchetLocked()
}

func (s *Stream) executeRatchetLocked() error {
	var spqrEpoch uint32
	var pqMix []byte
	var epochMAC [32]byte
	var hasEpochMAC bool
	if s.spqr != nil {
		// CODE-P2-01 FIX: Select the deterministic minimum pending SPQR epoch rather than
		// Go's randomized map iteration order!
		s.spqrMu.Lock()
		var minEp uint32
		found := false
		for ep := range s.pendingPQTx {
			if !found || ep < minEp {
				minEp = ep
				found = true
			}
		}
		if found {
			spqrEpoch = minEp
			pqMix = s.pendingPQTx[minEp]
			delete(s.pendingPQTx, minEp)
			if mac, ok := s.pendingPQTxMAC[minEp]; ok {
				epochMAC = mac
				hasEpochMAC = true
				wipe(mac[:])
				delete(s.pendingPQTxMAC, minEp)
			}
			if minEp > s.lastAppliedSPQRTx {
				s.lastAppliedSPQRTx = minEp
			}
		}
		s.spqrMu.Unlock()
	}

	dueBytesOrTime := s.txEpochBytes >= s.opts.RatchetBytes ||
		s.txSeq >= maxSeqPerEpoch-1 ||
		time.Since(s.txEpochAt) >= s.opts.RatchetInterval
	if len(pqMix) == 0 && !dueBytesOrTime {
		return nil
	}

	// AUD-12: Prevent uint32 txEpoch wrap-around!
	if s.txEpoch == math.MaxUint32 {
		wipe(pqMix)
		wipe(epochMAC[:])
		return ErrEpochExhausted
	}

	var pay []byte
	if len(pqMix) > 0 {
		if hasEpochMAC {
			pay = make([]byte, 4+32)
			binary.BigEndian.PutUint32(pay[0:4], spqrEpoch)
			copy(pay[4:36], epochMAC[:])
		} else {
			pay = make([]byte, 4)
			binary.BigEndian.PutUint32(pay, spqrEpoch)
		}
	}
	pad := 0
	if !s.opts.DisableCellQuantize {
		pad = randRange(48, 360)
	}
	if err := s.writeFrameLocked(flagRatchet, pay, pad); err != nil {
		wipe(pqMix)
		wipe(epochMAC[:])
		return err
	}

	// M-20 (OC-03 / OC-06): Mix completed SPQR epoch secret into BOTH SessionMaster and
	// ResumptionSecret on client TX ratchet (synchronized 1:1 with server RX ratchet).
	if s.isClient && spqrEpoch > 0 && len(pqMix) > 0 {
		s.mixSPQRIntoSessionSecrets(spqrEpoch, pqMix)
	}

	nextEpoch := s.txEpoch + 1
	var nextKey [32]byte
	if hasEpochMAC {
		nextKey = ratchetKeyWithMAC(s.txKey, nextEpoch, pqMix, epochMAC[:])
	} else {
		nextKey = ratchetKey(s.txKey, nextEpoch, pqMix)
	}
	wipe(pqMix)
	wipe(epochMAC[:])
	nextAEAD, err := newDataAEAD(s.cipherID, nextKey)
	if err != nil {
		wipe(nextKey[:])
		return err
	}
	nextHP := deriveHPKey(nextKey)
	nextHPBlk, err := aes.NewCipher(nextHP[:])
	if err != nil {
		wipe(nextKey[:])
		wipe(nextHP[:])
		return err
	}
	nextCTXKey := deriveCTXKey(nextKey)
	nextCTXHasher := blake3.New(ctxTagSize, nextCTXKey[:])

	wipe(s.txKey[:])
	wipe(s.txHPKey[:])
	wipe(s.txCTXKey[:])
	s.txKey = nextKey
	s.txHPKey = nextHP
	s.txHPBlock = nextHPBlk
	s.txCTXKey = nextCTXKey
	s.txCTXHasher = nextCTXHasher
	s.txAEAD = nextAEAD
	s.txEpoch = nextEpoch
	s.txSeq = 0
	s.txEpochBytes = 0
	s.txEpochAt = time.Now()
	s.TxEpochCur.Store(nextEpoch)
	if spqrEpoch > 0 {
		s.SPQREpochs.Add(1)
	}
	return nil
}

// SendCoverCell emits a fully encrypted dummy cover cell (indistinguishable from data).
// Automatically carries 70B SPQR-Helix PQ-PCS shards inside its padding slack at 0B extra overhead.
// CODE-P2-05: Honors caller's targetSize (with subtle zero-mean jitter to avoid exact spikes)
// instead of inflating <=384B cover cells 3.2x, and accounts emitted bytes in StreamMorpher.
func (s *Stream) SendCoverCell(targetSize int) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if err := s.maybeRatchetLocked(); err != nil {
		return err
	}
	ov := s.activeOverhead()
	if targetSize <= 0 {
		targetSize = 220 + randRange(0, 260)
	} else {
		j := targetSize / 12
		if j > 24 {
			j = 24
		}
		if j >= 2 {
			targetSize += randRange(0, 2*j) - j
		}
	}
	if targetSize < ov {
		targetSize = ov
	}
	if targetSize > maxCellSize {
		targetSize = maxCellSize
	}
	padLen := targetSize - ov
	if err := s.writeFrameLocked(flagCover, nil, padLen); err != nil {
		return err
	}
	if s.morpher != nil {
		s.morpher.RecordCoverCell(ov + padLen)
	}
	s.txFrames++
	s.CoverCellsSent.Add(1)
	return nil
}

// MorphedBulkPayloadLimit returns a randomized bulk payload cap matching real HTTPS bulk records.
func (s *Stream) MorphedBulkPayloadLimit() int {
	if s.morpher != nil {
		return s.morpher.NextBulkChunkCap()
	}
	return maxCellSize - frameOverhead
}

// isInnerTLSRecord detects a raw TLS Handshake record header (0x16 0x03 0x00..0x04 <len>)
// so direct Stream.Write callers (e.g. tools/dpi_adversary) automatically activate early
// TLS-in-TLS shaping even beyond the first 4 frames (M-03 / Perf-F1).
func isInnerTLSRecord(p []byte) bool {
	if len(p) < 5 {
		return false
	}
	if p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04 {
		return false
	}
	recLen := int(p[3])<<8 | int(p[4])
	return recLen > 0 && recLen <= maxCellSize
}

// BeginBatch starts an outer-TLS batch corking scope (paired with FlushBatch) so multi-frame
// txLegLoop batches coalesce writes to s.raw into fewer WSASend/write syscalls without
// changing outer TLS 1.3 record boundaries (M-11 / Perf-F5).
func (s *Stream) BeginBatch() {
	s.wMu.Lock()
	s.batchDepth++
	if s.batchDepth == 1 && s.rawCorker != nil {
		s.rawCorker.BeginBatch()
	}
	s.wMu.Unlock()
}

// FlushBatch ends a BeginBatch scope and flushes any buffered frames when the outermost batch closes.
func (s *Stream) FlushBatch() error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.batchDepth > 0 {
		s.batchDepth--
	}
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if s.batchDepth > 0 {
		return nil
	}
	var err error
	if s.bw.Buffered() > 0 {
		err = s.bw.Flush()
	}
	if s.rawCorker != nil {
		if cerr := s.rawCorker.FlushBatch(); err == nil {
			err = cerr
		}
	}
	return err
}

// WriteBuffered writes p into the stream's TX buffer without forcing immediate flush
// (steady-state shapeEarly=false).
func (s *Stream) WriteBuffered(p []byte) (int, error) {
	return s.WriteBufferedEarly(p, false)
}

// WriteBufferedEarly writes p into the stream's TX buffer using the caller's exact shapeEarly
// flag (true ONLY for stream-opening TLS handshake shaping; false for steady-state bulk and
// cmdDATAGRAM so steady-state frames never trigger 40x fragmentation, M-03 / Perf-F1).
func (s *Stream) WriteBufferedEarly(p []byte, shapeEarly bool) (int, error) {
	return s.writeViaPacerOrDirect(p, false, shapeEarly)
}

func (s *Stream) writeViaPacerOrDirect(p []byte, flushAtEnd bool, shapeEarly bool) (int, error) {
	if s.pacer != nil && s.pacer.IsActive() {
		n, err := s.pacer.Enqueue(p)
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, errPacerBypass) {
			return n, err
		}
		p = p[n:]
		if len(p) == 0 {
			return n, nil
		}
		s.wMu.Lock()
		m, werr := s.writeModeLocked(p, flushAtEnd, shapeEarly)
		s.wMu.Unlock()
		return n + m, werr
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	return s.writeModeLocked(p, flushAtEnd, shapeEarly)
}

// Flush flushes any buffered outbound Helix frames to the underlying carrier.
func (s *Stream) Flush() error {
	if s.pacer != nil && s.pacer.IsActive() {
		if err := s.pacer.Flush(); err != nil {
			return err
		}
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if s.bw.Buffered() == 0 {
		return nil
	}
	return s.bw.Flush()
}

func (s *Stream) Write(p []byte) (int, error) {
	if s.pacer != nil && s.pacer.IsActive() {
		return s.writeViaPacerOrDirect(p, true, false)
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	// M-03: Auto-detect inner TLS handshake records or first 4 stream frames for direct callers.
	shapeEarly := isInnerTLSRecord(p) || s.txFrames < 4
	return s.writeModeLocked(p, true, shapeEarly)
}

func (s *Stream) maybeEmitSPQRPCSCoverLocked(ov int, flushNow bool) error {
	if s.spqr == nil || s.closed.Load() {
		return nil
	}
	now := time.Now()
	// M-20 (OC-06): If an SPQR epoch has been open past the 20s PCS deadline while traffic is
	// flowing (e.g., 0-pad bulk or small-ACK download), proactively emit up to 2 compact cover
	// cells carrying SPQR shards so the epoch completes within bounded time!
	for emitted := 0; emitted < 2; emitted++ {
		if !s.spqr.NeedsPCSPush(s.opts.SPQRPCSDeadline, now) {
			return nil
		}
		if err := s.maybeRatchetLocked(); err != nil {
			return err
		}
		covPad := spqrWireSize + randRange(8, 56)
		if maxPad := maxCellSize - ov; covPad > maxPad {
			covPad = maxPad
		}
		if err := s.writeFrameLockedMode(flagCover, nil, covPad, flushNow && s.batchDepth == 0); err != nil {
			return err
		}
		if s.morpher != nil {
			s.morpher.RecordCoverCell(ov + covPad)
		}
		s.txFrames++
		s.CoverCellsSent.Add(1)
		s.SPQRPCSCoverSent.Add(1)
	}
	return nil
}

func (s *Stream) writeModeLocked(p []byte, flushAtEnd bool, shapeEarly bool) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}

	ov := s.activeOverhead()
	maxPay := maxCellSize - ov

	total := 0
	delaysInWrite := 0
	sacCoverSent := false
	for len(p) > 0 {
		if s.closed.Load() {
			return total, io.ErrClosedPipe
		}
		if err := s.maybeRatchetLocked(); err != nil {
			return total, err
		}
		var n, padLen, delayMs, coverTargetLen int
		var splitFlush bool
		if !s.opts.DisableCellQuantize && s.morpher != nil {
			n, padLen, delayMs, coverTargetLen, splitFlush = s.morpher.NextFramePlanWithEarly(len(p), ov, maxPay, shapeEarly)
		} else {
			n = len(p)
			if n > maxPay {
				n = maxPay
			}
			if !s.opts.DisableCellQuantize {
				padLen = chooseCellPadV5(n)
			} else if s.opts.InitialPadMax > 0 && s.txFrames < 6 {
				padLen = randRange(0, s.opts.InitialPadMax)
				// AUD-11 FIX: Bound padLen <= maxPay - n to eliminate slice panic & invalid cipherLen!
				if avail := maxPay - n; padLen > avail {
					padLen = avail
				}
			}
		}
		isLast := n >= len(p)

		// CODE-P1-08 + DPI-P1-01: Wire SAC DelayMs end-to-end (strictly 0ms in Balanced,
		// bounded [0..18]ms cancellable jitter in DAITA-Max). On multi-fragment TLS-in-TLS
		// splits, pace between fragments (total > 0) so outer bursts break the 15ms window!
		if delayMs > 0 && delaysInWrite < 3 && (total > 0 || isLast) {
			delaysInWrite++
			if err := s.sleepCancellable(time.Duration(delayMs) * time.Millisecond); err != nil {
				return total, err
			}
			s.SACDelaysApplied.Add(1)
		}

		// When morpher deliberately splits a frame (HTTP/2 CDN chunk or inner TLS-in-TLS
		// burst shaping), flush any prior buffered bytes first and flush this fragment so
		// outer TLS 1.3 emits distinct records instead of coalescing them back together!
		if splitFlush && s.bw.Buffered() > 0 {
			if err := s.bw.Flush(); err != nil {
				return total, err
			}
		}
		// CODE-P1-08 + v8.1.1: Emit SAC / Anti-Local-Order cover cell BEFORE the final flagData frame
		// (never after an already-flushed tail frame!) as its own distinct record so request-response
		// peers and synchronous pipes always consume it cleanly without trailing deadlock AND without
		// coalescing onto early-stream flagData! Skip cover injection on buffered steady-state Balanced
		// frames (!flushAtEnd && !shapeEarly, i.e. M-11 bulk corking & M-03 cmdDATAGRAM) to preserve
		// 1-record UDP datagrams and 340+ MB/s corked bulk throughput.
		skipBufferedCover := !flushAtEnd && !shapeEarly && s.morpher != nil && s.morpher.Profile() == morph.ProfileBalanced
		if coverTargetLen > 0 && !sacCoverSent && s.morpher != nil && isLast && !skipBufferedCover {
			sacCoverSent = true
			if s.bw.Buffered() > 0 {
				if err := s.bw.Flush(); err != nil {
					return total, err
				}
			}
			covSize := coverTargetLen
			if covSize < ov {
				covSize = ov
			}
			if covSize > maxCellSize {
				covSize = maxCellSize
			}
			covPad := covSize - ov
			if err := s.writeFrameLockedMode(flagCover, nil, covPad, true); err != nil {
				return total, err
			}
			s.morpher.RecordCoverCell(ov + covPad)
			s.txFrames++
			s.CoverCellsSent.Add(1)
			s.SACCoverCellsSent.Add(1)
			if err := s.maybeRatchetLocked(); err != nil {
				return total, err
			}
		}

		flushFrame := (flushAtEnd && isLast) || splitFlush
		if err := s.writeFrameLockedMode(flagData, p[:n], padLen, flushFrame); err != nil {
			return total, err
		}
		s.txFrames++
		s.txEpochBytes += int64(n)
		s.TotalTxBytes.Add(int64(n))
		p = p[n:]
		total += n
	}
	if total > 0 && s.spqr != nil {
		if err := s.maybeEmitSPQRPCSCoverLocked(ov, flushAtEnd); err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Stream) failRxLocked(err error) error {
	if !s.rxBroken.Load() {
		s.rxErr = err
		s.rxBroken.Store(true)
		wipe(s.rxKey[:])
		wipe(s.rxHPKey[:])
		wipe(s.rxCTXKey[:])
	}
	return s.rxErr
}

func (s *Stream) Read(p []byte) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	// M-25 (OC-15): Sticky fail-closed latch — once AEAD/CTX/framing fails, never read again!
	if s.rxBroken.Load() {
		if s.rxErr != nil {
			return 0, s.rxErr
		}
		return 0, ErrStreamCorrupted
	}

	if s.rxOff < len(s.rxBuf) {
		n := copy(p, s.rxBuf[s.rxOff:])
		s.rxOff += n
		if s.rxOff == len(s.rxBuf) {
			s.rxBuf = s.rxBuf[:0]
			s.rxOff = 0
		}
		return n, nil
	}

	bodyPtr := frameBufPool.Get().(*[]byte)
	defer frameBufPool.Put(bodyPtr)

	minCipherLen := plainMetaSize + chacha20poly1305.Overhead
	if !s.useLegacyCTX {
		minCipherLen += ctxTagSize
	}
	maxCipherLen := maxCellSize - wireLenSize

	for {
		if _, err := io.ReadFull(s.br, s.rxLenBuf[:]); err != nil {
			return 0, err
		}
		maskedLen := binary.BigEndian.Uint16(s.rxLenBuf[:])
		var lenMask uint16
		if s.useLegacyCTX {
			lenMask = computeLenMask(s.rxHPKey, s.rxEpoch, s.rxSeq)
		} else {
			lenMask = computeLenMaskAESInto(s.rxHPBlock, &s.rxHPIn, &s.rxHPOut, s.rxEpoch, s.rxSeq)
		}
		cipherLen := int(maskedLen ^ lenMask)
		if cipherLen < minCipherLen || cipherLen > maxCipherLen {
			return 0, s.failRxLocked(fmt.Errorf("helix v5 invalid cipherLen %d (seq=%d)", cipherLen, s.rxSeq))
		}

		body := (*bodyPtr)[:cipherLen]
		if _, err := io.ReadFull(s.br, body); err != nil {
			return 0, err
		}

		if s.morpher != nil {
			var obsNow int64
			if s.morpher.Profile() == morph.ProfileAdaptive {
				obsNow = time.Now().UnixNano()
			}
			s.morpher.ObserveInbound(wireLenSize+cipherLen, obsNow)
		}

		nonce := fillFrameNonce(&s.rxNonce, s.cipherID, s.rxEpoch, s.rxSeq)
		copy(s.rxAAD[0:12], nonce[:12])
		binary.BigEndian.PutUint16(s.rxAAD[12:14], uint16(cipherLen))

		var plain []byte
		var err error
		if s.useLegacyCTX {
			plainLenEst := cipherLen - chacha20poly1305.Overhead
			ctBody := body[:plainLenEst]
			tagSlice := body[plainLenEst:]
			commitMask := computeInPlaceCTXMask(s.rxKey, s.rxAAD[:], ctBody)
			for i := 0; i < 16; i++ {
				tagSlice[i] ^= commitMask[i]
			}
			plain, err = s.rxAEAD.Open(body[:0], nonce, body, s.rxAAD[:])
		} else {
			// AUD-11: Verify O(1) 256-bit Bellare-Hoang CTX tag BEFORE AEAD decryption (0 allocs!).
			aeadEnd := cipherLen - ctxTagSize
			aeadTag := body[aeadEnd-chacha20poly1305.Overhead : aeadEnd]
			gotCTX := body[aeadEnd:cipherLen]
			s.rxCTXHasher.Reset()
			_, _ = s.rxCTXHasher.Write(s.rxAAD[:])
			if len(nonce) > 12 {
				_, _ = s.rxCTXHasher.Write(nonce[12:])
			}
			_, _ = s.rxCTXHasher.Write(aeadTag)
			wantCTX := s.rxCTXHasher.Sum(s.rxCTXBuf[:0])
			if subtle.ConstantTimeCompare(gotCTX, wantCTX) != 1 {
				return 0, s.failRxLocked(errors.New("helix v7 per-frame CMT-4/CTX commitment mismatch"))
			}
			plain, err = s.rxAEAD.Open(body[:0], nonce, body[:aeadEnd], s.rxAAD[:])
		}
		if err != nil {
			return 0, s.failRxLocked(fmt.Errorf("helix v5 aead/ctx verify failed: %w", err))
		}
		s.rxSeq++

		if len(plain) < plainMetaSize {
			return 0, s.failRxLocked(errors.New("helix v5 truncated plaintext"))
		}
		rawFlags := plain[0]
		hasSPQR := (rawFlags & flagSPQRMask) != 0
		flags := rawFlags &^ flagSPQRMask
		padLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if plainMetaSize+padLen > len(plain) {
			return 0, s.failRxLocked(errors.New("helix v5 invalid padLen"))
		}

		// Extract SPQR v2 70B shard if embedded in padding slack!
		// MEM-P2-2 + M-20: Strictly bound pendingPQTx/pendingPQRx (+ epoch-MAC maps) to
		// maxPendingPQEpochs (8) and ignore stale epochs <= lastAppliedSPQRRx!
		if hasSPQR && s.spqr != nil && padLen >= spqrWireSize {
			shBytes := plain[len(plain)-spqrWireSize:]
			if ss, ep, epochMAC, done := s.spqr.OnInboundShardWithMAC(shBytes); done {
				s.spqrMu.Lock()
				if !s.closed.Load() && ep > s.lastAppliedSPQRRx {
					if s.isClient {
						if ep > s.lastAppliedSPQRTx {
							storeBoundedPQEpochLocked(s.pendingPQTx, s.pendingPQTxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
						}
						storeBoundedPQEpochLocked(s.pendingPQRx, s.pendingPQRxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
					} else {
						storeBoundedPQEpochLocked(s.pendingPQRx, s.pendingPQRxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
					}
				}
				s.spqrMu.Unlock()
				wipe(ss)
				wipe(epochMAC[:])
			}
		}

		data := plain[plainMetaSize : len(plain)-padLen]

		if flags == flagCover {
			continue
		}
		if flags == flagPrekeyReplenish {
			if e, perr := ParsePrekeyEntry(data); perr == nil && s.opts.PrekeyPool != nil {
				s.opts.PrekeyPool.Add(e)
				s.PrekeysRecv.Add(1)
			}
			continue
		}
		if flags == flagRatchet {
			if err := s.handleRxRatchetLocked(data); err != nil {
				return 0, err
			}
			continue
		}
		if len(data) == 0 {
			continue
		}
		s.TotalRxBytes.Add(int64(len(data)))
		n := copy(p, data)
		if n < len(data) {
			s.rxBuf = append(s.rxBuf[:0], data[n:]...)
			s.rxOff = 0
		}
		return n, nil
	}
}

func (s *Stream) handleRxRatchetLocked(data []byte) error {
	// AUD-12: Guard rxEpoch wrap-around!
	if s.rxEpoch == math.MaxUint32 {
		return s.failRxLocked(ErrEpochExhausted)
	}
	var pqMix []byte
	var spqrEp uint32
	var wantMAC [32]byte
	var hasMAC bool
	if len(data) == 4 || len(data) == 36 {
		spqrEp = binary.BigEndian.Uint32(data[0:4])
		var gotMAC []byte
		if len(data) == 36 {
			gotMAC = data[4:36]
		}
		s.spqrMu.Lock()
		sec, ok := s.pendingPQRx[spqrEp]
		macVal, macOK := s.pendingPQRxMAC[spqrEp]
		if ok {
			// M-20: Verify chained SPQR epoch-MAC BEFORE consuming/advancing state!
			if macOK {
				if len(gotMAC) != 32 || subtle.ConstantTimeCompare(gotMAC, macVal[:]) != 1 {
					s.spqrMu.Unlock()
					return s.failRxLocked(fmt.Errorf("%w (epoch=%d)", ErrSPQREpochMACMismatch, spqrEp))
				}
				wantMAC = macVal
				hasMAC = true
				delete(s.pendingPQRxMAC, spqrEp)
			} else if len(gotMAC) == 32 {
				s.spqrMu.Unlock()
				return s.failRxLocked(fmt.Errorf("%w (unexpected mac epoch=%d)", ErrSPQREpochMACMismatch, spqrEp))
			}
			pqMix = sec
			delete(s.pendingPQRx, spqrEp)
			if spqrEp > s.lastAppliedSPQRRx {
				s.lastAppliedSPQRRx = spqrEp
			}
			if !s.isClient && spqrEp > s.lastAppliedSPQRTx {
				storeBoundedPQEpochLocked(s.pendingPQTx, s.pendingPQTxMAC, spqrEp, append([]byte(nil), sec...), wantMAC, hasMAC, maxPendingPQEpochs)
			}
		}
		s.spqrMu.Unlock()
		// AUD-12 FIX: Fail explicitly on missing SPQR epoch secret instead of silent key desync!
		if len(pqMix) == 0 {
			return s.failRxLocked(fmt.Errorf("%w (epoch=%d)", ErrSPQREpochMissing, spqrEp))
		}
	} else if len(data) != 0 {
		return s.failRxLocked(fmt.Errorf("helix v5 invalid ratchet payload len %d", len(data)))
	}

	// M-20 (OC-03 / OC-06): Mix completed SPQR epoch secret into BOTH SessionMaster and
	// ResumptionSecret on server RX ratchet (synchronized 1:1 with client TX ratchet).
	if !s.isClient && spqrEp > 0 && len(pqMix) > 0 {
		s.mixSPQRIntoSessionSecrets(spqrEp, pqMix)
	}

	nextEpoch := s.rxEpoch + 1
	var nextKey [32]byte
	if hasMAC {
		nextKey = ratchetKeyWithMAC(s.rxKey, nextEpoch, pqMix, wantMAC[:])
	} else {
		nextKey = ratchetKey(s.rxKey, nextEpoch, pqMix)
	}
	wipe(pqMix)
	wipe(wantMAC[:])
	nextAEAD, err := newDataAEAD(s.cipherID, nextKey)
	if err != nil {
		wipe(nextKey[:])
		return s.failRxLocked(err)
	}
	nextHP := deriveHPKey(nextKey)
	nextHPBlk, err := aes.NewCipher(nextHP[:])
	if err != nil {
		wipe(nextKey[:])
		wipe(nextHP[:])
		return s.failRxLocked(err)
	}
	nextCTXKey := deriveCTXKey(nextKey)
	nextCTXHasher := blake3.New(ctxTagSize, nextCTXKey[:])

	wipe(s.rxKey[:])
	wipe(s.rxHPKey[:])
	wipe(s.rxCTXKey[:])
	s.rxKey = nextKey
	s.rxHPKey = nextHP
	s.rxHPBlock = nextHPBlk
	s.rxCTXKey = nextCTXKey
	s.rxCTXHasher = nextCTXHasher
	s.rxAEAD = nextAEAD
	s.rxEpoch = nextEpoch
	s.rxSeq = 0
	s.RxEpochCur.Store(nextEpoch)
	if spqrEp > 0 {
		s.SPQREpochs.Add(1)
	}
	return nil
}

func (s *Stream) Close() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		if s.closeCh != nil {
			close(s.closeCh)
		}
	})
	err := s.raw.Close()
	if s.pacer != nil {
		s.pacer.Close()
	}

	s.wMu.Lock()
	wipe(s.txKey[:])
	wipe(s.txHPKey[:])
	wipe(s.txCTXKey[:])
	wipe(s.peerHSPayload)
	s.peerHSPayload = nil
	s.wMu.Unlock()

	s.rMu.Lock()
	wipe(s.rxKey[:])
	wipe(s.rxHPKey[:])
	wipe(s.rxCTXKey[:])
	wipe(s.rxBuf)
	s.rxBuf = nil
	s.rxOff = 0
	s.rMu.Unlock()

	s.resMu.Lock()
	wipe(s.SessionMaster[:])
	wipe(s.ResumptionSecret[:])
	wipe(s.channelBinding)
	s.channelBinding = nil
	s.resMu.Unlock()

	s.spqrMu.Lock()
	for k, v := range s.pendingPQTx {
		wipe(v)
		delete(s.pendingPQTx, k)
	}
	for k, v := range s.pendingPQRx {
		wipe(v)
		delete(s.pendingPQRx, k)
	}
	for k, v := range s.pendingPQTxMAC {
		wipe(v[:])
		delete(s.pendingPQTxMAC, k)
	}
	for k, v := range s.pendingPQRxMAC {
		wipe(v[:])
		delete(s.pendingPQRxMAC, k)
	}
	s.spqrMu.Unlock()
	if s.spqr != nil {
		s.spqr.Wipe()
	}
	return err
}
