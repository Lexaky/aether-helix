package helix_crypto

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"golang.org/x/crypto/chacha20poly1305"
	"io"
	"lukechampine.com/blake3"
	"net"
	"proto-lab/pkg/aether/morph"
	"sync"
	"sync/atomic"
	"time"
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
	magicV5    = "HLX5" // Retired legacy 1-RTT magic (rejected fail-closed)
	magicResV5 = "HLR5" // Retired legacy 0-RTT magic (rejected fail-closed)
	magicV51   = "HLX6" // Retired legacy 1-RTT magic (rejected fail-closed)
	magicRes51 = "HLR6" // Legacy grace 0-RTT resumption (accepted by server unless DisableLegacyHLR6Grace)
	magicRes83 = "HLR7" // Canonical v8.3 0-RTT resumption: ssES0-masked SID + (resSecret,ssES0)-masked header/body + PQLint legMaster + ssES0/ssPQ0 ratcheted resSecret (CR-09 / XV-CP-05 / R2-CR-01)

	cipherAES256GCM        byte = 0x01
	cipherChaCha20Poly1305 byte = 0x02

	flagData            byte = 0x01
	flagRatchet         byte = 0x02 // payload: optional [4B spqrEpoch] mixing fresh SPQR PQ-PCS secret
	flagCover           byte = 0x04 // Encrypted dummy cover cell
	flagPrekeyReplenish byte = 0x08 // Server -> Client in-band N1 one-time prekey [8B ID][1184B EK]
	flagSPQRMask        byte = 0x80 // Bitmask OR'd onto flags when last 70B of pad carry an SPQR shard!

	// Wire overhead: 2B maskedLen + 3B plainMeta + 16B AEAD tag + 32B O(1) Bellare-Hoang CTX = 53 bytes.
	wireLenSize   = 2
	plainMetaSize = 3                                                                    // [1B flags][2B padLen]
	ctxTagSize    = 32                                                                   // 256-bit Bellare-Hoang O(1) per-frame CTX commitment (128-bit CMT-4 bound)
	frameOverhead = wireLenSize + plainMetaSize + chacha20poly1305.Overhead + ctxTagSize // 53 bytes
	// DPI-P0-2: Full TLS 1.3 maximum record plaintext (16384B -> 16401B TLS wire) eliminates
	// the artificial <15,750B bulk coalesce cliff!
	maxCellSize     = 16384
	maxFramePayload = maxCellSize - frameOverhead // 16331 bytes -> exact 16384B TLS 1.3 record plaintext

	// AUD-12: Force symmetric ratchet well before AES-GCM 2^32 per-key message limit.
	maxSeqPerEpoch uint64 = 1 << 28

	// MEM-P2-2: Strict upper bound on unratcheted pending SPQR PQ epoch secrets per stream.
	maxPendingPQEpochs = 8

	spqrWireSize          = 6 + spqrShardPayload // 70 bytes
	maxClockSkewSec int64 = 60
	minHSPad              = 64
	maxHSPad              = 384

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
	// ErrLegacyHandshakeDisabled is returned fail-closed when a peer attempts any retired
	// legacy handshake (HLX5/HLR5/HLX6/HLX7/HLX8/HLC8). Only canonical HLX9, HLC9, and HLR6 are accepted.
	ErrLegacyHandshakeDisabled = errors.New("helix_crypto: legacy handshake disabled (use canonical HLX9/HLC9/HLR6)")
	// ErrCompactRequiresEKM is returned when HLC9 compact handshake is attempted without a >=32B RFC 5705 EKM binding.
	ErrCompactRequiresEKM = errors.New("helix_crypto: HLC9 compact handshake requires >=32B RFC 5705 EKM channel binding")
	// ErrCompactRequiresOuterPQ is returned when HLC9 compact handshake is attempted over a classical outer TLS key exchange.
	ErrCompactRequiresOuterPQ = errors.New("helix_crypto: HLC9 compact handshake requires post-quantum outer TLS key exchange")
	// ErrTooManyCoverCells is returned fail-closed when a peer sends excessive consecutive cover cells
	// without making forward progress (CR-16 DoS hardening).
	ErrTooManyCoverCells = errors.New("helix_crypto: consecutive cover-cell limit exceeded")
	// ErrV76CanonicalRequired is an alias preserved for callers checking canonical HLX9/HLC9 enforcement.
	ErrV76CanonicalRequired = ErrLegacyHandshakeDisabled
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

	// Explicit static server X25519 identity decoupling from PSK.
	ServerStaticSeed         []byte // Server-side >=32B seed for static X25519 identity
	PrevServerStaticSeed     []byte // §7.6: Optional previous >=32B server static seed accepted during rotation grace period
	ServerStaticPub          []byte // Client-side pinned 32B server static X25519 public key
	RequireExplicitServerKey bool   // Reject PSK-derived server key fallback when true

	// Retired Classic McEliece PDK fields (fail closed with ErrPDKDisabled when set).
	McElieceServerPriv *McEliecePrivateKey
	McElieceServerPub  *McEliecePublicKey

	// N1: Optional one-time ML-KEM-768 seed prekey stores for 0-RTT PQ Forward Secrecy.
	PrekeyStore *PrekeyStore // Server-side 64B seed store
	PrekeyPool  *PrekeyPool  // Client-side prekey pool (auto-populated from in-band replenish frames)

	// Optional RFC 5705 EKM Channel Binding tying inner HLX9/HLC9 to outer Reality TLS 1.3.
	ChannelBinding     []byte
	ChannelBindingFunc func(io.ReadWriteCloser) ([]byte, error)

	// Shaping profile ("balanced" default, "adaptive", or "daita-max").
	StealthProfile string

	// Optional encrypted application payload folded inside HLX9 / HLC9 handshake
	// (e.g. Conflux opAttachV2 / opAttachOK) to eliminate a separate 2nd RTT.
	HandshakePayload   []byte
	OnHandshakePayload func(cliPayload []byte) ([]byte, error)

	// DisableCompactInit forces full HLX9 X-Wing init even when outer Reality TLS 1.3
	// provides >=32B RFC 5705 EKM + PQ key exchange.
	DisableCompactInit bool

	// Optional explicit override of outer TLS PQ status for isolated unit tests.
	// In production, leave nil so Helix queries raw.(OuterPQProvider).HelixOuterPQ().
	OuterPQ *bool

	// Maximum time an open SPQR epoch may remain stalled while traffic flows before
	// proactive cover shards are emitted to complete the epoch (default 20s).
	SPQRPCSDeadline time.Duration

	// KEM agility: selects the PQ KEM suite used by the background SPQR v2 ratchet (default: ML-KEM-768).
	SPQRKEMSuite KEMSuiteID

	// v7.6 P2-A (obfsgen, arXiv:2611.15019): Enable schedule-driven slot pacer that decouples
	// wire transmission timing and record sizes from inner application Write() calls in
	// DAITA-Max (continuous) and Balanced early-window mode (exiting into 0-delay bulk).
	EnableScheduleDriven bool
	ScheduleConfig       morph.ScheduleConfig

	// R4-wire ("HLXB" default, "HLXA" legacy grace): Post-Quantum Forward-Secret Anonymous Multi-User Handshake.
	// Client sets (AnonPQUserID, AnonPQEpoch, AnonPQEK) learned from Ed25519 SignedServerStatement;
	// Server sets (AnonPQRing, AnonUserLookup, OnUserAuthenticated) to identify users in O(1)
	// without exposing UserID in classical outer Reality SessionID or XHTTP headers.
	AnonPQUserID           [8]byte
	AnonPQEpoch            uint64
	AnonPQEK               []byte
	AnonPQRing             *AnonPQKeyRing
	AnonUserLookup         func(uid [8]byte) (string, bool)
	OnUserAuthenticated    func(uid [8]byte, userSecret string) error
	PreferLegacyHLXA       bool // CR-01: opt-in fallback to legacy "HLXA" wire format for rolling upgrades
	DisableLegacyHLXAGrace bool // CR-01: server-side strict mode rejecting legacy "HLXA" and requiring "HLXB"
	PreferLegacyHLR6       bool // CR-09: opt-in fallback to legacy "HLR6" 0-RTT format for rolling upgrades
	DisableLegacyHLR6Grace bool // CR-09: server-side strict mode rejecting legacy "HLR6" and requiring "HLR7"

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
type HandshakeInfo struct {
	CipherSuite    string `json:"cipher_suite"`
	PQAlgo         string `json:"pq_algo"`
	ZeroRTT        bool   `json:"zero_rtt"`
	ZeroRTTPQFS    bool   `json:"zero_rtt_pq_fs"`
	PQAnonFS       bool   `json:"pq_anon_fs,omitempty"`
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
	resMu                sync.Mutex
	ResumptionSecret     [32]byte
	SessionMaster        [32]byte // N27: Ticketless multipath leg binding secret (SPQR v2 ratcheted)
	channelBinding       []byte   // Negotiated RFC 5705 EKM channel binding (M-19 attachTag)
	lastMixedSessionSPQR uint32   // Monotonic guard preventing duplicate SPQR mixing into SessionMaster/ResumptionSecret
	authUserID           [8]byte  // R4-wire ("HLXA") authenticated per-user ID
	hasAuthUser          bool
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

	TotalTxBytes        atomic.Int64
	TotalRxBytes        atomic.Int64
	CoverCellsSent      atomic.Int64
	SACDelaysApplied    atomic.Int64
	SACCoverCellsSent   atomic.Int64
	SPQRPCSCoverSent    atomic.Int64
	ScheduledDataSlots  atomic.Int64
	ScheduledCoverSlots atomic.Int64
	TxEpochCur          atomic.Uint32
	RxEpochCur          atomic.Uint32
	SPQREpochs          atomic.Uint32
	PrekeysRecv         atomic.Int64
}

func newStream(raw io.ReadWriteCloser, isClient bool, cipherID byte, txKey, rxKey, resSecret [32]byte, opts Options, info HandshakeInfo) (*Stream, error) {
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

func (s *Stream) setAuthenticatedUser(uid [8]byte) {
	s.resMu.Lock()
	s.authUserID = uid
	s.hasAuthUser = uid != ([8]byte{})
	s.resMu.Unlock()
}

// AuthenticatedUser returns the R4-wire ("HLXA") authenticated 8-byte UserID, if present.
func (s *Stream) AuthenticatedUser() ([8]byte, bool) {
	if s == nil {
		return [8]byte{}, false
	}
	s.resMu.Lock()
	uid := s.authUserID
	ok := s.hasAuthUser
	s.resMu.Unlock()
	return uid, ok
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
