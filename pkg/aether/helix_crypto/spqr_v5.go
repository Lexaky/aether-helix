package helix_crypto

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/fec"
)

// =============================================================================
// Wave 2A + v7.1 Hardening (AUD-08, AUD-09, AUD-12, AUD-24):
//   - AUD-08: Explicit ServerStaticSeed -> X25519 keypair decoupled from PSK
//   - AUD-09: PrekeyStore verify-before-consume (DecapsulatePeek + Consume) +
//             in-place heap seed zeroization + optional session binding
//   - AUD-12: Disjoint Cauchy matrix (idx < 128) guaranteeing 100% invertibility
// =============================================================================

const (
	PrekeyIDSize   = 8
	PrekeySeedSize = mlkem.SeedSize // 64 bytes
	PrekeyBatchMax = 8

	// SPQR-Helix constants (Signal CCS 2026 ML-KEM Braid over GF(2^8) 0x11D):
	spqrShardPayload = 64
	spqrEKShards     = 19 // ceil(1184 / 64) = 19
	spqrCTShards     = 17 // ceil(1088 / 64) = 17
	spqrRoleEK       = byte(0x01)
	spqrRoleCT       = byte(0x02)
	// AUD-12: Bound idx < 128 so x = idx+1 in [1..128] is strictly disjoint from
	// y = 128+k+j in [145..165] -> x^y != 0 ALWAYS (zero singular Cauchy matrices!).
	spqrMaxShardIdx = byte(127)
)

// ErrExplicitServerKeyRequired is returned when RequireExplicitServerKey is true and
// ServerStaticSeed (server) or ServerStaticPub (client) is omitted (AUD-08).
var ErrExplicitServerKeyRequired = errors.New("helix_crypto: explicit server static key required (AUD-08)")

// GenerateServerStaticSeed creates a cryptographically random 32-byte server identity seed (AUD-08).
func GenerateServerStaticSeed() ([]byte, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// DeriveServerStaticKeyFromSeed derives the server's static X25519 private key strictly from
// an explicit >=32-byte seed, NEVER falling back to PSK (AUD-08).
func DeriveServerStaticKeyFromSeed(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) < 32 {
		return nil, fmt.Errorf("helix_crypto: server static seed must be >=32 bytes (got %d)", len(seed))
	}
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("aether-helix-srv-static-v5-seed:"))
	_, _ = h.Write(seed)
	var raw [32]byte
	copy(raw[:], h.Sum(nil))
	defer wipe(raw[:])
	return ecdh.X25519().NewPrivateKey(raw[:])
}

// DeriveServerStaticPubFromSeed derives the 32-byte server static X25519 public key strictly
// from an explicit >=32-byte seed (AUD-08).
func DeriveServerStaticPubFromSeed(seed []byte) ([]byte, error) {
	k, err := DeriveServerStaticKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// DeriveServerStaticKey deterministically derives the server's static X25519 keypair from
// explicitSeed (preferred for multi-user zero-MITM, AUD-08) or legacy PSK fallback when
// explicitSeed is nil/empty. Non-empty seeds shorter than 32 bytes are rejected explicitly.
func DeriveServerStaticKey(psk string, explicitSeed []byte) (*ecdh.PrivateKey, error) {
	if len(explicitSeed) > 0 {
		return DeriveServerStaticKeyFromSeed(explicitSeed)
	}
	raw := blake3.Sum256([]byte("aether-helix-srv-static-v5-psk:" + psk))
	defer wipe(raw[:])
	return ecdh.X25519().NewPrivateKey(raw[:])
}

// DeriveServerStaticPub returns the 32-byte X25519 static public key matching DeriveServerStaticKey.
func DeriveServerStaticPub(psk string, explicitSeed []byte) ([]byte, error) {
	k, err := DeriveServerStaticKey(psk, explicitSeed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// PrekeyEntry is a client-held one-time ML-KEM-768 encapsulation key issued by the server (N1).
type PrekeyEntry struct {
	ID [PrekeyIDSize]byte
	EK []byte // 1184 bytes ML-KEM-768 encapsulation key
}

// prekeyRecord is heap-allocated by pointer inside PrekeyStore so wipe(rec.seed[:]) zeroes
// the actual memory backing the map value rather than a stack copy (AUD-24).
type prekeyRecord struct {
	seed       [PrekeySeedSize]byte
	sessionID  [16]byte
	hasSession bool
}

// PrekeyStore is a server-side RAM-efficient store of 64-byte FIPS 203 ML-KEM-768 seeds.
// Supports AUD-09 verify-before-consume via DecapsulatePeek + Consume so unauthenticated
// active attackers CANNOT exhaust a client's prekey pool.
type PrekeyStore struct {
	mu       sync.Mutex
	seeds    map[[PrekeyIDSize]byte]*prekeyRecord
	maxTotal int
}

func NewPrekeyStore(maxTotal int) *PrekeyStore {
	if maxTotal <= 0 {
		maxTotal = 4096
	}
	return &PrekeyStore{
		seeds:    make(map[[PrekeyIDSize]byte]*prekeyRecord, 256),
		maxTotal: maxTotal,
	}
}

// MintBatch generates `count` one-time ML-KEM-768 prekeys from random 64-byte seeds.
func (ps *PrekeyStore) MintBatch(count int) ([]PrekeyEntry, error) {
	return ps.mintBatchInternal([16]byte{}, false, count)
}

// MintBatchForSession generates `count` one-time ML-KEM-768 prekeys cryptographically bound
// to `sessionID` so client A cannot consume or probe prekeys issued to client B (AUD-09).
func (ps *PrekeyStore) MintBatchForSession(sessionID [16]byte, count int) ([]PrekeyEntry, error) {
	return ps.mintBatchInternal(sessionID, true, count)
}

func (ps *PrekeyStore) mintBatchInternal(sessionID [16]byte, bindSession bool, count int) ([]PrekeyEntry, error) {
	if count <= 0 {
		return nil, nil
	}
	if count > PrekeyBatchMax {
		count = PrekeyBatchMax
	}
	out := make([]PrekeyEntry, 0, count)
	ps.mu.Lock()
	defer ps.mu.Unlock()

	if len(ps.seeds)+count > ps.maxTotal {
		evict := len(ps.seeds) + count - ps.maxTotal
		for k, rec := range ps.seeds {
			if rec != nil {
				wipe(rec.seed[:])
			}
			delete(ps.seeds, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}

	for i := 0; i < count; i++ {
		rec := &prekeyRecord{
			sessionID:  sessionID,
			hasSession: bindSession,
		}
		if _, err := rand.Read(rec.seed[:]); err != nil {
			wipe(rec.seed[:])
			return nil, err
		}
		dk, err := mlkem.NewDecapsulationKey768(rec.seed[:])
		if err != nil {
			wipe(rec.seed[:])
			return nil, err
		}
		var id [PrekeyIDSize]byte
		if _, err := rand.Read(id[:]); err != nil {
			wipe(rec.seed[:])
			return nil, err
		}
		ps.seeds[id] = rec
		out = append(out, PrekeyEntry{
			ID: id,
			EK: append([]byte(nil), dk.EncapsulationKey().Bytes()...),
		})
	}
	return out, nil
}

// DecapsulatePeek decapsulates `ct` using prekey `id` WITHOUT deleting its seed (AUD-09).
// Caller MUST verify the client's handshake authenticator before calling Consume(id).
func (ps *PrekeyStore) DecapsulatePeek(id [PrekeyIDSize]byte, ct []byte) ([]byte, error) {
	return ps.DecapsulatePeekForSession([16]byte{}, id, ct)
}

// DecapsulatePeekForSession decapsulates `ct` without deleting `id`, additionally checking
// sessionID ownership if the prekey was minted with MintBatchForSession (AUD-09).
func (ps *PrekeyStore) DecapsulatePeekForSession(sessionID [16]byte, id [PrekeyIDSize]byte, ct []byte) ([]byte, error) {
	ss, _, err := ps.DecapsulatePeekForSessionWithEK(sessionID, id, ct)
	return ss, err
}

// DecapsulatePeekForSessionWithEK decapsulates `ct` without deleting `id` and additionally
// returns the 1184B ML-KEM-768 encapsulation key bytes so HLR7 can PQLint-bind ekPQ0 (CR-09).
func (ps *PrekeyStore) DecapsulatePeekForSessionWithEK(sessionID [16]byte, id [PrekeyIDSize]byte, ct []byte) ([]byte, []byte, error) {
	ps.mu.Lock()
	rec, ok := ps.seeds[id]
	var seed [PrekeySeedSize]byte
	if ok && rec != nil {
		if rec.hasSession && rec.sessionID != sessionID {
			ps.mu.Unlock()
			return nil, nil, errors.New("helix N1 prekey session mismatch")
		}
		seed = rec.seed
	}
	ps.mu.Unlock()
	if !ok || rec == nil {
		return nil, nil, errors.New("helix N1 prekey unknown or already consumed (0-RTT replay/FS)")
	}
	defer wipe(seed[:])

	dk, err := mlkem.NewDecapsulationKey768(seed[:])
	if err != nil {
		return nil, nil, err
	}
	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, nil, err
	}
	ekBytes := append([]byte(nil), dk.EncapsulationKey().Bytes()...)
	return ss, ekBytes, nil
}

// Consume atomically deletes and zeroes the 64-byte seed for `id` (AUD-09 + AUD-24).
// Returns false if `id` was already consumed concurrently (atomic anti-replay).
func (ps *PrekeyStore) Consume(id [PrekeyIDSize]byte) bool {
	ps.mu.Lock()
	rec, ok := ps.seeds[id]
	if ok {
		if rec != nil {
			wipe(rec.seed[:])
		}
		delete(ps.seeds, id)
	}
	ps.mu.Unlock()
	return ok
}

// ConsumeAndDecapsulate atomically pops and zeroes the 64-byte seed for `id`, then decapsulates `ct`.
// Retained for direct callers; HLR6 handshake uses DecapsulatePeekForSession + verify wantAuth + Consume (AUD-09).
func (ps *PrekeyStore) ConsumeAndDecapsulate(id [PrekeyIDSize]byte, ct []byte) ([]byte, error) {
	ps.mu.Lock()
	rec, ok := ps.seeds[id]
	var seed [PrekeySeedSize]byte
	if ok {
		if rec != nil {
			seed = rec.seed
			wipe(rec.seed[:])
		}
		delete(ps.seeds, id)
	}
	ps.mu.Unlock()
	if !ok || rec == nil {
		return nil, errors.New("helix N1 prekey unknown or already consumed (0-RTT replay/FS)")
	}
	defer wipe(seed[:])

	dk, err := mlkem.NewDecapsulationKey768(seed[:])
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ct)
}

// WipeAll zeroes and clears all stored prekey seeds (AUD-24).
func (ps *PrekeyStore) WipeAll() {
	ps.mu.Lock()
	for k, rec := range ps.seeds {
		if rec != nil {
			wipe(rec.seed[:])
		}
		delete(ps.seeds, k)
	}
	ps.mu.Unlock()
}

func (ps *PrekeyStore) Count() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.seeds)
}

// PrekeyPool is the client-side FIFO pool of unused one-time ML-KEM-768 prekeys.
type PrekeyPool struct {
	mu      sync.Mutex
	entries []PrekeyEntry
}

func NewPrekeyPool() *PrekeyPool { return &PrekeyPool{} }

func (p *PrekeyPool) Add(entries ...PrekeyEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.entries = append(p.entries, entries...)
	if len(p.entries) > 16 {
		p.entries = append([]PrekeyEntry(nil), p.entries[len(p.entries)-16:]...)
	}
}

func (p *PrekeyPool) Pop() (PrekeyEntry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.entries) == 0 {
		return PrekeyEntry{}, false
	}
	e := p.entries[0]
	p.entries[0] = PrekeyEntry{}
	p.entries = p.entries[1:]
	if len(p.entries) == 0 {
		p.entries = p.entries[:0]
	}
	return e, true
}

func (p *PrekeyPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// SerializePrekeyEntry encodes [8B ID][1184B EK] = 1192 bytes.
func SerializePrekeyEntry(e PrekeyEntry) []byte {
	b := make([]byte, PrekeyIDSize+len(e.EK))
	copy(b[:PrekeyIDSize], e.ID[:])
	copy(b[PrekeyIDSize:], e.EK)
	return b
}

// ParsePrekeyEntry decodes and strictly FIPS-203-validates a serialized PrekeyEntry (CR-09).
func ParsePrekeyEntry(b []byte) (PrekeyEntry, error) {
	if len(b) != PrekeyIDSize+mlkem.EncapsulationKeySize768 {
		return PrekeyEntry{}, errors.New("invalid N1 prekey payload length")
	}
	if _, err := mlkem.NewEncapsulationKey768(b[PrekeyIDSize:]); err != nil {
		return PrekeyEntry{}, fmt.Errorf("invalid N1 prekey ML-KEM-768 ek: %w", err)
	}
	var e PrekeyEntry
	copy(e.ID[:], b[:PrekeyIDSize])
	e.EK = append([]byte(nil), b[PrekeyIDSize:]...)
	return e, nil
}

// =============================================================================
// SPQR-Helix: GF(2^8) (0x11D) Erasure-Coded ML-KEM-768 Braid inside Padding
// (AUD-12: strict idx < 128 bound guarantees disjoint Cauchy sets -> invertible!)
// =============================================================================

func spqrMul(a, b byte) byte { return fec.Mul(a, b) }
func spqrInv(a byte) byte    { return fec.Inv(a) }

// SPQRShard is a compact erasure-coded slice (4B epoch + 1B role + 1B idx + 64B data = 70B)
// that rides invisibly inside Helix-Cell padding slack with 0 B wire burst!
type SPQRShard struct {
	Epoch uint32
	Role  byte // spqrRoleEK (19 shards) or spqrRoleCT (17 shards)
	Idx   byte // 0..K-1 systematic, K..127 Cauchy GF(2^8) parity (AUD-12: strictly < 128!)
	Data  [spqrShardPayload]byte
}

func (sh SPQRShard) Marshal() []byte {
	b := make([]byte, 6+spqrShardPayload)
	binary.BigEndian.PutUint32(b[0:4], sh.Epoch)
	b[4] = sh.Role
	b[5] = sh.Idx
	copy(b[6:], sh.Data[:])
	return b
}

// UnmarshalSPQRShard parses and strictly validates a 70-byte SPQR shard (AUD-12).
func UnmarshalSPQRShard(b []byte) (SPQRShard, bool) {
	if len(b) < 6+spqrShardPayload {
		return SPQRShard{}, false
	}
	var sh SPQRShard
	sh.Epoch = binary.BigEndian.Uint32(b[0:4])
	sh.Role = b[4]
	sh.Idx = b[5]
	// AUD-12: validate epoch, role, and strict idx < 128 Cauchy disjointness bound!
	if sh.Epoch == 0 || (sh.Role != spqrRoleEK && sh.Role != spqrRoleCT) || sh.Idx > spqrMaxShardIdx {
		return SPQRShard{}, false
	}
	copy(sh.Data[:], b[6:6+spqrShardPayload])
	return sh, true
}

func spqrRowCoeffs(idx byte, k int) []byte {
	row := make([]byte, k)
	if int(idx) < k {
		row[idx] = 1
		return row
	}
	// AUD-12 + v7.6 KEM Agility:
	//   - For k <= 63 (ML-KEM-768 k=17/19, ML-KEM-1024 k=25): preserve exact v7.5 wire formula
	//     y = 128 + k + j in [145..253] strictly disjoint from x = idx+1 in [1..128].
	//   - For 64 <= k <= 127 (e.g. FIPS 207 HQC-128 CT k=71): use y = 129 + j in [129..255],
	//     preventing byte overflow while keeping x <= 128 < 129 <= y <= 255 strictly disjoint!
	x := idx + 1
	yBase := 128 + k
	if k > 63 {
		yBase = 129
	}
	for j := 0; j < k; j++ {
		y := byte(yBase + j)
		row[j] = spqrInv(x ^ y)
	}
	return row
}

// SPQREncodeShard emits shard `idx` (systematic for idx < k, Cauchy parity for k <= idx < 128).
func SPQREncodeShard(epoch uint32, role byte, src []byte, k int, idx byte) SPQRShard {
	if idx > spqrMaxShardIdx {
		idx = spqrMaxShardIdx
	}
	sh := SPQRShard{Epoch: epoch, Role: role, Idx: idx}
	if k <= 0 || k > int(spqrMaxShardIdx) {
		return sh
	}
	if int(idx) < k {
		start := int(idx) * spqrShardPayload
		if start < len(src) {
			copy(sh.Data[:], src[start:])
		}
		return sh
	}
	coeffs := spqrRowCoeffs(idx, k)
	for j := 0; j < k; j++ {
		c := coeffs[j]
		if c == 0 {
			continue
		}
		start := j * spqrShardPayload
		end := start + spqrShardPayload
		if start >= len(src) {
			break
		}
		if end > len(src) {
			end = len(src)
		}
		for o := 0; o < end-start; o++ {
			sh.Data[o] ^= spqrMul(c, src[start+o])
		}
	}
	return sh
}

// SPQRDecoder incrementally collects any K valid shards (idx < 128) and recovers the exact blob.
type SPQRDecoder struct {
	epoch  uint32
	role   byte
	k      int
	outLen int
	seen   map[byte]bool
	mat    [][]byte
	rhs    [][]byte
	done   bool
}

func NewSPQRDecoder(epoch uint32, role byte) *SPQRDecoder {
	k, outLen := spqrEKShards, mlkem.EncapsulationKeySize768
	if role == spqrRoleCT {
		k, outLen = spqrCTShards, mlkem.CiphertextSize768
	}
	return NewSPQRDecoderWithParams(epoch, role, k, outLen)
}

// NewSPQRDecoderWithParams constructs a GF(2^8) Cauchy erasure decoder for any registered PQ KEM suite.
func NewSPQRDecoderWithParams(epoch uint32, role byte, k, outLen int) *SPQRDecoder {
	if k <= 0 || k > int(spqrMaxShardIdx) || outLen <= 0 || outLen > k*spqrShardPayload {
		k, outLen = spqrEKShards, mlkem.EncapsulationKeySize768
		if role == spqrRoleCT {
			k, outLen = spqrCTShards, mlkem.CiphertextSize768
		}
	}
	return &SPQRDecoder{
		epoch:  epoch,
		role:   role,
		k:      k,
		outLen: outLen,
		seen:   make(map[byte]bool, k),
	}
}

func (d *SPQRDecoder) Add(sh SPQRShard) ([]byte, bool) {
	// AUD-12: Reject any out-of-range idx >= 128 or malformed shard before matrix insertion!
	if d.done || sh.Epoch != d.epoch || sh.Role != d.role || sh.Idx > spqrMaxShardIdx || d.seen[sh.Idx] {
		return nil, false
	}
	if d.k <= 0 || len(d.mat) >= d.k {
		return nil, false
	}
	d.seen[sh.Idx] = true
	d.mat = append(d.mat, spqrRowCoeffs(sh.Idx, d.k))
	rowData := make([]byte, spqrShardPayload)
	copy(rowData, sh.Data[:])
	d.rhs = append(d.rhs, rowData)
	if len(d.mat) < d.k {
		return nil, false
	}
	k := d.k
	A := make([][]byte, k)
	B := make([][]byte, k)
	for i := 0; i < k; i++ {
		A[i] = append([]byte(nil), d.mat[i]...)
		B[i] = append([]byte(nil), d.rhs[i]...)
	}
	for col := 0; col < k; col++ {
		piv := -1
		for r := col; r < k; r++ {
			if A[r][col] != 0 {
				piv = r
				break
			}
		}
		if piv < 0 {
			return nil, false
		}
		if piv != col {
			A[col], A[piv] = A[piv], A[col]
			B[col], B[piv] = B[piv], B[col]
		}
		inv := spqrInv(A[col][col])
		if inv != 1 {
			for c := col; c < k; c++ {
				A[col][c] = spqrMul(A[col][c], inv)
			}
			for o := 0; o < spqrShardPayload; o++ {
				B[col][o] = spqrMul(B[col][o], inv)
			}
		}
		for r := 0; r < k; r++ {
			if r == col || A[r][col] == 0 {
				continue
			}
			f := A[r][col]
			for c := col; c < k; c++ {
				A[r][c] ^= spqrMul(f, A[col][c])
			}
			for o := 0; o < spqrShardPayload; o++ {
				B[r][o] ^= spqrMul(f, B[col][o])
			}
		}
	}
	out := make([]byte, k*spqrShardPayload)
	for i := 0; i < k; i++ {
		copy(out[i*spqrShardPayload:], B[i])
	}
	d.done = true
	return out[:d.outLen], true
}

// SPQRBraid coordinates background post-quantum Post-Compromise Security inside normal Helix padding slots.
// MEM-P0-5: rxEpoch and txEpoch are tracked independently so advancing rxEpoch on an inbound
// Epoch-(N+1) EK shard NEVER relabels leftover Epoch-N CT parity shards as Epoch-(N+1).
// Helix v7.6 (Signal SPQR CCS 2026 audit hardening):
//   - Deadlock-free PCS push recovery: pausing after K+3 initial shards no longer freezes an open
//     epoch when >=4 shards are dropped; NeedsPCSPush reactivates fresh Cauchy parity shards up to
//     idx=127 (up to 108 unique parity shards) and cleanly restarts a stalled client epoch if exhausted.
//   - Poisoned EK/CT recovery: failed KEM validation resets rxDec for the same epoch instead of locking done=true.
//   - Bounded epoch progression: server accepts only sh.Epoch in {rxEp, rxEp+1} and guards uint32 wrap-around.
//   - Pluggable PQ KEM Agility: defaults to ML-KEM-768, supports ML-KEM-1024 and registered HQC-128 / Hybrid suites.
type SPQRBraid struct {
	mu           sync.Mutex
	isClient     bool
	kem          PQKEMProvider // defaults lazily to ML-KEM-768 when nil (compat with direct struct literals)
	ekShards     int
	ctShards     int
	epoch        uint32 // Current/RX epoch (retained for compatibility with direct initialization)
	rxEpoch      uint32 // Active inbound decoder epoch
	txEpoch      uint32 // Epoch owning current outbound ekBytes/ctBytes send buffer
	dk           PQKEMDecapKey
	ekBytes      []byte
	ctBytes      []byte
	txIdx        byte
	txBurstLimit int // Soft cap before pausing (K+3 initially; expanded by PCS push recovery up to 128)
	txActive     bool
	epochOpen    bool      // True while current epoch awaits peer completion (survives txActive pause!)
	epochStart   time.Time // M-20: timestamp when current outbound epoch started (for 20s PCS deadline)
	lastPCSPush  time.Time // CR-02: cooldown timestamp throttling parity/repair push bursts
	epochChain   [32]byte  // M-20: chained SPQR epoch-MAC key across epochs (seeded from SessionMaster)
	lastEpochMAC [32]byte  // M-20: most recently computed epoch-MAC
	hasEpochMAC  bool
	rxDec        *SPQRDecoder
	pendingSS    []byte
	CompletedCnt uint32
	Recoveries   uint32 // Count of deadlock/corruption recoveries (telemetry/tests)
}

func NewSPQRBraid(isClient bool) *SPQRBraid {
	b, _ := NewSPQRBraidWithSuite(isClient, KEMSuiteMLKEM768)
	return b
}

// NewSPQRBraidWithSuite creates an SPQR braid backed by the requested registered PQ KEM suite.
func NewSPQRBraidWithSuite(isClient bool, suite KEMSuiteID) (*SPQRBraid, error) {
	prov, err := GetKEMProvider(suite)
	if err != nil {
		return nil, err
	}
	b := &SPQRBraid{
		isClient: isClient,
		kem:      prov,
		ekShards: spqrShardCountForSize(prov.EKSize()),
		ctShards: spqrShardCountForSize(prov.CTSize()),
		epoch:    1,
		rxEpoch:  1,
		txEpoch:  1,
	}
	if isClient {
		b.startClientEpochLocked(1)
	}
	return b, nil
}

func (b *SPQRBraid) kemLocked() (PQKEMProvider, int, int) {
	if b.kem == nil {
		b.kem = mlkem768Provider{}
		b.ekShards = spqrEKShards
		b.ctShards = spqrCTShards
	}
	return b.kem, b.ekShards, b.ctShards
}

// KEMSuite returns the active KEM suite ID of this SPQR braid.
func (b *SPQRBraid) KEMSuite() KEMSuiteID {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, _, _ := b.kemLocked()
	return p.SuiteID()
}

// InitEpochChain seeds the SPQR v2 epoch-MAC chain from the session's initial SessionMaster
// so every completed SPQR epoch authenticates (prevChain, epoch, BLAKE3(ek), BLAKE3(ct), ss)
// and chains forward monotonically across epochs (M-20 / OC-06).
func (b *SPQRBraid) InitEpochChain(sessionMaster [32]byte) {
	b.mu.Lock()
	b.epochChain = blake3KeyedLenPrefixed(sessionMaster[:], "helix-spqr-chain-init-v75")
	b.mu.Unlock()
}

// NeedsPCSPush reports whether an outbound SPQR epoch is currently open and has remained
// unfinished past the configured PCS deadline (default 20s), signaling Stream to emit
// compact cover shards until the epoch completes (M-20 / OC-06 + CR-02 throttled repair).
func (b *SPQRBraid) NeedsPCSPush(deadline time.Duration, now time.Time) bool {
	if deadline <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.epochStart.IsZero() {
		return false
	}
	if !b.txActive && !b.epochOpen {
		return false
	}
	if now.Sub(b.epochStart) < deadline {
		return false
	}
	cooldown := deadline / 4
	if deadline >= 2*time.Second && cooldown < 2*time.Second {
		cooldown = 2 * time.Second
	}
	if b.txActive {
		// Record push time while driving an overdue active burst so once it completes
		// we wait a full cooldown before emitting additional repair shards (CR-02).
		b.lastPCSPush = now
		return true
	}
	// CR-02: Throttle parity/repair shard reactivation so bulk writes cannot exhaust
	// shard indices inside a single RTT, and NEVER regenerate dk/ek for the same epoch!
	if !b.lastPCSPush.IsZero() && now.Sub(b.lastPCSPush) < cooldown {
		return false
	}
	b.lastPCSPush = now
	if int(b.txIdx) > int(spqrMaxShardIdx) {
		if (b.isClient && len(b.ekBytes) == 0) || (!b.isClient && len(b.ctBytes) == 0) {
			b.epochOpen = false
			return false
		}
		// Wrap shard index over the EXISTING immutable ekBytes/ctBytes (keeping dk intact!).
		b.txIdx = 0
	}
	nextCap := int(b.txIdx) + 4
	if nextCap > int(spqrMaxShardIdx)+1 {
		nextCap = int(spqrMaxShardIdx) + 1
	}
	b.txBurstLimit = nextCap
	b.txActive = true
	b.Recoveries++
	return true
}

func (b *SPQRBraid) setEpochStart(t time.Time) {
	b.mu.Lock()
	b.epochStart = t
	b.mu.Unlock()
}

func (b *SPQRBraid) advanceEpochChainLocked(ep uint32, ekBytes, ctBytes, ss []byte) [32]byte {
	ekHash := blake3.Sum256(ekBytes)
	ctHash := blake3.Sum256(ctBytes)
	var epB [4]byte
	binary.BigEndian.PutUint32(epB[:], ep)
	epochMAC := blake3KeyedLenPrefixed(b.epochChain[:], "helix-spqr-epoch-mac-v75", epB[:], ekHash[:], ctHash[:], ss)
	nextChain := blake3KeyedLenPrefixed(b.epochChain[:], "helix-spqr-epoch-chain-v75", epB[:], epochMAC[:], ss)
	wipe(b.epochChain[:])
	b.epochChain = nextChain
	b.lastEpochMAC = epochMAC
	b.hasEpochMAC = true
	return epochMAC
}

func (b *SPQRBraid) startClientEpochLocked(ep uint32) {
	if ep == 0 {
		return
	}
	prov, ekShards, ctShards := b.kemLocked()
	dk, err := prov.GenerateKey()
	if err != nil {
		return
	}
	if b.dk != nil {
		b.dk.Wipe()
	}
	wipe(b.ekBytes)
	b.epoch = ep
	b.rxEpoch = ep
	b.txEpoch = ep
	b.dk = dk
	b.ekBytes = append([]byte(nil), dk.EncapsulationKeyBytes()...)
	b.txIdx = 0
	b.txBurstLimit = ekShards + 3
	if b.txBurstLimit > int(spqrMaxShardIdx)+1 {
		b.txBurstLimit = int(spqrMaxShardIdx) + 1
	}
	b.txActive = true
	b.epochOpen = true
	b.epochStart = time.Now()
	b.lastPCSPush = time.Time{}
	b.rxDec = NewSPQRDecoderWithParams(ep, spqrRoleCT, ctShards, prov.CTSize())
}

// Wipe clears all in-memory SPQR key/ciphertext state on stream teardown (AUD-24).
func (b *SPQRBraid) Wipe() {
	b.mu.Lock()
	if b.dk != nil {
		b.dk.Wipe()
		b.dk = nil
	}
	wipe(b.ekBytes)
	b.ekBytes = nil
	wipe(b.ctBytes)
	b.ctBytes = nil
	wipe(b.pendingSS)
	b.pendingSS = nil
	wipe(b.epochChain[:])
	wipe(b.lastEpochMAC[:])
	b.hasEpochMAC = false
	b.epochStart = time.Time{}
	b.lastPCSPush = time.Time{}
	b.txEpoch = 0
	b.rxEpoch = 0
	b.txIdx = 0
	b.txBurstLimit = 0
	b.txActive = false
	b.epochOpen = false
	b.rxDec = nil
	b.mu.Unlock()
}

// NextOutboundShard emits the next 70-byte SPQR shard (if an epoch is in flight) to embed in padding slack.
func (b *SPQRBraid) NextOutboundShard() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.txActive {
		return nil, false
	}
	_, ekShards, ctShards := b.kemLocked()
	txEp := b.txEpoch
	if txEp == 0 {
		txEp = b.epoch
	}
	var sh SPQRShard
	if b.isClient {
		if len(b.ekBytes) == 0 || int(b.txIdx) > int(spqrMaxShardIdx) {
			b.txActive = false
			return nil, false
		}
		sh = SPQREncodeShard(txEp, spqrRoleEK, b.ekBytes, ekShards, b.txIdx)
		b.txIdx++
		limit := b.txBurstLimit
		if limit <= 0 {
			limit = ekShards + 3
		}
		if limit > int(spqrMaxShardIdx)+1 {
			limit = int(spqrMaxShardIdx) + 1
		}
		if int(b.txIdx) >= limit {
			b.txActive = false
		}
	} else {
		if len(b.ctBytes) == 0 || int(b.txIdx) > int(spqrMaxShardIdx) {
			b.txActive = false
			return nil, false
		}
		sh = SPQREncodeShard(txEp, spqrRoleCT, b.ctBytes, ctShards, b.txIdx)
		b.txIdx++
		limit := b.txBurstLimit
		if limit <= 0 {
			limit = ctShards + 3
		}
		if limit > int(spqrMaxShardIdx)+1 {
			limit = int(spqrMaxShardIdx) + 1
		}
		if int(b.txIdx) >= limit {
			b.txActive = false
		}
	}
	return sh.Marshal(), true
}

// OnInboundShard ingests a 70-byte SPQR shard; returns (freshPQSecret, epoch, true) on completion.
func (b *SPQRBraid) OnInboundShard(raw []byte) ([]byte, uint32, bool) {
	ss, ep, _, ok := b.OnInboundShardWithMAC(raw)
	return ss, ep, ok
}

// OnInboundShardWithMAC ingests a 70-byte SPQR shard; on epoch completion returns
// (freshPQSecret, epoch, chainedEpochMAC, true) with M-20 epoch-MAC chaining across SPQR epochs.
func (b *SPQRBraid) OnInboundShardWithMAC(raw []byte) ([]byte, uint32, [32]byte, bool) {
	sh, ok := UnmarshalSPQRShard(raw)
	if !ok {
		return nil, 0, [32]byte{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	prov, ekShards, ctShards := b.kemLocked()

	if !b.isClient {
		if sh.Role != spqrRoleEK {
			return nil, 0, [32]byte{}, false
		}
		rxEp := b.rxEpoch
		if rxEp == 0 {
			rxEp = b.epoch
		}
		if b.rxDec == nil || b.rxDec.epoch != sh.Epoch {
			// Guard against stale/replayed epochs AND adversarial unbounded epoch jumps (CCS 2026):
			// only allow the current epoch (initial) or the strictly next monotonic epoch (rxEp + 1).
			if sh.Epoch < rxEp || (b.rxDec != nil && b.rxDec.done && sh.Epoch <= b.rxDec.epoch) {
				return nil, 0, [32]byte{}, false
			}
			if b.rxDec == nil {
				if sh.Epoch != rxEp {
					return nil, 0, [32]byte{}, false
				}
			} else {
				if rxEp == math.MaxUint32 || sh.Epoch != rxEp+1 {
					return nil, 0, [32]byte{}, false
				}
			}
			// MEM-P0-5 FIX: Client only begins sending Epoch-(N+1) EK shards AFTER decoding
			// Epoch-N CT. Cleanly stop and wipe any leftover Epoch-N CT parity shards before
			// advancing rxEpoch, and keep txEpoch isolated until the new Epoch-(N+1) CT is
			// encapsulated so stale shards can NEVER poison Epoch-(N+1) ML-KEM decapsulation!
			if b.txEpoch > 0 && sh.Epoch > b.txEpoch {
				b.txActive = false
				b.epochOpen = false
				b.txIdx = 0
				b.txBurstLimit = 0
				wipe(b.ctBytes)
				b.ctBytes = nil
			}
			b.rxEpoch = sh.Epoch
			b.epoch = sh.Epoch
			b.rxDec = NewSPQRDecoderWithParams(sh.Epoch, spqrRoleEK, ekShards, prov.EKSize())
		}
		ekBytes, done := b.rxDec.Add(sh)
		if !done {
			return nil, 0, [32]byte{}, false
		}
		ss, ct, err := prov.Encapsulate(ekBytes)
		if err != nil {
			// v7.6 Poisoned-shard recovery: reset rxDec for this epoch instead of deadlocking with done=true!
			b.rxDec = NewSPQRDecoderWithParams(sh.Epoch, spqrRoleEK, ekShards, prov.EKSize())
			b.Recoveries++
			return nil, 0, [32]byte{}, false
		}
		epochMAC := b.advanceEpochChainLocked(sh.Epoch, ekBytes, ct, ss)
		wipe(b.ctBytes)
		b.ctBytes = ct
		b.txEpoch = sh.Epoch
		b.txIdx = 0
		b.txBurstLimit = ctShards + 3
		if b.txBurstLimit > int(spqrMaxShardIdx)+1 {
			b.txBurstLimit = int(spqrMaxShardIdx) + 1
		}
		b.txActive = true
		b.epochOpen = true
		b.epochStart = time.Now()
		b.lastPCSPush = time.Time{}
		b.CompletedCnt++
		return ss, sh.Epoch, epochMAC, true
	}

	curEp := b.rxEpoch
	if curEp == 0 {
		curEp = b.epoch
	}
	if sh.Role != spqrRoleCT || sh.Epoch != curEp || b.rxDec == nil || b.dk == nil {
		return nil, 0, [32]byte{}, false
	}
	ctBytes, done := b.rxDec.Add(sh)
	if !done {
		return nil, 0, [32]byte{}, false
	}
	ss, err := b.dk.Decapsulate(ctBytes)
	if err != nil {
		// v7.6 Poisoned-shard recovery: reset CT decoder for curEp instead of locking permanently.
		b.rxDec = NewSPQRDecoderWithParams(curEp, spqrRoleCT, ctShards, prov.CTSize())
		b.Recoveries++
		return nil, 0, [32]byte{}, false
	}
	ep := curEp
	// Compute epoch-MAC BEFORE startClientEpochLocked wipes b.ekBytes!
	epochMAC := b.advanceEpochChainLocked(ep, b.ekBytes, ctBytes, ss)
	b.CompletedCnt++
	if ep == math.MaxUint32 {
		// Prevent uint32 wrap-around to epoch 0 (fail-closed freeze after 4.29B epochs).
		b.txActive = false
		b.epochOpen = false
		return ss, ep, epochMAC, true
	}
	b.startClientEpochLocked(ep + 1)
	return ss, ep, epochMAC, true
}
