package helix_crypto

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
)

// akemDummySecret is a per-process random 32-byte secret used on unknown-UserID lookups
// so OpenAnonymousAKEMIdentityPQ / OpenAnonymousAKEMIdentity perform identical BLAKE3
// derivation and constant-time MAC verification work on both known and unknown UIDs (CR-07).
var akemDummySecret [32]byte

func init() {
	if _, err := rand.Read(akemDummySecret[:]); err != nil {
		for i := range akemDummySecret {
			akemDummySecret[i] = byte(0xA5 ^ (i * 17))
		}
	}
}

// =============================================================================
// R4: Post-Quantum Forward-Secret Anonymous AKEM Masked-UserID
//     (Inspired by Auerbach et al., IACR ePrint 2026/1926 + PQLint ePrint 2026/3182)
//
// Closes the historical deanonymization gap of classical DH-only UID masking:
//   - Server maintains an epoch-rotated ML-KEM-768 anonymity key ring (AnonPQKeyRing),
//     advertising the active (AnonPQEpoch, AnonPQEK) inside its Ed25519 SignedServerStatement.
//   - On epoch rotation, expired ML-KEM-768 decapsulation keys are evicted and wiped,
//     giving forward secrecy for historical maskedUIDs.
//   - Client hybrid-combines ML-KEM-768 shared secret (ssPQ) + ephemeral-static X25519
//     (ephemSS) with explicit length-prefixed binding of (ctPQ, anonPQEK, epoch, ephemPub,
//     srvStaticPub, clientNonce) per PQLint (ePrint 2026/3182).
//   - Even under Phase-1 CRQC + full server static key (sk_s) compromise, historical
//     maskedUIDs from rotated epochs remain confidential (verified in Verifpal 1.6.9
//     docs/formal/helix_v81_akem_privacy.vp).
// =============================================================================

var (
	// ErrAnonPQEpochUnknown is returned when a client references an unknown or expired PQ anonymity epoch.
	ErrAnonPQEpochUnknown = errors.New("helix_crypto: unknown or expired PQ anonymity epoch")
	// ErrAnonPQInvalidEK is returned when a server's advertised ML-KEM-768 anonymity EK is malformed.
	ErrAnonPQInvalidEK = errors.New("helix_crypto: invalid ML-KEM-768 anonymity encapsulation key")
)

const defaultAnonPQRingCap = 2 // Current epoch + 1 previous grace epoch during rotation

type anonPQSlot struct {
	epoch uint64
	dk    *mlkem.DecapsulationKey768
	ekRaw []byte
	seed  []byte // copy of 64B seed explicitly wiped upon eviction/Close
}

// AnonPQKeyRing manages short-lived, epoch-rotated ML-KEM-768 keypairs used to protect
// sender UserID anonymity against server static key (sk_s) compromise and Phase-1 CRQC.
type AnonPQKeyRing struct {
	mu      sync.RWMutex
	maxKeep int
	curEp   uint64
	slots   []anonPQSlot
}

// NewAnonPQKeyRing initializes an epoch-1 ML-KEM-768 anonymity key ring with bounded history.
func NewAnonPQKeyRing(maxKeep int) (*AnonPQKeyRing, error) {
	if maxKeep <= 0 {
		maxKeep = defaultAnonPQRingCap
	}
	r := &AnonPQKeyRing{maxKeep: maxKeep}
	if _, _, err := r.Rotate(); err != nil {
		return nil, err
	}
	return r, nil
}

// Rotate generates a fresh ML-KEM-768 anonymity keypair for the next monotonic epoch and
// wipes any evicted older epoch key material from memory (Forward Secrecy for UserIDs).
func (r *AnonPQKeyRing) Rotate() (epoch uint64, ekBytes []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return 0, nil, err
	}
	ek := append([]byte(nil), dk.EncapsulationKey().Bytes()...)
	seed := append([]byte(nil), dk.Bytes()...)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.curEp++
	ep := r.curEp
	r.slots = append(r.slots, anonPQSlot{
		epoch: ep,
		dk:    dk,
		ekRaw: ek,
		seed:  seed,
	})
	for len(r.slots) > r.maxKeep {
		// CR-10: Zero evicted slot in-place, shift active slots left, zero trailing slot,
		// and shrink slice so evicted *mlkem.DecapsulationKey768 is never retained in the backing array!
		wipe(r.slots[0].seed)
		r.slots[0].dk = nil
		r.slots[0].ekRaw = nil
		r.slots[0] = anonPQSlot{}
		copy(r.slots, r.slots[1:])
		r.slots[len(r.slots)-1] = anonPQSlot{}
		r.slots = r.slots[:len(r.slots)-1]
	}
	return ep, append([]byte(nil), ek...), nil
}

// Active returns the current (epoch, 1184B ML-KEM-768 EK) for embedding into SignedServerStatement.
func (r *AnonPQKeyRing) Active() (epoch uint64, ekBytes []byte, ok bool) {
	if r == nil {
		return 0, nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.slots) == 0 {
		return 0, nil, false
	}
	cur := r.slots[len(r.slots)-1]
	return cur.epoch, append([]byte(nil), cur.ekRaw...), true
}

// Decapsulate recovers (ssPQ, ekRaw) for the requested active/grace epoch or returns ErrAnonPQEpochUnknown.
func (r *AnonPQKeyRing) Decapsulate(epoch uint64, ctPQ []byte) (ssPQ []byte, ekRaw []byte, err error) {
	if r == nil || epoch == 0 || len(ctPQ) != mlkem.CiphertextSize768 {
		return nil, nil, ErrAnonPQEpochUnknown
	}
	r.mu.RLock()
	var slot *anonPQSlot
	for i := len(r.slots) - 1; i >= 0; i-- {
		if r.slots[i].epoch == epoch {
			s := r.slots[i]
			slot = &s
			break
		}
	}
	r.mu.RUnlock()
	if slot == nil || slot.dk == nil {
		return nil, nil, ErrAnonPQEpochUnknown
	}
	ss, err := slot.dk.Decapsulate(ctPQ)
	if err != nil {
		return nil, nil, err
	}
	if isAllZeroConstantTime(ss) {
		wipe(ss)
		return nil, nil, ErrZeroSharedSecret
	}
	return ss, slot.ekRaw, nil
}

// Close wipes all retained epoch seeds and drops decapsulation key references.
func (r *AnonPQKeyRing) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.slots {
		wipe(r.slots[i].seed)
		r.slots[i].dk = nil
		r.slots[i].ekRaw = nil
		r.slots[i] = anonPQSlot{}
	}
	r.slots = nil
}

// PQMaskedIdentity is the wire output of SealAnonymousAKEMIdentityPQ.
type PQMaskedIdentity struct {
	Epoch     uint64
	CTPQ      []byte   // 1088B ML-KEM-768 ciphertext
	MaskedUID [8]byte  // XOR-masked 8B UserID
	AuthTag   [16]byte // 128-bit Encrypt-then-MAC sender authenticator
}

// SealAnonymousAKEMIdentityPQ produces a post-quantum forward-secret masked UserID and
// 16-byte sender authenticator using the server's epoch-rotated ML-KEM-768 anonymity EK
// combined with ephemeral-static X25519 (hybrid PQLint combiner).
func SealAnonymousAKEMIdentityPQ(
	userID [8]byte,
	userSecret []byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	anonPQEpoch uint64,
	anonPQEK []byte,
	clientNonce []byte,
) (PQMaskedIdentity, error) {
	id, ssPQ, err := SealAnonymousAKEMIdentityPQWithSS(
		userID, userSecret, ephemSS, ephemPub, srvStaticPub, anonPQEpoch, anonPQEK, clientNonce,
	)
	if len(ssPQ) > 0 {
		wipe(ssPQ)
	}
	return id, err
}

// SealAnonymousAKEMIdentityPQWithSS performs SealAnonymousAKEMIdentityPQ and additionally
// returns the ephemeral ML-KEM-768 anonymity shared secret ssPQ (CR-01) so callers such as
// HLXB can mix ssPQ into flight masks, client/server authenticators, and session keys.
// Callers MUST wipe ssPQ via defer wipe(ssPQ) once key derivation completes.
func SealAnonymousAKEMIdentityPQWithSS(
	userID [8]byte,
	userSecret []byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	anonPQEpoch uint64,
	anonPQEK []byte,
	clientNonce []byte,
) (PQMaskedIdentity, []byte, error) {
	var out PQMaskedIdentity
	if anonPQEpoch == 0 || len(anonPQEK) != mlkem.EncapsulationKeySize768 {
		return out, nil, ErrAnonPQInvalidEK
	}
	if isAllZeroConstantTime(ephemSS) || len(userSecret) == 0 || len(ephemPub) < 32 || len(srvStaticPub) < 32 || len(clientNonce) == 0 {
		return out, nil, ErrZeroSharedSecret
	}
	ek, err := mlkem.NewEncapsulationKey768(anonPQEK)
	if err != nil {
		return out, nil, ErrAnonPQInvalidEK
	}
	ssPQ, ctPQ := ek.Encapsulate()
	id, err := sealAnonymousAKEMIdentityPQWithKEM(
		userID, userSecret, ssPQ, ctPQ, ephemSS, ephemPub, srvStaticPub, anonPQEpoch, anonPQEK, clientNonce,
	)
	if err != nil {
		wipe(ssPQ)
		return out, nil, err
	}
	return id, ssPQ, nil
}

// sealAnonymousAKEMIdentityPQWithKEM executes the deterministic PQLint-compliant hybrid
// mask and tag derivation given (ssPQ, ctPQ) so golden test vectors can verify exact bytes.
func sealAnonymousAKEMIdentityPQWithKEM(
	userID [8]byte,
	userSecret []byte,
	ssPQ []byte,
	ctPQ []byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	anonPQEpoch uint64,
	anonPQEK []byte,
	clientNonce []byte,
) (PQMaskedIdentity, error) {
	var out PQMaskedIdentity
	if anonPQEpoch == 0 || len(ctPQ) == 0 || len(anonPQEK) == 0 {
		return out, ErrAnonPQInvalidEK
	}
	if isAllZeroConstantTime(ssPQ) || isAllZeroConstantTime(ephemSS) || len(userSecret) == 0 || len(ephemPub) < 32 || len(srvStaticPub) < 32 || len(clientNonce) == 0 {
		return out, ErrZeroSharedSecret
	}

	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], anonPQEpoch)

	// PQLint-compliant length-prefixed hybrid combiner: binds ssPQ, ephemSS, epoch, ctPQ,
	// anonPQEK, ephemPub, srvStaticPub, and clientNonce unambiguously.
	maskFull := blake3KeyedLenPrefixed(
		ssPQ, "helix-akem-uid-mask-pq-v82",
		ephemSS, epBuf[:], ctPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce,
	)
	defer wipe(maskFull[:])
	for i := 0; i < 8; i++ {
		out.MaskedUID[i] = userID[i] ^ maskFull[i]
	}

	tagKey := blake3KeyedLenPrefixed(
		userSecret, "helix-akem-tag-key-pq-v82",
		ssPQ, ephemSS, epBuf[:], userID[:], clientNonce,
	)
	defer wipe(tagKey[:])
	tagFull := blake3KeyedLenPrefixed(
		tagKey[:], "helix-akem-tag-pq-v82",
		out.MaskedUID[:], epBuf[:], ctPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce,
	)
	defer wipe(tagFull[:])

	out.Epoch = anonPQEpoch
	out.CTPQ = append([]byte(nil), ctPQ...)
	copy(out.AuthTag[:], tagFull[:16])
	return out, nil
}

// OpenAnonymousAKEMIdentityPQ decapsulates ctPQ against the server's epoch AnonPQKeyRing,
// recovers UserID in O(1), looks up the independent userSecret, and verifies the 16-byte
// Encrypt-then-MAC authenticator in constant time.
func OpenAnonymousAKEMIdentityPQ(
	id PQMaskedIdentity,
	ring *AnonPQKeyRing,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	clientNonce []byte,
	lookup func(uid [8]byte) ([]byte, bool),
) ([8]byte, bool) {
	uid, ssPQ, ok := OpenAnonymousAKEMIdentityPQWithSS(id, ring, ephemSS, ephemPub, srvStaticPub, clientNonce, lookup)
	if len(ssPQ) > 0 {
		wipe(ssPQ)
	}
	return uid, ok
}

// OpenAnonymousAKEMIdentityPQWithSS performs OpenAnonymousAKEMIdentityPQ and additionally
// returns the decapsulated ML-KEM-768 anonymity shared secret ssPQ on success (CR-01).
// On failure ssPQ is wiped and nil is returned. Callers MUST wipe ssPQ after deriving keys.
func OpenAnonymousAKEMIdentityPQWithSS(
	id PQMaskedIdentity,
	ring *AnonPQKeyRing,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	clientNonce []byte,
	lookup func(uid [8]byte) ([]byte, bool),
) ([8]byte, []byte, bool) {
	var zero [8]byte
	if lookup == nil || ring == nil || isAllZeroConstantTime(ephemSS) || len(ephemPub) < 32 || len(srvStaticPub) < 32 || len(clientNonce) == 0 {
		return zero, nil, false
	}
	ssPQ, ekRaw, err := ring.Decapsulate(id.Epoch, id.CTPQ)
	if err != nil {
		return zero, nil, false
	}
	uid, ok := openAnonymousAKEMIdentityPQWithSS(id, ssPQ, ekRaw, ephemSS, ephemPub, srvStaticPub, clientNonce, lookup)
	if !ok {
		wipe(ssPQ)
		return zero, nil, false
	}
	return uid, ssPQ, true
}

func openAnonymousAKEMIdentityPQWithSS(
	id PQMaskedIdentity,
	ssPQ []byte,
	anonPQEK []byte,
	ephemSS []byte,
	ephemPub []byte,
	srvStaticPub []byte,
	clientNonce []byte,
	lookup func(uid [8]byte) ([]byte, bool),
) ([8]byte, bool) {
	var uid [8]byte
	if lookup == nil || id.Epoch == 0 || isAllZeroConstantTime(ssPQ) || isAllZeroConstantTime(ephemSS) || len(id.CTPQ) == 0 || len(anonPQEK) == 0 {
		return [8]byte{}, false
	}
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], id.Epoch)

	maskFull := blake3KeyedLenPrefixed(
		ssPQ, "helix-akem-uid-mask-pq-v82",
		ephemSS, epBuf[:], id.CTPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce,
	)
	defer wipe(maskFull[:])
	for i := 0; i < 8; i++ {
		uid[i] = id.MaskedUID[i] ^ maskFull[i]
	}

	// CR-07: On unknown/empty user lookup, substitute a per-process random dummy secret
	// and still execute both BLAKE3-LP derivations + ConstantTimeCompare so active vs
	// unknown/revoked UserID probes exhibit uniform timing work.
	sec, found := lookup(uid)
	validLookup := 1
	if !found || len(sec) == 0 {
		sec = akemDummySecret[:]
		validLookup = 0
	}
	tagKey := blake3KeyedLenPrefixed(
		sec, "helix-akem-tag-key-pq-v82",
		ssPQ, ephemSS, epBuf[:], uid[:], clientNonce,
	)
	defer wipe(tagKey[:])
	tagFull := blake3KeyedLenPrefixed(
		tagKey[:], "helix-akem-tag-pq-v82",
		id.MaskedUID[:], epBuf[:], id.CTPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce,
	)
	defer wipe(tagFull[:])
	macOK := subtle.ConstantTimeCompare(id.AuthTag[:], tagFull[:16])
	if (macOK & validLookup) != 1 {
		return [8]byte{}, false
	}
	return uid, true
}
