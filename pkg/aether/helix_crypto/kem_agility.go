package helix_crypto

import (
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// =============================================================================
// Helix v7.6 P2-B + PQLint (ePrint 2026/3182):
//   Post-Quantum KEM Agility Registry & Canonical Hybrid KEM Combiner
//
// Built-in constant-time stdlib suites:
//   - KEMSuiteMLKEM768  (0x01, default): NIST FIPS 203 ML-KEM-768 (Level 3, lattice)
//   - KEMSuiteMLKEM1024 (0x02):          NIST FIPS 203 ML-KEM-1024 (Level 5, lattice)
//
// Pluggable code-based backup slot (HARD-FROZEN pre-FIPS 207 — P1-4):
//   - KEMSuiteHQC128 (0x03) and KEMSuiteHybridMLKEM768HQC128 (0x04) are strictly fail-closed
//     by default (ErrKEMProviderNotRegistered) AND hard-frozen against production registration
//     (HQCPreFIPS207Frozen = true / ErrHQCFrozenPreFIPS207) pending final NIST FIPS 207
//     parameter publication and post-v5.1 DFR stability.
//   - Week-52 cryptanalysis driving the pre-FIPS 207 freeze:
//       * arXiv:2612.45071 — 99% DFR lower bounds 2^-121.38 (weak keys 2^-109.28), violating 2^-128
//       * IACR ePrint 2026/3689 — cyclic Fourier noise correlations invalidating independence assumptions
//       * arXiv:2612.32581 — >4.62x message-dependent DFR amplification
//       * arXiv:2612.37141 — failover gateway collapse under high-DFR / mismatched code-based KEMs
//   - HybridPQKEMProvider combines any two independent KEM families (e.g. built-in
//     ML-KEM-768 + ML-KEM-1024, or future finalized FIPS 207 HQC) using an unambiguous
//     length-prefixed PQLint-compliant combiner binding (suiteIDs, ss1, ss2, ct1, ct2, ek1, ek2).
// =============================================================================

// KEMSuiteID identifies a post-quantum KEM suite for SPQR / KEM agility.
type KEMSuiteID byte

const (
	KEMSuiteDefault                 KEMSuiteID = 0x00 // Resolves to KEMSuiteMLKEM768
	KEMSuiteMLKEM768                KEMSuiteID = 0x01 // FIPS 203 ML-KEM-768 (EK=1184, CT=1088, SS=32)
	KEMSuiteMLKEM1024               KEMSuiteID = 0x02 // FIPS 203 ML-KEM-1024 (EK=1568, CT=1568, SS=32)
	KEMSuiteHQC128                  KEMSuiteID = 0x03 // FROZEN pre-FIPS 207 HQC-128 backup slot (provisional EK=2249, CT=4481, SS=32)
	KEMSuiteHybridMLKEM768HQC128    KEMSuiteID = 0x04 // FROZEN pre-FIPS 207 Hybrid ML-KEM-768 + HQC-128
	KEMSuiteHybridMLKEM768MLKEM1024 KEMSuiteID = 0x05 // Built-in Dual-Lattice Hybrid ML-KEM-768 + ML-KEM-1024

	// HQCPreFIPS207Frozen enforces a hard freeze on HQC-128 suites (0x03/0x04) in production
	// until NIST publishes finalized FIPS 207 parameters resolving post-v5.1 DFR findings
	// (arXiv:2612.45071, ePrint 2026/3689, arXiv:2612.32581, arXiv:2612.37141).
	HQCPreFIPS207Frozen = true

	// PROVISIONAL pre-FIPS 207 (HQC v5.1 / Round 4 draft) wire sizes — DO NOT treat as final
	// wire-stable constants. Subject to NIST parameter revision following Week-52 DFR results:
	//   - arXiv:2612.45071 (99% DFR lower bounds 2^-121.38 / weak keys 2^-109.28)
	//   - ePrint 2026/3689 (cyclic Fourier noise correlations)
	//   - arXiv:2612.32581 (>4.62x message-dependent DFR)
	//   - arXiv:2612.37141 (failover gateway collapse)
	HQC128EKSize = 2249
	HQC128CTSize = 4481
	HQC128SSSize = 32
)

var (
	// ErrKEMProviderNotRegistered is returned fail-closed when a requested KEM suite (such as
	// KEMSuiteHQC128 or KEMSuiteHybridMLKEM768HQC128) has no verified constant-time provider registered.
	ErrKEMProviderNotRegistered = errors.New("helix_crypto: PQ KEM provider not registered (fail-closed)")
	// ErrHQCFrozenPreFIPS207 is returned fail-closed by RegisterKEMProvider while HQCPreFIPS207Frozen
	// is true, blocking production activation of pre-FIPS 207 HQC-128 suites (0x03/0x04).
	ErrHQCFrozenPreFIPS207 = errors.New("helix_crypto: HQC-128 suites (0x03/0x04) are hard-frozen pre-FIPS 207 (arXiv:2612.45071, ePrint 2026/3689, arXiv:2612.32581, arXiv:2612.37141)")
	// ErrZeroSharedSecret is returned if any KEM/ECDH branch yields an all-zero shared secret (PQLint).
	ErrZeroSharedSecret = errors.New("helix_crypto: all-zero shared secret rejected (PQLint)")
)

// isAllZeroConstantTime returns true iff len(b) == 0 or every byte of b is 0x00, in constant time.
func isAllZeroConstantTime(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return subtle.ConstantTimeByteEq(acc, 0) == 1
}

// PQKEMDecapKey holds an ephemeral private decapsulation key for a PQ KEM suite.
type PQKEMDecapKey interface {
	SuiteID() KEMSuiteID
	EncapsulationKeyBytes() []byte
	Decapsulate(ct []byte) ([]byte, error)
	Wipe()
}

// PQKEMProvider implements a post-quantum KEM suite for SPQR and hybrid key exchange.
type PQKEMProvider interface {
	SuiteID() KEMSuiteID
	Name() string
	Family() string
	EKSize() int
	CTSize() int
	SSSize() int
	GenerateKey() (PQKEMDecapKey, error)
	Encapsulate(ek []byte) (ss []byte, ct []byte, err error)
}

// KEMSuiteInfo summarizes a registered or reserved KEM suite.
type KEMSuiteInfo struct {
	ID         KEMSuiteID
	Name       string
	Family     string
	EKSize     int
	CTSize     int
	EKShards   int
	CTShards   int
	Registered bool
}

func spqrShardCountForSize(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + spqrShardPayload - 1) / spqrShardPayload
}

// --- Built-in FIPS 203 ML-KEM-768 provider (Go stdlib constant-time) ---

type mlkem768Provider struct{}

type mlkem768DecapKey struct {
	dk *mlkem.DecapsulationKey768
}

func (k *mlkem768DecapKey) SuiteID() KEMSuiteID { return KEMSuiteMLKEM768 }
func (k *mlkem768DecapKey) EncapsulationKeyBytes() []byte {
	if k.dk == nil {
		return nil
	}
	return k.dk.EncapsulationKey().Bytes()
}
func (k *mlkem768DecapKey) Decapsulate(ct []byte) ([]byte, error) {
	if k.dk == nil {
		return nil, errors.New("mlkem768: decapsulation key wiped")
	}
	if len(ct) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("mlkem768: invalid ciphertext len %d (want %d)", len(ct), mlkem.CiphertextSize768)
	}
	ss, err := k.dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	if isAllZeroConstantTime(ss) {
		wipe(ss)
		return nil, ErrZeroSharedSecret
	}
	return ss, nil
}
func (k *mlkem768DecapKey) Wipe() { k.dk = nil }

func (mlkem768Provider) SuiteID() KEMSuiteID { return KEMSuiteMLKEM768 }
func (mlkem768Provider) Name() string        { return "ML-KEM-768" }
func (mlkem768Provider) Family() string      { return "lattice" }
func (mlkem768Provider) EKSize() int         { return mlkem.EncapsulationKeySize768 }
func (mlkem768Provider) CTSize() int         { return mlkem.CiphertextSize768 }
func (mlkem768Provider) SSSize() int         { return mlkem.SharedKeySize }
func (mlkem768Provider) GenerateKey() (PQKEMDecapKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &mlkem768DecapKey{dk: dk}, nil
}
func (mlkem768Provider) Encapsulate(ekBytes []byte) ([]byte, []byte, error) {
	if len(ekBytes) != mlkem.EncapsulationKeySize768 {
		return nil, nil, fmt.Errorf("mlkem768: invalid ek len %d (want %d)", len(ekBytes), mlkem.EncapsulationKeySize768)
	}
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	if isAllZeroConstantTime(ss) {
		wipe(ss)
		return nil, nil, ErrZeroSharedSecret
	}
	return ss, ct, nil
}

// --- Built-in FIPS 203 ML-KEM-1024 provider (Go stdlib constant-time, NIST Level 5) ---

type mlkem1024Provider struct{}

type mlkem1024DecapKey struct {
	dk *mlkem.DecapsulationKey1024
}

func (k *mlkem1024DecapKey) SuiteID() KEMSuiteID { return KEMSuiteMLKEM1024 }
func (k *mlkem1024DecapKey) EncapsulationKeyBytes() []byte {
	if k.dk == nil {
		return nil
	}
	return k.dk.EncapsulationKey().Bytes()
}
func (k *mlkem1024DecapKey) Decapsulate(ct []byte) ([]byte, error) {
	if k.dk == nil {
		return nil, errors.New("mlkem1024: decapsulation key wiped")
	}
	if len(ct) != mlkem.CiphertextSize1024 {
		return nil, fmt.Errorf("mlkem1024: invalid ciphertext len %d (want %d)", len(ct), mlkem.CiphertextSize1024)
	}
	ss, err := k.dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	if isAllZeroConstantTime(ss) {
		wipe(ss)
		return nil, ErrZeroSharedSecret
	}
	return ss, nil
}
func (k *mlkem1024DecapKey) Wipe() { k.dk = nil }

func (mlkem1024Provider) SuiteID() KEMSuiteID { return KEMSuiteMLKEM1024 }
func (mlkem1024Provider) Name() string        { return "ML-KEM-1024" }
func (mlkem1024Provider) Family() string      { return "lattice" }
func (mlkem1024Provider) EKSize() int         { return mlkem.EncapsulationKeySize1024 }
func (mlkem1024Provider) CTSize() int         { return mlkem.CiphertextSize1024 }
func (mlkem1024Provider) SSSize() int         { return mlkem.SharedKeySize }
func (mlkem1024Provider) GenerateKey() (PQKEMDecapKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &mlkem1024DecapKey{dk: dk}, nil
}
func (mlkem1024Provider) Encapsulate(ekBytes []byte) ([]byte, []byte, error) {
	if len(ekBytes) != mlkem.EncapsulationKeySize1024 {
		return nil, nil, fmt.Errorf("mlkem1024: invalid ek len %d (want %d)", len(ekBytes), mlkem.EncapsulationKeySize1024)
	}
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	if isAllZeroConstantTime(ss) {
		wipe(ss)
		return nil, nil, ErrZeroSharedSecret
	}
	return ss, ct, nil
}

// --- PQLint-Compliant Canonical Hybrid KEM Combiner (e.g., ML-KEM-768 + HQC-128) ---

// HybridPQKEMProvider composes two independent PQKEMProviders into a single IND-CCA2
// hybrid KEM whose shared secret binds BOTH branches' shared secrets, ciphertexts,
// encapsulation keys, and suite IDs via unambiguous length-prefixed BLAKE3-256 (PQLint).
type HybridPQKEMProvider struct {
	id        KEMSuiteID
	primary   PQKEMProvider
	secondary PQKEMProvider
}

// NewHybridPQKEMProvider creates a canonical PQLint-compliant hybrid KEM combining primary + secondary.
func NewHybridPQKEMProvider(id KEMSuiteID, primary, secondary PQKEMProvider) (*HybridPQKEMProvider, error) {
	if primary == nil || secondary == nil {
		return nil, errors.New("helix_crypto: hybrid KEM requires non-nil primary and secondary providers")
	}
	ekShards := spqrShardCountForSize(primary.EKSize() + secondary.EKSize())
	ctShards := spqrShardCountForSize(primary.CTSize() + secondary.CTSize())
	if ekShards > int(spqrMaxShardIdx) || ctShards > int(spqrMaxShardIdx) {
		return nil, fmt.Errorf("helix_crypto: hybrid KEM shard counts (ek=%d, ct=%d) exceed SPQR max %d",
			ekShards, ctShards, spqrMaxShardIdx)
	}
	return &HybridPQKEMProvider{id: id, primary: primary, secondary: secondary}, nil
}

func (h *HybridPQKEMProvider) SuiteID() KEMSuiteID { return h.id }
func (h *HybridPQKEMProvider) Name() string {
	return h.primary.Name() + "+" + h.secondary.Name()
}
func (h *HybridPQKEMProvider) Family() string {
	return h.primary.Family() + "+" + h.secondary.Family()
}
func (h *HybridPQKEMProvider) EKSize() int { return h.primary.EKSize() + h.secondary.EKSize() }
func (h *HybridPQKEMProvider) CTSize() int { return h.primary.CTSize() + h.secondary.CTSize() }
func (h *HybridPQKEMProvider) SSSize() int { return 32 }

func combineHybridKEMSecrets(id, id1, id2 KEMSuiteID, ss1, ss2, ct1, ct2, ek1, ek2 []byte) ([32]byte, error) {
	if isAllZeroConstantTime(ss1) || isAllZeroConstantTime(ss2) {
		return [32]byte{}, ErrZeroSharedSecret
	}
	var ids [4]byte
	binary.BigEndian.PutUint32(ids[:], uint32(id)<<16|uint32(id1)<<8|uint32(id2))
	out := blake3KeyedLenPrefixed(nil, "helix-hybrid-kem-combiner-v76", ids[:], ss1, ss2, ct1, ct2, ek1, ek2)
	return out, nil
}

type hybridDecapKey struct {
	h   *HybridPQKEMProvider
	dk1 PQKEMDecapKey
	dk2 PQKEMDecapKey
	ek1 []byte
	ek2 []byte
}

func (k *hybridDecapKey) SuiteID() KEMSuiteID { return k.h.id }
func (k *hybridDecapKey) EncapsulationKeyBytes() []byte {
	out := make([]byte, len(k.ek1)+len(k.ek2))
	copy(out, k.ek1)
	copy(out[len(k.ek1):], k.ek2)
	return out
}
func (k *hybridDecapKey) Decapsulate(ct []byte) ([]byte, error) {
	if k.dk1 == nil || k.dk2 == nil {
		return nil, errors.New("hybrid kem: decapsulation key wiped")
	}
	ct1Len := k.h.primary.CTSize()
	ct2Len := k.h.secondary.CTSize()
	if len(ct) != ct1Len+ct2Len {
		return nil, fmt.Errorf("hybrid kem: invalid ct len %d (want %d)", len(ct), ct1Len+ct2Len)
	}
	ct1 := ct[:ct1Len]
	ct2 := ct[ct1Len:]
	ss1, err := k.dk1.Decapsulate(ct1)
	if err != nil {
		return nil, err
	}
	defer wipe(ss1)
	ss2, err := k.dk2.Decapsulate(ct2)
	if err != nil {
		return nil, err
	}
	defer wipe(ss2)
	comb, err := combineHybridKEMSecrets(k.h.id, k.h.primary.SuiteID(), k.h.secondary.SuiteID(), ss1, ss2, ct1, ct2, k.ek1, k.ek2)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 32)
	copy(out, comb[:])
	wipe(comb[:])
	return out, nil
}
func (k *hybridDecapKey) Wipe() {
	if k.dk1 != nil {
		k.dk1.Wipe()
		k.dk1 = nil
	}
	if k.dk2 != nil {
		k.dk2.Wipe()
		k.dk2 = nil
	}
	wipe(k.ek1)
	wipe(k.ek2)
	k.ek1 = nil
	k.ek2 = nil
}

func (h *HybridPQKEMProvider) GenerateKey() (PQKEMDecapKey, error) {
	dk1, err := h.primary.GenerateKey()
	if err != nil {
		return nil, err
	}
	dk2, err := h.secondary.GenerateKey()
	if err != nil {
		dk1.Wipe()
		return nil, err
	}
	return &hybridDecapKey{
		h:   h,
		dk1: dk1,
		dk2: dk2,
		ek1: append([]byte(nil), dk1.EncapsulationKeyBytes()...),
		ek2: append([]byte(nil), dk2.EncapsulationKeyBytes()...),
	}, nil
}

func (h *HybridPQKEMProvider) Encapsulate(ek []byte) ([]byte, []byte, error) {
	ek1Len := h.primary.EKSize()
	ek2Len := h.secondary.EKSize()
	if len(ek) != ek1Len+ek2Len {
		return nil, nil, fmt.Errorf("hybrid kem: invalid ek len %d (want %d)", len(ek), ek1Len+ek2Len)
	}
	ek1 := ek[:ek1Len]
	ek2 := ek[ek1Len:]
	ss1, ct1, err := h.primary.Encapsulate(ek1)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(ss1)
	ss2, ct2, err := h.secondary.Encapsulate(ek2)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(ss2)
	comb, err := combineHybridKEMSecrets(h.id, h.primary.SuiteID(), h.secondary.SuiteID(), ss1, ss2, ct1, ct2, ek1, ek2)
	if err != nil {
		return nil, nil, err
	}
	ss := make([]byte, 32)
	copy(ss, comb[:])
	wipe(comb[:])
	ct := make([]byte, len(ct1)+len(ct2))
	copy(ct, ct1)
	copy(ct[len(ct1):], ct2)
	return ss, ct, nil
}

// --- Global thread-safe KEM Registry ---

var (
	kemRegMu sync.RWMutex
	kemReg   = map[KEMSuiteID]PQKEMProvider{}
)

func init() {
	p768 := mlkem768Provider{}
	p1024 := mlkem1024Provider{}
	kemReg[KEMSuiteMLKEM768] = p768
	kemReg[KEMSuiteMLKEM1024] = p1024
	if hyb, err := NewHybridPQKEMProvider(KEMSuiteHybridMLKEM768MLKEM1024, p768, p1024); err == nil {
		kemReg[KEMSuiteHybridMLKEM768MLKEM1024] = hyb
	}
}

func isFrozenHQCSuite(id KEMSuiteID) bool {
	return HQCPreFIPS207Frozen && (id == KEMSuiteHQC128 || id == KEMSuiteHybridMLKEM768HQC128)
}

func registerKEMProviderInternal(p PQKEMProvider) error {
	if p == nil {
		return errors.New("helix_crypto: nil KEM provider")
	}
	if p.SuiteID() == KEMSuiteDefault {
		return errors.New("helix_crypto: cannot register KEMSuiteDefault (0x00)")
	}
	if p.EKSize() <= 0 || p.CTSize() <= 0 || p.SSSize() < 32 {
		return errors.New("helix_crypto: invalid KEM provider sizes")
	}
	if spqrShardCountForSize(p.EKSize()) > int(spqrMaxShardIdx) || spqrShardCountForSize(p.CTSize()) > int(spqrMaxShardIdx) {
		return fmt.Errorf("helix_crypto: KEM %s shard counts exceed SPQR limit (%d)", p.Name(), spqrMaxShardIdx)
	}
	kemRegMu.Lock()
	defer kemRegMu.Unlock()
	kemReg[p.SuiteID()] = p
	if p.SuiteID() == KEMSuiteHQC128 {
		if base, ok := kemReg[KEMSuiteMLKEM768]; ok {
			if hyb, err := NewHybridPQKEMProvider(KEMSuiteHybridMLKEM768HQC128, base, p); err == nil {
				kemReg[KEMSuiteHybridMLKEM768HQC128] = hyb
			}
		}
	}
	return nil
}

// RegisterKEMProvider registers a verified PQ KEM provider for production use.
// While HQCPreFIPS207Frozen is true, KEMSuiteHQC128 (0x03) and KEMSuiteHybridMLKEM768HQC128 (0x04)
// are rejected fail-closed with ErrHQCFrozenPreFIPS207.
func RegisterKEMProvider(p PQKEMProvider) error {
	if p == nil {
		return errors.New("helix_crypto: nil KEM provider")
	}
	if isFrozenHQCSuite(p.SuiteID()) {
		return fmt.Errorf("%w: suite=0x%02x", ErrHQCFrozenPreFIPS207, byte(p.SuiteID()))
	}
	return registerKEMProviderInternal(p)
}

// UnregisterKEMProvider removes a custom KEM provider (used in tests; refuses to remove built-in ML-KEM-768).
func UnregisterKEMProvider(id KEMSuiteID) {
	if id == KEMSuiteMLKEM768 || id == KEMSuiteMLKEM1024 || id == KEMSuiteDefault {
		return
	}
	kemRegMu.Lock()
	delete(kemReg, id)
	if id == KEMSuiteHQC128 {
		delete(kemReg, KEMSuiteHybridMLKEM768HQC128)
	}
	kemRegMu.Unlock()
}

// GetKEMProvider resolves suiteID (defaulting 0x00 -> ML-KEM-768) or fails closed with ErrKEMProviderNotRegistered.
func GetKEMProvider(id KEMSuiteID) (PQKEMProvider, error) {
	if id == KEMSuiteDefault {
		id = KEMSuiteMLKEM768
	}
	kemRegMu.RLock()
	p, ok := kemReg[id]
	kemRegMu.RUnlock()
	if !ok || p == nil {
		return nil, fmt.Errorf("%w: suite=0x%02x", ErrKEMProviderNotRegistered, byte(id))
	}
	return p, nil
}

// ListKEMSuites returns metadata for all built-in and reserved KEM suites (including FIPS 207 HQC-128).
func ListKEMSuites() []KEMSuiteInfo {
	kemRegMu.RLock()
	defer kemRegMu.RUnlock()
	out := make([]KEMSuiteInfo, 0, len(kemReg)+2)
	seen := make(map[KEMSuiteID]bool, len(kemReg)+2)
	for id, p := range kemReg {
		seen[id] = true
		out = append(out, KEMSuiteInfo{
			ID:         id,
			Name:       p.Name(),
			Family:     p.Family(),
			EKSize:     p.EKSize(),
			CTSize:     p.CTSize(),
			EKShards:   spqrShardCountForSize(p.EKSize()),
			CTShards:   spqrShardCountForSize(p.CTSize()),
			Registered: true,
		})
	}
	if !seen[KEMSuiteHQC128] {
		out = append(out, KEMSuiteInfo{
			ID:         KEMSuiteHQC128,
			Name:       "HQC-128 (FROZEN pre-FIPS 207)",
			Family:     "code-based",
			EKSize:     HQC128EKSize,
			CTSize:     HQC128CTSize,
			EKShards:   spqrShardCountForSize(HQC128EKSize),
			CTShards:   spqrShardCountForSize(HQC128CTSize),
			Registered: false,
		})
	}
	if !seen[KEMSuiteHybridMLKEM768HQC128] {
		hybEK := mlkem.EncapsulationKeySize768 + HQC128EKSize
		hybCT := mlkem.CiphertextSize768 + HQC128CTSize
		out = append(out, KEMSuiteInfo{
			ID:         KEMSuiteHybridMLKEM768HQC128,
			Name:       "ML-KEM-768+HQC-128 (FROZEN pre-FIPS 207)",
			Family:     "lattice+code-based",
			EKSize:     hybEK,
			CTSize:     hybCT,
			EKShards:   spqrShardCountForSize(hybEK),
			CTShards:   spqrShardCountForSize(hybCT),
			Registered: false,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
