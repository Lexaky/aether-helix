package helix_crypto

import "errors"

// =============================================================================
// AUD-10: Classic McEliece PDK Retirement Stub
//
// The legacy pure-Go table-lookup GF(2^12) + variable-time Berlekamp-Massey /
// early-exit Chien search implementation has been RETIRED from all active
// encryption, decryption, and key-exchange paths due to IND-CCA2 timing and
// cache-timing side channels (AUD-10).
//
// Use default "HLX8" X-Wing (constant-time Go stdlib crypto/mlkem ML-KEM-768 +
// X25519 + Kemeleon uniform encoding) instead.
//
// Exported constants and types are retained solely as compile-safe stubs that
// unconditionally fail closed with ErrPDKDisabled.
// =============================================================================

const (
	McElieceM        = 12
	McElieceN        = 3488
	McElieceT        = 64
	McElieceMT       = McElieceM * McElieceT          // 768
	McElieceK        = McElieceN - McElieceMT         // 2720
	McElieceRowBytes = McElieceK / 8                  // 340
	McEliecePKSize   = McElieceMT * McElieceRowBytes  // 261,120
	McElieceCTSize   = McElieceMT / 8                 // 96
	McElieceSSSize   = 32
)

// ErrPDKDisabled is returned whenever the retired Classic McEliece PDK path is invoked (AUD-10).
var ErrPDKDisabled = errors.New("helix_crypto: Classic McEliece PDK is disabled (AUD-10: use HLX8 X-Wing)")

// McEliecePublicKey is a retired compile-compatibility stub (AUD-10).
type McEliecePublicKey struct {
	Raw  []byte
	Hash [32]byte
}

// McEliecePrivateKey is a retired compile-compatibility stub (AUD-10).
type McEliecePrivateKey struct {
	Public *McEliecePublicKey
}

// ParseMcEliecePublicKey fails closed with ErrPDKDisabled (AUD-10).
func ParseMcEliecePublicKey(raw []byte, expectedHash []byte) (*McEliecePublicKey, error) {
	return nil, ErrPDKDisabled
}

// DeriveMcEliecePDKKey fails closed with ErrPDKDisabled (AUD-10).
func DeriveMcEliecePDKKey(seed []byte) (*McEliecePrivateKey, error) {
	return nil, ErrPDKDisabled
}

// Encapsulate fails closed with ErrPDKDisabled (AUD-10).
func (pk *McEliecePublicKey) Encapsulate() (ss []byte, ct []byte, err error) {
	return nil, nil, ErrPDKDisabled
}

// Decapsulate fails closed with ErrPDKDisabled (AUD-10).
func (sk *McEliecePrivateKey) Decapsulate(ct []byte) ([]byte, error) {
	return nil, ErrPDKDisabled
}
