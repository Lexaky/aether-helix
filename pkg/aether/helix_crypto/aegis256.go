package helix_crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

// =============================================================================
// Constant-Time Stateless Multipath AEAD: XChaCha20-Poly1305 + 256-bit CMT-4
//
// AUD-11 Upgrade:
//   - Constant-time XChaCha20-Poly1305 (192-bit random nonce, safe for stateless
//     multipath without cross-leg counter synchronization).
//   - Full 256-bit (32-byte) BLAKE3 key commitment tag (StatelessCMTSize = 32),
//     providing full 128-bit collision-resistant CMT-4 security (Bellare-Hoang CRYPTO'22).
// =============================================================================

const (
	StatelessKeySize   = chacha20poly1305.KeySize    // 32B
	StatelessNonceSize = chacha20poly1305.NonceSizeX // 24B (192-bit random nonce)
	StatelessTagSize   = chacha20poly1305.Overhead   // 16B
	StatelessCMTSize   = 32                          // 256-bit key commitment tag (128-bit CMT-4 collision bound)
)

// NewStatelessAEAD creates a constant-time XChaCha20-Poly1305 AEAD (32B key, 24B nonce, 16B tag).
func NewStatelessAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != StatelessKeySize {
		return nil, errors.New("helix stateless aead: key must be 32 bytes")
	}
	return chacha20poly1305.NewX(key)
}

func computeStatelessCommit(key [32]byte, nonce, aad, aeadTag []byte) [StatelessCMTSize]byte {
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("helix-cmt4-stateless-v81"))
	_, _ = h.Write(nonce)
	_, _ = h.Write(aad)
	_, _ = h.Write(aeadTag)
	var out [StatelessCMTSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SealStatelessPacket encrypts a stateless multipath packet using a fresh 192-bit random nonce,
// constant-time XChaCha20-Poly1305, and a 256-bit Bellare-Hoang CTX/CMT-4 commitment over
// (key, nonce, aad, poly1305Tag):
// Wire: [24B nonce][32B CMT-4][ciphertext || 16B Poly1305 tag].
func SealStatelessPacket(key [32]byte, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	hdrLen := StatelessNonceSize + StatelessCMTSize
	out := make([]byte, hdrLen, hdrLen+len(plaintext)+StatelessTagSize)
	if _, err := rand.Read(out[:StatelessNonceSize]); err != nil {
		return nil, err
	}
	out = aead.Seal(out, out[:StatelessNonceSize], plaintext, aad)
	aeadTag := out[len(out)-StatelessTagSize:]
	cmt := computeStatelessCommit(key, out[:StatelessNonceSize], aad, aeadTag)
	copy(out[StatelessNonceSize:hdrLen], cmt[:])
	return out, nil
}

// OpenStatelessPacket verifies the 256-bit Bellare-Hoang CTX/CMT-4 commitment (binding key,
// nonce, aad, and Poly1305 tag) before decrypting a stateless multipath packet.
func OpenStatelessPacket(key [32]byte, wire, aad []byte) ([]byte, error) {
	hdrLen := StatelessNonceSize + StatelessCMTSize
	if len(wire) < hdrLen+StatelessTagSize {
		return nil, errors.New("helix stateless aead: packet truncated")
	}
	nonce := wire[:StatelessNonceSize]
	gotCMT := wire[StatelessNonceSize:hdrLen]
	aeadTag := wire[len(wire)-StatelessTagSize:]
	wantCMT := computeStatelessCommit(key, nonce, aad, aeadTag)
	if subtle.ConstantTimeCompare(gotCMT, wantCMT[:]) != 1 {
		return nil, errors.New("helix stateless aead: key commitment mismatch")
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, wire[hdrLen:], aad)
}
