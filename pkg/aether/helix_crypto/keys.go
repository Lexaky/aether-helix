package helix_crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
	"io"
	"lukechampine.com/blake3"
	"runtime"
)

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

// deriveRatchetResSecretV83 derives the next 0-RTT resumption secret for HLR7 by unambiguously
// mixing legMaster, prior resSecret, ephemeral X25519 ssES0, one-time N1 ML-KEM-768 ssPQ0,
// and cliNonce (CR-09: provides true FS and PQ-PCS healing across the 0-RTT resumption chain).
func deriveRatchetResSecretV83(legMaster, cur [32]byte, ssES0, ssPQ0, cliNonce []byte) [32]byte {
	return blake3KeyedLenPrefixed(legMaster[:], "helix-0rtt-next-v83", cur[:], ssES0, ssPQ0, cliNonce)
}

// checkTimestampSkew validates tsSec against nowSec within ±maxSkew seconds without signed
// int64 subtraction overflow on extreme values such as math.MinInt64 or math.MaxInt64 (CR-09).
func checkTimestampSkew(nowSec, tsSec, maxSkew int64) bool {
	if nowSec <= 0 || tsSec <= 0 || maxSkew < 0 {
		return false
	}
	diff := nowSec - tsSec
	return diff >= -maxSkew && diff <= maxSkew
}

func resolvePrevServerStaticKey(opts Options) (*ecdh.PrivateKey, error) {
	if len(opts.PrevServerStaticSeed) == 0 {
		return nil, nil
	}
	return DeriveServerStaticKeyFromSeed(opts.PrevServerStaticSeed)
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

func computeLenMaskAESInto(blk cipher.Block, in, out *[16]byte, epoch uint32, seq uint64) uint16 {
	binary.BigEndian.PutUint32(in[0:4], epoch)
	binary.BigEndian.PutUint64(in[4:12], seq)
	clear(in[12:16])
	blk.Encrypt(out[:], in[:])
	return binary.BigEndian.Uint16(out[:2])
}

//go:noinline
func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// HandshakeInfo records negotiated post-quantum session parameters for diagnostics.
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
