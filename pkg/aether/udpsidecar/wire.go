package udpsidecar

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

// =============================================================================
// Phase C: Helix-UDP-Sidecar v8.0 — Stateless LWO/Salamander/CPS Wire Framing
//
// Zero external QUIC/WebRTC libraries (+0 KB dependency weight in aether_slim!):
//   - Keys derived directly from established TCP HLX9 SessionMaster + SessionID.
//   - Outer header mimics QUIC 1-RTT Short Header (0x40..0x7F) with Mullvad-LWO
//     per-packet salted BLAKE3 XOR masking -> zero static signatures on the wire.
//   - O(1) server dispatch via unmasked 8-byte session token (silent drop on miss).
//   - ChaCha20-Poly1305 AEAD over full header AAD + 128-bit sliding anti-replay window.
// =============================================================================

const (
	// Wire header: [1B quic_short_mimic][4B salt][8B masked_token][8B masked_seq] = 21 bytes
	wireHeaderLen = 21
	// Inner plaintext header: [1B pktType][4B flowID][4B subSeq][1B padLen] = 10 bytes
	innerHeaderLen = 10
	aeadTagLen     = chacha20poly1305.Overhead // 16 bytes
	minPacketLen   = wireHeaderLen + innerHeaderLen + aeadTagLen
	maxPadBytes    = 24
	maxUDPPayload  = 1350 // Safe below 1500B Ethernet / 1492B PPPoE / LTE MTU

	dirClientToServer byte = 0x01
	dirServerToClient byte = 0x02

	// Packet types
	pktProbeReq     byte = 0x01 // Client -> Server RTT/loss probe
	pktProbeResp    byte = 0x02 // Server -> Client RTT/loss probe reply
	pktDatagram     byte = 0x03 // Unreliable cmdDATAGRAM fast-path (games/VoIP/DNS)
	pktDatagramFEC  byte = 0x04 // GF(2^8) systematic parity shard for small datagrams (v8.0 compat)
	pktDatagramRLNC byte = 0x05 // v8.1: Sliding-Window RLNC coded packet for small datagrams (arXiv:2610.28097)
	pktMigrateProbe  byte = 0x06 // v8.1: Stork connection migration PATH_CHALLENGE (arXiv:2610.06179)
	pktMigrateOK     byte = 0x07 // v8.1: Stork connection migration PATH_RESPONSE
	pktPathChallenge byte = 0x08 // RFC 9000 §8.2 server -> client path validation challenge
	pktPathResponse  byte = 0x09 // RFC 9000 §8.2 client -> server path validation response
	pktBulkData      byte = 0x10 // Brutal/Olympus-paced reliable bulk data chunk
	pktBulkACK      byte = 0x11 // Cumulative ACK + 64-bit SACK + loss/queue telemetry
	pktBulkFEC      byte = 0x12 // Proactive GF(2^8) systematic parity for bulk stream (v8.0 compat)
	pktBulkClose    byte = 0x13 // Graceful bulk stream teardown
	pktBulkRLNC     byte = 0x14 // v8.1: Sliding-Window RLNC coded repair packet for bulk stream
)

// SessionKeys holds the directional AEAD ciphers, O(1) session token, and LWO obfuscation seed.
type SessionKeys struct {
	Token    [8]byte
	ObfsSeed [32]byte
	C2S      cipher.AEAD
	S2C      cipher.AEAD
}

// DeriveObfsSeed derives the server-wide LWO header masking seed from the server's 32B static pubkey
// (or fallback PSK bytes in isolated tests without explicit spub).
func DeriveObfsSeed(serverStaticPub []byte, fallbackKey string) [32]byte {
	if len(serverStaticPub) >= 32 {
		h := blake3.New(32, nil)
		_, _ = h.Write([]byte("helix-udp-lwo-seed-v80:"))
		_, _ = h.Write(serverStaticPub[:32])
		var out [32]byte
		copy(out[:], h.Sum(nil))
		return out
	}
	return blake3.Sum256([]byte("helix-udp-lwo-fallback-v80:" + fallbackKey))
}

// DeriveSessionKeys derives O(1) lookup token and directional ChaCha20-Poly1305 AEAD keys
// from the established HLX9 SessionMaster and Conflux SessionID.
func DeriveSessionKeys(master [32]byte, sid [16]byte, obfsSeed [32]byte) (*SessionKeys, error) {
	derive := func(label string) [32]byte {
		h := blake3.New(32, master[:])
		_, _ = h.Write([]byte(label))
		_, _ = h.Write(sid[:])
		var out [32]byte
		copy(out[:], h.Sum(nil))
		return out
	}
	tokFull := derive("helix-udp-token-v80")
	c2sRaw := derive("helix-udp-c2s-v80")
	s2cRaw := derive("helix-udp-s2c-v80")
	defer func() {
		clear(tokFull[:])
		clear(c2sRaw[:])
		clear(s2cRaw[:])
	}()

	c2s, err := chacha20poly1305.New(c2sRaw[:])
	if err != nil {
		return nil, err
	}
	s2c, err := chacha20poly1305.New(s2cRaw[:])
	if err != nil {
		return nil, err
	}
	sk := &SessionKeys{
		ObfsSeed: obfsSeed,
		C2S:      c2s,
		S2C:      s2c,
	}
	copy(sk.Token[:], tokFull[:8])
	return sk, nil
}

func computeLWOMasks(obfsSeed [32]byte, hdrByte byte, salt []byte) (tokMask [8]byte, seqMask [8]byte) {
	h := blake3.New(32, obfsSeed[:])
	_, _ = h.Write([]byte("lwo-v80"))
	_, _ = h.Write([]byte{hdrByte})
	_, _ = h.Write(salt[:4])
	sum := h.Sum(nil)
	copy(tokMask[:], sum[0:8])
	copy(seqMask[:], sum[8:16])
	return tokMask, seqMask
}

// computeNonceSaltMask derives a 3-byte mask for carrying a 24-bit instance/packet nonce salt
// inside wire salt[0:3] without exposing static header bytes (R2-NC-04).
func computeNonceSaltMask(obfsSeed [32]byte, hdrByte byte, saltTail byte) [3]byte {
	h := blake3.New(32, obfsSeed[:])
	_, _ = h.Write([]byte("lwo-ns-v80"))
	_, _ = h.Write([]byte{hdrByte, saltTail})
	sum := h.Sum(nil)
	var out [3]byte
	copy(out[:], sum[0:3])
	return out
}

// UnmaskHeader recovers the O(1) session token and packet sequence from the 21-byte LWO wire header.
func UnmaskHeader(obfsSeed [32]byte, pkt []byte) (token [8]byte, pktSeq uint64, ok bool) {
	if len(pkt) < minPacketLen {
		return token, 0, false
	}
	// Mimicked QUIC 1-RTT short header has bit 6 set (0x40) and bit 7 clear (0x00): 0x40..0x7F.
	if (pkt[0] & 0xC0) != 0x40 {
		return token, 0, false
	}
	tokMask, seqMask := computeLWOMasks(obfsSeed, pkt[0], pkt[1:5])
	for i := 0; i < 8; i++ {
		token[i] = pkt[5+i] ^ tokMask[i]
	}
	var seqRaw [8]byte
	for i := 0; i < 8; i++ {
		seqRaw[i] = pkt[13+i] ^ seqMask[i]
	}
	pktSeq = binary.BigEndian.Uint64(seqRaw[:])
	return token, pktSeq, true
}

// Packet represents a decoded Helix-UDP-Sidecar message.
type Packet struct {
	Type    byte
	FlowID  uint32
	SubSeq  uint32
	PktSeq  uint64
	Payload []byte
}

// SealPacket encrypts and LWO-masks one UDP packet into dst (appending/reusing dst[:0]).
func SealPacket(dst []byte, sk *SessionKeys, isClient bool, pktSeq uint64, pktType byte, flowID, subSeq uint32, payload []byte, addJitterPad bool) ([]byte, error) {
	return SealPacketWithNonceSalt(dst, sk, isClient, [3]byte{}, pktSeq, pktType, flowID, subSeq, payload, addJitterPad)
}

// SealPacketWithNonceSalt encrypts and LWO-masks one UDP packet using a non-zero 3-byte nonceSalt
// placed into ChaCha20-Poly1305 nonce[1:4] and masked into wire salt[0:3] (R2-NC-04).
// If nonceSalt is zero, a fresh random non-zero 3-byte salt is generated automatically.
func SealPacketWithNonceSalt(dst []byte, sk *SessionKeys, isClient bool, nonceSalt [3]byte, pktSeq uint64, pktType byte, flowID, subSeq uint32, payload []byte, addJitterPad bool) ([]byte, error) {
	if sk == nil {
		return nil, errors.New("udpsidecar: nil session keys")
	}
	if len(payload) > maxUDPPayload {
		return nil, fmt.Errorf("udpsidecar: payload %d exceeds max %d", len(payload), maxUDPPayload)
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	hdrByte := byte(0x40 | (rnd[0] & 0x3F)) // QUIC 1-RTT short-header range 0x40..0x7F
	if nonceSalt == ([3]byte{}) {
		copy(nonceSalt[:], rnd[1:4])
		if nonceSalt == ([3]byte{}) {
			nonceSalt[0] = 1
		}
	}
	saltTail := rnd[4]
	nsMask := computeNonceSaltMask(sk.ObfsSeed, hdrByte, saltTail)
	var salt [4]byte
	salt[0] = nonceSalt[0] ^ nsMask[0]
	salt[1] = nonceSalt[1] ^ nsMask[1]
	salt[2] = nonceSalt[2] ^ nsMask[2]
	salt[3] = saltTail
	padLen := 0
	if addJitterPad {
		padLen = int(rnd[5] % (maxPadBytes + 1))
		if len(payload)+padLen > maxUDPPayload {
			padLen = maxUDPPayload - len(payload)
		}
	}

	totalPlain := innerHeaderLen + len(payload) + padLen
	totalWire := wireHeaderLen + totalPlain + aeadTagLen
	if cap(dst) < totalWire {
		dst = make([]byte, wireHeaderLen, totalWire)
	} else {
		dst = dst[:wireHeaderLen]
	}

	dst[0] = hdrByte
	copy(dst[1:5], salt[:])
	tokMask, seqMask := computeLWOMasks(sk.ObfsSeed, hdrByte, salt[:])
	for i := 0; i < 8; i++ {
		dst[5+i] = sk.Token[i] ^ tokMask[i]
	}
	var seqRaw [8]byte
	binary.BigEndian.PutUint64(seqRaw[:], pktSeq)
	for i := 0; i < 8; i++ {
		dst[13+i] = seqRaw[i] ^ seqMask[i]
	}

	plain := make([]byte, totalPlain)
	plain[0] = pktType
	binary.BigEndian.PutUint32(plain[1:5], flowID)
	binary.BigEndian.PutUint32(plain[5:9], subSeq)
	plain[9] = byte(padLen)
	copy(plain[innerHeaderLen:], payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[innerHeaderLen+len(payload):])
	}

	var nonce [12]byte
	var aead cipher.AEAD
	if isClient {
		nonce[0] = dirClientToServer
		aead = sk.C2S
	} else {
		nonce[0] = dirServerToClient
		aead = sk.S2C
	}
	copy(nonce[1:4], nonceSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], pktSeq)

	out := aead.Seal(dst, nonce[:], plain, dst[:wireHeaderLen])
	return out, nil
}

// OpenPacket verifies AEAD over the LWO header AAD and decodes the inner Packet.
func OpenPacket(sk *SessionKeys, fromClient bool, pktSeq uint64, raw []byte) (Packet, error) {
	if sk == nil || len(raw) < minPacketLen {
		return Packet{}, errors.New("udpsidecar: truncated packet")
	}
	var nonce [12]byte
	var aead cipher.AEAD
	if fromClient {
		nonce[0] = dirClientToServer
		aead = sk.C2S
	} else {
		nonce[0] = dirServerToClient
		aead = sk.S2C
	}
	nsMask := computeNonceSaltMask(sk.ObfsSeed, raw[0], raw[4])
	nonce[1] = raw[1] ^ nsMask[0]
	nonce[2] = raw[2] ^ nsMask[1]
	nonce[3] = raw[3] ^ nsMask[2]
	binary.BigEndian.PutUint64(nonce[4:12], pktSeq)

	plain, err := aead.Open(nil, nonce[:], raw[wireHeaderLen:], raw[:wireHeaderLen])
	if err != nil || len(plain) < innerHeaderLen {
		return Packet{}, errors.New("udpsidecar: aead auth failed")
	}
	padLen := int(plain[9])
	if innerHeaderLen+padLen > len(plain) {
		return Packet{}, errors.New("udpsidecar: invalid padLen")
	}
	payEnd := len(plain) - padLen
	return Packet{
		Type:    plain[0],
		FlowID:  binary.BigEndian.Uint32(plain[1:5]),
		SubSeq:  binary.BigEndian.Uint32(plain[5:9]),
		PktSeq:  pktSeq,
		Payload: plain[innerHeaderLen:payEnd],
	}, nil
}

// replayWindow implements an RFC 6479-style 128-packet sliding anti-replay window (checked strictly AFTER AEAD).
type replayWindow struct {
	maxSeq uint64
	bitsLo uint64 // offsets [0..63]
	bitsHi uint64 // offsets [64..127]
	init   bool
}

func (w *replayWindow) CheckAndAccept(seq uint64) bool {
	if !w.init {
		w.init = true
		w.maxSeq = seq
		w.bitsLo = 1
		w.bitsHi = 0
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= 128 {
			w.bitsLo = 1
			w.bitsHi = 0
		} else if shift >= 64 {
			w.bitsHi = w.bitsLo << (shift - 64)
			w.bitsLo = 1
		} else {
			w.bitsHi = (w.bitsHi << shift) | (w.bitsLo >> (64 - shift))
			w.bitsLo = (w.bitsLo << shift) | 1
		}
		w.maxSeq = seq
		return true
	}
	diff := w.maxSeq - seq
	if diff >= 128 {
		return false
	}
	if diff < 64 {
		mask := uint64(1) << diff
		if (w.bitsLo & mask) != 0 {
			return false
		}
		w.bitsLo |= mask
		return true
	}
	mask := uint64(1) << (diff - 64)
	if (w.bitsHi & mask) != 0 {
		return false
	}
	w.bitsHi |= mask
	return true
}

// BuildCPSWarmupPacket creates a benign QUIC-like / STUN-like padding datagram (AmneziaWG CPS inspired)
// emitted optionally before UDP probing; server silently drops it as unknown token.
func BuildCPSWarmupPacket() []byte {
	var b [64]byte
	_, _ = rand.Read(b[:])
	// STUN Binding-like prefix (0x00, 0x01, len=44, magic cookie 0x2112A442)
	b[0], b[1] = 0x00, 0x01
	binary.BigEndian.PutUint16(b[2:4], 44)
	binary.BigEndian.PutUint32(b[4:8], 0x2112A442)
	return b[:]
}
