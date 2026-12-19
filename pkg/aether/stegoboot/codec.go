package stegoboot

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const (
	frameNonceSize  = 8
	frameLenSize    = 2
	frameHdrTagSize = 8 // AUD-30: authenticates (nonce, payloadLen) BEFORE trusting payloadLen!
	frameTagSize    = 8
	frameOverhead   = frameNonceSize + frameLenSize + frameHdrTagSize + frameTagSize // 26 bytes
	maxPayloadSize  = 4096

	bootstrapVersion6    = 6
	bootstrapBaseSize    = 1 + 16 + 2 + 1 + 32 + 32 + 2 // 86 bytes (Version+IP16+Port+Flags+PSK+McElieceHash+MetaLen)
	maxBootstrapMetaSize = 170                          // total <= 256 bytes
)

var (
	ErrInvalidKey       = errors.New("stegoboot: stego key must be at least 16 bytes")
	ErrPayloadTooLarge  = errors.New("stegoboot: payload exceeds maximum supported length")
	ErrPayloadEmpty     = errors.New("stegoboot: payload cannot be empty")
	ErrAuthFailed       = errors.New("stegoboot: cover text authentication tag verification failed")
	ErrTruncatedCover   = errors.New("stegoboot: cover text too short to decode payload")
	ErrInvalidBootstrap = errors.New("stegoboot: invalid Aether v6.0 bootstrap config")
)

// EncodeStats reports exact coding efficiency and analytical KL metrics for an Encode call.
type EncodeStats struct {
	PayloadBytes         int
	FramedBits           int
	DecodedCapacityBits  int
	SentenceCount        int
	TokenCount           int
	BitsPerToken         float64 // Effective embedded bits per cover token (FramedBits / TokenCount)
	PayloadBitsPerToken  float64 // Net payload bits per cover token (PayloadBytes*8 / TokenCount)
	ModelEntropyPerToken float64 // Average conditional cover entropy H(T|S) across emitted tokens
	EntropyUtilization   float64 // DecodedCapacityBits / (TokenCount * ModelEntropyPerToken)
	ExactCodecKL         float64 // Exact finite-precision D_KL(Q_codec || P) in bits/token (≈ 0)
}

// DecodeStats reports decoding counts and recovered token statistics.
type DecodeStats struct {
	PayloadBytes  int
	SentenceCount int
	TokenCount    int
	DecodedBits   int
}

// Codec implements Meteor/Discop-style authenticated arithmetic-coding steganography.
type Codec struct {
	grammar    *Grammar
	key        []byte
	randReader io.Reader
}

// NewCodec creates a steganographic bootstrap codec for the specified grammar and secret key.
func NewCodec(grammar *Grammar, key []byte) (*Codec, error) {
	if grammar == nil {
		return nil, ErrInvalidGrammar
	}
	if len(key) < 16 {
		return nil, ErrInvalidKey
	}
	return &Codec{
		grammar:    grammar,
		key:        append([]byte(nil), key...),
		randReader: rand.Reader,
	}, nil
}

// SetRandReader overrides the CSPRNG source (intended for deterministic unit tests).
func (c *Codec) SetRandReader(r io.Reader) {
	if r != nil {
		c.randReader = r
	}
}

// Grammar returns the underlying cover grammar.
func (c *Codec) Grammar() *Grammar {
	return c.grammar
}

func deriveStreamKey(masterKey []byte, nonce [frameNonceSize]byte) [32]byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("stegoboot:ctr:v1"))
	mac.Write(nonce[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func xorSHA256CTR(streamKey [32]byte, in []byte) []byte {
	out := make([]byte, len(in))
	var ctr uint32
	for off := 0; off < len(in); off += sha256.Size {
		h := sha256.New()
		h.Write([]byte("stegoboot:ks:v1"))
		h.Write(streamKey[:])
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], ctr)
		h.Write(cbuf[:])
		block := h.Sum(nil)
		ctr++
		n := len(in) - off
		if n > sha256.Size {
			n = sha256.Size
		}
		for i := 0; i < n; i++ {
			out[off+i] = in[off+i] ^ block[i]
		}
	}
	return out
}

func computeHeaderTag(masterKey []byte, nonce [frameNonceSize]byte, payloadLen uint16) [frameHdrTagSize]byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("stegoboot:hdrmac:v2"))
	mac.Write(nonce[:])
	var lbuf [2]byte
	binary.BigEndian.PutUint16(lbuf[:], payloadLen)
	mac.Write(lbuf[:])
	sum := mac.Sum(nil)
	var tag [frameHdrTagSize]byte
	copy(tag[:], sum[:frameHdrTagSize])
	return tag
}

func computeFrameTag(masterKey []byte, nonce [frameNonceSize]byte, payloadLen uint16, payload []byte) [frameTagSize]byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("stegoboot:mac:v1"))
	mac.Write(nonce[:])
	var lbuf [2]byte
	binary.BigEndian.PutUint16(lbuf[:], payloadLen)
	mac.Write(lbuf[:])
	mac.Write(payload)
	sum := mac.Sum(nil)
	var tag [frameTagSize]byte
	copy(tag[:], sum[:frameTagSize])
	return tag
}

// Encode encrypts, authenticates, and embeds payload into fluent natural-language cover text.
// Every cover sentence is completed cleanly using uniform PRG padding after the payload frame.
func (c *Codec) Encode(payload []byte) (string, EncodeStats, error) {
	if len(payload) == 0 {
		return "", EncodeStats{}, ErrPayloadEmpty
	}
	if len(payload) > maxPayloadSize {
		return "", EncodeStats{}, ErrPayloadTooLarge
	}

	var nonce [frameNonceSize]byte
	if _, err := io.ReadFull(c.randReader, nonce[:]); err != nil {
		return "", EncodeStats{}, fmt.Errorf("stegoboot: generate nonce: %w", err)
	}
	var padSeed [32]byte
	if _, err := io.ReadFull(c.randReader, padSeed[:]); err != nil {
		return "", EncodeStats{}, fmt.Errorf("stegoboot: generate pad seed: %w", err)
	}

	// Build plaintext body: Len(2B) || HdrTag(8B) || Payload || AuthTag(8B)
	hdrTag := computeHeaderTag(c.key, nonce, uint16(len(payload)))
	body := make([]byte, frameLenSize+frameHdrTagSize+len(payload)+frameTagSize)
	binary.BigEndian.PutUint16(body[0:2], uint16(len(payload)))
	copy(body[frameLenSize:frameLenSize+frameHdrTagSize], hdrTag[:])
	payOff := frameLenSize + frameHdrTagSize
	copy(body[payOff:payOff+len(payload)], payload)
	tag := computeFrameTag(c.key, nonce, uint16(len(payload)), payload)
	copy(body[payOff+len(payload):], tag[:])

	streamKey := deriveStreamKey(c.key, nonce)
	encBody := xorSHA256CTR(streamKey, body)

	// Full uniform frame: Nonce(8B) || Enc(Len || HdrTag || Payload || Tag)
	frame := make([]byte, frameNonceSize+len(encBody))
	copy(frame[:frameNonceSize], nonce[:])
	copy(frame[frameNonceSize:], encBody)

	targetBits := len(frame) * 8
	enc := NewArithStegoEncoder(frame, padSeed)

	var sentences []string
	for enc.EmittedBits() < targetBits {
		sent, _ := c.grammar.GenerateSentence(enc)
		sentences = append(sentences, sent)
	}

	coverText := strings.Join(sentences, " ")
	tokens := enc.Steps()
	meanH := enc.MeanModelEntropy()
	bpt := float64(enc.EmittedBits()) / float64(tokens)
	util := 0.0
	if meanH > 0 {
		util = bpt / meanH
	}

	stats := EncodeStats{
		PayloadBytes:         len(payload),
		FramedBits:           targetBits,
		DecodedCapacityBits:  enc.EmittedBits(),
		SentenceCount:        len(sentences),
		TokenCount:           tokens,
		BitsPerToken:         bpt,
		PayloadBitsPerToken:  float64(len(payload)*8) / float64(tokens),
		ModelEntropyPerToken: meanH,
		EntropyUtilization:   util,
		ExactCodecKL:         enc.MeanExactKL(),
	}
	return coverText, stats, nil
}

// Decode parses coverText under the grammar, runs exact arithmetic decoding, verifies
// the MAC authentication tag, and returns the exact original binary payload.
func (c *Codec) Decode(coverText string) ([]byte, DecodeStats, error) {
	choices, sentences, err := c.grammar.Parse(coverText)
	if err != nil {
		return nil, DecodeStats{}, err
	}

	dec := NewArithStegoDecoder()
	for _, ch := range choices {
		if err := dec.Feed(ch.Dist, ch.Index); err != nil {
			return nil, DecodeStats{}, err
		}
	}

	raw := dec.Bytes()
	if len(raw) < frameOverhead {
		return nil, DecodeStats{}, ErrTruncatedCover
	}

	var nonce [frameNonceSize]byte
	copy(nonce[:], raw[:frameNonceSize])
	streamKey := deriveStreamKey(c.key, nonce)

	// Decrypt the rest of the recovered bytes.
	decBody := xorSHA256CTR(streamKey, raw[frameNonceSize:])
	rawLen := binary.BigEndian.Uint16(decBody[0:2])
	gotHdrTag := decBody[frameLenSize : frameLenSize+frameHdrTagSize]
	wantHdrTag := computeHeaderTag(c.key, nonce, rawLen)
	// AUD-30: Authenticate HMAC on (nonce, payloadLen) BEFORE trusting payloadLen or
	// returning ErrTruncatedCover! Prevents wrong-key length oracle & flaky error mismatch.
	if !hmac.Equal(gotHdrTag, wantHdrTag[:]) {
		return nil, DecodeStats{}, ErrAuthFailed
	}

	payloadLen := int(rawLen)
	if payloadLen == 0 || payloadLen > maxPayloadSize {
		return nil, DecodeStats{}, ErrAuthFailed
	}
	payOff := frameLenSize + frameHdrTagSize
	neededBody := payOff + payloadLen + frameTagSize
	if len(decBody) < neededBody {
		return nil, DecodeStats{}, ErrTruncatedCover
	}

	payload := decBody[payOff : payOff+payloadLen]
	gotTag := decBody[payOff+payloadLen : neededBody]
	wantTag := computeFrameTag(c.key, nonce, rawLen, payload)
	if !hmac.Equal(gotTag, wantTag[:]) {
		return nil, DecodeStats{}, ErrAuthFailed
	}

	out := append([]byte(nil), payload...)
	stats := DecodeStats{
		PayloadBytes:  len(out),
		SentenceCount: sentences,
		TokenCount:    len(choices),
		DecodedBits:   dec.BitLen(),
	}
	return out, stats, nil
}

// BootstrapConfig represents a compact binary Aether-Helix v6.0 bootstrap record
// (86..256 bytes) carrying server IPv6/IPv4 endpoint, port, carrier flags, PSK,
// N2 Classic McEliece 32-byte public key hash, and optional metadata (e.g. SNI/epoch).
type BootstrapConfig struct {
	Version            uint8
	ServerAddr         netip.Addr
	Port               uint16
	CarrierFlags       uint8
	PSK                [32]byte
	McEliecePubKeyHash [32]byte
	Metadata           []byte
}

// MarshalBinary encodes BootstrapConfig into a compact canonical binary payload.
func (b BootstrapConfig) MarshalBinary() ([]byte, error) {
	if !b.ServerAddr.IsValid() {
		return nil, fmt.Errorf("%w: invalid server address", ErrInvalidBootstrap)
	}
	if len(b.Metadata) > maxBootstrapMetaSize {
		return nil, fmt.Errorf("%w: metadata %d > %d bytes", ErrInvalidBootstrap, len(b.Metadata), maxBootstrapMetaSize)
	}
	ver := b.Version
	if ver == 0 {
		ver = bootstrapVersion6
	}

	buf := make([]byte, bootstrapBaseSize+len(b.Metadata))
	buf[0] = ver
	ip16 := b.ServerAddr.As16()
	copy(buf[1:17], ip16[:])
	binary.BigEndian.PutUint16(buf[17:19], b.Port)
	buf[19] = b.CarrierFlags
	copy(buf[20:52], b.PSK[:])
	copy(buf[52:84], b.McEliecePubKeyHash[:])
	binary.BigEndian.PutUint16(buf[84:86], uint16(len(b.Metadata)))
	copy(buf[86:], b.Metadata)
	return buf, nil
}

// UnmarshalBinary decodes a compact binary Aether v6.0 bootstrap payload.
func (b *BootstrapConfig) UnmarshalBinary(data []byte) error {
	if len(data) < bootstrapBaseSize {
		return fmt.Errorf("%w: truncated length %d", ErrInvalidBootstrap, len(data))
	}
	metaLen := int(binary.BigEndian.Uint16(data[84:86]))
	if len(data) != bootstrapBaseSize+metaLen {
		return fmt.Errorf("%w: length mismatch (%d != %d)", ErrInvalidBootstrap, len(data), bootstrapBaseSize+metaLen)
	}
	var ip16 [16]byte
	copy(ip16[:], data[1:17])
	addr := netip.AddrFrom16(ip16).Unmap()

	b.Version = data[0]
	b.ServerAddr = addr
	b.Port = binary.BigEndian.Uint16(data[17:19])
	b.CarrierFlags = data[19]
	copy(b.PSK[:], data[20:52])
	copy(b.McEliecePubKeyHash[:], data[52:84])
	if metaLen > 0 {
		b.Metadata = append([]byte(nil), data[86:]...)
	} else {
		b.Metadata = nil
	}
	return nil
}
