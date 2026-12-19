package rlnc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// Wire framing for Cross-Path Coded Conflux:
//  1. TCP Legs: Compact binary framing for systematic cells, control, pings, and summaries.
//  2. UDP Leg: Obscura-style length-padded datagrams with ZERO QUIC header and uniform
//     per-datagram masked headers (XOR keystream from SHA-256(psk || 8B nonce)).

const (
	TCPMagic = "A5T2"

	TCPFrameHello   uint8 = 0x01
	TCPFrameHelloOK uint8 = 0x02
	TCPFrameCell    uint8 = 0x03
	TCPFramePing    uint8 = 0x04
	TCPFramePong    uint8 = 0x05
	TCPFrameP0Bulk  uint8 = 0x06 // P0 probe sent over TCP bulk plane (WITHOUT STORM baseline)
	TCPFrameP0Echo  uint8 = 0x07 // Server echo of P0 probe over TCP
	TCPFrameEndTest uint8 = 0x08 // Client signals end of test run
	TCPFrameSummary uint8 = 0x09 // Server returns JSON verified summary
	TCPFrameHuma    uint8 = 0x0A // Huma-Fallback probe/data frame

	UDPPacketParity uint8 = 0x11
	UDPPacketP0     uint8 = 0x12 // STORM P0 Real-Time probe
	UDPPacketP0Echo uint8 = 0x13 // STORM P0 Echo
	UDPPacketProbe  uint8 = 0x14 // Peekaboo UDP probe
	UDPPacketEcho   uint8 = 0x15 // Peekaboo UDP probe echo
	UDPPacketAck    uint8 = 0x16 // Fast cell-delivery ACK back to client

	// Target Obscura UDP padded buckets (zero QUIC header; high-entropy padded wire appearance).
	UDPParityPadTarget = 1320
	UDPP0PadTarget     = 224
)

// WriteTCPFrame writes [1B type][4B len][payload] atomically to w.
func WriteTCPFrame(w io.Writer, frameType uint8, payload []byte) error {
	buf := make([]byte, 5+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadTCPFrame reads a framed TCP message.
func ReadTCPFrame(r io.Reader) (uint8, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	ft := hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > 2*1024*1024 {
		return 0, nil, fmt.Errorf("tcp frame too large: %d", n)
	}
	var pay []byte
	if n > 0 {
		pay = make([]byte, n)
		if _, err := io.ReadFull(r, pay); err != nil {
			return 0, nil, err
		}
	}
	return ft, pay, nil
}

// MarshalCell serializes a Cell into a fixed binary payload:
// [4B GenID][1B Kind][1B CellIdx][1B LegID][8B Coeffs][1210B Coded] = 1225 bytes.
const MarshaledCellSize = 4 + 1 + 1 + 1 + GenSize + CodedWidth

func MarshalCell(c *Cell) []byte {
	buf := make([]byte, MarshaledCellSize)
	binary.BigEndian.PutUint32(buf[0:4], c.GenID)
	buf[4] = byte(c.Kind)
	buf[5] = c.CellIdx
	buf[6] = c.LegID
	copy(buf[7:7+GenSize], c.Coeffs[:])
	copy(buf[7+GenSize:], c.Coded[:])
	return buf
}

func UnmarshalCell(b []byte) (*Cell, error) {
	if len(b) < MarshaledCellSize {
		return nil, fmt.Errorf("short cell bytes: %d < %d", len(b), MarshaledCellSize)
	}
	c := &Cell{
		GenID:   binary.BigEndian.Uint32(b[0:4]),
		Kind:    CellKind(b[4]),
		CellIdx: b[5],
		LegID:   b[6],
	}
	copy(c.Coeffs[:], b[7:7+GenSize])
	copy(c.Coded[:], b[7+GenSize:7+GenSize+CodedWidth])
	c.ActualLen = binary.BigEndian.Uint16(c.Coded[0:2])
	c.SentAtNs = int64(binary.BigEndian.Uint64(c.Coded[2:10]))
	return c, nil
}

// ObscuraUDPCodec wraps/unwraps length-padded UDP datagrams with ZERO QUIC header.
// Wire layout:
//   [8B random nonce (first byte forced < 0x40 to guarantee zero QUIC long/short fixed bits)]
//   [XOR-masked inner: 4B magic 0x4F425356 | 8B sessionID | 1B pktType | 2B innerLen | innerPayload | random padding]
type ObscuraUDPCodec struct {
	key [32]byte
}

func NewObscuraUDPCodec(psk string) *ObscuraUDPCodec {
	return &ObscuraUDPCodec{
		key: sha256.Sum256([]byte("obscura-v5-udp:" + psk)),
	}
}

const obscuraInnerHdr = 4 + 8 + 1 + 2 // 15 bytes
const obscuraMagic uint32 = 0x4F425356

func (o *ObscuraUDPCodec) xorMask(nonce []byte, data []byte) {
	var block [32]byte
	var ctr uint32
	for off := 0; off < len(data); off += 32 {
		h := sha256.New()
		h.Write(o.key[:])
		h.Write(nonce)
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], ctr)
		h.Write(cbuf[:])
		sum := h.Sum(block[:0])
		rem := len(data) - off
		if rem > 32 {
			rem = 32
		}
		for i := 0; i < rem; i++ {
			data[off+i] ^= sum[i]
		}
		ctr++
	}
}

// Pack constructs an Obscura-style length-padded UDP datagram.
func (o *ObscuraUDPCodec) Pack(sessionID uint64, pktType uint8, payload []byte, padTarget int) ([]byte, error) {
	rawLen := 8 + obscuraInnerHdr + len(payload)
	totalLen := rawLen
	if padTarget > totalLen {
		totalLen = padTarget
	}
	buf := make([]byte, totalLen)
	if _, err := rand.Read(buf[:8]); err != nil {
		return nil, err
	}
	// Guarantee zero QUIC long-header bit (0x80) and zero QUIC fixed bit (0x40).
	buf[0] &= 0x3F

	inner := buf[8:]
	binary.BigEndian.PutUint32(inner[0:4], obscuraMagic)
	binary.BigEndian.PutUint64(inner[4:12], sessionID)
	inner[12] = pktType
	binary.BigEndian.PutUint16(inner[13:15], uint16(len(payload)))
	copy(inner[15:15+len(payload)], payload)
	if padLen := len(inner) - (15 + len(payload)); padLen > 0 {
		_, _ = rand.Read(inner[15+len(payload):])
	}
	o.xorMask(buf[:8], inner)
	return buf, nil
}

// Unpack authenticates and unmasks an Obscura-style UDP datagram.
func (o *ObscuraUDPCodec) Unpack(datagram []byte) (sessionID uint64, pktType uint8, payload []byte, err error) {
	if len(datagram) < 8+obscuraInnerHdr {
		return 0, 0, nil, fmt.Errorf("short obscura udp datagram: %d", len(datagram))
	}
	nonce := datagram[:8]
	inner := make([]byte, len(datagram)-8)
	copy(inner, datagram[8:])
	o.xorMask(nonce, inner)

	if binary.BigEndian.Uint32(inner[0:4]) != obscuraMagic {
		return 0, 0, nil, fmt.Errorf("obscura magic mismatch")
	}
	sessionID = binary.BigEndian.Uint64(inner[4:12])
	pktType = inner[12]
	plen := int(binary.BigEndian.Uint16(inner[13:15]))
	if 15+plen > len(inner) {
		return 0, 0, nil, fmt.Errorf("obscura invalid payload len %d > %d", plen, len(inner)-15)
	}
	payload = inner[15 : 15+plen]
	return sessionID, pktType, payload, nil
}
