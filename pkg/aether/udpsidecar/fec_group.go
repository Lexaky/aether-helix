package udpsidecar

import (
	"encoding/binary"
	"sync"

	"proto-lab/pkg/aether/fec"
)

// =============================================================================
// Lightweight GF(2^8) Block FEC for 0-RTT Recovery of Single-Packet Losses
//
// Used by BOTH:
//   1. Low-latency voice/gaming datagrams (K=4 small packets <= 350B -> 1 parity shard)
//   2. Brutal-paced reliable bulk UDP stream (adaptive K=4..8 based on measured loss!)
//
// Encoding per block of K packets:
//   Parity payload: [groupID(4B)][K(1B)][maxLen(2B)][origLens(K*2B)][GF256_sum(maxLen)]
//   Coefficient for slot i is (i+1) in GF(2^8) -> invertible for any single erasure
//   in O(maxLen) via pkg/aether/fec.AddMul & fec.Scale!
// =============================================================================

const (
	defaultDgramFECGroupSize = 4
	maxFECSmallDgramBytes    = 360
	maxFECGroupSlots         = 8
	maxTrackedFECGroups      = 64
)

type fecEncoder struct {
	mu       sync.Mutex
	groupID  uint32
	k        int
	count    int
	maxLen   int
	lens     [maxFECGroupSlots]uint16
	subSeqs  [maxFECGroupSlots]uint32
	parity   []byte
}

func newFECEncoder(k int) *fecEncoder {
	if k < 2 {
		k = 2
	}
	if k > maxFECGroupSlots {
		k = maxFECGroupSlots
	}
	return &fecEncoder{k: k}
}

func (e *fecEncoder) SetGroupSize(k int) {
	if k < 2 {
		k = 2
	}
	if k > maxFECGroupSlots {
		k = maxFECGroupSlots
	}
	e.mu.Lock()
	e.k = k
	e.mu.Unlock()
}

// AddData feeds one data packet into the active FEC block. When K packets have been accumulated,
// it returns (groupID, encodedParityBytes, true) and resets for the next block.
func (e *fecEncoder) AddData(subSeq uint32, data []byte) (uint32, []byte, bool) {
	if len(data) == 0 || len(data) > maxUDPPayload {
		return 0, nil, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	slot := e.count
	if slot == 0 {
		e.groupID++
		e.maxLen = 0
		e.parity = e.parity[:0]
	}
	if len(data) > e.maxLen {
		oldLen := e.maxLen
		e.maxLen = len(data)
		if cap(e.parity) < e.maxLen {
			nb := make([]byte, e.maxLen)
			copy(nb, e.parity[:oldLen])
			e.parity = nb
		} else {
			e.parity = e.parity[:e.maxLen]
			clear(e.parity[oldLen:e.maxLen])
		}
	}
	e.lens[slot] = uint16(len(data))
	e.subSeqs[slot] = subSeq
	coeff := byte(slot + 1)
	fec.AddMul(e.parity[:len(data)], coeff, data)
	e.count++

	if e.count < e.k {
		return 0, nil, false
	}

	k := e.count
	gid := e.groupID
	// Wire: [groupID(4B)][K(1B)][maxLen(2B)][K*(subSeq(4B)+len(2B))][parity(maxLen)]
	hdrSz := 4 + 1 + 2 + k*6
	out := make([]byte, hdrSz+e.maxLen)
	binary.BigEndian.PutUint32(out[0:4], gid)
	out[4] = byte(k)
	binary.BigEndian.PutUint16(out[5:7], uint16(e.maxLen))
	off := 7
	for i := 0; i < k; i++ {
		binary.BigEndian.PutUint32(out[off:off+4], e.subSeqs[i])
		binary.BigEndian.PutUint16(out[off+4:off+6], e.lens[i])
		off += 6
	}
	copy(out[off:], e.parity[:e.maxLen])
	e.count = 0
	return gid, out, true
}

// fecDecoder tracks recent received packets by subSeq so when a parity shard arrives with
// exactly 1 missing subSeq out of K, it reconstructs the lost packet in 0 RTT!
type fecDecoder struct {
	mu         sync.Mutex
	recent     map[uint32][]byte
	order      []uint32
	capSize    int
	maxPayload int
}

func newFECDecoder(capSize int) *fecDecoder {
	return newFECDecoderWithMax(capSize, maxUDPPayload)
}

func newFECDecoderWithMax(capSize, maxPayload int) *fecDecoder {
	if capSize < 64 {
		capSize = 64
	}
	if maxPayload <= 0 || maxPayload > maxUDPPayload {
		maxPayload = maxUDPPayload
	}
	return &fecDecoder{
		recent:     make(map[uint32][]byte, capSize),
		order:      make([]uint32, 0, capSize),
		capSize:    capSize,
		maxPayload: maxPayload,
	}
}

func (d *fecDecoder) RecordData(subSeq uint32, data []byte) {
	if len(data) == 0 || len(data) > d.maxPayload {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.recent[subSeq]; exists {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	d.recent[subSeq] = cp
	d.order = append(d.order, subSeq)
	if len(d.order) > d.capSize {
		evict := d.order[0]
		d.order = d.order[1:]
		delete(d.recent, evict)
	}
}

// Recover attempts single-erasure GF(2^8) reconstruction from a received parity shard.
// Returns (missingSubSeq, recoveredPayload, true) if exactly 1 packet in the block was missing.
func (d *fecDecoder) Recover(parityWire []byte) (uint32, []byte, bool) {
	if len(parityWire) < 7 {
		return 0, nil, false
	}
	k := int(parityWire[4])
	maxLen := int(binary.BigEndian.Uint16(parityWire[5:7]))
	if k < 2 || k > maxFECGroupSlots || maxLen <= 0 || maxLen > d.maxPayload {
		return 0, nil, false
	}
	hdrSz := 7 + k*6
	if len(parityWire) < hdrSz+maxLen {
		return 0, nil, false
	}

	var subSeqs [maxFECGroupSlots]uint32
	var origLens [maxFECGroupSlots]int
	off := 7
	for i := 0; i < k; i++ {
		subSeqs[i] = binary.BigEndian.Uint32(parityWire[off : off+4])
		origLens[i] = int(binary.BigEndian.Uint16(parityWire[off+4 : off+6]))
		if origLens[i] <= 0 || origLens[i] > maxLen || origLens[i] > d.maxPayload {
			return 0, nil, false
		}
		for j := 0; j < i; j++ {
			if subSeqs[j] == subSeqs[i] {
				return 0, nil, false
			}
		}
		off += 6
	}
	parity := parityWire[off : off+maxLen]

	d.mu.Lock()
	missingIdx := -1
	missingCount := 0
	var have [maxFECGroupSlots][]byte
	for i := 0; i < k; i++ {
		if pkt, ok := d.recent[subSeqs[i]]; ok {
			have[i] = pkt
		} else {
			missingIdx = i
			missingCount++
		}
	}
	d.mu.Unlock()

	if missingCount != 1 || missingIdx < 0 {
		return 0, nil, false
	}

	// Solve: missing * coeff[missingIdx] = parity XOR sum_{j != missingIdx} (coeff[j] * have[j])
	acc := make([]byte, maxLen)
	copy(acc, parity)
	for j := 0; j < k; j++ {
		if j == missingIdx {
			continue
		}
		if len(have[j]) != origLens[j] || len(have[j]) > len(acc) {
			return 0, nil, false
		}
		fec.AddMul(acc[:len(have[j])], byte(j+1), have[j])
	}
	inv := fec.Inv(byte(missingIdx + 1))
	fec.Scale(acc, inv)
	if origLens[missingIdx] <= 0 || origLens[missingIdx] > len(acc) {
		return 0, nil, false
	}
	recovered := acc[:origLens[missingIdx]]
	d.RecordData(subSeqs[missingIdx], recovered)
	return subSeqs[missingIdx], recovered, true
}
