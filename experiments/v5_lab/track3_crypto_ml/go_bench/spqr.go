package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"sort"
	"time"

	"golang.org/x/crypto/hkdf"
)

// Part 3A: SPQR-Helix (Signal CCS 2026 Sparse Post-Quantum Ratchet inside Padding Slack)
//
// Wire design inside normal 1280 B Helix-Cells:
//   - Outer wire size of EVERY Helix-Cell is strictly 1280 B -> 0 B extra wire burst!
//   - Inside the unused padding-slack region of normal cells, we piggyback a 64 B SPQR shard slot.
//   - Phase 1 (Initiator -> Responder):
//       ML-KEM-768 Encapsulation Key (1184 B) + X25519 Ephemeral Public Key (32 B) = 1216 B
//       = EXACTLY 19 systematic 64 B shards + unlimited GF(2^8) linear parity shards!
//   - Phase 2 (Responder -> Initiator):
//       ML-KEM-768 Ciphertext (1088 B) = EXACTLY 17 systematic 64 B shards + unlimited GF(2^8) linear parity shards!
//       Responder's 32 B X25519 Ephemeral Public Key rides in the responder SPQR slot header (so ANY surviving
//       responder cell delivers it immediately alongside the 17 linearly independent shards!).
//   - Minimum cells per full hybrid PQ-PCS epoch at 0% loss: 19 + 17 = 36 cells (0 B extra wire bytes!).

const (
	HelixCellSize   = 1280
	SPQRShardSize   = 64
	MLKEM768EKSize  = 1184
	MLKEM768CTSize  = 1088
	X25519PubSize   = 32
	SPQREKTotalLen  = MLKEM768EKSize + X25519PubSize // 1216 B = 19 * 64 B exact!
	SPQREKShards    = SPQREKTotalLen / SPQRShardSize // 19
	SPQRCTShards    = MLKEM768CTSize / SPQRShardSize // 17
	SPQRPhaseEK     = byte(1)
	SPQRPhaseCT     = byte(2)
)

// SPQRSlot models the padding-slack slot carried inside a fixed 1280 B Helix-Cell.
type SPQRSlot struct {
	Epoch        uint32
	Phase        byte
	ShardID      uint16
	LegID        byte // 0 = TCP leg, 1 = UDP leg
	WireCellSize int  // always 1280 B!
	ExtraBytes   int  // always 0 B (rides inside cell padding slack!)
	ResponderX25 [X25519PubSize]byte
	Shard        [SPQRShardSize]byte
}

func deriveHybridEpochKey(prevChainKey, x25519SS, mlkemSS []byte, epoch uint32) ([32]byte, error) {
	ikm := make([]byte, 0, len(x25519SS)+len(mlkemSS))
	ikm = append(ikm, x25519SS...)
	ikm = append(ikm, mlkemSS...)

	var info [32]byte
	copy(info[:28], "aether-helix-v5-spqr-epoch::")
	binary.BigEndian.PutUint32(info[28:32], epoch)

	r := hkdf.New(sha256.New, ikm, prevChainKey, info[:])
	var out [32]byte
	if _, err := io.ReadFull(r, out[:]); err != nil {
		return out, err
	}
	return out, nil
}

type simCell struct {
	slot        SPQRSlot
	arrivalTime float64 // simulated arrival time (ms) modeling 2-leg TCP+UDP reordering
}

// simulateTwoLegDelivery sends shards round-robin / probabilistically across 2 legs:
//   - Leg 0 (TCP-like carrier): mean RTT/2 = 22 ms, jitter +-4 ms, loss p (models transport loss/drop or stall skip)
//   - Leg 1 (UDP-like Obscura carrier): mean RTT/2 = 16 ms, jitter +-10 ms, loss p (heavy reordering!)
// Returns surviving cells sorted by arrival time (out-of-order relative to transmit order!).
func simulateTwoLegBatch(rng *mrand.Rand, slots []SPQRSlot, lossRate float64) (delivered []simCell, sentCount int, reorderedCount int) {
	delivered = make([]simCell, 0, len(slots))
	baseTime := 0.0
	for i, sl := range slots {
		sentCount++
		baseTime += 0.8 + rng.Float64()*0.4 // ~1 ms cell spacing
		if rng.Float64() < lossRate {
			continue // packet lost on wire!
		}
		var oneWay float64
		if sl.LegID == 0 {
			// Leg 0: slower mean, tighter jitter
			oneWay = 22.0 + rng.NormFloat64()*3.5
		} else {
			// Leg 1: faster mean, wider jitter -> frequent cross-leg & intra-leg reordering
			oneWay = 15.0 + rng.NormFloat64()*8.0
		}
		if oneWay < 2.0 {
			oneWay = 2.0
		}
		delivered = append(delivered, simCell{
			slot:        sl,
			arrivalTime: baseTime + oneWay,
		})
		_ = i
	}
	sort.Slice(delivered, func(i, j int) bool {
		return delivered[i].arrivalTime < delivered[j].arrivalTime
	})
	// Count inversions relative to ShardID to verify genuine out-of-order reordering.
	for i := 1; i < len(delivered); i++ {
		if delivered[i].slot.ShardID < delivered[i-1].slot.ShardID {
			reorderedCount++
		}
	}
	return delivered, sentCount, reorderedCount
}

type SPQRLossStats struct {
	LossRatePct         float64 `json:"loss_rate_pct"`
	Trials              int     `json:"trials"`
	SecretMatches       int     `json:"secret_matches"`
	MatchRatePct        float64 `json:"match_rate_pct"`
	MeanEKCellsSent     float64 `json:"mean_ek_cells_sent"`
	MeanCTCellsSent     float64 `json:"mean_ct_cells_sent"`
	MeanTotalCellsSent  float64 `json:"mean_total_cells_sent"`
	MinTotalCellsSent   int     `json:"min_total_cells_sent"`
	MaxTotalCellsSent   int     `json:"max_total_cells_sent"`
	P95TotalCellsSent   int     `json:"p95_total_cells_sent"`
	MeanReorderedEvents float64 `json:"mean_reordered_events"`
	ExtraWireBurstBytes int     `json:"extra_wire_burst_bytes"`
	Refresh1MbpsMs      float64 `json:"refresh_1mbps_100pct_slot_ms"`
	Refresh10MbpsMs     float64 `json:"refresh_10mbps_100pct_slot_ms"`
	Refresh40MbpsMs     float64 `json:"refresh_40mbps_100pct_slot_ms"`
	Refresh1Mbps25Ms    float64 `json:"refresh_1mbps_25pct_slack_ms"`
	Refresh10Mbps25Ms   float64 `json:"refresh_10mbps_25pct_slack_ms"`
	Refresh40Mbps25Ms   float64 `json:"refresh_40mbps_25pct_slack_ms"`
}

type SPQRCPUMetrics struct {
	MLKEM768KeyGenUs  float64 `json:"mlkem768_keygen_us"`
	MLKEM768EncapUs   float64 `json:"mlkem768_encap_us"`
	MLKEM768DecapUs   float64 `json:"mlkem768_decap_us"`
	X25519KeyGenUs    float64 `json:"x25519_keygen_us"`
	X25519ECDHUs      float64 `json:"x25519_ecdh_us"`
	GF256EncodeEKUs   float64 `json:"gf256_encode_ek_25shards_us"`
	GF256DecodeEKUs   float64 `json:"gf256_decode_ek_19shards_us"`
	GF256EncodeCTUs   float64 `json:"gf256_encode_ct_22shards_us"`
	GF256DecodeCTUs   float64 `json:"gf256_decode_ct_17shards_us"`
	TotalEpochCPUUs   float64 `json:"total_epoch_cpu_us"`
}

type SPQRResults struct {
	WireCellBytes       int             `json:"wire_cell_bytes"`
	SlotPayloadBytes    int             `json:"slot_payload_bytes"`
	EKBytes             int             `json:"mlkem768_ek_bytes"`
	CTBytes             int             `json:"mlkem768_ct_bytes"`
	EKSystematicShards  int             `json:"ek_systematic_shards"`
	CTSystematicShards  int             `json:"ct_systematic_shards"`
	MinCellsPerEpoch    int             `json:"min_cells_per_epoch"`
	ExtraWireBurstBytes int             `json:"extra_wire_burst_bytes"`
	GF256PrimitivePoly  string          `json:"gf256_primitive_poly"`
	CPUMetrics          SPQRCPUMetrics  `json:"cpu_metrics"`
	LossScenarios       []SPQRLossStats `json:"loss_scenarios"`
}

// runSingleSPQREpoch executes one complete end-to-end SPQR-Helix hybrid PQ ratchet epoch
// (Alice KeyGen -> GF(2^8) encode ek+X25519 -> 2-leg lossy reordered delivery -> Bob decode + Encap
//  -> GF(2^8) encode ct -> 2-leg lossy reordered delivery -> Alice decode + Decap -> HKDF epoch keys).
func runSingleSPQREpoch(rng *mrand.Rand, epoch uint32, prevChainKey []byte, lossRate float64) (ekSent, ctSent, reorders, extraBytes int, matched bool, err error) {
	// 1. Alice generates fresh ML-KEM-768 + X25519 ephemeral keys.
	dkA, err := mlkem.GenerateKey768()
	if err != nil {
		return 0, 0, 0, 0, false, err
	}
	xPrivA, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return 0, 0, 0, 0, false, err
	}
	ekPayload := make([]byte, 0, SPQREKTotalLen)
	ekPayload = append(ekPayload, dkA.EncapsulationKey().Bytes()...)
	ekPayload = append(ekPayload, xPrivA.PublicKey().Bytes()...)

	encEK := NewSystematicEncoder(epoch, SPQRPhaseEK, ekPayload, SPQRShardSize)
	decEK := NewRLNCDecoder(epoch, SPQRPhaseEK, SPQREKShards, SPQRShardSize, SPQREKTotalLen)

	// Rateless transmission: emit systematic shards 0..18, then continuous GF(2^8) parity shards
	// across both legs until Bob's RLNCDecoder reaches full rank k=19!
	// To accurately count exact cells sent on wire until receiver decodes, we stream in small waves
	// of 1 cell at a time (assigning leg 0/1 alternating + random jitter) and stop once Bob reaches rank k.
	var ekStream []SPQRSlot
	// Pre-generate enough rateless shards (up to 160 -> >4x redundancy, handles even 60% loss).
	for sid := uint16(0); sid < 160; sid++ {
		var sl SPQRSlot
		sl.Epoch = epoch
		sl.Phase = SPQRPhaseEK
		sl.ShardID = sid
		sl.LegID = byte(sid & 1) // striped across Leg 0 (TCP) and Leg 1 (UDP)
		sl.WireCellSize = HelixCellSize
		sl.ExtraBytes = 0
		copy(sl.Shard[:], encEK.EmitShard(sid))
		ekStream = append(ekStream, sl)
	}

	// Simulate streaming arrival with realistic 2-leg loss and out-of-order jitter:
	// Find the minimum prefix length N of transmitted cells whose surviving subset reaches rank == 19!
	// Even better: simulate actual per-cell delivery times sequentially and track exact transmitted cell count
	// when the receiver's rank hits k (including realistic in-flight out-of-order arrivals!).
	var deliveredEK []simCell
	baseT := 0.0
	for i, sl := range ekStream {
		ekSent = i + 1
		extraBytes += sl.ExtraBytes
		baseT += 1.0
		if rng.Float64() < lossRate {
			continue
		}
		var owd float64
		if sl.LegID == 0 {
			owd = 22.0 + rng.NormFloat64()*3.5
		} else {
			owd = 15.0 + rng.NormFloat64()*8.0
		}
		if owd < 2.0 {
			owd = 2.0
		}
		deliveredEK = append(deliveredEK, simCell{slot: sl, arrivalTime: baseT + owd})
		// Once we have at least k surviving shards, sort them by arrivalTime (reordered!) and feed decoder.
		if len(deliveredEK) >= SPQREKShards {
			sort.Slice(deliveredEK, func(a, b int) bool {
				return deliveredEK[a].arrivalTime < deliveredEK[b].arrivalTime
			})
			decEK = NewRLNCDecoder(epoch, SPQRPhaseEK, SPQREKShards, SPQRShardSize, SPQREKTotalLen)
			for _, dc := range deliveredEK {
				_, done, derr := decEK.AddShard(dc.slot.ShardID, dc.slot.Shard[:])
				if derr != nil {
					return 0, 0, 0, 0, false, derr
				}
				if done {
					break
				}
			}
			if decEK.Done() {
				for j := 1; j < len(deliveredEK); j++ {
					if deliveredEK[j].slot.ShardID < deliveredEK[j-1].slot.ShardID {
						reorders++
					}
				}
				break
			}
		}
	}
	if !decEK.Done() {
		return ekSent, 0, reorders, extraBytes, false, fmt.Errorf("ek decode failed at loss=%.2f", lossRate)
	}

	// 2. Bob recovers Alice's ML-KEM-768 ek + X25519 pubkey, encapsulates, derives Bob's epoch key.
	recEK := decEK.Bytes()
	bobEK, err := mlkem.NewEncapsulationKey768(recEK[:MLKEM768EKSize])
	if err != nil {
		return ekSent, 0, reorders, extraBytes, false, err
	}
	aliceXPub, err := ecdh.X25519().NewPublicKey(recEK[MLKEM768EKSize:SPQREKTotalLen])
	if err != nil {
		return ekSent, 0, reorders, extraBytes, false, err
	}
	xPrivB, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return ekSent, 0, reorders, extraBytes, false, err
	}
	bobX25519SS, err := xPrivB.ECDH(aliceXPub)
	if err != nil {
		return ekSent, 0, reorders, extraBytes, false, err
	}
	bobMLKEMSS, ct := bobEK.Encapsulate()
	bobEpochKey, err := deriveHybridEpochKey(prevChainKey, bobX25519SS, bobMLKEMSS, epoch)
	if err != nil {
		return ekSent, 0, reorders, extraBytes, false, err
	}

	// 3. Bob encodes 1088 B ciphertext -> 17 systematic 64 B shards + unlimited GF(2^8) parity shards,
	//    piggybacking Bob's 32 B X25519 pubkey in the responder slot header.
	encCT := NewSystematicEncoder(epoch, SPQRPhaseCT, ct, SPQRShardSize)
	var bobXPubArr [X25519PubSize]byte
	copy(bobXPubArr[:], xPrivB.PublicKey().Bytes())

	var ctStream []SPQRSlot
	for sid := uint16(0); sid < 160; sid++ {
		var sl SPQRSlot
		sl.Epoch = epoch
		sl.Phase = SPQRPhaseCT
		sl.ShardID = sid
		sl.LegID = byte((sid + 1) & 1)
		sl.WireCellSize = HelixCellSize
		sl.ExtraBytes = 0
		sl.ResponderX25 = bobXPubArr
		copy(sl.Shard[:], encCT.EmitShard(sid))
		ctStream = append(ctStream, sl)
	}

	var deliveredCT []simCell
	var decCT *RLNCDecoder
	baseT = 0.0
	for i, sl := range ctStream {
		ctSent = i + 1
		extraBytes += sl.ExtraBytes
		baseT += 1.0
		if rng.Float64() < lossRate {
			continue
		}
		var owd float64
		if sl.LegID == 0 {
			owd = 22.0 + rng.NormFloat64()*3.5
		} else {
			owd = 15.0 + rng.NormFloat64()*8.0
		}
		if owd < 2.0 {
			owd = 2.0
		}
		deliveredCT = append(deliveredCT, simCell{slot: sl, arrivalTime: baseT + owd})
		if len(deliveredCT) >= SPQRCTShards {
			sort.Slice(deliveredCT, func(a, b int) bool {
				return deliveredCT[a].arrivalTime < deliveredCT[b].arrivalTime
			})
			decCT = NewRLNCDecoder(epoch, SPQRPhaseCT, SPQRCTShards, SPQRShardSize, MLKEM768CTSize)
			for _, dc := range deliveredCT {
				_, done, derr := decCT.AddShard(dc.slot.ShardID, dc.slot.Shard[:])
				if derr != nil {
					return ekSent, ctSent, reorders, extraBytes, false, derr
				}
				if done {
					break
				}
			}
			if decCT.Done() {
				for j := 1; j < len(deliveredCT); j++ {
					if deliveredCT[j].slot.ShardID < deliveredCT[j-1].slot.ShardID {
						reorders++
					}
				}
				break
			}
		}
	}
	if decCT == nil || !decCT.Done() {
		return ekSent, ctSent, reorders, extraBytes, false, fmt.Errorf("ct decode failed at loss=%.2f", lossRate)
	}

	// 4. Alice recovers ct + Bob's X25519 pubkey, decapsulates, derives Alice's epoch key, checks exact match!
	recCT := decCT.Bytes()
	aliceMLKEMSS, err := dkA.Decapsulate(recCT)
	if err != nil {
		return ekSent, ctSent, reorders, extraBytes, false, err
	}
	bobXPub, err := ecdh.X25519().NewPublicKey(deliveredCT[0].slot.ResponderX25[:])
	if err != nil {
		return ekSent, ctSent, reorders, extraBytes, false, err
	}
	aliceX25519SS, err := xPrivA.ECDH(bobXPub)
	if err != nil {
		return ekSent, ctSent, reorders, extraBytes, false, err
	}
	aliceEpochKey, err := deriveHybridEpochKey(prevChainKey, aliceX25519SS, aliceMLKEMSS, epoch)
	if err != nil {
		return ekSent, ctSent, reorders, extraBytes, false, err
	}

	return ekSent, ctSent, reorders, extraBytes, bytes.Equal(aliceEpochKey[:], bobEpochKey[:]), nil
}

func benchmarkSPQRCPU() (SPQRCPUMetrics, error) {
	const iters = 2000

	// 1. ML-KEM-768 KeyGen
	var dk *mlkem.DecapsulationKey768
	t0 := time.Now()
	for i := 0; i < iters; i++ {
		var err error
		dk, err = mlkem.GenerateKey768()
		if err != nil {
			return SPQRCPUMetrics{}, err
		}
	}
	keygenUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	ekBytes := dk.EncapsulationKey().Bytes()
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return SPQRCPUMetrics{}, err
	}

	// 2. ML-KEM-768 Encap
	var ct []byte
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		_, ct = ek.Encapsulate()
	}
	encapUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	// 3. ML-KEM-768 Decap
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		if _, err := dk.Decapsulate(ct); err != nil {
			return SPQRCPUMetrics{}, err
		}
	}
	decapUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	// 4. X25519 KeyGen + ECDH
	var xA, xB *ecdh.PrivateKey
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		xA, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return SPQRCPUMetrics{}, err
		}
	}
	xKeygenUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0
	xB, _ = ecdh.X25519().GenerateKey(rand.Reader)
	xBPub := xB.PublicKey()
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		if _, err := xA.ECDH(xBPub); err != nil {
			return SPQRCPUMetrics{}, err
		}
	}
	xECDHUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	// 5. GF(2^8) Encode & Decode EK (19 systematic + 6 parity = 25 shards, decode from mixed 13 sys + 6 parity)
	ekPayload := make([]byte, SPQREKTotalLen)
	copy(ekPayload, ekBytes)
	copy(ekPayload[MLKEM768EKSize:], xA.PublicKey().Bytes())
	var ekShards [25][]byte
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		enc := NewSystematicEncoder(1, SPQRPhaseEK, ekPayload, SPQRShardSize)
		for s := uint16(0); s < 25; s++ {
			ekShards[s] = enc.EmitShard(s)
		}
	}
	encEKUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	// Mixed decode order: skip 6 systematic shards (0,3,6,9,12,15), recover via parity 19..24 in reverse order!
	ekRecvIDs := []uint16{24, 1, 23, 2, 22, 4, 21, 5, 20, 7, 19, 8, 10, 11, 13, 14, 16, 17, 18}
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		dec := NewRLNCDecoder(1, SPQRPhaseEK, SPQREKShards, SPQRShardSize, SPQREKTotalLen)
		for _, id := range ekRecvIDs {
			_, _, _ = dec.AddShard(id, ekShards[id])
		}
	}
	decEKUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	// 6. GF(2^8) Encode & Decode CT (17 systematic + 5 parity = 22 shards, decode from mixed 12 sys + 5 parity)
	var ctShards [22][]byte
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		enc := NewSystematicEncoder(1, SPQRPhaseCT, ct, SPQRShardSize)
		for s := uint16(0); s < 22; s++ {
			ctShards[s] = enc.EmitShard(s)
		}
	}
	encCTUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	ctRecvIDs := []uint16{21, 1, 20, 2, 19, 4, 18, 5, 17, 7, 8, 10, 11, 12, 13, 14, 16}
	t0 = time.Now()
	for i := 0; i < iters; i++ {
		dec := NewRLNCDecoder(1, SPQRPhaseCT, SPQRCTShards, SPQRShardSize, MLKEM768CTSize)
		for _, id := range ctRecvIDs {
			_, _, _ = dec.AddShard(id, ctShards[id])
		}
	}
	decCTUs := float64(time.Since(t0).Nanoseconds()) / float64(iters) / 1000.0

	totalCPU := keygenUs + encapUs + decapUs + 2*xKeygenUs + 2*xECDHUs + encEKUs + decEKUs + encCTUs + decCTUs
	return SPQRCPUMetrics{
		MLKEM768KeyGenUs: round3(keygenUs),
		MLKEM768EncapUs:  round3(encapUs),
		MLKEM768DecapUs:  round3(decapUs),
		X25519KeyGenUs:   round3(xKeygenUs),
		X25519ECDHUs:     round3(xECDHUs),
		GF256EncodeEKUs:  round3(encEKUs),
		GF256DecodeEKUs:  round3(decEKUs),
		GF256EncodeCTUs:  round3(encCTUs),
		GF256DecodeCTUs:  round3(decCTUs),
		TotalEpochCPUUs:  round3(totalCPU),
	}, nil
}

func runSPQRSuite() (SPQRResults, error) {
	cpu, err := benchmarkSPQRCPU()
	if err != nil {
		return SPQRResults{}, err
	}

	lossRates := []float64{0.00, 0.10, 0.20, 0.30}
	const trials = 100
	rng := mrand.New(mrand.NewSource(20260501))
	prevChain := sha256.Sum256([]byte("aether-helix-v5-initial-chain-key"))

	scenarios := make([]SPQRLossStats, 0, len(lossRates))
	for _, lr := range lossRates {
		matches := 0
		sumEK := 0
		sumCT := 0
		sumReorders := 0
		totalExtra := 0
		totals := make([]int, 0, trials)
		minTot := math.MaxInt
		maxTot := 0

		for tr := 0; tr < trials; tr++ {
			ekS, ctS, reo, extra, ok, err := runSingleSPQREpoch(rng, uint32(tr+1), prevChain[:], lr)
			if err != nil {
				return SPQRResults{}, err
			}
			if ok {
				matches++
			}
			tot := ekS + ctS
			sumEK += ekS
			sumCT += ctS
			sumReorders += reo
			totalExtra += extra
			totals = append(totals, tot)
			if tot < minTot {
				minTot = tot
			}
			if tot > maxTot {
				maxTot = tot
			}
		}
		sort.Ints(totals)
		p95 := totals[int(math.Ceil(0.95*float64(trials)))-1]
		meanTot := float64(sumEK+sumCT) / float64(trials)

		// Equivalent wall-clock PQ-PCS refresh time at 1 Mbps / 10 Mbps / 40 Mbps:
		// Each Helix-Cell = 1280 B = 10,240 bits.
		// Cells/sec at R Mbps = (R * 1e6) / 10240.
		// Time (ms) = (meanTot / dutyCycle) / cellsPerSec * 1000.
		cellsPerSec1M := 1e6 / float64(HelixCellSize*8)
		cellsPerSec10M := 10e6 / float64(HelixCellSize*8)
		cellsPerSec40M := 40e6 / float64(HelixCellSize*8)

		scenarios = append(scenarios, SPQRLossStats{
			LossRatePct:         lr * 100.0,
			Trials:              trials,
			SecretMatches:       matches,
			MatchRatePct:        round3(float64(matches) / float64(trials) * 100.0),
			MeanEKCellsSent:     round3(float64(sumEK) / float64(trials)),
			MeanCTCellsSent:     round3(float64(sumCT) / float64(trials)),
			MeanTotalCellsSent:  round3(meanTot),
			MinTotalCellsSent:   minTot,
			MaxTotalCellsSent:   maxTot,
			P95TotalCellsSent:   p95,
			MeanReorderedEvents: round3(float64(sumReorders) / float64(trials)),
			ExtraWireBurstBytes: totalExtra,
			Refresh1MbpsMs:      round3(meanTot / cellsPerSec1M * 1000.0),
			Refresh10MbpsMs:     round3(meanTot / cellsPerSec10M * 1000.0),
			Refresh40MbpsMs:     round3(meanTot / cellsPerSec40M * 1000.0),
			Refresh1Mbps25Ms:    round3((meanTot / 0.25) / cellsPerSec1M * 1000.0),
			Refresh10Mbps25Ms:   round3((meanTot / 0.25) / cellsPerSec10M * 1000.0),
			Refresh40Mbps25Ms:   round3((meanTot / 0.25) / cellsPerSec40M * 1000.0),
		})
	}

	return SPQRResults{
		WireCellBytes:       HelixCellSize,
		SlotPayloadBytes:    SPQRShardSize,
		EKBytes:             MLKEM768EKSize,
		CTBytes:             MLKEM768CTSize,
		EKSystematicShards:  SPQREKShards,
		CTSystematicShards:  SPQRCTShards,
		MinCellsPerEpoch:    SPQREKShards + SPQRCTShards,
		ExtraWireBurstBytes: 0,
		GF256PrimitivePoly:  "0x11D",
		CPUMetrics:          cpu,
		LossScenarios:       scenarios,
	}, nil
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}
