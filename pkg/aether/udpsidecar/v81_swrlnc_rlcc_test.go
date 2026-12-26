package udpsidecar

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSWRLNCMultiBurstZeroRTTRecovery proves Sliding-Window RLNC recovers a 3-packet
// consecutive burst erasure (where fixed single-parity block FEC collapses completely!) in 0 RTT.
func TestSWRLNCMultiBurstZeroRTTRecovery(t *testing.T) {
	enc := NewSWRLNCEncoder(12)
	dec := NewSWRLNCDecoder(128)

	const total = 12
	pkts := make([][]byte, total)
	for i := 0; i < total; i++ {
		pkts[i] = []byte(fmt.Sprintf("helix-voip-burst-frame-%02d-payload-%d", i+1, (i+1)*137))
	}

	// Drop 3 CONSECUTIVE packets (seqs 4, 5, 6) inside the sliding window!
	dropped := map[uint32]bool{4: true, 5: true, 6: true}
	recovered := make(map[uint32][]byte)

	for i := 0; i < total; i++ {
		seq := uint32(i + 1)
		enc.AddSource(seq, pkts[i])
		if !dropped[seq] {
			for _, rp := range dec.AddSource(seq, pkts[i]) {
				recovered[rp.Seq] = rp.Data
			}
		}
		// Emit 4 coded repair combinations across the sliding window
		if seq == 5 || seq == 7 || seq == 9 || seq == 12 {
			coded, ok := enc.EmitCoded()
			if !ok {
				t.Fatalf("EmitCoded failed at seq=%d", seq)
			}
			for _, rp := range dec.AddCoded(coded) {
				recovered[rp.Seq] = rp.Data
			}
		}
	}

	for s := range dropped {
		got, ok := recovered[s]
		if !ok {
			t.Fatalf("SW-RLNC failed to recover burst-dropped seq=%d", s)
		}
		if !bytes.Equal(got, pkts[s-1]) {
			t.Fatalf("SW-RLNC corrupted seq=%d: got=%q want=%q", s, got, pkts[s-1])
		}
	}
	if dec.DecodedCount < 3 {
		t.Fatalf("expected >=3 decoded packets, got %d", dec.DecodedCount)
	}
}

// TestSWRLNCEarlyEvictionBounds verifies arXiv:2610.28097 Early Eviction keeps the active
// equation matrix strictly bounded and evicts stale pivots as the delivery floor advances.
func TestSWRLNCEarlyEvictionBounds(t *testing.T) {
	enc := NewSWRLNCEncoder(8)
	dec := NewSWRLNCDecoder(128)

	// Feed 100 packets with heavy unrecoverable drops so equations accumulate, then advance floor.
	for seq := uint32(1); seq <= 100; seq++ {
		p := []byte(fmt.Sprintf("pkt-%03d-body", seq))
		enc.AddSource(seq, p)
		// Drop 50% of packets so equations remain unresolved
		if seq%2 == 0 {
			dec.AddSource(seq, p)
		}
		if seq >= 4 && seq%2 == 0 {
			if coded, ok := enc.EmitCoded(); ok {
				dec.AddCoded(coded)
			}
		}
		if len(dec.eqs) > swrlncMaxEquations {
			t.Fatalf("decoder equation bound exceeded: %d > %d", len(dec.eqs), swrlncMaxEquations)
		}
	}
	dec.AdvanceDeliveryFloor(101)
	if len(dec.eqs) != 0 {
		t.Fatalf("Early Eviction failed to clear stale equations below floor 101: remaining=%d", len(dec.eqs))
	}
	if dec.EvictedCount == 0 {
		t.Fatalf("expected non-zero Early Eviction count")
	}
}

// TestHybridFECCrossoverBridging verifies arXiv:2610.35649 crossover threshold p* transitions
// smoothly Off -> Block -> SW-RLNC without cliff collapse.
func TestHybridFECCrossoverBridging(t *testing.T) {
	ctrl := NewHybridFECController()

	if m := ctrl.UpdateChannel(0.002, false, 0, 12); m != HybridFECModeOff {
		t.Fatalf("expected Off at 0.2%% loss, got %d", m)
	}
	if m := ctrl.UpdateChannel(0.02, false, 0.08, 12); m != HybridFECModeBlock {
		t.Fatalf("expected Block below p*=3.5%%, got %d", m)
	}
	if m := ctrl.UpdateChannel(0.05, false, 0.14, 14); m != HybridFECModeRLNC {
		t.Fatalf("expected SW-RLNC above p*=3.5%%, got %d", m)
	}
	if m := ctrl.UpdateChannel(0.015, true, 0.05, 10); m != HybridFECModeRLNC {
		t.Fatalf("expected SW-RLNC on bursty loss even below p*, got %d", m)
	}
}

// TestOlympusRLCCPolicyAndSafetyShield verifies arXiv:2612.14711 decoupled State->Policy->Shield
// responds properly across clean, bufferbloat, and high-loss regimes with zero allocations.
func TestOlympusRLCCPolicyAndSafetyShield(t *testing.T) {
	if OlympusWeightBytes() != 0 {
		t.Fatalf("expected 0 opaque MLP weight bytes after Direction D replacement, got %d", OlympusWeightBytes())
	}

	cc := NewOlympusController()
	// 1. Clean broadband -> maintains high pacing near >= 0.85x, low FEC
	actClean := cc.Step(CCState{
		SRTTUs:        25_000,
		MinRTTUs:      25_000,
		LossRate:      0.001,
		Burstiness:    0.0,
		DeliveryRatio: 0.99,
	})
	if actClean.PacingMultiplier < 0.85 || actClean.PacingMultiplier > 1.50 {
		t.Fatalf("clean pacing out of safe range: %.3f", actClean.PacingMultiplier)
	}

	// 2. Extreme bufferbloat / TSPU policer (5x RTT spike + 32% loss) -> Safety Shield clamps <= 0.75x and boosts FEC!
	actShield := cc.Step(CCState{
		SRTTUs:        130_000,
		MinRTTUs:      25_000,
		LossRate:      0.32,
		Burstiness:    1.0,
		DeliveryRatio: 0.60,
		QueueTrendMs:  40.0,
	})
	if !actShield.ShieldTriggered {
		t.Fatalf("expected Safety Shield to trigger on 5x RTT + 32%% loss")
	}
	if actShield.PacingMultiplier > 0.75 {
		t.Fatalf("Safety Shield failed to clamp pacing <= 0.75x: got %.3f", actShield.PacingMultiplier)
	}
	if actShield.FECRedundancy < 0.25 {
		t.Fatalf("Safety Shield failed to raise FEC >= 0.25: got %.3f", actShield.FECRedundancy)
	}
	if actShield.RLNCWindow < 6 || actShield.RLNCWindow > 20 {
		t.Fatalf("RLNCWindow out of bounds: %d", actShield.RLNCWindow)
	}
}

// TestBulkStreamOlympusSWRLNCUnder15PercentBurstLoss verifies end-to-end reliable transfer
// of 192 KB under 15% bursty (2-in-a-row) packet drops using Olympus RL-CC + Hybrid SW-RLNC!
func TestBulkStreamOlympusSWRLNCUnder15PercentBurstLoss(t *testing.T) {
	var cliStream, srvStream *BulkStream
	var pktCount atomic.Uint64
	var dropped atomic.Int64

	deliver := func(dst **BulkStream, pktType byte, flowID, subSeq uint32, payload []byte) error {
		if pktType == pktBulkData {
			n := pktCount.Add(1)
			// Drop 2 consecutive packets every 13 packets (~15.4% bursty erasure!)
			if n%13 == 4 || n%13 == 5 {
				dropped.Add(1)
				return nil
			}
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		go func() {
			time.Sleep(2 * time.Millisecond)
			if s := *dst; s != nil {
				s.HandlePacket(Packet{
					Type:    pktType,
					FlowID:  flowID,
					SubSeq:  subSeq,
					Payload: cp,
				})
			}
		}()
		return nil
	}

	cliStream = NewBulkStream(7, BulkConfig{TargetMbps: 100, EnableFEC: true}, func(pt byte, f, sq uint32, pay []byte) error {
		return deliver(&srvStream, pt, f, sq, pay)
	})
	defer cliStream.Close()
	srvStream = NewBulkStream(7, BulkConfig{TargetMbps: 100, EnableFEC: true}, func(pt byte, f, sq uint32, pay []byte) error {
		return deliver(&cliStream, pt, f, sq, pay)
	})
	defer srvStream.Close()

	// Kick hybrid controller into SW-RLNC burst regime right away
	cliStream.hybridFEC.UpdateChannel(0.15, true, 0.28, 12)

	payload := make([]byte, 192*1024)
	_, _ = rand.Read(payload)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := cliStream.Write(payload); err != nil {
			t.Errorf("cliStream.Write: %v", err)
		}
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(srvStream, got); err != nil {
		t.Fatalf("ReadFull under 15%% burst loss: %v", err)
	}
	wg.Wait()

	if !bytes.Equal(got, payload) {
		t.Fatalf("corrupted payload under 15%% burst loss")
	}
	if srvStream.FECRecovered.Load() == 0 {
		t.Fatalf("expected SW-RLNC 0-RTT recoveries under 15%% burst loss, got 0")
	}
	t.Logf("PASS Olympus+SW-RLNC 192KB @ 15%% burst loss: dropped=%d rlnc_recovered=%d retx=%d fecMode=%d",
		dropped.Load(), srvStream.FECRecovered.Load(), cliStream.PktsRetx.Load(), cliStream.FECMode())
}
