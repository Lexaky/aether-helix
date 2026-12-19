package udpsidecar

import (
	"bytes"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWireLWOMaskingReplayAndTamper(t *testing.T) {
	var master, spub [32]byte
	var sid [16]byte
	_, _ = rand.Read(master[:])
	_, _ = rand.Read(spub[:])
	_, _ = rand.Read(sid[:])

	obfs := DeriveObfsSeed(spub[:], "")
	sk, err := DeriveSessionKeys(master, sid, obfs)
	if err != nil {
		t.Fatalf("DeriveSessionKeys: %v", err)
	}

	wire, err := SealPacket(nil, sk, true, 42, pktDatagram, 7, 99, []byte("voice-frame"), true)
	if err != nil {
		t.Fatalf("SealPacket: %v", err)
	}
	if (wire[0] & 0xC0) != 0x40 {
		t.Fatalf("expected QUIC short-header mimic byte 0x40..0x7F, got 0x%02x", wire[0])
	}
	if bytes.Contains(wire, sk.Token[:]) {
		t.Fatalf("raw session token leaked in plaintext on UDP wire!")
	}

	tok, seq, ok := UnmaskHeader(obfs, wire)
	if !ok || tok != sk.Token || seq != 42 {
		t.Fatalf("UnmaskHeader failed: ok=%v seq=%d", ok, seq)
	}
	pkt, err := OpenPacket(sk, true, seq, wire)
	if err != nil {
		t.Fatalf("OpenPacket: %v", err)
	}
	if pkt.Type != pktDatagram || pkt.FlowID != 7 || pkt.SubSeq != 99 || string(pkt.Payload) != "voice-frame" {
		t.Fatalf("unexpected decoded packet: %+v", pkt)
	}

	// Tamper 1 bit in LWO header -> AAD must reject!
	bad := append([]byte(nil), wire...)
	bad[2] ^= 0x80
	if _, err := OpenPacket(sk, true, seq, bad); err == nil {
		t.Fatalf("tampered LWO header unexpectedly passed AEAD")
	}

	// Sliding anti-replay window check (128-packet window)
	var rw replayWindow
	if !rw.CheckAndAccept(1) || rw.CheckAndAccept(1) {
		t.Fatalf("replay window failed basic duplicate check")
	}
	if !rw.CheckAndAccept(100) || !rw.CheckAndAccept(50) || rw.CheckAndAccept(50) {
		t.Fatalf("replay window failed out-of-order check")
	}
	if !rw.CheckAndAccept(250) || rw.CheckAndAccept(100) {
		t.Fatalf("replay window failed eviction beyond 128 packets")
	}
}

func TestGF256FECRecoveryZeroRTT(t *testing.T) {
	enc := newFECEncoder(4)
	dec := newFECDecoder(64)

	pkts := [][]byte{
		[]byte("opus-packet-001-hello"),
		[]byte("opus-packet-002-LOST-IN-TRANSIT-ON-LTE!!"),
		[]byte("opus-packet-003-short"),
		[]byte("opus-packet-004-final-frame"),
	}
	var parity []byte
	for i, p := range pkts {
		_, par, ready := enc.AddData(uint32(10+i), p)
		if ready {
			parity = par
		}
		// Simulate dropping packet #1 (subSeq=11)
		if i != 1 {
			dec.RecordData(uint32(10+i), p)
		}
	}
	if len(parity) == 0 {
		t.Fatalf("expected parity shard after K=4 packets")
	}
	seq, recovered, ok := dec.Recover(parity)
	if !ok || seq != 11 || !bytes.Equal(recovered, pkts[1]) {
		t.Fatalf("GF(2^8) recovery failed: ok=%v seq=%d got=%q want=%q", ok, seq, string(recovered), string(pkts[1]))
	}
}

// TestBrutalBulkStreamUnder10PercentLoss proves Mode 2 (Brutal CC + SACK + GF(2^8) FEC)
// delivers 256 KB losslessly and in-order across a 10% packet-dropping channel while compensating rate!
func TestBrutalBulkStreamUnder10PercentLoss(t *testing.T) {
	var cliStream, srvStream *BulkStream
	var dropCounter atomic.Uint64
	var droppedTotal atomic.Int64

	var wg sync.WaitGroup
	deliver := func(dst **BulkStream, pktType byte, flowID, subSeq uint32, payload []byte) error {
		// Drop ~10% of data packets deterministically (every 10th data packet) to test FEC + SACK + Brutal!
		if pktType == pktBulkData && dropCounter.Add(1)%10 == 3 {
			droppedTotal.Add(1)
			return nil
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

	cliStream = NewBulkStream(1, BulkConfig{TargetMbps: 100, EnableFEC: true}, func(pt byte, f, sq uint32, pay []byte) error {
		return deliver(&srvStream, pt, f, sq, pay)
	})
	defer cliStream.Close()
	srvStream = NewBulkStream(1, BulkConfig{TargetMbps: 100, EnableFEC: true}, func(pt byte, f, sq uint32, pay []byte) error {
		return deliver(&cliStream, pt, f, sq, pay)
	})
	defer srvStream.Close()

	// Seed 10% loss feedback initially to exercise proactive FEC + Brutal rate multiplier immediately.
	cliStream.lossPermille.Store(100)
	if cliStream.EffectiveRateBps() <= cliStream.targetBps {
		t.Fatalf("expected Brutal rate compensation > targetBps under 10%% loss, got %.0f <= %.0f",
			cliStream.EffectiveRateBps(), cliStream.targetBps)
	}

	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := cliStream.Write(payload); err != nil {
			t.Errorf("cliStream.Write: %v", err)
		}
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(srvStream, got); err != nil {
		t.Fatalf("srvStream ReadFull under 10%% loss: %v", err)
	}
	wg.Wait()

	if !bytes.Equal(got, payload) {
		t.Fatalf("corrupted bulk stream bytes under 10%% loss")
	}
	if droppedTotal.Load() < 10 {
		t.Fatalf("expected >=10 simulated packet drops, got %d", droppedTotal.Load())
	}
	t.Logf("PASS Brutal BulkStream 256KB @ 10%% loss: dropped=%d retx=%d fec_recovered=%d effRate=%.1fMB/s",
		droppedTotal.Load(), cliStream.PktsRetx.Load(), srvStream.FECRecovered.Load(), cliStream.EffectiveRateBps()/(1024*1024))
}
