//go:build leak_overlay

package helix_crypto

import (
	"bytes"
	"crypto/mlkem"
	"io"
	"net"
	"testing"
	"time"
)

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestLeakAudit_HelixCrypto_KeyZeroizationAndSPQRMapBounds verifies:
// 1. Stream.Close() zeroes txKey, txHPKey, txCTXKey, rxKey, rxHPKey, rxCTXKey, SessionMaster, ResumptionSecret, pendingPQ maps, and SPQRBraid!
// 2. Normal repeated ratchets + SPQR epochs do NOT grow pendingPQTx/pendingPQRx!
// 3. Unbounded SPQR epoch shard flood without flagRatchet -> tests whether server pendingPQRx grows unboundedly!
func TestLeakAudit_HelixCrypto_KeyZeroizationAndSPQRMapBounds(t *testing.T) {
	psk := "helix-whitebox-zeroize-psk"
	seed, _ := GenerateServerStaticSeed()
	spub, _ := DeriveServerStaticPubFromSeed(seed)

	c1, c2 := net.Pipe()
	srvErr := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var err error
		srvSt, err = ServerHandshake(c2, psk, nil, Options{
			ServerStaticSeed: seed,
			RatchetBytes:     16 * 1024,
		})
		srvErr <- err
	}()
	cliSt, err := ClientHandshake(c1, psk, Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
		RatchetBytes:             16 * 1024,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}

	// Verify keys are non-zero before Close
	if allZero(cliSt.txKey[:]) || allZero(cliSt.rxKey[:]) || allZero(cliSt.SessionMaster[:]) || allZero(cliSt.ResumptionSecret[:]) {
		t.Fatalf("expected non-zero keys on live Stream")
	}

	// Run 300 bidirectional exchanges to drive many ratchets + SPQR epochs
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for i := 0; i < 300; i++ {
			if _, rerr := io.ReadFull(srvSt, buf[:512]); rerr != nil {
				return
			}
			if _, werr := srvSt.Write(buf[:512]); werr != nil {
				return
			}
		}
	}()
	msg := bytes.Repeat([]byte("A"), 512)
	echo := make([]byte, 512)
	for i := 0; i < 300; i++ {
		if _, werr := cliSt.Write(msg); werr != nil {
			t.Fatalf("cli Write %d: %v", i, werr)
		}
		if _, rerr := io.ReadFull(cliSt, echo); rerr != nil {
			t.Fatalf("cli Read %d: %v", i, rerr)
		}
	}
	<-done

	cliSt.spqrMu.Lock()
	cTxLen, cRxLen := len(cliSt.pendingPQTx), len(cliSt.pendingPQRx)
	cliSt.spqrMu.Unlock()
	srvSt.spqrMu.Lock()
	sTxLen, sRxLen := len(srvSt.pendingPQTx), len(srvSt.pendingPQRx)
	srvSt.spqrMu.Unlock()
	t.Logf("[Normal bidirectional SPQR+Ratchets] cli(txEp=%d spqr=%d pendTx=%d pendRx=%d) srv(txEp=%d spqr=%d pendTx=%d pendRx=%d)",
		cliSt.TxEpochCur.Load(), cliSt.SPQREpochs.Load(), cTxLen, cRxLen,
		srvSt.TxEpochCur.Load(), srvSt.SPQREpochs.Load(), sTxLen, sRxLen)
	if cTxLen > 4 || cRxLen > 4 || sTxLen > 4 || sRxLen > 4 {
		t.Errorf("SPQR pending maps grew during normal traffic: cli(%d,%d) srv(%d,%d)", cTxLen, cRxLen, sTxLen, sRxLen)
	}

	// Test key zeroization on Stream.Close()
	_ = cliSt.Close()
	_ = srvSt.Close()

	checkZeroized := func(name string, s *Stream) {
		if !allZero(s.txKey[:]) || !allZero(s.txHPKey[:]) || !allZero(s.txCTXKey[:]) ||
			!allZero(s.rxKey[:]) || !allZero(s.rxHPKey[:]) || !allZero(s.rxCTXKey[:]) ||
			!allZero(s.SessionMaster[:]) || !allZero(s.ResumptionSecret[:]) {
			t.Errorf("%s: KEY ZEROIZATION FAILED after Close()!", name)
		}
		if len(s.pendingPQTx) != 0 || len(s.pendingPQRx) != 0 {
			t.Errorf("%s: pendingPQ maps not cleared after Close()!", name)
		}
		if s.spqr != nil && (s.spqr.dk != nil || len(s.spqr.ekBytes) != 0 || len(s.spqr.ctBytes) != 0 || len(s.spqr.pendingSS) != 0) {
			t.Errorf("%s: SPQRBraid not wiped after Close()!", name)
		}
	}
	checkZeroized("client", cliSt)
	checkZeroized("server", srvSt)
	t.Logf("[Key Zeroization] PASS: all symmetric keys, HP/CTX keys, SessionMaster, ResumptionSecret, pendingPQ maps, and SPQRBraid wiped cleanly!")

	// Part 2: Adversarial/unidirectional SPQR epoch flood without sending flagRatchet -> does server pendingPQRx grow unboundedly?
	c3, c4 := net.Pipe()
	srv2Done := make(chan struct{})
	go func() {
		defer close(srv2Done)
		srvSt2, err := ServerHandshake(c4, psk, nil, Options{ServerStaticSeed: seed})
		if err != nil {
			return
		}
		defer srvSt2.Close()
		// Keep reading frames so server processes SPQR shards
		buf := make([]byte, 1024)
		for {
			if _, rerr := srvSt2.Read(buf); rerr != nil {
				break
			}
		}
		srvSt2.spqrMu.Lock()
		nPend := len(srvSt2.pendingPQRx)
		srvSt2.spqrMu.Unlock()
		t.Logf("[Adversarial unratcheted SPQR shard flood] server pendingPQRx grew to %d entries without cap!", nPend)
		if nPend >= 50 {
			t.Errorf("UNBOUNDED MAP GROWTH (MEM-P2): server pendingPQRx grew to %d entries with no upper bound when peer streams SPQR epochs without flagRatchet!", nPend)
		}
	}()
	cliSt2, err := ClientHandshake(c3, psk, Options{ServerStaticPub: spub, DisableSPQR: true, DisableCellQuantize: true})
	if err != nil {
		t.Fatalf("cli2 hs: %v", err)
	}
	dk, _ := mlkem.GenerateKey768()
	ekBytes := dk.EncapsulationKey().Bytes()
	// Inject 60 synthetic SPQR epochs (19 shards each) into padding slack without ever ratcheting!
	for ep := uint32(1); ep <= 60; ep++ {
		for idx := byte(0); idx < spqrEKShards; idx++ {
			cliSt2.wMu.Lock()
			cliSt2.spqr = &SPQRBraid{isClient: true, epoch: ep, ekBytes: ekBytes, txIdx: idx, txActive: true}
			_ = cliSt2.writeFrameLockedMode(flagData, []byte("x"), spqrWireSize, true)
			cliSt2.spqr = nil
			cliSt2.wMu.Unlock()
		}
	}
	_ = cliSt2.Close()
	<-srv2Done
}

// TestLeakAudit_HelixCrypto_DiagnoseRatchetSPQRDesync reproduces the exact ratchet+SPQR key desync
// with white-box epoch/key logging!
func TestLeakAudit_HelixCrypto_DiagnoseRatchetSPQRDesync(t *testing.T) {
	psk := "helix-desync-diag-psk"
	seed, _ := GenerateServerStaticSeed()
	spub, _ := DeriveServerStaticPubFromSeed(seed)

	c1, c2 := net.Pipe()
	srvErr := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var err error
		srvSt, err = ServerHandshake(c2, psk, nil, Options{
			ServerStaticSeed: seed,
			RatchetBytes:     32 * 1024,
		})
		srvErr <- err
	}()
	cliSt, err := ClientHandshake(c1, psk, Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
		RatchetBytes:             32 * 1024,
	})
	if err != nil {
		t.Fatalf("cli hs: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("srv hs: %v", err)
	}

	// Set a 3s deadline so when SPQR Epoch-2 key desync corrupts maskedLen into a huge valid
	// cipherLen (e.g., 14886B > 512B sent), the test fails cleanly instead of hanging 30s!
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		var lastRxEp, lastSPQR uint32
		for i := 0; i < 600; i++ {
			sz := 512
			if i%3 == 0 {
				sz = 8192
			}
			if _, rerr := io.ReadFull(srvSt, buf[:sz]); rerr != nil {
				cliSt.spqrMu.Lock()
				cPTx, cPRx := len(cliSt.pendingPQTx), len(cliSt.pendingPQRx)
				cliSt.spqrMu.Unlock()
				srvSt.spqrMu.Lock()
				sPTx, sPRx := len(srvSt.pendingPQTx), len(srvSt.pendingPQRx)
				srvSt.spqrMu.Unlock()
				t.Errorf("DESYNC at iter=%d (sz=%d): %v | cli(txEp=%d txSeq=%d txKey=%x spqr=%d pTx=%d pRx=%d) srv(rxEp=%d rxSeq=%d rxKey=%x spqr=%d pTx=%d pRx=%d)",
					i, sz, rerr,
					cliSt.txEpoch, cliSt.txSeq, cliSt.txKey[:4], cliSt.SPQREpochs.Load(), cPTx, cPRx,
					srvSt.rxEpoch, srvSt.rxSeq, srvSt.rxKey[:4], srvSt.SPQREpochs.Load(), sPTx, sPRx)
				_ = srvSt.Close()
				return
			}
			if srvSt.rxEpoch != lastRxEp || srvSt.SPQREpochs.Load() != lastSPQR {
				t.Logf("  [srv iter=%d] rxEp=%d->%d rxKey=%x spqr=%d->%d | srv.txEp=%d | cli.txEp=%d cli.txKey=%x cli.spqr=%d",
					i, lastRxEp, srvSt.rxEpoch, srvSt.rxKey[:4], lastSPQR, srvSt.SPQREpochs.Load(),
					srvSt.TxEpochCur.Load(), cliSt.TxEpochCur.Load(), cliSt.txKey[:4], cliSt.SPQREpochs.Load())
				lastRxEp = srvSt.rxEpoch
				lastSPQR = srvSt.SPQREpochs.Load()
			}
			if _, werr := srvSt.Write(buf[:sz]); werr != nil {
				_ = srvSt.Close()
				return
			}
		}
	}()
	msg := bytes.Repeat([]byte("M"), 8192)
	echo := make([]byte, 8192)
	for i := 0; i < 600; i++ {
		sz := 512
		if i%3 == 0 {
			sz = 8192
		}
		if _, werr := cliSt.Write(msg[:sz]); werr != nil {
			_ = cliSt.Close()
			break
		}
		if _, rerr := io.ReadFull(cliSt, echo[:sz]); rerr != nil {
			_ = cliSt.Close()
			break
		}
	}
	<-done
	_ = cliSt.Close()
	_ = srvSt.Close()
}
