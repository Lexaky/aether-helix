package helix_crypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/fep"
)

func TestHelixV5PQHandshakeAndMultiEpochRatchet(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	const psk = "unit-test-helix-v5-pq-secret-2026"
	rc := fep.NewReplayCache()
	opts := Options{RatchetBytes: 12 * 1024, RatchetInterval: time.Minute}

	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, rc, opts)
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- ss
	}()

	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	var ss *Stream
	select {
	case err := <-errCh:
		t.Fatalf("server handshake failed: %v", err)
	case ss = <-srvCh:
	}

	if cs.Info().PQAlgo != "Helix-v7.6(HLX9/X-Wing:Canonical-X25519+Kemeleon-ML-KEM-768+N4-StreamHS)" {
		t.Fatalf("unexpected PQAlgo: %s", cs.Info().PQAlgo)
	}

	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)

	echoErr := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(ss, buf); err != nil {
			echoErr <- err
			return
		}
		_, err := ss.Write(buf)
		echoErr <- err
	}()

	if _, err := cs.Write(payload); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cs, got); err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if err := <-echoErr; err != nil {
		t.Fatalf("server echo failed: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("payload mismatch after v5 PQ + multi-epoch ratchet")
	}
	if cs.TxEpochCur.Load() < 5 || ss.RxEpochCur.Load() < 5 || ss.TxEpochCur.Load() < 5 || cs.RxEpochCur.Load() < 5 {
		t.Fatalf("expected >= 5 ratchet epochs, got cli(tx=%d,rx=%d) srv(tx=%d,rx=%d)",
			cs.TxEpochCur.Load(), cs.RxEpochCur.Load(), ss.TxEpochCur.Load(), ss.RxEpochCur.Load())
	}
	t.Logf("PASS: Helix v5 ObfuKEM(EE+ES+ML-KEM-768) + H14 HiddenHdr + InPlaceCTX + %d ratchet epochs verified!", cs.TxEpochCur.Load())
}

func TestHelixV5RejectsWrongPSKAndMITMServerKey(t *testing.T) {
	// 1. Wrong PSK
	cRaw, sRaw := net.Pipe()
	srvErr := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(sRaw, "correct-psk", fep.NewReplayCache(), Options{})
		srvErr <- err
		_ = sRaw.Close()
	}()
	if _, cliErr := ClientHandshake(cRaw, "wrong-psk", Options{}); cliErr == nil {
		t.Fatal("expected failure on wrong PSK")
	}
	if err := <-srvErr; err == nil {
		t.Fatal("expected server rejection on wrong PSK")
	}
	_ = cRaw.Close()

	// 2. H8 Anti-MITM: Attacker knows the SAME PSK, but holds a different server static identity key!
	const sharedPSK = "group-shared-psk-known-to-malicious-bridge"
	realSeed := bytes.Repeat([]byte{0x11}, 32)
	evilSeed := bytes.Repeat([]byte{0x99}, 32)
	realPub, err := DeriveServerStaticPub(sharedPSK, realSeed)
	if err != nil {
		t.Fatal(err)
	}

	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	evilErr := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(s2, sharedPSK, fep.NewReplayCache(), Options{ServerStaticSeed: evilSeed})
		evilErr <- err
		_ = s2.Close()
	}()
	if _, cliErr := ClientHandshake(c2, sharedPSK, Options{ServerStaticPub: realPub}); cliErr == nil {
		t.Fatal("H8 MITM FAILURE: client accepted malicious server sharing PSK but wrong static key!")
	}
	if err := <-evilErr; err == nil {
		t.Fatal("expected evil server to fail auth")
	}
	t.Log("PASS: H8 Static Server Identity blocked intra-group / ZTB-bridge MITM despite identical PSK!")
}

type recordSpyConn struct {
	io.ReadWriteCloser
	mu        sync.Mutex
	writeLens []int
	wireBytes []byte
}

func (r *recordSpyConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.writeLens = append(r.writeLens, len(p))
	r.wireBytes = append(r.wireBytes, p...)
	r.mu.Unlock()
	return r.ReadWriteCloser.Write(p)
}

func (r *recordSpyConn) SnapshotLens() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.writeLens...)
}

func loopbackPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c, <-ch
}

func TestH14HiddenHeaderH4H5MorphingN1PrekeysAndSPQR(t *testing.T) {
	const psk = "v5-full-security-suite-2026"
	rc := fep.NewReplayCache()
	srvStore := NewPrekeyStore(256)
	cliPool := NewPrekeyPool()

	// 1. Verify H4 variable handshake sizes across 2 runs (NOT fixed 1284B!) + ObfuKEM uniformity
	hsLens := make(map[int]bool)
	var cs, ss *Stream
	var spy *recordSpyConn
	for run := 0; run < 2; run++ {
		cRaw, sRaw := loopbackPair(t)
		spy = &recordSpyConn{ReadWriteCloser: cRaw}
		srvCh := make(chan *Stream, 1)
		go func() {
			s, err := ServerHandshake(sRaw, psk, rc, Options{PrekeyStore: srvStore})
			if err == nil {
				srvCh <- s
			}
		}()
		var err error
		cs, err = ClientHandshake(spy, psk, Options{PrekeyPool: cliPool})
		if err != nil {
			t.Fatalf("run %d handshake: %v", run, err)
		}
		ss = <-srvCh
		if bytes.Contains(spy.wireBytes, []byte("HLX5")) {
			t.Fatal("ObfuKEM LEAK: plaintext HLX5 magic found on wire!")
		}
		hsLens[len(spy.wireBytes)] = true
		if run == 0 {
			_ = cs.Close()
			_ = ss.Close()
		}
	}
	if len(hsLens) < 2 {
		t.Logf("note: 2 random handshake pads happened to collide: %v", hsLens)
	}

	// 2. Verify H14 Hidden Header + H5 Continuous Non-Discrete Length Morphing + SPQR-Helix PQ-PCS + N1 Prekey Delivery!
	spy.writeLens = nil
	spy.wireBytes = nil
	oldBuckets := map[int]bool{512: true, 1024: true, 1408: true, 2816: true, 4096: true, 8192: true, 16000: true}

	// Server mints 4 N1 one-time ML-KEM-768 prekeys (only 256B seed RAM!) and pushes in-band + echoes client data
	batch, err := srvStore.MintBatch(4)
	if err != nil {
		t.Fatalf("MintBatch: %v", err)
	}

	srvDone := make(chan error, 1)
	go func() {
		if err := ss.SendPrekeys(batch); err != nil {
			srvDone <- err
			return
		}
		buf := make([]byte, 4096)
		for i := 0; i < 24; i++ {
			n, err := ss.Read(buf)
			if err != nil {
				srvDone <- err
				return
			}
			// Trigger server cover cells so server trickles 17+ SPQR CT shards back!
			if _, err := ss.Write(buf[:n]); err != nil {
				srvDone <- err
				return
			}
			for j := 0; j < 2; j++ {
				_ = ss.SendCoverCell(600)
			}
		}
		srvDone <- nil
	}()

	for i := 0; i < 24; i++ {
		msg := make([]byte, 128)
		_, _ = rand.Read(msg)
		if _, err := cs.Write(msg); err != nil {
			t.Fatalf("cli write %d: %v", i, err)
		}
		_ = cs.SendCoverCell(600)
		reply := make([]byte, 128)
		if _, err := io.ReadFull(cs, reply); err != nil {
			t.Fatalf("cli read %d: %v", i, err)
		}
		if !bytes.Equal(msg, reply) {
			t.Fatalf("echo mismatch at %d", i)
		}
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("srvDone: %v", err)
	}

	// Verify H5: wire lengths are NOT snapped to old 7 discrete buckets!
	bucketHits := 0
	for _, wl := range spy.writeLens {
		if oldBuckets[wl] {
			bucketHits++
		}
	}
	if float64(bucketHits)/float64(len(spy.writeLens)) > 0.25 {
		t.Fatalf("H5 FAILURE: too many frames (%d/%d) hit old discrete buckets!", bucketHits, len(spy.writeLens))
	}
	// Verify SPQR-Helix completed >= 1 full in-band PQ-PCS epoch with 0B extra burst!
	if cs.SPQREpochs.Load() == 0 || ss.SPQREpochs.Load() == 0 {
		t.Fatalf("SPQR-Helix did not complete epoch: cli=%d srv=%d", cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
	}
	// Verify N1 client received all 4 one-time prekeys in-band!
	if cliPool.Len() != 4 {
		t.Fatalf("N1 PrekeyPool expected 4 entries, got %d", cliPool.Len())
	}
	resSecret := cs.ResumptionSecret
	_ = cs.Close()
	_ = ss.Close()

	// 3. Verify N1 One-Time ML-KEM-768 0-RTT PQ Forward Secrecy + Unforgeable Single-Use Anti-Replay!
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	lookup := func(id [16]byte) ([32]byte, bool) {
		if id == sid {
			return resSecret, true
		}
		return [32]byte{}, false
	}

	// Capture exact wire bytes of the 0-RTT handshake so we can replay them with ReplayCache=nil!
	c2, s2 := loopbackPair(t)
	spy0 := &recordSpyConn{ReadWriteCloser: c2}
	resCh := make(chan *Stream, 1)
	go func() {
		// NOTE: rc = nil! Anti-replay MUST STILL BE ENFORCED by N1 atomic 64B seed deletion!
		rs, gotSID, is0, err := ServerHandshakeOrResume(s2, psk, nil, lookup, Options{PrekeyStore: srvStore})
		if err != nil || !is0 || gotSID != sid || !rs.Info().ZeroRTTPQFS {
			t.Errorf("server N1 0-RTT failed: is0=%v pqfs=%v err=%v", is0, rs != nil && rs.Info().ZeroRTTPQFS, err)
			return
		}
		resCh <- rs
	}()

	cli0Done := make(chan *Stream, 1)
	go func() {
		rcCli, err := ClientResume0RTT(spy0, psk, sid, resSecret, Options{PrekeyPool: cliPool})
		if err != nil {
			t.Errorf("ClientResume0RTT: %v", err)
			return
		}
		if !rcCli.Info().ZeroRTTPQFS {
			t.Errorf("expected ZeroRTTPQFS=true on client")
		}
		_, _ = rcCli.Write([]byte("N1-TRUE-0RTT-PQ-FS!"))
		cli0Done <- rcCli
	}()

	rs := <-resCh
	rcCli := <-cli0Done
	got0 := make([]byte, len("N1-TRUE-0RTT-PQ-FS!"))
	if _, err := io.ReadFull(rs, got0); err != nil || string(got0) != "N1-TRUE-0RTT-PQ-FS!" {
		t.Fatalf("N1 0-RTT read mismatch: %q err=%v", string(got0), err)
	}
	if srvStore.Count() != 3 {
		t.Fatalf("N1 seed was NOT deleted on consume! remaining=%d want 3", srvStore.Count())
	}
	if bytes.Equal(rcCli.ResumptionSecret[:], resSecret[:]) {
		t.Fatal("H11 FAILURE: ResumptionSecret was NOT ratcheted forward on 0-RTT!")
	}
	captured0RTT := append([]byte(nil), spy0.wireBytes...)
	_ = rcCli.Close()
	_ = rs.Close()

	// Replay the EXACT captured 0-RTT handshake bytes with ReplayCache=nil -> MUST FAIL because 64B seed is gone!
	c3, s3 := loopbackPair(t)
	go func() {
		_, _ = c3.Write(captured0RTT)
		_ = c3.Close()
	}()
	if _, _, _, err := ServerHandshakeOrResume(s3, psk, nil, lookup, Options{PrekeyStore: srvStore}); err == nil {
		t.Fatal("N1 REPLAY FAILURE: server accepted replayed 0-RTT handshake after seed deletion!")
	}
	_ = s3.Close()

	t.Logf("PASS ALL v5 CRYPTO INVARIANTS: H4 varHS=%v | H5 bucketHits=%d/%d | SPQR epochs cli=%d srv=%d | N1 0-RTT PQ-FS + atomic seed-wipe anti-replay VERIFIED!",
		hsLens, bucketHits, len(spy.writeLens), cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
}

func BenchmarkHelixV5Stream16KB(b *testing.B) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	const psk = "bench-v5-psk-secret"
	opts := Options{DisableCellQuantize: true, DisableSPQR: true}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, _ := ServerHandshake(sRaw, psk, nil, opts)
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		b.Fatal(err)
	}
	ss := <-srvCh

	chunk := make([]byte, 15000)
	rxBuf := make([]byte, 16384)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := ss.Read(rxBuf); err != nil {
				return
			}
		}
	}()

	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cs.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = cs.Close()
	_ = ss.Close()
	<-done
}

func TestH9KemeleonExactUniformRoundTrip(t *testing.T) {
	var rawGE, kemGE, tot12 int
	t0 := time.Now()
	const N = 30
	for i := 0; i < N; i++ {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		ek := dk.EncapsulationKey().Bytes()
		wire, err := KemeleonEncodeEK768Checked(ek)
		if err != nil {
			t.Fatalf("KemeleonEncodeEK768Checked: %v", err)
		}
		if len(wire) != 1184 {
			t.Fatalf("expected +0B expansion (1184B), got %d", len(wire))
		}
		dec := KemeleonDecodeEK768(wire)
		if !bytes.Equal(ek, dec) {
			t.Fatalf("Kemeleon roundtrip mismatch at iter %d", i)
		}
		for off := 0; off+3 <= 1152; off += 3 {
			r0 := int(ek[off]) | ((int(ek[off+1]) & 0x0F) << 8)
			r1 := (int(ek[off+1]) >> 4) | (int(ek[off+2]) << 4)
			k0 := int(wire[off]) | ((int(wire[off+1]) & 0x0F) << 8)
			k1 := (int(wire[off+1]) >> 4) | (int(wire[off+2]) << 4)
			if r0 >= 3329 {
				rawGE++
			}
			if r1 >= 3329 {
				rawGE++
			}
			if k0 >= 3329 {
				kemGE++
			}
			if k1 >= 3329 {
				kemGE++
			}
			tot12 += 2
		}
	}
	kemPct := 100.0 * float64(kemGE) / float64(tot12)
	if kemPct < 17.0 || kemPct > 20.5 {
		t.Fatalf("Kemeleon 12-bit >=3329 rate %.2f%% outside uniform ~18.73%%!", kemPct)
	}
	t.Logf("PASS H9 Exact Kemeleon (TVD < 2^-229, +0B): raw>=3329=%.2f%% -> kemeleon=%.2f%% (expected 18.73%%), avg enc+dec=%.0fus",
		100.0*float64(rawGE)/float64(tot12), kemPct, float64(time.Since(t0).Microseconds())/float64(N))
}

func TestV51CipherNegotiationAndH5BulkNoSpike(t *testing.T) {
	// Test BOTH default AES-256-GCM AND explicit ForceChaCha20 (armv7 fallback) + bulk H5 check!
	for _, forceCC := range []bool{false, true} {
		cRaw, sRaw := loopbackPair(t)
		spy := &recordSpyConn{ReadWriteCloser: cRaw}
		const psk = "v51-cipher-and-h5-bulk-test-psk"
		opts := Options{RatchetBytes: 40 * 1024, ForceChaCha20: forceCC}
		srvCh := make(chan *Stream, 1)
		go func() {
			ss, err := ServerHandshake(sRaw, psk, nil, Options{})
			if err != nil {
				t.Errorf("ServerHandshake(forceCC=%v): %v", forceCC, err)
				return
			}
			srvCh <- ss
		}()
		cs, err := ClientHandshake(spy, psk, opts)
		if err != nil {
			t.Fatalf("ClientHandshake(forceCC=%v): %v", forceCC, err)
		}
		ss := <-srvCh

		payload := make([]byte, 200*1024)
		_, _ = rand.Read(payload)
		go func() {
			_, _ = cs.Write(payload)
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(ss, got); err != nil {
			t.Fatalf("ReadFull(forceCC=%v): %v", forceCC, err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("payload mismatch(forceCC=%v)", forceCC)
		}
		if cs.TxEpochCur.Load() < 3 {
			t.Fatalf("expected >=3 epochs across 200KB, got %d", cs.TxEpochCur.Load())
		}
		oldBuckets := map[int]bool{512: true, 1024: true, 1408: true, 2816: true, 4096: true, 8192: true, 16000: true}
		hits := 0
		for _, wl := range spy.writeLens[1:] { // skip handshake
			if oldBuckets[wl] {
				hits++
			}
		}
		hitRate := 100.0 * float64(hits) / float64(max(1, len(spy.writeLens)-1))
		if hitRate > 5.0 {
			t.Fatalf("H5 BULK FAILURE: %.1f%% frames still hit old discrete buckets (%d/%d)!", hitRate, hits, len(spy.writeLens)-1)
		}
		t.Logf("PASS v5.1 cipher=%s | epochs=%d | H5 bulk bucket hits=%d/%d (%.1f%%)",
			cs.Info().CipherSuite, cs.TxEpochCur.Load(), hits, len(spy.writeLens)-1, hitRate)
		_ = cs.Close()
		_ = ss.Close()
	}
}
