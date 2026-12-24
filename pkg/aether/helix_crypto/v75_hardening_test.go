package helix_crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/fep"
)

func TestM19ComputeAttachTagLengthPrefixedAndChannelBinding(t *testing.T) {
	var master [32]byte
	var sid [16]byte
	nonce := make([]byte, 32)
	cb := make([]byte, 32)
	_, _ = rand.Read(master[:])
	_, _ = rand.Read(sid[:])
	_, _ = rand.Read(nonce)
	_, _ = rand.Read(cb)

	tag1 := ComputeAttachTag(master, sid, nonce, cb)
	tag2 := ComputeAttachTag(master, sid, nonce, cb)
	if tag1 != tag2 || tag1 == ([32]byte{}) {
		t.Fatal("ComputeAttachTag not deterministic or zero")
	}

	// Changing any input (master, sid, nonce, cb) MUST yield a different tag
	badMaster := master
	badMaster[0] ^= 0x01
	if ComputeAttachTag(badMaster, sid, nonce, cb) == tag1 {
		t.Fatal("ComputeAttachTag insensitive to sessionMaster")
	}
	badSID := sid
	badSID[15] ^= 0x80
	if ComputeAttachTag(master, badSID, nonce, cb) == tag1 {
		t.Fatal("ComputeAttachTag insensitive to sid")
	}
	badNonce := append([]byte(nil), nonce...)
	badNonce[0] ^= 0x04
	if ComputeAttachTag(master, sid, badNonce, cb) == tag1 {
		t.Fatal("ComputeAttachTag insensitive to cliNonce")
	}
	if ComputeAttachTag(master, sid, nonce, nil) == tag1 {
		t.Fatal("ComputeAttachTag insensitive to cb")
	}
	// Empty vs nil cb must canonicalize identically
	if ComputeAttachTag(master, sid, nonce, nil) != ComputeAttachTag(master, sid, nonce, []byte{}) {
		t.Fatal("ComputeAttachTag nil vs empty cb mismatch")
	}

	// Verify blake3KeyedLenPrefixed injectivity: ("ab", "c") != ("a", "bc")
	h1 := blake3KeyedLenPrefixed(master[:], "dom", []byte("ab"), []byte("c"))
	h2 := blake3KeyedLenPrefixed(master[:], "dom", []byte("a"), []byte("bc"))
	if h1 == h2 {
		t.Fatal("blake3KeyedLenPrefixed failed injectivity test")
	}
	h3 := blake3KeyedLenPrefixed(master[:], "dom", []byte("abc"))
	if h1 == h3 {
		t.Fatal("blake3KeyedLenPrefixed failed arity separation test")
	}
}

func TestM20SPQRv2SessionSecretRatchetEpochMACAndPCSDeadline(t *testing.T) {
	const psk = "m20-spqr-v2-session-ratchet-epoch-mac-psk"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	spub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	// Part 1: Verify completed SPQR epoch mixes ss_epoch into BOTH SessionMaster and
	// ResumptionSecret in lockstep on client & server, and 0-RTT works with the new ResumptionSecret!
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, herr := ServerHandshake(sRaw, psk, fep.NewReplayCache(), Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
		})
		if herr != nil {
			errCh <- herr
			return
		}
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cRaw, psk, Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	var ss *Stream
	select {
	case ss = <-srvCh:
	case herr := <-errCh:
		t.Fatalf("ServerHandshake: %v", herr)
	}
	defer cs.Close()
	defer ss.Close()

	initCliMaster := cs.GetSessionMaster()
	initSrvMaster := ss.GetSessionMaster()
	initCliRes := cs.GetResumptionSecret()
	initSrvRes := ss.GetResumptionSecret()
	if initCliMaster != initSrvMaster || initCliRes != initSrvRes {
		t.Fatal("initial SessionMaster/ResumptionSecret mismatch")
	}

	srvDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		for i := 0; i < 40; i++ {
			n, rerr := ss.Read(buf)
			if rerr != nil {
				srvDone <- rerr
				return
			}
			if _, werr := ss.Write(buf[:n]); werr != nil {
				srvDone <- werr
				return
			}
			_ = ss.SendCoverCell(400)
		}
		// Read one final sync byte so any trailing client ratchet is processed before comparison.
		if _, rerr := io.ReadFull(ss, buf[:1]); rerr != nil {
			srvDone <- rerr
			return
		}
		srvDone <- nil
	}()

	msg := bytes.Repeat([]byte("spqr-v2!"), 16)
	reply := make([]byte, len(msg))
	for i := 0; i < 40; i++ {
		if _, werr := cs.Write(msg); werr != nil {
			t.Fatalf("cli write %d: %v", i, werr)
		}
		_ = cs.SendCoverCell(400)
		if _, rerr := io.ReadFull(cs, reply); rerr != nil {
			t.Fatalf("cli read %d: %v", i, rerr)
		}
	}
	if _, werr := cs.Write([]byte{0x7F}); werr != nil {
		t.Fatalf("final sync write: %v", werr)
	}
	if serr := <-srvDone; serr != nil {
		t.Fatalf("srv echo failed: %v", serr)
	}

	if cs.SPQREpochs.Load() == 0 || ss.SPQREpochs.Load() == 0 {
		t.Fatalf("expected >=1 SPQR v2 epoch, got cli=%d srv=%d", cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
	}
	postCliMaster := cs.GetSessionMaster()
	postSrvMaster := ss.GetSessionMaster()
	postCliRes := cs.GetResumptionSecret()
	postSrvRes := ss.GetResumptionSecret()
	if postCliMaster == initCliMaster || postCliRes == initCliRes {
		t.Fatal("M-20 FAILURE: SPQR v2 did NOT mix ss_epoch into SessionMaster and ResumptionSecret!")
	}
	if postCliMaster != postSrvMaster {
		t.Fatalf("M-20 FAILURE: post-SPQR SessionMaster diverged between client and server!")
	}
	if postCliRes != postSrvRes {
		t.Fatalf("M-20 FAILURE: post-SPQR ResumptionSecret diverged between client and server!")
	}

	// Verify 0-RTT resumption succeeds using the SPQR-healed ResumptionSecret!
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	c0, s0 := loopbackPair(t)
	defer c0.Close()
	defer s0.Close()
	resSrvCh := make(chan error, 1)
	go func() {
		rs, _, is0, rerr := ServerHandshakeOrResume(s0, psk, fep.NewReplayCache(), func(id [16]byte) ([32]byte, bool) {
			if id == sid {
				return postSrvRes, true
			}
			return [32]byte{}, false
		}, Options{ServerStaticSeed: seed, RequireExplicitServerKey: true})
		if rerr != nil {
			resSrvCh <- rerr
			return
		}
		if !is0 {
			resSrvCh <- errors.New("expected 0-rtt")
			return
		}
		buf := make([]byte, 8)
		_, rerr = io.ReadFull(rs, buf)
		_ = rs.Close()
		resSrvCh <- rerr
	}()
	rcli, err := ClientResume0RTT(c0, psk, sid, postCliRes, Options{ServerStaticPub: spub, RequireExplicitServerKey: true})
	if err != nil {
		t.Fatalf("0-RTT with SPQR-healed ResumptionSecret failed: %v", err)
	}
	if _, err := rcli.Write([]byte("pq-0rtt!")); err != nil {
		t.Fatalf("0-RTT write: %v", err)
	}
	_ = rcli.Close()
	if rerr := <-resSrvCh; rerr != nil {
		t.Fatalf("0-RTT server read: %v", rerr)
	}

	// Part 2: Verify Epoch-MAC mismatch & downgrade rejection latches sticky rxBroken error!
	cMac, sMac := loopbackPair(t)
	defer cMac.Close()
	defer sMac.Close()
	macSrvCh := make(chan *Stream, 1)
	go func() {
		st, _ := ServerHandshake(sMac, psk, nil, Options{DisableCellQuantize: true})
		macSrvCh <- st
	}()
	cMacSt, err := ClientHandshake(cMac, psk, Options{DisableCellQuantize: true})
	if err != nil {
		t.Fatal(err)
	}
	sMacSt := <-macSrvCh
	defer cMacSt.Close()
	defer sMacSt.Close()

	sec := bytes.Repeat([]byte{0x44}, 32)
	goodMAC := blake3KeyedLenPrefixed(sec, "test-mac")
	badMAC := goodMAC
	badMAC[0] ^= 0xFF
	cMacSt.spqrMu.Lock()
	cMacSt.pendingPQTx[1] = append([]byte(nil), sec...)
	cMacSt.pendingPQTxMAC[1] = badMAC
	cMacSt.spqrMu.Unlock()
	sMacSt.spqrMu.Lock()
	sMacSt.pendingPQRx[1] = append([]byte(nil), sec...)
	sMacSt.pendingPQRxMAC[1] = goodMAC
	sMacSt.spqrMu.Unlock()

	go func() { _, _ = cMacSt.Write([]byte("trigger-bad-epoch-mac")) }()
	var tmp [32]byte
	if _, rerr := sMacSt.Read(tmp[:]); !errors.Is(rerr, ErrSPQREpochMACMismatch) {
		t.Fatalf("M-20: expected ErrSPQREpochMACMismatch on tampered epoch-MAC, got %v", rerr)
	}
	if !sMacSt.rxBroken.Load() {
		t.Fatal("M-20/M-25: rxBroken not latched after epoch-MAC failure")
	}

	// Part 3: Verify 20s PCS deadline cover-shard trigger finishes an SPQR epoch even on
	// 0-padding bulk frames (DisableCellQuantize=true -> padLen=0 on all data frames!).
	cPCS, sPCS := loopbackPair(t)
	defer cPCS.Close()
	defer sPCS.Close()
	pcsOpts := Options{
		DisableCellQuantize: true, // padLen == 0 on data frames -> SPQR would stall forever without PCS deadline!
		SPQRPCSDeadline:     5 * time.Millisecond,
	}
	pcsSrvCh := make(chan *Stream, 1)
	go func() {
		st, _ := ServerHandshake(sPCS, psk, nil, pcsOpts)
		pcsSrvCh <- st
	}()
	cPCSSt, err := ClientHandshake(cPCS, psk, pcsOpts)
	if err != nil {
		t.Fatal(err)
	}
	sPCSSt := <-pcsSrvCh
	defer cPCSSt.Close()
	defer sPCSSt.Close()

	// Backdate epochStart so PCS deadline is immediately exceeded
	cPCSSt.spqr.setEpochStart(time.Now().Add(-30 * time.Second))
	pcsDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		for i := 0; i < 30; i++ {
			if _, rerr := io.ReadFull(sPCSSt, buf); rerr != nil {
				pcsDone <- rerr
				return
			}
			// Also backdate server epochStart once CT generation starts
			sPCSSt.spqr.setEpochStart(time.Now().Add(-30 * time.Second))
			if _, werr := sPCSSt.Write(buf); werr != nil {
				pcsDone <- werr
				return
			}
		}
		pcsDone <- nil
	}()

	bulk := make([]byte, 4096)
	echo := make([]byte, 4096)
	for i := 0; i < 30; i++ {
		if _, werr := cPCSSt.Write(bulk); werr != nil {
			t.Fatalf("pcs write %d: %v", i, werr)
		}
		if _, rerr := io.ReadFull(cPCSSt, echo); rerr != nil {
			t.Fatalf("pcs read %d: %v", i, rerr)
		}
	}
	if serr := <-pcsDone; serr != nil {
		t.Fatalf("pcs srv done: %v", serr)
	}
	if cPCSSt.SPQRPCSCoverSent.Load() == 0 || sPCSSt.SPQRPCSCoverSent.Load() == 0 {
		t.Fatalf("M-20 PCS deadline cover trigger did not fire: cli=%d srv=%d",
			cPCSSt.SPQRPCSCoverSent.Load(), sPCSSt.SPQRPCSCoverSent.Load())
	}
	if cPCSSt.SPQREpochs.Load() == 0 || sPCSSt.SPQREpochs.Load() == 0 {
		t.Fatalf("M-20 PCS deadline failed to complete SPQR epoch on 0-pad bulk stream: cli=%d srv=%d",
			cPCSSt.SPQREpochs.Load(), sPCSSt.SPQREpochs.Load())
	}
	t.Logf("PASS M-20 SPQR v2: SessionMaster & ResumptionSecret PQ-ratcheted in lockstep, epoch-MAC verified, PCS cover trigger completed epoch (cliCov=%d srvCov=%d)",
		cPCSSt.SPQRPCSCoverSent.Load(), sPCSSt.SPQRPCSCoverSent.Load())
}

func TestM25StickyAEADAndCTXErrorLatch(t *testing.T) {
	const psk = "m25-sticky-rx-error-latch-psk"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	opts := Options{DisableCellQuantize: true, DisableSPQR: true}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, _ := ServerHandshake(sRaw, psk, nil, opts)
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	// Write 2 valid frames, then corrupt server's CTX key so frame #1 fails CTX verification
	go func() {
		_, _ = cs.Write([]byte("frame-one"))
		_, _ = cs.Write([]byte("frame-two"))
	}()
	ss.rMu.Lock()
	origKey := ss.rxKey
	ss.rxCTXKey[0] ^= 0xFF
	ss.rxCTXHasher = blake3.New(ctxTagSize, ss.rxCTXKey[:])
	ss.rMu.Unlock()

	buf := make([]byte, 64)
	_, err1 := ss.Read(buf)
	if err1 == nil {
		t.Fatal("expected CTX error on first Read")
	}
	if !ss.rxBroken.Load() {
		t.Fatal("M-25 FAILURE: rxBroken was NOT latched on CTX error")
	}
	// Even if someone tried to restore keys or keep reading valid frame #2, Read MUST stay permanently failed!
	ss.rMu.Lock()
	ss.rxKey = origKey
	ss.rMu.Unlock()
	_, err2 := ss.Read(buf)
	if err2 == nil || err2.Error() != err1.Error() {
		t.Fatalf("M-25 FAILURE: subsequent Read did not fail closed with latched error (err1=%v err2=%v)", err1, err2)
	}
}

func TestM25StickyAEADOpenFailureLatch(t *testing.T) {
	const psk = "m25-sticky-aead-latch-psk"
	// Capture encrypted frames from client into a buffer, corrupt ciphertext (keeping CTX? or corrupting CTX),
	// feed to server Stream backed by bytes.Buffer -> verify 1st Read fails and 2nd/3rd Read fail closed!
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	opts := Options{DisableCellQuantize: true, DisableSPQR: true}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, _ := ServerHandshake(sRaw, psk, nil, opts)
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	// Replace cs.raw / ss.br with an in-memory pipe where we flip 1 byte of the encrypted payload
	var wire bytes.Buffer
	cs.wMu.Lock()
	origRaw := cs.raw
	cs.raw = &nopWriteCloser{&wire}
	cs.bw.Reset(cs.raw)
	cs.wMu.Unlock()

	if _, err := cs.Write([]byte("valid-payload-1")); err != nil {
		t.Fatal(err)
	}
	frame1Len := wire.Len()
	if _, err := cs.Write([]byte("valid-payload-2")); err != nil {
		t.Fatal(err)
	}
	cs.wMu.Lock()
	cs.raw = origRaw
	cs.bw.Reset(origRaw)
	cs.wMu.Unlock()

	rawBytes := append([]byte(nil), wire.Bytes()...)
	// Flip 1 bit inside frame 1's ciphertext (leaves length & CTX intact -> triggers AEAD Open failure!)
	rawBytes[wireLenSize+4] ^= 0x80

	ss.rMu.Lock()
	ss.br.Reset(bytes.NewReader(rawBytes))
	ss.rMu.Unlock()

	buf := make([]byte, 64)
	_, err1 := ss.Read(buf)
	if err1 == nil {
		t.Fatalf("expected AEAD failure on corrupted ciphertext (frame1Len=%d)", frame1Len)
	}
	if !ss.rxBroken.Load() {
		t.Fatal("M-25 FAILURE: rxBroken not set after AEAD Open error")
	}
	_, err2 := ss.Read(buf)
	if err2 == nil || err2.Error() != err1.Error() {
		t.Fatalf("M-25 FAILURE: second Read did not return latched AEAD error: err1=%v err2=%v", err1, err2)
	}
}

type nopWriteCloser struct {
	io.Writer
}

func (n *nopWriteCloser) Read([]byte) (int, error) { return 0, io.EOF }
func (n *nopWriteCloser) Close() error             { return nil }

func TestM11BatchCorkingWriteBufferedEarlyAndTLSAutoDetect(t *testing.T) {
	const psk = "m11-batch-corking-early-psk"
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	cliRec := &recordCountingConn{Conn: cRaw}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, _ := ServerHandshake(sRaw, psk, nil, Options{DisableSPQR: true, StealthProfile: "balanced"})
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cliRec, psk, Options{DisableSPQR: true, StealthProfile: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	// Drain server reads asynchronously
	rxDone := make(chan int, 1)
	go func() {
		buf := make([]byte, 65536)
		total := 0
		for {
			n, rerr := ss.Read(buf)
			total += n
			if rerr != nil {
				rxDone <- total
				return
			}
		}
	}()

	// 1. Batch corking: 8 batches of 8 steady-state 1400B frames inside BeginBatch()/FlushBatch()
	//    MUST NOT fragment as inner-CH (which would emit >8 writes/batch, ~40 before M-03) and
	//    MUST coalesce substantially over NextRecordCoalesceCap() draws (avg <=3.5 writes/batch vs 8 unbatched).
	frame1400 := bytes.Repeat([]byte{0x33}, 1400)
	const numBatches = 8
	totalBatchWrites := 0
	for b := 0; b < numBatches; b++ {
		before := len(cliRec.WriteLens())
		cs.BeginBatch()
		for i := 0; i < 8; i++ {
			if _, err := cs.WriteBufferedEarly(frame1400, false); err != nil {
				t.Fatalf("WriteBufferedEarly(1400, false): %v", err)
			}
		}
		if err := cs.FlushBatch(); err != nil {
			t.Fatalf("FlushBatch: %v", err)
		}
		batchLens := cliRec.WriteLens()[before:]
		if len(batchLens) > 8 {
			t.Fatalf("M-03/M-11 FAILURE: batch %d of 8x1400B fragmented into %d writes (%v), expected <=8", b, len(batchLens), batchLens)
		}
		totalBatchWrites += len(batchLens)
	}
	if totalBatchWrites > numBatches*3 {
		t.Fatalf("M-03/M-11 FAILURE: %dx(8x1400B) batches produced %d writes (avg %.2f/batch), expected <=%d coalesced writes!", numBatches, totalBatchWrites, float64(totalBatchWrites)/numBatches, numBatches*3)
	}

	// 2. Verify Write(rawTLSClientHello) auto-detects TLS handshake record even after txFrames >= 4!
	beforeTLS := len(cliRec.WriteLens())
	fakeTLSCH := make([]byte, 1600)
	fakeTLSCH[0] = 0x16
	fakeTLSCH[1] = 0x03
	fakeTLSCH[2] = 0x01
	fakeTLSCH[3] = byte((len(fakeTLSCH) - 5) >> 8)
	fakeTLSCH[4] = byte(len(fakeTLSCH) - 5)
	if _, err := cs.Write(fakeTLSCH); err != nil {
		t.Fatalf("Write(fakeTLSCH): %v", err)
	}
	tlsLens := cliRec.WriteLens()[beforeTLS:]
	if len(tlsLens) < 3 {
		t.Fatalf("M-03 auto-detect TLS CH failed: 1600B TLS ClientHello produced only %d writes (%v), want >=3 fragmented records", len(tlsLens), tlsLens)
	}

	// 3. Verify 1200B UDP datagram with WriteBufferedEarly(buf, false) emits 1 single record!
	beforeUDP := len(cliRec.WriteLens())
	udp1200 := bytes.Repeat([]byte{0x55}, 1200)
	if _, err := cs.WriteBufferedEarly(udp1200, false); err != nil {
		t.Fatalf("WriteBufferedEarly(1200, false): %v", err)
	}
	if err := cs.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	udpLens := cliRec.WriteLens()[beforeUDP:]
	if len(udpLens) != 1 {
		t.Fatalf("M-03 UDP 1200B failure: emitted %d writes (%v), want 1 single record!", len(udpLens), udpLens)
	}

	_ = cs.Close()
	gotTotal := <-rxDone
	wantTotal := numBatches*8*1400 + len(fakeTLSCH) + len(udp1200)
	if gotTotal != wantTotal {
		t.Fatalf("byte count mismatch: server read %d want %d", gotTotal, wantTotal)
	}
	t.Logf("PASS M-03/M-11: %dx(8x1400B) totalWrites=%d (avg %.2f/batch) | auto-TLS CH=%v | 1200B UDP=%v", numBatches, totalBatchWrites, float64(totalBatchWrites)/numBatches, tlsLens, udpLens)
}

func BenchmarkM03Upload1400BBalanced(b *testing.B) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	benchUpload1400BBalanced(b, cRaw, sRaw)
}

func BenchmarkM03Upload1400BBalancedTCP(b *testing.B) {
	cRaw, sRaw := loopbackPairBench(b)
	defer cRaw.Close()
	defer sRaw.Close()
	benchUpload1400BBalanced(b, cRaw, sRaw)
}

func benchUpload1400BBalanced(b *testing.B, cRaw, sRaw net.Conn) {
	const psk = "bench-m03-1400b-balanced-psk"
	opts := Options{DisableSPQR: true, StealthProfile: "balanced"}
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

	rxBuf := make([]byte, 65536)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := ss.Read(rxBuf); err != nil {
				return
			}
		}
	}()

	const batchFrames = 8
	chunk := make([]byte, 1400)
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk) * batchFrames))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cs.BeginBatch()
		for j := 0; j < batchFrames; j++ {
			if _, err := cs.WriteBufferedEarly(chunk, false); err != nil {
				b.Fatal(err)
			}
		}
		if err := cs.FlushBatch(); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = cs.Close()
	_ = ss.Close()
	<-done
}

func loopbackPairBench(b *testing.B) (net.Conn, net.Conn) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	return c, <-ch
}
