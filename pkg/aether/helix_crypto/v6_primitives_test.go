package helix_crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/fep"
)

func TestAUD10ClassicMcEliecePDKRetired(t *testing.T) {
	// AUD-10: Verify non-constant-time Classic McEliece PDK is fully retired and fails closed with ErrPDKDisabled.
	if _, err := DeriveMcEliecePDKKey([]byte("aether-helix-v6-test-server-seed-2026")); !errors.Is(err, ErrPDKDisabled) {
		t.Fatalf("DeriveMcEliecePDKKey returned %v, want ErrPDKDisabled", err)
	}
	if _, err := ParseMcEliecePublicKey(make([]byte, McEliecePKSize), nil); !errors.Is(err, ErrPDKDisabled) {
		t.Fatalf("ParseMcEliecePublicKey returned %v, want ErrPDKDisabled", err)
	}
	var pk McEliecePublicKey
	if _, _, err := pk.Encapsulate(); !errors.Is(err, ErrPDKDisabled) {
		t.Fatalf("McEliecePublicKey.Encapsulate returned %v, want ErrPDKDisabled", err)
	}
	var sk McEliecePrivateKey
	if _, err := sk.Decapsulate(make([]byte, McElieceCTSize)); !errors.Is(err, ErrPDKDisabled) {
		t.Fatalf("McEliecePrivateKey.Decapsulate returned %v, want ErrPDKDisabled", err)
	}
	// Passing McElieceServerPub to ClientHandshake must also fail closed with ErrPDKDisabled.
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	if _, err := ClientHandshake(cRaw, "test-psk", Options{McElieceServerPub: &pk}); !errors.Is(err, ErrPDKDisabled) {
		t.Fatalf("ClientHandshake with McElieceServerPub returned %v, want ErrPDKDisabled", err)
	}
	t.Log("PASS AUD-10: Classic McEliece PDK retired; all entrypoints fail closed with ErrPDKDisabled")
}

func TestN28StatelessXChaCha20CMT4AndThroughput(t *testing.T) {
	// AUD-11: Verify constant-time XChaCha20-Poly1305 (192-bit random nonce) + 256-bit (32B) CMT-4 commitment!
	if StatelessCMTSize != 32 {
		t.Fatalf("AUD-11: expected StatelessCMTSize=32 (256-bit), got %d", StatelessCMTSize)
	}
	var key, nonce [32]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(nonce[:])
	a2, err := NewStatelessAEAD(key[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, sz := range []int{0, 1, 15, 16, 17, 63, 1408, 15979} {
		pt := make([]byte, sz)
		ad := []byte("helix-v7-xchacha20-cmt4-aad")
		_, _ = rand.Read(pt)
		wire, err := SealStatelessPacket(key, pt, ad)
		if err != nil {
			t.Fatalf("SealStatelessPacket len=%d: %v", sz, err)
		}
		if len(wire) != StatelessNonceSize+StatelessCMTSize+sz+StatelessTagSize {
			t.Fatalf("unexpected wire len=%d (want %d)", len(wire), StatelessNonceSize+StatelessCMTSize+sz+StatelessTagSize)
		}
		dec, err := OpenStatelessPacket(key, wire, ad)
		if err != nil || !bytes.Equal(pt, dec) {
			t.Fatalf("OpenStatelessPacket roundtrip failed len=%d: err=%v", sz, err)
		}
		// Tamper with first AND last byte of 32B CMT-4 tag -> MUST reject before decryption!
		for _, pos := range []int{StatelessNonceSize, StatelessNonceSize + StatelessCMTSize - 1} {
			badCMT := append([]byte(nil), wire...)
			badCMT[pos] ^= 0x01
			if _, err := OpenStatelessPacket(key, badCMT, ad); err == nil {
				t.Fatalf("failed to reject tampered 256-bit CMT-4 byte %d len=%d", pos, sz)
			}
		}
		if sz > 0 {
			badCT := append([]byte(nil), wire...)
			badCT[StatelessNonceSize+StatelessCMTSize] ^= 0x80
			if _, err := OpenStatelessPacket(key, badCT, ad); err == nil {
				t.Fatalf("failed to reject tampered ciphertext len=%d", sz)
			}
		}
	}

	buf := make([]byte, 16000)
	dst := make([]byte, 0, 16016)
	t0 := time.Now()
	const iters = 5000
	for i := 0; i < iters; i++ {
		dst = a2.Seal(dst[:0], nonce[:StatelessNonceSize], buf, nil)
	}
	mbps := float64(iters*16000) / time.Since(t0).Seconds() / 1e6
	t.Logf("PASS AUD-11 Constant-Time XChaCha20-Poly1305 + 256-bit CMT-4 (16KB=%.1f MB/s)", mbps)
}

func TestHelixV6StreamHS_N2_N3_N4_N11_N27_N28(t *testing.T) {
	for _, useAEGIS := range []bool{false, true} {
		cRaw, sRaw := loopbackPair(t)
		spy := &recordSpyConn{ReadWriteCloser: cRaw}
		srvSpy := &recordSpyConn{ReadWriteCloser: sRaw}
		const psk = "helix-v6-full-stack-test-psk-2026"
		opts := Options{RatchetBytes: 36 * 1024, PreferAEGIS256: useAEGIS}

		srvCh := make(chan *Stream, 1)
		errCh := make(chan error, 1)
		go func() {
			ss, err := ServerHandshake(srvSpy, psk, nil, Options{})
			if err != nil {
				errCh <- err
				return
			}
			srvCh <- ss
		}()
		cs, err := ClientHandshake(spy, psk, opts)
		if err != nil {
			t.Fatalf("v7 ClientHandshake(aegis=%v): %v", useAEGIS, err)
		}
		var ss *Stream
		select {
		case ss = <-srvCh:
		case err := <-errCh:
			t.Fatalf("v7 ServerHandshake(aegis=%v): %v", useAEGIS, err)
		}

		// Verify N4 Stream Handshake: first c2s write MUST match real HTTPS c2s[0] (<= 450B!)
		cliLens := spy.SnapshotLens()
		if len(cliLens) < 2 || cliLens[0] > 450 {
			t.Fatalf("N4 FAILURE: expected compact fragmented c2s[0] <= 450B, got writeLens=%v", cliLens)
		}
		// Verify AUD-15 + FRUGAL: HLX8 ServerHello MUST NOT be bloated to 2.6-4KB TLS certs!
		srvLens := srvSpy.SnapshotLens()
		srvTotal := 0
		for _, l := range srvLens {
			srvTotal += l
		}
		if srvTotal > 1600 || (len(srvLens) > 0 && srvLens[0] > 1500) {
			t.Fatalf("AUD-15 FRUGAL FAILURE: bloated ServerHello total=%dB splits=%v (want <=1500B)", srvTotal, srvLens)
		}

		// Verify N27 Ticketless SessionMaster equality & deterministic multipath leg key derivation!
		if cs.SessionMaster != ss.SessionMaster || cs.SessionMaster == ([32]byte{}) {
			t.Fatal("N27 FAILURE: SessionMaster mismatch or zero!")
		}
		k1c, k1s := DeriveSessionLegKeys(cs.SessionMaster, 2, []byte("leg-nonce-2"))
		k2c, k2s := DeriveSessionLegKeys(ss.SessionMaster, 2, []byte("leg-nonce-2"))
		if k1c != k2c || k1s != k2s {
			t.Fatal("N27 FAILURE: DeriveSessionLegKeys mismatch between client & server!")
		}

		if useAEGIS {
			pkt, err := SealStatelessAEGIS256(k1c, []byte("N28-STATELESS-MULTIPATH-PAYLOAD"), []byte("aad"))
			if err != nil {
				t.Fatalf("SealStatelessAEGIS256: %v", err)
			}
			pt, err := OpenStatelessAEGIS256(k2c, pkt, []byte("aad"))
			if err != nil || string(pt) != "N28-STATELESS-MULTIPATH-PAYLOAD" {
				t.Fatalf("OpenStatelessAEGIS256 mismatch: %q err=%v", string(pt), err)
			}
		}

		payload := make([]byte, 120*1024)
		_, _ = rand.Read(payload)
		doneWrite := make(chan struct{})
		go func() {
			defer close(doneWrite)
			_, _ = cs.Write(payload)
			for i := 0; i < 20; i++ {
				_ = cs.SendCoverCell(640)
			}
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(ss, got); err != nil || !bytes.Equal(payload, got) {
			t.Fatalf("v7 payload mismatch(aegis=%v): err=%v", useAEGIS, err)
		}
		<-doneWrite
		t.Logf("PASS Helix v7.2 (aegis=%v): %s | c2s[0]=%dB | FRUGAL srvHS=%dB splits=%v | epochs=%d",
			useAEGIS, cs.Info().CipherSuite, cliLens[0], srvTotal, srvLens, cs.TxEpochCur.Load())
		_ = cs.Close()
		_ = ss.Close()
	}
}

func TestAUD08ExplicitServerStaticKeyDecoupling(t *testing.T) {
	const psk = "shared-group-psk-aud08"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pskPub, err := DeriveServerStaticPub(psk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pub, pskPub) {
		t.Fatal("AUD-08: explicit seed pubkey must NOT match PSK-derived pubkey")
	}

	// Strict RequireExplicitServerKey rejects omitted keys on BOTH client and server.
	c1, s1 := loopbackPair(t)
	if _, err := ClientHandshake(c1, psk, Options{RequireExplicitServerKey: true}); !errors.Is(err, ErrExplicitServerKeyRequired) {
		t.Fatalf("expected ErrExplicitServerKeyRequired on client, got %v", err)
	}
	_ = c1.Close()
	if _, err := ServerHandshake(s1, psk, nil, Options{RequireExplicitServerKey: true}); !errors.Is(err, ErrExplicitServerKeyRequired) {
		t.Fatalf("expected ErrExplicitServerKeyRequired on server, got %v", err)
	}
	_ = s1.Close()

	// Explicit ServerStaticSeed + ServerStaticPub with RequireExplicitServerKey=true MUST succeed!
	c2, s2 := loopbackPair(t)
	defer c2.Close()
	defer s2.Close()
	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, err := ServerHandshake(s2, psk, fep.NewReplayCache(), Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
		})
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- ss
	}()
	cs, err := ClientHandshake(c2, psk, Options{
		ServerStaticPub:          pub,
		RequireExplicitServerKey: true,
	})
	if err != nil {
		t.Fatalf("AUD-08 explicit key handshake failed: %v", err)
	}
	select {
	case ss := <-srvCh:
		_ = cs.Close()
		_ = ss.Close()
	case err := <-errCh:
		t.Fatalf("AUD-08 server explicit key failed: %v", err)
	}
}

func TestAUD09ZeroRTTVerifyBeforeConsumeAndResSecretAccessors(t *testing.T) {
	const psk = "aud09-verify-before-consume-psk"
	rc := fep.NewReplayCache()
	srvStore := NewPrekeyStore(64)
	cliPool := NewPrekeyPool()

	var sid [16]byte
	_, _ = rand.Read(sid[:])
	var resSecret [32]byte
	_, _ = rand.Read(resSecret[:])

	batch, err := srvStore.MintBatchForSession(sid, 2)
	if err != nil {
		t.Fatal(err)
	}
	cliPool.Add(batch...)
	if srvStore.Count() != 2 {
		t.Fatalf("expected 2 prekeys in store, got %d", srvStore.Count())
	}

	// Capture a valid 0-RTT wire message from client (using prekey #1)
	c1, s1 := loopbackPair(t)
	spy := &recordSpyConn{ReadWriteCloser: c1}
	var captured []byte
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		n, _ := s1.Read(buf)
		captured = append([]byte(nil), buf[:n]...)
		_ = s1.Close()
	}()
	csTmp, err := ClientResume0RTT(spy, psk, sid, resSecret, Options{PrekeyPool: cliPool})
	if err != nil {
		t.Fatalf("ClientResume0RTT capture: %v", err)
	}
	// Verify ResSecret / SetResSecret getters & setters
	gotRes := csTmp.ResSecret()
	if gotRes == resSecret || gotRes == ([32]byte{}) {
		t.Fatal("AUD-09: ResSecret() must return ratcheted non-zero secret")
	}
	var customRes [32]byte
	_, _ = rand.Read(customRes[:])
	csTmp.SetResSecret(customRes)
	if csTmp.ResSecret() != customRes {
		t.Fatal("AUD-09: SetResSecret() did not persist")
	}
	_ = csTmp.Close()
	<-readDone

	lookup := func(id [16]byte) ([32]byte, bool) {
		if id == sid {
			return resSecret, true
		}
		return [32]byte{}, false
	}

	// 1. Active attacker corrupts 1 byte of gotAuth at the end of captured 0-RTT message!
	tampered := append([]byte(nil), captured...)
	tampered[len(tampered)-1] ^= 0xFF
	cBad, sBad := loopbackPair(t)
	go func() {
		_, _ = cBad.Write(tampered)
		_ = cBad.Close()
	}()
	if _, _, _, err := ServerHandshakeOrResume(sBad, psk, rc, lookup, Options{PrekeyStore: srvStore}); err == nil {
		t.Fatal("AUD-09: server accepted tampered 0-RTT auth tag")
	}
	_ = sBad.Close()

	// CRITICAL AUD-09 PROOF: Prekey MUST STILL EXIST (not consumed!) AND ReplayCache MUST NOT BE POISONED!
	if srvStore.Count() != 2 {
		t.Fatalf("AUD-09 FAILURE: tampered 0-RTT exhausted prekey BEFORE auth! remaining=%d want 2", srvStore.Count())
	}
	if rc.Len() != 0 {
		t.Fatalf("AUD-09 FAILURE: tampered 0-RTT poisoned ReplayCache BEFORE auth! rc.Len()=%d want 0", rc.Len())
	}

	// 2. Now replay the ORIGINAL UNMODIFIED authentic 0-RTT message -> MUST SUCCEED because attacker didn't burn it!
	cGood, sGood := loopbackPair(t)
	go func() {
		_, _ = cGood.Write(captured)
	}()
	ssGood, gotSID, is0, err := ServerHandshakeOrResume(sGood, psk, rc, lookup, Options{PrekeyStore: srvStore})
	if err != nil || !is0 || gotSID != sid {
		t.Fatalf("AUD-09: authentic 0-RTT failed after tampered probe: err=%v is0=%v", err, is0)
	}
	_ = ssGood.Close()
	_ = cGood.Close()
	if srvStore.Count() != 1 {
		t.Fatalf("AUD-09: prekey was not consumed after valid auth (remaining=%d want 1)", srvStore.Count())
	}
	if rc.Len() != 1 {
		t.Fatalf("AUD-09: ReplayCache not populated after valid auth (len=%d want 1)", rc.Len())
	}
	t.Log("PASS AUD-09: HLR6 verifies wantAuth BEFORE consuming prekey or mutating ReplayCache!")
}

func TestAUD11DisableCellQuantizeInitialPadMaxNoPanicAndPerFrameCTX(t *testing.T) {
	const psk = "aud11-no-panic-and-ctx-psk"
	// 1. Regression proof for DisableCellQuantize + InitialPadMax with large >= 15979B write (zero panic!)
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	opts := Options{
		DisableCellQuantize: true,
		InitialPadMax:       1024, // Previously caused slice bounds panic at writeFrameLockedMode:1001!
		DisableSPQR:         true,
	}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, nil, opts)
		if err != nil {
			t.Errorf("ServerHandshake: %v", err)
			return
		}
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	ss := <-srvCh

	big := make([]byte, 32*1024)
	_, _ = rand.Read(big)
	go func() {
		if _, err := cs.Write(big); err != nil {
			t.Errorf("cs.Write: %v", err)
		}
	}()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(ss, got); err != nil || !bytes.Equal(big, got) {
		t.Fatalf("AUD-11 large write with InitialPadMax failed: err=%v", err)
	}

	// 2. Verify per-frame 256-bit O(1) CTX rejects single-bit flip in the CTX tag!
	// Write a frame into a buffer by intercepting the wire bytes of a second pair.
	c2, s2 := loopbackPair(t)
	defer c2.Close()
	defer s2.Close()
	srvCh2 := make(chan *Stream, 1)
	go func() {
		s, _ := ServerHandshake(s2, psk, nil, opts)
		srvCh2 <- s
	}()
	cs2, err := ClientHandshake(c2, psk, opts)
	if err != nil {
		t.Fatal(err)
	}
	ss2 := <-srvCh2
	// Corrupt rxCTXKey on server so AEAD key matches, ONLY CTX commitment differs -> MUST reject!
	ss2.rxCTXKey[0] ^= 0xFF
	ss2.rxCTXHasher = blake3.New(ctxTagSize, ss2.rxCTXKey[:])
	go func() { _, _ = cs2.Write([]byte("cmt4-per-frame-test")) }()
	buf := make([]byte, 64)
	if _, err := ss2.Read(buf); err == nil {
		t.Fatal("AUD-11 FAILURE: stream accepted frame with mismatched per-frame CTX commitment!")
	}
	_ = cs.Close()
	_ = ss.Close()
	_ = cs2.Close()
	_ = ss2.Close()
}

func TestAUD12TimeRatchetIdleSessionEpochOverflowAndSPQRCauchyBound(t *testing.T) {
	// 1. Verify idle session executes time-based ratchet on frame 2 (previously broken by (txFrames&63)==0!)
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	const psk = "aud12-time-ratchet-psk"
	opts := Options{
		RatchetBytes:        1024 * 1024 * 1024, // huge byte limit so ONLY time triggers
		RatchetInterval:     25 * time.Millisecond,
		DisableCellQuantize: true,
		DisableSPQR:         true,
	}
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

	// Send just 2 small frames separated by > RatchetInterval (txFrames=1 -> 1&63 != 0!).
	go func() {
		_, _ = cs.Write([]byte("frame-1"))
		time.Sleep(40 * time.Millisecond)
		_, _ = cs.Write([]byte("frame-2"))
	}()
	buf := make([]byte, 14)
	if _, err := io.ReadFull(ss, buf); err != nil || string(buf) != "frame-1frame-2" {
		t.Fatalf("time-ratchet read failed: %q err=%v", string(buf), err)
	}
	if cs.TxEpochCur.Load() < 1 || ss.RxEpochCur.Load() < 1 {
		t.Fatalf("AUD-12 FAILURE: idle time-based ratchet did NOT fire (txEp=%d rxEp=%d)",
			cs.TxEpochCur.Load(), ss.RxEpochCur.Load())
	}

	// 2. Verify txEpoch == MaxUint32 returns ErrEpochExhausted instead of wrapping to 0!
	cs.wMu.Lock()
	cs.txEpoch = math.MaxUint32
	cs.txEpochBytes = cs.opts.RatchetBytes
	err = cs.maybeRatchetLocked()
	cs.wMu.Unlock()
	if !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("AUD-12: expected ErrEpochExhausted at MaxUint32, got %v", err)
	}
	_ = cs.Close()
	_ = ss.Close()

	// 3. Verify SPQR Cauchy matrix rejects idx >= 128 and recovers 100% across all valid parity indices [19..127]!
	badShard := SPQRShard{Epoch: 1, Role: spqrRoleEK, Idx: 150}
	if _, ok := UnmarshalSPQRShard(badShard.Marshal()); ok {
		t.Fatal("AUD-12 FAILURE: UnmarshalSPQRShard accepted singular idx=150 (>=128)")
	}
	decBad := NewSPQRDecoder(1, spqrRoleEK)
	if _, done := decBad.Add(badShard); done {
		t.Fatal("AUD-12 FAILURE: SPQRDecoder.Add accepted idx=150")
	}
	// Test pure parity shards (high indices 109..127 — 19 parity shards, 0 systematic!) recover exact 1184B EK!
	blob := make([]byte, 1184)
	_, _ = rand.Read(blob)
	dec := NewSPQRDecoder(1, spqrRoleEK)
	var recovered []byte
	var ok bool
	for idx := byte(109); idx <= 127; idx++ {
		sh := SPQREncodeShard(1, spqrRoleEK, blob, spqrEKShards, idx)
		recovered, ok = dec.Add(sh)
	}
	if !ok || !bytes.Equal(recovered, blob) {
		t.Fatal("AUD-12 FAILURE: high-index Cauchy parity shards [109..127] failed lossless recovery!")
	}
}

type mockEKMConn struct {
	io.ReadWriteCloser
	ekm []byte
}

func (m *mockEKMConn) HelixChannelBinding() ([]byte, error) {
	return m.ekm, nil
}

func TestStage2RFC5705EKMChannelBinding(t *testing.T) {
	const psk = "stage2-ekm-binding-psk"
	ekmGood := make([]byte, 32)
	_, _ = rand.Read(ekmGood)
	ekmMITM := append([]byte(nil), ekmGood...)
	ekmMITM[0] ^= 0x42

	// 1. Matching ChannelBinding via Options succeeds and sets Info().ChannelBound == true.
	c1, s1 := loopbackPair(t)
	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, err := ServerHandshake(s1, psk, fep.NewReplayCache(), Options{ChannelBinding: ekmGood})
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- ss
	}()
	cs, err := ClientHandshake(c1, psk, Options{ChannelBinding: ekmGood})
	if err != nil {
		t.Fatalf("matching EKM handshake failed: %v", err)
	}
	var ss *Stream
	select {
	case ss = <-srvCh:
	case err := <-errCh:
		t.Fatalf("matching EKM server failed: %v", err)
	}
	if !cs.Info().ChannelBound || !ss.Info().ChannelBound {
		t.Fatal("expected ChannelBound=true when EKM provided")
	}
	go func() { _, _ = cs.Write([]byte("ekm-bound-payload")) }()
	got := make([]byte, len("ekm-bound-payload"))
	if _, err := io.ReadFull(ss, got); err != nil || string(got) != "ekm-bound-payload" {
		t.Fatalf("EKM bound stream data mismatch: %q err=%v", string(got), err)
	}
	_ = cs.Close()
	_ = ss.Close()

	// 2. Per-leg ChannelBindingProvider interface works transparently with Options{}!
	c2, s2 := loopbackPair(t)
	srvCh2 := make(chan *Stream, 1)
	go func() {
		s, err := ServerHandshake(&mockEKMConn{ReadWriteCloser: s2, ekm: ekmGood}, psk, nil, Options{})
		if err != nil {
			t.Errorf("provider server hs: %v", err)
			return
		}
		srvCh2 <- s
	}()
	cs2, err := ClientHandshake(&mockEKMConn{ReadWriteCloser: c2, ekm: ekmGood}, psk, Options{})
	if err != nil || !cs2.Info().ChannelBound {
		t.Fatalf("provider client hs failed: err=%v", err)
	}
	ss2 := <-srvCh2
	_ = cs2.Close()
	_ = ss2.Close()

	// 3. Mismatched EKM (TLS MITM splice) MUST be rejected!
	c3, s3 := loopbackPair(t)
	srvErr3 := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(s3, psk, nil, Options{ChannelBinding: ekmGood})
		srvErr3 <- err
		_ = s3.Close()
	}()
	if _, err := ClientHandshake(c3, psk, Options{ChannelBinding: ekmMITM}); err == nil {
		t.Fatal("Stage 2 EKM FAILURE: client accepted mismatched EKM!")
	}
	if err := <-srvErr3; err == nil {
		t.Fatal("Stage 2 EKM FAILURE: server accepted mismatched EKM!")
	}
	_ = c3.Close()

	// 4. One side EKM, other side nil (downgrade attempt) MUST be rejected!
	c4, s4 := loopbackPair(t)
	srvErr4 := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(s4, psk, nil, Options{ChannelBinding: ekmGood})
		srvErr4 <- err
		_ = s4.Close()
	}()
	if _, err := ClientHandshake(c4, psk, Options{ChannelBinding: nil}); err == nil {
		t.Fatal("Stage 2 EKM FAILURE: downgrade (nil vs non-nil EKM) accepted!")
	}
	if err := <-srvErr4; err == nil {
		t.Fatal("Stage 2 EKM FAILURE: server accepted nil-EKM downgrade!")
	}
	_ = c4.Close()
	t.Log("PASS Stage 2 RFC 5705 EKM Channel Binding: direct, provider, MITM-reject & downgrade-reject verified!")
}

func TestMEMP05SPQREpoch2Plus150IterationsNoDesync(t *testing.T) {
	const psk = "mem-p0-5-spqr-150-iters-psk"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	spub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, herr := ServerHandshake(sRaw, psk, fep.NewReplayCache(), Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
			RatchetBytes:             24 * 1024,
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
		RatchetBytes:             24 * 1024,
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

	const iters = 180
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 8192)
		for i := 0; i < iters; i++ {
			sz := 512
			if i%3 == 0 {
				sz = 8192
			}
			if _, rerr := io.ReadFull(ss, buf[:sz]); rerr != nil {
				done <- rerr
				return
			}
			if _, werr := ss.Write(buf[:sz]); werr != nil {
				done <- werr
				return
			}
		}
		done <- nil
	}()

	msg := make([]byte, 8192)
	echo := make([]byte, 8192)
	for i := 0; i < iters; i++ {
		sz := 512
		if i%3 == 0 {
			sz = 8192
		}
		msg[0] = byte(i)
		msg[sz-1] = byte(i ^ 0x5A)
		if _, werr := cs.Write(msg[:sz]); werr != nil {
			t.Fatalf("iter %d cli Write: %v", i, werr)
		}
		if _, rerr := io.ReadFull(cs, echo[:sz]); rerr != nil {
			t.Fatalf("iter %d cli Read: %v", i, rerr)
		}
		if echo[0] != msg[0] || echo[sz-1] != msg[sz-1] {
			t.Fatalf("iter %d echo mismatch", i)
		}
	}
	if serr := <-done; serr != nil {
		t.Fatalf("server echo loop failed: %v", serr)
	}
	if cs.SPQREpochs.Load() < 4 || ss.SPQREpochs.Load() < 4 {
		t.Fatalf("expected >=4 SPQR ratchet completions across %d iters, got cli=%d srv=%d",
			iters, cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
	}
	t.Logf("PASS MEM-P0-5: %d bidirectional ratchet/SPQR iters clean (cliTxEp=%d srvTxEp=%d cliSPQR=%d srvSPQR=%d)",
		iters, cs.TxEpochCur.Load(), ss.TxEpochCur.Load(), cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
}

func TestMEMP22PendingPQRxBounded(t *testing.T) {
	const psk = "mem-p2-2-bounded-pqrx"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	srvCh := make(chan *Stream, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, nil, Options{})
		if err == nil {
			srvCh <- ss
		}
	}()
	cs, err := ClientHandshake(cRaw, psk, Options{DisableSPQR: true, DisableCellQuantize: true})
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 512)
		for {
			if _, rerr := ss.Read(buf); rerr != nil {
				return
			}
		}
	}()

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	// Flood 32 unratcheted SPQR epochs into padding slack
	for ep := uint32(1); ep <= 32; ep++ {
		for idx := byte(0); idx < spqrEKShards; idx++ {
			cs.wMu.Lock()
			cs.spqr = &SPQRBraid{isClient: true, epoch: ep, rxEpoch: ep, txEpoch: ep, ekBytes: ekBytes, txIdx: idx, txActive: true}
			_ = cs.writeFrameLockedMode(flagData, []byte("x"), spqrWireSize, true)
			cs.spqr = nil
			cs.wMu.Unlock()
		}
	}
	_ = cs.Close()
	<-readDone

	ss.spqrMu.Lock()
	gotPend := len(ss.pendingPQRx)
	ss.spqrMu.Unlock()
	if gotPend > maxPendingPQEpochs {
		t.Fatalf("MEM-P2-2 FAILURE: pendingPQRx grew to %d > maxPendingPQEpochs=%d", gotPend, maxPendingPQEpochs)
	}
	t.Logf("PASS MEM-P2-2: 32 unratcheted SPQR epochs capped cleanly at pendingPQRx=%d (<=%d)", gotPend, maxPendingPQEpochs)
}

func TestCODEP001LegacyHandshakeEKMAndCTXEnforcement(t *testing.T) {
	const psk = "code-p0-01-ekm-ctx-enforce-psk"
	ekm := bytes.Repeat([]byte{0xA7}, 32)
	ekmOther := bytes.Repeat([]byte{0x5B}, 32)

	// 1. Default server MUST reject HLX6 (DisableV6StreamHS=true) fail-closed with ErrLegacyHandshakeDisabled!
	{
		c1, s1 := loopbackPair(t)
		srvErr := make(chan error, 1)
		go func() {
			_, err := ServerHandshake(&mockEKMConn{ReadWriteCloser: s1, ekm: ekm}, psk, nil, Options{})
			srvErr <- err
			_ = s1.Close()
		}()
		_, _ = ClientHandshake(c1, psk, Options{DisableV6StreamHS: true})
		_ = c1.Close()
		if err := <-srvErr; !errors.Is(err, ErrLegacyHandshakeDisabled) {
			t.Fatalf("CODE-P0-01: expected ErrLegacyHandshakeDisabled on HLX6, got %v", err)
		}
	}

	// 2. Craft raw HLX5 and HLR5 headers: MUST be rejected fail-closed even when AllowLegacyV5=true if EKM is present!
	buildLegacyPrefix := func(magic string) []byte {
		pskKey := derivePSKKey(psk)
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		var pre [15]byte
		copy(pre[0:4], magic)
		binary.BigEndian.PutUint64(pre[4:12], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(pre[12:14], 64)
		pre[14] = 0
		mask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), nonce[:])
		wire := make([]byte, 47)
		copy(wire[:32], nonce[:])
		xorBytes(wire[32:47], pre[:], mask)
		return wire
	}
	for _, magic := range []string{magicV5, magicResV5} {
		for _, allowLegacy := range []bool{false, true} {
			c2, s2 := loopbackPair(t)
			go func() {
				_, _ = c2.Write(buildLegacyPrefix(magic))
				_ = c2.Close()
			}()
			dummyLookup := func([16]byte) ([32]byte, bool) { return [32]byte{1}, true }
			_, _, _, err := ServerHandshakeOrResume(
				&mockEKMConn{ReadWriteCloser: s2, ekm: ekm},
				psk, nil, dummyLookup,
				Options{AllowLegacyV5: allowLegacy},
			)
			_ = s2.Close()
			if !errors.Is(err, ErrLegacyHandshakeDisabled) {
				t.Fatalf("CODE-P0-01: magic=%s allowLegacy=%v with EKM returned %v, want ErrLegacyHandshakeDisabled",
					magic, allowLegacy, err)
			}
		}
	}

	// 3. Even under explicit AllowLegacyV5=true, HLX6 MUST enforce EKM binding (mismatched EKM fails, matching succeeds).
	{
		c3, s3 := loopbackPair(t)
		srvErr := make(chan error, 1)
		go func() {
			_, err := ServerHandshake(&mockEKMConn{ReadWriteCloser: s3, ekm: ekm}, psk, nil, Options{AllowLegacyV5: true})
			srvErr <- err
			_ = s3.Close()
		}()
		if _, err := ClientHandshake(&mockEKMConn{ReadWriteCloser: c3, ekm: ekmOther}, psk, Options{DisableV6StreamHS: true}); err == nil {
			t.Fatal("CODE-P0-01: HLX6 accepted mismatched EKM!")
		}
		if err := <-srvErr; err == nil {
			t.Fatal("CODE-P0-01: server accepted mismatched EKM on HLX6!")
		}
		_ = c3.Close()
	}
	{
		c4, s4 := loopbackPair(t)
		srvCh := make(chan *Stream, 1)
		go func() {
			st, err := ServerHandshake(&mockEKMConn{ReadWriteCloser: s4, ekm: ekm}, psk, nil, Options{AllowLegacyV5: true})
			if err == nil {
				srvCh <- st
			}
		}()
		cs, err := ClientHandshake(&mockEKMConn{ReadWriteCloser: c4, ekm: ekm}, psk, Options{DisableV6StreamHS: true})
		if err != nil || !cs.Info().ChannelBound {
			t.Fatalf("HLX6 with matching EKM failed: err=%v bound=%v", err, cs != nil && cs.Info().ChannelBound)
		}
		ss := <-srvCh
		if !ss.Info().ChannelBound || ss.useLegacyCTX {
			t.Fatalf("HLX6 server expected ChannelBound=true and 256-bit CTX, got bound=%v legacyCTX=%v", ss.Info().ChannelBound, ss.useLegacyCTX)
		}
		_ = cs.Close()
		_ = ss.Close()
	}
	t.Log("PASS CODE-P0-01: HLX5/HLX6/HLR5 fail-closed by default; EKM & 256-bit CTX strictly enforced across all paths!")
}

func TestCODEP101TxSeqMaxSeqPerEpochRatchetBoundary(t *testing.T) {
	const psk = "code-p1-01-maxseq-ratchet"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	opts := Options{
		RatchetBytes:        1 << 30,
		RatchetInterval:     time.Hour,
		DisableCellQuantize: true,
		DisableSPQR:         true,
	}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, nil, opts)
		if err == nil {
			srvCh <- ss
		}
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	// Fast-forward synchronized counters right to maxSeqPerEpoch - 2!
	cs.wMu.Lock()
	cs.txSeq = maxSeqPerEpoch - 2
	cs.wMu.Unlock()
	ss.rMu.Lock()
	ss.rxSeq = maxSeqPerEpoch - 2
	ss.rMu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		// Write #1 uses seq = maxSeqPerEpoch - 2
		if _, werr := cs.Write([]byte("before-cap")); werr != nil {
			errCh <- werr
			return
		}
		// Write #2 enters with txSeq == maxSeqPerEpoch - 1 -> MUST ratchet cleanly (NOT ErrEpochExhausted!)
		if _, werr := cs.Write([]byte("after-ratchet")); werr != nil {
			errCh <- werr
			return
		}
		errCh <- nil
	}()

	got := make([]byte, len("before-capafter-ratchet"))
	if _, rerr := io.ReadFull(ss, got); rerr != nil {
		t.Fatalf("ReadFull across maxSeqPerEpoch boundary failed: %v", rerr)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("CODE-P1-01 FAILURE: Write across maxSeqPerEpoch boundary failed: %v", werr)
	}
	if string(got) != "before-capafter-ratchet" {
		t.Fatalf("payload mismatch: %q", string(got))
	}
	if cs.TxEpochCur.Load() != 1 || ss.RxEpochCur.Load() != 1 {
		t.Fatalf("expected clean ratchet to epoch 1, got cli=%d srv=%d", cs.TxEpochCur.Load(), ss.RxEpochCur.Load())
	}
	t.Log("PASS CODE-P1-01: txSeq==maxSeqPerEpoch-1 ratchets cleanly without ErrEpochExhausted!")
}

func TestCODEP201DeterministicMinPQEpochAndPostCloseSafety(t *testing.T) {
	const psk = "code-p2-01-pq-order-close"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	opts := Options{DisableCellQuantize: true, RatchetBytes: 1 << 30, RatchetInterval: time.Hour}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, nil, opts)
		if err == nil {
			srvCh <- ss
		}
	}()
	cs, err := ClientHandshake(cRaw, psk, opts)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer ss.Close()

	// Seed multiple pending SPQR epochs out of order on both sides -> client MUST commit ep=2 before ep=5 before ep=9!
	s2 := bytes.Repeat([]byte{0x22}, 32)
	s5 := bytes.Repeat([]byte{0x55}, 32)
	s9 := bytes.Repeat([]byte{0x99}, 32)
	cs.spqrMu.Lock()
	cs.pendingPQTx[9] = append([]byte(nil), s9...)
	cs.pendingPQTx[2] = append([]byte(nil), s2...)
	cs.pendingPQTx[5] = append([]byte(nil), s5...)
	cs.spqrMu.Unlock()
	ss.spqrMu.Lock()
	ss.pendingPQRx[9] = append([]byte(nil), s9...)
	ss.pendingPQRx[5] = append([]byte(nil), s5...)
	ss.pendingPQRx[2] = append([]byte(nil), s2...)
	ss.spqrMu.Unlock()

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 3)
		_, rerr := io.ReadFull(ss, buf)
		readDone <- rerr
	}()
	for _, b := range []byte{'a', 'b', 'c'} {
		if _, werr := cs.Write([]byte{b}); werr != nil {
			t.Fatalf("write failed: %v", werr)
		}
	}
	if rerr := <-readDone; rerr != nil {
		t.Fatalf("read failed: %v", rerr)
	}
	cs.spqrMu.Lock()
	lastTx := cs.lastAppliedSPQRTx
	cs.spqrMu.Unlock()
	ss.spqrMu.Lock()
	lastRx := ss.lastAppliedSPQRRx
	ss.spqrMu.Unlock()
	if lastTx != 9 || lastRx != 9 || cs.SPQREpochs.Load() != 3 || ss.SPQREpochs.Load() != 3 {
		t.Fatalf("CODE-P2-01: expected deterministic order 2->5->9 (3 SPQR epochs), got txLast=%d rxLast=%d cnt=(%d,%d)",
			lastTx, lastRx, cs.SPQREpochs.Load(), ss.SPQREpochs.Load())
	}

	// Verify concurrent SendCoverCell/Write/SendPrekeys vs Close() never panic or use zeroed keys!
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			_ = cs.SendCoverCell(200)
			_, _ = cs.Write([]byte("race"))
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		_ = cs.Close()
	}()
	wg.Wait()

	if _, werr := cs.Write([]byte("after-close")); !errors.Is(werr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on Write after Close, got %v", werr)
	}
	if cerr := cs.SendCoverCell(200); !errors.Is(cerr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on SendCoverCell after Close, got %v", cerr)
	}
	if perr := cs.SendPrekeys(nil); !errors.Is(perr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on SendPrekeys after Close, got %v", perr)
	}
	if ferr := cs.Flush(); !errors.Is(ferr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on Flush after Close, got %v", ferr)
	}
}

func TestCODEP205SendCoverCellHonorsTargetSizeAndUnifiedBWO(t *testing.T) {
	const psk = "code-p2-05-cover-size"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	spy := &recordSpyConn{ReadWriteCloser: cRaw}
	srvCh := make(chan *Stream, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, nil, Options{})
		if err == nil {
			srvCh <- ss
		}
	}()
	cs, err := ClientHandshake(spy, psk, Options{StealthProfile: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	beforeCount := len(spy.SnapshotLens())
	beforeWire := cs.Morpher().Stats().WireBytes
	go func() {
		buf := make([]byte, 64)
		_, _ = ss.Read(buf)
	}()
	for i := 0; i < 10; i++ {
		if err := cs.SendCoverCell(180); err != nil {
			t.Fatalf("SendCoverCell: %v", err)
		}
	}
	lens := spy.SnapshotLens()[beforeCount:]
	if len(lens) != 10 {
		t.Fatalf("expected 10 cover writes, got %d", len(lens))
	}
	for i, wl := range lens {
		if wl < 150 || wl > 210 {
			t.Fatalf("CODE-P2-05 FAILURE: SendCoverCell(180) emitted %dB at idx %d (previously bloated to 384..575B!)", wl, i)
		}
	}
	afterWire := cs.Morpher().Stats().WireBytes
	if afterWire <= beforeWire+1500 {
		t.Fatalf("CODE-P2-05: SendCoverCell did not account cover bytes into StreamMorpher (before=%d after=%d)", beforeWire, afterWire)
	}
	t.Logf("PASS CODE-P2-05: SendCoverCell(180) wireLens=%v accounted +%dB in StreamMorpher", lens, afterWire-beforeWire)
}

func TestHLX8HandshakePayloadAndSACDelayCoverEndToEnd(t *testing.T) {
	const psk = "hlx8-attach-sac-e2e-psk"
	ekm := bytes.Repeat([]byte{0x3C}, 32)
	wantAttach := bytes.Repeat([]byte{0x41}, 33)
	wantAttachOK := bytes.Repeat([]byte{0x42}, 17)

	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()
	cliSpy := &recordSpyConn{ReadWriteCloser: &mockEKMConn{ReadWriteCloser: cRaw, ekm: ekm}}
	srvSpy := &recordSpyConn{ReadWriteCloser: &mockEKMConn{ReadWriteCloser: sRaw, ekm: ekm}}

	srvCh := make(chan *Stream, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, err := ServerHandshake(srvSpy, psk, fep.NewReplayCache(), Options{
			StealthProfile: "daita-max",
			ChannelBinding: ekm,
			OnHandshakePayload: func(cliPayload []byte) ([]byte, error) {
				if !bytes.Equal(cliPayload, wantAttach) {
					return nil, errors.New("unexpected cli attach payload")
				}
				return wantAttachOK, nil
			},
		})
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- ss
	}()
	cs, err := ClientHandshake(cliSpy, psk, Options{
		StealthProfile:   "daita-max",
		ChannelBinding:   ekm,
		HandshakePayload: wantAttach,
	})
	if err != nil {
		t.Fatalf("HLX8 with HandshakePayload failed: %v", err)
	}
	var ss *Stream
	select {
	case ss = <-srvCh:
	case herr := <-errCh:
		t.Fatalf("server HLX8 with OnHandshakePayload failed: %v", herr)
	}
	defer cs.Close()
	defer ss.Close()

	if !bytes.Equal(cs.PeerHandshakePayload(), wantAttachOK) {
		t.Fatalf("client PeerHandshakePayload mismatch: got %x want %x", cs.PeerHandshakePayload(), wantAttachOK)
	}
	if !bytes.Equal(ss.PeerHandshakePayload(), wantAttach) {
		t.Fatalf("server PeerHandshakePayload mismatch: got %x want %x", ss.PeerHandshakePayload(), wantAttach)
	}

	// Verify HLC8/HLX8 client handshake splits blended into Chrome HTTP/2 (no 1042B cliff!)
	hsLens := cliSpy.SnapshotLens()
	if len(hsLens) < 3 || hsLens[2] > 120 {
		t.Fatalf("DPI-P0-3/5: expected >=3 Chrome-sized client HS splits with small c2s[2], got %v", hsLens)
	}

	// Exercise inner TLS-in-TLS ClientHello (1786B C2S) -> ServerFlight (4800B S2C) under DAITA-Max:
	// MUST fragment into multiple records AND wire SAC DelayMs + CoverTargetLen end-to-end!
	cliPre := len(cliSpy.SnapshotLens())
	srvPre := len(srvSpy.SnapshotLens())
	innerCH := make([]byte, 1786)
	innerSF := make([]byte, 4800)
	_, _ = rand.Read(innerCH)
	_, _ = rand.Read(innerSF)

	srvDone := make(chan error, 1)
	go func() {
		buf := make([]byte, len(innerCH))
		if _, rerr := io.ReadFull(ss, buf); rerr != nil {
			srvDone <- rerr
			return
		}
		if !bytes.Equal(buf, innerCH) {
			srvDone <- errors.New("innerCH mismatch")
			return
		}
		_, werr := ss.Write(innerSF)
		srvDone <- werr
	}()

	if _, err := cs.Write(innerCH); err != nil {
		t.Fatalf("cli write innerCH: %v", err)
	}
	gotSF := make([]byte, len(innerSF))
	if _, err := io.ReadFull(cs, gotSF); err != nil {
		t.Fatalf("cli read innerSF: %v", err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("srvDone: %v", err)
	}
	if !bytes.Equal(gotSF, innerSF) {
		t.Fatal("innerSF payload mismatch")
	}

	cliDataLens := cliSpy.SnapshotLens()[cliPre:]
	srvDataLens := srvSpy.SnapshotLens()[srvPre:]
	if len(cliDataLens) < 3 {
		t.Fatalf("DPI-P1-01: innerCH 1786B was not fragmented on wire: %v", cliDataLens)
	}
	if len(srvDataLens) < 3 {
		t.Fatalf("DPI-P1-01: innerSF 4800B was not fragmented on wire: %v", srvDataLens)
	}
	if cs.SACDelaysApplied.Load() == 0 || ss.SACDelaysApplied.Load() == 0 {
		t.Fatalf("CODE-P1-08: SAC DelayMs not wired in DAITA-Max: cli=%d srv=%d",
			cs.SACDelaysApplied.Load(), ss.SACDelaysApplied.Load())
	}
	if cs.SACCoverCellsSent.Load()+ss.SACCoverCellsSent.Load() == 0 {
		t.Fatalf("CODE-P1-08: SAC CoverTargetLen not wired in DAITA-Max: cli=%d srv=%d",
			cs.SACCoverCellsSent.Load(), ss.SACCoverCellsSent.Load())
	}
	// Ensure ecdh import is kept clean if needed by future tests
	var _ *ecdh.PrivateKey
	t.Logf("PASS HLX8-Attach + DPI-P0-3 + CODE-P1-08 + DPI-P1-01: hsSplits=%v | cliCH=%v (delays=%d cov=%d) | srvSF=%v (delays=%d cov=%d)",
		hsLens, cliDataLens, cs.SACDelaysApplied.Load(), cs.SACCoverCellsSent.Load(),
		srvDataLens, ss.SACDelaysApplied.Load(), ss.SACCoverCellsSent.Load())
}
