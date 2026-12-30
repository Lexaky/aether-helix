package helix_crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/fep"
)

// TestCR01HLXBWrapAndHLXAGrace proves:
//   1. Default R4-wire client negotiates HLXB, mixing ssPQ_anon into c2sMask, cliAuth,
//      padLenMask, s2cMask, and session keys (defeating VPS-seizure deanonymization & Phase-0 Flight-2 oracle).
//   2. A passive adversary holding userSecret + sk_s (without ssPQ_anon) cannot verify Flight-2 padLenMask.
//   3. Legacy PreferLegacyHLXA clients still connect cleanly under server HLXA grace, and fail
//      closed when DisableLegacyHLXAGrace is enabled.
func TestCR01HLXBWrapAndHLXAGrace(t *testing.T) {
	var srvSeed [32]byte
	_, _ = rand.Read(srvSeed[:])
	srvPub, _ := DeriveServerStaticPubFromSeed(srvSeed[:])
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()
	ep1, ek1, _ := ring.Active()

	aliceUID := [8]byte{0xAA, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	aliceSec := "cr01-alice-independent-256bit-secret-key"
	lookup := func(uid [8]byte) (string, bool) {
		if uid == aliceUID {
			return aliceSec, true
		}
		return "", false
	}

	// 1. Default HLXB handshake + verify deriveHLXBSessionKeys depends strictly on ssPQAnon
	{
		pskKey := derivePSKKey(aliceSec)
		b32 := func(v byte) []byte { return bytes.Repeat([]byte{v}, 32) }
		m1, _, _, _, _, err := deriveHLXBSessionKeys(
			pskKey, b32(0x01), b32(0x02), b32(0x03), b32(0x04),
			b32(0x05), b32(0x06), b32(0x07), b32(0x08), b32(0x09), b32(0x0A),
			[]byte("cli"), []byte("hdr"), []byte("srv"),
		)
		if err != nil {
			t.Fatalf("deriveHLXBSessionKeys: %v", err)
		}
		m2, _, _, _, _, err := deriveHLXBSessionKeys(
			pskKey, b32(0xFF), b32(0x02), b32(0x03), b32(0x04),
			b32(0x05), b32(0x06), b32(0x07), b32(0x08), b32(0x09), b32(0x0A),
			[]byte("cli"), []byte("hdr"), []byte("srv"),
		)
		if err != nil {
			t.Fatalf("deriveHLXBSessionKeys mutated: %v", err)
		}
		if m1 == m2 {
			t.Fatal("CR-01 FAILURE: mutating ssPQAnon did not change HLXB master key")
		}
		if _, _, _, _, _, err := deriveHLXBSessionKeys(
			pskKey, make([]byte, 32), b32(0x02), b32(0x03), b32(0x04),
			b32(0x05), b32(0x06), b32(0x07), b32(0x08), b32(0x09), b32(0x0A),
			[]byte("cli"), []byte("hdr"), []byte("srv"),
		); !errors.Is(err, ErrZeroSharedSecret) {
			t.Fatalf("expected ErrZeroSharedSecret for zero ssPQAnon, got %v", err)
		}
	}

	// 2. Live HLXB handshake + verify passive observer holding userSecret CANNOT decode Flight 2 padLen!
	{
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		var capturedC2S, capturedS2C bytes.Buffer
		cTap := &tapConn{ReadWriteCloser: cRaw, onWrite: func(p []byte) { capturedC2S.Write(p) }, onRead: func(p []byte) { capturedS2C.Write(p) }}

		rc := fep.NewReplayCache()
		srvDone := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, _, _, serr = ServerHandshakeOrResumeMulti(sRaw, "", rc, nil, Options{
				ServerStaticSeed:         srvSeed[:],
				RequireExplicitServerKey: true,
				AnonPQRing:               ring,
				AnonUserLookup:           lookup,
				DisableCellQuantize:      true,
				DisableSPQR:              true,
			})
			srvDone <- serr
		}()

		cliSt, err := ClientHandshake(cTap, aliceSec, Options{
			ServerStaticPub:          srvPub,
			RequireExplicitServerKey: true,
			AnonPQUserID:             aliceUID,
			AnonPQEpoch:              ep1,
			AnonPQEK:                 ek1,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
		})
		if err != nil {
			t.Fatalf("ClientHandshake(HLXB): %v", err)
		}
		if serr := <-srvDone; serr != nil {
			t.Fatalf("ServerHandshake(HLXB): %v", serr)
		}
		defer cliSt.Close()
		defer srvSt.Close()

		if !strings.Contains(cliSt.Info().PQAlgo, "HLXB") || !strings.Contains(srvSt.Info().PQAlgo, "HLXB") {
			t.Fatalf("expected HLXB PQAlgo, got cli=%q srv=%q", cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
		}

		// Passive Phase-0 oracle test: knowing ONLY userPSKKey + cliNonce + srvNonce must NOT decode Flight-2 padLen!
		cliWire := capturedC2S.Bytes()
		srvWire := capturedS2C.Bytes()
		cliNonce := cliWire[:32]
		srvNonce := srvWire[:32]
		userPSKKey := derivePSKKey(aliceSec)
		legacyPadMask := blake3XOF(userPSKKey[:], 2, []byte("helix-obfukem-s2c-padlen-v5"), cliNonce, srvNonce)
		var guessPad [2]byte
		xorBytes(guessPad[:], srvWire[32:34], legacyPadMask)
		actualPad := len(srvWire) - (34 + 32 + mlkem.CiphertextSize768 + 32)
		if int(binary.BigEndian.Uint16(guessPad[:])) == actualPad {
			t.Fatalf("CR-01 FAILURE: bare userPSKKey still decoded HLXB Flight-2 padLen (%d)!", actualPad)
		}
	}

	// 3. Legacy HLXA client connects under server grace, and fails when DisableLegacyHLXAGrace=true
	for _, disableGrace := range []bool{false, true} {
		cRaw, sRaw := net.Pipe()
		rc := fep.NewReplayCache()
		srvDone := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, _, _, serr = ServerHandshakeOrResumeMulti(sRaw, "", rc, nil, Options{
				ServerStaticSeed:         srvSeed[:],
				RequireExplicitServerKey: true,
				AnonPQRing:               ring,
				AnonUserLookup:           lookup,
				DisableLegacyHLXAGrace:   disableGrace,
				DisableCellQuantize:      true,
				DisableSPQR:              true,
			})
			if serr != nil {
				_ = sRaw.Close()
			}
			srvDone <- serr
		}()

		cliSt, cerr := ClientHandshake(cRaw, aliceSec, Options{
			ServerStaticPub:          srvPub,
			RequireExplicitServerKey: true,
			AnonPQUserID:             aliceUID,
			AnonPQEpoch:              ep1,
			AnonPQEK:                 ek1,
			PreferLegacyHLXA:         true,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
		})
		if disableGrace {
			_ = cRaw.Close()
			serr := <-srvDone
			if cerr == nil || serr == nil {
				t.Fatalf("expected legacy HLXA to fail when DisableLegacyHLXAGrace=true (cerr=%v serr=%v)", cerr, serr)
			}
		} else {
			if cerr != nil {
				t.Fatalf("legacy HLXA grace client failed: %v", cerr)
			}
			if serr := <-srvDone; serr != nil {
				t.Fatalf("legacy HLXA grace server failed: %v", serr)
			}
			if !strings.Contains(cliSt.Info().PQAlgo, "HLXA") || !strings.Contains(srvSt.Info().PQAlgo, "HLXA") {
				t.Fatalf("expected HLXA grace PQAlgo, got cli=%q srv=%q", cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
			}
			_ = cliSt.Close()
			_ = srvSt.Close()
		}
	}
}

type tapConn struct {
	io.ReadWriteCloser
	onWrite func([]byte)
	onRead  func([]byte)
}

func (t *tapConn) Write(p []byte) (int, error) {
	n, err := t.ReadWriteCloser.Write(p)
	if n > 0 && t.onWrite != nil {
		t.onWrite(p[:n])
	}
	return n, err
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.ReadWriteCloser.Read(p)
	if n > 0 && t.onRead != nil {
		t.onRead(p[:n])
	}
	return n, err
}

// TestCR02SPQRIdleBurstNoMACMismatch proves that >20s idle + rapid burst writes NEVER
// overwrite ML-KEM-768 dk/ek for the same epoch, throttle repair cover pushes via lastPCSPush,
// and never trigger ErrSPQREpochMACMismatch!
func TestCR02SPQRIdleBurstNoMACMismatch(t *testing.T) {
	// Part A: Live full-duplex Stream >20s idle + 150 rapid bulk writes BEFORE server replies
	const psk = "cr02-spqr-idle-burst-regression-psk"
	cRaw, sRaw := loopbackPair(t)
	defer cRaw.Close()
	defer sRaw.Close()

	srvCh := make(chan *Stream, 1)
	srvErr := make(chan error, 1)
	go func() {
		ss, err := ServerHandshake(sRaw, psk, fep.NewReplayCache(), Options{
			DisableCellQuantize: true,
		})
		srvCh <- ss
		srvErr <- err
	}()
	cs, err := ClientHandshake(cRaw, psk, Options{
		DisableCellQuantize: true,
	})
	if err != nil {
		t.Fatalf("client hs: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server hs: %v", err)
	}
	ss := <-srvCh
	defer cs.Close()
	defer ss.Close()

	// Backdate client SPQR epochStart by 25s (simulating >20s idle after handshake / epoch completion!)
	cs.spqr.setEpochStart(time.Now().Add(-25 * time.Second))

	// Reader on server drains 150 bulk 16KB messages (previously triggered 108-cell cover flood +
	// txIdx==128 keypair regeneration + deterministic ErrSPQREpochMACMismatch!)
	const numWrites = 150
	chunk := bytes.Repeat([]byte("CR02-BULK-UPLOAD-PAYLOAD-0123456"), 512) // 16384B (0 pad slack!)
	srvDone := make(chan error, 1)
	go func() {
		buf := make([]byte, len(chunk))
		for i := 0; i < numWrites; i++ {
			if _, rerr := io.ReadFull(ss, buf); rerr != nil {
				srvDone <- rerr
				return
			}
			// Only start echoing CT shards back halfway through so client has already blasted >75 writes!
			if i >= 80 && i < 120 {
				_ = ss.SendCoverCell(400)
			}
		}
		// Read one final sync message after client finishes SPQR ratchet!
		syncBuf := make([]byte, 16)
		if _, rerr := io.ReadFull(ss, syncBuf); rerr != nil {
			srvDone <- rerr
			return
		}
		srvDone <- nil
	}()

	for i := 0; i < numWrites; i++ {
		if _, werr := cs.Write(chunk); werr != nil {
			t.Fatalf("client bulk write %d: %v", i, werr)
		}
	}
	// Verify lastPCSPush throttled cover cells (previously emitted 108+ cover cells in milliseconds!)
	if gotCov := cs.SPQRPCSCoverSent.Load(); gotCov > 32 {
		t.Fatalf("CR-02 FAILURE: unthrottled SPQR PCS cover flood emitted %d cells (want <= 32)", gotCov)
	}

	// Read server's CT cover cells & send final sync data triggering client TX SPQR ratchet!
	// Drain server cover cells by having server write a 16B ping back or client reading after sync.
	if _, err := cs.Write([]byte("0123456789ABCDEF")); err != nil {
		t.Fatalf("client final sync write: %v", err)
	}
	if serr := <-srvDone; serr != nil {
		t.Fatalf("CR-02 FAILURE: server read failed (possible ErrSPQREpochMACMismatch): %v", serr)
	}

	// Part B: Direct SPQRBraid test exhausting >128 shard indices across multiple cooldown intervals!
	var master [32]byte
	_, _ = rand.Read(master[:])
	cli := NewSPQRBraid(true)
	srv := NewSPQRBraid(false)
	cli.InitEpochChain(master)
	srv.InitEpochChain(master)
	defer cli.Wipe()
	defer srv.Wipe()

	// Capture original EK and complete server encapsulation from initial shards
	var srvSS []byte
	var srvMAC [32]byte
	var srvDoneB bool
	for {
		sh, ok := cli.NextOutboundShard()
		if !ok {
			break
		}
		if ssB, _, macB, done := srv.OnInboundShardWithMAC(sh); done {
			srvSS, srvMAC, srvDoneB = ssB, macB, true
		}
	}
	if !srvDoneB {
		t.Fatal("server failed to decode initial EK")
	}
	origEK := append([]byte(nil), cli.ekBytes...)

	// Drive 40 cooldown intervals (40 * 4 = 160 repair shards > 128!) WITHOUT regenerating dk/ek!
	simNow := time.Now().Add(25 * time.Second)
	for round := 0; round < 40; round++ {
		if !cli.NeedsPCSPush(20*time.Second, simNow) {
			t.Fatalf("round %d: expected NeedsPCSPush=true after cooldown", round)
		}
		for {
			if _, ok := cli.NextOutboundShard(); !ok {
				break
			}
		}
		// Immediately calling NeedsPCSPush 100ms later MUST be throttled!
		if cli.NeedsPCSPush(20*time.Second, simNow.Add(100*time.Millisecond)) {
			t.Fatalf("round %d: NeedsPCSPush failed to throttle inside cooldown", round)
		}
		simNow = simNow.Add(6 * time.Second)
	}
	if !bytes.Equal(cli.ekBytes, origEK) {
		t.Fatal("CR-02 FAILURE: SPQRBraid regenerated ek/dk for the same epoch after >128 shards!")
	}
	// Now deliver server's CT shards from original EK -> client MUST decapsulate exact matching ss & epochMAC!
	var cliSS []byte
	var cliMAC [32]byte
	var cliDoneB bool
	for {
		sh, ok := srv.NextOutboundShard()
		if !ok {
			break
		}
		if ssC, _, macC, done := cli.OnInboundShardWithMAC(sh); done {
			cliSS, cliMAC, cliDoneB = ssC, macC, true
			break
		}
	}
	if !cliDoneB || !bytes.Equal(cliSS, srvSS) || cliMAC != srvMAC {
		t.Fatalf("CR-02 FAILURE: epoch-1 decapsulation/MAC mismatch after >128 repair shards (done=%v)", cliDoneB)
	}
}

// TestCR04SlotPacerDrainBypassStrictFIFOAndNoDeadlock stress-tests the pacer->bypass transition
// with continuous concurrent writes across Balanced early-window exit under -race, verifying
// 100% strict byte-stream ordering and zero AB/BA deadlock!
func TestCR04SlotPacerDrainBypassStrictFIFOAndNoDeadlock(t *testing.T) {
	const psk = "cr04-pacer-drain-bypass-fifo-test-psk"
	for iter := 0; iter < 8; iter++ {
		c, s := net.Pipe()
		schedCfg := morph.ScheduleConfig{
			BalancedEarlyWindow: 12 * time.Millisecond,
			BalancedMaxSlots:    2,
			MinSlotInterval:     2 * time.Millisecond,
			MaxSlotInterval:     5 * time.Millisecond,
			MaxIdleCoverSlots:   1,
		}
		srvCh := make(chan *Stream, 1)
		srvErr := make(chan error, 1)
		go func() {
			st, err := ServerHandshake(s, psk, fep.NewReplayCache(), Options{
				StealthProfile: string(morph.ProfileBalanced),
				DisableSPQR:    true,
			})
			srvCh <- st
			srvErr <- err
		}()
		cliSt, err := ClientHandshake(c, psk, Options{
			StealthProfile:       string(morph.ProfileBalanced),
			EnableScheduleDriven: true,
			ScheduleConfig:       schedCfg,
			DisableSPQR:          true,
		})
		if err != nil {
			_ = c.Close()
			_ = s.Close()
			t.Fatalf("iter %d client hs: %v", iter, err)
		}
		if serr := <-srvErr; serr != nil {
			_ = cliSt.Close()
			_ = s.Close()
			t.Fatalf("iter %d server hs: %v", iter, serr)
		}
		srvSt := <-srvCh

		const numMsgs = 120
		const msgSize = 64
		var expected bytes.Buffer
		readDone := make(chan error, 1)
		gotBuf := make([]byte, numMsgs*msgSize)
		go func() {
			_, rerr := io.ReadFull(srvSt, gotBuf)
			readDone <- rerr
		}()

		for m := 0; m < numMsgs; m++ {
			blk := make([]byte, msgSize)
			binary.BigEndian.PutUint32(blk[0:4], uint32(m))
			for j := 4; j < msgSize; j++ {
				blk[j] = byte((m*31 + j) & 0xFF)
			}
			expected.Write(blk)
			if m%3 == 0 {
				if _, werr := cliSt.WriteBufferedEarly(blk, false); werr != nil {
					t.Fatalf("iter %d WriteBufferedEarly %d: %v", iter, m, werr)
				}
			} else {
				if _, werr := cliSt.Write(blk); werr != nil {
					t.Fatalf("iter %d Write %d: %v", iter, m, werr)
				}
			}
			if m == 15 {
				time.Sleep(15 * time.Millisecond) // Hit right across BalancedEarlyWindow bypass transition!
			}
		}
		if err := cliSt.Flush(); err != nil {
			t.Fatalf("iter %d Flush: %v", iter, err)
		}
		if rerr := <-readDone; rerr != nil {
			t.Fatalf("iter %d server ReadFull: %v", iter, rerr)
		}
		if !bytes.Equal(gotBuf, expected.Bytes()) {
			t.Fatalf("CR-04 FAILURE iter %d: out-of-order byte corruption across drainBypass!", iter)
		}
		_ = cliSt.Close()
		_ = srvSt.Close()
	}
}

// TestCR05ManifestChainGapsPinningTTLAndWitnessPrimaryVerify exercises every CR-05 hardening check.
func TestCR05ManifestChainGapsPinningTTLAndWitnessPrimaryVerify(t *testing.T) {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	spub, _ := DeriveServerStaticPubFromSeed(seed[:])
	mpub, mpriv, _ := DeriveManifestSigningKey(seed[:])
	wPub1, wPriv1, _ := ed25519.GenerateKey(rand.Reader)
	const now = int64(1766200000)

	// 1. CoSignManifestWitness MUST reject forged/unauthenticated primary signature!
	st1, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           1,
		IssuedAt:        now - 10,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub,
	})
	if err != nil {
		t.Fatal(err)
	}
	forged := *st1
	forged.Signature = append([]byte(nil), st1.Signature...)
	forged.Signature[0] ^= 0xFF
	if _, err := CoSignManifestWitness(wPriv1, &forged); err == nil {
		t.Fatal("CR-05 FAILURE: CoSignManifestWitness co-signed forged primary signature")
	}
	if _, err := CoSignManifestWitnessV2(wPriv1, &forged); err == nil {
		t.Fatal("CR-05 FAILURE: CoSignManifestWitnessV2 co-signed forged primary signature")
	}

	// 2. Witness v2 co-signing & VerifyManifestWitness
	wsV2, err := CoSignManifestWitnessV2(wPriv1, st1)
	if err != nil {
		t.Fatalf("CoSignManifestWitnessV2: %v", err)
	}
	if !VerifyManifestWitness(st1, wsV2) {
		t.Fatal("VerifyManifestWitness rejected valid v2 witness signature")
	}
	if VerifyManifestWitness(&forged, wsV2) {
		t.Fatal("VerifyManifestWitness accepted forged primary signature")
	}

	// 3. Fail closed on malformed pinning key lengths (31B)
	if _, _, err := VerifySignedManifestChain(st1, ManifestVerifyOptions{
		ExpectedSignerPub: mpub[:31],
		NowUnix:           now,
	}); err == nil {
		t.Fatal("CR-05 FAILURE: malformed 31B ExpectedSignerPub silently skipped pinning")
	}
	if _, _, err := VerifySignedManifestChain(st1, ManifestVerifyOptions{
		ExpectedServerStaticPub: spub[:31],
		NowUnix:                 now,
	}); err == nil {
		t.Fatal("CR-05 FAILURE: malformed 31B ExpectedServerStaticPub silently skipped pinning")
	}

	// 4. Reject TTL > 30 days and ExpiresAt == 0
	if _, err := SignServerManifest(mpriv, ServerManifest{
		Epoch:           1,
		IssuedAt:        now,
		ExpiresAt:       now + 31*24*3600,
		ServerStaticPub: spub,
	}); err == nil {
		t.Fatal("CR-05 FAILURE: SignServerManifest accepted TTL > 30 days")
	}
	rawZeroExp := []byte(`{"v":1,"epoch":1,"iat":1766200000,"exp":0,"spub":"` +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" + `"}`)
	badExpStmt := &SignedServerStatement{
		SignerPub: mpub,
		Payload:   rawZeroExp,
		Signature: ed25519.Sign(mpriv, manifestSignMessage(rawZeroExp)),
	}
	if _, _, err := VerifySignedManifestChain(badExpStmt, ManifestVerifyOptions{
		ExpectedSignerPub: mpub,
		NowUnix:           now,
	}); err == nil {
		t.Fatal("CR-05 FAILURE: VerifySignedManifestChain accepted ExpiresAt == 0")
	}

	// 5. Epoch jump 1 -> 4 under strict chain mode:
	//    - Arbitrary PrevManifestHash with NO ChainLinks and NO witness quorum -> REJECTED!
	//    - Valid contiguous ChainLinks (ep2, ep3) bridging h1 -> h3 -> ACCEPTED!
	//    - Valid trusted witness quorum (MinWitnessQuorum >= 1) -> ACCEPTED!
	_, h1, err := VerifySignedManifestChain(st1, ManifestVerifyOptions{ExpectedSignerPub: mpub, ExpectedServerStaticPub: spub, NowUnix: now})
	if err != nil {
		t.Fatal(err)
	}
	st2, _ := SignServerManifest(mpriv, ServerManifest{Epoch: 2, IssuedAt: now + 1, ExpiresAt: now + 3600, ServerStaticPub: spub, PrevManifestHash: h1[:]})
	h2 := ManifestPayloadHash(st2.Payload)
	st3, _ := SignServerManifest(mpriv, ServerManifest{Epoch: 3, IssuedAt: now + 2, ExpiresAt: now + 3600, ServerStaticPub: spub, PrevManifestHash: h2[:]})
	h3 := ManifestPayloadHash(st3.Payload)
	st4, _ := SignServerManifest(mpriv, ServerManifest{Epoch: 4, IssuedAt: now + 3, ExpiresAt: now + 3600, ServerStaticPub: spub, PrevManifestHash: h3[:]})

	// Without ChainLinks or Witness quorum -> MUST fail with ErrManifestChainBroken!
	if _, _, err := VerifySignedManifestChain(st4, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               1,
		LastPayloadHash:         h1,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 3,
	}); !errors.Is(err, ErrManifestChainBroken) {
		t.Fatalf("CR-05 FAILURE: unverified epoch jump 1->4 accepted (got %v, want ErrManifestChainBroken)", err)
	}

	// With signed intermediate ChainLinks (ep2, ep3) -> MUST succeed (offline >6h client)!
	link2, err := SignManifestChainLink(mpriv, 2, h1, h2)
	if err != nil {
		t.Fatal(err)
	}
	link3, err := SignManifestChainLink(mpriv, 3, h2, h3)
	if err != nil {
		t.Fatal(err)
	}
	st4Chained := *st4
	st4Chained.ChainLinks = []ManifestChainLink{link2, link3}
	wire4, err := st4Chained.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed4, err := UnmarshalSignedStatement(wire4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySignedManifestChain(parsed4, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               1,
		LastPayloadHash:         h1,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 3,
	}); err != nil {
		t.Fatalf("CR-05 offline ChainLinks jump 1->4 failed: %v", err)
	}

	// Tampered ChainLink must fail!
	st4BadLink := *st4
	badLink3 := link3
	badLink3.Signature = append([]byte(nil), link3.Signature...)
	badLink3.Signature[0] ^= 0x01
	st4BadLink.ChainLinks = []ManifestChainLink{link2, badLink3}
	if _, _, err := VerifySignedManifestChain(&st4BadLink, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               1,
		LastPayloadHash:         h1,
		HasLastHash:             true,
		RequireHashChain:        true,
		NowUnix:                 now + 3,
	}); !errors.Is(err, ErrManifestChainBroken) {
		t.Fatalf("expected ErrManifestChainBroken on tampered ChainLink, got %v", err)
	}

	// Witness quorum fallback (MinWitnessQuorum=1 with v2 witness sig) on jump 1->4 -> MUST succeed!
	st4Wit := *st4
	ws4, err := CoSignManifestWitnessV2(wPriv1, &st4Wit)
	if err != nil {
		t.Fatal(err)
	}
	st4Wit.WitnessSigs = []WitnessSignature{ws4}
	if _, _, err := VerifySignedManifestChain(&st4Wit, ManifestVerifyOptions{
		ExpectedSignerPub:       mpub,
		ExpectedServerStaticPub: spub,
		LastEpoch:               1,
		LastPayloadHash:         h1,
		HasLastHash:             true,
		RequireHashChain:        true,
		WitnessPubs:             []ed25519.PublicKey{wPub1},
		MinWitnessQuorum:        1,
		NowUnix:                 now + 3,
	}); err != nil {
		t.Fatalf("CR-05 witness quorum jump 1->4 failed: %v", err)
	}
}

// TestCR09HLR7AndXVCP05AnonymousResume verifies HLR7 0-RTT, XV-CP-05 empty/mismatched server PSK,
// ssES0/ssPQ0 ratcheted resSecret, ParsePrekeyEntry FIPS 203 validation, reserved 0x0E rejection,
// math.MinInt64 skew guard, and HLR6 grace mode!
func TestCR09HLR7AndXVCP05AnonymousResume(t *testing.T) {
	var srvSeed [32]byte
	_, _ = rand.Read(srvSeed[:])
	srvPub, _ := DeriveServerStaticPubFromSeed(srvSeed[:])
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	var resSec [32]byte
	_, _ = rand.Read(resSec[:])

	// 1. Overflow-safe timestamp skew check (math.MinInt64 / math.MaxInt64 / 0 / negative)
	now := time.Now().Unix()
	for _, badTS := range []int64{math.MinInt64, -1, 0, now - 61, now + 61, math.MaxInt64} {
		if checkTimestampSkew(now, badTS, maxClockSkewSec) {
			t.Fatalf("CR-09 FAILURE: checkTimestampSkew accepted invalid ts=%d", badTS)
		}
	}
	if !checkTimestampSkew(now, now, maxClockSkewSec) || !checkTimestampSkew(now, now-60, maxClockSkewSec) {
		t.Fatal("checkTimestampSkew rejected valid timestamp")
	}

	// 2. deriveRatchetResSecretV83 MUST depend on both ssES0 and ssPQ0
	var lm [32]byte
	_, _ = rand.Read(lm[:])
	ssES := bytes.Repeat([]byte{0x11}, 32)
	ssPQ := bytes.Repeat([]byte{0x22}, 32)
	nonce := bytes.Repeat([]byte{0x33}, 32)
	r0 := deriveRatchetResSecretV83(lm, resSec, ssES, ssPQ, nonce)
	r1 := deriveRatchetResSecretV83(lm, resSec, bytes.Repeat([]byte{0x99}, 32), ssPQ, nonce)
	r2 := deriveRatchetResSecretV83(lm, resSec, ssES, bytes.Repeat([]byte{0x88}, 32), nonce)
	if r0 == r1 || r0 == r2 {
		t.Fatal("CR-09 FAILURE: deriveRatchetResSecretV83 did not bind ssES0 and ssPQ0")
	}

	// 3. ParsePrekeyEntry MUST reject malformed ML-KEM-768 EK (ACVP coeff >= 3329) fail-closed!
	badEK := buildMutatedMLKEM768EK(t, 0, 3329, 0)
	badRaw := SerializePrekeyEntry(PrekeyEntry{ID: [8]byte{1}, EK: badEK})
	if _, err := ParsePrekeyEntry(badRaw); err == nil {
		t.Fatal("CR-09 FAILURE: ParsePrekeyEntry accepted ML-KEM-768 EK with coeff=3329")
	}
	// And ClientResume0RTT MUST fail closed (not silently downgrade!) if pool contains malformed EK
	badPool := NewPrekeyPool()
	badPool.Add(PrekeyEntry{ID: [8]byte{1}, EK: badEK})
	cBad, sBad := net.Pipe()
	if _, err := ClientResume0RTT(cBad, "user-secret", sid, resSec, Options{
		ServerStaticPub: srvPub,
		PrekeyPool:      badPool,
	}); err == nil {
		t.Fatal("CR-09 FAILURE: ClientResume0RTT silently downgraded on malformed prekey EK")
	}
	_ = cBad.Close()
	_ = sBad.Close()

	// 4. XV-CP-05: Client uses userSecret, Server has psk="" (ZTB/Mail/DisableLegacyPSK) + AnonPQRing!
	//    HLR7 with N1 one-time prekey MUST succeed cleanly without hanging!
	ring, _ := NewAnonPQKeyRing(2)
	defer ring.Close()
	pkStore := NewPrekeyStore(16)
	pkPool := NewPrekeyPool()
	batch, err := pkStore.MintBatchForSession(sid, 2)
	if err != nil {
		t.Fatal(err)
	}
	pkPool.Add(batch...)

	lookupRes := func(id [16]byte) ([][32]byte, bool) {
		if id == sid {
			return [][32]byte{resSec}, true
		}
		return nil, false
	}

	c1, s1 := loopbackPair(t)
	defer c1.Close()
	defer s1.Close()
	rc := fep.NewReplayCache()
	srvDone := make(chan error, 1)
	var srvSt *Stream
	var gotSID [16]byte
	var is0 bool
	go func() {
		var serr error
		srvSt, gotSID, is0, serr = ServerHandshakeOrResumeMulti(s1, "", rc, lookupRes, Options{
			ServerStaticSeed:         srvSeed[:],
			RequireExplicitServerKey: true,
			AnonPQRing:               ring,
			AnonUserLookup:           func([8]byte) (string, bool) { return "", false },
			PrekeyStore:              pkStore,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
		})
		srvDone <- serr
	}()
	cliSt, err := ClientResume0RTT(c1, "alice-per-user-secret-unknown-to-outer-transport", sid, resSec, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		PrekeyPool:               pkPool,
		DisableCellQuantize:      true,
		DisableSPQR:              true,
	})
	if err != nil {
		t.Fatalf("ClientResume0RTT(HLR7 XV-CP-05): %v", err)
	}
	if serr := <-srvDone; serr != nil {
		t.Fatalf("ServerHandshakeOrResumeMulti(HLR7 XV-CP-05 psk=\"\"): %v", serr)
	}
	defer cliSt.Close()
	defer srvSt.Close()
	if !is0 || gotSID != sid || !cliSt.Info().ZeroRTTPQFS || !srvSt.Info().ZeroRTTPQFS {
		t.Fatalf("unexpected HLR7 state: is0=%v sidMatch=%v cliPQ=%v srvPQ=%v", is0, gotSID == sid, cliSt.Info().ZeroRTTPQFS, srvSt.Info().ZeroRTTPQFS)
	}
	if cliSt.GetResumptionSecret() != srvSt.GetResumptionSecret() {
		t.Fatal("HLR7 ratcheted ResumptionSecret mismatch between client and server")
	}
	// Verify encrypted bidirectional data works over HLR7 stream
	msg := []byte("hlr7-anonymous-0rtt-data-ok")
	if _, err := cliSt.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(srvSt, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("HLR7 read mismatch: err=%v got=%q", err, string(got))
	}

	// 5. Reserved flag bits 0x0E rejected on HLR7 (with valid ssES0 + resSecret, R2-CR-01)!
	{
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		cliX0, _ := ecdh.X25519().GenerateKey(rand.Reader)
		srvPubObj, _ := ecdh.X25519().NewPublicKey(srvPub)
		ssES0, _ := cliX0.ECDH(srvPubObj)
		cliPubX0 := cliX0.PublicKey().Bytes()
		var pre [15]byte
		copy(pre[0:4], magicRes83)
		binary.BigEndian.PutUint64(pre[4:12], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(pre[12:14], 48)
		pre[14] = (cipherAES256GCM << 4) | 0x02 // set reserved bit 1!
		pubX0Mask := blake3XOF(srvPub, 32, []byte("helix-hlr7-pubx-v83"), nonce[:])
		sidMask := blake3XOF(ssES0, 16, []byte("helix-hlr7-sid-v83"), nonce[:], cliPubX0, srvPub)
		hdrKey := blake3KeyedLenPrefixed(resSec[:], "helix-hlr7-hdrkey-v83", ssES0, sid[:], nonce[:], cliPubX0, srvPub)
		hdrMask := blake3XOF(hdrKey[:], 15, []byte("helix-hlr7-hdr-v83"), nonce[:], cliPubX0, srvPub)
		wire := make([]byte, 95)
		copy(wire[0:32], nonce[:])
		xorBytes(wire[32:64], cliPubX0, pubX0Mask)
		xorBytes(wire[64:80], sid[:], sidMask)
		xorBytes(wire[80:95], pre[:], hdrMask)
		_, _, _, err := ServerHandshakeOrResumeMulti(&nopReadCloser{bytes.NewReader(wire)}, "", rc, lookupRes, Options{
			ServerStaticSeed: srvSeed[:],
		})
		if err == nil || !strings.Contains(err.Error(), "reserved flag") {
			t.Fatalf("CR-09 FAILURE: expected reserved flag rejection on HLR7, got %v", err)
		}
	}

	// 6. Legacy HLR6 grace supported by default and rejected when DisableLegacyHLR6Grace=true
	const legacyPSK = "hlr6-grace-test-psk"
	for _, disableGrace := range []bool{false, true} {
		cG, sG := loopbackPair(t)
		srvGCh := make(chan error, 1)
		var srvG *Stream
		go func() {
			var serr error
			srvG, _, _, serr = ServerHandshakeOrResumeMulti(sG, legacyPSK, fep.NewReplayCache(), lookupRes, Options{
				ServerStaticSeed:       srvSeed[:],
				DisableLegacyHLR6Grace: disableGrace,
				DisableCellQuantize:    true,
				DisableSPQR:            true,
			})
			if serr != nil {
				_ = sG.Close()
			}
			srvGCh <- serr
		}()
		cliG, cerr := ClientResume0RTT(cG, legacyPSK, sid, resSec, Options{
			ServerStaticPub:     srvPub,
			PreferLegacyHLR6:    true,
			DisableCellQuantize: true,
			DisableSPQR:         true,
		})
		if cerr != nil {
			_ = cG.Close()
			t.Fatalf("ClientResume0RTT(HLR6): %v", cerr)
		}
		_ = cliG.Close()
		serr := <-srvGCh
		if disableGrace {
			if !errors.Is(serr, ErrLegacyHandshakeDisabled) {
				t.Fatalf("expected ErrLegacyHandshakeDisabled when DisableLegacyHLR6Grace=true, got %v", serr)
			}
		} else {
			if serr != nil {
				t.Fatalf("expected HLR6 grace to succeed, got %v", serr)
			}
			_ = srvG.Close()
		}
	}
}

// TestCR10AnonPQKeyRingBackingArrayZeroedOnRotate proves evicted *mlkem.DecapsulationKey768
// slots are zeroed and shifted out of the backing array on Rotate().
func TestCR10AnonPQKeyRingBackingArrayZeroedOnRotate(t *testing.T) {
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	for i := 0; i < 6; i++ {
		if _, _, err := ring.Rotate(); err != nil {
			t.Fatalf("Rotate %d: %v", i, err)
		}
		ring.mu.RLock()
		if len(ring.slots) > 2 {
			ring.mu.RUnlock()
			t.Fatalf("slots len %d > maxKeep 2", len(ring.slots))
		}
		// Inspect FULL backing array beyond len(ring.slots) up to cap(ring.slots)!
		full := ring.slots[:cap(ring.slots)]
		for idx := len(ring.slots); idx < len(full); idx++ {
			if full[idx].dk != nil || full[idx].ekRaw != nil || full[idx].epoch != 0 || len(full[idx].seed) != 0 {
				ring.mu.RUnlock()
				t.Fatalf("CR-10 FAILURE: backing array tail slot[%d] retained evicted key material: epoch=%d dk=%v", idx, full[idx].epoch, full[idx].dk != nil)
			}
		}
		ring.mu.RUnlock()
	}
}

// TestCR11PrevServerStaticSeedFallbackHLXBHLXAHLR7HLR6 verifies §7.6 dual-key rotation grace
// works across HLXB, HLXA, HLR7, and HLR6, and fails closed on invalid PrevServerStaticSeed.
func TestCR11PrevServerStaticSeedFallbackHLXBHLXAHLR7HLR6(t *testing.T) {
	prevSeed, _ := GenerateServerStaticSeed()
	newSeed, _ := GenerateServerStaticSeed()
	prevPub, _ := DeriveServerStaticPubFromSeed(prevSeed)
	ring, _ := NewAnonPQKeyRing(2)
	defer ring.Close()
	ep1, ek1, _ := ring.Active()

	aliceUID := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	aliceSec := "cr11-dual-key-rotation-user-secret-012345"
	lookupUser := func(uid [8]byte) (string, bool) {
		if uid == aliceUID {
			return aliceSec, true
		}
		return "", false
	}

	// Malformed <32B PrevServerStaticSeed MUST fail closed!
	if _, _, _, err := ServerHandshakeOrResumeMulti(&nopReadCloser{bytes.NewReader(make([]byte, 64))}, aliceSec, nil, nil, Options{
		ServerStaticSeed:     newSeed,
		PrevServerStaticSeed: []byte("too-short"),
	}); err == nil {
		t.Fatal("CR-11 FAILURE: malformed <32B PrevServerStaticSeed did not fail closed")
	}

	// 1. HLXB & HLXA with client pinned to prevPub
	for _, legacyHLXA := range []bool{false, true} {
		c, s := net.Pipe()
		srvErr := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var err error
			srvSt, _, _, err = ServerHandshakeOrResumeMulti(s, "", fep.NewReplayCache(), nil, Options{
				ServerStaticSeed:     newSeed,
				PrevServerStaticSeed: prevSeed,
				AnonPQRing:           ring,
				AnonUserLookup:       lookupUser,
				DisableCellQuantize:  true,
				DisableSPQR:          true,
			})
			srvErr <- err
		}()
		cliSt, err := ClientHandshake(c, aliceSec, Options{
			ServerStaticPub:     prevPub, // Pinned to PREVIOUS static key!
			AnonPQUserID:        aliceUID,
			AnonPQEpoch:         ep1,
			AnonPQEK:            ek1,
			PreferLegacyHLXA:    legacyHLXA,
			DisableCellQuantize: true,
			DisableSPQR:         true,
		})
		if err != nil {
			t.Fatalf("CR-11 (legacyHLXA=%v) client failed: %v", legacyHLXA, err)
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("CR-11 (legacyHLXA=%v) server failed: %v", legacyHLXA, err)
		}
		_ = cliSt.Close()
		_ = srvSt.Close()
	}

	// 2. HLR7 & HLR6 with client pinned to prevPub
	var sid [16]byte
	var resSec [32]byte
	_, _ = rand.Read(sid[:])
	_, _ = rand.Read(resSec[:])
	lookupRes := func(id [16]byte) ([][32]byte, bool) {
		if id == sid {
			return [][32]byte{resSec}, true
		}
		return nil, false
	}
	for _, legacyHLR6 := range []bool{false, true} {
		c, s := loopbackPair(t)
		srvErr := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var err error
			srvSt, _, _, err = ServerHandshakeOrResumeMulti(s, aliceSec, fep.NewReplayCache(), lookupRes, Options{
				ServerStaticSeed:     newSeed,
				PrevServerStaticSeed: prevSeed,
				DisableCellQuantize:  true,
				DisableSPQR:          true,
			})
			srvErr <- err
		}()
		cliSt, err := ClientResume0RTT(c, aliceSec, sid, resSec, Options{
			ServerStaticPub:     prevPub, // Pinned to PREVIOUS static key!
			PreferLegacyHLR6:    legacyHLR6,
			DisableCellQuantize: true,
			DisableSPQR:         true,
		})
		if err != nil {
			t.Fatalf("CR-11 (legacyHLR6=%v) client failed: %v", legacyHLR6, err)
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("CR-11 (legacyHLR6=%v) server failed: %v", legacyHLR6, err)
		}
		if cliSt.GetSessionMaster() != srvSt.GetSessionMaster() {
			t.Fatalf("CR-11 (legacyHLR6=%v) session master mismatch", legacyHLR6)
		}
		_ = cliSt.Close()
		_ = srvSt.Close()
	}
}

// TestCR16StreamReadCoverCapUnknownFlagsAndSkewDispatch proves:
//   1. >64 consecutive cover cells trigger ErrTooManyCoverCells and latch rxBroken.
//   2. Unknown frame flags fail closed and latch rxBroken.
//   3. Skewed PSK-masked HLC9/HLX9 fails fast even when AnonPQRing != nil (no 1152B hang!).
func TestCR16StreamReadCoverCapUnknownFlagsAndSkewDispatch(t *testing.T) {
	var key [32]byte
	_, _ = rand.Read(key[:])

	// 1. Consecutive cover-cell ceiling
	{
		var buf bytes.Buffer
		tx, err := newStream(&nopWriteCloser{&buf}, true, cipherAES256GCM, key, key, key, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		if err != nil {
			t.Fatal(err)
		}
		tx.wMu.Lock()
		for i := 0; i < 66; i++ {
			if err := tx.writeFrameLocked(flagCover, nil, 16); err != nil {
				tx.wMu.Unlock()
				t.Fatal(err)
			}
		}
		tx.wMu.Unlock()
		_ = tx.Close()

		rx, err := newStream(&nopReadCloser{bytes.NewReader(buf.Bytes())}, false, cipherAES256GCM, key, key, key, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 32)
		_, rerr := rx.Read(out)
		if !errors.Is(rerr, ErrTooManyCoverCells) {
			t.Fatalf("CR-16 FAILURE: expected ErrTooManyCoverCells after >64 cover cells, got %v", rerr)
		}
		if !rx.rxBroken.Load() {
			t.Fatal("CR-16 FAILURE: rxBroken not latched after ErrTooManyCoverCells")
		}
		_ = rx.Close()
	}

	// 2. Unknown frame flag byte (0x10) MUST fail closed!
	{
		var buf bytes.Buffer
		tx, _ := newStream(&nopWriteCloser{&buf}, true, cipherAES256GCM, key, key, key, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		tx.wMu.Lock()
		_ = tx.writeFrameLocked(0x10, []byte("invalid-flag-payload"), 8)
		tx.wMu.Unlock()
		_ = tx.Close()

		rx, _ := newStream(&nopReadCloser{bytes.NewReader(buf.Bytes())}, false, cipherAES256GCM, key, key, key, Options{
			DisableCellQuantize: true,
			DisableSPQR:         true,
		}, HandshakeInfo{})
		out := make([]byte, 32)
		_, rerr := rx.Read(out)
		if rerr == nil || !strings.Contains(rerr.Error(), "unknown frame flags") {
			t.Fatalf("CR-16 FAILURE: expected unknown frame flags error, got %v", rerr)
		}
		_ = rx.Close()
	}

	// 3. Skewed PSK-masked HLC9 on dual-mode server (psk != "" && AnonPQRing != nil) returns
	//    timestamp skew error IMMEDIATELY without blocking on extra 1152B read!
	{
		const psk = "cr16-skew-fast-fail-psk"
		ring, _ := NewAnonPQKeyRing(2)
		defer ring.Close()
		seed, _ := GenerateServerStaticSeed()
		pskKey := derivePSKKey(psk)
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		var pre [15]byte
		copy(pre[0:4], magicV76Compact)
		binary.BigEndian.PutUint64(pre[4:12], uint64(time.Now().Add(-5*time.Minute).Unix()))
		binary.BigEndian.PutUint16(pre[12:14], 64)
		pre[14] = cipherAES256GCM
		mask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), nonce[:])
		wire := make([]byte, 47)
		copy(wire[:32], nonce[:])
		xorBytes(wire[32:47], pre[:], mask)

		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.Write(wire) // Only 47 bytes! Do NOT close c so blocking 1152B read would hang!
		}()
		doneCh := make(chan error, 1)
		go func() {
			_, _, _, serr := ServerHandshakeOrResumeMulti(s, psk, fep.NewReplayCache(), nil, Options{
				ServerStaticSeed: seed,
				AnonPQRing:       ring,
				AnonUserLookup:   func([8]byte) (string, bool) { return "", false },
			})
			doneCh <- serr
		}()
		select {
		case serr := <-doneCh:
			if serr == nil || !strings.Contains(serr.Error(), "timestamp skew") {
				t.Fatalf("CR-16 FAILURE: expected fast timestamp skew error, got %v", serr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CR-16 FAILURE: skewed HLC9 hung waiting for 1152B in serverHandshakeV82AnonPQ")
		}
		_ = s.Close()
		_ = c.Close()
		wg.Wait()
	}

	// Verify CR-07 constant-time unknown UID rejection on both PQ and classical AKEM
	{
		ring, _ := NewAnonPQKeyRing(2)
		defer ring.Close()
		ep, ek, _ := ring.Active()
		srvK, _ := ecdh.X25519().GenerateKey(rand.Reader)
		cliK, _ := ecdh.X25519().GenerateKey(rand.Reader)
		ssES, _ := cliK.ECDH(srvK.PublicKey())
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		uid := [8]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}
		id, err := SealAnonymousAKEMIdentityPQ(uid, []byte("secret"), ssES, cliK.PublicKey().Bytes(), srvK.PublicKey().Bytes(), ep, ek, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := OpenAnonymousAKEMIdentityPQ(id, ring, ssES, cliK.PublicKey().Bytes(), srvK.PublicKey().Bytes(), nonce, func([8]byte) ([]byte, bool) {
			return nil, false
		}); ok {
			t.Fatal("CR-07 FAILURE: unknown UID accepted")
		}
	}
}

// TestR2CR01HLR7NoUntrustedRelayLeakOrActiveProbeOracle verifies:
//   1. An untrusted Hop-1 relay holding public srvStaticPub CANNOT unmask "HLR7", timestamp,
//      hsPad, flags, or sessionID from captured HLR7 wire bytes.
//   2. A zero-secret active prober holding ONLY srvStaticPub (even after generating their own
//      ephemeral X25519 key and computing ssES0) CANNOT trigger HLR7-specific rejection oracles
//      (reserved flags, bad hsPad, timestamp skew, or PrevServerStaticSeed detection).
func TestR2CR01HLR7NoUntrustedRelayLeakOrActiveProbeOracle(t *testing.T) {
	srvSeed, _ := GenerateServerStaticSeed()
	prevSeed, _ := GenerateServerStaticSeed()
	srvPub, _ := DeriveServerStaticPubFromSeed(srvSeed)
	prevPub, _ := DeriveServerStaticPubFromSeed(prevSeed)

	var sid [16]byte
	var resSec [32]byte
	_, _ = rand.Read(sid[:])
	_, _ = rand.Read(resSec[:])

	// 1. Passive untrusted-relay check: capture raw HLR7 wire bytes and verify srvPub alone
	//    cannot unmask "HLR7" at either offset 32..47 or offset 80..95.
	var captured bytes.Buffer
	_, err := ClientResume0RTT(&r2BufRWC{&captured}, "", sid, resSec, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		DisableCellQuantize:      true,
		DisableSPQR:              true,
	})
	if err != nil {
		t.Fatalf("ClientResume0RTT: %v", err)
	}
	raw := captured.Bytes()
	if len(raw) < 127 {
		t.Fatalf("unexpected short HLR7 wire len %d", len(raw))
	}
	oldMask := blake3XOF(srvPub, 15, []byte("helix-hlr7-hdr-v83"), raw[:32])
	var tryOld [15]byte
	xorBytes(tryOld[:], raw[32:47], oldMask)
	if string(tryOld[:4]) == magicRes83 {
		t.Fatal("R2-CR-01 FAILURE: untrusted relay with public srvPub unmasked HLR7 header at [32:47]!")
	}
	xorBytes(tryOld[:], raw[80:95], oldMask)
	if string(tryOld[:4]) == magicRes83 {
		t.Fatal("R2-CR-01 FAILURE: untrusted relay with public srvPub unmasked HLR7 header at [80:95]!")
	}

	// 2. Zero-secret active prober check: prober knows srvPub & prevPub, generates attX0,
	//    computes ssES0 = DH(attX0, candPub), crafts fake SID + "HLR7" + reserved bit 0x02.
	//    Server MUST fall through identically to random bytes (NEVER emit hlr7 reserved/skew/hsPad oracle!).
	ring, _ := NewAnonPQKeyRing(2)
	defer ring.Close()
	lookupRes := func(id [16]byte) ([][32]byte, bool) {
		if id == sid {
			return [][32]byte{resSec}, true
		}
		return nil, false
	}

	for _, candPub := range [][]byte{srvPub, prevPub} {
		var nonce [32]byte
		var fakeSID [16]byte
		var fakeRes [32]byte
		_, _ = rand.Read(nonce[:])
		_, _ = rand.Read(fakeSID[:])
		_, _ = rand.Read(fakeRes[:])
		attX0, _ := ecdh.X25519().GenerateKey(rand.Reader)
		cpObj, _ := ecdh.X25519().NewPublicKey(candPub)
		ssES0, _ := attX0.ECDH(cpObj)
		attPub := attX0.PublicKey().Bytes()

		var pre [15]byte
		copy(pre[0:4], magicRes83)
		binary.BigEndian.PutUint64(pre[4:12], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(pre[12:14], 48)
		pre[14] = (cipherAES256GCM << 4) | 0x02

		pubMask := blake3XOF(candPub, 32, []byte("helix-hlr7-pubx-v83"), nonce[:])
		sidMask := blake3XOF(ssES0, 16, []byte("helix-hlr7-sid-v83"), nonce[:], attPub, candPub)
		hdrKey := blake3KeyedLenPrefixed(fakeRes[:], "helix-hlr7-hdrkey-v83", ssES0, fakeSID[:], nonce[:], attPub, candPub)
		hdrMask := blake3XOF(hdrKey[:], 15, []byte("helix-hlr7-hdr-v83"), nonce[:], attPub, candPub)

		probe := make([]byte, 95)
		copy(probe[0:32], nonce[:])
		xorBytes(probe[32:64], attPub, pubMask)
		xorBytes(probe[64:80], fakeSID[:], sidMask)
		xorBytes(probe[80:95], pre[:], hdrMask)

		// Even knowing the REAL sid (without resSec), attacker STILL cannot unmask "HLR7"!
		probeKnownSID := append([]byte(nil), probe...)
		xorBytes(probeKnownSID[64:80], sid[:], sidMask)

		for _, payload := range [][]byte{probe, probeKnownSID} {
			c, s := net.Pipe()
			go func(p []byte) {
				_, _ = c.Write(p)
				_ = c.Close()
			}(payload)
			_, _, _, serr := ServerHandshakeOrResumeMulti(s, "", fep.NewReplayCache(), lookupRes, Options{
				ServerStaticSeed:     srvSeed,
				PrevServerStaticSeed: prevSeed,
				AnonPQRing:           ring,
				AnonUserLookup:       func([8]byte) (string, bool) { return "", false },
			})
			_ = s.Close()
			if serr == nil {
				t.Fatal("R2-CR-01 FAILURE: zero-secret active probe succeeded!")
			}
			if strings.Contains(serr.Error(), "hlr7") || strings.Contains(serr.Error(), "reserved flag") || strings.Contains(serr.Error(), "timestamp skew") {
				t.Fatalf("R2-CR-01 FAILURE: zero-secret active probe triggered HLR7 oracle error: %v", serr)
			}
		}
	}
}

type r2BufRWC struct{ *bytes.Buffer }

func (n *r2BufRWC) Close() error { return nil }

// TestRL11SlotPacerRecordsScheduledDataCells verifies streamSlotPacer calls
// morpher.RecordScheduledDataCell on scheduled data writes so cumPayloadBytes > 0 and
// DAITA-Max idle cover does not permanently halt after ~9.8 KB (RL-11).
func TestRL11SlotPacerRecordsScheduledDataCells(t *testing.T) {
	c, s := loopbackPair(t)
	defer c.Close()
	defer s.Close()

	const psk = "rl11-slot-pacer-data-accounting-psk"
	srvSeed, _ := GenerateServerStaticSeed()
	srvPub, _ := DeriveServerStaticPubFromSeed(srvSeed)

	srvErr := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var err error
		srvSt, err = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
			ServerStaticSeed: srvSeed,
			DisableSPQR:      true,
		})
		srvErr <- err
	}()
	cliSt, err := ClientHandshake(c, psk, Options{
		ServerStaticPub:      srvPub,
		StealthProfile:       string(morph.ProfileDAITAMax),
		EnableScheduleDriven: true,
		ScheduleConfig: morph.ScheduleConfig{
			MinSlotInterval:   1 * time.Millisecond,
			MaxSlotInterval:   3 * time.Millisecond,
			MaxIdleCoverSlots: 4,
		},
		DisableSPQR: true,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	defer cliSt.Close()
	if err := <-srvErr; err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}
	defer srvSt.Close()

	// Drain server reads concurrently so backpressure never stalls client pacer.
	payload := bytes.Repeat([]byte("R"), 20*1024)
	rxDone := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, rerr := io.ReadFull(srvSt, got)
		if rerr == nil && !bytes.Equal(got, payload) {
			rerr = errors.New("payload mismatch")
		}
		rxDone <- rerr
	}()

	if _, err := cliSt.Write(payload); err != nil {
		t.Fatalf("cliSt.Write: %v", err)
	}
	if err := cliSt.Flush(); err != nil {
		t.Fatalf("cliSt.Flush: %v", err)
	}
	if err := <-rxDone; err != nil {
		t.Fatalf("server read: %v", err)
	}
	if cliSt.morpher == nil {
		t.Fatal("expected non-nil morpher")
	}
	stats := cliSt.morpher.Stats()
	if stats.PayloadBytes < int64(len(payload)) {
		t.Fatalf("RL-11 FAILURE: morpher.Stats().PayloadBytes=%d < %d (RecordScheduledDataCell not wired!)", stats.PayloadBytes, len(payload))
	}
	if cliSt.ScheduledDataSlots.Load() == 0 {
		t.Fatal("expected ScheduledDataSlots > 0")
	}
}

// TestCO03ManifestEndpointHop1PinsRoundTrip verifies ManifestEndpoint carries Hop-1
// ServerStaticPub and ServerCertPin (dual comma-separated) through Ed25519 sign/verify (CO-03).
func TestCO03ManifestEndpointHop1PinsRoundTrip(t *testing.T) {
	seed, _ := GenerateServerStaticSeed()
	pub, priv, err := DeriveManifestSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	spub, _ := DeriveServerStaticPubFromSeed(seed)
	now := time.Now().Unix()
	const hop1Pub = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const hop1DualPin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const exitPub = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	stmt, err := SignServerManifest(priv, ServerManifest{
		Epoch:           1,
		IssuedAt:        now,
		ExpiresAt:       now + 3600,
		ServerStaticPub: spub,
		Endpoints: []ManifestEndpoint{{
			Name:            "bridge-ru-1",
			Tier:            "bridge",
			Host:            "198.51.100.10",
			TCPPort:         443,
			ServerStaticPub: hop1Pub,
			ServerCertPin:   hop1DualPin,
			ExitStaticPub:   exitPub,
		}},
	})
	if err != nil {
		t.Fatalf("SignServerManifest: %v", err)
	}
	raw, err := stmt.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	decoded, err := UnmarshalSignedStatement(raw)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement: %v", err)
	}
	got, _, err := VerifySignedManifestChain(decoded, ManifestVerifyOptions{
		ExpectedSignerPub:       pub,
		ExpectedServerStaticPub: spub,
		NowUnix:                 now,
	})
	if err != nil {
		t.Fatalf("VerifySignedManifestChain: %v", err)
	}
	if len(got.Endpoints) != 1 || got.Endpoints[0].ServerStaticPub != hop1Pub || got.Endpoints[0].ServerCertPin != hop1DualPin || got.Endpoints[0].ExitStaticPub != exitPub {
		t.Fatalf("CO-03 FAILURE: ManifestEndpoint Hop-1 pins not preserved: %+v", got.Endpoints)
	}
}
