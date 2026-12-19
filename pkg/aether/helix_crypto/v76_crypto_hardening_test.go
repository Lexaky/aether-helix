package helix_crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/fep"
)

func TestV76CanonicalHLX9AndHLC9WithCompatAndStrictMode(t *testing.T) {
	const psk = "v76-canonical-xwing-pqlint-test-psk-2026"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	spub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ekm := make([]byte, 32)
	_, _ = rand.Read(ekm)

	// 1. Default full handshake negotiates canonical HLX9 (X-Wing)
	{
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		errCh := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, serr = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
				RequireV76CanonicalKEM:   true,
				ChannelBinding:           ekm,
				OuterPQ:                  boolPtr(false),
			})
			errCh <- serr
		}()
		cliSt, cerr := ClientHandshake(c, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			ChannelBinding:           ekm,
			OuterPQ:                  boolPtr(false),
		})
		if cerr != nil {
			t.Fatalf("HLX9 client failed: %v", cerr)
		}
		if serr := <-errCh; serr != nil {
			t.Fatalf("HLX9 server failed: %v", serr)
		}
		defer cliSt.Close()
		defer srvSt.Close()
		if !strings.Contains(cliSt.Info().PQAlgo, "HLX9") || !strings.Contains(srvSt.Info().PQAlgo, "HLX9") {
			t.Fatalf("expected HLX9 canonical PQAlgo, got cli=%q srv=%q", cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
		}
		msg := []byte("canonical-hlx9-roundtrip-ok")
		go func() { _, _ = cliSt.Write(msg) }()
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(srvSt, buf); err != nil {
			t.Fatalf("HLX9 read failed: %v", err)
		}
		if !bytes.Equal(buf, msg) {
			t.Fatalf("HLX9 payload mismatch")
		}
	}

	// 2. Default compact handshake with PQ outer EKM negotiates canonical HLC9
	{
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		errCh := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, serr = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
				RequireV76CanonicalKEM:   true,
				ChannelBinding:           ekm,
				OuterPQ:                  boolPtr(true),
			})
			errCh <- serr
		}()
		cliSt, cerr := ClientHandshake(c, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			ChannelBinding:           ekm,
			OuterPQ:                  boolPtr(true),
		})
		if cerr != nil {
			t.Fatalf("HLC9 client failed: %v", cerr)
		}
		if serr := <-errCh; serr != nil {
			t.Fatalf("HLC9 server failed: %v", serr)
		}
		defer cliSt.Close()
		defer srvSt.Close()
		if !strings.Contains(cliSt.Info().PQAlgo, "HLC9") || !strings.Contains(srvSt.Info().PQAlgo, "HLC9") {
			t.Fatalf("expected HLC9 canonical PQAlgo, got cli=%q srv=%q", cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
		}
	}

	// 3. v7.5 compat: ForceLegacyHLX8 client works against default v7.6 server,
	//    and is REJECTED fail-closed when RequireV76CanonicalKEM=true.
	for _, strict := range []bool{false, true} {
		c, s := net.Pipe()
		errCh := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, serr = ServerHandshake(s, psk, fep.NewReplayCache(), Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
				RequireV76CanonicalKEM:   strict,
				ChannelBinding:           ekm,
				OuterPQ:                  boolPtr(false),
			})
			if serr != nil {
				_ = s.Close()
			}
			errCh <- serr
		}()
		cliSt, cerr := ClientHandshake(c, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			ForceLegacyHLX8:          true,
			ChannelBinding:           ekm,
			OuterPQ:                  boolPtr(false),
		})
		serr := <-errCh
		if strict {
			if !errors.Is(serr, ErrV76CanonicalRequired) {
				t.Fatalf("strict mode: expected ErrV76CanonicalRequired, got srv=%v cli=%v", serr, cerr)
			}
			_ = c.Close()
			_ = s.Close()
		} else {
			if cerr != nil || serr != nil {
				t.Fatalf("compat mode: expected legacy HLX8 success, got cli=%v srv=%v", cerr, serr)
			}
			if strings.Contains(srvSt.Info().PQAlgo, "HLX9") {
				t.Fatalf("compat mode should report legacy HLX8, got %q", srvSt.Info().PQAlgo)
			}
			_ = cliSt.Close()
			_ = srvSt.Close()
		}
	}
}

func TestV76PQLintCanonicalCombinerBindsEveryInputAndRejectsZeros(t *testing.T) {
	var pskKey [32]byte
	_, _ = rand.Read(pskKey[:])
	ssPQ := bytes.Repeat([]byte{0x11}, 32)
	ssEE := bytes.Repeat([]byte{0x22}, 32)
	ssES := bytes.Repeat([]byte{0x33}, 32)
	ctPQ := bytes.Repeat([]byte{0x44}, 64)
	ekPQ := bytes.Repeat([]byte{0x55}, 64)
	cliX := bytes.Repeat([]byte{0x66}, 32)
	srvX := bytes.Repeat([]byte{0x77}, 32)
	srvS := bytes.Repeat([]byte{0x88}, 32)
	cb := bytes.Repeat([]byte{0x99}, 32)
	cliMsg := []byte("cli-msg")
	srvHdr := []byte("srv-hdr")
	srvBody := []byte("srv-body")

	baseM, _, _, _, _, err := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekPQ, cliX, srvX, srvS, cb, cliMsg, srvHdr, srvBody)
	if err != nil {
		t.Fatalf("deriveXWingSessionKeys failed: %v", err)
	}

	// Zero-secret rejection (PQLint boundary check)
	zero32 := make([]byte, 32)
	if _, _, _, _, _, err := deriveXWingSessionKeys(true, pskKey, zero32, ssEE, ssES, ctPQ, ekPQ, cliX, srvX, srvS, cb, cliMsg, srvHdr, srvBody); !errors.Is(err, ErrZeroSharedSecret) {
		t.Fatalf("expected ErrZeroSharedSecret for zero ssPQ, got %v", err)
	}
	if _, _, _, _, _, err := deriveXWingSessionKeys(true, pskKey, ssPQ, zero32, ssES, ctPQ, ekPQ, cliX, srvX, srvS, cb, cliMsg, srvHdr, srvBody); !errors.Is(err, ErrZeroSharedSecret) {
		t.Fatalf("expected ErrZeroSharedSecret for zero ssEE, got %v", err)
	}
	if _, _, _, _, _, err := deriveCompactSessionKeys(true, pskKey, zero32, ssEE, ssES, cliX, srvX, srvS, cliMsg, srvHdr, srvBody); !errors.Is(err, ErrZeroSharedSecret) {
		t.Fatalf("expected ErrZeroSharedSecret for zero compact cb, got %v", err)
	}

	// Mutating ANY single explicit X-Wing input (ctPQ, ekPQ, cliX, srvX, srvS, cb) MUST alter master!
	mut := func(b []byte) []byte {
		cp := append([]byte(nil), b...)
		cp[0] ^= 0x01
		return cp
	}
	cases := []struct {
		name string
		fn   func() ([32]byte, error)
	}{
		{"ctPQ", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, mut(ctPQ), ekPQ, cliX, srvX, srvS, cb, cliMsg, srvHdr, srvBody)
			return m, e
		}},
		{"ekPQ", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, mut(ekPQ), cliX, srvX, srvS, cb, cliMsg, srvHdr, srvBody)
			return m, e
		}},
		{"cliPubX", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekPQ, mut(cliX), srvX, srvS, cb, cliMsg, srvHdr, srvBody)
			return m, e
		}},
		{"srvPubX", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekPQ, cliX, mut(srvX), srvS, cb, cliMsg, srvHdr, srvBody)
			return m, e
		}},
		{"srvStaticPub", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekPQ, cliX, srvX, mut(srvS), cb, cliMsg, srvHdr, srvBody)
			return m, e
		}},
		{"cb", func() ([32]byte, error) {
			m, _, _, _, _, e := deriveXWingSessionKeys(true, pskKey, ssPQ, ssEE, ssES, ctPQ, ekPQ, cliX, srvX, srvS, mut(cb), cliMsg, srvHdr, srvBody)
			return m, e
		}},
	}
	for _, tc := range cases {
		m, err := tc.fn()
		if err != nil {
			t.Fatalf("%s: unexpected err %v", tc.name, err)
		}
		if m == baseM {
			t.Fatalf("PQLint combiner violation: mutating %s did not change master key!", tc.name)
		}
	}
}

func TestV76SPQRAdversarialDeadlockRecoveryDropReorderAndEpochBounds(t *testing.T) {
	var master [32]byte
	_, _ = rand.Read(master[:])

	cli := NewSPQRBraid(true)
	srv := NewSPQRBraid(false)
	cli.InitEpochChain(master)
	srv.InitEpochChain(master)
	defer cli.Wipe()
	defer srv.Wipe()

	// 1. Signal SPQR CCS 2026 scenario A: drop 6 of the initial 22 EK shards (more than the 3
	//    initial parity shards!), verify old K+3 pause DOES NOT deadlock, and NeedsPCSPush
	//    reactivates fresh Cauchy parity shards until epoch 1 completes!
	var initialShards [][]byte
	for {
		sh, ok := cli.NextOutboundShard()
		if !ok {
			break
		}
		initialShards = append(initialShards, sh)
	}
	if len(initialShards) != spqrEKShards+3 {
		t.Fatalf("expected %d initial EK shards, got %d", spqrEKShards+3, len(initialShards))
	}

	// Adversarially drop 6 shards, reorder remaining 16 shards, and inject duplicates + out-of-range epoch jump!
	kept := initialShards[6:] // 16 < 19 shards -> cannot decode yet!
	// Reverse order + duplicate first 3
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	kept = append(kept, kept[0], kept[1], kept[2])

	// Inject adversarial unbounded epoch jump (epoch=999999) before epoch 1 completes -> MUST be ignored!
	badJump := SPQRShard{Epoch: 999999, Role: spqrRoleEK, Idx: 0}.Marshal()
	if _, _, _, done := srv.OnInboundShardWithMAC(badJump); done {
		t.Fatal("adversarial epoch jump 999999 must not complete")
	}

	for _, sh := range kept {
		if _, _, _, done := srv.OnInboundShardWithMAC(sh); done {
			t.Fatalf("should not complete epoch with only 16 unique shards")
		}
	}

	// Simulate 20s PCS deadline passing while epoch is paused: NeedsPCSPush MUST recover!
	future := time.Now().Add(25 * time.Second)
	var srvSS []byte
	var srvEp uint32
	var srvMAC [32]byte
	var srvDone bool
	for round := 0; round < 5 && !srvDone; round++ {
		if !cli.NeedsPCSPush(20*time.Second, future) {
			t.Fatalf("round %d: NeedsPCSPush returned false while epoch was stalled after >3 drops (DEADLOCK!)", round)
		}
		for {
			sh, ok := cli.NextOutboundShard()
			if !ok {
				break
			}
			ss, ep, mac, done := srv.OnInboundShardWithMAC(sh)
			if done {
				srvSS, srvEp, srvMAC, srvDone = ss, ep, mac, true
				break
			}
		}
	}
	if !srvDone || srvEp != 1 {
		t.Fatalf("PCS push recovery failed to complete epoch 1 on server (done=%v ep=%d)", srvDone, srvEp)
	}
	if cli.Recoveries == 0 {
		t.Fatalf("expected cli.Recoveries > 0 after deadlock push recovery")
	}

	// Now do the SAME >=4-shard drop on server -> client CT direction!
	var ctInitial [][]byte
	for {
		sh, ok := srv.NextOutboundShard()
		if !ok {
			break
		}
		ctInitial = append(ctInitial, sh)
	}
	for _, sh := range ctInitial[5:] { // drop 5 CT shards -> 15 < 17
		if _, _, _, done := cli.OnInboundShardWithMAC(sh); done {
			t.Fatalf("client should not decode CT with only 15 shards")
		}
	}
	var cliSS []byte
	var cliEp uint32
	var cliMAC [32]byte
	var cliDone bool
	for round := 0; round < 5 && !cliDone; round++ {
		if !srv.NeedsPCSPush(20*time.Second, future) {
			t.Fatalf("server NeedsPCSPush deadlocked on CT loss")
		}
		for {
			sh, ok := srv.NextOutboundShard()
			if !ok {
				break
			}
			ss, ep, mac, done := cli.OnInboundShardWithMAC(sh)
			if done {
				cliSS, cliEp, cliMAC, cliDone = ss, ep, mac, true
				break
			}
		}
	}
	if !cliDone || cliEp != 1 {
		t.Fatalf("client failed to complete epoch 1 after CT loss recovery")
	}
	if !bytes.Equal(cliSS, srvSS) || cliMAC != srvMAC {
		t.Fatalf("SPQR epoch 1 secret/MAC mismatch after adversarial drop+reorder recovery!")
	}
}

func TestV76SPQRPoisonedShardRecoveryAndMaxUint32Guard(t *testing.T) {
	srv := NewSPQRBraid(false)
	cli := NewSPQRBraid(true)
	defer srv.Wipe()
	defer cli.Wipe()

	// Feed 19 corrupted EK shards filled with 0xFF (guaranteed to fail FIPS 203 ML-KEM-768 EK modulus check q=3329!)
	for i := byte(0); i < spqrEKShards; i++ {
		sh := SPQRShard{Epoch: 1, Role: spqrRoleEK, Idx: i}
		for j := range sh.Data {
			sh.Data[j] = 0xFF
		}
		if _, _, _, done := srv.OnInboundShardWithMAC(sh.Marshal()); done {
			t.Fatalf("corrupted all-0xFF EK must never pass FIPS 203 validation")
		}
	}
	if srv.Recoveries == 0 {
		t.Fatalf("expected server to reset rxDec and increment Recoveries on corrupted EK")
	}

	// Verify server immediately recovers when genuine client EK shards arrive for the SAME epoch 1!
	var done bool
	for {
		sh, ok := cli.NextOutboundShard()
		if !ok {
			break
		}
		if _, ep, _, ok2 := srv.OnInboundShardWithMAC(sh); ok2 && ep == 1 {
			done = true
			break
		}
	}
	if !done {
		t.Fatalf("server deadlocked after poisoned EK instead of recovering on valid epoch 1 shards")
	}

	// Verify uint32 MaxUint32 wrap-around guard on client
	wrapCli := NewSPQRBraid(true)
	defer wrapCli.Wipe()
	wrapCli.mu.Lock()
	wrapCli.startClientEpochLocked(math.MaxUint32)
	ek := append([]byte(nil), wrapCli.ekBytes...)
	wrapCli.mu.Unlock()
	prov, _ := GetKEMProvider(KEMSuiteMLKEM768)
	_, ct, err := prov.Encapsulate(ek)
	if err != nil {
		t.Fatal(err)
	}
	var finished bool
	for i := byte(0); i < spqrCTShards; i++ {
		sh := SPQREncodeShard(math.MaxUint32, spqrRoleCT, ct, spqrCTShards, i).Marshal()
		if _, ep, _, ok := wrapCli.OnInboundShardWithMAC(sh); ok && ep == math.MaxUint32 {
			finished = true
		}
	}
	if !finished {
		t.Fatalf("expected MaxUint32 epoch to finish cleanly")
	}
	if _, ok := wrapCli.NextOutboundShard(); ok {
		t.Fatalf("MaxUint32 epoch must freeze instead of wrapping around to epoch 0")
	}
}

// mockHQC128Provider exercises the exact NIST FIPS 207 HQC-128 wire sizes (EK=2249B -> 36 shards,
// CT=4481B -> 71 shards) strictly for KEM Agility + GF(2^8) high-K (k=71 > 63) verification.
type mockHQC128Provider struct{}

type mockHQC128Key struct {
	sk [32]byte
	ek []byte
}

func (k *mockHQC128Key) SuiteID() KEMSuiteID           { return KEMSuiteHQC128 }
func (k *mockHQC128Key) EncapsulationKeyBytes() []byte { return k.ek }
func (k *mockHQC128Key) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != HQC128CTSize {
		return nil, errors.New("bad hqc ct len")
	}
	ss := blake3KeyedLenPrefixed(k.sk[:], "mock-hqc128-ss", ct[:32], k.ek[:32])
	return ss[:], nil
}
func (k *mockHQC128Key) Wipe() { wipe(k.sk[:]); wipe(k.ek) }

func (mockHQC128Provider) SuiteID() KEMSuiteID { return KEMSuiteHQC128 }
func (mockHQC128Provider) Name() string        { return "HQC-128-MockTest" }
func (mockHQC128Provider) Family() string      { return "code-based" }
func (mockHQC128Provider) EKSize() int         { return HQC128EKSize }
func (mockHQC128Provider) CTSize() int         { return HQC128CTSize }
func (mockHQC128Provider) SSSize() int         { return HQC128SSSize }
func (mockHQC128Provider) GenerateKey() (PQKEMDecapKey, error) {
	k := &mockHQC128Key{ek: make([]byte, HQC128EKSize)}
	_, _ = rand.Read(k.sk[:])
	copy(k.ek[:32], k.sk[:]) // test-only binding so mock Encapsulate can derive matching ss
	_, _ = rand.Read(k.ek[32:])
	return k, nil
}
func (mockHQC128Provider) Encapsulate(ek []byte) ([]byte, []byte, error) {
	if len(ek) != HQC128EKSize {
		return nil, nil, errors.New("bad hqc ek len")
	}
	ct := make([]byte, HQC128CTSize)
	_, _ = rand.Read(ct)
	ss := blake3KeyedLenPrefixed(ek[:32], "mock-hqc128-ss", ct[:32], ek[:32])
	return ss[:], ct, nil
}

func TestV76KEMAgilityMLKEM1024HybridAndHQC128HighKCauchy(t *testing.T) {
	// 1. Unregistered HQC-128 MUST fail closed!
	if _, err := GetKEMProvider(KEMSuiteHQC128); !errors.Is(err, ErrKEMProviderNotRegistered) {
		t.Fatalf("expected ErrKEMProviderNotRegistered for unregistered HQC-128, got %v", err)
	}
	if _, err := NewSPQRBraidWithSuite(true, KEMSuiteHQC128); !errors.Is(err, ErrKEMProviderNotRegistered) {
		t.Fatalf("expected SPQRBraidWithSuite(HQC128) to fail closed, got %v", err)
	}

	// 2. Built-in ML-KEM-1024 and Dual Hybrid (ML-KEM-768 + ML-KEM-1024) work out of the box!
	for _, suite := range []KEMSuiteID{KEMSuiteMLKEM768, KEMSuiteMLKEM1024, KEMSuiteHybridMLKEM768MLKEM1024} {
		cli, err := NewSPQRBraidWithSuite(true, suite)
		if err != nil {
			t.Fatalf("suite 0x%02x cli init: %v", byte(suite), err)
		}
		srv, err := NewSPQRBraidWithSuite(false, suite)
		if err != nil {
			t.Fatalf("suite 0x%02x srv init: %v", byte(suite), err)
		}
		var master [32]byte
		_, _ = rand.Read(master[:])
		cli.InitEpochChain(master)
		srv.InitEpochChain(master)

		// Exchange EK shards (dropping first 2 to exercise Cauchy parity!)
		var srvSS, cliSS []byte
		var srvMAC, cliMAC [32]byte
		dropped := 0
		for {
			sh, ok := cli.NextOutboundShard()
			if !ok {
				break
			}
			if dropped < 2 {
				dropped++
				continue
			}
			if ss, _, mac, done := srv.OnInboundShardWithMAC(sh); done {
				srvSS, srvMAC = ss, mac
				break
			}
		}
		if len(srvSS) != 32 {
			t.Fatalf("suite 0x%02x: server failed to complete EK braid", byte(suite))
		}
		dropped = 0
		for {
			sh, ok := srv.NextOutboundShard()
			if !ok {
				break
			}
			if dropped < 2 {
				dropped++
				continue
			}
			if ss, _, mac, done := cli.OnInboundShardWithMAC(sh); done {
				cliSS, cliMAC = ss, mac
				break
			}
		}
		if !bytes.Equal(cliSS, srvSS) || cliMAC != srvMAC {
			t.Fatalf("suite 0x%02x: SPQR SS/MAC mismatch!", byte(suite))
		}
		cli.Wipe()
		srv.Wipe()
	}

	// 3. Pluggable FIPS 207 HQC-128 (EK=2249B -> 36 shards, CT=4481B -> 71 shards > 63!):
	//    Proves non-overflowing GF(2^8) Cauchy parity (y = 129+j) AND automatic Hybrid ML-KEM-768+HQC-128!
	if err := RegisterKEMProvider(mockHQC128Provider{}); err != nil {
		t.Fatalf("RegisterKEMProvider(HQC128): %v", err)
	}
	defer UnregisterKEMProvider(KEMSuiteHQC128)

	for _, suite := range []KEMSuiteID{KEMSuiteHQC128, KEMSuiteHybridMLKEM768HQC128} {
		cli, err := NewSPQRBraidWithSuite(true, suite)
		if err != nil {
			t.Fatalf("suite 0x%02x cli: %v", byte(suite), err)
		}
		srv, err := NewSPQRBraidWithSuite(false, suite)
		if err != nil {
			t.Fatalf("suite 0x%02x srv: %v", byte(suite), err)
		}
		var srvSS, cliSS []byte
		dropped := 0
		for {
			sh, ok := cli.NextOutboundShard()
			if !ok {
				break
			}
			if dropped < 3 {
				dropped++
				continue
			}
			if ss, _, _, done := srv.OnInboundShardWithMAC(sh); done {
				srvSS = ss
				break
			}
		}
		if len(srvSS) != 32 {
			t.Fatalf("HQC suite 0x%02x: server EK decode failed (dropped 3)", byte(suite))
		}
		dropped = 0
		for {
			sh, ok := srv.NextOutboundShard()
			if !ok {
				break
			}
			if dropped < 3 {
				dropped++
				continue
			}
			if ss, _, _, done := cli.OnInboundShardWithMAC(sh); done {
				cliSS = ss
				break
			}
		}
		if !bytes.Equal(cliSS, srvSS) {
			t.Fatalf("HQC suite 0x%02x: CT decode or SS mismatch (k=71..88 Cauchy)", byte(suite))
		}
		cli.Wipe()
		srv.Wipe()
	}

	// Ensure ListKEMSuites reports metadata cleanly and blake3/binary imports stay verified
	suites := ListKEMSuites()
	if len(suites) < 3 {
		t.Fatalf("expected >=3 listed KEM suites, got %d", len(suites))
	}
	var chk [4]byte
	binary.BigEndian.PutUint32(chk[:], uint32(len(suites)))
	_ = blake3.Sum256(chk[:])
}
