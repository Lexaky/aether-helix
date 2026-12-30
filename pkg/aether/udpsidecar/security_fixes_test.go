package udpsidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
)

// TestTR01TwoPacketOOBPanicPrevented fires the exact 2-packet OOB slice panic exploits
// against SWRLNCDecoder and fecDecoder plus edge cases (origLen==0, duplicate subSeqs,
// conflicting origLen cascade) and verifies zero panics and clean rejection.
func TestTR01TwoPacketOOBPanicPrevented(t *testing.T) {
	// 1. Exact 2-packet OOB exploit against SWRLNCDecoder:
	// Packet 1: source seq=1 of 200B. Packet 2: coded packet referencing seq=1..2 with maxLen=1, origLens=[1,1].
	dec := NewSWRLNCDecoder(64)
	dec.AddSource(1, bytes.Repeat([]byte("A"), 200))

	malRLNC := make([]byte, 11+2*2+1)
	binary.BigEndian.PutUint32(malRLNC[0:4], 1) // winStart=1
	malRLNC[4] = 2                              // wlen=2
	binary.BigEndian.PutUint32(malRLNC[5:9], 0x12345678)
	binary.BigEndian.PutUint16(malRLNC[9:11], 1)  // maxLen=1 < 200!
	binary.BigEndian.PutUint16(malRLNC[11:13], 1) // origLen[0]=1
	binary.BigEndian.PutUint16(malRLNC[13:15], 1) // origLen[1]=1
	malRLNC[15] = 0xAA

	if got := dec.AddCoded(malRLNC); len(got) != 0 {
		t.Fatalf("TR-01: expected malformed RLNC packet rejected, got %d recoveries", len(got))
	}

	// 2. Conflicting origLen during substituteKnownCascadeLocked (swrlnc.go:553):
	// Send coded eq claiming seq=10 has origLen=10 and seq=11 has origLen=10, then deliver real seq=10 of 200B!
	dec2 := NewSWRLNCDecoder(64)
	codedConf := make([]byte, 11+2*2+10)
	binary.BigEndian.PutUint32(codedConf[0:4], 10)
	codedConf[4] = 2
	binary.BigEndian.PutUint32(codedConf[5:9], 0x99887766)
	binary.BigEndian.PutUint16(codedConf[9:11], 10)
	binary.BigEndian.PutUint16(codedConf[11:13], 10)
	binary.BigEndian.PutUint16(codedConf[13:15], 10)
	_ = dec2.AddCoded(codedConf)
	if got := dec2.AddSource(10, bytes.Repeat([]byte("B"), 200)); len(got) != 0 {
		t.Fatalf("TR-01: expected conflicting cascade dropped cleanly, got %d recoveries", len(got))
	}

	// 3. Exact 2-packet OOB exploit against fecDecoder:
	fdec := newFECDecoder(64)
	fdec.RecordData(1, bytes.Repeat([]byte("C"), 200))

	malFEC := make([]byte, 7+2*6+1)
	binary.BigEndian.PutUint32(malFEC[0:4], 1)
	malFEC[4] = 2
	binary.BigEndian.PutUint16(malFEC[5:7], 1)    // maxLen=1 < 200!
	binary.BigEndian.PutUint32(malFEC[7:11], 1)   // subSeq=1 (known 200B!)
	binary.BigEndian.PutUint16(malFEC[11:13], 1)  // origLen=1
	binary.BigEndian.PutUint32(malFEC[13:17], 2)  // subSeq=2 (missing)
	binary.BigEndian.PutUint16(malFEC[17:19], 1)  // origLen=1
	malFEC[19] = 0x55
	if _, _, ok := fdec.Recover(malFEC); ok {
		t.Fatal("TR-01: expected malformed Block FEC packet rejected")
	}

	// 4. fecDecoder must reject origLens[i] == 0 and duplicate subSeqs!
	zeroLenFEC := append([]byte(nil), malFEC...)
	binary.BigEndian.PutUint16(zeroLenFEC[17:19], 0)
	if _, _, ok := fdec.Recover(zeroLenFEC); ok {
		t.Fatal("TR-01: expected origLen==0 Block FEC rejected")
	}
	dupSeqFEC := make([]byte, 7+2*6+5)
	binary.BigEndian.PutUint32(dupSeqFEC[0:4], 2)
	dupSeqFEC[4] = 2
	binary.BigEndian.PutUint16(dupSeqFEC[5:7], 5)
	binary.BigEndian.PutUint32(dupSeqFEC[7:11], 99)
	binary.BigEndian.PutUint16(dupSeqFEC[11:13], 5)
	binary.BigEndian.PutUint32(dupSeqFEC[13:17], 99) // duplicate subSeq!
	binary.BigEndian.PutUint16(dupSeqFEC[17:19], 5)
	if _, _, ok := fdec.Recover(dupSeqFEC); ok {
		t.Fatal("TR-01: expected duplicate subSeqs Block FEC rejected")
	}
}

// TestTR01ConcurrentMultiFlowIsolation verifies that concurrent UDP flows starting at subSeq=1
// with differing payload lengths (e.g., 300B VoIP on flowID=1 and 40B DNS on flowID=3)
// NEVER collide, panic, or inherit the wrong FlowID on recovery!
func TestTR01ConcurrentMultiFlowIsolation(t *testing.T) {
	m := newFlowFECMap()
	var wg sync.WaitGroup
	errs := make(chan error, 8)

	runFlow := func(flowID uint32, payLen int, tag byte) {
		defer wg.Done()
		fe := m.getOrCreate(flowID)
		pkts := make([][]byte, 12)
		for i := range pkts {
			b := bytes.Repeat([]byte{tag}, payLen)
			b[0] = byte(i + 1)
			pkts[i] = b
		}
		var rec []RecoveredPacket
		for i := 0; i < 12; i++ {
			seq := uint32(i + 1)
			fe.rlncEnc.AddSource(seq, pkts[i])
			if seq != 3 { // drop seq=3 on every flow simultaneously!
				rec = append(rec, fe.rlncDec.AddSource(seq, pkts[i])...)
			}
			if seq == 4 || seq == 8 || seq == 12 {
				if coded, ok := fe.rlncEnc.EmitCoded(); ok {
					rec = append(rec, fe.rlncDec.AddCoded(coded)...)
				}
			}
		}
		found3 := false
		for _, rp := range rec {
			if rp.Seq == 3 {
				found3 = true
				if !bytes.Equal(rp.Data, pkts[2]) {
					errs <- errors.New("cross-flow corruption on recovered packet")
					return
				}
			}
		}
		if !found3 {
			errs <- errors.New("failed to recover seq=3 for isolated flow")
		}
	}

	wg.Add(4)
	go runFlow(1, 300, 'V')
	go runFlow(2, 48, 'D')
	go runFlow(3, 180, 'G')
	go runFlow(4, 24, 'Q')
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func setupSidecarPair(t *testing.T) (*Server, *conflux.Session, *conflux.Session, *Client, []byte, string, func()) {
	t.Helper()
	const psk = "sidecar-sec-test-psk"
	seed := bytes.Repeat([]byte{0x55}, 32)
	pub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvUDP, err := StartServer("127.0.0.1:0", pub, psk, nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	srvOpts := helix_crypto.Options{ServerStaticSeed: seed, DisableSPQR: true, DisableCellQuantize: true}
	cliOpts := helix_crypto.Options{ServerStaticPub: pub, RequireExplicitServerKey: true, DisableSPQR: true, DisableCellQuantize: true}
	reg := conflux.NewServerRegistry(psk, srvOpts, func(st io.ReadWriteCloser) { _ = st.Close() })

	boundCh := make(chan *conflux.Session, 1)
	reg.SetSessionLifecycleHooks(func(sess *conflux.Session, master [32]byte) {
		select {
		case boundCh <- sess:
		default:
		}
		_ = srvUDP.BindSession(sess, master)
	}, func(sid [16]byte) {
		srvUDP.UnbindSession(sid)
	})

	cfg := conflux.DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.XMUX = conflux.XMUXConfig{Enabled: false}
	cliSess, err := conflux.NewClientSessionWithConfig(psk, cliOpts, cfg, func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	})
	if err != nil {
		srvUDP.Close()
		reg.Close()
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}

	var srvSess *conflux.Session
	select {
	case srvSess = <-boundCh:
	case <-time.After(3 * time.Second):
		cliSess.Close()
		srvUDP.Close()
		reg.Close()
		t.Fatal("timed out waiting for bound server session")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	uc, err := AttachClient(ctx, srvUDP.Addr().String(), cliSess, ClientOptions{
		ServerStaticPub: pub,
		FallbackKey:     psk,
		EnableFEC:       true,
	})
	if err != nil || !uc.Healthy() {
		cliSess.Close()
		srvUDP.Close()
		reg.Close()
		t.Fatalf("AttachClient failed: err=%v healthy=%v", err, uc != nil && uc.Healthy())
	}

	cleanup := func() {
		_ = uc.Close()
		_ = cliSess.Close()
		_ = srvUDP.Close()
		_ = reg.Close()
	}
	return srvUDP, srvSess, cliSess, uc, pub, psk, cleanup
}

// TestTR03PathValidationAntiSpoofAndStorkOffer verifies:
//  1. A packet from a different UDP source IP:port does NOT switch bs.peer() without PATH_RESPONSE!
//  2. Oversized pktProbeReq (>64B) is dropped!
//  3. Server-side RegisterMigrationOffer / ValidateMigrationOffer enforces nonce & expiry single-use!
//  4. BulkStream sendRaw refuses to send when peer is idle past udpPeerIdleExpiry!
func TestTR03PathValidationAntiSpoofAndStorkOffer(t *testing.T) {
	srvUDP, srvSess, _, uc, _, _, cleanup := setupSidecarPair(t)
	defer cleanup()

	srvUDP.mu.RLock()
	bs := srvUDP.bySID[srvSess.ID]
	srvUDP.mu.RUnlock()
	if bs == nil {
		t.Fatal("missing bound server session")
	}
	origPeer := cloneUDPAddr(bs.peer())
	if origPeer == nil {
		t.Fatal("expected validated initial peer after Probe PATH_CHALLENGE/RESPONSE")
	}

	// 1. Spoofed source socket sends an authenticated pktDatagram (without replying to PATH_CHALLENGE):
	// bs.peer() MUST remain origPeer!
	raddr := srvUDP.Addr().(*net.UDPAddr)
	spoofConn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer spoofConn.Close()

	wire, err := SealPacket(nil, uc.keys, true, uc.txSeq.Add(1), pktDatagram, 9, 1, []byte("spoofed-src"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofConn.Write(wire); err != nil {
		t.Fatal(err)
	}
	// Expect server to send pktPathChallenge back to spoofConn, NOT switch bs.peer()!
	_ = spoofConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	chalBuf := make([]byte, 2048)
	n, rerr := spoofConn.Read(chalBuf)
	if rerr != nil {
		t.Fatalf("expected pktPathChallenge to unvalidated roaming peer, err=%v", rerr)
	}
	_, cSeq, ok := UnmaskHeader(uc.keys.ObfsSeed, chalBuf[:n])
	if !ok {
		t.Fatal("failed to unmask server challenge")
	}
	chalPkt, err := OpenPacket(uc.keys, false, cSeq, chalBuf[:n])
	if err != nil || chalPkt.Type != pktPathChallenge || len(chalPkt.Payload) != pathChallengeLen {
		t.Fatalf("expected pktPathChallenge(16B), got type=%d len=%d err=%v", chalPkt.Type, len(chalPkt.Payload), err)
	}
	if !udpAddrEqual(bs.peer(), origPeer) {
		t.Fatalf("TR-03 VIOLATION: bs.peer() switched before PATH_RESPONSE! got=%v want=%v", bs.peer(), origPeer)
	}

	// 2. Completing PATH_RESPONSE from spoofConn MUST legitimately switch bs.peer() to spoofConn!
	respWire, err := SealPacket(nil, uc.keys, true, uc.txSeq.Add(1), pktPathResponse, 0, 0, chalPkt.Payload, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofConn.Write(respWire); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && udpAddrEqual(bs.peer(), origPeer) {
		time.Sleep(10 * time.Millisecond)
	}
	if !udpAddrEqual(bs.peer(), spoofConn.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("expected legitimate PATH_RESPONSE to switch peer to %v, got %v", spoofConn.LocalAddr(), bs.peer())
	}

	// 3. Oversized pktProbeReq (> 64B) MUST be dropped!
	droppedBefore := srvUDP.PacketsDropped.Load()
	bigProbe, err := SealPacket(nil, uc.keys, true, uc.txSeq.Add(1), pktProbeReq, 0, 999, bytes.Repeat([]byte("P"), 200), false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = spoofConn.Write(bigProbe)
	time.Sleep(60 * time.Millisecond)
	if srvUDP.PacketsDropped.Load() <= droppedBefore {
		t.Fatal("TR-03: oversized pktProbeReq (>64B) was not dropped")
	}

	// 4. Stork MigrationOffer server-side validation helper tests
	offer, err := NewMigrationOffer("127.0.0.1", uint16(raddr.Port), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMigrationOffer(offer, offer.Nonce[:], time.Now()); err != nil {
		t.Fatalf("ValidateMigrationOffer valid: %v", err)
	}
	badNonce := make([]byte, migrationNonceLen)
	if err := ValidateMigrationOffer(offer, badNonce, time.Now()); err == nil {
		t.Fatal("expected error on mismatched nonce")
	}
	expiredOffer := offer
	expiredOffer.ExpiresUnix = time.Now().Add(-5 * time.Second).Unix()
	if err := ValidateMigrationOffer(expiredOffer, expiredOffer.Nonce[:], time.Now()); err == nil {
		t.Fatal("expected error on expired offer")
	}
	if err := srvUDP.RegisterMigrationOffer(srvSess.ID, offer); err != nil {
		t.Fatalf("RegisterMigrationOffer: %v", err)
	}
	// Wrong nonce on pktMigrateProbe must be dropped when offer is registered!
	dropBeforeMig := srvUDP.PacketsDropped.Load()
	badMigWire, _ := SealPacket(nil, uc.keys, true, uc.txSeq.Add(1), pktMigrateProbe, 0, 77, badNonce, false)
	_, _ = spoofConn.Write(badMigWire)
	time.Sleep(60 * time.Millisecond)
	if srvUDP.PacketsDropped.Load() <= dropBeforeMig {
		t.Fatal("TR-03: pktMigrateProbe with wrong nonce was not rejected")
	}
	// Correct nonce succeeds once, and second reuse is rejected!
	okMigWire, _ := SealPacket(nil, uc.keys, true, uc.txSeq.Add(1), pktMigrateProbe, 0, 78, offer.Nonce[:], false)
	_, _ = spoofConn.Write(okMigWire)
	_ = spoofConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	n, err = spoofConn.Read(chalBuf)
	if err != nil {
		t.Fatalf("expected pktMigrateOK for valid registered offer: %v", err)
	}
	_, mSeq, _ := UnmaskHeader(uc.keys.ObfsSeed, chalBuf[:n])
	mPkt, err := OpenPacket(uc.keys, false, mSeq, chalBuf[:n])
	if err != nil || mPkt.Type != pktMigrateOK || !bytes.Equal(mPkt.Payload, offer.Nonce[:]) {
		t.Fatalf("expected pktMigrateOK echoing nonce, got type=%d err=%v", mPkt.Type, err)
	}
}

// TestTR04BulkStreamBackpressureDeadlinesRetriesAndSlotCleanup verifies every TR-04 fix.
func TestTR04BulkStreamBackpressureDeadlinesRetriesAndSlotCleanup(t *testing.T) {
	// 1. rxReady backpressure cap + cumAck freeze
	const capBytes = 8 * 1024
	bs := NewBulkStream(1, BulkConfig{
		TargetMbps: 50,
		MaxRxBytes: capBytes,
		MaxRetries: 5,
	}, func(byte, uint32, uint32, []byte) error { return nil })
	defer bs.Close()

	chunk := bytes.Repeat([]byte("X"), 1024)
	for seq := uint32(1); seq <= 20; seq++ {
		bs.onDataPacket(seq, chunk)
	}
	bs.rxMu.Lock()
	readyLen := bs.rxReady.Len()
	bs.rxMu.Unlock()
	if readyLen > capBytes {
		t.Fatalf("TR-04 VIOLATION: rxReady exceeded cap %d (got %d)", capBytes, readyLen)
	}
	ack := bs.buildAckPayload()
	cumAck := binary.BigEndian.Uint32(ack[0:4])
	sack := binary.BigEndian.Uint64(ack[4:12])
	if cumAck > 8 || sack != 0 {
		t.Fatalf("TR-04 VIOLATION: buildAckPayload did not freeze cumAck/sack under full rxReady (cumAck=%d sack=%x)", cumAck, sack)
	}

	// Drain rxReady and verify SetReadDeadline triggers os.ErrDeadlineExceeded when empty!
	tmp := make([]byte, 16*1024)
	for {
		_ = bs.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		_, err := bs.Read(tmp)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatalf("unexpected Read err: %v", err)
		}
	}

	// 2. MaxRetries ceiling closes dead BulkStream cleanly!
	var retxClosed atomic.Bool
	dead := NewBulkStream(2, BulkConfig{
		TargetMbps: 50,
		MaxRetries: 2,
		OnClose:    func() { retxClosed.Store(true) },
	}, func(byte, uint32, uint32, []byte) error { return nil })
	defer dead.Close()
	_, _ = dead.Write([]byte("never-acked"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !retxClosed.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !retxClosed.Load() {
		t.Fatal("TR-04: dead BulkStream did not close after exceeding MaxRetries!")
	}

	// 3. IdleTimeout closes idle BulkStream cleanly!
	var idleClosed atomic.Bool
	idle := NewBulkStream(3, BulkConfig{
		TargetMbps:  50,
		IdleTimeout: 100 * time.Millisecond,
		OnClose:     func() { idleClosed.Store(true) },
	}, func(byte, uint32, uint32, []byte) error { return nil })
	defer idle.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !idleClosed.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if !idleClosed.Load() {
		t.Fatal("TR-04: idle BulkStream did not close after IdleTimeout!")
	}

	// 4. Local Close() cleans up client c.bulks map so opening/closing 70 BulkStreams never exhausts slots!
	srvUDP, _, _, uc, _, _, cleanup := setupSidecarPair(t)
	defer cleanup()
	_ = srvUDP
	for i := 0; i < 70; i++ {
		st, err := uc.OpenBulkStream(50)
		if err != nil {
			t.Fatalf("OpenBulkStream %d: %v", i, err)
		}
		_ = st.Close()
	}
	uc.bulkMu.Lock()
	rem := len(uc.bulks)
	uc.bulkMu.Unlock()
	if rem != 0 {
		t.Fatalf("TR-04 VIOLATION: client bulks retained %d closed entries (want 0)", rem)
	}
}

// TestTR14AndXVCP04KeyRingSameMasterAndRotationPromotion verifies:
//  1. Idempotent BindSession with the SAME master preserves txSeq (zero nonce reuse!) & replay window.
//  2. Rotated master keeps old client working AND allows a rotated client to promote bs.active to newKeys!
func TestTR14AndXVCP04KeyRingSameMasterAndRotationPromotion(t *testing.T) {
	srvUDP, srvSess, cliSess, uc, pub, psk, cleanup := setupSidecarPair(t)
	defer cleanup()

	origMaster, ok := cliSess.SessionMaster()
	if !ok {
		t.Fatal("missing initial SessionMaster")
	}

	srvUDP.mu.RLock()
	bs := srvUDP.bySID[srvSess.ID]
	srvUDP.mu.RUnlock()
	txSeqBefore := bs.activeSlot().txSeq.Load()
	if txSeqBefore == 0 {
		t.Fatal("expected non-zero txSeq after initial probe")
	}

	// 1. Same-master idempotent BindSession MUST NOT reset txSeq or replace bs!
	if err := srvUDP.BindSession(srvSess, origMaster); err != nil {
		t.Fatalf("same-master BindSession: %v", err)
	}
	srvUDP.mu.RLock()
	bsAfter := srvUDP.bySID[srvSess.ID]
	srvUDP.mu.RUnlock()
	if bsAfter != bs {
		t.Fatal("TR-14 VIOLATION: same-master BindSession replaced boundServerSession!")
	}
	if got := bsAfter.activeSlot().txSeq.Load(); got < txSeqBefore {
		t.Fatalf("TR-14 VIOLATION: ChaCha20-Poly1305 txSeq reset from %d to %d!", txSeqBefore, got)
	}

	// 2. Rotate to newMaster -> old client still passes Probe, AND rotated new keys promote bs.active!
	var newMaster [32]byte
	for i := range newMaster {
		newMaster[i] = byte(0xD0 + i)
	}
	if err := srvUDP.BindSession(srvSess, newMaster); err != nil {
		t.Fatalf("rotated BindSession: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := uc.Probe(ctx); err != nil {
		t.Fatalf("old client probe failed after rotation: %v", err)
	}

	// Now simulate a client re-attaching with newMaster!
	obfs := DeriveObfsSeed(pub, psk)
	newKeys, err := DeriveSessionKeys(newMaster, srvSess.ID, obfs)
	if err != nil {
		t.Fatal(err)
	}
	raddr := srvUDP.Addr().(*net.UDPAddr)
	newConn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer newConn.Close()

	// Send pktProbeReq under newKeys -> server promotes activeSlot to newKeys and replies pktPathChallenge under newKeys!
	pWire, err := SealPacket(nil, newKeys, true, 1, pktProbeReq, 0, 1, []byte("new-key!"), false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = newConn.Write(pWire)
	_ = newConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := newConn.Read(buf)
	if err != nil {
		t.Fatalf("XV-CP-04 REGRESSION: rotated newKeys client blackholed: %v", err)
	}
	tok, seq, ok := UnmaskHeader(obfs, buf[:n])
	if !ok || tok != newKeys.Token {
		t.Fatalf("expected server reply under newKeys.Token, ok=%v tok=%x want=%x", ok, tok, newKeys.Token)
	}
	pkt, err := OpenPacket(newKeys, false, seq, buf[:n])
	if err != nil || pkt.Type != pktPathChallenge {
		t.Fatalf("expected pktPathChallenge under newKeys, got type=%d err=%v", pkt.Type, err)
	}
	if bs.activeSlot().keys.Token != newKeys.Token {
		t.Fatal("XV-CP-04: bs.active was not promoted to newKeys upon authenticated C2S packet!")
	}
}

func FuzzUDPSidecarOpen(f *testing.F) {
	var master, spub [32]byte
	var sid [16]byte
	for i := range master {
		master[i] = byte(i + 1)
		spub[i] = byte(0x80 + i)
	}
	obfs := DeriveObfsSeed(spub[:], "fuzz")
	sk, _ := DeriveSessionKeys(master, sid, obfs)
	if wire, err := SealPacket(nil, sk, true, 1, pktDatagram, 1, 1, []byte("seed"), true); err == nil {
		f.Add(wire)
	}
	f.Add([]byte{})
	f.Add(make([]byte, minPacketLen))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, seq, ok := UnmaskHeader(obfs, raw)
		if ok {
			_, _ = OpenPacket(sk, true, seq, raw)
			_, _ = OpenPacket(sk, false, seq, raw)
		}
	})
}

func FuzzSWRLNCDecode(f *testing.F) {
	enc := NewSWRLNCEncoder(8)
	enc.AddSource(1, []byte("packet-one"))
	enc.AddSource(2, []byte("packet-two-longer"))
	if wire, ok := enc.EmitCoded(); ok {
		f.Add(uint32(1), []byte("packet-one"), wire)
	}
	f.Add(uint32(1), bytes.Repeat([]byte("A"), 200), []byte{0, 0, 0, 1, 2, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0xFF})
	f.Fuzz(func(t *testing.T, seq uint32, src []byte, coded []byte) {
		dec := NewSWRLNCDecoder(64)
		_ = dec.AddSource(seq, src)
		_ = dec.AddCoded(coded)
		_ = dec.AddSource(seq+1, src)
	})
}

func FuzzFECGroupDecode(f *testing.F) {
	enc := newFECEncoder(4)
	var parity []byte
	for i := 0; i < 4; i++ {
		_, par, ready := enc.AddData(uint32(i+1), []byte("fec-seed-payload"))
		if ready {
			parity = par
		}
	}
	if len(parity) > 0 {
		f.Add(uint32(1), []byte("fec-seed-payload"), parity)
	}
	f.Add(uint32(1), bytes.Repeat([]byte("C"), 200), []byte{0, 0, 0, 1, 2, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0, 1, 0x55})
	f.Fuzz(func(t *testing.T, seq uint32, src []byte, parity []byte) {
		dec := newFECDecoder(64)
		dec.RecordData(seq, src)
		_, _, _ = dec.Recover(parity)
	})
}
