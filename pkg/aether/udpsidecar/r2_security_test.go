package udpsidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
)

const testR2ObfsKey = "r2-udpsidecar-obfs-fallback-key"

func testSealC2S(t *testing.T, sk *SessionKeys, seq uint64, pktType byte, flowID, subSeq uint32, pay []byte) []byte {
	t.Helper()
	b, err := SealPacket(nil, sk, true, seq, pktType, flowID, subSeq, pay, false)
	if err != nil {
		t.Fatalf("SealPacket: %v", err)
	}
	return b
}

func testOpenS2C(t *testing.T, sk *SessionKeys, raw []byte) Packet {
	t.Helper()
	_, seq, ok := UnmaskHeader(sk.ObfsSeed, raw)
	if !ok {
		t.Fatalf("UnmaskHeader failed on %dB packet", len(raw))
	}
	pkt, err := OpenPacket(sk, false, seq, raw)
	if err != nil {
		t.Fatalf("OpenPacket: %v", err)
	}
	return pkt
}

// testValidatePeer completes initial RFC 9000 PATH_CHALLENGE/PATH_RESPONSE for a UDP socket
// so bs.peerAddr commits cleanly under TR-03.
func testValidatePeer(t *testing.T, peer *net.UDPConn, srvAddr *net.UDPAddr, sk *SessionKeys, startSeq uint64) uint64 {
	t.Helper()
	p := testSealC2S(t, sk, startSeq, pktProbeReq, 0, 1, nil)
	if _, err := peer.WriteToUDP(p, srvAddr); err != nil {
		t.Fatalf("probe write: %v", err)
	}
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(1 * time.Second))
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("wait challenge: %v", err)
	}
	ch := testOpenS2C(t, sk, buf[:n])
	if ch.Type == pktPathChallenge {
		resp := testSealC2S(t, sk, startSeq+1, pktPathResponse, 0, 0, ch.Payload)
		if _, err := peer.WriteToUDP(resp, srvAddr); err != nil {
			t.Fatalf("path response write: %v", err)
		}
		// Read probe resp or wait briefly for commit
		_ = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _, _ = peer.ReadFromUDP(buf)
		return startSeq + 2
	}
	return startSeq + 1
}

func newTestConfluxSessionPair(t *testing.T) (*conflux.Session, *conflux.Session, [32]byte) {
	t.Helper()
	const psk = "r2-udpsidecar-test-psk-0123456789ab"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	var srvSess *conflux.Session
	srvReady := make(chan *conflux.Session, 1)
	reg := conflux.NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, conflux.SessionConfig{EnableMaybenot: false}, nil)
	reg.SetOnSessionMasterWithCarrier(func(s *conflux.Session, master [32]byte, _ string) {
		select {
		case srvReady <- s:
		default:
		}
	})
	t.Cleanup(func() { _ = reg.Close() })

	c1, s1 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(s1, "reality") }()

	cliSess, err := conflux.NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, conflux.SessionConfig{
		TargetLegs:     1,
		EnableMaybenot: false,
	}, func() (io.ReadWriteCloser, string, error) {
		return c1, "reality", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	t.Cleanup(func() { _ = cliSess.Close() })

	select {
	case srvSess = <-srvReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server session")
	}
	master, ok := cliSess.SessionMaster()
	if !ok {
		t.Fatal("missing SessionMaster")
	}
	return cliSess, srvSess, master
}

// TestR2NC04PerClientInstanceSaltAndOwnedFastPath verifies R2-NC-04:
//  1. Two Client instances attached to the same conflux.Session (same SessionMaster) use
//     distinct non-zero 3-byte instanceSalt values in nonce[1:4] and monotonic pktSeq,
//     preventing ChaCha20-Poly1305 nonce reuse and replay drops.
//  2. Closing an older Client after a newer Client is attached NEVER wipes the newer Client's
//     datagram fast-path hook on conflux.Session!
func TestR2NC04PerClientInstanceSaltAndOwnedFastPath(t *testing.T) {
	cliSess, srvSess, master := newTestConfluxSessionPair(t)

	srv, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	srv.BindSession(srvSess, master)

	df, err := srvSess.OpenDatagramFlow(1, false)
	if err != nil {
		t.Fatalf("OpenDatagramFlow: %v", err)
	}
	defer df.Close()

	var recvMu sync.Mutex
	var received [][]byte
	go func() {
		for {
			pay, rerr := df.Recv(context.Background())
			if rerr != nil {
				return
			}
			recvMu.Lock()
			received = append(received, append([]byte(nil), pay...))
			recvMu.Unlock()
		}
	}()

	opts := ClientOptions{FallbackKey: testR2ObfsKey}
	uc1, err := AttachClient(context.Background(), srv.Addr().String(), cliSess, opts)
	if err != nil {
		t.Fatalf("AttachClient uc1: %v", err)
	}
	uc2, err := AttachClient(context.Background(), srv.Addr().String(), cliSess, opts)
	if err != nil {
		t.Fatalf("AttachClient uc2: %v", err)
	}
	defer uc2.Close()

	if uc1.instanceSalt == ([3]byte{}) || uc2.instanceSalt == ([3]byte{}) {
		t.Fatalf("R2-NC-04 VIOLATION: zero instanceSalt uc1=%x uc2=%x", uc1.instanceSalt, uc2.instanceSalt)
	}
	if uc1.instanceSalt == uc2.instanceSalt {
		t.Fatalf("R2-NC-04 VIOLATION: identical instanceSalt %x across two Client instances", uc1.instanceSalt)
	}

	// Verify distinct wire nonce[1:4] salts & monotonic seq across uc1 and uc2 under same keys.
	if err := uc1.sendPacket(pktDatagram, 1, 1, []byte("from-uc1"), false); err != nil {
		t.Fatalf("uc1 send: %v", err)
	}
	seq1 := uc1.txSeq.Load()
	if err := uc2.sendPacket(pktDatagram, 1, 2, []byte("from-uc2"), false); err != nil {
		t.Fatalf("uc2 send: %v", err)
	}
	seq2 := uc2.txSeq.Load()
	if seq2 <= seq1 {
		t.Fatalf("R2-NC-04 VIOLATION: non-monotonic pktSeq across overlapping clients: seq1=%d seq2=%d", seq1, seq2)
	}

	// Wait until Server has received both datagrams (proving zero nonce/replay collision!).
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		recvMu.Lock()
		n := len(received)
		recvMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	recvMu.Lock()
	gotCount := len(received)
	recvMu.Unlock()
	if gotCount < 2 {
		t.Fatalf("R2-NC-04: expected >=2 datagrams delivered from uc1+uc2, got %d", gotCount)
	}

	// Closing uc1 AFTER uc2 attached MUST NOT wipe uc2's fast-path hook on cliSess!
	_ = uc1.Close()

	// Send via cliSess.SendDatagram: MUST still route through uc2's UDP fast path!
	beforeSent := uc2.PacketsOut.Load()
	if err := cliSess.SendDatagram(42, []byte("after-uc1-close"), false); err != nil {
		t.Fatalf("SendDatagram after uc1.Close: %v", err)
	}
	if uc2.PacketsOut.Load() <= beforeSent {
		t.Fatal("R2-NC-04 VIOLATION: uc1.Close() wiped uc2's datagram fast-path hook on conflux.Session!")
	}
}

// TestR2NC05NoEvictedKeyResurrectionAndPrevKeyExpiry verifies R2-NC-05:
//  1. Out-of-order BindSession(M1) after M1 -> M2 -> M3 never resurrects M1 at txSeq=0.
//  2. Demoted prevKeys cannot hijack bs.peerAddr or open new BulkStreams.
//  3. Expired demoted prevKeys are wiped and deleted from byToken after prevKeyGraceTTL.
func TestR2NC05NoEvictedKeyResurrectionAndPrevKeyExpiry(t *testing.T) {
	_, srvSess, m1 := newTestConfluxSessionPair(t)
	var m2, m3 [32]byte
	_, _ = rand.Read(m2[:])
	_, _ = rand.Read(m3[:])

	var bulkOpened atomic.Int32
	srv, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, func(s *conflux.Session, st *BulkStream) {
		bulkOpened.Add(1)
		_ = st.Close()
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	origTTL := prevKeyGraceTTL
	prevKeyGraceTTL = 60 * time.Millisecond
	t.Cleanup(func() { prevKeyGraceTTL = origTTL })

	obfs := DeriveObfsSeed(nil, testR2ObfsKey)
	k1, _ := DeriveSessionKeys(m1, srvSess.ID, obfs)
	k2, _ := DeriveSessionKeys(m2, srvSess.ID, obfs)
	k3, _ := DeriveSessionKeys(m3, srvSess.ID, obfs)

	// Bind M1 -> M2 -> M3 (evicting M1 into seenTokens history).
	srv.BindSession(srvSess, m1)
	srv.BindSession(srvSess, m2)
	srv.BindSession(srvSess, m3)

	// Out-of-order stale BindSession(M1) MUST be ignored (no resurrection!).
	srv.BindSession(srvSess, m1)

	srv.mu.RLock()
	_, m1Present := srv.byToken[k1.Token]
	_, m3Present := srv.byToken[k3.Token]
	bs := srv.bySID[srvSess.ID]
	srv.mu.RUnlock()
	if m1Present {
		t.Fatal("R2-NC-05 VIOLATION: evicted key M1 was resurrected into byToken!")
	}
	if !m3Present {
		t.Fatal("expected current key M3 to remain bound")
	}

	// Establish a validated peerAddr under M3 (promoting M3 -> active and demoting M2 -> prevKeys!).
	peer1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer1.Close()
	peer2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer2.Close()

	srvAddr, _ := net.ResolveUDPAddr("udp", srv.Addr().String())
	nextSeqM3 := testValidatePeer(t, peer1, srvAddr, k3, 1)

	bs.peerMu.RLock()
	addrBefore := cloneUDPAddr(bs.peerAddr)
	bs.peerMu.RUnlock()
	if !udpAddrEqual(addrBefore, peer1.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("expected peerAddr=%v after M3 keepalive, got %v", peer1.LocalAddr(), addrBefore)
	}

	// Now send pktBulkData sealed under DEMOTED M2 from peer2:
	// MUST NOT update peerAddr AND MUST NOT open a BulkStream!
	pM2Open := testSealC2S(t, k2, 1, pktBulkData, 77, 1, []byte("demoted"))
	_, _ = peer2.WriteToUDP(pM2Open, srvAddr)
	time.Sleep(25 * time.Millisecond)

	bs.peerMu.RLock()
	addrAfterDemoted := cloneUDPAddr(bs.peerAddr)
	bs.peerMu.RUnlock()
	if !udpAddrEqual(addrAfterDemoted, peer1.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("R2-NC-05 VIOLATION: demoted prevKey hijacked peerAddr to %v!", addrAfterDemoted)
	}
	if bulkOpened.Load() != 0 {
		t.Fatal("R2-NC-05 VIOLATION: demoted prevKey opened a new BulkStream!")
	}

	// Wait past prevKeyGraceTTL (60ms) and send another M3 packet -> expired prevKey M2 MUST be wiped & deleted!
	time.Sleep(80 * time.Millisecond)
	pM3Next := testSealC2S(t, k3, nextSeqM3, pktProbeReq, 0, 2, nil)
	_, _ = peer1.WriteToUDP(pM3Next, srvAddr)
	time.Sleep(40 * time.Millisecond)

	srv.mu.RLock()
	_, m2StillPresent := srv.byToken[k2.Token]
	srv.mu.RUnlock()
	if m2StillPresent {
		t.Fatal("R2-NC-05 VIOLATION: expired demoted prevKey M2 was not pruned from byToken!")
	}
}

// TestTR03MigrateProbeRequiresPathChallengeBeforeCommit verifies Cycle-1 partial TR-03:
// An unvalidated UDP source sending pktMigrateProbe with a valid offer.Nonce MUST receive
// pktPathChallenge and MUST NOT commit bs.peerAddr until pktPathResponse succeeds!
func TestTR03MigrateProbeRequiresPathChallengeBeforeCommit(t *testing.T) {
	_, srvSess, master := newTestConfluxSessionPair(t)
	srv, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.BindSession(srvSess, master)
	obfs := DeriveObfsSeed(nil, testR2ObfsKey)
	keys, _ := DeriveSessionKeys(master, srvSess.ID, obfs)
	srvAddr, _ := net.ResolveUDPAddr("udp", srv.Addr().String())

	// Establish initial validated peer1.
	peer1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peer1.Close()
	nextSeq := testValidatePeer(t, peer1, srvAddr, keys, 1)

	// Register migration offer with valid nonce.
	offer, err := NewMigrationOffer("127.0.0.1", uint16(srvAddr.Port), 30*time.Second)
	if err != nil {
		t.Fatalf("NewMigrationOffer: %v", err)
	}
	if err := srv.RegisterMigrationOffer(srvSess.ID, offer); err != nil {
		t.Fatalf("RegisterMigrationOffer: %v", err)
	}

	// Send pktMigrateProbe with valid offer.Nonce from NEW unvalidated peer2!
	peer2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peer2.Close()
	migPkt := testSealC2S(t, keys, nextSeq, pktMigrateProbe, 0, 9, offer.Nonce[:])
	_, _ = peer2.WriteToUDP(migPkt, srvAddr)

	// Peer2 MUST receive pktPathChallenge (NOT immediate pktMigrateAck!).
	_ = peer2.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := peer2.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("TR-03: expected pktPathChallenge on peer2, got err: %v", err)
	}
	respPkt := testOpenS2C(t, keys, buf[:n])
	if respPkt.Type != pktPathChallenge || len(respPkt.Payload) != pathChallengeLen {
		t.Fatalf("TR-03 VIOLATION: expected pktPathChallenge(%dB), got type=%d len=%d", pathChallengeLen, respPkt.Type, len(respPkt.Payload))
	}

	// Verify bs.peerAddr is STILL peer1 (NOT yet committed to peer2!).
	srv.mu.RLock()
	bs := srv.bySID[srvSess.ID]
	srv.mu.RUnlock()
	bs.peerMu.RLock()
	curAddr := cloneUDPAddr(bs.peerAddr)
	bs.peerMu.RUnlock()
	if !udpAddrEqual(curAddr, peer1.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("TR-03 VIOLATION: bs.peerAddr committed to %v BEFORE PATH_RESPONSE!", curAddr)
	}

	// Now echo pktPathResponse from peer2 -> bs.peerAddr MUST commit to peer2 and send pktMigrateAck!
	chalResp := testSealC2S(t, keys, nextSeq+1, pktPathResponse, 0, 0, respPkt.Payload)
	_, _ = peer2.WriteToUDP(chalResp, srvAddr)

	_ = peer2.SetReadDeadline(time.Now().Add(1 * time.Second))
	n2, _, err := peer2.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("TR-03: expected pktMigrateAck after PATH_RESPONSE, got err: %v", err)
	}
	ackPkt := testOpenS2C(t, keys, buf[:n2])
	if ackPkt.Type != pktMigrateOK {
		t.Fatalf("TR-03: expected pktMigrateOK, got type=%d", ackPkt.Type)
	}
	bs.peerMu.RLock()
	finalAddr := cloneUDPAddr(bs.peerAddr)
	bs.peerMu.RUnlock()
	if !udpAddrEqual(finalAddr, peer2.LocalAddr().(*net.UDPAddr)) {
		t.Fatalf("TR-03: expected peerAddr committed to peer2 %v, got %v", peer2.LocalAddr(), finalAddr)
	}
}

// TestR2NC06BulkCloseAndR2NC07ClosedBindNoLeak verifies R2-NC-06 and R2-NC-07.
func TestR2NC06BulkCloseAndR2NC07ClosedBindNoLeak(t *testing.T) {
	// R2-NC-07: BindSession on closed session OR closed server must NOT leak bySID/byToken!
	_, srvSess, master := newTestConfluxSessionPair(t)
	srv, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = srvSess.Close()
	srv.BindSession(srvSess, master)
	srv.mu.RLock()
	sidCnt := len(srv.bySID)
	tokCnt := len(srv.byToken)
	srv.mu.RUnlock()
	if sidCnt != 0 || tokCnt != 0 {
		t.Fatalf("R2-NC-07 VIOLATION: BindSession on closed session leaked bySID=%d byToken=%d", sidCnt, tokCnt)
	}
	_ = srv.Close()

	_, srvSess2, master2 := newTestConfluxSessionPair(t)
	srv.BindSession(srvSess2, master2) // srv is already closed!
	srv.mu.RLock()
	sidCnt2 := len(srv.bySID)
	tokCnt2 := len(srv.byToken)
	srv.mu.RUnlock()
	if sidCnt2 != 0 || tokCnt2 != 0 {
		t.Fatalf("R2-NC-07 VIOLATION: BindSession on closed Server leaked bySID=%d byToken=%d", sidCnt2, tokCnt2)
	}

	// R2-NC-06: pktBulkClose delegates removal to st.Close()'s OnClose rather than eagerly deleting!
	openedCh := make(chan *BulkStream, 1)
	srv2, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, func(_ *conflux.Session, st *BulkStream) {
		openedCh <- st
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	srv2.BindSession(srvSess2, master2)
	obfs := DeriveObfsSeed(nil, testR2ObfsKey)
	keys2, _ := DeriveSessionKeys(master2, srvSess2.ID, obfs)
	srvAddr2, _ := net.ResolveUDPAddr("udp", srv2.Addr().String())

	peer, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peer.Close()
	nextSeq := testValidatePeer(t, peer, srvAddr2, keys2, 1)
	openPkt := testSealC2S(t, keys2, nextSeq, pktBulkData, 99, 1, []byte("open"))
	_, _ = peer.WriteToUDP(openPkt, srvAddr2)

	var st *BulkStream
	select {
	case st = <-openedCh:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for OnBulkStream")
	}

	// Send pktBulkClose while handler still holds st open:
	// R2-NC-06: bs.bulks[99] MUST NOT be eagerly deleted before st.Close() completes!
	closePkt := testSealC2S(t, keys2, nextSeq+1, pktBulkClose, 99, 0, nil)
	_, _ = peer.WriteToUDP(closePkt, srvAddr2)
	time.Sleep(40 * time.Millisecond)

	srv2.mu.RLock()
	bs2 := srv2.bySID[srvSess2.ID]
	srv2.mu.RUnlock()
	bs2.bulkMu.Lock()
	_, trackedBeforeClose := bs2.bulks[99]
	bs2.bulkMu.Unlock()
	if !trackedBeforeClose {
		t.Fatal("R2-NC-06 VIOLATION: pktBulkClose eagerly deleted bs.bulks[99] before st.Close() completed!")
	}

	// Now close st -> BulkConfig.OnClose MUST cleanly remove flow 99 from bs2.bulks!
	_ = st.Close()
	bs2.bulkMu.Lock()
	_, stillExists := bs2.bulks[99]
	bs2.bulkMu.Unlock()
	isClosed := false
	select {
	case <-st.closed:
		isClosed = true
	default:
	}
	if stillExists || !isClosed {
		t.Fatalf("R2-NC-06: expected bulk stream closed and removed via OnClose (exists=%v closed=%v)", stillExists, isClosed)
	}
}

// TestR2NC08DatagramFECCappedAt360BAndIdleEviction verifies R2-NC-08.
func TestR2NC08DatagramFECCappedAt360BAndIdleEviction(t *testing.T) {
	m := newFlowFECMap()
	now := time.Now().UnixNano()

	// Block FEC decoder capped at maxFECSmallDgramBytes (360B) must reject >360B parity packets!
	fdec := m.getOrCreateFECDec(10)
	bigMax := uint16(maxFECSmallDgramBytes + 40)
	malFEC := make([]byte, 7+2*6+int(bigMax))
	binary.BigEndian.PutUint32(malFEC[0:4], 1)
	malFEC[4] = 2
	binary.BigEndian.PutUint16(malFEC[5:7], bigMax)
	binary.BigEndian.PutUint32(malFEC[7:11], 1)
	binary.BigEndian.PutUint16(malFEC[11:13], bigMax)
	binary.BigEndian.PutUint32(malFEC[13:17], 2)
	binary.BigEndian.PutUint16(malFEC[17:19], bigMax)
	if _, _, ok := fdec.Recover(malFEC); ok {
		t.Fatal("R2-NC-08 VIOLATION: datagram fecDecoder accepted maxLen > maxFECSmallDgramBytes!")
	}

	// RLNC decoder capped at maxFECSmallDgramBytes (360B) must reject >360B coded packets!
	rdec := m.getOrCreateRLNCDec(10)
	malRLNC := make([]byte, 11+2*2+int(bigMax))
	binary.BigEndian.PutUint32(malRLNC[0:4], 1)
	malRLNC[4] = 2
	binary.BigEndian.PutUint32(malRLNC[5:9], 0x11223344)
	binary.BigEndian.PutUint16(malRLNC[9:11], bigMax)
	binary.BigEndian.PutUint16(malRLNC[11:13], bigMax)
	binary.BigEndian.PutUint16(malRLNC[13:15], bigMax)
	if got := rdec.AddCoded(malRLNC); len(got) != 0 {
		t.Fatal("R2-NC-08 VIOLATION: datagram rlncDecoder accepted maxLen > maxFECSmallDgramBytes!")
	}

	// Idle eviction removes flows inactive beyond flowFECIdleExpiry!
	_ = m.getOrCreateFECDec(20)
	m.mu.Lock()
	m.flows[10].lastUsed.Store(now - int64(flowFECIdleExpiry) - int64(time.Second))
	m.flows[20].lastUsed.Store(now)
	m.mu.Unlock()
	evicted := m.evictIdle(now)
	if evicted != 1 {
		t.Fatalf("R2-NC-08: expected 1 idle flow evicted, got %d", evicted)
	}
}

// TestR2NC09BulkACKOffloadedFastRetxZeroWindowAndDeadline verifies R2-NC-09.
func TestR2NC09BulkACKOffloadedFastRetxZeroWindowAndDeadline(t *testing.T) {
	var sentCount atomic.Int32
	var inAck atomic.Bool
	var syncSendInsideAck atomic.Int32
	b := NewBulkStream(5, BulkConfig{
		MaxRxBytes: 4096,
	}, func(pktType byte, flowID, subSeq uint32, payload []byte) error {
		if inAck.Load() {
			syncSendInsideAck.Add(1)
		}
		if pktType == pktBulkData {
			sentCount.Add(1)
		}
		return nil
	})
	defer b.Close()

	// 1. Write with already-expired write deadline MUST fail before inserting into b.unacked!
	_ = b.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := b.Write([]byte("expired-write")); err == nil {
		t.Fatal("R2-NC-09: expected timeout error on expired write deadline")
	}
	_ = b.SetWriteDeadline(time.Time{}) // Clear deadline for subsequent fast-retx test!
	b.txMu.Lock()
	unackedAfterTimeout := len(b.unacked)
	b.txMu.Unlock()
	if unackedAfterTimeout != 0 {
		t.Fatalf("R2-NC-09 VIOLATION: timed-out Write inserted %d packets into unacked!", unackedAfterTimeout)
	}

	// 2. Populating 20 unacked packets with oooHints==1 & sentAt older than 15ms (well below 120ms RTO),
	//    then calling onAckPacket MUST NOT synchronously send packets inside onAckPacket (offloaded to
	//    maintenanceLoop) and MUST cap fast-retransmit bursts to <= bulkMaxFastRetxPerTick (8)!
	b.srttUs.Store(500_000) // 500ms SRTT -> RTO >= 1s so maintenance RTO timer doesn't also fire during 40ms wait
	b.txMu.Lock()
	oldTime := time.Now().Add(-20 * time.Millisecond)
	for seq := uint32(1); seq <= 20; seq++ {
		b.unacked[seq] = &bulkTxSlot{seq: seq, data: []byte("chunk"), sentAt: oldTime, oooHints: 1}
	}
	b.nextTxSeq = 21
	b.txMu.Unlock()

	sentCount.Store(0)
	var ackPay [14]byte
	binary.BigEndian.PutUint32(ackPay[0:4], 0)             // cumAck=0
	binary.BigEndian.PutUint64(ackPay[4:12], uint64(1)<<30) // highestSack = 32 > 20, doesn't SACK 1..20!
	inAck.Store(true)
	b.onAckPacket(ackPay[:])
	inAck.Store(false)
	if got := syncSendInsideAck.Load(); got != 0 {
		t.Fatalf("R2-NC-09 VIOLATION: onAckPacket synchronously transmitted %d packets inside Server.readLoop!", got)
	}
	// Let maintenanceLoop drain the queued fast-retx batch; total MUST be capped at <= bulkMaxFastRetxPerTick (8)!
	time.Sleep(40 * time.Millisecond)
	if got := sentCount.Load(); got == 0 || got > bulkMaxFastRetxPerTick {
		t.Fatalf("R2-NC-09 VIOLATION: expected 1..%d capped fast-retx packets, got %d", bulkMaxFastRetxPerTick, got)
	}

	// 3. TR-04 off-by-chunk backpressure: when rxReady is within bulkMaxChunkBytes of maxRxBytes,
	//    buildAckPayload MUST set ackFlagZeroWindow (0x8000) and sack==0!
	b.rxMu.Lock()
	b.rxReady.Write(bytes.Repeat([]byte("R"), 4096-bulkMaxChunkBytes+1))
	b.rxMu.Unlock()
	ackWithBP := b.buildAckPayload()
	sack := binary.BigEndian.Uint64(ackWithBP[4:12])
	flags := binary.BigEndian.Uint16(ackWithBP[12:14])
	if sack != 0 || flags&ackFlagZeroWindow == 0 {
		t.Fatalf("R2-NC-09 VIOLATION: expected zero-window ACK (sack=0, flag=0x8000), got sack=%x flags=%x", sack, flags)
	}
}

// TestR2NC10MultiplePendingPathChallengesNoClobber verifies R2-NC-10:
// Concurrent pktProbeReq from two distinct peers occupy separate pendingPaths slots
// without overwriting each other, and repeated pktProbeReq from the same peer preserves its nonce.
func TestR2NC10MultiplePendingPathChallengesNoClobber(t *testing.T) {
	_, srvSess, master := newTestConfluxSessionPair(t)
	srv, err := StartServer("127.0.0.1:0", nil, testR2ObfsKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.BindSession(srvSess, master)
	obfs := DeriveObfsSeed(nil, testR2ObfsKey)
	keys, _ := DeriveSessionKeys(master, srvSess.ID, obfs)
	srvAddr, _ := net.ResolveUDPAddr("udp", srv.Addr().String())

	// Establish initial peer0 so peerA and peerB both trigger path validation!
	peer0, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peer0.Close()
	initPkt := testSealC2S(t, keys, 1, pktProbeReq, 0, 1, nil)
	_, _ = peer0.WriteToUDP(initPkt, srvAddr)
	time.Sleep(40 * time.Millisecond)

	peerA, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peerA.Close()
	peerB, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer peerB.Close()

	// Send pktProbeReq from peerA, then peerB, then peerA again!
	probeA1 := testSealC2S(t, keys, 2, pktProbeReq, 1, 1, []byte("probeA"))
	probeB1 := testSealC2S(t, keys, 3, pktProbeReq, 2, 1, []byte("probeB"))
	probeA2 := testSealC2S(t, keys, 4, pktProbeReq, 1, 2, []byte("probeA2"))

	_, _ = peerA.WriteToUDP(probeA1, srvAddr)
	buf := make([]byte, 2048)
	_ = peerA.SetReadDeadline(time.Now().Add(1 * time.Second))
	nA1, _, err := peerA.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peerA challenge 1: %v", err)
	}
	chA1 := testOpenS2C(t, keys, buf[:nA1])
	if chA1.Type != pktPathChallenge {
		t.Fatalf("expected pktPathChallenge for peerA, got %d", chA1.Type)
	}

	_, _ = peerB.WriteToUDP(probeB1, srvAddr)
	_ = peerB.SetReadDeadline(time.Now().Add(1 * time.Second))
	nB1, _, err := peerB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peerB challenge 1: %v", err)
	}
	chB1 := testOpenS2C(t, keys, buf[:nB1])
	if chB1.Type != pktPathChallenge {
		t.Fatalf("expected pktPathChallenge for peerB, got %d", chB1.Type)
	}

	// Verify BOTH pending challenges exist simultaneously (no clobber!).
	srv.mu.RLock()
	bs := srv.bySID[srvSess.ID]
	srv.mu.RUnlock()
	bs.peerMu.RLock()
	pendingCnt := len(bs.pendingPaths)
	bs.peerMu.RUnlock()
	if pendingCnt < 2 {
		t.Fatalf("R2-NC-10 VIOLATION: expected >=2 concurrent pending path challenges, got %d", pendingCnt)
	}

	// Repeat probe from peerA MUST reuse peerA's existing unexpired challenge nonce!
	_, _ = peerA.WriteToUDP(probeA2, srvAddr)
	_ = peerA.SetReadDeadline(time.Now().Add(1 * time.Second))
	nA2, _, err := peerA.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peerA challenge 2: %v", err)
	}
	chA2 := testOpenS2C(t, keys, buf[:nA2])
	if !bytes.Equal(chA1.Payload, chA2.Payload) {
		t.Fatalf("R2-NC-10 VIOLATION: same-peer pktProbeReq overwrote active challenge nonce!")
	}
}
