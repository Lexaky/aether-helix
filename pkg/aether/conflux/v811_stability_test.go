package conflux

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// TestV811ServerEvictionOpAttachExpiredAutoResetsSession proves Root Cause #1 fix:
// When a server evicts an idle session (or restarts) after frames were exchanged,
// a returning client's 0-RTT fails cleanly -> immediately forces 1-RTT -> server replies
// with authenticated opAttachExpired (0xA5) -> client auto-closes with SessionExpired()==true
// instead of deadlocking forever on mismatched txSeq/rxNext sequence numbers!
func TestV811ServerEvictionOpAttachExpiredAutoResetsSession(t *testing.T) {
	const psk = "v811-session-evict-test-psk"
	seed := bytes.Repeat([]byte{0x42}, 32)
	pub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvOpts := helix_crypto.Options{ServerStaticSeed: seed, DisableSPQR: true, DisableCellQuantize: true}
	cliOpts := helix_crypto.Options{ServerStaticPub: pub, RequireExplicitServerKey: true, DisableSPQR: true, DisableCellQuantize: true}

	reg := NewServerRegistry(psk, srvOpts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialFn := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() {
			_ = reg.HandleCarrierLeg(s, "direct")
		}()
		return c, "direct", nil
	}

	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 2
	cfg.XMUX = XMUXConfig{Enabled: false}
	cfg.PQRefreshEvery = 5

	sess, err := NewClientSessionWithConfig(psk, cliOpts, cfg, dialFn)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Exchange real traffic so client advances txSeq/rxNext/lastPeerAck > 0.
	st, err := sess.OpenStreamWithTarget("echo.test:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := []byte("hello-before-server-eviction")
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()

	// Simulate server idle eviction / VPS restart: evict the session from ServerRegistry and close it!
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	delete(reg.sessions, sess.ID)
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("expected active session in ServerRegistry")
	}
	_ = srvSess.Close()

	// Client's background recovery must auto-detect opAttachExpired and close sess promptly (< 3s)
	// WITHOUT silently recreating a desynced rxNext=1 session on the server!
	select {
	case <-sess.Closed():
	case <-time.After(3 * time.Second):
		t.Fatalf("REGRESSION: client session hung instead of auto-closing after server eviction (legs=%d)", sess.ActiveLegCount())
	}
	if !sess.SessionExpired() {
		t.Fatal("expected sess.SessionExpired() == true after authenticated opAttachExpired")
	}
	if got := reg.SessionCount(); got != 0 {
		t.Fatalf("REGRESSION: server silently spawned a zombie session on returning hasAuth leg (count=%d)", got)
	}
}

// TestV811ZeroRTTDesyncSelfHealsAndHistoryRing proves Root Cause #2 fix:
//  1. Server's 4-slot resSecretRing accepts an in-flight 0-RTT leg using a slightly older
//     resSecret (simulating concurrent SPQR / ratchet lag) with zero auth failure.
//  2. If a client 0-RTT leg drops with 0 received frames, s.resSecret stays uncorrupted
//     and the very next dial forces 1-RTT instead of 4 consecutive 0-RTT auth failures!
func TestV811ZeroRTTDesyncSelfHealsAndHistoryRing(t *testing.T) {
	const psk = "v811-0rtt-ring-test-psk"
	seed := bytes.Repeat([]byte{0x55}, 32)
	pub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvOpts := helix_crypto.Options{ServerStaticSeed: seed, DisableSPQR: true, DisableCellQuantize: true}
	cliOpts := helix_crypto.Options{ServerStaticPub: pub, RequireExplicitServerKey: true, DisableSPQR: true, DisableCellQuantize: true}

	reg := NewServerRegistry(psk, srvOpts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	dialFn := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() {
			_ = reg.HandleCarrierLeg(s, "direct")
		}()
		return c, "direct", nil
	}

	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 2
	cfg.XMUX = XMUXConfig{Enabled: false}
	cfg.PQRefreshEvery = 5

	sess, err := NewClientSessionWithConfig(psk, cliOpts, cfg, dialFn)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Snapshot the server session and advance its resSecret once (simulating an in-flight SPQR ratchet
	// that happened on server before client's 0-RTT ClientResume0RTT arrived).
	reg.mu.Lock()
	srvSess := reg.sessions[sess.ID]
	reg.mu.Unlock()
	if srvSess == nil {
		t.Fatal("missing server session")
	}
	var spqrSecret [32]byte
	for i := range spqrSecret {
		spqrSecret[i] = byte(0xA0 + i)
	}
	srvSess.legMu.Lock()
	srvSess.setResSecretLocked(spqrSecret)
	srvSess.legMu.Unlock()

	// Client still holds the previous resSecret -> 0-RTT leg MUST succeed via 4-slot history ring!
	if err := sess.dialAndAddLeg(false, true); err != nil {
		t.Fatalf("0-RTT add leg failed: %v", err)
	}
	// Wait briefly for the secondary 0-RTT leg's confirmation PING/PONG to arrive.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.ActiveLegCount() >= 2 {
			sess.legMu.Lock()
			confirmed := len(sess.legs) >= 2 && sess.legs[1].confirmedRx.Load()
			sess.legMu.Unlock()
			if confirmed {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	sess.legMu.Lock()
	legCount := len(sess.legs)
	leg2Confirmed := legCount >= 2 && sess.legs[1].confirmedRx.Load()
	sess.legMu.Unlock()
	if !leg2Confirmed {
		t.Fatalf("expected 0-RTT leg 2 to authenticate via server resSecretRing and confirm via 1-RTT PONG (legs=%d)", legCount)
	}

	// Now simulate a dropped/unconfirmed 0-RTT leg (server never sees it, closes with 0 RX frames):
	// client's s.resSecret must NOT be corrupted and forceFullHandshake must trigger!
	sess.legMu.Lock()
	beforeRes := sess.resSecret
	sess.legMu.Unlock()

	deadCli, deadSrv := net.Pipe()
	go func() {
		// Consume client's 0-RTT bytes and immediately close without replying (simulates TSPU drop / auth reject).
		buf := make([]byte, 2048)
		_, _ = deadSrv.Read(buf)
		_ = deadSrv.Close()
	}()
	if err := sess.attachClientLegMode(deadCli, "direct", false, true); err != nil {
		t.Fatalf("attachClientLegMode dead 0-RTT: %v", err)
	}
	// Wait for rxLegLoop to observe EOF with 0 frames read.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sess.forceFullHandshake.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !sess.forceFullHandshake.Load() {
		t.Fatal("expected unconfirmed 0-RTT EOF to arm forceFullHandshake for immediate 1-RTT recovery")
	}
	sess.legMu.Lock()
	afterRes := sess.resSecret
	sess.legMu.Unlock()
	if afterRes != beforeRes {
		t.Fatal("REGRESSION: unconfirmed 0-RTT leg optimistically mutated s.resSecret before server confirmation!")
	}
}

// TestV811UniProxySkipsUnconfirmedZeroRTTAndCoalescesBulk proves Root Cause #5 fix:
// UniProxy skips unconfirmed 0-RTT legs while a confirmed primary exists, unlocks them once confirmed,
// and keeps tied bulk batches coalesced on one leg instead of flipping per frame.
func TestV811UniProxySkipsUnconfirmedZeroRTTAndCoalescesBulk(t *testing.T) {
	now := time.Now()
	leg1 := newActiveLeg(1, nil, "direct", false, now, now.Add(time.Hour), 25_000, false)
	leg1.confirmedRx.Store(true)
	leg1.ewmaRTTUs.Store(25_000)
	leg1.inflightBytes.Store(leg1.bbr.BulkInflightCapBytes() * 60 / 100) // loaded >40%

	// Leg 2 is a freshly-dialed UNCONFIRMED 0-RTT leg (0 RX frames so far!).
	leg2 := newActiveLeg(2, nil, "direct", true, now, now.Add(time.Hour), 60_000, false)
	leg2.ewmaRTTUs.Store(30_000)

	s := &Session{
		legs: []*activeLeg{leg1, leg2},
		cfg:  SessionConfig{FrontSplitFrames: -1},
	}

	bulkFrame := muxFrame{cmd: cmdDATA, streamID: 10, streamSeq: 50, payload: make([]byte, 14000)}
	if got := s.pickLegBLEST(bulkFrame); got == nil || got.id != 1 {
		t.Fatalf("UniProxy steered bulk onto unconfirmed 0-RTT leg: got=%v", got)
	}

	// Confirm leg 2 -> now UniProxy spills bulk onto leg 2!
	leg2.confirmedRx.Store(true)
	if got := s.pickLegBLEST(bulkFrame); got == nil || got.id != 2 {
		t.Fatalf("UniProxy failed to use newly confirmed 0-RTT leg2: got=%v", got)
	}

	// Tied equal legs: 12 consecutive frames in a batch stay coalesced on ONE leg (preserving txPumpLoop batching!).
	leg1.inflightBytes.Store(0)
	leg1.ewmaRTTUs.Store(25_000)
	leg2.ewmaRTTUs.Store(25_000)
	s.rrCursor = 0
	first := s.pickLegBLEST(bulkFrame)
	for i := 1; i < 12; i++ {
		if got := s.pickLegBLEST(bulkFrame); got != first {
			t.Fatalf("UniProxy broke batch coalescing at frame %d: first=%d got=%d", i, first.id, got.id)
		}
	}
}
