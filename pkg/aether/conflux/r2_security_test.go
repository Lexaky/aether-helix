package conflux

import (
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// TestR2NC01ConcurrentSessionCloseAndDatagramNoNilMapPanic verifies R2-NC-01:
// Session.Close() never nils dgramTxSeq/dgramDedup maps while concurrent SendDatagram
// and handleDatagramFrame goroutines are active (zero nil-map write panic under -race).
func TestR2NC01ConcurrentSessionCloseAndDatagramNoNilMapPanic(t *testing.T) {
	for iter := 0; iter < 30; iter++ {
		var sid [16]byte
		_, _ = rand.Read(sid[:])
		s := newSession(sid, true, "r2-nc-01-psk", helix_crypto.Options{DisableSPQR: true}, SessionConfig{
			EnableMaybenot: false,
		}, nil)
		s.SetDatagramFastPath(func(flowID uint32, seq uint32, payload []byte) bool { return true })

		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := 0; g < 4; g++ {
			flowID := uint32(g + 1)
			wg.Add(2)
			go func(fid uint32) {
				defer wg.Done()
				<-start
				for i := 0; i < 40; i++ {
					_ = s.SendDatagram(fid, []byte("hello-dgram"), false)
				}
			}(flowID)
			go func(fid uint32) {
				defer wg.Done()
				<-start
				nowNs := time.Now().UnixNano()
				for i := 0; i < 40; i++ {
					_ = s.isDuplicateDatagram(fid, uint32(i+1), []byte("hello-dgram"), nowNs)
				}
			}(flowID)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(time.Duration(iter%3) * 100 * time.Microsecond)
			_ = s.Close()
		}()
		close(start)
		wg.Wait()
	}
}

// TestR2NC02FallbackAttachHoldsPreHandshakeSlotAndKickUser verifies R2-NC-02:
// During legacy fallback wire attach (no folded HandshakePayload), pre-handshake semaphore
// and KickUser tracking remain held until registerLeg, so KickUser immediately severs a
// stalled post-handshake fallback leg and releases the pre-handshake slot.
func TestR2NC02FallbackAttachHoldsPreHandshakeSlotAndKickUser(t *testing.T) {
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()
	ep, ek, _ := ring.Active()
	uid := [8]byte{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0}
	userSec := "r2-nc-02-user-secret-0123456789ab"

	reg := NewServerRegistryWithConfig("", helix_crypto.Options{
		ServerStaticSeed: seed,
		AnonPQRing:       ring,
		AnonUserLookup: func(u [8]byte) (string, bool) {
			if u == uid {
				return userSec, true
			}
			return "", false
		},
		DisableSPQR: true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()

	cConn, sConn := net.Pipe()
	defer cConn.Close()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- reg.HandleCarrierLeg(sConn, "reality")
	}()

	// Complete HLXA handshake WITHOUT HandshakePayload so server enters fallback wire attach wait!
	hs, err := helix_crypto.ClientHandshake(cConn, userSec, helix_crypto.Options{
		ServerStaticPub: spub,
		AnonPQUserID:    uid,
		AnonPQEpoch:     ep,
		AnonPQEK:        ek,
		DisableSPQR:     true,
	})
	if err != nil {
		t.Fatalf("ClientHandshakeWithOptions: %v", err)
	}
	defer hs.Close()

	// Wait briefly for server to enter fallback ReadAttach wait, then verify preHsGlobal is STILL held!
	deadline := time.Now().Add(1 * time.Second)
	held := false
	for time.Now().Before(deadline) {
		reg.mu.Lock()
		ent, tracked := reg.preHsConns[sConn]
		globalCnt := reg.preHsGlobal
		reg.mu.Unlock()
		if tracked && ent.hasUser && ent.uid == uid && globalCnt > 0 {
			held = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !held {
		t.Fatalf("R2-NC-02 VIOLATION: preHsGlobal/preHsConns user tracking was released before fallback attach completed!")
	}

	// KickUser MUST immediately sever this stalled fallback-attach leg!
	reg.KickUser(uid)
	select {
	case err := <-srvDone:
		if err == nil {
			t.Fatal("expected error after KickUser during fallback attach")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-02 VIOLATION: KickUser failed to close stalled fallback-attach leg!")
	}

	// Pre-handshake slot must be cleanly released afterward.
	reg.mu.Lock()
	got := reg.preHsGlobal
	reg.mu.Unlock()
	if got != 0 {
		t.Fatalf("R2-NC-02: leaked preHsGlobal slot: %d", got)
	}
}

// TestCR08ConfluxAttachNonceScopedReplay verifies CR-08:
// Replaying the exact same attachNonce on a secondary leg attach is rejected by CheckAndAddScoped.
func TestCR08ConfluxAttachNonceScopedReplay(t *testing.T) {
	const psk = "cr08-conflux-scoped-replay-psk-01"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()

	var accepted atomic.Int32
	c1, s1 := net.Pipe()
	go func() {
		if err := reg.HandleCarrierLeg(s1, "reality"); err == nil {
			accepted.Add(1)
		}
	}()
	cliSess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, SessionConfig{
		TargetLegs:     1,
		PQRefreshEvery: 1,
		EnableMaybenot: false,
	}, func() (io.ReadWriteCloser, string, error) {
		return c1, "reality", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	defer cliSess.Close()

	cliSess.legMu.Lock()
	master := cliSess.sessionMaster
	cliSess.legMu.Unlock()

	var replayNonce [attachNonceLen]byte
	_, _ = rand.Read(replayNonce[:])

	attachOnce := func() error {
		cc, sc := net.Pipe()
		defer cc.Close()
		srvErr := make(chan error, 1)
		go func() { srvErr <- reg.HandleCarrierLeg(sc, "reality") }()
		tag := helix_crypto.ComputeAttachTag(master, cliSess.ID, replayNonce[:], nil)
		payload := encodeAttachV2Auth(cliSess.ID, 0, 0, uint32(cliSess.cfg.StreamReceiveWindow), uint32(cliSess.cfg.SessionReceiveWindow), 0, true, replayNonce, tag)
		hs, err := helix_crypto.ClientHandshake(cc, psk, helix_crypto.Options{
			ServerStaticPub:  spub,
			DisableSPQR:      true,
			HandshakePayload: payload,
		})
		if err == nil {
			_ = hs.Close()
		}
		return <-srvErr
	}

	if err := attachOnce(); err != nil {
		t.Fatalf("first attach with fresh nonce failed: %v", err)
	}
	if err := attachOnce(); err == nil {
		t.Fatal("CR-08 VIOLATION: replayed attachNonce was accepted by ServerRegistry!")
	}
}
