package core

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
)

// TestPhaseAMultiUserO1IsolationAndInstantRevoke verifies:
//  1. Two users (Alice & Bob) authenticate in O(1) via Reality v8.0 masked-UserID + HLX9 per-user secrets.
//  2. Cross-user spoofing (Alice's ShortID + Bob's Secret) fails deterministically (donor fallback).
//  3. Legacy single-PSK is rejected when DisableLegacyPSK is enabled.
//  4. Revoking Bob immediately kicks Bob's live Conflux session and blocks reconnect while Alice stays alive!
func TestPhaseAMultiUserO1IsolationAndInstantRevoke(t *testing.T) {
	// Start minimal local TCP echo upstream target (allowed via AllowPrivateForTest).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Local dummy donor listener for zero-parse fallback (so fallback never hits internet).
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	defer donorLn.Close()
	go func() {
		for {
			c, err := donorLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("DONOR-FALLBACK"))
			}(c)
		}
	}()

	dir := t.TempDir()
	store, err := users.NewStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	alice, err := store.AddUser("alice", 0, 2)
	if err != nil {
		t.Fatalf("AddUser alice: %v", err)
	}
	bob, err := store.AddUser("bob", 0, 1)
	if err != nil {
		t.Fatalf("AddUser bob: %v", err)
	}

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	legacyPSK := hex.EncodeToString(seed[:])

	lnTmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	tcpPort := lnTmp.Addr().(*net.TCPAddr).Port
	_ = lnTmp.Close()
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		PSK:                 legacyPSK,
		UserStore:           store,
		DisableLegacyPSK:    true,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorLn.Addr().String(),
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	startClient := func(uri string) (*ClientEngine, error) {
		cfg, err := ParseURI(uri)
		if err != nil {
			return nil, err
		}
		cfg.SocksAddr = "127.0.0.1:0"
		cfg.HTTPAddr = "127.0.0.1:0"
		cfg.Carrier = CarrierHelix
		eng := NewClientEngine()
		if err := eng.Start(cfg); err != nil {
			eng.Stop()
			return nil, err
		}
		return eng, nil
	}

	roundTripEcho := func(eng *ClientEngine, msg string) error {
		st, err := eng.DialTarget(echoLn.Addr().String())
		if err != nil {
			return err
		}
		defer st.Close()
		if _, err := st.Write([]byte(msg)); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(st, buf); err != nil {
			return err
		}
		if string(buf) != msg {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	// 1. Alice and Bob both connect and proxy traffic via O(1) Reality v8.0 + HLX9.
	aliceEng, err := startClient(srv.BuildUserURI(alice))
	if err != nil {
		t.Fatalf("Alice Start failed: %v", err)
	}
	defer aliceEng.Stop()
	if err := roundTripEcho(aliceEng, "hello-from-alice-v8"); err != nil {
		t.Fatalf("Alice echo failed: %v", err)
	}

	bobEng, err := startClient(srv.BuildUserURI(bob))
	if err != nil {
		t.Fatalf("Bob Start failed: %v", err)
	}
	defer bobEng.Stop()
	if err := roundTripEcho(bobEng, "hello-from-bob-v8"); err != nil {
		t.Fatalf("Bob echo failed: %v", err)
	}

	// 2. Cross-user attack: Bob's secret with Alice's ShortID MUST fail at Reality (zero legs + DialTarget error)!
	spoofCfg, err := ParseURI(srv.BuildUserURI(alice))
	if err != nil {
		t.Fatalf("ParseURI spoof: %v", err)
	}
	spoofCfg.PSK = bob.Secret
	spoofCfg.SocksAddr = "127.0.0.1:0"
	spoofCfg.HTTPAddr = "127.0.0.1:0"
	spoofEng := NewClientEngine()
	_ = spoofEng.Start(spoofCfg)
	if spoofEng.Status().HelixLegs > 0 {
		spoofEng.Stop()
		t.Fatalf("cross-user spoofing (Alice ID + Bob Secret) established a Helix leg!")
	}
	if err := roundTripEcho(spoofEng, "spoof"); err == nil {
		spoofEng.Stop()
		t.Fatalf("cross-user spoofing (Alice ID + Bob Secret) unexpectedly proxied traffic!")
	}
	spoofEng.Stop()

	// 3. Legacy single-PSK MUST fail when DisableLegacyPSK is true!
	legCfg := DefaultConfig("127.0.0.1", legacyPSK)
	legCfg.TCPPort = tcpPort
	legCfg.SNI = "github.com"
	legCfg.ServerStaticPub = srv.ServerStaticPubB64()
	legCfg.ServerCertPin = srv.CertPinB64()
	legCfg.SocksAddr = "127.0.0.1:0"
	legCfg.HTTPAddr = "127.0.0.1:0"
	legEng := NewClientEngine()
	_ = legEng.Start(legCfg)
	if legEng.Status().HelixLegs > 0 {
		legEng.Stop()
		t.Fatalf("legacy single-PSK established a Helix leg with DisableLegacyPSK=true!")
	}
	if err := roundTripEcho(legEng, "legacy"); err == nil {
		legEng.Stop()
		t.Fatalf("legacy single-PSK unexpectedly proxied traffic with DisableLegacyPSK=true!")
	}
	legEng.Stop()

	// 4. Revoke Bob -> active Conflux session kicked immediately, reconnect blocked, Alice unaffected!
	bobID, _ := users.ParseUserID(bob.ID)
	if _, err := store.SetEnabled("bob", false); err != nil {
		t.Fatalf("revoke bob: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.helixReg.UserSessionCount(bobID) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := srv.helixReg.UserSessionCount(bobID); got != 0 {
		t.Fatalf("expected Bob active sessions == 0 after revoke, got %d", got)
	}

	// Bob cannot reconnect after revoke.
	bobRetry, err := startClient(srv.BuildUserURI(bob))
	if err == nil {
		if bobRetry.Status().HelixLegs > 0 {
			bobRetry.Stop()
			t.Fatalf("revoked Bob unexpectedly established a Helix leg!")
		}
		if err2 := roundTripEcho(bobRetry, "bob-revoked"); err2 == nil {
			bobRetry.Stop()
			t.Fatalf("revoked Bob unexpectedly proxied traffic!")
		}
		bobRetry.Stop()
	}

	// Alice's live session is completely unaffected!
	if err := roundTripEcho(aliceEng, "alice-still-alive-after-bob-revoked"); err != nil {
		t.Fatalf("Alice echo after Bob revoke failed: %v", err)
	}
}

func TestRealityO1UserSessionIDUnit(t *testing.T) {
	var ss, randBytes [32]byte
	_, _ = rand.Read(ss[:])
	_, _ = rand.Read(randBytes[:])
	aad := make([]byte, 128)
	_, _ = rand.Read(aad)
	uid, _ := users.GenerateUserID()
	sec, _ := users.GenerateUserSecret()
	now := time.Now().Unix()

	sid, err := reality.SealO1UserSessionID(sec, ss[:], randBytes[:], uid, byte(reality.AuthDirect), aad, now)
	if err != nil {
		t.Fatalf("SealO1UserSessionID: %v", err)
	}

	lookup := func(id [8]byte) (string, bool) {
		if id == uid {
			return sec, true
		}
		return "", false
	}
	mode, gotUID, gotSec, ok := reality.VerifyO1UserSessionID(sid[:], ss[:], randBytes[:], aad, lookup, nil, now)
	if !ok || mode != reality.AuthDirect || gotUID != uid || gotSec != sec {
		t.Fatalf("VerifyO1UserSessionID failed: ok=%v mode=%d uid=%x", ok, mode, gotUID)
	}

	// Flip 1 bit in masked userID prefix -> must fail AEAD AAD check!
	bad := sid
	bad[0] ^= 0x01
	if _, _, _, ok := reality.VerifyO1UserSessionID(bad[:], ss[:], randBytes[:], aad, lookup, nil, now); ok {
		t.Fatalf("tampered masked UserID unexpectedly passed verification")
	}

	// Wrong secret for same uid -> must fail!
	wrongLookup := func(id [8]byte) (string, bool) {
		return "wrong-secret-00000000000000000000000000000000", true
	}
	if _, _, _, ok := reality.VerifyO1UserSessionID(sid[:], ss[:], randBytes[:], aad, wrongLookup, nil, now); ok {
		t.Fatalf("wrong user secret unexpectedly passed verification")
	}
}
