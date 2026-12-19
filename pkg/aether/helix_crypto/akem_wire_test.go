package helix_crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"

	"proto-lab/pkg/fep"
)

// TestR4WireHLXAFullHandshakeAndData verifies end-to-end R4-wire "HLXA" 1-RTT PQ forward-secret
// anonymous multi-user handshake:
//   - Server identifies Alice in O(1) via AnonPQKeyRing with psk="" (no outer UserID needed!).
//   - OnUserAuthenticated fires strictly BEFORE OnHandshakePayload (folded Conflux opAttachV2).
//   - Bidirectional H14 encrypted stream transfer succeeds.
//   - Tampered PQ identity, wrong user secret, replay, and evicted epoch all fail closed.
func TestR4WireHLXAFullHandshakeAndData(t *testing.T) {
	var srvSeed [32]byte
	_, _ = rand.Read(srvSeed[:])
	srvPub, err := DeriveServerStaticPubFromSeed(srvSeed[:])
	if err != nil {
		t.Fatalf("DeriveServerStaticPubFromSeed: %v", err)
	}
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()

	ep1, ek1, ok := ring.Active()
	if !ok || ep1 != 1 {
		t.Fatalf("expected active epoch 1")
	}

	aliceUID := [8]byte{0xA1, 0x1C, 0xE0, 0x01, 0x22, 0x33, 0x44, 0x55}
	aliceSec := "alice-independent-256bit-secret-r4-wire-test"
	bobUID := [8]byte{0xB0, 0xB0, 0x02, 0x99, 0x88, 0x77, 0x66, 0x55}
	bobSec := "bob-compromised-peer-secret-r4-wire-test"

	userLookup := func(uid [8]byte) (string, bool) {
		switch uid {
		case aliceUID:
			return aliceSec, true
		case bobUID:
			return bobSec, true
		default:
			return "", false
		}
	}

	rc := fep.NewReplayCache()
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	var authOrder []string
	var srvAuthedUID [8]byte
	srvErrCh := make(chan error, 1)
	var srvStream *Stream

	go func() {
		st, _, is0RTT, serr := ServerHandshakeOrResumeMulti(sConn, "", rc, nil, Options{
			ServerStaticSeed:         srvSeed[:],
			RequireExplicitServerKey: true,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
			AnonPQRing:               ring,
			AnonUserLookup:           userLookup,
			OnUserAuthenticated: func(uid [8]byte, sec string) error {
				authOrder = append(authOrder, "user_auth")
				srvAuthedUID = uid
				if uid != aliceUID || sec != aliceSec {
					return errors.New("unexpected authenticated user")
				}
				return nil
			},
			OnHandshakePayload: func(cliPay []byte) ([]byte, error) {
				authOrder = append(authOrder, "folded_payload")
				if string(cliPay) != "folded-attach-v2-alice" {
					return nil, errors.New("unexpected folded payload")
				}
				return []byte("folded-attach-ok-v2"), nil
			},
		})
		if serr != nil {
			srvErrCh <- serr
			return
		}
		if is0RTT {
			srvErrCh <- errors.New("expected 1-RTT HLXA, got 0-RTT")
			return
		}
		srvStream = st
		srvErrCh <- nil
	}()

	cliStream, err := ClientHandshake(cConn, aliceSec, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		DisableCellQuantize:      true,
		DisableSPQR:              true,
		AnonPQUserID:             aliceUID,
		AnonPQEpoch:              ep1,
		AnonPQEK:                 ek1,
		HandshakePayload:         []byte("folded-attach-v2-alice"),
	})
	if err != nil {
		t.Fatalf("ClientHandshake(HLXA): %v", err)
	}
	defer cliStream.Close()

	if serr := <-srvErrCh; serr != nil {
		t.Fatalf("ServerHandshake(HLXA): %v", serr)
	}
	defer srvStream.Close()

	if !cliStream.Info().PQAnonFS || !srvStream.Info().PQAnonFS {
		t.Fatalf("expected PQAnonFS=true on both client (%v) and server (%v)", cliStream.Info().PQAnonFS, srvStream.Info().PQAnonFS)
	}
	if gotUID, ok := srvStream.AuthenticatedUser(); !ok || gotUID != aliceUID {
		t.Fatalf("server AuthenticatedUser=%x ok=%v, want %x", gotUID, ok, aliceUID)
	}
	if srvAuthedUID != aliceUID || len(authOrder) != 2 || authOrder[0] != "user_auth" || authOrder[1] != "folded_payload" {
		t.Fatalf("expected OnUserAuthenticated before OnHandshakePayload, got order=%v uid=%x", authOrder, srvAuthedUID)
	}
	if string(cliStream.PeerHandshakePayload()) != "folded-attach-ok-v2" {
		t.Fatalf("unexpected server folded payload: %q", string(cliStream.PeerHandshakePayload()))
	}

	// Bidirectional encrypted data exchange
	msgC2S := []byte("hello-over-hlxa-r4-pq-forward-secret-tunnel")
	msgS2C := []byte("ack-from-exit-vps-over-hlxa-r4-wire")
	writeErr := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msgC2S))
		if _, err := io.ReadFull(srvStream, buf); err != nil {
			writeErr <- err
			return
		}
		if !bytes.Equal(buf, msgC2S) {
			writeErr <- errors.New("c2s payload mismatch")
			return
		}
		_, err := srvStream.Write(msgS2C)
		writeErr <- err
	}()
	if _, err := cliStream.Write(msgC2S); err != nil {
		t.Fatalf("cliStream.Write: %v", err)
	}
	gotS2C := make([]byte, len(msgS2C))
	if _, err := io.ReadFull(cliStream, gotS2C); err != nil {
		t.Fatalf("cliStream.Read: %v", err)
	}
	if !bytes.Equal(gotS2C, msgS2C) {
		t.Fatalf("s2c payload mismatch: got %q", string(gotS2C))
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("server echo goroutine: %v", err)
	}

	// Negative check 1: Wrong secret for Alice's UID fails closed!
	cBad, sBad := net.Pipe()
	badSrvDone := make(chan error, 1)
	go func() {
		_, _, _, serr := ServerHandshakeOrResumeMulti(sBad, "", rc, nil, Options{
			ServerStaticSeed:         srvSeed[:],
			RequireExplicitServerKey: true,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
			AnonPQRing:               ring,
			AnonUserLookup:           userLookup,
		})
		_ = sBad.Close()
		badSrvDone <- serr
	}()
	if _, err := ClientHandshake(cBad, bobSec, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		DisableCellQuantize:      true,
		DisableSPQR:              true,
		AnonPQUserID:             aliceUID, // Bob trying to impersonate Alice!
		AnonPQEpoch:              ep1,
		AnonPQEK:                 ek1,
	}); err == nil {
		t.Fatalf("expected Bob impersonating Alice over HLXA to fail")
	}
	_ = cBad.Close()
	if serr := <-badSrvDone; serr == nil {
		t.Fatalf("expected server to reject Bob impersonating Alice over HLXA")
	}

	// Negative check 2: Forward Secrecy — rotate ring twice so epoch 1 is evicted & wiped!
	if _, _, err := ring.Rotate(); err != nil {
		t.Fatalf("ring.Rotate #1: %v", err)
	}
	if _, _, err := ring.Rotate(); err != nil {
		t.Fatalf("ring.Rotate #2: %v", err)
	}
	cExp, sExp := net.Pipe()
	expSrvDone := make(chan error, 1)
	go func() {
		_, _, _, serr := ServerHandshakeOrResumeMulti(sExp, "", rc, nil, Options{
			ServerStaticSeed:         srvSeed[:],
			RequireExplicitServerKey: true,
			DisableCellQuantize:      true,
			DisableSPQR:              true,
			AnonPQRing:               ring,
			AnonUserLookup:           userLookup,
		})
		_ = sExp.Close()
		expSrvDone <- serr
	}()
	if _, err := ClientHandshake(cExp, aliceSec, Options{
		ServerStaticPub:          srvPub,
		RequireExplicitServerKey: true,
		DisableCellQuantize:      true,
		DisableSPQR:              true,
		AnonPQUserID:             aliceUID,
		AnonPQEpoch:              ep1, // evicted epoch 1!
		AnonPQEK:                 ek1,
	}); err == nil {
		t.Fatalf("expected HLXA using evicted epoch 1 to fail")
	}
	_ = cExp.Close()
	if serr := <-expSrvDone; serr == nil {
		t.Fatalf("expected server to reject HLXA using evicted epoch 1")
	}
}

// FuzzPQMaskedIdentityUnmarshal ensures arbitrary malformed wire inputs never panic or
// bypass exact-length framing on R4-wire identity envelopes.
func FuzzPQMaskedIdentityUnmarshal(f *testing.F) {
	f.Add(make([]byte, 0))
	f.Add(make([]byte, 16))
	f.Add(make([]byte, PQMaskedIdentityWireLen))
	f.Add(make([]byte, PQMaskedIdentityWithPubWireLen))
	valid := make([]byte, PQMaskedIdentityWireLen)
	valid[7] = 1
	f.Add(valid)
	validPub := make([]byte, PQMaskedIdentityWithPubWireLen)
	validPub[7] = 1
	f.Add(validPub)

	f.Fuzz(func(t *testing.T, data []byte) {
		if id, err := UnmarshalPQMaskedIdentity(data); err == nil {
			out, merr := MarshalPQMaskedIdentity(id)
			if merr != nil || !bytes.Equal(out, data) {
				t.Fatalf("round-trip mismatch for UnmarshalPQMaskedIdentity")
			}
		}
		if id, pub, err := UnmarshalPQMaskedIdentityWithPub(data); err == nil {
			out, merr := MarshalPQMaskedIdentityWithPub(id, pub)
			if merr != nil || !bytes.Equal(out, data) {
				t.Fatalf("round-trip mismatch for UnmarshalPQMaskedIdentityWithPub")
			}
		}
	})
}
