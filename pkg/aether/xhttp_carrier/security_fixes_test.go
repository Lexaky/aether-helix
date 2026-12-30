package xhttp_carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// TestTR09StrandedOOODrainOnRead reproduces the exact algebraic deadlock from Audit 04 TR-09:
// upBuf = 1.90 MiB, seq=1 (50 KiB) buffered in upOOO, seq=0 (100 KiB) fills upBuf to 2.00 MiB
// leaving upOOO[1] stranded -> Read() MUST drain upOOO[1] without deadlocking!
func TestTR09StrandedOOODrainOnRead(t *testing.T) {
	ss := newServerSession("00112233445566778899aabbccddeeff", [8]byte{}, "", false)
	defer ss.Close()

	// Fill upBuf with 1.90 MiB via seq=0..7 (8 * 240 KiB = 1920 KiB)
	chunk240 := bytes.Repeat([]byte("A"), 240*1024)
	for seq := uint64(0); seq < 8; seq++ {
		if err := ss.pushUpload(seq, chunk240); err != nil {
			t.Fatalf("pushUpload seq=%d: %v", seq, err)
		}
	}
	// Out-of-order seq=9 (64 KiB) arrives before seq=8 -> stored in upOOO[9] (1920 + 64 = 1984 KiB <= 2048 KiB)
	chunk64 := bytes.Repeat([]byte("Z"), 64*1024)
	if err := ss.pushUpload(9, chunk64); err != nil {
		t.Fatalf("pushUpload OOO seq=9: %v", err)
	}
	// In-order seq=8 (128 KiB) fills upBuf to exact 2048 KiB -> upOOO[9] CANNOT fit yet and stays in upOOO!
	chunk128 := bytes.Repeat([]byte("M"), 128*1024)
	if err := ss.pushUpload(8, chunk128); err != nil {
		t.Fatalf("pushUpload seq=8: %v", err)
	}

	// Read ALL 8*240 + 128 + 64 = 2112 KiB; without TR-09 fix, Read blocks forever after 2048 KiB!
	wantTotal := 8*len(chunk240) + len(chunk128) + len(chunk64)
	got := make([]byte, wantTotal)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(ss, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ReadFull failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TR-09 REGRESSION: serverSession.Read deadlocked with stranded upOOO[upNext]!")
	}
	tail := got[wantTotal-len(chunk64):]
	if !bytes.Equal(tail, chunk64) {
		t.Fatal("TR-09: drained tail chunk payload mismatch")
	}
}

// TestTR10ActionBindingRequireR4PrevKeyKickUserAndZeroBytePOST verifies TR-10, CR-07, CR-11, XV-CP-01, XV-CP-02, XV-NC-01.
func TestTR10ActionBindingRequireR4PrevKeyKickUserAndZeroBytePOST(t *testing.T) {
	seed1, _ := helix_crypto.GenerateServerStaticSeed()
	pub1, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed1)
	priv1, _ := helix_crypto.DeriveServerStaticKeyFromSeed(seed1)

	seed2, _ := helix_crypto.GenerateServerStaticSeed()
	pub2, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed2)
	priv2, _ := helix_crypto.DeriveServerStaticKeyFromSeed(seed2)

	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	var aliceUID, unknownUID [8]byte
	_, _ = rand.Read(aliceUID[:])
	_, _ = rand.Read(unknownUID[:])
	aliceSec := "alice-tr10-secret-0123456789abcdef"

	var streamCount atomic.Int32
	srv := NewServer("legacy-psk-ignored-in-r4", ServerOptions{
		BasePath:             DefaultBasePath,
		ServerStaticPub:      pub2,
		ServerStaticPriv:     priv2,
		PrevServerStaticPub:  pub1,
		PrevServerStaticPriv: priv1,
		AnonPQRing:           ring,
		RequireR4:            true,
		RequireActionBinding: true,
		UserLookup: func(u [8]byte) (string, bool) {
			if u == aliceUID {
				return aliceSec, true
			}
			return "", false
		},
	}, func(st io.ReadWriteCloser) {
		streamCount.Add(1)
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer srv.Close()

	sid := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 16))
	ep1, ek1, _ := ring.Active()

	// 1. RequireR4=true MUST reject classical encUID.MAC and legacy PSK tokens!
	reqLegacy := httptest.NewRequest(http.MethodPost, DefaultBasePath+"/u/"+sid+"/0", bytes.NewReader([]byte("hi")))
	buildAuthHeadersForAction(reqLegacy.Header, "POST:u:0", sid, aliceSec, aliceUID, true, pub2, 0, nil)
	if _, _, _, ok := srv.authenticateRequest(reqLegacy, sid, "POST:u:0"); ok {
		t.Fatal("TR-10 VIOLATION: RequireR4=true accepted non-R4 encUID.MAC token!")
	}

	// 2. Action binding: R4v2 token built for POST /u/<sid>/0 MUST be rejected on GET /s/<sid> and POST /u/<sid>/1!
	reqR4 := httptest.NewRequest(http.MethodPost, DefaultBasePath+"/u/"+sid+"/0", bytes.NewReader([]byte("hi")))
	buildAuthHeadersForAction(reqR4.Header, "POST:u:0", sid, aliceSec, aliceUID, true, pub2, ep1, ek1)
	if _, _, _, ok := srv.authenticateRequest(reqR4, sid, "GET:s"); ok {
		t.Fatal("TR-10 VIOLATION: POST /u/ token accepted for GET /s/!")
	}
	if _, _, _, ok := srv.authenticateRequest(reqR4, sid, "POST:u:1"); ok {
		t.Fatal("TR-10 VIOLATION: POST /u/0 token accepted for POST /u/1!")
	}
	// Exact matching action succeeds!
	if uid, _, hasU, ok := srv.authenticateRequest(reqR4, sid, "POST:u:0"); !ok || !hasU || uid != aliceUID {
		t.Fatalf("expected valid R4v2 auth for matching action, ok=%v hasU=%v", ok, hasU)
	}

	// 3. CR-11: PrevServerStaticPriv fallback authenticates R4 token sealed to old pub1 during key rotation!
	reqPrev := httptest.NewRequest(http.MethodPost, DefaultBasePath+"/u/"+sid+"/2", bytes.NewReader([]byte("prev")))
	buildAuthHeadersForAction(reqPrev.Header, "POST:u:2", sid, aliceSec, aliceUID, true, pub1, ep1, ek1)
	if uid, _, hasU, ok := srv.authenticateRequest(reqPrev, sid, "POST:u:2"); !ok || !hasU || uid != aliceUID {
		t.Fatalf("CR-11 REGRESSION: PrevServerStaticPriv fallback failed for R4 token: ok=%v hasU=%v", ok, hasU)
	}

	// 4. CR-07: Unknown UID on non-R4 server executes dummy MAC cleanly and rejects without panic.
	srvClassic := NewServer("", ServerOptions{
		ServerStaticPub: pub2,
		UserLookup: func(u [8]byte) (string, bool) {
			if u == aliceUID {
				return aliceSec, true
			}
			return "", false
		},
	}, nil)
	defer srvClassic.Close()
	reqUnk := httptest.NewRequest(http.MethodPost, DefaultBasePath+"/u/"+sid+"/0", bytes.NewReader([]byte("x")))
	buildAuthHeadersForAction(reqUnk.Header, "POST:u:0", sid, "wrong-secret", unknownUID, true, pub2, 0, nil)
	if _, _, _, ok := srvClassic.authenticateRequest(reqUnk, sid, "POST:u:0"); ok {
		t.Fatal("CR-07: unknown UID unexpectedly authenticated")
	}

	// 5. XV-NC-01: 0-byte POST /u/ must NOT create a session or update lastActUnix!
	sidZero := hex.EncodeToString(bytes.Repeat([]byte{0x99}, 16))
	reqZero := httptest.NewRequest(http.MethodPost, DefaultBasePath+"/u/"+sidZero+"/0", nil)
	buildAuthHeadersForAction(reqZero.Header, "POST:u:0", sidZero, aliceSec, aliceUID, true, pub2, ep1, ek1)
	wZero := httptest.NewRecorder()
	srv.ServeHTTP(wZero, reqZero)
	srv.mu.Lock()
	_, created := srv.sessions[sidZero]
	srv.mu.Unlock()
	if created {
		t.Fatal("XV-NC-01 VIOLATION: 0-byte POST /u/ created a server session!")
	}
	// Existing session's lastActUnix must NOT be refreshed by 0-byte pushUpload!
	ss, _, err := srv.getOrCreateSession(sid, aliceUID, aliceSec, true)
	if err != nil {
		t.Fatal(err)
	}
	oldAct := time.Now().Add(-30 * time.Second).Unix()
	ss.lastActUnix.Store(oldAct)
	_ = ss.pushUpload(0, nil)
	if ss.lastActUnix.Load() != oldAct {
		t.Fatal("XV-NC-01 VIOLATION: 0-byte pushUpload refreshed lastActUnix!")
	}

	// 6. XV-CP-02: Server.KickUser(aliceUID) immediately closes active sessions for Alice!
	kicked := srv.KickUser(aliceUID)
	if kicked != 1 {
		t.Fatalf("XV-CP-02: expected KickUser to kick 1 session, got %d", kicked)
	}
	if _, err := ss.Write([]byte("after-kick")); err == nil {
		t.Fatal("XV-CP-02: kicked session Write should fail")
	}

	// 7. XV-CP-01: Dynamic AnonPQProvider picks up rotated epoch!
	ep2, ek2, err := ring.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	gotEp, gotEK := resolveAnonPQ(DialOptions{
		AnonPQEpoch: ep1,
		AnonPQEK:    ek1,
		AnonPQProvider: func() (uint64, []byte, bool) {
			return ep2, ek2, true
		},
	})
	if gotEp != ep2 || !bytes.Equal(gotEK, ek2) {
		t.Fatalf("XV-CP-01: AnonPQProvider did not supply dynamic rotated epoch %d (got %d)", ep2, gotEp)
	}
}

func TestTR11XHTTPInsecureSkipVerifyRejectedOnNonLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Dial(ctx, DialOptions{
		UploadHost:         "cdn.example.com:443",
		PSK:                "psk",
		InsecureSkipVerify: true,
	})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("TR-11: expected loopback rejection for InsecureSkipVerify on remote host, got err=%v", err)
	}
	_, err = Dial(ctx, DialOptions{
		UploadHost:   "198.51.100.20:80",
		PSK:          "psk",
		UsePlainHTTP: true,
	})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("TR-11: expected loopback rejection for UsePlainHTTP on remote host, got err=%v", err)
	}
}

func FuzzXHTTPAuth(f *testing.F) {
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	pub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	priv, _ := helix_crypto.DeriveServerStaticKeyFromSeed(seed)
	ring, _ := helix_crypto.NewAnonPQKeyRing(2)
	defer ring.Close()

	srv := NewServer("fuzz-psk-1234", ServerOptions{
		BasePath:         DefaultBasePath,
		ServerStaticPub:  pub,
		ServerStaticPriv: priv,
		AnonPQRing:       ring,
		UserLookup: func(u [8]byte) (string, bool) {
			if u[0] == 0xAA {
				return "fuzz-user-sec", true
			}
			return "", false
		},
	}, func(st io.ReadWriteCloser) { _ = st.Close() })
	defer srv.Close()

	f.Add("POST", "/api/v2/xhttp/u/00112233445566778899aabbccddeeff/0", "Bearer v2.deadbeef", "00000000-0000-0000-0000-000000000001", "__Host-xts=1750000000")
	f.Add("GET", "/api/v2/xhttp/s/00112233445566778899aabbccddeeff", "Bearer r4v2.AAAA", "00000000000000000000000000000001", "__Host-xts=-9223372036854775808")
	f.Add("POST", "/api/v2/xhttp/u/00112233445566778899aabbccddeeff/99999999999999999999", "", "", "")

	f.Fuzz(func(t *testing.T, method, path, auth, reqID, cookie string) {
		if method != http.MethodGet && method != http.MethodPost {
			method = http.MethodPost
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		req := (&http.Request{
			Method: method,
			URL:    &url.URL{Scheme: "https", Host: "edge.example", Path: path},
			Header: make(http.Header),
			Body:   io.NopCloser(bytes.NewReader([]byte("fuzz"))),
		}).WithContext(context.Background())
		req.Header.Set("Authorization", auth)
		req.Header.Set("X-Request-Id", reqID)
		req.Header.Set("Cookie", cookie)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
	})
}
