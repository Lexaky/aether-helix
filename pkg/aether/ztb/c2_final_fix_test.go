package ztb

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/common"
)

// startEchoExitAnyTLS starts a loopback Reality+AnyTLS+Direct echo Exit server for ZTB regression tests.
func startEchoExitAnyTLS(t *testing.T, donorAddr, upstreamPSK string) (addr, certPin string, pub []byte, streams *atomic.Int32) {
	t.Helper()
	exitSeed, err := helix_crypto.GenerateServerStaticSeed()
	if err != nil {
		t.Fatalf("GenerateServerStaticSeed: %v", err)
	}
	exitPub, err := helix_crypto.DeriveServerStaticPubFromSeed(exitSeed)
	if err != nil {
		t.Fatalf("DeriveServerStaticPubFromSeed: %v", err)
	}
	exitCert, err := common.GenerateSelfSignedCert("exit-c2.example")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	var cnt atomic.Int32
	exitAny := anytls_tcp.NewServer(upstreamPSK, func(st io.ReadWriteCloser) {
		cnt.Add(1)
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	exitMux := http.NewServeMux()
	exitMux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		exitAny.HandleHTTP(w, r, nil)
	})
	exitHTTP := &http.Server{Handler: exitMux}
	if err := http2.ConfigureServer(exitHTTP, &http2.Server{}); err != nil {
		t.Fatalf("http2.ConfigureServer: %v", err)
	}
	exitRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("exit listen: %v", err)
	}
	exitRL := reality.NewListenerWithOptions(exitRawLn, exitCert, upstreamPSK, donorAddr, nil, reality.ListenerOptions{
		ServerStaticSeed:         exitSeed,
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	exitRL.SetDirectHandler(func(c net.Conn) {
		cnt.Add(1)
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	go func() { _ = exitHTTP.Serve(exitRL) }()
	t.Cleanup(func() {
		_ = exitHTTP.Close()
		_ = exitRL.Close()
	})
	return exitRawLn.Addr().String(), exitRL.CertPinSHA256(), exitPub, &cnt
}

// openZTBH2AnyTLSStream opens a multi-user Hop-1 Reality H2 stream to ZTB /api/v1/stream using
// user (uid, userSec) for Hop-1 Reality TLS auth and bridgePSK for AnyTLS EKM channel auth.
func openZTBH2AnyTLSStream(t *testing.T, cc *http2.ClientConn, rawTLS net.Conn, sni, bridgePSK string) (*http.Response, *io.PipeWriter) {
	t.Helper()
	ekm, err := reality.ExportKeyingMaterial(rawTLS, reality.DefaultEKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("ExportKeyingMaterial: %v", err)
	}
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonceHex := hex.EncodeToString(nb[:])
	tokV2 := anytls_tcp.ComputeChannelAuthToken(bridgePSK, ekm, nonceHex)

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "https://"+sni+"/api/v1/stream", pr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set(anytls_tcp.HeaderStreamNonce, nonceHex)
	req.Header.Set(anytls_tcp.HeaderStreamAuthV2, tokV2)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		t.Fatalf("RoundTrip /api/v1/stream: %v", err)
	}
	return resp, pw
}

// TestR2CR04BridgeKickUserAndRotatedSecretRejection verifies R2-CR-04:
//   1. Bridge.KickUser(uid) invokes b.ln.KickUserConns(uid) FIRST, killing connections tracked on
//      the outer Reality listener BEFORE Bridge.trackConn runs (stalled handshakes / handoff window).
//   2. handleDirectStream rejects a rotated-secret connection in the handoff window via constant-time compare.
//   3. /api/v1/stream rejects new AnyTLS streams on an already-open H2 connection after secret rotation.
func TestR2CR04BridgeKickUserAndRotatedSecretRejection(t *testing.T) {
	const (
		bridgePSK   = "ztb-r2cr04-hop1-bridge-psk-0123456"
		upstreamPSK = "ztb-r2cr04-hop2-exit-psk-987654321"
	)
	donorAddr := startMockDonor(t, "donor-r2cr04.example")
	exitAddr, exitPin, exitPub, exitStreams := startEchoExitAnyTLS(t, donorAddr, upstreamPSK)

	bridgeSeed, _ := helix_crypto.GenerateServerStaticSeed()
	uidA := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	oldSec := "alice-initial-secret-0123456789abcdef"
	newSec := "alice-rotated-secret-fedcba9876543210"

	var mu sync.RWMutex
	userMap := map[[8]byte]string{uidA: oldSec}
	lookup := func(uid [8]byte) (string, bool) {
		mu.RLock()
		sec, ok := userMap[uid]
		mu.RUnlock()
		return sec, ok
	}

	br, err := Start(Config{
		ListenAddr:               "127.0.0.1:0",
		BridgeSNI:                "donor-r2cr04.example",
		BridgeDonor:              donorAddr,
		BridgePSK:                bridgePSK,
		BridgeStaticSeed:         bridgeSeed,
		BridgeUserLookup:         lookup,
		UpstreamAddr:             exitAddr,
		UpstreamSNI:              "exit-c2.example",
		UpstreamPSK:              upstreamPSK,
		UpstreamStaticPub:        exitPub,
		UpstreamCertPin:          exitPin,
		MaxJitterMs:              -1,
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer br.Close()

	// 1. Bridge.KickUser MUST kill conns tracked ONLY on b.ln (pre-trackConn / stalled handshake window)!
	cliPipe, srvPipe := net.Pipe()
	defer cliPipe.Close()
	defer srvPipe.Close()
	br.ln.TrackUserConn(uidA, srvPipe)
	if kicked := br.KickUser(uidA); kicked < 1 {
		t.Fatalf("R2-CR-04 FAILURE: Bridge.KickUser did not kick outer Reality listener conn (kicked=%d)", kicked)
	}
	_ = cliPipe.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b1 [1]byte
	if _, rerr := cliPipe.Read(b1[:]); rerr == nil {
		t.Fatal("R2-CR-04 FAILURE: outer Reality listener conn survived Bridge.KickUser")
	}

	// 2. Open an authenticated H2 connection with oldSec BEFORE rotating Alice's secret!
	h2Raw, err := reality.DialRealityWithOptions(context.Background(), br.Addr().String(), "donor-r2cr04.example", oldSec, false, reality.DialOptions{
		ServerStaticPub: br.BridgeStaticPub(),
		ServerCertPin:   br.CertPinHex(),
		ShortID:         uidA,
		MultiUserAuth:   true,
		DisableOuterPQ:  true,
	})
	if err != nil {
		t.Fatalf("dial Hop-1 H2 with oldSec: %v", err)
	}
	defer h2Raw.Close()
	cc, err := (&http2.Transport{}).NewClientConn(h2Raw)
	if err != nil {
		t.Fatalf("http2.NewClientConn: %v", err)
	}
	defer cc.Close()
	// Ensure the server has completed Reality auth with oldSec and accepted the H2 connection
	// before rotating Alice's secret in userMap (prevents Linux CI race where Accept sees newSec).
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer pingCancel()
	if err := cc.Ping(pingCtx); err != nil {
		t.Fatalf("http2 initial Ping before secret rotation: %v", err)
	}

	// Rotate Alice's secret in BridgeUserLookup (Alice remains ACTIVE, just with a new secret!).
	mu.Lock()
	userMap[uidA] = newSec
	mu.Unlock()

	// 2a. /api/v1/stream on the old-secret H2 conn MUST be rejected (returns inert cover "OK", 0 exit streams)!
	beforeTotal := br.TotalStreams.Load()
	resp, pw := openZTBH2AnyTLSStream(t, cc, h2Raw, "donor-r2cr04.example", bridgePSK)
	_ = pw.Close()
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "OK" || br.TotalStreams.Load() != beforeTotal || exitStreams.Load() != 0 {
		t.Fatalf("R2-CR-04 FAILURE: rotated-secret H2 conn bypassed /api/v1/stream check (body=%q total=%d->%d exit=%d)",
			string(body), beforeTotal, br.TotalStreams.Load(), exitStreams.Load())
	}

	// 2b. handleDirectStream on a direct handoff conn holding oldSec MUST be rejected!
	dCli, dSrv := net.Pipe()
	defer dCli.Close()
	wrapped := reality.WrapEKMConnWithUser(dSrv, uidA, oldSec)
	beforeRej := br.RejectedStreams.Load()
	doneDirect := make(chan struct{})
	go func() {
		defer close(doneDirect)
		br.handleDirectStream(wrapped)
	}()
	select {
	case <-doneDirect:
	case <-time.After(2 * time.Second):
		t.Fatal("handleDirectStream did not return promptly on rotated secret")
	}
	if br.RejectedStreams.Load() <= beforeRej {
		t.Fatalf("R2-CR-04 FAILURE: handleDirectStream did not reject rotated-secret conn (rejected=%d)", br.RejectedStreams.Load())
	}
	if exitStreams.Load() != 0 {
		t.Fatalf("R2-CR-04 FAILURE: rotated-secret direct conn still dialed Hop-2 (exitStreams=%d)", exitStreams.Load())
	}
}

// TestR2CR05ZTBRecordTrafficQuotaEnforcement verifies R2-CR-05:
//   - ztb.Config.RecordTraffic receives TX and RX byte deltas on both Direct and AnyTLS streams.
//   - Exceeding users.Store TrafficLimit immediately aborts/closes both hop1 and hop2 and rejects new dials.
func TestR2CR05ZTBRecordTrafficQuotaEnforcement(t *testing.T) {
	const (
		bridgePSK   = "ztb-r2cr05-hop1-bridge-psk-0123456"
		upstreamPSK = "ztb-r2cr05-hop2-exit-psk-987654321"
	)
	donorAddr := startMockDonor(t, "donor-r2cr05.example")
	exitAddr, exitPin, exitPub, _ := startEchoExitAnyTLS(t, donorAddr, upstreamPSK)

	store, err := users.NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const quotaBytes int64 = 4096
	alice, err := store.AddUser("alice-ztb-quota", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	alice.TrafficLimit = quotaBytes
	if err := store.ReplaceRecords([]users.Record{alice}); err != nil {
		t.Fatal(err)
	}
	aliceID, err := users.ParseUserID(alice.ID)
	if err != nil {
		t.Fatal(err)
	}

	bridgeSeed, _ := helix_crypto.GenerateServerStaticSeed()
	var br *Bridge
	var reapInFlight atomic.Bool
	br, err = Start(Config{
		ListenAddr:       "127.0.0.1:0",
		BridgeSNI:        "donor-r2cr05.example",
		BridgeDonor:      donorAddr,
		BridgePSK:        bridgePSK,
		BridgeStaticSeed: bridgeSeed,
		BridgeUserLookup: store.LookupSecret,
		RecordTraffic: func(uid [8]byte, txDelta, rxDelta int64) bool {
			store.RecordTraffic(uid, txDelta, rxDelta)
			if !store.IsUserActive(uid) {
				if reapInFlight.CompareAndSwap(false, true) {
					go func() {
						defer reapInFlight.Store(false)
						store.ReapExpired()
					}()
				}
				return false
			}
			return true
		},
		UpstreamAddr:             exitAddr,
		UpstreamSNI:              "exit-c2.example",
		UpstreamPSK:              upstreamPSK,
		UpstreamStaticPub:        exitPub,
		UpstreamCertPin:          exitPin,
		MaxJitterMs:              -1,
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer br.Close()

	unsub := store.OnRevoke(func(uid [8]byte) {
		br.KickUser(uid)
	})
	defer unsub()

	c, err := reality.DialRealityWithOptions(context.Background(), br.Addr().String(), "donor-r2cr05.example", alice.Secret, true, reality.DialOptions{
		ServerStaticPub: br.BridgeStaticPub(),
		ServerCertPin:   br.CertPinHex(),
		ShortID:         aliceID,
		MultiUserAuth:   true,
		DisableOuterPQ:  true,
	})
	if err != nil {
		t.Fatalf("dial direct ZTB: %v", err)
	}
	defer c.Close()

	// 1. Small echo well under quota succeeds and records both TX and RX bytes!
	small := bytes.Repeat([]byte("A"), 512)
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(small); err != nil {
		t.Fatalf("write under quota: %v", err)
	}
	got := make([]byte, len(small))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read under quota: %v", err)
	}
	if !bytes.Equal(got, small) {
		t.Fatal("echo mismatch under quota")
	}
	stats := store.ListStats()
	if len(stats) != 1 || stats[0].TxBytes < 512 || stats[0].RxBytes < 512 {
		t.Fatalf("R2-CR-05 FAILURE: expected TX>=512 and RX>=512 recorded in users.Store, got %+v", stats)
	}

	// 2. Push bytes past quotaBytes -> ZTB MUST abort & close both sides immediately!
	big := bytes.Repeat([]byte("B"), 4096)
	aborted := false
	for i := 0; i < 4; i++ {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, werr := c.Write(big); werr != nil {
			aborted = true
			break
		}
		buf := make([]byte, len(big))
		if _, rerr := io.ReadFull(c, buf); rerr != nil {
			aborted = true
			break
		}
	}
	if !aborted {
		t.Fatal("R2-CR-05 FAILURE: ZTB stream was NOT aborted after exceeding TrafficLimit!")
	}
	if store.IsUserActive(aliceID) {
		t.Fatal("R2-CR-05 FAILURE: alice still marked active after exceeding TrafficLimit")
	}
}

// TestR2NC03Hop1AnyTLSUserPropagationPerUserCapAndKick verifies R2-NC-03:
//   - Hop-1 AnyTLS H2 (/api/v1/stream) propagates authenticated bridgeConnUser from r.Context()
//     into handleBridgeStreamWithUser.
//   - MaxStreamsPerUser (2) is strictly enforced on AnyTLS H2 streams so Alice cannot starve Bob.
//   - KickUser(alice) immediately terminates Alice's tracked AnyTLS Hop-1 and Hop-2 streams while
//     leaving Bob's AnyTLS stream healthy!
func TestR2NC03Hop1AnyTLSUserPropagationPerUserCapAndKick(t *testing.T) {
	const (
		bridgePSK   = "ztb-r2nc03-hop1-bridge-psk-0123456"
		upstreamPSK = "ztb-r2nc03-hop2-exit-psk-987654321"
	)
	donorAddr := startMockDonor(t, "donor-r2nc03.example")
	exitAddr, exitPin, exitPub, _ := startEchoExitAnyTLS(t, donorAddr, upstreamPSK)

	bridgeSeed, _ := helix_crypto.GenerateServerStaticSeed()
	aliceID := [8]byte{1, 1, 1, 1, 1, 1, 1, 1}
	bobID := [8]byte{2, 2, 2, 2, 2, 2, 2, 2}
	aliceSec := "alice-r2nc03-secret-0123456789abcdef"
	bobSec := "bob-r2nc03-secret-fedcba987654321000"

	userMap := map[[8]byte]string{
		aliceID: aliceSec,
		bobID:   bobSec,
	}
	lookup := func(uid [8]byte) (string, bool) {
		s, ok := userMap[uid]
		return s, ok
	}

	br, err := Start(Config{
		ListenAddr:               "127.0.0.1:0",
		BridgeSNI:                "donor-r2nc03.example",
		BridgeDonor:              donorAddr,
		BridgePSK:                bridgePSK,
		BridgeStaticSeed:         bridgeSeed,
		BridgeUserLookup:         lookup,
		UpstreamAddr:             exitAddr,
		UpstreamSNI:              "exit-c2.example",
		UpstreamPSK:              upstreamPSK,
		UpstreamStaticPub:        exitPub,
		UpstreamCertPin:          exitPin,
		MaxJitterMs:              -1,
		MaxActiveStreams:         16,
		MaxStreamsPerUser:        2,
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer br.Close()

	dialH2 := func(uid [8]byte, sec string) (*http2.ClientConn, net.Conn) {
		t.Helper()
		raw, derr := reality.DialRealityWithOptions(context.Background(), br.Addr().String(), "donor-r2nc03.example", sec, false, reality.DialOptions{
			ServerStaticPub: br.BridgeStaticPub(),
			ServerCertPin:   br.CertPinHex(),
			ShortID:         uid,
			MultiUserAuth:   true,
			DisableOuterPQ:  true,
		})
		if derr != nil {
			t.Fatalf("dial Hop-1 H2 %x: %v", uid[:4], derr)
		}
		cc, cerr := (&http2.Transport{}).NewClientConn(raw)
		if cerr != nil {
			_ = raw.Close()
			t.Fatalf("NewClientConn %x: %v", uid[:4], cerr)
		}
		t.Cleanup(func() {
			_ = cc.Close()
			_ = raw.Close()
		})
		return cc, raw
	}

	// Build a minimal AnyTLS frameData frame [cmd=0x01][2B dlen][2B plen=0][data]
	writeAnyTLSData := func(w io.Writer, msg []byte) error {
		frame := make([]byte, 5+len(msg))
		frame[0] = 0x01 // frameData
		frame[1] = byte(len(msg) >> 8)
		frame[2] = byte(len(msg))
		copy(frame[5:], msg)
		_, err := w.Write(frame)
		return err
	}
	readAnyTLSData := func(r io.Reader) ([]byte, error) {
		var hdr [5]byte
		for {
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return nil, err
			}
			dlen := int(hdr[1])<<8 | int(hdr[2])
			plen := int(hdr[3])<<8 | int(hdr[4])
			data := make([]byte, dlen)
			if dlen > 0 {
				if _, err := io.ReadFull(r, data); err != nil {
					return nil, err
				}
			}
			if plen > 0 {
				if _, err := io.CopyN(io.Discard, r, int64(plen)); err != nil {
					return nil, err
				}
			}
			if hdr[0] == 0x01 && dlen > 0 {
				return data, nil
			}
		}
	}

	aliceCC, aliceRaw := dialH2(aliceID, aliceSec)
	bobCC, bobRaw := dialH2(bobID, bobSec)

	// 1. Alice opens 2 concurrent AnyTLS H2 streams (filling MaxStreamsPerUser=2).
	aResp1, aPW1 := openZTBH2AnyTLSStream(t, aliceCC, aliceRaw, "donor-r2nc03.example", bridgePSK)
	defer aPW1.Close()
	defer aResp1.Body.Close()
	if err := writeAnyTLSData(aPW1, []byte("alice-s1")); err != nil {
		t.Fatalf("alice s1 write: %v", err)
	}
	if got, err := readAnyTLSData(aResp1.Body); err != nil || string(got) != "alice-s1" {
		t.Fatalf("alice s1 echo: got=%q err=%v", got, err)
	}

	aResp2, aPW2 := openZTBH2AnyTLSStream(t, aliceCC, aliceRaw, "donor-r2nc03.example", bridgePSK)
	defer aPW2.Close()
	defer aResp2.Body.Close()
	if err := writeAnyTLSData(aPW2, []byte("alice-s2")); err != nil {
		t.Fatalf("alice s2 write: %v", err)
	}
	if got, err := readAnyTLSData(aResp2.Body); err != nil || string(got) != "alice-s2" {
		t.Fatalf("alice s2 echo: got=%q err=%v", got, err)
	}

	// 2. Alice's 3rd concurrent AnyTLS H2 stream MUST be rejected by MaxStreamsPerUser=2!
	beforeRej := br.RejectedStreams.Load()
	aResp3, aPW3 := openZTBH2AnyTLSStream(t, aliceCC, aliceRaw, "donor-r2nc03.example", bridgePSK)
	defer aPW3.Close()
	defer aResp3.Body.Close()
	// Server opens response headers then handleBridgeStreamWithUser immediately returns -> EOF on read!
	errCh := make(chan error, 1)
	go func() {
		_, rerr := readAnyTLSData(aResp3.Body)
		errCh <- rerr
	}()
	select {
	case rerr := <-errCh:
		if rerr == nil {
			t.Fatal("R2-NC-03 FAILURE: Alice's 3rd AnyTLS H2 stream echoed data despite MaxStreamsPerUser=2")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-03 FAILURE: Alice's 3rd AnyTLS H2 stream stayed open despite MaxStreamsPerUser=2!")
	}
	if br.RejectedStreams.Load() <= beforeRej {
		t.Fatalf("R2-NC-03 FAILURE: RejectedStreams did not increment on Alice's 3rd AnyTLS H2 stream")
	}

	// 3. Bob MUST still be able to open an AnyTLS H2 stream on the same bridge!
	bResp, bPW := openZTBH2AnyTLSStream(t, bobCC, bobRaw, "donor-r2nc03.example", bridgePSK)
	defer bPW.Close()
	defer bResp.Body.Close()
	if err := writeAnyTLSData(bPW, []byte("bob-ok")); err != nil {
		t.Fatalf("bob write: %v", err)
	}
	if got, err := readAnyTLSData(bResp.Body); err != nil || string(got) != "bob-ok" {
		t.Fatalf("R2-NC-03 FAILURE: bob stream failed while alice hit per-user cap: got=%q err=%v", got, err)
	}

	// 4. KickUser(aliceID) MUST immediately kill Alice's tracked AnyTLS streams while Bob stays alive!
	if kicked := br.KickUser(aliceID); kicked < 1 {
		t.Fatalf("R2-NC-03 FAILURE: KickUser(aliceID) returned %d, want >= 1", kicked)
	}
	aliceClosed := make(chan error, 1)
	go func() {
		_, rerr := readAnyTLSData(aResp1.Body)
		aliceClosed <- rerr
	}()
	select {
	case rerr := <-aliceClosed:
		if rerr == nil {
			t.Fatal("R2-NC-03 FAILURE: Alice's AnyTLS stream stayed open after KickUser")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R2-NC-03 FAILURE: Alice's AnyTLS stream did not close promptly after KickUser")
	}

	if err := writeAnyTLSData(bPW, []byte("bob-still-alive")); err != nil {
		t.Fatalf("bob post-kick write: %v", err)
	}
	if got, err := readAnyTLSData(bResp.Body); err != nil || string(got) != "bob-still-alive" {
		t.Fatalf("bob stream should remain healthy after KickUser(aliceID): got=%q err=%v", got, err)
	}
}
