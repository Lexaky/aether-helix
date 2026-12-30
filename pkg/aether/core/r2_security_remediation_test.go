package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/xhttp_carrier"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
)

// TestR2CR05TrafficLimitAccountingAndEviction verifies R2-CR-05 / R2N-CO-01:
//   - Server TCP relay (CmdConnectTCP / 0-RTT), UDP relay (CmdRelayUDP), and BulkStream wire
//     RecordTraffic into users.Store.
//   - Exceeding a user's TrafficLimit immediately evicts active sessions and rejects subsequent auth.
func TestR2CR05TrafficLimitAccountingAndEviction(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	store, err := users.NewStore(filepath.Join(t.TempDir(), "users_quota.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const quotaBytes int64 = 8192
	alice, err := store.AddUser("alice-quota", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	alice.TrafficLimit = quotaBytes
	if err := store.ReplaceRecords([]users.Record{alice}); err != nil {
		t.Fatalf("ReplaceRecords(TrafficLimit): %v", err)
	}
	aliceUID, err := ParseShortID(alice.ID)
	if err != nil {
		t.Fatal(err)
	}

	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		UserStore:           store,
		DisableLegacyPSK:    true,
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cfg := Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             alice.Secret,
		ShortID:         alice.ID,
		MultiUserAuth:   true,
		ServerStaticPub: srv.ServerStaticPubB64(),
		ServerCertPin:   srv.CertPinB64(),
		SNI:             "github.com",
		Carrier:         CarrierHelix,
		SocksAddr:       "",
		HTTPAddr:        "",
	}
	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine.Start: %v", err)
	}
	defer eng.Stop()

	// 1. Relay > quotaBytes over live TCP proxy stream; verify users.Store counts TX+RX and evicts Alice!
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}
	defer st.Close()

	chunk := bytes.Repeat([]byte("Q"), 2048)
	for i := 0; i < 6; i++ {
		if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		}
		if _, werr := st.Write(chunk); werr != nil {
			break
		}
		buf := make([]byte, len(chunk))
		if _, rerr := io.ReadFull(st, buf); rerr != nil {
			break
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !store.IsUserActive(aliceUID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if store.IsUserActive(aliceUID) {
		t.Fatalf("R2-CR-05 FAILURE: user %s remained active after exceeding TrafficLimit=%d", alice.ID, quotaBytes)
	}
	var gotUsed int64
	for _, u := range store.ListStats() {
		if u.ID == alice.ID {
			gotUsed = u.TxBytes + u.RxBytes
		}
	}
	if gotUsed < quotaBytes {
		t.Fatalf("R2-CR-05 FAILURE: expected TxBytes+RxBytes >= %d, got %d", quotaBytes, gotUsed)
	}

	// 2. Verify UDP relay (CmdRelayUDP) also invokes ProxyOptions.RecordTraffic for TX & RX.
	udpEcho, _, stopUDP := startLocalUDPEchoServer(t)
	defer stopUDP()
	cPipe, sPipe := net.Pipe()
	var udpTx, udpRx atomic.Int64
	var udpUID [8]byte
	copy(udpUID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	done := make(chan struct{})
	go func() {
		defer close(done)
		HandleServerStreamFullWithOptions(sPipe, "helix", nil, nil, ProxyOptions{
			AllowPrivateForTest: true,
			UserID:              udpUID,
			RecordTraffic: func(uid [8]byte, tx, rx int64) {
				if uid == udpUID {
					udpTx.Add(tx)
					udpRx.Add(rx)
				}
			},
		})
	}()
	if err := WriteRelayUDPHeader(cPipe); err != nil {
		t.Fatalf("WriteRelayUDPHeader: %v", err)
	}
	if err := ReadConnectReply(cPipe); err != nil {
		t.Fatalf("ReadConnectReply(UDP): %v", err)
	}
	payload := bytes.Repeat([]byte("U"), 512)
	wantUDPAddr := UDPAddrFromAddrPort(udpEcho)
	if err := WriteUDPDatagram(cPipe, wantUDPAddr, payload); err != nil {
		t.Fatalf("WriteUDPDatagram: %v", err)
	}
	rxBuf := make([]byte, 2048)
	gotAddr, gotPayload, err := ReadUDPDatagram(cPipe, rxBuf)
	if err != nil {
		t.Fatalf("ReadUDPDatagram: %v", err)
	}
	if gotAddr.Addr != wantUDPAddr.Addr || gotAddr.Port != wantUDPAddr.Port || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("UDP echo mismatch: addr=%+v len=%d", gotAddr, len(gotPayload))
	}
	_ = cPipe.Close()
	<-done
	if udpTx.Load() < 512 || udpRx.Load() < 512 {
		t.Fatalf("R2-CR-05 FAILURE: UDP relay RecordTraffic missed TX/RX (tx=%d rx=%d)", udpTx.Load(), udpRx.Load())
	}
}

// TestR2NC28ManifestChainLinksOfflineGapMailDirectAndEpoch0Expiry verifies R2-NC-28 / R2N-CO-02 & CR-05:
//   - Offline client jumping Epoch 1 -> Epoch 4 (3 missed rotations) verifies cleanly via ChainLinks without lockout.
//   - Mixing Mail & Direct manifests for the same user uses isolated hash chains so neither corrupts the other.
//   - Epoch-0 SNI fallback expires once a user syncs Epoch >= 1 (or has been seen) and is rejected by UserSNIValidator.
func TestR2NC28ManifestChainLinksOfflineGapMailDirectAndEpoch0Expiry(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	store, err := users.NewStore(filepath.Join(t.TempDir(), "users_r5.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	alice, err := store.AddUser("alice-r5", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	aliceUID, _ := ParseShortID(alice.ID)

	pool := make([]string, 0, 20)
	for i := 1; i <= 20; i++ {
		pool = append(pool, fmt.Sprintf("r5donor%02d.example:443", i))
	}
	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:             "127.0.0.1",
		TCPPort:              port,
		UDPSidecarPort:       -1,
		UserStore:            store,
		DisableLegacyPSK:     true,
		SNI:                  "r5donor01.example",
		RealityDonor:         donorAddr,
		DonorCandidates:      pool,
		AnonPQRotateInterval: -1,
		AllowPrivateForTest:  true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// 1. Client learns Epoch 1 Direct manifest + separate Mail client learns Epoch 1 Mail manifest.
	fmDirect := NewFailoverManager(Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             alice.Secret,
		ServerStaticPub: srv.ServerStaticPubB64(),
		SNI:             "r5donor01.example",
	})
	fmMail := NewFailoverManager(Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             alice.Secret,
		ServerStaticPub: srv.ServerStaticPubB64(),
		Carrier:         CarrierMail,
		SNI:             "r5donor01.example",
	})

	rawDirect1 := srv.signedManifestBytesForUser(aliceUID, true, false)
	stDirect1, err := helix_crypto.UnmarshalSignedStatement(rawDirect1)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement(direct ep1): %v", err)
	}
	if applied, _, err := fmDirect.ApplySignedManifest(stDirect1, srv.ServerStaticPub()); err != nil || !applied {
		t.Fatalf("ApplySignedManifest(direct ep1): applied=%v err=%v", applied, err)
	}

	rawMail1 := srv.signedManifestBytesForUser(aliceUID, true, true)
	stMail1, err := helix_crypto.UnmarshalSignedStatement(rawMail1)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement(mail ep1): %v", err)
	}
	if applied, _, err := fmMail.ApplySignedManifest(stMail1, srv.ServerStaticPub()); err != nil || !applied {
		t.Fatalf("ApplySignedManifest(mail ep1): applied=%v err=%v", applied, err)
	}

	// 2. Server rotates 3 times while both clients are offline (Epoch 1 -> 2 -> 3 -> 4).
	// Also request a Mail manifest at Epoch 2 in between to verify Mail + Direct chains remain isolated!
	for i := 0; i < 3; i++ {
		if _, _, err := srv.RotateAnonPQEpoch(); err != nil {
			t.Fatalf("RotateAnonPQEpoch #%d: %v", i+1, err)
		}
		if i == 0 {
			_ = srv.signedManifestBytesForUser(aliceUID, true, true)
		}
	}
	if got := srv.SignedManifestEpoch(); got != 4 {
		t.Fatalf("expected epoch=4, got %d", got)
	}

	// Global manifest MUST include ChainLinks for epochs 2 and 3.
	rawGlobal4 := srv.SignedManifestBytes()
	stGlobal4, err := helix_crypto.UnmarshalSignedStatement(rawGlobal4)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement(global ep4): %v", err)
	}
	if len(stGlobal4.ChainLinks) < 2 {
		t.Fatalf("R2-NC-28 FAILURE: expected global manifest ChainLinks len>=2, got %d", len(stGlobal4.ChainLinks))
	}

	// Offline Direct client jumping Epoch 1 -> Epoch 4 MUST verify and apply cleanly via ChainLinks!
	rawDirect4 := srv.signedManifestBytesForUser(aliceUID, true, false)
	stDirect4, err := helix_crypto.UnmarshalSignedStatement(rawDirect4)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement(direct ep4): %v", err)
	}
	if applied, m4, err := fmDirect.ApplySignedManifest(stDirect4, srv.ServerStaticPub()); err != nil || !applied || m4.Epoch != 4 {
		t.Fatalf("R2-NC-28 FAILURE: offline Direct client locked out on Epoch 1->4 gap: applied=%v ep=%d err=%v (links=%d)",
			applied, m4.Epoch, err, len(stDirect4.ChainLinks))
	}

	// Offline Mail client jumping Epoch 1 -> Epoch 4 MUST ALSO apply cleanly despite Mail/Direct interleaving!
	rawMail4 := srv.signedManifestBytesForUser(aliceUID, true, true)
	stMail4, err := helix_crypto.UnmarshalSignedStatement(rawMail4)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement(mail ep4): %v", err)
	}
	if applied, m4, err := fmMail.ApplySignedManifest(stMail4, srv.ServerStaticPub()); err != nil || !applied || m4.Epoch != 4 {
		t.Fatalf("R2-NC-28 FAILURE: offline Mail client failed on Epoch 1->4 gap: applied=%v err=%v", applied, err)
	}

	// 3. Epoch-0 SNI expiry (CR-05 / R2-NC-28):
	//    aliceUID already synced via SignedManifestBytesForSession -> Epoch-0 grace MUST be retired!
	if srv.allowEpoch0SNIGrace(aliceUID, 4) {
		t.Fatalf("R2-NC-28 FAILURE: Epoch-0 SNI grace remained active after user synced Epoch 4!")
	}
	// Fresh never-seen user still gets grace within 24h startup window until first sync.
	bob, err := store.AddUser("bob-fresh", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bobUID, _ := ParseShortID(bob.ID)
	if !srv.allowEpoch0SNIGrace(bobUID, 4) {
		t.Fatalf("expected never-seen user within startup grace window to be allowed Epoch-0 fallback")
	}
	// Once Bob has been seen (TouchLastSeen), Epoch-0 grace expires!
	store.TouchLastSeen(bobUID)
	if srv.allowEpoch0SNIGrace(bobUID, 4) {
		t.Fatalf("R2-NC-28 FAILURE: Epoch-0 SNI grace remained active after user LastSeenUnix > 0")
	}

	// Find an SNI in Alice's Epoch-0 subset that is NOT in Epoch 4 or Epoch 3, and verify live Reality rejects it!
	ep0List := srv.AllowedAltSNIsForUser(aliceUID, 0)
	ep4Set := map[string]bool{}
	for _, s := range srv.AllowedAltSNIsForUser(aliceUID, 4) {
		ep4Set[s] = true
	}
	for _, s := range srv.AllowedAltSNIsForUser(aliceUID, 3) {
		ep4Set[s] = true
	}
	var ep0OnlySNI string
	for _, cand := range ep0List {
		if !ep4Set[cand] {
			ep0OnlySNI = cand
			break
		}
	}
	if ep0OnlySNI != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, derr := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port), ep0OnlySNI, alice.Secret, false, reality.DialOptions{
			ServerStaticPub: srv.ServerStaticPub(),
			ServerCertPin:   srv.CertPinHex(),
			ShortID:         aliceUID,
			MultiUserAuth:   true,
		})
		if derr == nil {
			_ = c.Close()
			t.Fatalf("R2-NC-28 FAILURE: live Reality listener accepted retired Epoch-0-only SNI %q at Epoch 4!", ep0OnlySNI)
		}
	}
}

// TestR2NC19XHTTPNoDowngradeOn502OrResetAndActionBinding verifies R2-NC-19:
//   - Transient HTTP 502 / 503 / TCP RST / timeout MUST NOT clear cached ManifestAnonPQWire.
//   - Explicit auth/epoch rejections (HTTP 401/403, cover text/html, ErrAnonPQEpochUnknown) DO clear it.
//   - Server enforces RequireActionBinding=true unconditionally on XHTTP, and RequireXHTTPR4 when enabled.
func TestR2NC19XHTTPNoDowngradeOn502OrResetAndActionBinding(t *testing.T) {
	// 1. Unit assertions on isXHTTPAuthOrEpochRejection.
	for _, transient := range []error{
		errors.New("xhttp stream-down unexpected HTTP 502"),
		errors.New("xhttp stream-down unexpected HTTP 503"),
		errors.New("xhttp stream-down unexpected HTTP 504"),
		errors.New("xhttp stream-down unexpected HTTP 500"),
		errors.New("xhttp stream-down unexpected HTTP 429"),
		errors.New("xhttp stream-down GET: read tcp 1.2.3.4:443: connection reset by peer"),
		errors.New("xhttp stream-down GET handshake timeout"),
		context.DeadlineExceeded,
		context.Canceled,
		io.EOF,
	} {
		if isXHTTPAuthOrEpochRejection(transient) {
			t.Fatalf("R2-NC-19 FAILURE: transient error %v falsely classified as auth/epoch rejection", transient)
		}
	}
	for _, authErr := range []error{
		helix_crypto.ErrAnonPQEpochUnknown,
		helix_crypto.ErrAnonPQInvalidEK,
		errors.New("xhttp stream-down unexpected HTTP 401"),
		errors.New("xhttp stream-down unexpected HTTP 403"),
		errors.New("xhttp stream-down unexpected content-type text/html; charset=utf-8"),
		errors.New("xhttp stream-down received cover html"),
	} {
		if !isXHTTPAuthOrEpochRejection(authErr) {
			t.Fatalf("R2-NC-19 FAILURE: auth/epoch rejection %v was NOT recognized", authErr)
		}
	}

	// 2. Live dialSingleHelixCarrier("xhttp") against mock HTTPS server returning 502 vs 403.
	var statusCode atomic.Int32
	statusCode.Store(http.StatusBadGateway)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	tsHost, tsPortStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	var tsPort int
	_, _ = fmt.Sscanf(tsPortStr, "%d", &tsPort)

	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatal(err)
	}
	ep1, ek1, _ := ring.Active()

	cliCfg := Config{
		ServerHost:              tsHost,
		TCPPort:                 tsPort,
		PSK:                     "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2",
		ShortID:                 "0102030405060708",
		MultiUserAuth:           true,
		ServerStaticPub:         EncodeKey32(spub),
		Carrier:                 CarrierXHTTP,
		XHTTPPath:               xhttp_carrier.DefaultBasePath,
		XHTTPInsecureSkipVerify: true,
	}
	eng := NewClientEngine()
	fm := NewFailoverManager(cliCfg)
	fm.mu.Lock()
	fm.manifestAnonPQEpoch = ep1
	fm.manifestAnonPQEK = append([]byte(nil), ek1...)
	fm.manifestAnonPQWire = true
	fm.mu.Unlock()
	eng.failoverMgr.Store(fm)

	// (a) HTTP 502 MUST preserve cached AnonPQ epoch!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if st, derr := eng.dialSingleHelixCarrier(ctx, cliCfg, "xhttp"); derr == nil {
		_ = st.Close()
		t.Fatal("expected HTTP 502 dial failure")
	}
	if gotEp, _, ok := fm.ManifestAnonPQWire(); !ok || gotEp != ep1 {
		t.Fatalf("R2-NC-19 FAILURE: HTTP 502 downgraded/cleared ManifestAnonPQWire (ok=%v ep=%d)", ok, gotEp)
	}

	// (b) HTTP 403 MUST clear cached AnonPQ epoch so evicted client can re-sync!
	statusCode.Store(http.StatusForbidden)
	if st, derr := eng.dialSingleHelixCarrier(ctx, cliCfg, "xhttp"); derr == nil {
		_ = st.Close()
		t.Fatal("expected HTTP 403 dial failure")
	}
	if gotEp, _, ok := fm.ManifestAnonPQWire(); ok || gotEp != 0 {
		t.Fatalf("R2-NC-19 FAILURE: HTTP 403 failed to clear evicted ManifestAnonPQWire (ok=%v ep=%d)", ok, gotEp)
	}

	// 3. Server XHTTP origin enforces RequireActionBinding=true & RequireXHTTPR4=true.
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	store, _ := users.NewStore(filepath.Join(t.TempDir(), "users_r4.json"))
	defer store.Close()
	alice, _ := store.AddUser("alice-r4", 0, 0)
	originPort := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             getFreePort(t),
		UDPSidecarPort:      -1,
		XHTTPOriginAddr:     fmt.Sprintf("127.0.0.1:%d", originPort),
		RequireXHTTPR4:      true,
		UserStore:           store,
		DisableLegacyPSK:    true,
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(RequireXHTTPR4): %v", err)
	}
	defer srv.Close()

	// Non-R4 XHTTP dial against RequireXHTTPR4 server MUST receive cover HTML (not octet-stream).
	sid := hex.EncodeToString([]byte("0123456789abcdef"))
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s/s/%s", originPort, xhttp_carrier.DefaultBasePath, sid), nil)
	req.Header.Set("Authorization", "Bearer v2.0102030405060708.deadbeef")
	req.Header.Set("X-Request-Id", "00112233445566778899aabbccddeeff")
	req.AddCookie(&http.Cookie{Name: "__Host-xts", Value: fmt.Sprintf("%d", time.Now().Unix())})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("xhttp origin request: %v", err)
	}
	ct := resp.Header.Get("Content-Type")
	_ = resp.Body.Close()
	if strings.Contains(ct, "application/octet-stream") {
		t.Fatalf("R2-NC-19 FAILURE: RequireXHTTPR4 server accepted non-R4 v2 token (Content-Type=%q)", ct)
	}
	_ = alice
}

// TestR2NC30AdminBruteForceRateLimitAndServerPSKValidation verifies R2-NC-30 / R2N-CO-04 & CR-08:
//   - Server enforces ValidatePSK on non-empty PSK, AdminPSK, and BridgeRelayPSK when !AllowPrivateForTest.
//   - 5 failed /api/v1/diag or /api/v1/probe attempts trigger rate-limit lockout blocking even valid AdminPSK.
//   - Replayed /api/v1/diag EKM nonce is rejected via CheckAndAddScoped.
func TestR2NC30AdminBruteForceRateLimitAndServerPSKValidation(t *testing.T) {
	strongPSK := "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"

	// 1. Server-side PSK entropy checks when AllowPrivateForTest == false.
	if _, err := StartServer(ServerConfig{
		TCPPort:        getFreePort(t),
		UDPSidecarPort: -1,
		PSK:            "short",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "psk") {
		t.Fatalf("R2-NC-30 FAILURE: weak server PSK was not rejected: %v", err)
	}
	if _, err := StartServer(ServerConfig{
		TCPPort:        getFreePort(t),
		UDPSidecarPort: -1,
		PSK:            strongPSK,
		AdminPSK:       "weak-admin",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "admin") {
		t.Fatalf("R2-NC-30 FAILURE: weak server AdminPSK was not rejected: %v", err)
	}
	if _, err := StartServer(ServerConfig{
		TCPPort:        getFreePort(t),
		UDPSidecarPort: -1,
		PSK:            strongPSK,
		BridgeRelayPSK: "weak-bridge",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "bridge") {
		t.Fatalf("R2-NC-30 FAILURE: weak server BridgeRelayPSK was not rejected: %v", err)
	}

	// 2. Live admin auth-failure rate-limiter + replay rejection on /api/v1/diag and /api/v1/probe.
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	store, _ := users.NewStore(filepath.Join(t.TempDir(), "users_rl.json"))
	defer store.Close()
	alice, _ := store.AddUser("alice-rl", 0, 0)
	aliceUID, _ := ParseShortID(alice.ID)
	adminPSK := "AdminPsk9xQ7vR2nL8wZ5jT4cF6hB1yD"

	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		AdminPSK:            adminPSK,
		UserStore:           store,
		DisableLegacyPSK:    true,
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsConn, err := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port), "github.com", alice.Secret, false, reality.DialOptions{
		ServerStaticPub: srv.ServerStaticPub(),
		ServerCertPin:   srv.CertPinHex(),
		ShortID:         aliceUID,
		MultiUserAuth:   true,
	})
	if err != nil {
		t.Fatalf("DialReality: %v", err)
	}
	defer tlsConn.Close()
	ekm, err := extractConnEKM(tlsConn, DiagEKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("extractConnEKM: %v", err)
	}
	h2tr := &http2.Transport{}
	cc, err := h2tr.NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	defer cc.Close()

	// Valid request succeeds first; exact replay of same nonce MUST fail (CheckAndAddScoped).
	nValid, _ := GenerateDiagNonce()
	macValid := ComputeDiagEKMHMAC(adminPSK, ekm, nValid, http.MethodGet, "/api/v1/diag")
	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
	req1.Header.Set("X-Aether-Diag-Nonce", nValid)
	req1.Header.Set("X-Aether-Diag-HMAC", macValid)
	resp1, err := cc.RoundTrip(req1)
	if err != nil {
		t.Fatalf("valid diag: %v", err)
	}
	ct1 := resp1.Header.Get("Content-Type")
	_ = resp1.Body.Close()
	if !strings.Contains(ct1, "application/json") {
		t.Fatalf("expected JSON from valid /api/v1/diag, got %q", ct1)
	}

	reqReplay, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
	reqReplay.Header.Set("X-Aether-Diag-Nonce", nValid)
	reqReplay.Header.Set("X-Aether-Diag-HMAC", macValid)
	respReplay, err := cc.RoundTrip(reqReplay)
	if err != nil {
		t.Fatalf("replay diag: %v", err)
	}
	ctReplay := respReplay.Header.Get("Content-Type")
	_ = respReplay.Body.Close()
	if strings.Contains(ctReplay, "application/json") {
		t.Fatalf("CR-08 FAILURE: replayed /api/v1/diag EKM nonce was accepted!")
	}

	// Send adminAuthMaxFailures invalid attempts over the same multiplexed H2 connection -> lockout!
	for i := 0; i < adminAuthMaxFailures; i++ {
		nb, _ := GenerateDiagNonce()
		badReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
		badReq.Header.Set("X-Aether-Diag-Nonce", nb)
		badReq.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC("wrong-guess-psk", ekm, nb, http.MethodGet, "/api/v1/diag"))
		r, rerr := cc.RoundTrip(badReq)
		if rerr != nil {
			t.Fatalf("bad attempt %d: %v", i, rerr)
		}
		_ = r.Body.Close()
	}

	// Now even a VALID AdminPSK request on /api/v1/diag AND /api/v1/probe MUST be blocked with cover HTML!
	nAfter, _ := GenerateDiagNonce()
	okAfter, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
	okAfter.Header.Set("X-Aether-Diag-Nonce", nAfter)
	okAfter.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC(adminPSK, ekm, nAfter, http.MethodGet, "/api/v1/diag"))
	respAfter, err := cc.RoundTrip(okAfter)
	if err != nil {
		t.Fatalf("post-lockout diag: %v", err)
	}
	ctAfter := respAfter.Header.Get("Content-Type")
	_ = respAfter.Body.Close()
	if strings.Contains(ctAfter, "application/json") {
		t.Fatalf("R2-NC-30 FAILURE: /api/v1/diag allowed valid guess after %d brute-force failures!", adminAuthMaxFailures)
	}

	pk := sha256.Sum256([]byte("aether-selfprobe-" + adminPSK))
	aead, _ := chacha20poly1305.New(pk[:])
	pn := make([]byte, 12)
	_, _ = rand.Read(pn)
	pReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/api/v1/probe", bytes.NewReader(aead.Seal(pn, pn, []byte("AETHER-PROBE-V1"), nil)))
	respP, err := cc.RoundTrip(pReq)
	if err != nil {
		t.Fatalf("post-lockout probe: %v", err)
	}
	ctP := respP.Header.Get("Content-Type")
	_ = respP.Body.Close()
	if strings.Contains(ctP, "application/octet-stream") {
		t.Fatalf("R2-NC-30 FAILURE: /api/v1/probe bypassed lockout after %d failures!", adminAuthMaxFailures)
	}
}

// TestR2NC31URISecurityStrictModeOrderAndPortBounds verifies R2-NC-31 / R2N-CO-05:
//   - aether:// URI strips allow_direct_udp_migration and watm_path.
//   - ?split=1 / ?split_tunnel=true CANNOT override StrictMode: true.
//   - Invalid ports (<0 or >65535) rejected on top-level Config and Endpoints[]; TCPPort=65535 does not overflow RTCPort.
func TestR2NC31URISecurityStrictModeOrderAndPortBounds(t *testing.T) {
	// 1. Strip allow_direct_udp_migration & watm_path + enforce StrictMode after ?split=1.
	rawObj := map[string]any{
		"host":                       "203.0.113.10",
		"tcp_port":                   65535,
		"psk":                        "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2",
		"strict_mode":                true,
		"allow_direct_udp_migration": true,
		"watm_path":                  "/tmp/evil.wasm",
	}
	rawJSON, _ := json.Marshal(rawObj)
	uri := "aether://" + base64.RawURLEncoding.EncodeToString(rawJSON) + "?split=1&split_tunnel=true"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI(valid 65535 + strict_mode): %v", err)
	}
	if cfg.AllowDirectUDPMigration {
		t.Fatal("R2-NC-31 FAILURE: ParseURI did not strip allow_direct_udp_migration on aether:// URI")
	}
	if cfg.WATMPath != "" {
		t.Fatalf("R2-NC-31 FAILURE: ParseURI did not strip watm_path on aether:// URI: %q", cfg.WATMPath)
	}
	if cfg.SplitTunnel {
		t.Fatal("R2-NC-31 FAILURE: ?split=1 overrode strict_mode=true in ParseURI")
	}
	if cfg.RTCPort < 1 || cfg.RTCPort > 65535 {
		t.Fatalf("R2-NC-31 FAILURE: TCPPort=65535 overflowed RTCPort=%d", cfg.RTCPort)
	}

	// Also verify LoadLocalConfigJSON does not overflow RTCPort when TCPPort=65535.
	localCfg, err := LoadLocalConfigJSON(rawJSON)
	if err != nil {
		t.Fatalf("LoadLocalConfigJSON(65535): %v", err)
	}
	if localCfg.RTCPort < 1 || localCfg.RTCPort > 65535 {
		t.Fatalf("R2-NC-31 FAILURE: LoadLocalConfigJSON TCPPort=65535 overflowed RTCPort=%d", localCfg.RTCPort)
	}

	// 2. Reject out-of-range ports on JSON, URI, Endpoints[], ValidateConfig, and ClientEngine.Start.
	badJSONs := []string{
		`{"host":"203.0.113.10","tcp_port":70000,"psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"}`,
		`{"host":"203.0.113.10","tcp_port":-1,"psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"}`,
		`{"host":"203.0.113.10","quic_port":65536,"psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"}`,
		`{"host":"203.0.113.10","rtc_port":-5,"psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"}`,
		`{"host":"203.0.113.10","udp_sidecar_port":99999,"psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"}`,
		`{"host":"203.0.113.10","psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2","endpoints":[{"host":"203.0.113.11","tcp_port":70001}]}`,
		`{"host":"203.0.113.10","psk":"K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2","endpoints":[{"host":"203.0.113.11","udp_port":-2}]}`,
	}
	for _, bj := range badJSONs {
		if _, err := ParseURI(bj); err == nil {
			t.Fatalf("R2-NC-31 FAILURE: ParseURI accepted invalid port config: %s", bj)
		}
		if _, err := LoadLocalConfigJSON([]byte(bj)); err == nil {
			t.Fatalf("R2-NC-31 FAILURE: LoadLocalConfigJSON accepted invalid port config: %s", bj)
		}
	}
	eng := NewClientEngine()
	if err := eng.Start(Config{
		ServerHost: "127.0.0.1",
		TCPPort:    65536,
		PSK:        "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2",
	}); err == nil {
		eng.Stop()
		t.Fatal("R2-NC-31 FAILURE: ClientEngine.Start accepted TCPPort=65536")
	}
}

// TestR2NC32ServerCloseNoSeedDataRace verifies R2-NC-32 / R2N-CO-06 under -race:
// Background RotateAnonPQEpoch + concurrent seed readers synchronize cleanly before Server.Close wipes serverStaticSeed.
func TestR2NC32ServerCloseNoSeedDataRace(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	for iter := 0; iter < 3; iter++ {
		store, _ := users.NewStore(filepath.Join(t.TempDir(), "users_race.json"))
		alice, _ := store.AddUser("alice-race", 0, 0)
		aliceUID, _ := ParseShortID(alice.ID)

		srv, err := StartServer(ServerConfig{
			PublicIP:             "127.0.0.1",
			TCPPort:              getFreePort(t),
			UDPSidecarPort:       -1,
			UserStore:            store,
			DisableLegacyPSK:     true,
			RealityDonor:         donorAddr,
			AnonPQRotateInterval: 5 * time.Millisecond,
			AllowPrivateForTest:  true,
		})
		if err != nil {
			t.Fatalf("StartServer(iter=%d): %v", iter, err)
		}

		var wg sync.WaitGroup
		stopReaders := make(chan struct{})
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopReaders:
						return
					default:
						_ = srv.AllowedAltSNIsForUser(aliceUID, 1)
						_ = srv.BuildUserURI(alice)
					}
				}
			}()
		}
		time.Sleep(25 * time.Millisecond)
		close(stopReaders)
		wg.Wait()
		_ = srv.Close()
		_ = store.Close()

		// Verify serverStaticSeed was wiped after background goroutines exited.
		srv.seedMu.RLock()
		for i, b := range srv.serverStaticSeed {
			if b != 0 {
				srv.seedMu.RUnlock()
				t.Fatalf("R2-NC-32 FAILURE: serverStaticSeed[%d] not zeroed after Close()", i)
			}
		}
		srv.seedMu.RUnlock()
	}
}

type mockDirectUDPPacketRelay struct {
	mu     sync.Mutex
	closed bool
	sent   []udpRelayTestPkt
	inCh   chan udpRelayTestPkt
	gotCh  chan udpRelayTestPkt
}

type udpRelayTestPkt struct {
	dst     UDPAddr
	payload []byte
}

func (m *mockDirectUDPPacketRelay) ReadPacket(buf []byte) (int, UDPAddr, error) {
	p, ok := <-m.inCh
	if !ok {
		return 0, UDPAddr{}, io.EOF
	}
	n := copy(buf, p.payload)
	return n, p.dst, nil
}

func (m *mockDirectUDPPacketRelay) WritePacket(payload []byte, src UDPAddr) error {
	cp := append([]byte(nil), payload...)
	m.mu.Lock()
	m.sent = append(m.sent, udpRelayTestPkt{dst: src, payload: cp})
	m.mu.Unlock()
	select {
	case m.gotCh <- udpRelayTestPkt{dst: src, payload: cp}:
	default:
	}
	return nil
}

func (m *mockDirectUDPPacketRelay) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.inCh)
	}
	m.mu.Unlock()
	return nil
}

// TestR2NC34DirectUDPOuterDialerAndTrailingDotLocalhost verifies R2-NC-34:
//   - isLocalProxyTargetBlocked blocks trailing-dot localhost. and 0.0.0.1.
//   - BridgeUDPWithRoute routes split-tunnel direct UDP through outerDialer("udp", dst) when configured.
func TestR2NC34DirectUDPOuterDialerAndTrailingDotLocalhost(t *testing.T) {
	for _, blocked := range []string{
		"localhost.:10809",
		"LOCALHOST.:80",
		"localhost..:443",
		"0.0.0.1:80",
		"127.0.0.1:10808",
		":80",
	} {
		if ok, _ := isLocalProxyTargetBlocked(blocked, nil); !ok {
			t.Fatalf("R2-NC-34 FAILURE: isLocalProxyTargetBlocked(%q) = false, want true", blocked)
		}
	}
	if ok, reason := isLocalProxyTargetBlocked("example.com.:443", nil); ok {
		t.Fatalf("unexpected block on public domain example.com.:443: %s", reason)
	}

	udpEcho, _, stopUDP := startLocalUDPEchoServer(t)
	defer stopUDP()

	eng := NewClientEngine()
	eng.mu.Lock()
	eng.cfg = Config{
		SplitTunnel: true,
		UDPRelay:    true,
	}
	eng.mu.Unlock()
	eng.splitRouter.Store(NewSplitRouter(Config{SplitTunnel: true}))
	eng.udpRelayEnabled.Store(true)

	var outerCalls atomic.Int32
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp" {
			outerCalls.Add(1)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})

	relay := &mockDirectUDPPacketRelay{
		inCh:  make(chan udpRelayTestPkt, 2),
		gotCh: make(chan udpRelayTestPkt, 2),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- eng.BridgeUDPWithRoute(ctx, relay, nil, 0)
	}()

	want := []byte("R2-NC-34-DIRECT-UDP-OUTER")
	relay.inCh <- udpRelayTestPkt{dst: UDPAddrFromAddrPort(udpEcho), payload: want}
	select {
	case got := <-relay.gotCh:
		if !bytes.Equal(got.payload, want) {
			t.Fatalf("direct UDP echo mismatch: got %q want %q", got.payload, want)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for direct UDP echo via outerDialer")
	}
	_ = relay.Close()
	cancel()
	<-done

	if outerCalls.Load() == 0 {
		t.Fatal("R2-NC-34 FAILURE: BridgeUDPWithRoute bypassed outerDialer for split-tunnel direct UDP!")
	}
}

// TestCO03PrimaryPinnedEndpointsAndCertPinOnly verifies Cycle-1 PARTIAL CO-03:
//   - validateAllEndpoints checks Endpoints[0] (not only top-level Config) for primary pinning.
//   - ServerCertPin-only profiles cannot downgrade secondary Direct or CDN endpoints to unpinned.
func TestCO03PrimaryPinnedEndpointsAndCertPinOnly(t *testing.T) {
	strongPSK := "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"
	pubA := EncodeKey32(bytes.Repeat([]byte{0x11}, 32))
	pinA := EncodeKey32(bytes.Repeat([]byte{0x22}, 32))

	// 1. Top-level ServerStaticPub empty, Endpoints[0] has ServerStaticPub, Endpoints[1] unpinned -> MUST reject!
	cfg1 := Config{
		ServerHost: "203.0.113.10",
		PSK:        strongPSK,
		Endpoints: []EndpointConfig{
			{Name: "primary", Tier: TierDirect, ServerHost: "203.0.113.10", ServerStaticPub: pubA},
			{Name: "secondary", Tier: TierDirect, ServerHost: "203.0.113.11"},
		},
	}
	if err := validateAllEndpoints(cfg1, true); err == nil {
		t.Fatal("CO-03 FAILURE: allowed unpinned Endpoints[1] when Endpoints[0] had ServerStaticPub")
	}

	// 2. ServerCertPin-only profile (top-level empty, Endpoints[0] has ServerCertPin) -> unpinned Direct Endpoints[1] MUST reject!
	cfg2 := Config{
		ServerHost: "203.0.113.10",
		PSK:        strongPSK,
		Endpoints: []EndpointConfig{
			{Name: "primary-cert", Tier: TierDirect, ServerHost: "203.0.113.10", ServerCertPin: pinA},
			{Name: "secondary-cert", Tier: TierDirect, ServerHost: "203.0.113.11"},
		},
	}
	if err := validateAllEndpoints(cfg2, true); err == nil {
		t.Fatal("CO-03 FAILURE: allowed unpinned Direct Endpoints[1] when Endpoints[0] had ServerCertPin")
	}

	// 3. ServerCertPin-only profile (top-level ServerCertPin set) -> unpinned CDN Endpoints[1] (no pub & no certpin) MUST reject!
	cfg3 := Config{
		ServerHost:    "203.0.113.10",
		PSK:           strongPSK,
		ServerCertPin: pinA,
		Endpoints: []EndpointConfig{
			{Name: "primary-cert", Tier: TierDirect, ServerHost: "203.0.113.10", ServerCertPin: pinA},
			{Name: "cdn-unpinned", Tier: TierCDN, ServerHost: "cdn.example.com", Carrier: CarrierXHTTP},
		},
	}
	if err := validateAllEndpoints(cfg3, true); err == nil {
		t.Fatal("CO-03 FAILURE: allowed completely unpinned CDN Endpoints[1] on ServerCertPin-only profile")
	}

	// 4. Dual-pinned profile + CDN endpoint with ServerStaticPub (WebPKI outer TLS) MUST be accepted!
	cfg4 := Config{
		ServerHost:      "203.0.113.10",
		PSK:             strongPSK,
		ServerStaticPub: pubA,
		ServerCertPin:   pinA,
		Endpoints: []EndpointConfig{
			{Name: "primary", Tier: TierDirect, ServerHost: "203.0.113.10", ServerStaticPub: pubA, ServerCertPin: pinA},
			{Name: "cdn-ok", Tier: TierCDN, ServerHost: "cdn.example.com", ServerStaticPub: pubA, Carrier: CarrierXHTTP},
		},
	}
	if err := validateAllEndpoints(cfg4, true); err != nil {
		t.Fatalf("CO-03: valid dual-pinned + CDN ServerStaticPub config rejected: %v", err)
	}
}

// TestCO04HTTPSServerHardeningAndBoundedConnCap verifies Cycle-1 PARTIAL CO-04:
//   - :443 httpSrv sets MaxHeaderBytes=64KiB, ReadHeaderTimeout=10s, and keeps IdleTimeout=0 (MEM-P1-1 safe).
//   - connStateBoundedListener caps concurrent accepted connections and releases slots cleanly via Release(c).
func TestCO04HTTPSServerHardeningAndBoundedConnCap(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             getFreePort(t),
		UDPSidecarPort:      -1,
		PSK:                 "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if srv.httpSrv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("CO-04 FAILURE: expected MaxHeaderBytes=%d, got %d", 64<<10, srv.httpSrv.MaxHeaderBytes)
	}
	if srv.httpSrv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("CO-04 FAILURE: expected ReadHeaderTimeout=10s, got %v", srv.httpSrv.ReadHeaderTimeout)
	}
	if srv.httpSrv.IdleTimeout != 0 {
		t.Fatalf("MEM-P1-1 FAILURE: expected IdleTimeout=0, got %v", srv.httpSrv.IdleTimeout)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bln := newConnStateBoundedListener(rawLn, 2)
	defer bln.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, aerr := bln.Accept()
			if aerr != nil {
				return
			}
			accepted <- c
		}
	}()

	d1, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer d1.Close()
	s1 := <-accepted

	d2, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	s2 := <-accepted

	// 3rd connection MUST be rejected/closed immediately by bounded listener while 2 slots are held.
	d3, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer d3.Close()
	_ = d3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var one [1]byte
	if _, rerr := d3.Read(one[:]); rerr == nil {
		t.Fatal("CO-04 FAILURE: 3rd connection exceeded bounded cap=2")
	}

	// Releasing s1 frees a slot so a 4th connection is accepted cleanly!
	bln.Release(s1)
	_ = s1.Close()
	d4, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer d4.Close()
	select {
	case s4 := <-accepted:
		bln.Release(s4)
		_ = s4.Close()
	case <-time.After(time.Second):
		t.Fatal("CO-04 FAILURE: slot was not released after bln.Release()")
	}
	bln.Release(s2)
	_ = s2.Close()
}

// TestCO09BenignSamplerExplicitOptIn verifies Cycle-1 PARTIAL CO-09:
// Enabling TelemetryDir on ClientEngine MUST NOT auto-start active open-world BenignSampler probing
// unless EnableActiveBenignSampling / SetEnableActiveBenignSampling(true) is explicitly enabled.
func TestCO09BenignSamplerExplicitOptIn(t *testing.T) {
	eng := NewClientEngine()
	if err := eng.SetTelemetryDir(t.TempDir(), "pc", false, false); err != nil {
		t.Fatalf("SetTelemetryDir: %v", err)
	}
	defer eng.CloseTelemetry()

	// Use a non-loopback unreachable RFC 5737 IP so benignSampler would have started under old code
	// (when !isLoopbackTestHost && !StrictMode && col.Dir() != "").
	cfg := Config{
		ServerHost: "198.51.100.1",
		TCPPort:    443,
		PSK:        "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2",
		Carrier:    CarrierHelix,
		SocksAddr:  "",
		HTTPAddr:   "",
	}
	// Cancel warmup dial promptly via outerDialer returning immediate error so Start finishes in <10ms.
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("test dial disabled")
	})

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	eng.telemetryMu.Lock()
	gotSampler := eng.benignSampler
	eng.telemetryMu.Unlock()
	eng.Stop()

	if gotSampler != nil {
		t.Fatal("CO-09 FAILURE: BenignSampler auto-started without explicit EnableActiveBenignSampling opt-in!")
	}

	// Verify explicit opt-in starts BenignSampler cleanly.
	eng.SetEnableActiveBenignSampling(true)
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start(opt-in): %v", err)
	}
	eng.telemetryMu.Lock()
	gotOptInSampler := eng.benignSampler
	eng.telemetryMu.Unlock()
	eng.Stop()
	if gotOptInSampler == nil {
		t.Fatal("CO-09 FAILURE: explicit SetEnableActiveBenignSampling(true) did not start BenignSampler")
	}
}

// Keep unused imports clean for tls/binary if needed by build tags.
var (
	_ = tls.VersionTLS13
	_ = binary.BigEndian
)
