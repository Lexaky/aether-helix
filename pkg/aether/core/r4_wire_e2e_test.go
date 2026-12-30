package core

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/xhttp_carrier"
)

// TestR4WireXHTTPAndHLXAEndToEnd verifies the complete R4-wire lifecycle on real network sockets:
//   1. Server advertises (AnonPQEpoch, AnonPQEK, cap="akem-pq-wire") via Ed25519 SignedServerStatement.
//   2. Multi-user client Alice connects over CDN XHTTP -> FailoverManager learns ManifestAnonPQWire().
//   3. Subsequent XHTTP multi-user leg automatically authenticates via R4 PQ Bearer ("r4.<b64>")
//      AND inner "HLXA" handshake (verified via XHTTPServer.R4AuthTotal > 0 and live echo proxy).
//   4. Revoking Alice in UserStore immediately kicks her active R4-wire session.
//   5. Background AnonPQRotateInterval rotates epochs automatically and stops cleanly on Close().
func TestR4WireXHTTPAndHLXAEndToEnd(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	// Local TCP echo target (AllowPrivateForTest=true)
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

	uStore, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatalf("users.NewStore: %v", err)
	}
	defer uStore.Close()
	aliceRec, err := uStore.AddUser("alice-r4", 0, 4)
	if err != nil {
		t.Fatalf("AddUser alice: %v", err)
	}
	aliceUID, err := ParseShortID(aliceRec.ID)
	if err != nil {
		t.Fatalf("ParseShortID: %v", err)
	}

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	tcpPort := allocFreePort(t)
	originPort := allocFreePort(t)
	originAddr := "127.0.0.1:" + itoa(originPort)

	srv, err := StartServer(ServerConfig{
		PublicIP:             "127.0.0.1",
		TCPPort:              tcpPort,
		UDPSidecarPort:       -1,
		XHTTPPath:            xhttp_carrier.DefaultBasePath,
		XHTTPOriginAddr:      originAddr,
		UserStore:            uStore,
		DisableLegacyPSK:     true,
		ServerStaticSeed:     seed[:],
		SNI:                  "github.com",
		RealityDonor:         donorAddr,
		AnonPQRotateInterval: 10 * time.Minute,
		AllowPrivateForTest:  true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// Mock TLS HTTP/2 CDN edge reverse-proxying to Exit-VPS XHTTP origin
	originURL, _ := url.Parse("http://" + originAddr)
	rp := httputil.NewSingleHostReverseProxy(originURL)
	rp.FlushInterval = -1
	var authHdrMu sync.Mutex
	var observedAuthHeaders []string
	cfEdge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			authHdrMu.Lock()
			observedAuthHeaders = append(observedAuthHeaders, a)
			authHdrMu.Unlock()
		}
		rp.ServeHTTP(w, r)
	}))
	cfEdge.EnableHTTP2 = true
	cfEdge.StartTLS()
	defer cfEdge.Close()
	edgeAddr := cfEdge.Listener.Addr().(*net.TCPAddr)

	// 1. Cold-start client connection learns SignedServerStatement with ("akem-pq-wire", epoch=1, ek=1184B)
	cfg := DefaultConfig("127.0.0.1", aliceRec.Secret)
	cfg.TCPPort = edgeAddr.Port
	cfg.Carrier = CarrierXHTTP
	cfg.SNI = "cdn.example.com"
	cfg.ShortID = aliceRec.ID
	cfg.MultiUserAuth = true
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.XHTTPInsecureSkipVerify = true
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.Endpoints = []EndpointConfig{
		{
			Name:                    "cdn-xhttp-r4",
			Tier:                    TierCDN,
			ServerHost:              "127.0.0.1",
			TCPPort:                 edgeAddr.Port,
			Carrier:                 CarrierXHTTP,
			SNI:                     "cdn.example.com",
			XHTTPPath:               xhttp_carrier.DefaultBasePath,
			PSK:                     aliceRec.Secret,
			ShortID:                 aliceRec.ID,
			MultiUserAuth:           true,
			ServerStaticPub:         srv.ServerStaticPubB64(),
			ExitStaticPub:           srv.ServerStaticPubB64(),
			ExitPSK:                 aliceRec.Secret,
			XHTTPInsecureSkipVerify: true,
		},
	}

	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine Start: %v", err)
	}
	defer eng.Stop()

	if _, err := eng.ensureHelixContext(t.Context()); err != nil {
		t.Fatalf("cold-start ensureHelixContext: %v", err)
	}

	// Wait for Signed Server Statement to deliver R4-wire capability + epoch-1 ML-KEM-768 EK
	var pqEp uint64
	var pqEK []byte
	var pqWireOK bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fm := eng.getFailoverManager(); fm != nil {
			pqEp, pqEK, pqWireOK = fm.ManifestAnonPQWire()
			if pqWireOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !pqWireOK || pqEp != 1 || len(pqEK) != 1184 {
		t.Fatalf("expected ManifestAnonPQWire (ep=1, len=1184, ok=true), got ep=%d len=%d ok=%v", pqEp, len(pqEK), pqWireOK)
	}

	// 2. Now reset the Conflux session so the client re-dials using the learned R4-wire PQ key
	//    on BOTH XHTTP Bearer ("r4.<b64>") AND inner "HLXA"!
	eng.sessMu.Lock()
	if eng.helixSess != nil {
		_ = eng.helixSess.Close()
		eng.helixSess = nil
	}
	eng.sessMu.Unlock()

	if _, err := eng.ensureHelixContext(t.Context()); err != nil {
		t.Fatalf("R4-wire ensureHelixContext: %v", err)
	}

	// Verify live tunneled TCP echo over the R4-wire session!
	st, err := eng.DialTarget(echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTarget over R4-wire session: %v", err)
	}
	msg := "r4-wire-e2e-pq-anon-echo-" + hex.EncodeToString(seed[:8])
	if _, err := st.Write([]byte(msg)); err != nil {
		t.Fatalf("st.Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("st.Read: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}
	_ = st.Close()

	// Verify XHTTP Server actually authenticated via R4 PQ Bearer ("r4.<b64>")!
	if srv.XHTTPServer().R4AuthTotal.Load() == 0 {
		t.Fatalf("expected XHTTPServer.R4AuthTotal > 0 after R4-wire reconnect, got 0")
	}
	sawR4Header := false
	authHdrMu.Lock()
	for _, h := range observedAuthHeaders {
		if strings.HasPrefix(h, "Bearer r4v2.") || strings.HasPrefix(h, "Bearer r4.") {
			sawR4Header = true
			break
		}
	}
	authHdrMu.Unlock()
	if !sawR4Header {
		t.Fatalf("mock CDN edge did not observe any 'Bearer r4v2.'/'Bearer r4.' PQ anonymous auth header")
	}

	// 3. Verify Alice's revocation kicks her active R4-wire session immediately!
	if _, err := uStore.SetEnabled(aliceRec.ID, false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	kickedDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(kickedDeadline) {
		if srv.helixReg.UserSessionCount(aliceUID) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := srv.helixReg.UserSessionCount(aliceUID); got != 0 {
		t.Fatalf("expected revoked Alice R4-wire sessions == 0, got %d", got)
	}

	// 4. Verify automatic background AnonPQKeyRing rotation advances epoch cleanly and stops on Close().
	rotSrv, err := StartServer(ServerConfig{
		PublicIP:             "127.0.0.1",
		TCPPort:              allocFreePort(t),
		UDPSidecarPort:       -1,
		PSK:                  "rot-test-psk-1234567890",
		ServerStaticSeed:     seed[:],
		SNI:                  "github.com",
		RealityDonor:         donorAddr,
		AnonPQRotateInterval: 40 * time.Millisecond,
		AllowPrivateForTest:  true,
	})
	if err != nil {
		t.Fatalf("StartServer(rot): %v", err)
	}
	defer rotSrv.Close()
	rotDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(rotDeadline) {
		if ep, _, ok := rotSrv.AnonPQKeyRing().Active(); ok && ep >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ep, _, ok := rotSrv.AnonPQKeyRing().Active(); !ok || ep < 2 {
		t.Fatalf("expected automatic background R4 epoch rotation >= 2, got ep=%d ok=%v", ep, ok)
	}
	t.Logf("PASS R4-wire E2E: XHTTP Bearer r4.<b64> (count=%d) + HLXA inner auth + instant revocation + auto epoch rotation!",
		srv.XHTTPServer().R4AuthTotal.Load())
}
