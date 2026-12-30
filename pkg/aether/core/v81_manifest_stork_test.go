package core

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/xhttp_carrier"
)

// TestV81SignedManifestAndStorkMigrationEndToEnd verifies BOTH P0.3 & P1.3 live over real Helix v8.1:
//   1. Mock Cloudflare HTTPS edge terminates outer TLS and proxies Stage 2 XHTTP to Exit-VPS Origin.
//   2. Exit-VPS pushes a signed Ed25519 ServerManifest (CmdManifest 0x0E) automatically upon attach;
//      client verifies Ed25519 signature + ServerStaticPub binding and dynamically merges backup endpoints
//      into FailoverManager (ManifestEpoch == 2, Count grows 1 -> 2 without manual URI re-import!).
//   3. Exit-VPS pushes a Stork MigrationOffer (CmdUDPMigrate 0x0F) over the E2E HLX9 CDN session;
//      client executes 1-RTT direct PATH_CHALLENGE/RESPONSE to Exit-VPS UDP-Sidecar, bypassing the CDN!
func TestV81SignedManifestAndStorkMigrationEndToEnd(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := "v81-e2e-" + hex.EncodeToString(seed[:20])
	tcpPort := allocFreePort(t)
	udpPort := allocFreeUDPPort(t)
	originPort := allocFreePort(t)
	originAddr := "127.0.0.1:" + itoa(originPort)

	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		UDPSidecarPort:      udpPort,
		XHTTPPath:           xhttp_carrier.DefaultBasePath,
		XHTTPOriginAddr:     originAddr,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// Publish Epoch=2 Signed Server Statement advertising a new backup endpoint & extra AltSNI!
	if _, err := srv.UpdateSignedManifest(helix_crypto.ServerManifest{
		Epoch:         2,
		AltSNIs:       []string{"github.com", "en.wikipedia.org", "www.cloudflare.com"},
		DirectUDPHost: "127.0.0.1",
		DirectUDPPort: uint16(udpPort),
		Endpoints: []helix_crypto.ManifestEndpoint{
			{Name: "signed-backup-eu2", Tier: TierDirect, Host: "198.51.100.77", TCPPort: 443, SNI: "en.wikipedia.org"},
		},
		Capabilities: []string{"swrlnc", "olympus-rlcc", "uniproxy", "stork", "h2wf"},
	}); err != nil {
		t.Fatalf("UpdateSignedManifest: %v", err)
	}

	// Mock Cloudflare TLS HTTP/2 CDN edge reverse-proxying to Exit-VPS XHTTP origin!
	originURL, _ := url.Parse("http://" + originAddr)
	rp := httputil.NewSingleHostReverseProxy(originURL)
	rp.FlushInterval = -1
	cfEdge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rp.ServeHTTP(w, r)
	}))
	cfEdge.EnableHTTP2 = true
	cfEdge.StartTLS()
	defer cfEdge.Close()
	edgeAddr := cfEdge.Listener.Addr().(*net.TCPAddr)

	// Connect client strictly over Stage 2 CDN (XHTTP) — notice Tier is "cdn", so direct AttachClient
	// is NOT called upfront; ONLY Stork CmdUDPMigrate (0x0F) can activate direct Exit-VPS UDP!
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = edgeAddr.Port
	cfg.UDPSidecarPort = udpPort
	cfg.UDPFastPath = true
	cfg.AllowDirectUDPMigration = true
	cfg.AllowDirectUDPMigrationForTest = true
	cfg.Carrier = CarrierXHTTP
	cfg.XHTTPInsecureSkipVerify = true
	cfg.SNI = "cdn.example.com"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.Endpoints = []EndpointConfig{
		{
			Name:                    "stage2-cdn-xhttp",
			Tier:                    TierCDN,
			ServerHost:              "127.0.0.1",
			TCPPort:                 edgeAddr.Port,
			Carrier:                 CarrierXHTTP,
			SNI:                     "cdn.example.com",
			XHTTPPath:               xhttp_carrier.DefaultBasePath,
			ServerStaticPub:         srv.ServerStaticPubB64(),
			ExitStaticPub:           srv.ServerStaticPubB64(),
			XHTTPInsecureSkipVerify: true,
		},
	}

	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine Start: %v", err)
	}
	defer eng.Stop()

	// Explicitly establish the Stage 2 CDN XHTTP Helix session
	if _, err := eng.ensureHelixContext(t.Context()); err != nil {
		t.Fatalf("ensureHelixContext over Stage 2 CDN XHTTP: %v", err)
	}

	// Wait for BOTH:
	//   (a) Signed Server Statement Epoch=2 applied into FailoverManager (Count grows 1 -> 2!)
	//   (b) Stork direct-UDP migration from Stage 2 CDN XHTTP -> direct Exit-VPS UDP-Sidecar!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fm := eng.getFailoverManager()
		if fm != nil && fm.ManifestEpoch() >= 2 && fm.Count() >= 2 && eng.Status().UDPFastPathActive {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	fm := eng.getFailoverManager()
	if fm == nil || fm.ManifestEpoch() < 2 || fm.Count() < 2 {
		t.Fatalf("Signed Server Statement did not auto-update FailoverManager: epoch=%d count=%d",
			fm.ManifestEpoch(), fm.Count())
	}
	if !eng.Status().UDPFastPathActive {
		t.Fatalf("Stork direct-UDP migration did not activate from Stage 2 XHTTP session!")
	}
	// Verify R4: Signed Server Statement also delivered the active epoch-rotated ML-KEM-768 anonymity EK!
	pqEp, pqEK := fm.ManifestAnonPQKey()
	if pqEp != 1 || len(pqEK) != 1184 {
		t.Fatalf("expected signed manifest R4 AnonPQKey (epoch=1, len=1184), got epoch=%d len=%d", pqEp, len(pqEK))
	}
	// End-to-end seal/open using client-received manifest key + server's live AnonPQKeyRing,
	// then rotate twice (evicting epoch 1) to prove forward secrecy on server rotation.
	var ephemSS, ephemPub, cliNonce, userSec [32]byte
	var userID [8]byte
	_, _ = rand.Read(ephemSS[:])
	_, _ = rand.Read(ephemPub[:])
	_, _ = rand.Read(cliNonce[:])
	_, _ = rand.Read(userSec[:])
	_, _ = rand.Read(userID[:])
	sealed1, err := helix_crypto.SealAnonymousAKEMIdentityPQ(
		userID, userSec[:], ephemSS[:], ephemPub[:], srv.ServerStaticPub(), pqEp, pqEK, cliNonce[:],
	)
	if err != nil {
		t.Fatalf("SealAnonymousAKEMIdentityPQ(epoch 1): %v", err)
	}
	gotUID, ok := helix_crypto.OpenAnonymousAKEMIdentityPQ(
		sealed1, srv.AnonPQKeyRing(), ephemSS[:], ephemPub[:], srv.ServerStaticPub(), cliNonce[:],
		func(u [8]byte) ([]byte, bool) {
			if u == userID {
				return userSec[:], true
			}
			return nil, false
		},
	)
	if !ok || gotUID != userID {
		t.Fatalf("OpenAnonymousAKEMIdentityPQ(epoch 1) failed: uid=%x ok=%v", gotUID, ok)
	}
	if ep2, ek2, rerr := srv.RotateAnonPQEpoch(); rerr != nil || ep2 != 2 || len(ek2) != 1184 {
		t.Fatalf("RotateAnonPQEpoch #1 failed: ep=%d len=%d err=%v", ep2, len(ek2), rerr)
	}
	if ep3, ek3, rerr := srv.RotateAnonPQEpoch(); rerr != nil || ep3 != 3 || len(ek3) != 1184 {
		t.Fatalf("RotateAnonPQEpoch #2 failed: ep=%d len=%d err=%v", ep3, len(ek3), rerr)
	}
	if _, ok := helix_crypto.OpenAnonymousAKEMIdentityPQ(
		sealed1, srv.AnonPQKeyRing(), ephemSS[:], ephemPub[:], srv.ServerStaticPub(), cliNonce[:],
		func(u [8]byte) ([]byte, bool) { return userSec[:], u == userID },
	); ok {
		t.Fatalf("expected evicted epoch-1 PQ masked identity to fail after 2 rotations (forward secrecy)")
	}

	t.Logf("PASS v8.1 E2E: SignedManifest(epoch=%d, endpoints=%d, altSNIs=%v, anonPQEpoch=%d) + Stork UDP migrated from Stage 2 CDN XHTTP (rtt=%dms)!",
		fm.ManifestEpoch(), fm.Count(), fm.ManifestAltSNIs(), pqEp, eng.Status().UDPFastPathRTTMs)
}
