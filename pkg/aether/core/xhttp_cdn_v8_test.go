package core

import (
	"bytes"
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

// TestPhaseDXHTTPBehindMockCloudflareFailoverAndZeroPlaintext proves all 4 v8.0 phases working together:
//  1. Stage 1 Direct EU IP is blocked/dead -> Phase B auto-escalates to Stage 2 CDN Helix-XHTTP!
//  2. Mock Cloudflare TLS HTTP/2 edge terminates outer TLS and proxies to Server's XHTTPOriginAddr.
//  3. Phase A O(1) per-user auth authenticates Alice without revealing Alice's UserID to Cloudflare.
//  4. Full E2E HLX9 X-Wing ML-KEM-768 runs inside XHTTP -> Cloudflare sees ZERO plaintext!
//  5. Revoking Alice immediately kicks her live XHTTP Conflux session!
func TestPhaseDXHTTPBehindMockCloudflareFailoverAndZeroPlaintext(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	store, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	alice, err := store.AddUser("alice-cdn", 0, 2)
	if err != nil {
		t.Fatalf("AddUser: %v", err)
	}

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	tcpPort := allocFreePort(t)
	originPort := allocFreePort(t)
	originAddr := "127.0.0.1:" + itoa(originPort)

	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		UDPSidecarPort:      -1, // isolate XHTTP CDN test
		XHTTPPath:           xhttp_carrier.DefaultBasePath,
		XHTTPOriginAddr:     originAddr,
		PSK:                 hex.EncodeToString(seed[:]),
		UserStore:           store,
		DisableLegacyPSK:    true,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// Mock Cloudflare Edge terminating TLS HTTP/2 and reverse-proxying to Origin!
	const secretMsg = "CLOUDFLARE-MUST-NEVER-SEE-THIS-E2E-HLX9-SECRET-2026"
	var cfMu sync.Mutex
	cfSawPlaintext := false
	cfSawRawUID := false

	originURL, _ := url.Parse("http://" + originAddr)
	rp := httputil.NewSingleHostReverseProxy(originURL)
	rp.FlushInterval = -1
	cfEdge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToLower(r.Header.Get("Authorization")), alice.ID) {
			cfMu.Lock()
			cfSawRawUID = true
			cfMu.Unlock()
		}
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			if bytes.Contains(b, []byte(secretMsg)) {
				cfMu.Lock()
				cfSawPlaintext = true
				cfMu.Unlock()
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		rp.ServeHTTP(w, r)
	}))
	cfEdge.EnableHTTP2 = true
	cfEdge.StartTLS()
	defer cfEdge.Close()

	cfHostPort := strings.TrimPrefix(cfEdge.URL, "https://")
	cfHost, cfPortStr, _ := net.SplitHostPort(cfHostPort)
	cfPort := 0
	for _, ch := range cfPortStr {
		cfPort = cfPort*10 + int(ch-'0')
	}

	deadDirectPort := allocFreePort(t)
	cfg := Config{
		Name:            "Hybrid Direct+CDN",
		ServerHost:      "127.0.0.1",
		TCPPort:         deadDirectPort,
		PSK:             alice.Secret,
		ShortID:         alice.ID,
		MultiUserAuth:   true,
		ServerStaticPub: srv.ServerStaticPubB64(),
		ServerCertPin:   srv.CertPinB64(),
		SNI:             "github.com",
		Carrier:         CarrierHelix,
		SocksAddr:       "127.0.0.1:0",
		HTTPAddr:        "127.0.0.1:0",
		Endpoints: []EndpointConfig{
			{
				Name:            "Stage1-Direct-Blocked",
				Tier:            TierDirect,
				ServerHost:      "127.0.0.1",
				TCPPort:         deadDirectPort,
				PSK:             alice.Secret,
				ShortID:         alice.ID,
				MultiUserAuth:   true,
				ServerStaticPub: srv.ServerStaticPubB64(),
				ServerCertPin:   srv.CertPinB64(),
				SNI:             "github.com",
			},
			{
				Name:                    "Stage2-Cloudflare-XHTTP",
				Tier:                    TierCDN,
				ServerHost:              cfHost,
				TCPPort:                 cfPort,
				PSK:                     alice.Secret,
				ShortID:                 alice.ID,
				MultiUserAuth:           true,
				ServerStaticPub:         srv.ServerStaticPubB64(),
				SNI:                     "cdn.example.com",
				Carrier:                 CarrierXHTTP,
				XHTTPPath:               xhttp_carrier.DefaultBasePath,
				XHTTPInsecureSkipVerify: true,
			},
		},
	}

	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget via Stage 2 Cloudflare XHTTP failed: %v", err)
	}
	defer st.Close()

	payload := bytes.Repeat([]byte(secretMsg), 150) // ~7.6 KB
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull via Cloudflare XHTTP: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch through Cloudflare XHTTP")
	}

	status := eng.Status()
	if status.ActiveEndpoint != "Stage2-Cloudflare-XHTTP" || status.ActiveTier != TierCDN {
		t.Fatalf("expected failover to Stage2-Cloudflare-XHTTP[cdn], got %s[%s]", status.ActiveEndpoint, status.ActiveTier)
	}

	cfMu.Lock()
	leakedPlain, leakedUID := cfSawPlaintext, cfSawRawUID
	cfMu.Unlock()
	if leakedPlain {
		t.Fatalf("E2E VIOLATION: Cloudflare edge observed plaintext secret!")
	}
	if leakedUID {
		t.Fatalf("PRIVACY VIOLATION: Cloudflare edge observed raw Alice UserID!")
	}

	// Revoke Alice -> active XHTTP Conflux session MUST be kicked immediately!
	aliceUID, _ := users.ParseUserID(alice.ID)
	if _, err := store.SetEnabled("alice-cdn", false); err != nil {
		t.Fatalf("revoke alice: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.helixReg.UserSessionCount(aliceUID) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if gotSess := srv.helixReg.UserSessionCount(aliceUID); gotSess != 0 {
		t.Fatalf("expected 0 active sessions for revoked Alice on XHTTP, got %d", gotSess)
	}
}
