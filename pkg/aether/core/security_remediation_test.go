package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/xhttp_carrier"
	"proto-lab/pkg/fep"
)

// TestCO01ParseURIStripsProxyBindAddrsAndRejectsOverbroadSplitRules verifies CO-01 / CL-03 / XV-CO-01 / TR-11 / CL-09.
func TestCO01ParseURIStripsProxyBindAddrsAndRejectsOverbroadSplitRules(t *testing.T) {
	// 1. aether:// and aether-pool:// MUST strip attacker-supplied SocksAddr/HTTPAddr and reset to defaults.
	evilJSON := `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","socks_addr":"0.0.0.0:10808","http_addr":"[::]:10809"}`
	for _, scheme := range []string{"aether://", "aether-pool://", "AETHER://"} {
		uri := scheme + base64.RawURLEncoding.EncodeToString([]byte(evilJSON))
		cfg, err := ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI(%s): %v", scheme, err)
		}
		if cfg.SocksAddr != "127.0.0.1:10808" || cfg.HTTPAddr != "127.0.0.1:10809" {
			t.Fatalf("CO-01 FAILURE: %s imported attacker proxy addrs socks=%q http=%q", scheme, cfg.SocksAddr, cfg.HTTPAddr)
		}
	}

	// 2. Plain JSON via ParseURI and LoadLocalConfigJSON enforces strict loopback on SocksAddr/HTTPAddr.
	if _, err := ParseURI(evilJSON); err == nil {
		t.Fatal("CO-01 FAILURE: plain JSON with 0.0.0.0 socks_addr accepted by ParseURI")
	}
	if _, err := LoadLocalConfigJSON([]byte(evilJSON)); err == nil {
		t.Fatal("CO-01 FAILURE: LoadLocalConfigJSON accepted non-loopback socks_addr")
	}
	// Empty SocksAddr/HTTPAddr in LoadLocalConfigJSON disables listening (Android CL-06).
	localDisabled := `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","socks_addr":"","http_addr":""}`
	cfgLocal, err := LoadLocalConfigJSON([]byte(localDisabled))
	if err != nil {
		t.Fatalf("LoadLocalConfigJSON(disabled): %v", err)
	}
	if cfgLocal.SocksAddr != "" || cfgLocal.HTTPAddr != "" {
		t.Fatalf("expected empty proxy addrs to disable listening, got socks=%q http=%q", cfgLocal.SocksAddr, cfgLocal.HTTPAddr)
	}
	// Custom loopback ports allowed in LoadLocalConfigJSON.
	localCustom := `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","socks_addr":"127.0.0.1:11808","http_addr":"[::1]:11809"}`
	cfgCustom, err := LoadLocalConfigJSON([]byte(localCustom))
	if err != nil {
		t.Fatalf("LoadLocalConfigJSON(custom loopback): %v", err)
	}
	if cfgCustom.SocksAddr != "127.0.0.1:11808" || cfgCustom.HTTPAddr != "[::1]:11809" {
		t.Fatalf("custom loopback addrs not preserved: %+v", cfgCustom)
	}

	// 3. Catch-all / overbroad DirectDomains rejected in ValidateDirectDomainRule, ParseURI, and NewSplitRouter.
	badRules := []string{".", "*", "*.", "domain:.", "com", "ru", "0.0.0.0/0", "::/0", "1.0.0.0/8", "10.0.0.0/15", "2000::/3", "2001:db8::/31", "0.0.0.0", "::", "foo*bar.com"}
	for _, rule := range badRules {
		if err := ValidateDirectDomainRule(rule); err == nil {
			t.Fatalf("CO-01 FAILURE: ValidateDirectDomainRule(%q) returned nil", rule)
		}
		badJSON := fmt.Sprintf(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","direct_domains":[%q]}`, rule)
		if _, err := ParseURI(badJSON); err == nil {
			t.Fatalf("CO-01 FAILURE: ParseURI accepted overbroad direct_domains rule %q", rule)
		}
	}
	goodRules := []string{"example.com", "*.sub.example.com", "198.51.100.0/24", "198.51.0.0/16", "2001:db8::/32", "203.0.113.7"}
	for _, rule := range goodRules {
		if err := ValidateDirectDomainRule(rule); err != nil {
			t.Fatalf("expected valid direct_domains rule %q, got err=%v", rule, err)
		}
	}

	// 4. StrictMode forces SplitTunnel OFF in NewSplitRouter and ClientEngine.Start.
	srStrict := NewSplitRouter(Config{SplitTunnel: true, StrictMode: true})
	if srStrict.Enabled() {
		t.Fatal("CO-01 FAILURE: NewSplitRouter remained enabled under StrictMode")
	}
	if srStrict.MatchTarget("gosuslugi.ru:443") != RouteProxy {
		t.Fatal("CO-01 FAILURE: StrictMode router did not force RouteProxy")
	}
	// Even direct Go struct construction ignores overbroad CIDRs in NewSplitRouter.
	srBad := NewSplitRouter(Config{SplitTunnel: true, DirectDomains: []string{"0.0.0.0/0", "com"}})
	if srBad.MatchTarget("1.1.1.1:443") != RouteProxy || srBad.MatchTarget("example.com:443") != RouteProxy {
		t.Fatal("CO-01 FAILURE: NewSplitRouter applied overbroad DirectDomains rule")
	}

	// 5. ClientEngine.Start enforces loopback proxy bind and allows empty SocksAddr/HTTPAddr to disable listening.
	eng := NewClientEngine()
	defer eng.Stop()
	nonLoopCfg := DefaultConfig("127.0.0.1", "test-psk-0123456789abcdef01234567")
	nonLoopCfg.SocksAddr = "0.0.0.0:0"
	nonLoopCfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(nonLoopCfg); err == nil {
		t.Fatal("CO-01 FAILURE: ClientEngine.Start allowed non-loopback SocksAddr 0.0.0.0")
	}
	noProxyCfg := DefaultConfig("127.0.0.1", "test-psk-0123456789abcdef01234567")
	noProxyCfg.TCPPort = 1
	noProxyCfg.SocksAddr = ""
	noProxyCfg.HTTPAddr = ""
	noProxyCfg.StrictMode = true
	noProxyCfg.SplitTunnel = true
	if err := eng.Start(noProxyCfg); err != nil {
		t.Fatalf("CL-06: ClientEngine.Start with empty SocksAddr/HTTPAddr failed: %v", err)
	}
	eng.mu.Lock()
	sLn, hLn := eng.socksLn, eng.httpLn
	eng.mu.Unlock()
	if sLn != nil || hLn != nil {
		t.Fatalf("CL-06 FAILURE: expected nil listeners when SocksAddr/HTTPAddr empty, got socks=%v http=%v", sLn, hLn)
	}
	if eng.SplitRouter().Enabled() {
		t.Fatal("CO-01 FAILURE: ClientEngine.Start did not force SplitTunnel OFF under StrictMode")
	}
	eng.Stop()

	// 6. TR-11: XHTTPInsecureSkipVerify / MailInsecurePlainTCP rejected on non-loopback targets.
	xhttpProd := DefaultConfig("203.0.113.10", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	xhttpProd.Carrier = CarrierXHTTP
	xhttpProd.XHTTPInsecureSkipVerify = true
	xhttpProd.SocksAddr = ""
	xhttpProd.HTTPAddr = ""
	if err := ValidateConfig(xhttpProd); !errors.Is(err, ErrTestOnlyConfigRejected) {
		t.Fatalf("TR-11 FAILURE: ValidateConfig allowed XHTTPInsecureSkipVerify on non-loopback host: %v", err)
	}
	if err := eng.Start(xhttpProd); !errors.Is(err, ErrTestOnlyConfigRejected) {
		t.Fatalf("TR-11 FAILURE: Start allowed XHTTPInsecureSkipVerify on non-loopback host: %v", err)
	}
	mailProd := DefaultConfig("203.0.113.10", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	mailProd.Carrier = CarrierMail
	mailProd.MailProvider = mail_carrier.ProviderYandex
	mailProd.MailUser = "alice@yandex.ru"
	mailProd.MailPass = "app-pass"
	mailProd.MailInsecurePlainTCP = true
	mailProd.SocksAddr = ""
	mailProd.HTTPAddr = ""
	if err := ValidateConfig(mailProd); !errors.Is(err, ErrTestOnlyConfigRejected) {
		t.Fatalf("TR-11 FAILURE: ValidateConfig allowed MailInsecurePlainTCP on non-loopback IMAP: %v", err)
	}
	if err := eng.Start(mailProd); !errors.Is(err, ErrTestOnlyConfigRejected) {
		t.Fatalf("TR-11 FAILURE: Start allowed MailInsecurePlainTCP on non-loopback IMAP: %v", err)
	}
}

// TestCO02DisableLegacyPSKUnconditionalAndAdminPSK verifies CO-02 / OP-02 / XV-CO-04.
func TestCO02DisableLegacyPSKUnconditionalAndAdminPSK(t *testing.T) {
	// 1. VerifyDiagEKMRequest MUST fail closed on empty PSK.
	req, _ := http.NewRequest(http.MethodGet, "https://github.com/api/v1/diag", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("X-Aether-Diag-Nonce", strings.Repeat("a", 32))
	req.Header.Set("X-Aether-Diag-HMAC", strings.Repeat("b", 64))
	if VerifyDiagEKMRequest(req, "", fep.NewReplayCache()) {
		t.Fatal("CO-02 FAILURE: VerifyDiagEKMRequest accepted empty PSK")
	}

	// 2. DisableLegacyPSK without UserStore MUST fail closed.
	if _, err := StartServer(ServerConfig{
		TCPPort:             allocFreePort(t),
		UDPSidecarPort:      -1,
		PSK:                 "legacy-psk-0123456789abcdef01234567",
		DisableLegacyPSK:    true,
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	}); err == nil {
		t.Fatal("CO-02 FAILURE: StartServer allowed DisableLegacyPSK without UserStore")
	}

	// 3. DisableLegacyPSK with EMPTY UserStore MUST STILL reject legacy PSK AND disable diag/probe when AdminPSK=="".
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	emptyStore, err := users.NewStore(filepath.Join(t.TempDir(), "empty_users.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer emptyStore.Close()

	const legacyPSK = "legacy-secret-0123456789abcdef01234567"
	port1 := allocFreePort(t)
	srv1, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port1,
		UDPSidecarPort:      -1,
		PSK:                 legacyPSK,
		UserStore:           emptyStore,
		DisableLegacyPSK:    true,
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(DisableLegacyPSK+empty store): %v", err)
	}
	defer srv1.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, derr := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port1), "github.com", legacyPSK, true, reality.DialOptions{
		ServerStaticPub: srv1.ServerStaticPub(),
		ServerCertPin:   srv1.CertPinHex(),
	}); derr == nil {
		_ = c.Close()
		t.Fatal("CO-02 FAILURE: legacy PSK accepted when DisableLegacyPSK=true on empty UserStore!")
	}

	// 4. Dedicated AdminPSK works for /api/v1/diag and /api/v1/probe even when DisableLegacyPSK=true!
	const adminPSK = "dedicated-admin-psk-0123456789abcdef"
	userStore, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer userStore.Close()
	alice, err := userStore.AddUser("alice", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	port2 := allocFreePort(t)
	srv2, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port2,
		UDPSidecarPort:      -1,
		PSK:                 legacyPSK,
		AdminPSK:            adminPSK,
		UserStore:           userStore,
		DisableLegacyPSK:    true,
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(AdminPSK): %v", err)
	}
	defer srv2.Close()

	// Dial outer TLS as authenticated user Alice, then test /api/v1/diag with wrong PSK vs AdminPSK.
	aliceUID, _ := ParseShortID(alice.ID)
	tlsConn, err := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port2), "github.com", alice.Secret, false, reality.DialOptions{
		ServerStaticPub: srv2.ServerStaticPub(),
		ServerCertPin:   srv2.CertPinHex(),
		ShortID:         aliceUID,
		MultiUserAuth:   true,
	})
	if err != nil {
		t.Fatalf("dial as alice: %v", err)
	}
	defer tlsConn.Close()
	ekm, err := extractConnEKM(tlsConn, DiagEKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("extractConnEKM: %v", err)
	}
	h2tr := &http2.Transport{}
	cc, err := h2tr.NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("h2 NewClientConn: %v", err)
	}
	defer cc.Close()

	// Attempt /api/v1/diag with legacyPSK -> MUST get static cover HTML (NOT JSON diag!)
	n1, _ := GenerateDiagNonce()
	badReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
	badReq.Header.Set("X-Aether-Diag-Nonce", n1)
	badReq.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC(legacyPSK, ekm, n1, http.MethodGet, "/api/v1/diag"))
	respBad, err := cc.RoundTrip(badReq)
	if err != nil {
		t.Fatalf("bad diag roundtrip: %v", err)
	}
	badCT := respBad.Header.Get("Content-Type")
	_ = respBad.Body.Close()
	if strings.Contains(badCT, "application/json") {
		t.Fatalf("CO-02 FAILURE: /api/v1/diag accepted legacyPSK instead of AdminPSK!")
	}

	// Attempt /api/v1/diag with AdminPSK -> MUST succeed with JSON!
	n2, _ := GenerateDiagNonce()
	okReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/api/v1/diag", nil)
	okReq.Header.Set("X-Aether-Diag-Nonce", n2)
	okReq.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC(adminPSK, ekm, n2, http.MethodGet, "/api/v1/diag"))
	respOK, err := cc.RoundTrip(okReq)
	if err != nil {
		t.Fatalf("admin diag roundtrip: %v", err)
	}
	okCT := respOK.Header.Get("Content-Type")
	_ = respOK.Body.Close()
	if !strings.Contains(okCT, "application/json") {
		t.Fatalf("CO-02: /api/v1/diag with AdminPSK expected JSON, got %q", okCT)
	}

	// Attempt /api/v1/probe with AdminPSK -> MUST return encrypted AETHER-OK-V1!
	pk := sha256.Sum256([]byte("aether-selfprobe-" + adminPSK))
	aead, _ := chacha20poly1305.New(pk[:])
	pn := make([]byte, 12)
	_, _ = rand.Read(pn)
	probeBody := aead.Seal(pn, pn, []byte("AETHER-PROBE-V1"), nil)
	pReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/api/v1/probe", bytes.NewReader(probeBody))
	respP, err := cc.RoundTrip(pReq)
	if err != nil {
		t.Fatalf("probe roundtrip: %v", err)
	}
	pb, _ := io.ReadAll(io.LimitReader(respP.Body, 4096))
	_ = respP.Body.Close()
	dec, derr := aead.Open(nil, pb[:12], pb[12:], nil)
	if derr != nil || string(dec) != "AETHER-OK-V1" {
		t.Fatalf("CO-02: /api/v1/probe with AdminPSK failed: err=%v dec=%q", derr, string(dec))
	}

	// 5. Mail carrier refuses fallback to cfg.PSK when DisableLegacyPSK=true.
	if _, err := StartServer(ServerConfig{
		TCPPort:        allocFreePort(t),
		UDPSidecarPort: -1,
		PSK:            legacyPSK,
		UserStore:      userStore,
		DisableLegacyPSK: true,
		MailCarrier: mail_carrier.Config{
			Provider:    mail_carrier.ProviderCustom,
			ServerAddr:  "127.0.0.1:1",
			Username:    "u@test",
			Password:    "p",
			UsePlainTCP: true,
		},
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	}); err == nil {
		t.Fatal("CO-02 FAILURE: mail_carrier fell back to cfg.PSK when DisableLegacyPSK=true")
	}
}

// TestCO02HTTPRequestUserReverifyAndFullRevocationCascade verifies XV-CP-02 live re-verification + full kick cascade.
func TestCO02HTTPRequestUserReverifyAndFullRevocationCascade(t *testing.T) {
	store, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rec, err := store.AddUser("bob", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := ParseShortID(rec.ID)

	resolver := makeHTTPRequestUserResolver(store)
	req, _ := http.NewRequest(http.MethodPost, "https://github.com/api/v1/connect", nil)
	req = req.WithContext(context.WithValue(req.Context(), httpConnUserKey{}, httpConnUserVal{
		userID:     uid,
		userSecret: rec.Secret,
	}))

	// Active user resolves and touches LastSeen.
	gotUID, gotSec, ok := resolver(req)
	if !ok || gotUID != uid || gotSec != rec.Secret {
		t.Fatalf("expected active user to resolve, got ok=%v uid=%x", ok, gotUID)
	}
	// Revoke user -> VERY NEXT request on the same HTTP/2 ConnContext MUST be rejected immediately!
	if _, err := store.SetEnabled(rec.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := resolver(req); ok {
		t.Fatal("XV-CP-02 FAILURE: makeHTTPRequestUserResolver trusted stale ConnContext secret after user revocation!")
	}

	// Verify live revocation cascade kicks active XHTTP + Conflux sessions when user is revoked!
	if _, err := store.SetEnabled(rec.ID, true); err != nil {
		t.Fatal(err)
	}
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	originPort := allocFreePort(t)
	originAddr := fmt.Sprintf("127.0.0.1:%d", originPort)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             allocFreePort(t),
		UDPSidecarPort:      -1,
		XHTTPPath:           xhttp_carrier.DefaultBasePath,
		XHTTPOriginAddr:     originAddr,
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

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	xSt, err := xhttp_carrier.Dial(ctx, xhttp_carrier.DialOptions{
		BasePath:        xhttp_carrier.DefaultBasePath,
		UploadHost:      originAddr,
		SNI:             "github.com",
		PSK:             rec.Secret,
		UserID:          uid,
		MultiUserAuth:   true,
		ServerStaticPub: srv.ServerStaticPub(),
		UsePlainHTTP:    true,
	})
	if err != nil {
		t.Fatalf("xhttp_carrier.Dial: %v", err)
	}
	defer xSt.Close()

	if _, err := store.SetEnabled(rec.ID, false); err != nil {
		t.Fatal(err)
	}
	// XHTTP stream MUST be closed promptly by userStore.OnRevoke -> xhttpSrv.KickUser(uid)!
	readDone := make(chan error, 1)
	go func() {
		var b [16]byte
		_, rerr := xSt.Read(b[:])
		readDone <- rerr
	}()
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("CO-02/XV-CP-02 FAILURE: active XHTTP stream was not kicked after user revocation!")
	}
}

// TestCO03FailoverPinPreservationManifestRaceAndBridgeCreds verifies CO-03 across failover.go, config.go, engine.go, engine_dial.go.
func TestCO03FailoverPinPreservationManifestRaceAndBridgeCreds(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	_, priv, err := helix_crypto.DeriveManifestSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	spub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spubB64 := EncodeKey32(spub)
	pinB64 := EncodeKey32(bytes.Repeat([]byte{0x77}, 32))

	baseCfg := DefaultConfig("203.0.113.10", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	baseCfg.ServerStaticPub = spubB64
	baseCfg.ServerCertPin = pinB64
	baseCfg.ShortID = "0102030405060708"
	baseCfg.MultiUserAuth = true

	fm := NewFailoverManager(baseCfg)
	stmt1, err := helix_crypto.SignServerManifest(priv, helix_crypto.ServerManifest{
		Epoch:           1,
		ServerStaticPub: spub,
		Capabilities:    []string{"manifest-chain"},
		Endpoints: []helix_crypto.ManifestEndpoint{
			{Name: "backup-direct", Tier: TierDirect, Host: "198.51.100.20", TCPPort: 443, SNI: "en.wikipedia.org"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	applied, _, err := fm.ApplySignedManifest(stmt1, spub)
	if err != nil || !applied {
		t.Fatalf("ApplySignedManifest(ep1): applied=%v err=%v", applied, err)
	}
	ep1, ok := fm.EndpointAt(1)
	if !ok {
		t.Fatal("expected materialized backup endpoint at index 1")
	}
	if ep1.ServerStaticPub != spubB64 || ep1.ServerCertPin != pinB64 || ep1.ShortID != baseCfg.ShortID || !ep1.MultiUserAuth {
		t.Fatalf("CO-03 FAILURE: ManifestEndpoint wiped pins/identity: %+v", ep1)
	}
	epCfg := baseCfg.ConfigForEndpoint(EndpointConfig{Tier: TierDirect, ServerHost: "198.51.100.21", TCPPort: 443})
	if epCfg.ServerStaticPub != spubB64 || epCfg.ServerCertPin != pinB64 || epCfg.ShortID != baseCfg.ShortID || !epCfg.MultiUserAuth {
		t.Fatalf("CO-03 FAILURE: ConfigForEndpoint wiped pins/identity: spub=%q pin=%q sid=%q uauth=%v",
			epCfg.ServerStaticPub, epCfg.ServerCertPin, epCfg.ShortID, epCfg.MultiUserAuth)
	}

	// Rollback MUST return explicit ErrManifestRollback (NOT nil!).
	h1, _ := fm.ManifestLastHash()
	stmt2, err := helix_crypto.SignServerManifest(priv, helix_crypto.ServerManifest{
		Epoch:            2,
		ServerStaticPub:  spub,
		PrevManifestHash: h1[:],
		Capabilities:     []string{"manifest-chain"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fm.ApplySignedManifest(stmt2, spub); err != nil {
		t.Fatalf("ApplySignedManifest(ep2): %v", err)
	}
	if _, _, err := fm.ApplySignedManifest(stmt1, spub); !errors.Is(err, helix_crypto.ErrManifestRollback) {
		t.Fatalf("CO-03 FAILURE: rollback to epoch 1 expected ErrManifestRollback, got %v", err)
	}

	// Concurrent ApplySignedManifest stress under -race (verifies manifestApplyMu eliminates TOCTOU).
	h2, _ := fm.ManifestLastHash()
	stmt3, _ := helix_crypto.SignServerManifest(priv, helix_crypto.ServerManifest{
		Epoch:            3,
		ServerStaticPub:  spub,
		PrevManifestHash: h2[:],
		Capabilities:     []string{"manifest-chain"},
	})
	var wg sync.WaitGroup
	var appliedCnt atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _, aerr := fm.ApplySignedManifest(stmt3, spub); aerr == nil && ok {
				appliedCnt.Add(1)
			}
		}()
	}
	wg.Wait()
	if appliedCnt.Load() != 1 || fm.ManifestEpoch() != 3 {
		t.Fatalf("CO-03 TOCTOU: expected exactly 1 apply at epoch 3, got applied=%d epoch=%d", appliedCnt.Load(), fm.ManifestEpoch())
	}

	// Endpoints[1] malformed pin & weak PSK MUST fail in ValidateConfig and ClientEngine.Start.
	badEpCfg := baseCfg
	badEpCfg.SocksAddr = ""
	badEpCfg.HTTPAddr = ""
	badEpCfg.Endpoints = []EndpointConfig{
		{Name: "good", Tier: TierDirect, ServerHost: "203.0.113.10", TCPPort: 443, PSK: baseCfg.PSK, ServerStaticPub: spubB64, ServerCertPin: pinB64},
		{Name: "bad-pin", Tier: TierDirect, ServerHost: "203.0.113.11", TCPPort: 443, PSK: baseCfg.PSK, ServerCertPin: "not-a-valid-pin"},
	}
	eng := NewClientEngine()
	defer eng.Stop()
	if err := eng.Start(badEpCfg); err == nil {
		t.Fatal("CO-03 FAILURE: Start accepted malformed cert_pin on Endpoints[1]")
	}
	weakEpCfg := baseCfg
	weakEpCfg.SocksAddr = ""
	weakEpCfg.HTTPAddr = ""
	weakEpCfg.Endpoints = []EndpointConfig{
		{Name: "good", Tier: TierDirect, ServerHost: "203.0.113.10", TCPPort: 443, PSK: baseCfg.PSK, ServerStaticPub: spubB64},
		{Name: "weak-psk", Tier: TierDirect, ServerHost: "203.0.113.11", TCPPort: 443, PSK: "short"},
	}
	if err := eng.Start(weakEpCfg); err == nil {
		t.Fatal("CO-03 FAILURE: Start accepted weak PSK on Endpoints[1]")
	}

	// Bridge tier MUST refuse fallback from ExitStaticPub / ExitPSK to Bridge credentials!
	bridgeEp := EndpointConfig{
		Name:            "ru-bridge",
		Tier:            TierBridge,
		ServerHost:      "203.0.113.50",
		TCPPort:         443,
		PSK:             "bridge-only-psk-0123456789abcdef0123",
		ServerStaticPub: EncodeKey32(bytes.Repeat([]byte{0x99}, 32)),
	}
	if got := bridgeEp.EffectiveExitStaticPub(baseCfg); got != "" {
		t.Fatalf("CO-03 FAILURE: TierBridge EffectiveExitStaticPub fell back to %q (want empty)", got)
	}
	if got := bridgeEp.EffectiveExitPSK(baseCfg); got != "" {
		t.Fatalf("CO-03 FAILURE: TierBridge EffectiveExitPSK fell back to %q (want empty)", got)
	}
	bridgeNoExitCfg := baseCfg
	bridgeNoExitCfg.SocksAddr = ""
	bridgeNoExitCfg.HTTPAddr = ""
	bridgeNoExitCfg.Endpoints = []EndpointConfig{bridgeEp}
	if err := eng.Start(bridgeNoExitCfg); err == nil {
		t.Fatal("CO-03 FAILURE: Start allowed TierBridge endpoint without explicit ExitStaticPub/ExitPSK")
	}
}

// TestCO04PerUserTCPQuotaIdleTimeoutAndUDPDatagramPreDecode verifies CO-04 resource caps & pre-decode filtering.
func TestCO04PerUserTCPQuotaIdleTimeoutAndUDPDatagramPreDecode(t *testing.T) {
	// 1. Per-user TCP connect quota isolates tenants without starving other users.
	prevPerUser := maxServerTCPConnectsPerUser
	maxServerTCPConnectsPerUser = 2
	defer func() { maxServerTCPConnectsPerUser = prevPerUser }()

	relA1, ok := tryAcquireServerTCPConnectFor("user:aaaa")
	if !ok {
		t.Fatal("expected user A slot 1")
	}
	defer relA1()
	relA2, ok := tryAcquireServerTCPConnectFor("user:aaaa")
	if !ok {
		t.Fatal("expected user A slot 2")
	}
	defer relA2()
	if _, ok := tryAcquireServerTCPConnectFor("user:aaaa"); ok {
		t.Fatal("CO-04 FAILURE: user A exceeded per-user TCP connect quota!")
	}
	// User B MUST still succeed while User A is at cap!
	relB1, ok := tryAcquireServerTCPConnectFor("user:bbbb")
	if !ok {
		t.Fatal("CO-04 FAILURE: user A starved user B!")
	}
	relB1()

	// 2. Server TCP tunnel idle timeout tears down stalled splices.
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeBidirectionalStatsContextWithIdle(context.Background(), a2, b2, nil, nil, 80*time.Millisecond)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CO-04 FAILURE: pipeBidirectionalStatsContextWithIdle did not close idle tunnel!")
	}

	// 3. handleServerUDPDatagram drops malformed / SSRF datagrams BEFORE allocating flows or slots.
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	seed := bytes.Repeat([]byte{0x55}, 32)
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	reg := conflux.NewServerRegistryWithConfig("co04-udp-psk-0123456789abcdef", helix_crypto.Options{ServerStaticSeed: seed, DisableSPQR: true}, conflux.SessionConfig{EnableMaybenot: false}, nil)
	defer reg.Close()
	go func() { _ = reg.HandleCarrierLeg(s1, "direct") }()
	cliSess, err := conflux.NewClientSessionWithConfig("co04-udp-psk-0123456789abcdef", helix_crypto.Options{ServerStaticPub: spub, DisableSPQR: true}, conflux.SessionConfig{EnableMaybenot: false}, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	defer cliSess.Close()

	beforeGlobal, _ := serverUDPRelaySlots.stats("")
	handleServerUDPDatagram(context.Background(), cliSess, 9991, []byte{0xff, 0x01}, nil, ProxyOptions{})
	// Blocked loopback target datagram with AllowPrivateForTest=false
	prevPriv := AllowPrivateForTest.Swap(false)
	var ssrfBuf [64]byte
	ssrfPkt, _ := encodeUDPDatagram(ssrfBuf[:], UDPAddrFromHostPort("127.0.0.1", 53), []byte("hi"))
	handleServerUDPDatagram(context.Background(), cliSess, 9992, ssrfPkt, nil, ProxyOptions{AllowPrivateForTest: false})
	AllowPrivateForTest.Store(prevPriv)

	afterGlobal, _ := serverUDPRelaySlots.stats("")
	serverDatagramFlows.mu.Lock()
	_, exists1 := serverDatagramFlows.flows[serverDatagramFlowKey{sess: cliSess, flowID: 9991}]
	_, exists2 := serverDatagramFlows.flows[serverDatagramFlowKey{sess: cliSess, flowID: 9992}]
	serverDatagramFlows.mu.Unlock()
	if exists1 || exists2 || afterGlobal != beforeGlobal {
		t.Fatalf("CO-04 FAILURE: malformed/SSRF datagram allocated flow or slot (e1=%v e2=%v slots=%d->%d)", exists1, exists2, beforeGlobal, afterGlobal)
	}

	// 4. boundedListener caps concurrent connections and unblocks cleanly on Close.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bln := newBoundedListener(rawLn, 2)
	defer bln.Close()
	cA, _ := net.Dial("tcp", bln.Addr().String())
	cB, _ := net.Dial("tcp", bln.Addr().String())
	defer cA.Close()
	defer cB.Close()
	sA, err := bln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	sB, err := bln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sA.Close()
	defer sB.Close()
	// 3rd Accept must block until a slot frees or listener closes.
	acceptDone := make(chan error, 1)
	go func() {
		c, aerr := bln.Accept()
		if c != nil {
			_ = c.Close()
		}
		acceptDone <- aerr
	}()
	select {
	case aerr := <-acceptDone:
		t.Fatalf("CO-04 FAILURE: boundedListener accepted beyond cap 2: err=%v", aerr)
	case <-time.After(60 * time.Millisecond):
	}
	_ = bln.Close()
	select {
	case <-acceptDone:
	case <-time.After(time.Second):
		t.Fatal("CO-04 FAILURE: boundedListener.Accept did not unblock on Close")
	}
}

// TestCL06LocalProxyHardeningAndBridgeProxyOnly verifies CL-06 local proxy protections & CL-13 BridgeProxyOnly.
func TestCL06LocalProxyHardeningAndBridgeProxyOnly(t *testing.T) {
	prevPriv := AllowPrivateForTest.Swap(false)
	defer AllowPrivateForTest.Store(prevPriv)

	var dialCalls atomic.Int32
	dialFn := func(target string) (io.ReadWriteCloser, error) {
		dialCalls.Add(1)
		return nil, errors.New("should-not-be-called")
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ServeHTTPProxyObservedContext(ctx, httpLn, dialFn, nil, nil, nil, nil, nil)
	go ServeSOCKS5WithUDPContext(ctx, socksLn, dialFn, nil, nil, nil, nil, nil, nil)

	sendHTTP := func(rawReq string) string {
		c, err := net.DialTimeout("tcp", httpLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial http proxy: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, rawReq)
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line
	}

	// Origin-form request MUST be rejected with 400.
	if got := sendHTTP("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); !strings.Contains(got, "400") {
		t.Fatalf("CL-06 FAILURE: origin-form HTTP expected 400, got %q", got)
	}
	// Browser DNS rebinding Origin header MUST be rejected with 403.
	if got := sendHTTP("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nOrigin: http://evil.example\r\n\r\n"); !strings.Contains(got, "403") {
		t.Fatalf("CL-06 FAILURE: Origin header expected 403, got %q", got)
	}
	// Browser Sec-Fetch-* header MUST be rejected with 403.
	if got := sendHTTP("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nSec-Fetch-Mode: no-cors\r\n\r\n"); !strings.Contains(got, "403") {
		t.Fatalf("CL-06 FAILURE: Sec-Fetch-* header expected 403, got %q", got)
	}
	// Loopback target MUST be rejected with 403.
	if got := sendHTTP("CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"); !strings.Contains(got, "403") {
		t.Fatalf("CL-06 FAILURE: loopback CONNECT expected 403, got %q", got)
	}
	// Self-proxy target MUST be rejected with 403 EVEN when AllowPrivateForTest is true!
	AllowPrivateForTest.Store(true)
	selfReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", httpLn.Addr().String(), httpLn.Addr().String())
	if got := sendHTTP(selfReq); !strings.Contains(got, "403") {
		t.Fatalf("CL-06 FAILURE: self-proxy CONNECT expected 403 even with AllowPrivateForTest, got %q", got)
	}
	AllowPrivateForTest.Store(false)

	// SOCKS5 loopback target MUST be rejected with reply 0x02 (not allowed by ruleset).
	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	_, _ = io.ReadFull(sc, authRep[:])
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90})
	var connRep [10]byte
	_, _ = io.ReadFull(sc, connRep[:])
	if connRep[1] != 0x02 {
		t.Fatalf("CL-06 FAILURE: SOCKS5 loopback expected reply 0x02, got 0x%02x", connRep[1])
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("CL-06 FAILURE: blocked requests reached dialFn %d times!", dialCalls.Load())
	}

	// CL-13: BridgeProxyOnly bypasses SplitRouter (even on direct-matched target like gosuslugi.ru:443).
	eng := NewClientEngine()
	defer eng.Stop()
	var outerDirectCalls atomic.Int32
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "gosuslugi.ru:443" {
			outerDirectCalls.Add(1)
		}
		return nil, errors.New("blocked-in-test")
	})
	cfg := DefaultConfig("127.0.0.1", "cl13-test-psk-0123456789abcdef0123")
	cfg.TCPPort = 1
	cfg.SplitTunnel = true
	cfg.SocksAddr = ""
	cfg.HTTPAddr = ""
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	p1, p2 := net.Pipe()
	_ = p1.Close()
	eng.BridgeProxyOnly(p2, "gosuslugi.ru:443")
	if outerDirectCalls.Load() != 0 {
		t.Fatalf("CL-13 FAILURE: BridgeProxyOnly dialed gosuslugi.ru:443 directly instead of proxy-only!")
	}
}

// TestCO05UDPMigrateValidationAndOuterDialerNoFallback verifies CO-05 & XV-NC-04.
func TestCO05UDPMigrateValidationAndOuterDialerNoFallback(t *testing.T) {
	base := DefaultConfig("93.184.216.34", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	base.UDPFastPath = true
	directEp := EndpointConfig{Tier: TierDirect, ServerHost: "93.184.216.34", TCPPort: 443}
	cdnEp := EndpointConfig{Tier: TierCDN, ServerHost: "93.184.216.34", TCPPort: 443, Carrier: CarrierXHTTP}
	mailEp := EndpointConfig{Tier: TierDirect, ServerHost: "93.184.216.34", Carrier: CarrierMail}
	fm := NewFailoverManager(base)

	// Allowed: literal public IP matching configured server on TierDirect.
	goodOffer := udpsidecar.MigrationOffer{DirectHost: "93.184.216.34", DirectPort: 443}
	if !isAllowedUDPMigrationOffer(goodOffer, base, directEp, fm) {
		t.Fatal("expected literal public server IP offer to be allowed on TierDirect")
	}
	// Rejected: hostname (DNS lookup leak), loopback, RFC1918, unrelated public IP, StrictMode, Stage 2 CDN (default off), Mail.
	rejectCases := []struct {
		name  string
		offer udpsidecar.MigrationOffer
		cfg   Config
		ep    EndpointConfig
	}{
		{"hostname", udpsidecar.MigrationOffer{DirectHost: "evil.example.com", DirectPort: 443}, base, directEp},
		{"loopback", udpsidecar.MigrationOffer{DirectHost: "127.0.0.1", DirectPort: 443}, base, directEp},
		{"rfc1918", udpsidecar.MigrationOffer{DirectHost: "192.168.1.1", DirectPort: 443}, base, directEp},
		{"ipv4_mapped_v6", udpsidecar.MigrationOffer{DirectHost: "::ffff:93.184.216.34", DirectPort: 443}, base, directEp},
		{"unrelated_public_ip", udpsidecar.MigrationOffer{DirectHost: "1.1.1.1", DirectPort: 443}, base, directEp},
		{"strict_mode", goodOffer, func() Config { c := base; c.StrictMode = true; return c }(), directEp},
		{"stage2_cdn_default_off", goodOffer, base, cdnEp},
		{"mail_carrier", goodOffer, func() Config { c := base; c.Carrier = CarrierMail; return c }(), mailEp},
	}
	for _, tc := range rejectCases {
		if isAllowedUDPMigrationOffer(tc.offer, tc.cfg, tc.ep, fm) {
			t.Fatalf("CO-05 FAILURE: case %s was unexpectedly allowed!", tc.name)
		}
	}

	// makeOuterUDPDialer MUST NOT silently fall back to raw net.DialUDP when outerDialer returns wrapped conn!
	eng := NewClientEngine()
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil // non-*net.UDPConn
	})
	udpDial := eng.makeOuterUDPDialer()
	if uc, err := udpDial(context.Background(), "127.0.0.1:12345"); err == nil {
		_ = uc.Close()
		t.Fatal("CO-05 FAILURE: makeOuterUDPDialer silently fell back to raw net.DialUDP!")
	}

	// XV-NC-04: SignedManifestBytesForSession MUST strip DirectUDPHost and DirectUDPPort on "mail" sessions!
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             allocFreePort(t),
		UDPSidecarPort:      allocFreeUDPPort(t),
		PSK:                 "xvnc04-mail-strip-psk-0123456789abcdef",
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	mailRaw := srv.SignedManifestBytesForSession(nil, true)
	stmt, err := helix_crypto.UnmarshalSignedStatement(mailRaw)
	if err != nil {
		t.Fatalf("UnmarshalSignedStatement: %v", err)
	}
	m, _, err := helix_crypto.VerifySignedManifestChain(stmt, helix_crypto.ManifestVerifyOptions{
		ExpectedSignerPub:       srv.ManifestSignerPub(),
		ExpectedServerStaticPub: srv.ServerStaticPub(),
		NowUnix:                 time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("VerifySignedManifestChain(mail): %v", err)
	}
	if m.DirectUDPHost != "" || m.DirectUDPPort != 0 {
		t.Fatalf("XV-NC-04 FAILURE: mail session manifest leaked DirectUDPHost=%q DirectUDPPort=%d!", m.DirectUDPHost, m.DirectUDPPort)
	}
}

// TestRL02PerUserKeyedR7ManifestsAndRealitySNIEnforcement verifies RL-02 & XV-NC-02 end-to-end.
func TestRL02PerUserKeyedR7ManifestsAndRealitySNIEnforcement(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()

	store, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	alice, err := store.AddUser("alice", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := store.AddUser("bob", 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	pool := []string{
		"d1.r7.test:443", "d2.r7.test:443", "d3.r7.test:443", "d4.r7.test:443",
		"d5.r7.test:443", "d6.r7.test:443", "d7.r7.test:443", "d8.r7.test:443",
		"d9.r7.test:443", "d10.r7.test:443", "d11.r7.test:443", "d12.r7.test:443",
		"d13.r7.test:443", "d14.r7.test:443", "d15.r7.test:443", "d16.r7.test:443",
		"d17.r7.test:443", "d18.r7.test:443", "d19.r7.test:443", "d20.r7.test:443",
		"d21.r7.test:443", "d22.r7.test:443", "d23.r7.test:443", "d24.r7.test:443",
	}
	port := allocFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 "rl02-legacy-disabled-0123456789abcdef",
		UserStore:           store,
		DisableLegacyPSK:    true,
		SNI:                 "d1.r7.test",
		RealityDonor:        donorAddr,
		DonorCandidates:     pool,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// 1. Global manifest MUST NOT broadcast full 12-donor pool!
	gStmt, err := helix_crypto.UnmarshalSignedStatement(srv.SignedManifestBytes())
	if err != nil {
		t.Fatal(err)
	}
	gm, _, err := helix_crypto.VerifySignedManifestChain(gStmt, helix_crypto.ManifestVerifyOptions{
		ExpectedSignerPub:       srv.ManifestSignerPub(),
		ExpectedServerStaticPub: srv.ServerStaticPub(),
		NowUnix:                 time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(gm.AltSNIs) != 0 {
		t.Fatalf("RL-02 FAILURE: global manifest leaked %d AltSNIs in multi-user R7 mode: %v", len(gm.AltSNIs), gm.AltSNIs)
	}

	// 2. Alice and Bob get distinct keyed k=8 subsets, and Reality UserSNIValidator rejects out-of-subset SNI!
	aliceUID, _ := ParseShortID(alice.ID)
	bobUID, _ := ParseShortID(bob.ID)
	aliceSub := srv.AllowedAltSNIsForUser(aliceUID, srv.SignedManifestEpoch())
	bobSub := srv.AllowedAltSNIsForUser(bobUID, srv.SignedManifestEpoch())
	if len(aliceSub) != reality.DefaultUserSNISubsetSize || len(bobSub) != reality.DefaultUserSNISubsetSize {
		t.Fatalf("unexpected R7 subset lengths: alice=%d bob=%d", len(aliceSub), len(bobSub))
	}
	aliceSet := map[string]bool{}
	for _, s := range aliceSub {
		aliceSet[s] = true
	}
	// Exclude epoch-0 grace subset too (gracePrevEpoch=true allows ep and ep-1 during migration).
	if ep := srv.SignedManifestEpoch(); ep > 0 {
		for _, s := range srv.AllowedAltSNIsForUser(aliceUID, ep-1) {
			aliceSet[s] = true
		}
	}
	var disallowedSNI string
	for _, raw := range pool {
		h, _, _ := net.SplitHostPort(raw)
		if !aliceSet[h] {
			disallowedSNI = h
			break
		}
	}
	if disallowedSNI == "" {
		t.Fatal("failed to find SNI outside Alice's R7 active+grace subsets")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Allowed SNI succeeds!
	cOK, err := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port), aliceSub[0], alice.Secret, true, reality.DialOptions{
		ServerStaticPub: srv.ServerStaticPub(),
		ServerCertPin:   srv.CertPinHex(),
		ShortID:         aliceUID,
		MultiUserAuth:   true,
	})
	if err != nil {
		t.Fatalf("expected Alice's allowed R7 SNI %q to succeed, got %v", aliceSub[0], err)
	}
	_ = cOK.Close()

	// Out-of-subset SNI MUST be rejected by UserSNIValidator!
	if cBad, berr := reality.DialRealityWithOptions(ctx, fmt.Sprintf("127.0.0.1:%d", port), disallowedSNI, alice.Secret, true, reality.DialOptions{
		ServerStaticPub: srv.ServerStaticPub(),
		ServerCertPin:   srv.CertPinHex(),
		ShortID:         aliceUID,
		MultiUserAuth:   true,
	}); berr == nil {
		_ = cBad.Close()
		t.Fatalf("RL-02 FAILURE: Alice bypassed UserSNIValidator with disallowed SNI %q!", disallowedSNI)
	}
}

// TestXVCP01RotateAnonPQEpochPushesLiveManifestAndBulkWatchdog verifies XV-CP-01 live push & XV-NC-05 watchdog.
func TestXVCP01RotateAnonPQEpochPushesLiveManifestAndBulkWatchdog(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()

	port := allocFreePort(t)
	const psk = "xvcp01-live-rotate-psk-0123456789abcdef"
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = port
	cfg.SNI = "github.com"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierHelix
	cfg.SocksAddr = ""
	cfg.HTTPAddr = ""

	eng := NewClientEngine()
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	if _, err := eng.ensureHelixContext(context.Background()); err != nil {
		t.Fatalf("ensureHelixContext: %v", err)
	}
	// Wait for Epoch 1 manifest
	dl1 := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl1) {
		if fm := eng.getFailoverManager(); fm != nil && fm.ManifestEpoch() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Rotate server AnonPQ epoch -> MUST actively push refreshed signed CmdManifest to connected session!
	ep2, _, err := srv.RotateAnonPQEpoch()
	if err != nil || ep2 != 2 {
		t.Fatalf("RotateAnonPQEpoch: ep=%d err=%v", ep2, err)
	}
	dl2 := time.Now().Add(4 * time.Second)
	for time.Now().Before(dl2) {
		if fm := eng.getFailoverManager(); fm != nil {
			if pqEp, _ := fm.ManifestAnonPQKey(); pqEp >= 2 && fm.ManifestEpoch() >= 2 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	fm := eng.getFailoverManager()
	pqEp, pqEK := fm.ManifestAnonPQKey()
	if pqEp != 2 || len(pqEK) != 1184 || fm.ManifestEpoch() < 2 {
		t.Fatalf("XV-CP-01 FAILURE: live session did not receive pushed AnonPQEpoch=2 manifest (got ep=%d pqEp=%d ekLen=%d)",
			fm.ManifestEpoch(), pqEp, len(pqEK))
	}

	// Verify live stream works over the session after manifest push.
	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget after rotate: %v", err)
	}
	defer st.Close()
	_, _ = io.WriteString(st, "OK")
	var rb [2]byte
	if _, err := io.ReadFull(st, rb[:]); err != nil || string(rb[:]) != "OK" {
		t.Fatalf("echo after rotate failed: %q %v", string(rb[:]), err)
	}
}

// TestCO12DirectUDPRXFilterAndDirectOuterDialer verifies CO-12 direct TCP outerDialer & direct UDP RX peer filter.
func TestCO12DirectUDPRXFilterAndDirectOuterDialer(t *testing.T) {
	// 1. DialDirectContext MUST route through SetOuterDialer when set.
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()

	eng := NewClientEngine()
	var outerUsed atomic.Bool
	eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		outerUsed.Store(true)
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
	})
	conn, err := eng.DialDirectContext(context.Background(), echoAddr)
	if err != nil {
		t.Fatalf("DialDirectContext: %v", err)
	}
	_ = conn.Close()
	if !outerUsed.Load() {
		t.Fatal("CO-12 FAILURE: DialDirectContext bypassed SetOuterDialer!")
	}

	// 2. Direct UDP RX filter drops unsolicited packets (tested via allowedUDPPeerLRU invariant).
	lru := newAllowedUDPPeerLRU(16)
	goodIP := netip.MustParseAddr("198.51.100.5")
	spoofIP := netip.MustParseAddr("203.0.113.9")
	lru.Allow(goodIP)
	if !lru.Contains(goodIP) || lru.Contains(spoofIP) {
		t.Fatal("CO-12: allowedUDPPeerLRU mismatch")
	}
}

// TestCO13DialPolicyRaceAndStoreBounds verifies CO-13 mutex-protected NetworkKey, 1 MiB read cap, and 7d ExpiresAt cap.
func TestCO13DialPolicyRaceAndStoreBounds(t *testing.T) {
	tmp := t.TempDir()
	storePath := filepath.Join(tmp, "net_profiles.json")

	// 1. Far-future ExpiresAt (+365d) MUST be clamped to <= now+7d!
	now := time.Now()
	farFuture := now.Add(365 * 24 * time.Hour)
	seedHex := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	rawStore := fmt.Sprintf(`{"version":1,"salt_hex":%q,"profiles":{"k1":{"WorkingSNI":"github.com","DesyncMode":"","UpdatedAt":%q,"ExpiresAt":%q}}}`,
		seedHex, now.UTC().Format(time.RFC3339), farFuture.UTC().Format(time.RFC3339))
	if err := os.WriteFile(storePath, []byte(rawStore), 0o600); err != nil {
		t.Fatal(err)
	}
	dp := NewDialPolicy(func() time.Time { return now })
	if err := dp.AttachStore(storePath); err != nil {
		t.Fatalf("AttachStore: %v", err)
	}
	dp.mu.Lock()
	prof, ok := dp.netProfiles["k1"]
	dp.mu.Unlock()
	if !ok {
		t.Fatal("expected profile k1 to load")
	}
	if prof.ExpiresAt.After(now.Add(maxNetworkProfileTTL + time.Second)) {
		t.Fatalf("CO-13 FAILURE: ExpiresAt not clamped to <= now+7d: got %v", prof.ExpiresAt)
	}

	// 2. Concurrent NetworkKey + AttachStore MUST pass -race cleanly!
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				_ = dp.NetworkKey(fmt.Sprintf("wifi-%d-%d", id, j))
			}
		}(i)
	}
	for i := 0; i < 10; i++ {
		_ = dp.AttachStore(storePath)
	}
	wg.Wait()

	// 3. Oversized >1 MiB store file MUST be rejected and trigger safe recovery.
	bigPath := filepath.Join(tmp, "huge.json")
	bigData := make([]byte, maxNetworkStoreReadBytes+4096)
	for i := range bigData {
		bigData[i] = ' '
	}
	if err := os.WriteFile(bigPath, bigData, 0o600); err != nil {
		t.Fatal(err)
	}
	dp2 := NewDialPolicy(nil)
	_ = dp2.AttachStore(bigPath)
	if dp2.StoreRecoveries() == 0 {
		t.Fatal("CO-13 FAILURE: >1 MiB profile store did not trigger bounded recovery")
	}

	// 4. Verify CertSPKIPinSHA256 matches reality.CertSPKIPinSHA256 (CO-07 unit invariant).
	idKey := filepath.Join(tmp, "srv_identity.key")
	spub, dualPin, err := LoadServerIdentityPins(idKey, nil, "github.com")
	if err != nil {
		t.Fatalf("LoadServerIdentityPins: %v", err)
	}
	if spub == "" || !strings.Contains(dualPin, ",") {
		t.Fatalf("CO-07 FAILURE: expected dual ECDSA,RSA SPKI pin, got spub=%q pin=%q", spub, dualPin)
	}
	pins, err := parseServerCertPins(dualPin)
	if err != nil || len(pins) != 2 {
		t.Fatalf("CO-07 FAILURE: parseServerCertPins(%q): pins=%v err=%v", dualPin, pins, err)
	}
	// Verify pin[0] equals reality.CertSPKIPinSHA256 of the loaded .tls key (NOT leaf DER!).
	cert, err := loadOrCreateSelfSignedCert("other-sni.example", idKey+".tls")
	if err != nil {
		t.Fatal(err)
	}
	wantHex, err := reality.CertSPKIPinSHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, _ := DecodeKey32(wantHex)
	if pins[0] != EncodeKey32(wantBytes) {
		t.Fatalf("CO-07 FAILURE: LoadServerIdentityPins ECDSA pin mismatch across SNI re-sign: got %q want %q", pins[0], EncodeKey32(wantBytes))
	}
	// Ensure binary protocol helper smoke check compiles/works.
	var hdr [3]byte
	hdr[0] = CmdConnectTCP
	binary.BigEndian.PutUint16(hdr[1:3], 0)
}
