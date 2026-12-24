package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
)

func TestParseDonorPoolFlag(t *testing.T) {
	if got := parseDonorPoolFlag("   "); got != nil {
		t.Fatalf("expected nil for blank input, got %v", got)
	}
	got := parseDonorPoolFlag(" en.wikipedia.org:443 , github.com:443, ,www.yahoo.com:443 ")
	want := []string{"en.wikipedia.org:443", "github.com:443", "www.yahoo.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseDonorPoolFlag=%v, want %v", got, want)
	}
}

func TestParseShortIDsFlag(t *testing.T) {
	if got, err := parseShortIDsFlag("  "); err != nil || got != nil {
		t.Fatalf("expected nil for blank short IDs, got %v err=%v", got, err)
	}
	got, err := parseShortIDsFlag("0102030405060708, deadbeefcafebabe ")
	if err != nil || len(got) != 2 {
		t.Fatalf("parseShortIDsFlag failed: got=%v err=%v", got, err)
	}
	want0 := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	want1 := [8]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}
	if got[0] != want0 || got[1] != want1 {
		t.Fatalf("parsed short IDs mismatch: got=%x", got)
	}
	if _, err := parseShortIDsFlag("zzzz"); err == nil {
		t.Fatal("expected error for invalid short ID hex")
	}
}

func TestLoadMailAccountsFile(t *testing.T) {
	if got, err := loadMailAccountsFile("  "); err != nil || got != nil {
		t.Fatalf("expected nil for empty path, got=%v err=%v", got, err)
	}

	tmpDir := t.TempDir()
	arrPath := filepath.Join(tmpDir, "accounts_array.json")
	arrJSON := `[
		{"provider":"yandex","user":"a@ya.ru","pass":"p1","folder":"auto","channel":"default","workers":4},
		{"enabled":false,"provider":"mailru","user":"skip@mail.ru","pass":"p2"},
		{"provider":"rambler","imap_addr":"imap.rambler.ru:993","user":"b@rambler.ru","pass":"p3","folder":"auto","channel":"alt","proxy":"socks5://127.0.0.1:1080","workers":3,"psk":"custom-psk"},
		{"provider":"yandex","user":"","pass":""}
	]`
	if err := os.WriteFile(arrPath, []byte(arrJSON), 0o600); err != nil {
		t.Fatalf("write arrPath: %v", err)
	}
	got, err := loadMailAccountsFile(arrPath)
	if err != nil {
		t.Fatalf("loadMailAccountsFile(array): %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 enabled accounts, got %d: %+v", len(got), got)
	}
	if got[0].Provider != "yandex" || got[0].Username != "a@ya.ru" || got[0].Password != "p1" || got[0].TxWorkers != 4 {
		t.Fatalf("unexpected account[0]: %+v", got[0])
	}
	if got[1].Provider != "rambler" || got[1].ServerAddr != "imap.rambler.ru:993" || got[1].Username != "b@rambler.ru" || got[1].Channel != "alt" || got[1].ProxyURL != "socks5://127.0.0.1:1080" || got[1].PSK != "custom-psk" {
		t.Fatalf("unexpected account[1]: %+v", got[1])
	}

	objPath := filepath.Join(tmpDir, "accounts_obj.json")
	objJSON := `{"accounts":[{"provider":"rambler","user":"c@rambler.ru","pass":"p4"}]}`
	if err := os.WriteFile(objPath, []byte(objJSON), 0o600); err != nil {
		t.Fatalf("write objPath: %v", err)
	}
	gotObj, err := loadMailAccountsFile(objPath)
	if err != nil || len(gotObj) != 1 || gotObj[0].Username != "c@rambler.ru" {
		t.Fatalf("loadMailAccountsFile(object): got=%+v err=%v", gotObj, err)
	}

	badPath := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{not-json`), 0o600); err != nil {
		t.Fatalf("write badPath: %v", err)
	}
	if _, err := loadMailAccountsFile(badPath); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func startLocalMockDonor(t *testing.T, sni string, targetCertRecLen int) (string, func()) {
	t.Helper()
	cert, err := reality.GenerateParityCert(sni, &reality.DonorProfile{
		SNI:              sni,
		TargetCertRecLen: targetCertRecLen,
		IsRSA:            false,
	})
	if err != nil {
		t.Fatalf("GenerateParityCert: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				sc := tls.Server(raw, cfg)
				_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
				_ = sc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestServerDonorPoolRotationPreservesPersistentKeysAndCertPin(t *testing.T) {
	d1, stop1 := startLocalMockDonor(t, "pool-d1.example", 3200)
	defer stop1()
	d2, stop2 := startLocalMockDonor(t, "pool-d2.example", 3600)
	defer stop2()

	tmpDir := t.TempDir()
	idKeyPath := filepath.Join(tmpDir, "server_identity.key")
	port := getFreeTCPPort(t)
	const psk = "server-donor-pool-certpin-test-2026"

	srv, err := core.StartServer(core.ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		PSK:                 psk,
		IdentityKeyPath:     idKeyPath,
		SNI:                 "pool-d1.example",
		DonorCandidates:     []string{d1, d2},
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if srv.DonorPool() == nil || srv.DonorPool().Len() != 2 {
		t.Fatalf("expected 2-donor pool, got %v", srv.DonorPool())
	}
	if got := srv.RealityDonor(); got != d1 {
		t.Fatalf("expected initial RealityDonor=%s, got %s", d1, got)
	}
	pinBefore := srv.CertPinHex()
	if len(pinBefore) != 64 {
		t.Fatalf("unexpected CertPinHex: %q", pinBefore)
	}

	tlsKeyBefore, err := os.ReadFile(idKeyPath + ".tls")
	if err != nil || len(tlsKeyBefore) == 0 {
		t.Fatalf("expected persistent .tls key file: err=%v", err)
	}
	rsaKeyBefore, err := os.ReadFile(idKeyPath + ".rsa")
	if err != nil || len(rsaKeyBefore) == 0 {
		t.Fatalf("expected persistent .rsa key file: err=%v", err)
	}

	// Rotate donor d1 -> d2 and confirm certpin + on-disk ECDSA/RSA keys are 100% untouched!
	rotatedTo, err := srv.RotateRealityDonor()
	if err != nil {
		t.Fatalf("RotateRealityDonor: %v", err)
	}
	if rotatedTo != d2 || srv.RealityDonor() != d2 {
		t.Fatalf("expected rotated donor=%s, got ret=%s active=%s", d2, rotatedTo, srv.RealityDonor())
	}
	if srv.CertPinHex() != pinBefore {
		t.Fatalf("certpin changed after server donor rotation! before=%s after=%s", pinBefore, srv.CertPinHex())
	}

	tlsKeyAfter, _ := os.ReadFile(idKeyPath + ".tls")
	rsaKeyAfter, _ := os.ReadFile(idKeyPath + ".rsa")
	if !bytes.Equal(tlsKeyBefore, tlsKeyAfter) || !bytes.Equal(rsaKeyBefore, rsaKeyAfter) {
		t.Fatal("persistent .tls or .rsa signing key file was mutated during donor rotation!")
	}

	// Verify pinned Reality client connects cleanly AFTER rotation using original pin & SNI!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := reality.DialRealityWithOptions(ctx, net.JoinHostPort("127.0.0.1", itoaPort(port)), "pool-d1.example", psk, false, reality.DialOptions{
		ServerCertPin:   pinBefore,
		ServerStaticPub: srv.ServerStaticPub(),
		DesyncMode:      reality.DesyncTLSRecSoft,
	})
	if err != nil {
		t.Fatalf("pinned client dial after server donor rotation failed: %v", err)
	}
	_, _ = io.WriteString(c, "")
	_ = c.Close()
}

func TestBuildCLIUserURIR7SubsetAndPrivatePool(t *testing.T) {
	tmpDir := t.TempDir()
	idKey := filepath.Join(tmpDir, "server_identity.key")
	recA := users.Record{ID: "1122334455667788", Label: "alice", Secret: "deadbeefcafebabe0123456789abcdef0123456789abcdef", Enabled: true}
	recB := users.Record{ID: "aabbccddeeff0011", Label: "bob", Secret: "cafebabedeadbeef0123456789abcdef0123456789abcdef", Enabled: true}

	// 1. Default 28-donor pool: CLI user add/uri MUST emit strictly k=8 SNIs (never all 28!).
	uriA, err := buildCLIUserURI(recA, "203.0.113.5", 443, "", "", 0, idKey, "")
	if err != nil {
		t.Fatalf("buildCLIUserURI(alice): %v", err)
	}
	uriB, err := buildCLIUserURI(recB, "203.0.113.5", 443, "", "", 0, idKey, "")
	if err != nil {
		t.Fatalf("buildCLIUserURI(bob): %v", err)
	}
	cfgA, err := core.ParseURI(uriA)
	if err != nil {
		t.Fatalf("ParseURI(alice): %v", err)
	}
	cfgB, err := core.ParseURI(uriB)
	if err != nil {
		t.Fatalf("ParseURI(bob): %v", err)
	}
	if got := 1 + len(cfgA.AltSNIs); got != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 regression: CLI user URI emitted %d SNIs (want strictly %d)", got, reality.DefaultUserSNISubsetSize)
	}
	if got := 1 + len(cfgB.AltSNIs); got != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 regression: CLI user B URI emitted %d SNIs (want strictly %d)", got, reality.DefaultUserSNISubsetSize)
	}
	if cfgA.SNI == cfgB.SNI && reflect.DeepEqual(cfgA.AltSNIs, cfgB.AltSNIs) {
		t.Fatalf("distinct users received identical R7 SNI subset: %s %v", cfgA.SNI, cfgA.AltSNIs)
	}

	// 2. Private -donor-pool: MUST emit strictly from private pool (0 default donors leaked).
	privPool := "p1.priv.test,p2.priv.test,p3.priv.test,p4.priv.test,p5.priv.test,p6.priv.test,p7.priv.test,p8.priv.test,p9.priv.test,p10.priv.test,p11.priv.test,p12.priv.test"
	privURI, err := buildCLIUserURI(recA, "203.0.113.5", 443, "", privPool, 1, idKey, "")
	if err != nil {
		t.Fatalf("buildCLIUserURI(private): %v", err)
	}
	privCfg, err := core.ParseURI(privURI)
	if err != nil {
		t.Fatalf("ParseURI(private): %v", err)
	}
	if got := 1 + len(privCfg.AltSNIs); got != reality.DefaultUserSNISubsetSize {
		t.Fatalf("private pool URI emitted %d SNIs (want %d)", got, reality.DefaultUserSNISubsetSize)
	}
	allPriv := append([]string{privCfg.SNI}, privCfg.AltSNIs...)
	for _, s := range allPriv {
		if len(s) < len(".priv.test") || s[len(s)-len(".priv.test"):] != ".priv.test" {
			t.Fatalf("private pool URI leaked non-private SNI %q", s)
		}
	}
}

func TestShouldPrintStartupLegacyURI(t *testing.T) {
	if shouldPrintStartupLegacyURI(false, false) {
		t.Fatal("§4.4: startup URI MUST be disabled by default")
	}
	if shouldPrintStartupLegacyURI(false, true) {
		t.Fatal("§4.4: startup URI MUST be disabled when -disable-legacy-psk is set")
	}
	if shouldPrintStartupLegacyURI(true, true) {
		t.Fatal("§4.4: startup URI MUST NOT print when -disable-legacy-psk is set even with -print-uri")
	}
	if !shouldPrintStartupLegacyURI(true, false) {
		t.Fatal("§4.4: startup URI MUST print when -print-uri is explicitly set and legacy PSK is enabled")
	}
}

func TestE3UserCLISubcommandsReloadAndAnalyze(t *testing.T) {
	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.json")
	idKey := filepath.Join(tmpDir, "identity.key")

	// 1. Default path helpers
	if defaultIdentityKeyPath() == "" || defaultUsersFilePath() == "" || defaultTelemetryDir() != "" {
		t.Fatal("unexpected default path helpers")
	}
	// Invalid args & empty list
	var buf bytes.Buffer
	if err := execUserCLI(nil, &buf); err == nil {
		t.Fatal("expected error for missing user subcommand")
	}
	buf.Reset()
	if err := execUserCLI([]string{"unknown-cmd", "-users-file", usersFile}, &buf); err == nil {
		t.Fatal("expected error for unknown user subcommand")
	}
	buf.Reset()
	if err := execUserCLI([]string{"list", "-users-file", usersFile}, &buf); err != nil {
		t.Fatalf("user list empty: %v", err)
	}
	if !strings.Contains(buf.String(), "No users configured") {
		t.Fatalf("unexpected empty list output: %q", buf.String())
	}

	// 2. Add two users (one with expiry + URI, one without)
	buf.Reset()
	if err := execUserCLI([]string{
		"add", "-users-file", usersFile, "-identity-key", idKey,
		"-name", "alice", "-public-ip", "203.0.113.10", "-tcp-port", "443",
		"-expires-hours", "48", "-max-conns", "4",
	}, &buf); err != nil {
		t.Fatalf("user add alice: %v", err)
	}
	outAdd := buf.String()
	if !strings.Contains(outAdd, `Added user "alice"`) || !strings.Contains(outAdd, "URI: aether://") {
		t.Fatalf("unexpected user add output: %q", outAdd)
	}

	// 3. List shows alice enabled + expiry
	buf.Reset()
	if err := execUserCLI([]string{"list", "-users-file", usersFile}, &buf); err != nil {
		t.Fatalf("user list: %v", err)
	}
	if !strings.Contains(buf.String(), "alice") || !strings.Contains(buf.String(), "true") {
		t.Fatalf("expected alice enabled in list: %q", buf.String())
	}

	// 4. URI subcommand: missing -public-ip fails, with -public-ip succeeds
	buf.Reset()
	if err := execUserCLI([]string{"uri", "-users-file", usersFile, "-name", "alice"}, &buf); err == nil {
		t.Fatal("expected error when -public-ip missing on user uri")
	}
	buf.Reset()
	if err := execUserCLI([]string{"uri", "-users-file", usersFile, "-identity-key", idKey, "-name", "alice", "-public-ip", "203.0.113.10"}, &buf); err != nil {
		t.Fatalf("user uri alice: %v", err)
	}
	if !strings.Contains(buf.String(), "URI: aether://") {
		t.Fatalf("expected URI output, got: %q", buf.String())
	}
	if err := execUserCLI([]string{"uri", "-users-file", usersFile, "-name", "ghost", "-public-ip", "203.0.113.10"}, &buf); err == nil {
		t.Fatal("expected error for unknown user in uri")
	}

	// 5. Start real server with usersFile -> revoke alice via CLI -> SIGHUP reload disables alice live!
	d1, stop1 := startLocalMockDonor(t, "e3-reload.example", 3200)
	defer stop1()
	port := getFreeTCPPort(t)
	srv, err := core.StartServer(core.ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 "e3-reload-test-psk-0123456789abcdef",
		UsersFile:           usersFile,
		IdentityKeyPath:     idKey,
		SNI:                 "e3-reload.example",
		RealityDonor:        d1,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	legacyURI := formatStartupLegacyURI(srv, "127.0.0.1", "e3-reload-test-psk-0123456789abcdef", port, core.StealthBalanced, false, 5)
	if !strings.HasPrefix(legacyURI, "aether://") {
		t.Fatalf("unexpected legacy URI: %q", legacyURI)
	}

	buf.Reset()
	if err := execUserCLI([]string{"revoke", "-users-file", usersFile, "-name", "alice"}, &buf); err != nil {
		t.Fatalf("user revoke alice: %v", err)
	}
	cnt, err := handleReloadSignal(srv)
	if err != nil || cnt != 1 {
		t.Fatalf("handleReloadSignal: cnt=%d err=%v", cnt, err)
	}
	rec, ok, _ := srv.UserStore().FindRecord("alice")
	if !ok || rec.Enabled {
		t.Fatalf("expected alice revoked after SIGHUP reload, got ok=%v enabled=%v", ok, rec.Enabled)
	}

	// 6. Enable & Delete user
	buf.Reset()
	if err := execUserCLI([]string{"enable", "-users-file", usersFile, "-name", "alice"}, &buf); err != nil {
		t.Fatalf("user enable alice: %v", err)
	}
	if _, err := handleReloadSignal(srv); err != nil {
		t.Fatalf("reload after enable: %v", err)
	}
	rec, ok, _ = srv.UserStore().FindRecord("alice")
	if !ok || !rec.Enabled {
		t.Fatalf("expected alice re-enabled after reload, got ok=%v enabled=%v", ok, rec.Enabled)
	}
	buf.Reset()
	if err := execUserCLI([]string{"delete", "-users-file", usersFile, "-name", "alice"}, &buf); err != nil {
		t.Fatalf("user delete alice: %v", err)
	}
	if cnt, err := handleReloadSignal(srv); err != nil || cnt != 0 {
		t.Fatalf("expected 0 users after delete + reload, got cnt=%d err=%v", cnt, err)
	}

	// 7. Offline -analyze CLI on real JSONL diagnostic log
	logPath := filepath.Join(tmpDir, "diag.jsonl")
	recDiag := diag.NewRecorder("server", logPath)
	recDiag.Record(diag.Event{Level: "info", Carrier: "helix", Kind: "dial_ok", DurationMs: 42, TxBytes: 1024, RxBytes: 4096})
	recDiag.Record(diag.Event{Level: "error", Carrier: "helix", Kind: "dial_err", Error: "i/o timeout"})
	recDiag.Close()

	buf.Reset()
	if err := runAnalyzeCLI(logPath, &buf); err != nil {
		t.Fatalf("runAnalyzeCLI: %v", err)
	}
	if !strings.Contains(buf.String(), "Aether Log Analyzer") || !strings.Contains(buf.String(), "Last 10 errors:") {
		t.Fatalf("unexpected analyze output: %q", buf.String())
	}
	if err := runAnalyzeCLI(filepath.Join(tmpDir, "missing.jsonl"), &buf); err == nil {
		t.Fatal("expected error for missing analyze file")
	}
}

func TestE3ServerMainFlagsLifecycleAndBridgeValidation(t *testing.T) {
	tmpDir := t.TempDir()
	var out bytes.Buffer
	sig := make(chan os.Signal, 1)
	hup := make(chan os.Signal, 1)

	// 1. Validation paths
	if err := runServerMain([]string{}, &out, sig, hup); err == nil {
		t.Fatal("expected error when -public-ip is missing")
	}
	if err := runServerMain([]string{"-public-ip", "127.0.0.1", "-server-seed", "bad-seed"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for invalid -server-seed")
	}
	if err := runServerMain([]string{"-public-ip", "127.0.0.1", "-prev-server-seed", "bad-seed"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for invalid -prev-server-seed")
	}
	if err := runServerMain([]string{"-public-ip", "127.0.0.1", "-allowed-short-ids", "zzz"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for invalid -allowed-short-ids")
	}
	if err := runServerMain([]string{"-public-ip", "127.0.0.1", "-mail-accounts-file", filepath.Join(tmpDir, "missing.json")}, &out, sig, hup); err == nil {
		t.Fatal("expected error for missing -mail-accounts-file")
	}
	if err := runServerMain([]string{"-mode", "bridge"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for bridge without -upstream and -psk")
	}
	if err := runServerMain([]string{"-mode", "bridge", "-upstream", "127.0.0.1:443", "-psk", "abc", "-server-seed", "bad"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for bridge invalid -server-seed")
	}
	if err := runServerMain([]string{"-mode", "bridge", "-upstream", "127.0.0.1:443", "-psk", "abc", "-upstream-spub", "bad"}, &out, sig, hup); err == nil {
		t.Fatal("expected error for bridge invalid -upstream-spub")
	}

	// 2. Full server lifecycle via runServerMain: startup with -print-uri -> SIGHUP reload -> SIGTERM shutdown!
	d1, stop1 := startLocalMockDonor(t, "e3-main.example", 3200)
	defer stop1()
	port := getFreeTCPPort(t)
	usersFile := filepath.Join(tmpDir, "main_users.json")
	idKey := filepath.Join(tmpDir, "main_identity.key")

	out.Reset()
	done := make(chan error, 1)
	go func() {
		done <- runServerMain([]string{
			"-public-ip", "127.0.0.1",
			"-tcp-port", itoaPort(port),
			"-udp-sidecar-port", "-1",
			"-users-file", usersFile,
			"-identity-key", idKey,
			"-sni", "e3-main.example",
			"-reality-donor", d1,
			"-print-uri",
		}, &out, sig, hup)
	}()
	// Wait briefly for server startup, trigger SIGHUP reload, then clean shutdown signal!
	time.Sleep(350 * time.Millisecond)
	hup <- os.Interrupt
	time.Sleep(80 * time.Millisecond)
	sig <- os.Interrupt
	if err := <-done; err != nil {
		t.Fatalf("runServerMain lifecycle failed: %v", err)
	}
	if !strings.Contains(out.String(), "aether://") {
		t.Fatalf("expected -print-uri output on stdout, got: %q", out.String())
	}
}

func itoaPort(p int) string {
	const digits = "0123456789"
	if p == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for p > 0 {
		i--
		b[i] = digits[p%10]
		p /= 10
	}
	return string(b[i:])
}
