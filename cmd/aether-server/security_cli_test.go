package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
)

func serveMockTLS(ln net.Listener, cert tls.Certificate) {
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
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
}

// TestCO07XVCO02OfflineCLIUserAddToLiveServerECDSAAndRSADonors verifies CO-07 & XV-CO-02 end-to-end:
//   1. Offline `aether-server user add` generates a personal URI with dual ECDSA+RSA SPKI certpins.
//   2. Live `core.StartServer` using an ECDSA donor accepts the EXACT offline CLI URI with certpin verification
//      and passes a full Reality + HLX9/HLXB E2E echo stream!
//   3. Live `core.StartServer` using an RSA donor (and the exact same identityKey) ALSO accepts the EXACT SAME
//      offline CLI URI with zero reissue and passes a full Reality + HLX9/HLXB E2E echo stream!
func TestCO07XVCO02OfflineCLIUserAddToLiveServerECDSAAndRSADonors(t *testing.T) {
	// Echo target behind server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ecdsaDonor, stopECDSA := startLocalMockDonor(t, "ecdsa-donor.example", 3200)
	defer stopECDSA()

	// Create an RSA-2048 mock TLS 1.3 donor.
	rsaCert, err := reality.GenerateParityCert("rsa-donor.example", &reality.DonorProfile{
		SNI:              "rsa-donor.example",
		TargetCertRecLen: 3400,
		IsRSA:            true,
	})
	if err != nil {
		t.Fatalf("GenerateParityCert(RSA): %v", err)
	}
	rsaLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rsaLn.Close()
	go serveMockTLS(rsaLn, rsaCert)
	rsaDonor := rsaLn.Addr().String()

	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.json")
	idKey := filepath.Join(tmpDir, "identity.key")

	// 1. Offline CLI `user add` BEFORE starting any server!
	var buf bytes.Buffer
	if err := execUserCLI([]string{
		"add",
		"-users-file", usersFile,
		"-identity-key", idKey,
		"-name", "alice-spki",
		"-public-ip", "127.0.0.1",
		"-tcp-port", "443",
		"-sni", "ecdsa-donor.example",
		"-donor-pool", "ecdsa-donor.example:443,rsa-donor.example:443",
	}, &buf); err != nil {
		t.Fatalf("offline execUserCLI add: %v", err)
	}
	var uri string
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "URI: aether://") {
			uri = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "URI:"))
			break
		}
	}
	if uri == "" {
		t.Fatalf("offline CLI did not emit URI: %q", buf.String())
	}
	baseCfg, err := core.ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI(offline CLI URI): %v", err)
	}
	pins := strings.Split(baseCfg.ServerCertPin, ",")
	if len(pins) != 2 {
		t.Fatalf("CO-07 FAILURE: offline CLI URI did not emit dual ECDSA,RSA SPKI pins: %q", baseCfg.ServerCertPin)
	}

	// 2. Test BOTH ECDSA donor AND RSA donor with the EXACT SAME offline CLI URI!
	for _, tc := range []struct {
		name        string
		sni         string
		donor       string
		expectedPin string
	}{
		{"ecdsa_donor", "ecdsa-donor.example", ecdsaDonor, pins[0]},
		{"rsa_donor", "rsa-donor.example", rsaDonor, pins[1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := getFreeTCPPort(t)
			srv, err := core.StartServer(core.ServerConfig{
				PublicIP:            "127.0.0.1",
				TCPPort:             port,
				UDPSidecarPort:      -1,
				UsersFile:           usersFile,
				DisableLegacyPSK:    true,
				IdentityKeyPath:     idKey,
				SNI:                 tc.sni,
				AllowedSNIs:         []string{"ecdsa-donor.example", "rsa-donor.example"},
				RealityDonor:        tc.donor,
				DonorCandidates:     []string{tc.donor},
				AllowPrivateForTest: true,
			})
			if err != nil {
				t.Fatalf("StartServer(%s): %v", tc.name, err)
			}
			defer srv.Close()

			// Wait briefly for initial parity cert generation so RSA donor switches to RSA SPKI!
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if srv.CertPinB64() == tc.expectedPin {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if got := srv.CertPinB64(); got != tc.expectedPin {
				t.Fatalf("CO-07 FAILURE (%s): live server SPKI pin %q != offline CLI expected pin %q (dual=%q)", tc.name, got, tc.expectedPin, baseCfg.ServerCertPin)
			}

			cliCfg := baseCfg
			cliCfg.TCPPort = port
			cliCfg.SocksAddr = ""
			cliCfg.HTTPAddr = ""

			eng := core.NewClientEngine()
			if err := eng.Start(cliCfg); err != nil {
				t.Fatalf("ClientEngine.Start(%s): %v", tc.name, err)
			}
			defer eng.Stop()

			st, err := eng.DialTarget(echoLn.Addr().String())
			if err != nil {
				t.Fatalf("XV-CO-02 FAILURE (%s): offline CLI URI handshake failed against live server: %v", tc.name, err)
			}
			defer st.Close()
			want := "XV-CO-02-SPKI-VERIFIED-" + tc.name
			if _, err := io.WriteString(st, want); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if string(got) != want {
				t.Fatalf("echo mismatch: got %q want %q", string(got), want)
			}
		})
	}
}

// TestCO11XVCO04CLIEnvVarsDefaultPathsAndBridgeValidation verifies CO-11 & XV-CO-04 CLI hardening.
func TestCO11XVCO04CLIEnvVarsDefaultPathsAndBridgeValidation(t *testing.T) {
	if runtime.GOOS != "windows" {
		if got := defaultIdentityKeyPath(); got != "/var/lib/aether/identity.key" {
			t.Fatalf("CO-11: unexpected Linux defaultIdentityKeyPath: %q", got)
		}
		if got := defaultUsersFilePath(); got != "/var/lib/aether/users.json" {
			t.Fatalf("CO-11: unexpected Linux defaultUsersFilePath: %q", got)
		}
	}

	tmpDir := t.TempDir()
	var out bytes.Buffer
	sig := make(chan os.Signal, 1)
	hup := make(chan os.Signal, 1)

	// Bridge mode with -disable-legacy-psk MUST require -users-file AND -upstream-psk!
	if err := runServerMain([]string{"-mode", "bridge", "-disable-legacy-psk", "-upstream", "127.0.0.1:443"}, &out, sig, hup); err == nil {
		t.Fatal("CO-11 FAILURE: bridge -disable-legacy-psk allowed without -users-file")
	}
	uFile := filepath.Join(tmpDir, "bridge_users.json")
	st, err := users.NewStore(uFile)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.AddUser("bridge-user", 0, 0)
	_ = st.Close()
	if err := runServerMain([]string{"-mode", "bridge", "-disable-legacy-psk", "-users-file", uFile, "-upstream", "127.0.0.1:443"}, &out, sig, hup); err == nil {
		t.Fatal("CO-11 FAILURE: bridge -disable-legacy-psk allowed without -upstream-psk")
	}

	// Verify env var reading for AETHER_PSK, AETHER_ADMIN_PSK, AETHER_SERVER_SEED, AETHER_PREV_SERVER_SEED.
	t.Setenv("AETHER_SERVER_SEED", "invalid-seed-from-env")
	if err := runServerMain([]string{"-public-ip", "127.0.0.1"}, &out, sig, hup); err == nil || !strings.Contains(err.Error(), "server-seed") {
		t.Fatalf("CO-11 FAILURE: AETHER_SERVER_SEED env var was not read (err=%v)", err)
	}
	t.Setenv("AETHER_SERVER_SEED", "")
	t.Setenv("AETHER_PREV_SERVER_SEED", "invalid-prev-seed-from-env")
	if err := runServerMain([]string{"-public-ip", "127.0.0.1"}, &out, sig, hup); err == nil || !strings.Contains(err.Error(), "prev-server-seed") {
		t.Fatalf("CO-11 FAILURE: AETHER_PREV_SERVER_SEED env var was not read (err=%v)", err)
	}
}

// TestR2NC03BridgeModeFailClosedWithoutDistinctUpstreamPSK verifies R2-NC-03:
// In -mode bridge, omitting -upstream-psk / AETHER_UPSTREAM_PSK MUST fail closed
// (never silently copy -psk), and reusing -psk == -upstream-psk MUST fail closed.
func TestR2NC03BridgeModeFailClosedWithoutDistinctUpstreamPSK(t *testing.T) {
	t.Setenv("AETHER_PSK", "")
	t.Setenv("AETHER_UPSTREAM_PSK", "")

	var out bytes.Buffer
	sig := make(chan os.Signal, 1)
	hup := make(chan os.Signal, 1)
	strongPSK := "K9mP3xQ7vR2nL8wZ5jT4cF6hB1yD0gN2"

	// 1. Omitting -upstream-psk MUST fail closed (no silent fallback to -psk).
	err := runServerMain([]string{"-mode", "bridge", "-psk", strongPSK, "-upstream", "127.0.0.1:443"}, &out, sig, hup)
	if err == nil || !strings.Contains(err.Error(), "upstream-psk") {
		t.Fatalf("R2-NC-03 FAILURE: expected bridge mode without -upstream-psk to fail closed, got err=%v", err)
	}

	// 2. Passing identical -psk and -upstream-psk MUST fail closed.
	err = runServerMain([]string{"-mode", "bridge", "-psk", strongPSK, "-upstream-psk", strongPSK, "-upstream", "127.0.0.1:443"}, &out, sig, hup)
	if err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("R2-NC-03 FAILURE: expected bridge mode with -upstream-psk == -psk to fail closed, got err=%v", err)
	}
}
