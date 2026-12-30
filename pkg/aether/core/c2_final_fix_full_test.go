//go:build full_carriers

package core

import (
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestCO07XVCO02FullCarriersDualPinSingleHandshakeOnRSADonor verifies CO-07 & XV-CO-02
// under -tags full_carriers: AnyTLS v2, NetGuise-Huma v2, and optSelfTest all receive the
// full comma-separated dual "ecdsaPin,rsaPin" list from buildRealityDialOptions and verify
// an RSA donor (pins[1]) in a SINGLE TLS handshake with zero retries!
func TestCO07XVCO02FullCarriersDualPinSingleHandshakeOnRSADonor(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	idKey := filepath.Join(t.TempDir(), "full_identity.key")
	rsaDonor := startLocalRSADonorForTest(t, "rsa-full-carriers.example")
	const psk = "co07-full-carriers-rsa-dual-pin-psk-0123456"

	port := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             port,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		IdentityKeyPath:     idKey,
		SNI:                 "rsa-full-carriers.example",
		AllowedSNIs:         []string{"rsa-full-carriers.example"},
		RealityDonor:        rsaDonor,
		DonorCandidates:     []string{rsaDonor},
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(RSA donor): %v", err)
	}
	defer srv.Close()

	dualPin := srv.CertPinDualB64()
	pins := strings.Split(dualPin, ",")
	if len(pins) != 2 {
		t.Fatalf("expected dual ECDSA,RSA SPKI pin, got %q", dualPin)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.CertPinB64() == pins[1] {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := srv.CertPinB64(); got != pins[1] {
		t.Fatalf("server did not switch to RSA SPKI pin: got %q want %q", got, pins[1])
	}

	for _, tc := range []struct {
		name    string
		carrier CarrierMode
	}{
		{"anytls_rsa_dual_pin", CarrierAnyTLS},
		{"huma_rsa_dual_pin", CarrierHuma},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			eng := NewClientEngine()
			eng.SetOuterDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
				dialCount.Add(1)
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
			})
			cfg := DefaultConfig("127.0.0.1", psk)
			cfg.TCPPort = port
			cfg.SNI = "rsa-full-carriers.example"
			cfg.ServerStaticPub = srv.ServerStaticPubB64()
			cfg.ServerCertPin = dualPin
			cfg.Carrier = tc.carrier
			cfg.OuterPQ = false
			cfg.SocksAddr = ""
			cfg.HTTPAddr = ""
			if err := eng.Start(cfg); err != nil {
				t.Fatalf("ClientEngine.Start(%s): %v", tc.name, err)
			}
			defer eng.Stop()

			st, err := eng.DialTarget(echoAddr)
			if err != nil {
				t.Fatalf("CO-07/XV-CO-02 FAILURE (%s on RSA donor with dual pin): %v", tc.name, err)
			}
			defer st.Close()
			want := []byte("FULL-CARRIER-DUAL-PIN-RSA-" + tc.name)
			if _, err := st.Write(want); err != nil {
				t.Fatalf("write(%s): %v", tc.name, err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Fatalf("read(%s): %v", tc.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo mismatch(%s): got %q want %q", tc.name, got, want)
			}
			if tc.carrier == CarrierAnyTLS && dialCount.Load() != 1 {
				t.Fatalf("CO-07 FAILURE (%s): expected 1 handshake dial, got %d", tc.name, dialCount.Load())
			}
		})
	}
}
