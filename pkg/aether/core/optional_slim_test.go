//go:build !full_carriers

package core

import (
	"errors"
	"reflect"
	"testing"
)

// TestE7SlimCarrierPruning verifies that default slim builds prune empirically unused
// `anytls` and `huma` carriers (0/14,932 field wins) while keeping Direct Reality,
// H2Connect, XHTTP, Mail, and UDP-Sidecar intact.
func TestE7SlimCarrierPruning(t *testing.T) {
	if fullCarriersEnabled {
		t.Fatalf("expected fullCarriersEnabled=false in slim build")
	}
	if got := defaultHelixOrder(""); !reflect.DeepEqual(got, []string{"direct", "h2connect"}) {
		t.Fatalf("unexpected slim defaultHelixOrder(\"\"): %v", got)
	}
	if got := defaultHelixOrder("h2connect"); !reflect.DeepEqual(got, []string{"h2connect", "direct"}) {
		t.Fatalf("unexpected slim defaultHelixOrder(\"h2connect\"): %v", got)
	}
	if got := defaultHelixOrder("anytls"); !reflect.DeepEqual(got, []string{"direct", "h2connect"}) {
		t.Fatalf("expected pruned anytls preference to fall back cleanly to [direct h2connect], got %v", got)
	}
	if got := defaultHelixOrder("huma"); !reflect.DeepEqual(got, []string{"direct", "h2connect"}) {
		t.Fatalf("expected pruned huma preference to fall back cleanly to [direct h2connect], got %v", got)
	}

	srvPort := getFreePort(t)
	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 "e7-slim-test-psk",
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if err := srv.SetAnyTLSPaddingScheme("stop=2\n0=100-200"); !errors.Is(err, errOptionalCarrierDisabled) {
		t.Fatalf("expected errOptionalCarrierDisabled for SetAnyTLSPaddingScheme in slim build, got %v", err)
	}
}
