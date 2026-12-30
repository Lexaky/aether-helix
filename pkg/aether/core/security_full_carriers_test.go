//go:build full_carriers

package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"proto-lab/pkg/aether/users"
)

// TestCO02TR02FullCarriersDisableLegacyPSKAndStaticXHTTPCover verifies CO-02 & TR-02 under -tags full_carriers:
//  1. When DisableLegacyPSK is true, netguise_huma and anytls_tcp are completely disabled (nil)
//     and never receive raw cfg.PSK.
//  2. Even when legacy PSK IS enabled, XHTTP CoverHandler is ALWAYS static HTML (never humaSrv!).
func TestCO02TR02FullCarriersDisableLegacyPSKAndStaticXHTTPCover(t *testing.T) {
	uStore, err := users.NewStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer uStore.Close()
	if _, err := uStore.AddUser("alice", 0, 0); err != nil {
		t.Fatal(err)
	}

	srvDisabled, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             allocFreePort(t),
		UDPSidecarPort:      -1,
		PSK:                 "raw-legacy-psk-0123456789abcdef01234567",
		UserStore:           uStore,
		DisableLegacyPSK:    true,
		SNI:                 "github.com",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(DisableLegacyPSK): %v", err)
	}
	defer srvDisabled.Close()

	if srvDisabled.opt == nil || srvDisabled.opt.humaSrv != nil || srvDisabled.opt.anytlsSrv != nil {
		t.Fatalf("CO-02/TR-02 FAILURE: expected humaSrv==nil and anytlsSrv==nil when DisableLegacyPSK=true, got %+v", srvDisabled.opt)
	}

	// Even when legacy PSK is enabled, XHTTP unauthenticated cover response MUST be static HTML (never Huma).
	srvLegacy, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             allocFreePort(t),
		UDPSidecarPort:      -1,
		PSK:                 "legacy-enabled-psk-0123456789abcdef0123",
		SNI:                 "github.com",
		RealityDonor:        "127.0.0.1:1",
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer(legacy): %v", err)
	}
	defer srvLegacy.Close()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, srvLegacy.XHTTPServer().BasePath()+"/unauth", nil)
	srvLegacy.XHTTPServer().ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "Edge Gateway") {
		t.Fatalf("TR-02 FAILURE: expected static HTML cover on XHTTP, got status=%d body=%q", rec.Code, string(body))
	}
}
