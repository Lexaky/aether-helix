package diag

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCO08TargetPeerHashingAndExpandedRedaction verifies CO-08 across ring buffer, JSONL file, SetExtra, and RedactSecrets.
func TestCO08TargetPeerHashingAndExpandedRedaction(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "diag.jsonl")
	rec := NewRecorder("server", logPath)

	var rawKey [32]byte
	_, _ = rand.Read(rawKey[:])
	b64Key := base64.RawURLEncoding.EncodeToString(rawKey[:])
	hex48 := "0123456789abcdef0123456789abcdef0123456789abcdef"

	rec.SetExtra("helix", "admin_psk", "SuperSecretAdminPSK123")
	rec.SetExtra("helix", "note", "proxy=socks5://alice:MyProxyPass99@127.0.0.1:1080")
	rec.Record(Event{
		Carrier: "helix",
		Kind:    "stream_done",
		Target:  "sensitive-bank.example.com:443",
		Peer:    "203.0.113.42:54321",
		Error:   "AETHER://SecretUpperURI123 prev_server_seed:PrevSeedVal88 upstream_psk=UpPsk77 LOGIN user@ya.ru ImapSecret55 " + hex48 + " " + b64Key,
		Detail: map[string]any{
			"escaped": `{\"psk\":\"EscapedJsonPsk44\"}`,
			"nested": map[string]any{
				"bridge_relay_psk": "BridgeRelaySecret33",
				"url":              "http://bob:HttpPass22@proxy.local:8080",
			},
		},
	})
	// Control tags MUST be preserved unhashed.
	rec.Record(Event{Carrier: "helix", Kind: "stream_ok", Target: "PING"})
	rec.Record(Event{Carrier: "helix", Kind: "stream_ok", Target: "UDP_RELAY"})

	snap := rec.Snapshot()
	rec.Close()

	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	diskLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	combined := string(rawSnap) + "\n" + string(diskLog)

	for _, forbidden := range []string{
		"sensitive-bank.example.com",
		"203.0.113.42",
		"SuperSecretAdminPSK123",
		"MyProxyPass99",
		"SecretUpperURI123",
		"PrevSeedVal88",
		"UpPsk77",
		"ImapSecret55",
		hex48,
		b64Key,
		"EscapedJsonPsk44",
		"BridgeRelaySecret33",
		"HttpPass22",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("CO-08 FAILURE: diag snapshot/log leaked %q", forbidden)
		}
	}

	// Verify hashed target preserved port and control tags stayed intact.
	if len(snap.RecentEvents) < 3 {
		t.Fatalf("expected 3 events, got %d", len(snap.RecentEvents))
	}
	if !strings.HasPrefix(snap.RecentEvents[0].Target, "h:") || !strings.HasSuffix(snap.RecentEvents[0].Target, ":443") {
		t.Fatalf("expected hashed target with preserved :443 port, got %q", snap.RecentEvents[0].Target)
	}
	if !strings.HasPrefix(snap.RecentEvents[0].Peer, "h:") {
		t.Fatalf("expected hashed peer, got %q", snap.RecentEvents[0].Peer)
	}
	if snap.RecentEvents[1].Target != "PING" || snap.RecentEvents[2].Target != "UDP_RELAY" {
		t.Fatalf("expected control tags preserved, got %q / %q", snap.RecentEvents[1].Target, snap.RecentEvents[2].Target)
	}
}
