package diag

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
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

type secretStringer struct{ msg string }

func (s secretStringer) String() string { return s.msg }

type secretDetailStruct struct {
	AdminPSK string `json:"admin_psk"`
	Note     string `json:"note"`
}

// TestR2NC29DiagErrorSanitizationAndExpandedRedaction verifies R2-NC-29:
//   - *net.OpError / *net.DNSError raw client IPs and browsing targets are scrubbed from Event.Error & LastError.
//   - %q-quoted KV (psk="..."), 32-hex PSKs, standard base64 tokens with +/, and non-string Detail values
//     (error, fmt.Stringer, []byte, map[string]string, structs) are all redacted.
func TestR2NC29DiagErrorSanitizationAndExpandedRedaction(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "diag_r2.jsonl")
	rec := NewRecorder("server", logPath)

	// Build a deterministic 32-byte key whose standard base64 encoding contains '+' and '/'.
	stdB64Bytes := []byte{
		0xfb, 0xff, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89,
		0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
		0x54, 0x32, 0x10, 0xfb, 0xef, 0xbe, 0xad, 0xde,
		0xfa, 0xce, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
	}
	stdB64Key := base64.StdEncoding.EncodeToString(stdB64Bytes)
	if !strings.Contains(stdB64Key, "+") || !strings.Contains(stdB64Key, "/") {
		t.Fatalf("test setup error: expected '+' and '/' in stdB64Key=%q", stdB64Key)
	}
	hex32 := "0123456789abcdef0123456789abcdef"

	opErr := &net.OpError{
		Op:     "read",
		Net:    "tcp",
		Source: &net.TCPAddr{IP: net.ParseIP("198.51.100.77"), Port: 54321},
		Addr:   &net.TCPAddr{IP: net.ParseIP("203.0.113.88"), Port: 443},
		Err:    errors.New("connection reset by peer"),
	}
	dnsErr := &net.DNSError{
		Err:  "no such host",
		Name: "private-journalist.example.org",
	}

	if got := SanitizeError(opErr); strings.Contains(got, "198.51.100.77") || strings.Contains(got, "203.0.113.88") || !strings.Contains(got, "connection reset") {
		t.Fatalf("R2-NC-29 FAILURE: SanitizeError(OpError) leaked IP or lost class: %q", got)
	}
	if got := SanitizeError(dnsErr); strings.Contains(got, "private-journalist.example.org") || !strings.Contains(got, "no such host") {
		t.Fatalf("R2-NC-29 FAILURE: SanitizeError(DNSError) leaked hostname or lost reason: %q", got)
	}

	rec.Record(Event{
		Carrier: "helix",
		Kind:    "stream_err",
		Level:   "error",
		Error:   opErr.Error() + ` psk="QuotedPskSecret123" token='SingleQuotedTok456' ` + hex32 + " " + stdB64Key,
		Detail: map[string]any{
			"err_val":    opErr,
			"dns_val":    dnsErr,
			"stringer":   secretStringer{msg: `admin_psk="StringerAdmin789"`},
			"bytes_val":  []byte("aether://BytesSecretURI999@1.2.3.4:443"),
			"map_str":    map[string]string{"psk": "MapStringPsk111", "note": "secret=MapNoteSecret222"},
			"struct_val": secretDetailStruct{AdminPSK: "StructAdminPsk333", Note: "psk=\"StructQuoted444\""},
		},
	})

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
		"198.51.100.77",
		"203.0.113.88",
		"private-journalist.example.org",
		"QuotedPskSecret123",
		"SingleQuotedTok456",
		hex32,
		stdB64Key,
		"StringerAdmin789",
		"BytesSecretURI999",
		"MapStringPsk111",
		"MapNoteSecret222",
		"StructAdminPsk333",
		"StructQuoted444",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("R2-NC-29 FAILURE: diag output leaked %q in %s", forbidden, combined)
		}
	}
	if len(snap.RecentEvents) != 1 || snap.RecentEvents[0].ErrClass != "tcp_reset" {
		t.Fatalf("R2-NC-29 FAILURE: expected ErrClass=tcp_reset preserved after sanitization, got %+v", snap.RecentEvents)
	}
}
