package diag

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	raw := "dial failed for aether://1.2.3.4:443?psk=supersecret123&uid=0102030405060708 sec=deadbeef " +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got := RedactSecrets(raw)
	if strings.Contains(got, "supersecret123") || strings.Contains(got, "deadbeef") || strings.Contains(got, "0123456789abcdef") {
		t.Fatalf("RedactSecrets leaked sensitive value: %q", got)
	}
	rec := NewRecorder("client", "")
	defer rec.Close()
	rec.Record(Event{
		Carrier: "helix",
		Kind:    "dial_err",
		Error:   raw,
		Detail: map[string]any{
			"psk":        "top-secret",
			"user_token": "tok-123",
			"note":       "uri=aether://1.2.3.4:443?psk=abc",
		},
	})
	snap := rec.Snapshot()
	if len(snap.RecentErrors) != 1 {
		t.Fatalf("expected 1 recorded error, got %d", len(snap.RecentErrors))
	}
	ev := snap.RecentErrors[0]
	if strings.Contains(ev.Error, "supersecret123") {
		t.Fatalf("recorded event error leaked secret: %q", ev.Error)
	}
	if ev.Detail["psk"] != "<redacted>" || ev.Detail["user_token"] != "<redacted>" {
		t.Fatalf("recorded detail map did not redact sensitive keys: %#v", ev.Detail)
	}
	if strings.Contains(ev.Detail["note"].(string), "abc") {
		t.Fatalf("recorded detail string leaked URI secret: %#v", ev.Detail["note"])
	}
}
