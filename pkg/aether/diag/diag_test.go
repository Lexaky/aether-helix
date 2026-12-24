package diag

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactSecretsTable(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		forbidden []string
	}{
		{
			name:      "aether_uri_and_kv_and_hex64",
			input:     "dial failed for aether://1.2.3.4:443?psk=supersecret123&uid=0102030405060708 sec=deadbeef 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			forbidden: []string{"supersecret123", "deadbeef", "0123456789abcdef"},
		},
		{
			name:      "aether_pool_uri",
			input:     "import failed: aether-pool://eyJob3N0IjoiMS4yLjMuNCIsInBzayI6Imxla2VkLXBzayJ9?spub=abc",
			forbidden: []string{"eyJob3N0", "spub=abc"},
		},
		{
			name:      "bearer_r4_token",
			input:     "Authorization: Bearer r4.SuperSecretPQMaskedUIDPayload12345 failed with 403",
			forbidden: []string{"SuperSecretPQMaskedUIDPayload12345"},
		},
		{
			name:      "mailbox_password_kv_and_json",
			input:     `imap auth err mail_pass=MyMailAppPass99 payload={"mail_pass":"JsonMailPass77","psk":"JsonPsk88","exit_psk":"ExitPsk66"}`,
			forbidden: []string{"MyMailAppPass99", "JsonMailPass77", "JsonPsk88", "ExitPsk66"},
		},
		{
			name:      "identity_seed_and_pass_kv",
			input:     `seed=MyIdentitySeed42 identity_seed=RawSeed999 pass=ImapPass11`,
			forbidden: []string{"MyIdentitySeed42", "RawSeed999", "ImapPass11"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecrets(tc.input)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("RedactSecrets(%s) leaked %q in %q", tc.name, bad, got)
				}
			}
		})
	}
}

func TestRecorderRedactsDetailMapsNestedAndSlices(t *testing.T) {
	rec := NewRecorder("client", "")
	defer rec.Close()
	rec.Record(Event{
		Carrier: "helix",
		Kind:    "dial_err",
		Error:   "failed Bearer r4.TopSecretBearerToken psk=ErrPskSecret123",
		Detail: map[string]any{
			"psk":           "top-secret-psk",
			"user_token":    "tok-123",
			"mail_pass":     "mailbox-pass-456",
			"identity_seed": "seed-789",
			"authorization": "Bearer nested-bearer-111",
			"uri":           "aether://secret-uri-payload",
			"note":          "uri=aether://1.2.3.4:443?psk=abc123",
			"nested": map[string]any{
				"exit_psk": "nested-exit-psk",
				"msg":      "Bearer r4.NestedBearer222",
			},
			"lines": []string{
				"ok line",
				"leaked aether-pool://secret-pool-token",
			},
		},
	})
	snap := rec.Snapshot()
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	blob := string(rawJSON)
	for _, secret := range []string{
		"TopSecretBearerToken",
		"ErrPskSecret123",
		"top-secret-psk",
		"tok-123",
		"mailbox-pass-456",
		"seed-789",
		"nested-bearer-111",
		"secret-uri-payload",
		"abc123",
		"nested-exit-psk",
		"NestedBearer222",
		"secret-pool-token",
	} {
		if strings.Contains(blob, secret) {
			t.Fatalf("diagnostic snapshot leaked %q in JSON: %s", secret, blob)
		}
	}
}

func FuzzRedactSecrets(f *testing.F) {
	f.Add("psk=abc123", "secretTokenXYZ987")
	f.Add("aether://payload?spub=123", "MyMailPassword42")
	f.Add("Bearer r4.abc", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Fuzz(func(t *testing.T, prefix string, rawSecret string) {
		// Sanitize secret into realistic non-whitespace token without delimiters so regex framing is valid.
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				return r
			}
			return -1
		}, rawSecret)
		if len(clean) < 8 || strings.Contains(prefix, clean) {
			return
		}
		// Keep prefix safe from partial delimiter collisions (e.g. prefix ending with quotes/alnum merged into key)
		safePrefix := strings.ReplaceAll(prefix, "\n", " ") + " | "
		samples := []string{
			safePrefix + "psk=" + clean,
			safePrefix + "mail_pass=" + clean,
			safePrefix + "identity_seed=" + clean,
			safePrefix + "Authorization: Bearer " + clean,
			safePrefix + "aether://" + clean,
			safePrefix + `{"mail_pass":"` + clean + `"}`,
		}
		for _, sample := range samples {
			got := RedactSecrets(sample)
			if strings.Contains(got, clean) {
				t.Fatalf("FuzzRedactSecrets leaked %q from %q -> %q", clean, sample, got)
			}
		}
	})
}
