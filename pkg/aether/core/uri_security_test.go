package core

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestShareableConfigAndParseURISecurity verifies IMPROVEMENT_PLAN §4.3:
//   - ToURI() serializes only the ShareableConfig allowlist: strips MailPass,
//     XHTTPInsecureSkipVerify (top-level & endpoints[]), and MailInsecurePlainTCP.
//   - ToURIWithOptions(IncludeMailPass: true) opts in to MailPass while still stripping test flags.
//   - ParseURI() fails closed with ErrTestOnlyConfigRejected on JSON, base64 aether:// URI,
//     endpoints[], or query parameters enabling xhttp_insecure_test / mail_plain_test.
func TestShareableConfigAndParseURISecurity(t *testing.T) {
	cfg := DefaultConfig("203.0.113.5", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.Carrier = CarrierMail
	cfg.MailProvider = "yandex"
	cfg.MailUser = "alice@yandex.ru"
	cfg.MailPass = "super-secret-mailbox-password"
	cfg.MailInsecurePlainTCP = true
	cfg.XHTTPInsecureSkipVerify = true
	cfg.Endpoints = []EndpointConfig{
		{
			Name:                    "cdn-1",
			Tier:                    TierCDN,
			ServerHost:              "cdn.example.com",
			TCPPort:                 443,
			Carrier:                 CarrierXHTTP,
			XHTTPInsecureSkipVerify: true,
		},
	}

	// 1. Default ToURI MUST strip MailPass and ALL test-only switches.
	uri := cfg.ToURI()
	if strings.Contains(uri, "super-secret-mailbox-password") {
		t.Fatalf("ToURI() leaked MailPass")
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI(ToURI()): %v", err)
	}
	if parsed.MailPass != "" {
		t.Fatalf("ToURI() preserved MailPass=%q (must be empty)", parsed.MailPass)
	}
	if parsed.MailInsecurePlainTCP || parsed.XHTTPInsecureSkipVerify {
		t.Fatalf("ToURI() preserved test-only flags: mail_plain=%v xhttp_insecure=%v",
			parsed.MailInsecurePlainTCP, parsed.XHTTPInsecureSkipVerify)
	}
	if len(parsed.Endpoints) != 1 || parsed.Endpoints[0].XHTTPInsecureSkipVerify {
		t.Fatalf("ToURI() preserved endpoint test-only flag: %+v", parsed.Endpoints)
	}

	// 2. Explicit opt-in preserves MailPass while STILL stripping test-only switches.
	optURI := cfg.ToURIWithOptions(URIEncodeOptions{IncludeMailPass: true})
	optParsed, err := ParseURI(optURI)
	if err != nil {
		t.Fatalf("ParseURI(opt-in): %v", err)
	}
	if optParsed.MailPass != "super-secret-mailbox-password" {
		t.Fatalf("opt-in MailPass mismatch: got %q", optParsed.MailPass)
	}
	if optParsed.MailInsecurePlainTCP || optParsed.XHTTPInsecureSkipVerify || optParsed.Endpoints[0].XHTTPInsecureSkipVerify {
		t.Fatalf("opt-in ToURIWithOptions leaked test-only switches")
	}

	// 3. ParseURI MUST reject malicious/test-only switches from raw JSON, base64 aether://, endpoints[], and query params.
	badInputs := []struct {
		name string
		raw  string
	}{
		{"json_xhttp_insecure", `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","xhttp_insecure_test":true}`},
		{"json_mail_plain", `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","mail_plain_test":true}`},
		{"json_endpoint_xhttp_insecure", `{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","endpoints":[{"host":"cdn.example.com","xhttp_insecure_test":true}]}`},
		{"b64_uri_xhttp_insecure", "aether://" + base64.RawURLEncoding.EncodeToString([]byte(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","xhttp_insecure_test":true}`))},
		{"b64_uri_mail_plain", "aether://" + base64.RawURLEncoding.EncodeToString([]byte(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","mail_plain_test":true}`))},
		{"query_xhttp_insecure", "aether://deadbeefcafebabe0123456789abcdef@203.0.113.5:443?xhttp_insecure_test=1"},
		{"query_mail_plain", "aether://deadbeefcafebabe0123456789abcdef@203.0.113.5:443?mail_plain_test=true"},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, perr := ParseURI(tc.raw)
			if !errors.Is(perr, ErrTestOnlyConfigRejected) {
				t.Fatalf("ParseURI(%s) expected ErrTestOnlyConfigRejected, got %v", tc.name, perr)
			}
		})
	}
}
