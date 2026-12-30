package udpsidecar

import (
	"context"
	"testing"
	"time"
)

// TestStorkMigrationOfferCodecAndExpiry verifies arXiv:2610.06179 MigrationOffer binary encoding,
// strict length/version checks, and expiry rejection before attempting direct UDP migration.
func TestStorkMigrationOfferCodecAndExpiry(t *testing.T) {
	offer, err := NewMigrationOffer("203.0.113.10", 443, 60*time.Second)
	if err != nil {
		t.Fatalf("NewMigrationOffer: %v", err)
	}
	wire, err := offer.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := UnmarshalMigrationOffer(wire)
	if err != nil {
		t.Fatalf("UnmarshalMigrationOffer: %v", err)
	}
	if parsed.DirectAddr() != "203.0.113.10:443" || parsed.Nonce != offer.Nonce || parsed.ExpiresUnix != offer.ExpiresUnix {
		t.Fatalf("roundtrip mismatch: got=%+v want=%+v", parsed, offer)
	}

	// Corrupt version byte -> reject cleanly
	bad := append([]byte(nil), wire...)
	bad[0] = 99
	if _, err := UnmarshalMigrationOffer(bad); err == nil {
		t.Fatalf("expected error on unsupported offer version")
	}

	// Expired offer -> AttachMigratedClient must fail immediately without touching network
	parsed.ExpiresUnix = time.Now().Add(-5 * time.Second).Unix()
	if _, _, err := AttachMigratedClient(context.Background(), parsed, nil, ClientOptions{}); err == nil {
		t.Fatalf("expected error on expired migration offer")
	}
}
