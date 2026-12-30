package carrier

import "testing"

func TestIsReliableTransportNameZTBAndExisting(t *testing.T) {
	reliable := []string{
		"direct", "direct-2",
		"h2connect", "h2connect-alt",
		"anytls", "anytls-leg2",
		"huma", "huma-1",
		"xhttp", "cronet", "censorless", "storage",
		"imap", "mail", "mail-imap", "sfu-dc",
		// CF-11 / XV-CP-03: ZTB TCP/TLS relays MUST be classified reliable!
		"ztb-direct", "ztb-anytls", "ztb-relay", "ztb-leg2",
	}
	for _, name := range reliable {
		if !IsReliableTransportName(name) {
			t.Errorf("IsReliableTransportName(%q) = false, want true", name)
		}
	}

	lossy := []string{
		"", "quicstep", "obscura", "udp", "dns", "rtp-vp8", "unknown",
	}
	for _, name := range lossy {
		if IsReliableTransportName(name) {
			t.Errorf("IsReliableTransportName(%q) = true, want false", name)
		}
	}
}
