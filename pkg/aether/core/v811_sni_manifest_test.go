package core

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

// TestV811ManifestAltSNIsAndCooldownAndDesyncDecay verifies:
//  1. Signed Server Statement AltSNIs stored in FailoverManager are merged into dialSNICandidates.
//  2. Timed-out SNIs enter failure cooldown so rotation skips dead SNIs instead of bouncing back.
//  3. NotifyNetworkChange resets desync escalation and SNI cooldowns cleanly.
//  4. onHealthyRealityDial decays elevated desyncLevel after 10 minutes without escalations.
func TestV811ManifestAltSNIsAndCooldownAndDesyncDecay(t *testing.T) {
	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.SNI = "github.com"
	cfg.AltSNIs = []string{"www.figma.com"}
	fm := NewFailoverManager(cfg)

	eng.mu.Lock()
	eng.cfg = cfg
	eng.mu.Unlock()
	eng.failoverMgr.Store(fm)

	// Push a valid Signed Server Statement advertising extra AltSNIs.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pub, priv, err := helix_crypto.DeriveManifestSigningKey(seed)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("DeriveManifestSigningKey: %v", err)
	}
	spub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := helix_crypto.SignServerManifest(priv, helix_crypto.ServerManifest{
		Epoch:           2,
		ServerStaticPub: spub,
		AltSNIs:         []string{"www.kubernetes.io", "habr.com", "www.hh.ru"},
	})
	if err != nil {
		t.Fatal(err)
	}
	applied, _, err := fm.ApplySignedManifest(stmt, spub)
	if err != nil || !applied {
		t.Fatalf("ApplySignedManifest: applied=%v err=%v", applied, err)
	}

	cands := eng.dialSNICandidates(cfg)
	wantPresent := map[string]bool{"github.com": false, "www.figma.com": false, "www.kubernetes.io": false, "habr.com": false, "www.hh.ru": false}
	for _, c := range cands {
		if _, ok := wantPresent[c]; ok {
			wantPresent[c] = true
		}
	}
	for sni, found := range wantPresent {
		if !found {
			t.Fatalf("dialSNICandidates missed manifest/config SNI %q in %v", sni, cands)
		}
	}

	// Timeout github.com and www.figma.com -> cooldown must skip both and pick www.kubernetes.io!
	eng.handleSNITimeoutRotation("github.com", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "www.figma.com" {
		t.Fatalf("expected www.figma.com, got %q", got)
	}
	eng.handleSNITimeoutRotation("www.figma.com", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "www.kubernetes.io" {
		t.Fatalf("expected www.kubernetes.io after cooling first 2 SNIs, got %q", got)
	}

	// Escalate desyncLevel to 3, then simulate >10 min clean operation -> decays to 2!
	eng.DialPolicy().mu.Lock()
	eng.DialPolicy().desyncLevel = 3
	eng.DialPolicy().lastDesyncEscalate = time.Now().Add(-700 * time.Second)
	eng.DialPolicy().mu.Unlock()
	eng.onHealthyRealityDial(cfg)
	if got := eng.DialPolicy().DesyncLevel(); got != 2 {
		t.Fatalf("expected desyncLevel decay 3 -> 2 after 10min clean dial, got %d", got)
	}

	// NotifyNetworkChange must reset desyncLevel back to baseline (0) and clear SNI cooldowns!
	eng.NotifyNetworkChange()
	if got := eng.CurrentDesyncMode(); got != reality.DesyncNone {
		t.Fatalf("expected NotifyNetworkChange to reset desync mode to empty, got %q", got)
	}
	if got := eng.currentDialSNI(cfg); got != "github.com" {
		t.Fatalf("expected NotifyNetworkChange to restore primary SNI github.com, got %q", got)
	}
}
