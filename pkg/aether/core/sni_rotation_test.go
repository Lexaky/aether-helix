package core

import (
	"context"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/reality"
)

func TestSNITimeoutAutoRotationAndLegacyDefaultPoolFallback(t *testing.T) {
	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	// Simulate an existing saved client config whose primary SNI is en.wikipedia.org with empty AltSNIs.
	cfg.SNI = "en.wikipedia.org"
	cfg.AltSNIs = nil
	eng.mu.Lock()
	eng.cfg = cfg
	eng.mu.Unlock()

	cands := eng.dialSNICandidates(cfg)
	if len(cands) < 3 || cands[0] != "en.wikipedia.org" || cands[1] != "github.com" {
		t.Fatalf("expected legacy en.wikipedia.org to auto-expand default donor pool with github.com next, got %v", cands)
	}
	if got := eng.currentDialSNI(cfg); got != "en.wikipedia.org" {
		t.Fatalf("expected initial SNI en.wikipedia.org, got %q", got)
	}

	// context.Canceled MUST NOT trigger SNI rotation.
	if isDialTimeoutErr(context.Canceled) {
		t.Fatal("context.Canceled must not be classified as dial timeout")
	}

	// Simulate silent TSPU SNI blackhole timeout on en.wikipedia.org -> must rotate to github.com.
	eng.handleSNITimeoutRotation("en.wikipedia.org", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "github.com" {
		t.Fatalf("expected SNI rotation to github.com after timeout, got %q", got)
	}

	// A stale concurrent leg failing on en.wikipedia.org MUST NOT double-skip github.com!
	eng.handleSNITimeoutRotation("en.wikipedia.org", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "github.com" {
		t.Fatalf("stale failed SNI double-rotated past github.com to %q", got)
	}

	// A real timeout on github.com advances cleanly to the next candidate in expanded DefaultDonors (www.figma.com).
	eng.handleSNITimeoutRotation("github.com", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "www.figma.com" {
		t.Fatalf("expected second SNI rotation to www.figma.com, got %q", got)
	}
	if len(cands) < 20 {
		t.Fatalf("expected expanded DefaultDonors SNI pool >= 20, got %d", len(cands))
	}

	// Verify dialRealityConn invokes handleSNITimeoutRotation on a real TCP timeout (silent blackhole mock).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open silently without replying (simulates ISP SNI blackhole!).
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()

	eng2 := NewClientEngine()
	cfg2 := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg2.SNI = "en.wikipedia.org"
	cfg2.AltSNIs = []string{"github.com", "www.yahoo.com"}
	eng2.mu.Lock()
	eng2.cfg = cfg2
	eng2.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, derr := eng2.dialRealityConn(ctx, cfg2, ln.Addr().String(), "en.wikipedia.org", true)
	if derr == nil {
		t.Fatal("expected timeout error from silent blackhole listener")
	}
	if got := eng2.currentDialSNI(cfg2); got != "github.com" {
		t.Fatalf("expected dialRealityConn timeout to auto-rotate SNI to github.com, got %q (err=%v)", got, derr)
	}
}

func TestR7BlockAMolePerUserSNISubsetAndEpochRotation(t *testing.T) {
	engA := NewClientEngine()
	cfgA := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfgA.SNI = "github.com"
	cfgA.ShortID = "1122334455667788"
	cfgA.MultiUserAuth = true

	// 1. Single-donor config (empty AltSNIs & manifest): MUST preserve explicit cfg.SNI at [0]
	//    while still permuting the fallback tail per-user.
	singleA := engA.dialSNICandidates(cfgA)
	if len(singleA) < 20 || singleA[0] != "github.com" {
		t.Fatalf("single-donor multi-user config must keep cfg.SNI at [0], got %v", singleA[:min(3, len(singleA))])
	}

	// 2. Multi-donor pool (AltSNIs populated from server/manifest): full per-user/per-epoch Block-A-Mole ordering.
	cfgA.AltSNIs = reality.NormalizeSNIPool(reality.DefaultDonors)
	engB := NewClientEngine()
	cfgB := cfgA
	cfgB.ShortID = "aabbccddeeff0011"

	candsA := engA.dialSNICandidates(cfgA)
	candsB := engB.dialSNICandidates(cfgB)
	if len(candsA) < 20 || len(candsA) != len(candsB) {
		t.Fatalf("expected full fallback pool (>=20 SNIs) for both users, got A=%d B=%d", len(candsA), len(candsB))
	}
	samePrefix := true
	for i := 0; i < 8; i++ {
		if candsA[i] != candsB[i] {
			samePrefix = false
			break
		}
	}
	if samePrefix {
		t.Fatalf("R7 Block-A-Mole: distinct users received identical primary 8-SNI subset: %v", candsA[:8])
	}
	if got := engA.currentDialSNI(cfgA); got != candsA[0] {
		t.Fatalf("expected currentDialSNI to use user A's epoch primary %q, got %q", candsA[0], got)
	}

	// Advancing manifest epoch rotates user A's SNI order deterministically.
	fm := NewFailoverManager(cfgA)
	fm.mu.Lock()
	fm.manifestEpoch = 2
	fm.mu.Unlock()
	engA.failoverMgr.Store(fm)
	candsAEp2 := engA.dialSNICandidates(cfgA)
	sameEp := true
	for i := 0; i < 8; i++ {
		if candsA[i] != candsAEp2[i] {
			sameEp = false
			break
		}
	}
	if sameEp {
		t.Fatalf("R7 epoch rotation 0->2 did not rotate user A's SNI subset: %v", candsAEp2[:8])
	}
	t.Logf("PASS R7 Core wiring: userA ep0=%v -> ep2=%v vs userB ep0=%v (full fallback=%d SNIs)",
		candsA[:3], candsAEp2[:3], candsB[:3], len(candsA))
}

func TestFragmentedClientHelloTimeoutAutoRevertsToSingleSegment(t *testing.T) {
	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.SNI = "en.wikipedia.org"
	cfg.AltSNIs = []string{"github.com", "www.figma.com", "www.kubernetes.io"}
	eng.mu.Lock()
	eng.cfg = cfg
	eng.mu.Unlock()

	// 1. Simulate torst EOF -> desyncLevel=1 (tlsrec_soft, 3-4 TCP segments).
	eng.handleFastTorstEscalation(context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncTLSRecSoft {
		t.Fatalf("expected tlsrec_soft after first torst, got %q", eng.CurrentDesyncMode())
	}

	// 2. Two consecutive dial timeouts while fragmented (TSPU drops trailing segments)
	//    MUST immediately revert desyncLevel -> 0 (DesyncNone), clear poisoned SNI cooldowns,
	//    and suppress re-fragmentation!
	rOpts := reality.DialOptions{DesyncMode: reality.DesyncTLSRecSoft, DisableOuterPQ: true}
	eng.onRealityDialTimeout(cfg, "en.wikipedia.org", rOpts, context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncTLSRecSoft {
		t.Fatalf("expected single timeout to stay on tlsrec_soft before 2-strike revert, got %q", eng.CurrentDesyncMode())
	}
	eng.onRealityDialTimeout(cfg, "github.com", rOpts, context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("expected 2 consecutive fragmented timeouts to revert to DesyncNone, got %q", eng.CurrentDesyncMode())
	}
	if eng.desyncSuppressedUntil.Load() <= time.Now().Unix() {
		t.Fatal("expected desyncSuppressedUntil to be active after fragmentation timeout revert")
	}
	eng.desyncMu.Lock()
	cooldownCount := len(eng.sniCooldown)
	eng.desyncMu.Unlock()
	if cooldownCount != 0 {
		t.Fatalf("expected poisoned SNI cooldowns to be cleared on fragmentation revert, got %d", cooldownCount)
	}

	// 3. Subsequent torst / StallBreaker while fragmentation is suppressed MUST stay on 1-segment
	//    DesyncNone and rotate SNI directly instead of re-entering the fragmentation death spiral!
	beforeSNI := eng.currentDialSNI(cfg)
	eng.handleFastTorstEscalation(context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("torst while suppressed must stay on DesyncNone, got %q", eng.CurrentDesyncMode())
	}
	if afterSNI := eng.currentDialSNI(cfg); afterSNI == beforeSNI {
		t.Fatalf("torst while suppressed must rotate SNI past %q", beforeSNI)
	}
	eng.handleStallEscalation(7, "direct", 24000, 4096, 8192, true)
	if eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("StallBreaker while suppressed must stay on DesyncNone, got %q", eng.CurrentDesyncMode())
	}

	// 4. NotifyNetworkChange (Wi-Fi <-> LTE roaming) must clear suppression, desyncLevel, and OuterPQ fallback.
	eng.forceClassicOuterPQ.Store(true)
	eng.NotifyNetworkChange()
	if eng.desyncSuppressedUntil.Load() != 0 || eng.forceClassicOuterPQ.Load() || eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("NotifyNetworkChange did not reset state cleanly: supp=%d classic=%v mode=%q",
			eng.desyncSuppressedUntil.Load(), eng.forceClassicOuterPQ.Load(), eng.CurrentDesyncMode())
	}
}
