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
