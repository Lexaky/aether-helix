package core

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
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

	// 1. Single-donor multi-user config (empty AltSNIs & manifest): MUST NOT auto-expand
	//    the public 28-donor DefaultDonors pool behind a multi-user config (§4.1).
	singleA := engA.dialSNICandidates(cfgA)
	if len(singleA) != 1 || singleA[0] != "github.com" {
		t.Fatalf("single-donor multi-user config must keep strictly [github.com], got %v", singleA)
	}

	// 2. Multi-donor pool via BuildUserURI -> ParseURI -> dialSNICandidates (§4.1):
	//    Each user's URI and client candidate list MUST contain strictly their k=8 R7 subset (never all 28!).
	recA := users.Record{ID: "1122334455667788", Label: "alice", Secret: "deadbeefcafebabe0123456789abcdef0123456789abcdef", Enabled: true}
	recB := users.Record{ID: "aabbccddeeff0011", Label: "bob", Secret: "cafebabedeadbeef0123456789abcdef0123456789abcdef", Enabled: true}
	opts := UserURIOptions{
		PublicHost: "127.0.0.1",
		TCPPort:    443,
		DonorPool:  reality.DefaultDonors,
		Epoch:      0,
	}
	uriA := BuildUserURI(recA, opts)
	uriB := BuildUserURI(recB, opts)
	parsedA, err := ParseURI(uriA)
	if err != nil {
		t.Fatalf("ParseURI(uriA): %v", err)
	}
	parsedB, err := ParseURI(uriB)
	if err != nil {
		t.Fatalf("ParseURI(uriB): %v", err)
	}
	if totalA := 1 + len(parsedA.AltSNIs); totalA != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 regression: user A URI emitted %d SNIs (want strictly %d)", totalA, reality.DefaultUserSNISubsetSize)
	}
	if totalB := 1 + len(parsedB.AltSNIs); totalB != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 regression: user B URI emitted %d SNIs (want strictly %d)", totalB, reality.DefaultUserSNISubsetSize)
	}

	engB := NewClientEngine()
	candsA := engA.dialSNICandidates(parsedA)
	candsB := engB.dialSNICandidates(parsedB)
	if len(candsA) != reality.DefaultUserSNISubsetSize || len(candsB) != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 regression: dialSNICandidates must stay strictly bounded to k=%d, got A=%d B=%d",
			reality.DefaultUserSNISubsetSize, len(candsA), len(candsB))
	}
	samePrefix := true
	for i := range candsA {
		if candsA[i] != candsB[i] {
			samePrefix = false
			break
		}
	}
	if samePrefix {
		t.Fatalf("R7 Block-A-Mole: distinct users received identical 8-SNI subset: %v", candsA)
	}
	if got := engA.currentDialSNI(parsedA); got != candsA[0] {
		t.Fatalf("expected currentDialSNI to use user A's epoch primary %q, got %q", candsA[0], got)
	}

	// 3. Advancing SignedServerStatement manifest epoch rotates user A's k=8 subset deterministically
	//    without ever expanding past k=8.
	fm := NewFailoverManager(parsedA)
	fm.mu.Lock()
	fm.manifestEpoch = 2
	fm.manifestAltSNIs = reality.NormalizeSNIPool(reality.DefaultDonors)
	fm.mu.Unlock()
	engA.failoverMgr.Store(fm)
	candsAEp2 := engA.dialSNICandidates(parsedA)
	if len(candsAEp2) != reality.DefaultUserSNISubsetSize {
		t.Fatalf("§4.1 manifest epoch rotation must stay strictly k=%d, got %d", reality.DefaultUserSNISubsetSize, len(candsAEp2))
	}
	sameEp := true
	for i := range candsA {
		if candsA[i] != candsAEp2[i] {
			sameEp = false
			break
		}
	}
	if sameEp {
		t.Fatalf("R7 epoch rotation 0->2 did not rotate user A's SNI subset: %v", candsAEp2)
	}

	// 4. End-to-end R7 Block-A-Mole simulation using REAL BuildUserURI + ParseURI + dialSNICandidates
	//    across 200 users against a 28-donor private pool (§4.1 item 3).
	privatePool := make([]string, 28)
	for i := range privatePool {
		privatePool[i] = fmt.Sprintf("donor-%02d.private.example:443", i+1)
	}
	const nUsers = 200
	userLists := make([][]string, nUsers)
	for i := 0; i < nUsers; i++ {
		rec := users.Record{
			ID:      fmt.Sprintf("a37e00000000%04x", i+1),
			Label:   fmt.Sprintf("u%d", i),
			Secret:  fmt.Sprintf("secret-%04d-0123456789abcdef0123456789abcdef", i),
			Enabled: true,
		}
		u := BuildUserURI(rec, UserURIOptions{
			PublicHost: "203.0.113.10",
			TCPPort:    443,
			DonorPool:  privatePool,
			Epoch:      1,
		})
		pc, perr := ParseURI(u)
		if perr != nil {
			t.Fatalf("sim ParseURI user %d: %v", i, perr)
		}
		eng := NewClientEngine()
		list := eng.dialSNICandidates(pc)
		if len(list) != reality.DefaultUserSNISubsetSize {
			t.Fatalf("sim user %d got %d candidates (want %d)", i, len(list), reality.DefaultUserSNISubsetSize)
		}
		userLists[i] = list
	}
	// Compromise user 0: censor blocks EVERY SNI present in user 0's real URI & dial candidate list.
	blocked := make(map[string]bool, len(userLists[0]))
	for _, s := range userLists[0] {
		blocked[s] = true
	}
	if len(blocked) != reality.DefaultUserSNISubsetSize {
		t.Fatalf("1 compromised user exposed %d SNIs (want %d)", len(blocked), reality.DefaultUserSNISubsetSize)
	}
	surviving := 0
	for i := 1; i < nUsers; i++ {
		for _, s := range userLists[i] {
			if !blocked[s] {
				surviving++
				break
			}
		}
	}
	survivalPct := 100.0 * float64(surviving) / float64(nUsers-1)
	if survivalPct < 100.0 {
		t.Fatalf("real URI+client R7 simulation: m=1 survival=%.1f%% (want 100%%)", survivalPct)
	}
	t.Logf("PASS R7 real BuildUserURI+ParseURI+dialSNICandidates sim (N=%d, pool=%d, k=%d): m=1 exposed=%d/%d (%.1f%%), honest_survival=%.1f%%",
		nUsers, len(privatePool), reality.DefaultUserSNISubsetSize, len(blocked), len(privatePool),
		100.0*float64(len(blocked))/float64(len(privatePool)), survivalPct)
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
	eng.onRealityDialTimeout(context.Background(), cfg, "en.wikipedia.org", rOpts, context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncTLSRecSoft {
		t.Fatalf("expected single timeout to stay on tlsrec_soft before 2-strike revert, got %q", eng.CurrentDesyncMode())
	}
	eng.onRealityDialTimeout(context.Background(), cfg, "github.com", rOpts, context.DeadlineExceeded)
	if eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("expected 2 consecutive fragmented timeouts to revert to DesyncNone, got %q", eng.CurrentDesyncMode())
	}
	if !eng.DialPolicy().IsFragSuppressed(cfg.DesyncMode) {
		t.Fatal("expected fragmentation suppression to be active after fragmentation timeout revert")
	}
	if cooldownCount := eng.DialPolicy().CooledSNICount(); cooldownCount != 0 {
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
	eng.DialPolicy().mu.Lock()
	eng.DialPolicy().forceClassicOuterPQ = true
	eng.DialPolicy().mu.Unlock()
	eng.NotifyNetworkChange()
	if eng.DialPolicy().IsFragSuppressed(cfg.DesyncMode) || eng.DialPolicy().ForceClassicOuterPQ() || eng.CurrentDesyncMode() != reality.DesyncNone {
		t.Fatalf("NotifyNetworkChange did not reset state cleanly: supp=%v classic=%v mode=%q",
			eng.DialPolicy().IsFragSuppressed(cfg.DesyncMode), eng.DialPolicy().ForceClassicOuterPQ(), eng.CurrentDesyncMode())
	}
}

// TestDialStateMachineRegressions covers IMPROVEMENT_PLAN §2.1, §2.2, and §2.3:
//   - 2.1: 6 rapid curtain stalls during fragmentation suppression cool at most 1 SNI.
//   - 2.2: TCP connect timeout (phase=tcp_connect, no ClientHello sent) changes 0 SNI/desync/PQ state.
//   - 2.3: Two parallel Happy Eyeballs legs sharing one attempt ID count as at most 1 strike.
func TestDialStateMachineRegressions(t *testing.T) {
	t.Run("2.1_suppression_does_not_burn_sni_pool", func(t *testing.T) {
		eng := NewClientEngine()
		cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
		cfg.SNI = "sni1.example.com"
		cfg.AltSNIs = []string{
			"sni2.example.com", "sni3.example.com", "sni4.example.com",
			"sni5.example.com", "sni6.example.com", "sni7.example.com", "sni8.example.com",
		}
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		// Enter fragmentation suppression (desyncLevel=0, suppressed on network).
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().desyncLevel = 0
		eng.DialPolicy().fragSuppressedOnNet = true
		eng.DialPolicy().fragSuppressedUntil = time.Now().Add(10 * time.Minute)
		eng.DialPolicy().mu.Unlock()

		for i := 1; i <= 6; i++ {
			eng.handleStallEscalation(uint64(i), "direct", 24000, 4096, 8192, true)
		}
		if cooled := eng.DialPolicy().CooledSNICount(); cooled > 1 {
			t.Fatalf("§2.1 regression: 6 rapid curtains during fragmentation suppression cooled %d SNIs (want <= 1)", cooled)
		}
		if eng.CurrentDesyncMode() != reality.DesyncNone {
			t.Fatalf("expected DesyncNone during suppression, got %q", eng.CurrentDesyncMode())
		}

		// Also verify 30s IP-curtain throttle holds pool during suppression even past the 3s debounce!
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().lastDesyncEscalate = time.Now().Add(-5 * time.Second)
		eng.DialPolicy().mu.Unlock()
		eng.handleStallEscalation(7, "direct", 24000, 4096, 8192, true) // 2nd rotation -> arms 30s IP-curtain guard
		cooledBeforeThrottle := eng.DialPolicy().CooledSNICount()
		for i := 8; i <= 11; i++ {
			eng.DialPolicy().mu.Lock()
			eng.DialPolicy().lastDesyncEscalate = time.Now().Add(-5 * time.Second)
			eng.DialPolicy().mu.Unlock()
			eng.handleStallEscalation(uint64(i), "direct", 24000, 4096, 8192, true)
		}
		if cooledAfterThrottle := eng.DialPolicy().CooledSNICount(); cooledAfterThrottle != cooledBeforeThrottle {
			t.Fatalf("§2.1 IP-curtain throttle failed during suppression: cooled grew %d -> %d", cooledBeforeThrottle, cooledAfterThrottle)
		}
	})

	t.Run("2.2_tcp_connect_timeout_does_not_blame_sni_desync_or_pq", func(t *testing.T) {
		eng := NewClientEngine()
		cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
		cfg.SNI = "en.wikipedia.org"
		cfg.AltSNIs = []string{"github.com", "www.figma.com"}
		cfg.OuterPQ = true
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		eng.SetOuterDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
		})

		for i := 0; i < 3; i++ {
			_, err := eng.dialRealityConn(context.Background(), cfg, "198.51.100.1:443", "en.wikipedia.org", true)
			if err == nil {
				t.Fatal("expected TCP connect timeout error")
			}
			phase, ok := reality.ErrorDialPhase(err)
			if !ok || phase != reality.DialPhaseTCPConnect {
				t.Fatalf("expected DialPhaseTCPConnect, got ok=%v phase=%q err=%v", ok, phase, err)
			}
		}
		if got := eng.currentDialSNI(cfg); got != "en.wikipedia.org" {
			t.Fatalf("§2.2 regression: TCP connect timeout rotated SNI to %q", got)
		}
		if eng.DialPolicy().ForceClassicOuterPQ() {
			t.Fatal("§2.2 regression: TCP connect timeout disabled OuterPQ")
		}
		if eng.CurrentDesyncMode() != reality.DesyncNone {
			t.Fatalf("§2.2 regression: TCP connect timeout altered desync mode to %q", eng.CurrentDesyncMode())
		}
	})

	t.Run("2.3_parallel_happy_eyeballs_legs_count_as_one_strike", func(t *testing.T) {
		eng := NewClientEngine()
		cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
		cfg.SNI = "en.wikipedia.org"
		cfg.AltSNIs = []string{"github.com", "www.figma.com"}
		cfg.OuterPQ = true
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().desyncLevel = 1 // tlsrec_soft
		eng.DialPolicy().mu.Unlock()

		attempt1 := withDialAttemptID(context.Background(), 42)
		rOpts := reality.DialOptions{DesyncMode: reality.DesyncTLSRecSoft, DisableOuterPQ: false}
		chTimeout := &reality.DialPhaseError{Phase: reality.DialPhaseClientHelloSent, Err: context.DeadlineExceeded}

		// Two parallel legs (direct + h2connect) failing inside attempt #42 MUST count as at most 1 strike!
		eng.onRealityDialTimeout(attempt1, cfg, "en.wikipedia.org", rOpts, chTimeout)
		eng.onRealityDialTimeout(attempt1, cfg, "en.wikipedia.org", rOpts, chTimeout)
		eng.DialPolicy().mu.Lock()
		pqS := eng.DialPolicy().pqTimeoutStreak
		dsS := eng.DialPolicy().desyncTimeoutStreak
		eng.DialPolicy().mu.Unlock()
		if pqS != 1 {
			t.Fatalf("§2.3 regression: parallel legs in 1 attempt set pqTimeoutStreak=%d (want 1)", pqS)
		}
		if dsS != 1 {
			t.Fatalf("§2.3 regression: parallel legs in 1 attempt set desyncTimeoutStreak=%d (want 1)", dsS)
		}
		if eng.DialPolicy().ForceClassicOuterPQ() || eng.CurrentDesyncMode() != reality.DesyncTLSRecSoft {
			t.Fatalf("§2.3 regression: single failed attempt triggered 2-strike fallback (classic=%v mode=%q)",
				eng.DialPolicy().ForceClassicOuterPQ(), eng.CurrentDesyncMode())
		}

		// A genuinely distinct second attempt (#43) DOES reach 2 strikes and triggers both fallbacks!
		attempt2 := withDialAttemptID(context.Background(), 43)
		eng.onRealityDialTimeout(attempt2, cfg, "github.com", rOpts, chTimeout)
		if !eng.DialPolicy().ForceClassicOuterPQ() || eng.CurrentDesyncMode() != reality.DesyncNone {
			t.Fatalf("expected 2nd distinct attempt to trigger fallback (classic=%v mode=%q)",
				eng.DialPolicy().ForceClassicOuterPQ(), eng.CurrentDesyncMode())
		}
	})
}
