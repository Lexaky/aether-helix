package core

import (
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/censoremu"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// C2: Persistent Local Network Profile Store Tests
// =============================================================================

func TestC2PersistentNetworkProfileSurvivesRestartAndNeverLeaks(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "aether-net-profiles.json")

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	rawSSID := "HomePrivateWiFi-Secret-5G"
	candidates := []string{"sni0.example", "sni1.example", "sni2.example", "sni3.example"}

	// Process 1: learn that sni2.example + DesyncNone + frag suppression works on rawSSID.
	p1 := NewDialPolicy(clk)
	if err := p1.AttachStore(storePath); err != nil {
		t.Fatalf("p1.AttachStore: %v", err)
	}
	p1.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawSSID, Candidates: candidates})
	// Simulate 2 fragmented timeouts so fragmentation suppression is persisted too.
	p1.desyncLevel = 1
	for i := uint64(1); i <= 2; i++ {
		p1.Observe(DialEvent{
			Kind:       DialEventDialTimeout,
			AttemptID:  i,
			Phase:      reality.DialPhaseClientHelloSent,
			SNI:        "sni0.example",
			DesyncMode: reality.DesyncTLSRecSoft,
			Candidates: candidates,
		})
	}
	// Successful connection on sni2.example.
	p1.Observe(DialEvent{
		Kind:       DialEventDialSuccess,
		SNI:        "sni2.example",
		Carrier:    "direct",
		OuterPQ:    false,
		Candidates: candidates,
	})

	rawDisk, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read persisted store: %v", err)
	}
	if strings.Contains(string(rawDisk), rawSSID) {
		t.Fatalf("C2 privacy violation: raw network identity %q leaked to disk store!", rawSSID)
	}

	// Process 2 (fresh restart, 2 hours later): must restore exact working combo on attempt #1!
	now = now.Add(2 * time.Hour)
	p2 := NewDialPolicy(clk)
	if err := p2.AttachStore(storePath); err != nil {
		t.Fatalf("p2.AttachStore: %v", err)
	}
	dec := p2.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawSSID, Candidates: candidates})
	if !dec.RestoredNetwork {
		t.Fatalf("C2 failed: expected RestoredNetwork=true after restart, got dec=%+v", dec)
	}
	if dec.NextSNI != "sni2.example" {
		t.Fatalf("C2 failed: first attempt after restart used SNI=%q, want sni2.example", dec.NextSNI)
	}
	if !dec.FragSuppressed || dec.NextDesyncMode != reality.DesyncNone {
		t.Fatalf("C2 failed: expected frag suppression + DesyncNone restored, got frag=%v mode=%q", dec.FragSuppressed, dec.NextDesyncMode)
	}

	// Process 3 (25 hours later): TTL expired -> must NOT restore stale profile.
	now = now.Add(25 * time.Hour)
	p3 := NewDialPolicy(clk)
	_ = p3.AttachStore(storePath)
	decExp := p3.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: rawSSID, Candidates: candidates})
	if decExp.RestoredNetwork {
		t.Fatalf("C2 failed: expired >24h profile was wrongly restored")
	}

	// Corrupt store file MUST NOT block startup (§C2.4).
	corruptPath := filepath.Join(dir, "corrupt-net-profiles.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt-json-truncated"), 0600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	pCorrupt := NewDialPolicy(clk)
	if err := pCorrupt.AttachStore(corruptPath); err != nil {
		t.Fatalf("C2 corrupt store returned error: %v", err)
	}
	if pCorrupt.StoreRecoveries() != 1 {
		t.Fatalf("C2 expected StoreRecoveries=1, got %d", pCorrupt.StoreRecoveries())
	}

	// Verify neither network profiles nor raw SSID leak into ToURI() or diag.Bundle (§C2.3)!
	cfg := DefaultConfig("203.0.113.10", "test-psk-secret-value-123456")
	cfg.SNI = "sni0.example"
	uri := cfg.ToURI()
	if strings.Contains(uri, rawSSID) || strings.Contains(uri, p1.CurrentNetKey()) {
		t.Fatalf("C2 privacy violation: network profile leaked into URI")
	}
	eng := NewClientEngine()
	_ = eng.AttachNetworkProfileStore(storePath)
	eng.NotifyNetworkIdentity(rawSSID)
	bundle := diag.Bundle{
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Client:     eng.Diag.Snapshot(),
	}
	bJSON, _ := json.Marshal(bundle)
	if strings.Contains(string(bJSON), rawSSID) || strings.Contains(string(bJSON), "salt_hex") {
		t.Fatalf("C2 privacy violation: network profile/SSID leaked into diag.Bundle!")
	}
}

// =============================================================================
// C3: Extended Censor Emulator Rules Tests (Probabilistic, Time-of-Day, SNI+IP,
//     2nd-Segment CH Drop, Mid-Session Swap)
// =============================================================================

func TestC3ExtendedCensorEmulatorRules(t *testing.T) {
	srv, srvPort, psk := startCensorTestServer(t)

	t.Run("sni_ip_pair_and_time_of_day_window", func(t *testing.T) {
		var hour atomic.Int32
		hour.Store(21)
		clk := func() time.Time { return time.Date(2026, 12, 25, int(hour.Load()), 30, 0, 0, time.UTC) }
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{
			BlockHoursUTC: []int{20, 21, 22},
			BlockSNIIP:    map[string]bool{"sni-blocked.example@203.0.113.55": true},
		}, censoremu.Options{Clock: clk, Seed: 2026, TargetIP: "203.0.113.55"})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()

		// At 21:30 UTC (inside window), (sni-blocked.example, 203.0.113.55) MUST be blackholed!
		ctx1, cancel1 := context.WithTimeout(context.Background(), 220*time.Millisecond)
		_, err := eng.dialRealityConn(ctx1, cfg, proxy.Addr(), "sni-blocked.example", true)
		cancel1()
		if err == nil {
			t.Fatal("expected (SNI, IP) block during active evening hour")
		}

		// Outside window (09:30 UTC), the exact same (SNI, IP) passes cleanly!
		hour.Store(9)
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := eng.dialRealityConn(ctx2, cfg, proxy.Addr(), "sni-blocked.example", true)
		cancel2()
		if err != nil {
			t.Fatalf("expected pass outside block hours, got: %v", err)
		}
		_ = conn.Close()
	})

	t.Run("drop_second_ch_segment_and_mid_session_swap", func(t *testing.T) {
		proxy := startLocalCensorProxy(t, "127.0.0.1:"+itoa(srvPort), censoremu.Rules{
			DropSecondCHSegment: true,
			SwapAfterDials:      3,
			NextRules:           &censoremu.Rules{}, // Rules cleared mid-session on dial #3
		}, censoremu.Options{Seed: 2026})

		cfg := makeCensorClientConfig(srv, proxy.Port(), psk)
		eng := NewClientEngine()
		eng.DisableBenignSampler(true)
		eng.mu.Lock()
		eng.cfg = cfg
		eng.mu.Unlock()
		eng.DialPolicy().mu.Lock()
		eng.DialPolicy().desyncLevel = 1 // multi-segment CH
		eng.DialPolicy().mu.Unlock()

		// Dial #1 and #2 hit DropSecondCHSegment -> revert to 1-segment DesyncNone!
		for i := 0; i < 2; i++ {
			ctx, cancel := context.WithTimeout(withDialAttemptID(context.Background(), eng.DialPolicy().NextAttemptID()), 220*time.Millisecond)
			_, err := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
			cancel()
			if err == nil {
				t.Fatalf("expected 2nd-segment drop timeout on dial %d", i+1)
			}
		}
		// Dial #3 triggers mid-session rule swap & succeeds!
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := eng.dialRealityConn(ctx, cfg, proxy.Addr(), eng.currentDialSNI(cfg), true)
		cancel()
		if err != nil {
			t.Fatalf("expected dial #3 to succeed after swap + revert, got: %v", err)
		}
		_ = conn.Close()
	})
}

// =============================================================================
// C4: DialBandit Invariants & Held-Out Scenario Benchmark
// =============================================================================

func TestC4DialBanditInvariants(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }
	b1 := NewDialBandit(clk, rand.New(rand.NewSource(2026)))
	b2 := NewDialBandit(clk, rand.New(rand.NewSource(2026)))

	allowed := []DialArm{
		{SNI: "a.example", Carrier: "direct", DesyncMode: ""},
		{SNI: "b.example", Carrier: "direct", DesyncMode: ""},
		{SNI: "c.example", Carrier: "direct", DesyncMode: ""},
	}
	dctx := DialContext{NetType: "wifi", NetKey: "salted-net-1", HourUTC: 12}

	// 1. Determinism across identical seeds.
	arm1, p1 := b1.Select(dctx, allowed, nil)
	arm2, p2 := b2.Select(dctx, allowed, nil)
	if arm1 != arm2 || p1 != p2 {
		t.Fatalf("C4 non-deterministic select: (%+v, %.4f) vs (%+v, %.4f)", arm1, p1, arm2, p2)
	}
	if p1 <= 0 || p1 > 1.0 {
		t.Fatalf("C4 invalid choice_prob=%.4f", p1)
	}

	// 2. Exploit-when-working invariant (§C4.5): zero exploration when current arm works!
	working := allowed[1]
	b1.Observe(dctx, working, DialOutcome{Success: true, TTFBMs: 65})
	for i := 0; i < 50; i++ {
		got, prob := b1.Select(dctx, allowed, &working)
		if got != working || prob != 1.0 {
			t.Fatalf("C4 violated exploit-when-working at iter %d: got=%+v prob=%.4f", i, got, prob)
		}
	}

	// 3. Allowed-only invariant (§C4.6): never returns an arm outside allowed list!
	restricted := []DialArm{allowed[2]}
	got, prob := b1.Select(dctx, restricted, &working)
	if got != allowed[2] || prob != 1.0 {
		t.Fatalf("C4 returned disallowed arm: got=%+v prob=%.4f", got, prob)
	}
}

type selectorBenchMetrics struct {
	Name          string
	SuccessRate   float64
	MedianAtt     float64
	MeanAtt       float64
	P95TTFBMs     int64
	CooledSNIs    int
	PerScenarioOK map[string]float64
}

func runC4SelectorBenchmark(selectorName string, seed int64) selectorBenchMetrics {
	scenarios := censoremu.HeldOutScenarios()
	snis := []string{"sni0.example", "sni1.example", "sni2.example", "sni3.example"}
	const sessionsPerScenario = 60
	const maxAttemptsPerSession = 8

	envRng := rand.New(rand.NewSource(seed))
	selRng := rand.New(rand.NewSource(seed + 777))

	var allAttempts []int
	var allTTFB []int64
	totalSessions := 0
	totalSuccess := 0
	totalCooled := 0
	perScen := make(map[string]float64, len(scenarios))

	for _, sc := range scenarios {
		now := time.Date(2026, 12, 25, sc.HourUTC, 0, 0, 0, time.UTC)
		clk := func() time.Time { return now }
		pol := NewDialPolicy(clk)
		pol.Observe(DialEvent{Kind: DialEventNetworkChanged, NetworkIdentity: sc.NetIdentity, Candidates: snis})
		bandit := NewDialBandit(clk, selRng)
		dctx := DialContext{NetType: sc.NetType, NetKey: pol.CurrentNetKey(), HourUTC: sc.HourUTC}

		scenOK := 0
		for sess := 0; sess < sessionsPerScenario; sess++ {
			totalSessions++
			// Advance clock 6 minutes between sessions so 5-minute SNI cooldowns naturally expire
			// (realistic multi-session usage over a day where static policy re-hits flaky/trap SNIs!).
			now = now.Add(6 * time.Minute)
			// Build allowed arms for this scenario (SNI x DesyncMode {none, tlsrec_soft}).
			allowed := make([]DialArm, 0, len(snis)*2)
			for _, s := range snis {
				allowed = append(allowed, DialArm{SNI: s, Carrier: "direct", DesyncMode: ""})
				if !pol.IsFragSuppressed("") {
					allowed = append(allowed, DialArm{SNI: s, Carrier: "direct", DesyncMode: reality.DesyncTLSRecSoft})
				}
			}

			var sessionTTFB int64
			sessionWon := false
			attempts := 0

			for att := 0; att < maxAttemptsPerSession; att++ {
				attempts++
				var arm DialArm

				switch selectorName {
				case "Fixed":
					sni := snis[att%len(snis)]
					mode := ""
					if att >= len(snis) {
						mode = reality.DesyncTLSRecSoft
					}
					arm = DialArm{SNI: sni, Carrier: "direct", DesyncMode: mode}
				case "Random":
					arm = allowed[selRng.Intn(len(allowed))]
				case "DialPolicy":
					arm = DialArm{
						SNI:        pol.CurrentSNI(snis, snis[0]),
						Carrier:    "direct",
						DesyncMode: pol.CurrentDesyncMode(""),
					}
				case "DialBandit":
					// DialPolicy remains the safety shield: filter cooled SNIs first!
					polAllowed := make([]DialArm, 0, len(allowed))
					for _, cand := range allowed {
						pol.mu.Lock()
						cooled := now.Before(pol.sniCooldown[strings.ToLower(cand.SNI)])
						pol.mu.Unlock()
						if !cooled {
							polAllowed = append(polAllowed, cand)
						}
					}
					if len(polAllowed) == 0 {
						polAllowed = allowed
					}
					arm, _ = bandit.Select(dctx, polAllowed, nil)
				case "Oracle":
					// Omniscient hindsight oracle: picks best known clean arm for this scenario & session.
					switch sc.Name {
					case "heldout_sni_cluster_block", "heldout_probabilistic_tspu":
						arm = DialArm{SNI: "sni3.example", Carrier: "direct"}
					case "heldout_evening_pq_and_frag_drop":
						arm = DialArm{SNI: "sni1.example", Carrier: "direct"}
					case "heldout_sni_ip_rst_needs_desync", "heldout_early_curtain_trap":
						arm = DialArm{SNI: "sni2.example", Carrier: "direct"}
					case "heldout_mid_session_rule_swap":
						if sess < 25 {
							arm = DialArm{SNI: "sni0.example", Carrier: "direct"}
						} else {
							arm = DialArm{SNI: "sni2.example", Carrier: "direct"}
						}
					default:
						arm = DialArm{SNI: "sni0.example", Carrier: "direct"}
					}
				}

				res := sc.Eval(sess, censoremu.ArmSpec{
					SNI:        arm.SNI,
					Carrier:    arm.Carrier,
					DesyncMode: arm.DesyncMode,
					OuterPQ:    arm.OuterPQ,
				}, envRng)
				sessionTTFB += res.TTFBMs

				// Feed observations into DialPolicy safety shield & DialBandit.
				attID := pol.NextAttemptID()
				if res.Success && !res.EarlyDrop60s {
					pol.Observe(DialEvent{
						Kind:       DialEventDialSuccess,
						AttemptID:  attID,
						SNI:        arm.SNI,
						DesyncMode: arm.DesyncMode,
						Carrier:    arm.Carrier,
						Candidates: snis,
					})
					bandit.Observe(dctx, arm, DialOutcome{Success: true, TTFBMs: res.TTFBMs, ExtraAttempts: att})
					sessionWon = true
					break
				}
				if res.EarlyDrop60s {
					// Early 16KB curtain within 60s forces reconnect!
					dec := pol.Observe(DialEvent{
						Kind:       DialEventEarlyCurtain,
						AttemptID:  attID,
						SNI:        arm.SNI,
						Carrier:    arm.Carrier,
						Candidates: snis,
						Curtain:    true,
						AckedBytes: 16384,
						RxBytes:    16384,
					})
					if dec.RotatedSNI {
						totalCooled++
					}
					bandit.Observe(dctx, arm, DialOutcome{Success: true, TTFBMs: res.TTFBMs, EarlyDrop60s: true})
					continue
				}
				if res.IsRST {
					dec := pol.Observe(DialEvent{
						Kind:       DialEventClientHelloRST,
						AttemptID:  attID,
						Phase:      reality.DialPhaseClientHelloSent,
						SNI:        arm.SNI,
						DesyncMode: arm.DesyncMode,
						Candidates: snis,
					})
					if dec.RotatedSNI {
						totalCooled++
					}
				} else {
					dec := pol.Observe(DialEvent{
						Kind:       DialEventDialTimeout,
						AttemptID:  attID,
						Phase:      reality.DialPhaseClientHelloSent,
						SNI:        arm.SNI,
						DesyncMode: arm.DesyncMode,
						Candidates: snis,
					})
					if dec.RotatedSNI {
						totalCooled++
					}
				}
				bandit.Observe(dctx, arm, DialOutcome{Success: false, TTFBMs: res.TTFBMs, ExtraAttempts: att})
			}

			if sessionWon {
				totalSuccess++
				scenOK++
				allAttempts = append(allAttempts, attempts)
				allTTFB = append(allTTFB, sessionTTFB)
			} else {
				allAttempts = append(allAttempts, maxAttemptsPerSession)
				allTTFB = append(allTTFB, sessionTTFB)
			}
		}
		perScen[sc.Name] = 100.0 * float64(scenOK) / float64(sessionsPerScenario)
	}

	sort.Ints(allAttempts)
	sort.Slice(allTTFB, func(i, j int) bool { return allTTFB[i] < allTTFB[j] })
	sumAtt := 0
	for _, a := range allAttempts {
		sumAtt += a
	}
	medAtt := float64(allAttempts[len(allAttempts)/2])
	p95 := allTTFB[int(float64(len(allTTFB)-1)*0.95)]

	return selectorBenchMetrics{
		Name:          selectorName,
		SuccessRate:   100.0 * float64(totalSuccess) / float64(totalSessions),
		MedianAtt:     medAtt,
		MeanAtt:       float64(sumAtt) / float64(len(allAttempts)),
		P95TTFBMs:     p95,
		CooledSNIs:    totalCooled,
		PerScenarioOK: perScen,
	}
}

// meanC4SelectorBenchmark averages the benchmark over consecutive seeds. One seed has 60 sessions
// per scenario, so a single lost session moves a scenario by 1.67 points: comparing selectors on
// one seed fails for about one seed in ten without any change in behavior.
func meanC4SelectorBenchmark(name string, firstSeed int64, seeds int) selectorBenchMetrics {
	mean := selectorBenchMetrics{Name: name, PerScenarioOK: make(map[string]float64)}
	var p95, cooled float64
	n := float64(seeds)
	for s := 0; s < seeds; s++ {
		m := runC4SelectorBenchmark(name, firstSeed+int64(s))
		mean.SuccessRate += m.SuccessRate / n
		mean.MedianAtt += m.MedianAtt / n
		mean.MeanAtt += m.MeanAtt / n
		p95 += float64(m.P95TTFBMs) / n
		cooled += float64(m.CooledSNIs) / n
		for scen, ok := range m.PerScenarioOK {
			mean.PerScenarioOK[scen] += ok / n
		}
	}
	mean.P95TTFBMs = int64(p95 + 0.5)
	mean.CooledSNIs = int(cooled + 0.5)
	return mean
}

func TestC4DialBanditHeldOutBenchmark(t *testing.T) {
	const (
		seed  int64 = 2026
		seeds       = 30
		// maxScenarioLoss is the tolerated per-scenario success gap in percentage points.
		maxScenarioLoss = 0.5
	)
	names := []string{"DialBandit", "DialPolicy", "Fixed", "Random", "Oracle"}
	results := make(map[string]selectorBenchMetrics, len(names))
	for _, n := range names {
		m := meanC4SelectorBenchmark(n, seed, seeds)
		results[n] = m
		t.Logf("%-11s | success=%6.2f%% | med_att=%.1f | mean_att=%.3f | p95_ttfb=%4dms | cooled=%3d | scen=%v",
			m.Name, m.SuccessRate, m.MedianAtt, m.MeanAtt, m.P95TTFBMs, m.CooledSNIs, m.PerScenarioOK)
	}

	b := results["DialBandit"]
	p := results["DialPolicy"]

	// Check §C4 acceptance criteria honestly!
	if b.P95TTFBMs > p.P95TTFBMs {
		t.Fatalf("C4 p95 TTFB regression: bandit=%dms > policy=%dms", b.P95TTFBMs, p.P95TTFBMs)
	}
	if b.CooledSNIs > p.CooledSNIs {
		t.Fatalf("C4 burned SNIs regression: bandit=%d > policy=%d", b.CooledSNIs, p.CooledSNIs)
	}
	for scen, pOK := range p.PerScenarioOK {
		if b.PerScenarioOK[scen] < pOK-maxScenarioLoss {
			t.Fatalf("C4 scenario %s success regression: bandit=%.2f%% < policy=%.2f%%", scen, b.PerScenarioOK[scen], pOK)
		}
	}
	if b.MeanAtt >= p.MeanAtt {
		t.Fatalf("C4 mean attempts did not improve: bandit=%.3f >= policy=%.3f", b.MeanAtt, p.MeanAtt)
	}
}
