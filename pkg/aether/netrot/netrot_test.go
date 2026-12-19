package netrot

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestIPv6PrefixInvariantsAndReservedIIDExclusion(t *testing.T) {
	// Reject non-/64 and IPv4 prefixes.
	badPrefixes := []string{
		"192.0.2.0/24",
		"2001:db8:1::/48",
		"2001:db8:1::1/128",
		"2001:db8:1::/56",
	}
	for _, s := range badPrefixes {
		p := netip.MustParsePrefix(s)
		if _, err := NewIPv6Rotator(RotatorConfig{Prefix: p, Mode: ModeRandomRFC4941}); !errors.Is(err, ErrInvalidPrefix64) {
			t.Fatalf("prefix %s: expected ErrInvalidPrefix64, got %v", s, err)
		}
	}

	// Deterministic mode requires a secret key.
	p64 := netip.MustParsePrefix("2001:db8:cafe:0042::/64")
	if _, err := NewIPv6Rotator(RotatorConfig{Prefix: p64, Mode: ModeDeterministicRFC7217}); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("expected ErrMissingSecretKey, got %v", err)
	}

	// Verify reserved IID detection directly.
	reservedCases := [][8]byte{
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // Subnet-Router Anycast
		{0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x80}, // RFC 2526 Subnet Anycast start
		{0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE}, // MIPv6 Home-Agents Anycast
		{0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, // RFC 2526 Subnet Anycast end
		{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, // All-ones reserved
		{0x02, 0x00, 0x5E, 0xFF, 0xFE, 0x00, 0x01, 0x02}, // IANA Ethernet / VRRP
		{0x00, 0x00, 0x5E, 0xFE, 0xC0, 0x00, 0x02, 0x01}, // ISATAP (u=0)
		{0x02, 0x00, 0x5E, 0xFE, 0xC0, 0x00, 0x02, 0x01}, // ISATAP (u=1)
	}
	for i, iid := range reservedCases {
		if !IsReservedIID(iid) {
			t.Fatalf("case %d (%x): expected IsReservedIID=true", i, iid)
		}
	}

	// Feed reserved candidate IIDs into RandReader followed by a valid IID;
	// GenerateRandom must skip the reserved candidates and return the valid one.
	var stream []byte
	stream = append(stream, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00) // all-zeros (after mask)
	stream = append(stream, 0x00, 0x00, 0x5E, 0xFE, 0x01, 0x02, 0x03, 0x04) // ISATAP
	stream = append(stream, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE) // becomes FCFF:.. (wait: FD &^ 0x03 = FC; let's test 0x03 + 0x00..00 -> all-zeros!)
	// Note: 0x03 &^ 0x03 == 0x00 -> all-zeros reserved! Let's prepend that explicitly.
	stream = append([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, stream[:16]...)
	stream = append(stream, 0xAB, 0xCD, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC) // valid (0xAB &^ 0x03 == 0xA8)

	rot, err := NewIPv6Rotator(RotatorConfig{
		Prefix:     p64,
		Mode:       ModeRandomRFC4941,
		RandReader: bytes.NewReader(stream),
	})
	if err != nil {
		t.Fatalf("NewIPv6Rotator: %v", err)
	}
	addr, err := rot.GenerateRandom()
	if err != nil {
		t.Fatalf("GenerateRandom: %v", err)
	}
	if !p64.Contains(addr) {
		t.Fatalf("generated addr %s outside prefix %s", addr, p64)
	}
	raw := addr.As16()
	var iid [8]byte
	copy(iid[:], raw[8:])
	if IsReservedIID(iid) {
		t.Fatalf("generated reserved IID: %x", iid)
	}
	if iid[0]&0x03 != 0 {
		t.Fatalf("expected u and g bits cleared, got first IID byte 0x%02x", iid[0])
	}
	want := netip.MustParseAddr("2001:db8:cafe:42:a8cd:1234:5678:9abc")
	if addr != want {
		t.Fatalf("got %s, want %s", addr, want)
	}
}

func TestZeroCollisions10000SessionIPv6Addresses(t *testing.T) {
	const count = 10000
	p64 := netip.MustParsePrefix("2001:db8:ae74:0001::/64")

	// 1. RFC 4941 Cryptographically Random Mode — 10,000 sessions, 0 collisions.
	randRot, err := NewIPv6Rotator(RotatorConfig{
		Prefix: p64,
		Mode:   ModeRandomRFC4941,
	})
	if err != nil {
		t.Fatalf("NewIPv6Rotator(random): %v", err)
	}
	seenRand := make(map[netip.Addr]struct{}, count)
	for i := 0; i < count; i++ {
		addr, err := randRot.GenerateSessionAddr(fmt.Sprintf("sess-rand-%d", i))
		if err != nil {
			t.Fatalf("GenerateRandom(%d): %v", i, err)
		}
		if !p64.Contains(addr) || !addr.Is6() || addr.Is4In6() {
			t.Fatalf("prefix invariant violated: addr=%s prefix=%s", addr, p64)
		}
		raw := addr.As16()
		var iid [8]byte
		copy(iid[:], raw[8:])
		if IsReservedIID(iid) {
			t.Fatalf("reserved IID generated at index %d: %s", i, addr)
		}
		if iid[0]&0x03 != 0 {
			t.Fatalf("u/g bits not cleared at index %d: %s", i, addr)
		}
		if _, dup := seenRand[addr]; dup {
			t.Fatalf("collision detected in random mode at index %d: %s", i, addr)
		}
		seenRand[addr] = struct{}{}
	}

	// 2. RFC 7217 Deterministic HMAC Mode — 10,000 sessions, 0 collisions + determinism check.
	detRot, err := NewIPv6Rotator(RotatorConfig{
		Prefix:        p64,
		Mode:          ModeDeterministicRFC7217,
		SecretKey:     []byte("aether-v6-rfc7217-super-secret-key-32b"),
		InterfaceName: "tun-aether0",
	})
	if err != nil {
		t.Fatalf("NewIPv6Rotator(deterministic): %v", err)
	}
	seenDet := make(map[netip.Addr]struct{}, count)
	for i := 0; i < count; i++ {
		sid := fmt.Sprintf("sess-det-%d", i)
		addr, err := detRot.GenerateSessionAddr(sid)
		if err != nil {
			t.Fatalf("GenerateDeterministic(%d): %v", i, err)
		}
		if !p64.Contains(addr) {
			t.Fatalf("deterministic addr %s outside prefix %s", addr, p64)
		}
		raw := addr.As16()
		var iid [8]byte
		copy(iid[:], raw[8:])
		if IsReservedIID(iid) || iid[0]&0x03 != 0 {
			t.Fatalf("RFC 7217 IID invariant violated: %s", addr)
		}
		if _, dup := seenDet[addr]; dup {
			t.Fatalf("collision detected in deterministic mode at index %d: %s", i, addr)
		}
		seenDet[addr] = struct{}{}
	}

	// Determinism & DAD counter separation verification.
	a1, _ := detRot.GenerateDeterministic("session-alpha", 0)
	a2, _ := detRot.GenerateDeterministic("session-alpha", 0)
	a3, _ := detRot.GenerateDeterministic("session-alpha", 1)
	if a1 != a2 {
		t.Fatalf("RFC 7217 not deterministic: %s != %s", a1, a2)
	}
	if a1 == a3 {
		t.Fatalf("RFC 7217 DAD counter increment should produce a distinct address: %s", a1)
	}
	t.Logf("Verified 0 collisions across %d RFC 4941 random + %d RFC 7217 deterministic IPv6 /64 session addresses", count, count)
}

func TestSpotPoolGracefulPreExpiryAndPreemptionHandover(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var callbackEvents []HandoverEvent

	cfg := DefaultPoolConfig()
	cfg.PreExpiryHandoverWindow = 5 * time.Minute
	cfg.HandoverCallback = func(ev HandoverEvent) {
		callbackEvents = append(callbackEvents, ev)
	}
	pool := NewSpotPool(cfg)

	p1 := netip.MustParsePrefix("2001:db8:1001:0001::/64")
	p2 := netip.MustParsePrefix("2001:db8:1002:0001::/64")
	p3 := netip.MustParsePrefix("2001:db8:1003:0001::/64")

	instances := []SpotInstanceConfig{
		{ID: "spot-eu-1", Provider: "hetzner", Region: "fsn1", ASN: 24940, Prefix64: p1, Mode: ModeRandomRFC4941, CreatedAt: base, ExpiresAt: base.Add(30 * time.Minute)},
		{ID: "spot-eu-2", Provider: "aws-spot", Region: "eu-central-1", ASN: 16509, Prefix64: p2, Mode: ModeRandomRFC4941, CreatedAt: base, ExpiresAt: base.Add(60 * time.Minute)},
		{ID: "spot-us-1", Provider: "gcp-spot", Region: "us-east1", ASN: 15169, Prefix64: p3, Mode: ModeRandomRFC4941, CreatedAt: base, ExpiresAt: base.Add(90 * time.Minute)},
	}
	for _, ic := range instances {
		if err := pool.RegisterInstance(ic); err != nil {
			t.Fatalf("RegisterInstance(%s): %v", ic.ID, err)
		}
	}

	// Allocate 6 sessions balanced across the 3 healthy spot instances.
	for i := 0; i < 6; i++ {
		ep, instID, err := pool.AllocateSession(fmt.Sprintf("user-sess-%d", i), base)
		if err != nil {
			t.Fatalf("AllocateSession(%d): %v", i, err)
		}
		if !ep.Prefix.Contains(ep.Addr) {
			t.Fatalf("session %d addr %s not in prefix %s", i, ep.Addr, ep.Prefix)
		}
		if instID == "" {
			t.Fatalf("empty instance ID")
		}
	}

	// Advance to T+27m: spot-eu-1 has 3m remaining (inside 5m pre-expiry handover window).
	tPreExpiry := base.Add(27 * time.Minute)
	events, err := pool.EvaluateChurn(tPreExpiry)
	if err != nil {
		t.Fatalf("EvaluateChurn(pre-expiry): %v", err)
	}
	if len(events) == 0 {
		t.Fatalf("expected graceful pre-expiry handover events for spot-eu-1")
	}
	for _, ev := range events {
		if ev.FromInstanceID != "spot-eu-1" || ev.ToInstanceID == "spot-eu-1" {
			t.Fatalf("unexpected handover endpoints: %+v", ev)
		}
		if ev.Reason != "pre-expiry" || ev.TimeRemaining != 3*time.Minute {
			t.Fatalf("unexpected pre-expiry handover metadata: %+v", ev)
		}
		if ev.OldAddr == ev.NewAddr {
			t.Fatalf("handover must allocate a fresh ephemeral IPv6 address")
		}
	}
	snap1, _ := pool.InstanceSnapshot("spot-eu-1")
	if snap1.State != SpotDraining {
		t.Fatalf("expected spot-eu-1 to be draining, got %v", snap1.State)
	}

	// Simulate cloud 2-minute preemption notice on spot-eu-2 at T+28m.
	tPreempt := base.Add(28 * time.Minute)
	if err := pool.MarkPreemptionNotice("spot-eu-2", tPreempt.Add(2*time.Minute)); err != nil {
		t.Fatalf("MarkPreemptionNotice: %v", err)
	}
	preemptEvents, err := pool.EvaluateChurn(tPreempt)
	if err != nil {
		t.Fatalf("EvaluateChurn(preemption): %v", err)
	}
	if len(preemptEvents) == 0 {
		t.Fatalf("expected preemption handover events for spot-eu-2")
	}
	for _, ev := range preemptEvents {
		if ev.FromInstanceID != "spot-eu-2" || ev.ToInstanceID != "spot-us-1" || ev.Reason != "preemption-notice" {
			t.Fatalf("unexpected preemption handover event: %+v", ev)
		}
		if !p3.Contains(ev.NewAddr) {
			t.Fatalf("migrated addr %s should belong to spot-us-1 prefix %s", ev.NewAddr, p3)
		}
	}

	// Verify all 6 sessions now sit cleanly on spot-us-1 before spot-eu-1/2 terminate.
	for i := 0; i < 6; i++ {
		ep, instID, ok := pool.SessionEndpoint(fmt.Sprintf("user-sess-%d", i))
		if !ok || instID != "spot-us-1" || !p3.Contains(ep.Addr) {
			t.Fatalf("session %d not migrated cleanly: ok=%v inst=%s addr=%s", i, ok, instID, ep.Addr)
		}
	}

	// Advance past T+31m: both spot-eu-1 and spot-eu-2 retire cleanly.
	if _, err := pool.EvaluateChurn(base.Add(31 * time.Minute)); err != nil {
		t.Fatalf("EvaluateChurn(post-expiry): %v", err)
	}
	stats := pool.Stats()
	if stats.HealthyInstances != 1 || stats.RetiredCount != 2 || stats.ActiveSessions != 6 {
		t.Fatalf("unexpected pool stats after retirement: %+v", stats)
	}
	if len(callbackEvents) != len(events)+len(preemptEvents) {
		t.Fatalf("handover callback mismatch: got %d, want %d", len(callbackEvents), len(events)+len(preemptEvents))
	}

	// Register a fresh spot instance, simulate consecutive probe failures on spot-us-1,
	// and verify automatic unhealthy failover.
	p4 := netip.MustParsePrefix("2001:db8:1004:0001::/64")
	if err := pool.RegisterInstance(SpotInstanceConfig{
		ID: "spot-jp-1", Provider: "vultr", Region: "nrt", ASN: 20473,
		Prefix64: p4, Mode: ModeRandomRFC4941, CreatedAt: base.Add(32 * time.Minute), ExpiresAt: base.Add(120 * time.Minute),
	}); err != nil {
		t.Fatalf("RegisterInstance(spot-jp-1): %v", err)
	}
	for i := 0; i < cfg.MaxConsecutiveFailures; i++ {
		if err := pool.RecordProbe("spot-us-1", false, 0, base.Add(33*time.Minute)); err != nil {
			t.Fatalf("RecordProbe(%d): %v", i, err)
		}
	}
	unhealthyEvents, err := pool.EvaluateChurn(base.Add(33 * time.Minute))
	if err != nil {
		t.Fatalf("EvaluateChurn(unhealthy): %v", err)
	}
	if len(unhealthyEvents) != 6 {
		t.Fatalf("expected 6 unhealthy failover events, got %d", len(unhealthyEvents))
	}
	for _, ev := range unhealthyEvents {
		if ev.FromInstanceID != "spot-us-1" || ev.ToInstanceID != "spot-jp-1" || ev.Reason != "unhealthy" || !p4.Contains(ev.NewAddr) {
			t.Fatalf("unexpected unhealthy failover event: %+v", ev)
		}
	}
	t.Logf("Verified graceful pre-expiry (%d sessions) + preemption (%d sessions) + unhealthy (%d sessions) handovers across spot pool",
		len(events), len(preemptEvents), len(unhealthyEvents))
}

func TestCensorshipGranularityClassification(t *testing.T) {
	clf := NewGranularityClassifier(DefaultClassifierConfig())
	now := time.Now().UTC()

	target := netip.MustParseAddr("2001:db8:4800:0001::1001")
	sib128 := []netip.Addr{
		netip.MustParseAddr("2001:db8:4800:0001::2002"),
		netip.MustParseAddr("2001:db8:4800:0001::3003"),
		netip.MustParseAddr("2001:db8:4800:0001::4004"),
		netip.MustParseAddr("2001:db8:4800:0001::5005"),
	}
	sib64 := []netip.Addr{
		netip.MustParseAddr("2001:db8:4800:0002::1111"),
		netip.MustParseAddr("2001:db8:4800:0003::2222"),
		netip.MustParseAddr("2001:db8:4800:0004::3333"),
		netip.MustParseAddr("2001:db8:4800:0005::4444"),
	}
	ext48 := []netip.Addr{
		netip.MustParseAddr("2001:db8:9999:0001::aaaa"),
		netip.MustParseAddr("2001:db8:9999:0002::bbbb"),
		netip.MustParseAddr("2001:db8:8888:0001::cccc"),
		netip.MustParseAddr("2001:db8:7777:0001::dddd"),
	}

	makeProbes := func(targetOK, sib128OK, sib64OK, ext48OK bool) []ProbeObservation {
		var obs []ProbeObservation
		for i := 0; i < 5; i++ {
			obs = append(obs, ProbeObservation{Addr: target, Success: targetOK, Timestamp: now})
		}
		for _, a := range sib128 {
			obs = append(obs, ProbeObservation{Addr: a, Success: sib128OK, Timestamp: now})
		}
		for _, a := range sib64 {
			obs = append(obs, ProbeObservation{Addr: a, Success: sib64OK, Timestamp: now})
		}
		for _, a := range ext48 {
			obs = append(obs, ProbeObservation{Addr: a, Success: ext48OK, Timestamp: now})
		}
		return obs
	}

	tests := []struct {
		name     string
		obs      []ProbeObservation
		wantGran CensorshipGranularity
		wantAct  MitigationAction
	}{
		{
			name:     "CleanNoBlock",
			obs:      makeProbes(true, true, true, true),
			wantGran: GranularityNone,
			wantAct:  ActionNone,
		},
		{
			name:     "SingleHostBlock128",
			obs:      makeProbes(false, true, true, true),
			wantGran: Granularity128,
			wantAct:  ActionRotateIID,
		},
		{
			name:     "SubnetBlock64",
			obs:      makeProbes(false, false, true, true),
			wantGran: Granularity64,
			wantAct:  ActionSwitchSubnet64,
		},
		{
			name:     "AllocationBlock48",
			obs:      makeProbes(false, false, false, true),
			wantGran: Granularity48,
			wantAct:  ActionMigratePrefix48,
		},
		{
			name:     "LocalOutageGuard",
			obs:      makeProbes(false, false, false, false),
			wantGran: GranularityUncertain,
			wantAct:  ActionNone,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := clf.Classify(target, tc.obs)
			if rep.Granularity != tc.wantGran {
				t.Fatalf("granularity = %v, want %v (reason: %s)", rep.Granularity, tc.wantGran, rep.Reason)
			}
			if rep.Action != tc.wantAct {
				t.Fatalf("action = %v, want %v (reason: %s)", rep.Action, tc.wantAct, rep.Reason)
			}
			t.Logf("%s -> granularity=%s action=%s confidence=%.3f (%s)",
				tc.name, rep.Granularity, rep.Action, rep.Confidence, rep.Reason)
		})
	}
}
