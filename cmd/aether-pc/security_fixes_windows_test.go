//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/windows"

	"proto-lab/pkg/aether/core"
)

func TestWindowsDPAPISealUnsealAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aether-config.json")

	// 1. Write legacy plaintext JSON (simulating existing dist/aether-config.json).
	legacy := core.Config{
		Name:       "Legacy",
		ServerHost: "203.0.113.10",
		TCPPort:    443,
		PSK:        "legacy-plain-psk-0123456789abcdef",
		ExitPSK:    "legacy-exit-psk-fedcba9876543210",
		MailPass:   "legacy-mail-pass-12345",
		SocksAddr:  "127.0.0.1:10808",
		HTTPAddr:   "127.0.0.1:10809",
		Endpoints: []core.EndpointConfig{
			{
				ServerHost: "203.0.113.11",
				PSK:        "ep-plain-psk-secret",
				ExitPSK:    "ep-plain-exit-psk",
			},
		},
	}
	plainJSON, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := os.WriteFile(cfgPath, plainJSON, 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	// 2. newAppState + loadConfig() loads legacy plaintext AND transparently re-saves sealed with DPAPI!
	app := newAppState(cfgPath, core.NewClientEngine())
	t.Cleanup(func() { app.Shutdown() })
	app.loadConfig()
	got := app.Config()
	if got.PSK != legacy.PSK || got.ExitPSK != legacy.ExitPSK || got.MailPass != legacy.MailPass {
		t.Fatalf("unsealed top-level secrets mismatch: got psk=%q exit=%q mail=%q", got.PSK, got.ExitPSK, got.MailPass)
	}
	if len(got.Endpoints) != 1 || got.Endpoints[0].PSK != "ep-plain-psk-secret" || got.Endpoints[0].ExitPSK != "ep-plain-exit-psk" {
		t.Fatalf("unsealed endpoint secrets mismatch: %+v", got.Endpoints)
	}

	// 3. Raw file on disk MUST now contain dpapi:v1: ciphertext and ZERO plaintext secrets!
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	diskStr := string(onDisk)
	for _, secret := range []string{legacy.PSK, legacy.ExitPSK, legacy.MailPass, "ep-plain-psk-secret", "ep-plain-exit-psk"} {
		if strings.Contains(diskStr, secret) {
			t.Fatalf("CL-05 regression: plaintext secret %q remained on disk after DPAPI migration", secret)
		}
	}
	if !strings.Contains(diskStr, dpapiSecretPrefix) {
		t.Fatalf("expected %q DPAPI prefix in migrated config file", dpapiSecretPrefix)
	}

	// 4. Reloading sealed file recovers all secrets identically.
	app2 := newAppState(cfgPath, core.NewClientEngine())
	t.Cleanup(func() { app2.Shutdown() })
	app2.loadConfig()
	got2 := app2.Config()
	if got2.PSK != legacy.PSK || got2.ExitPSK != legacy.ExitPSK || got2.MailPass != legacy.MailPass {
		t.Fatalf("reloaded DPAPI secrets mismatch")
	}
}

func TestWindowsOwnerOnlyProtectedDACL(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "private.json")
	if err := writeFileAtomic(target, []byte(`{"secret":true}`), 0o600); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}

	sd, err := windows.GetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("CL-05 regression: expected SE_DACL_PROTECTED on %s (control=0x%x)", target, ctrl)
	}
	if ctrl&windows.SE_DACL_PRESENT == 0 {
		t.Fatalf("CL-05 regression: expected SE_DACL_PRESENT on %s", target)
	}
}

type mockWFPBackend struct {
	applyCalls        int
	disarmCalls       int
	clearPersistCalls int
	applyErr          error
	disarmErr         error
	lastParams        wfpKillSwitchParams
	lastSpecs         []wfpFilterSpec
}

func (m *mockWFPBackend) Apply(params wfpKillSwitchParams, specs []wfpFilterSpec) error {
	m.applyCalls++
	if m.applyErr != nil {
		return m.applyErr
	}
	m.lastParams = params
	m.lastSpecs = append([]wfpFilterSpec(nil), specs...)
	return nil
}

func (m *mockWFPBackend) Disarm() error {
	m.disarmCalls++
	if m.disarmErr != nil {
		return m.disarmErr
	}
	m.lastSpecs = nil
	return nil
}

func (m *mockWFPBackend) ClearPersistent() error {
	m.clearPersistCalls++
	m.lastSpecs = nil
	return nil
}

func TestWindowsWFPKillSwitchPlanAndLifecycle(t *testing.T) {
	// 1. Verify buildKillSwitchPlan creates real default-deny BLOCK rules + scoped PERMIT rules.
	srvAddrs := []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::1")}
	params := wfpKillSwitchParams{
		Persistent:  true,
		TunLUID:     0x0006000000001234,
		AllowIPv6:   true,
		ServerAddrs: srvAddrs,
	}
	plan := buildKillSwitchPlan(params)
	hasKind := func(specs []wfpFilterSpec, k wfpRuleKind) bool {
		for _, s := range specs {
			if s.Kind == k {
				return true
			}
		}
		return false
	}
	for _, want := range []wfpRuleKind{
		wfpRulePermitLoopbackV4,
		wfpRulePermitLoopbackV6,
		wfpRulePermitDHCPV4,
		wfpRulePermitDHCPV6,
		wfpRulePermitICMPv6,
		wfpRuleBlockSelfPort53V4,
		wfpRuleBlockSelfPort53V6,
		wfpRulePermitSelfAppV4,
		wfpRulePermitSelfAppV6,
		wfpRulePermitServerIPv4,
		wfpRulePermitServerIPv6,
		wfpRulePermitTunLUIDV4,
		wfpRulePermitTunLUIDV6,
		wfpRuleDefaultDenyConnect4,
		wfpRuleDefaultDenyConnect6,
		wfpRuleDefaultDenyRecv4,
		wfpRuleDefaultDenyRecv6,
	} {
		if !hasKind(plan, want) {
			t.Fatalf("CL-02 regression: buildKillSwitchPlan missing required rule %q", want)
		}
	}

	// 2. Verify reconnect lifecycle holds kill switch armed across TUN swap (zero fail-open gap, CL-02).
	be := &mockWFPBackend{}
	ks := &wfpKillSwitch{backend: be, persistent: true}
	if err := ks.ArmOrUpdate(params.TunLUID, true, srvAddrs); err != nil {
		t.Fatalf("ArmOrUpdate: %v", err)
	}
	if !ks.Armed() || !be.lastParams.Persistent || be.applyCalls != 1 {
		t.Fatalf("expected armed persistent kill switch after ArmOrUpdate")
	}
	// HoldAcrossReconnect strips old TUN LUID (TunLUID=0) while keeping default-deny + server/app permits ARMED!
	if err := ks.HoldAcrossReconnect(srvAddrs); err != nil {
		t.Fatalf("HoldAcrossReconnect: %v", err)
	}
	if !ks.Armed() || be.disarmCalls != 0 {
		t.Fatalf("CL-02 regression: HoldAcrossReconnect disarmed WFP kill switch!")
	}
	if hasKind(be.lastSpecs, wfpRulePermitTunLUIDV4) || hasKind(be.lastSpecs, wfpRulePermitTunLUIDV6) {
		t.Fatal("HoldAcrossReconnect must not keep stale old WinTun LUID permit")
	}
	if !hasKind(be.lastSpecs, wfpRuleDefaultDenyConnect4) || !hasKind(be.lastSpecs, wfpRuleDefaultDenyConnect6) {
		t.Fatal("HoldAcrossReconnect must keep default-deny V4/V6 block rules active")
	}
	// Disarm cleanly removes filters.
	if err := ks.Disarm(); err != nil {
		t.Fatalf("Disarm: %v", err)
	}
	if ks.Armed() || be.disarmCalls != 1 {
		t.Fatalf("expected Disarm to disarm kill switch cleanly")
	}
}

func TestWindowsSysProxyLoopbackPACWPADAndTamperedBackup(t *testing.T) {
	orig := sysProxyRegState{
		ProxyEnable:      0,
		HasProxyEnable:   true,
		AutoConfigURL:    "http://wpad.corp.local/proxy.pac",
		HasAutoConfigURL: true,
		AutoDetect:       1,
		HasAutoDetect:    true,
	}
	store := &mockSysProxyStore{state: orig}
	backupPath := filepath.Join(t.TempDir(), "sysproxy_backup.json")

	// 1. CL-03: Reject non-loopback proxy address before touching WinINET settings.
	if err := setSystemProxyWithStore(store, true, "203.0.113.5:8080", backupPath); err == nil {
		t.Fatal("CL-03 regression: setSystemProxyWithStore accepted non-loopback proxy address")
	}

	// 2. CL-16: Enable backs up & clears AutoConfigURL / AutoDetect and includes [::1] + 169.254.* in override.
	if err := setSystemProxyWithStore(store, true, "127.0.0.1:10809", backupPath); err != nil {
		t.Fatalf("enable sysproxy failed: %v", err)
	}
	if store.state.HasAutoConfigURL || store.state.AutoConfigURL != "" || store.state.AutoDetect != 0 {
		t.Fatalf("CL-16 regression: PAC/WPAD not cleared on enable: %+v", store.state)
	}
	if !strings.Contains(store.state.ProxyOverride, "[::1]") || !strings.Contains(store.state.ProxyOverride, "169.254.*") {
		t.Fatalf("CL-16 regression: missing [::1] or 169.254.* in ProxyOverride: %q", store.state.ProxyOverride)
	}

	// 3. CL-16: Disable restores original AutoConfigURL and AutoDetect cleanly.
	if err := setSystemProxyWithStore(store, false, "", backupPath); err != nil {
		t.Fatalf("disable sysproxy failed: %v", err)
	}
	if store.state != orig {
		t.Fatalf("CL-16 regression: PAC/WPAD not restored on disable: got %+v want %+v", store.state, orig)
	}

	// 4. CL-03: Tampered backup with hostile file:// PAC URL or control chars MUST be rejected on crash recovery!
	tampered := sysProxyBackupFile{
		AppliedProxyServer: "127.0.0.1:10809",
		Original: sysProxyRegState{
			ProxyEnable:      1,
			HasProxyEnable:   true,
			ProxyServer:      "evil.attacker:8080\r\ninjected",
			HasProxyServer:   true,
			AutoConfigURL:    "file:///C:/evil.pac",
			HasAutoConfigURL: true,
		},
	}
	raw, _ := json.Marshal(tampered)
	_ = os.WriteFile(backupPath, raw, 0o600)
	store2 := &mockSysProxyStore{
		state: sysProxyRegState{
			ProxyEnable:    1,
			HasProxyEnable: true,
			ProxyServer:    "127.0.0.1:10809",
			HasProxyServer: true,
		},
	}
	recovered, _, err := recoverStaleSystemProxyWithStore(store2, backupPath, "127.0.0.1:10809")
	if err != nil {
		t.Fatalf("recoverStaleSystemProxyWithStore returned unexpected error: %v", err)
	}
	if !recovered || store2.state.ProxyEnable != 0 || store2.state.AutoConfigURL != "" || strings.Contains(store2.state.ProxyServer, "evil") {
		t.Fatalf("CL-03 regression: tampered backup was not safely neutralized: recovered=%v state=%+v", recovered, store2.state)
	}
}

func TestWindowsClipboardSensitiveFormatRegistration(t *testing.T) {
	if registerClipboardFormat("CanIncludeInClipboardHistory") == 0 {
		t.Fatal("RegisterClipboardFormatW failed for CanIncludeInClipboardHistory")
	}
	if registerClipboardFormat("ExcludeClipboardContentFromMonitorProcessing") == 0 {
		t.Fatal("RegisterClipboardFormatW failed for ExcludeClipboardContentFromMonitorProcessing")
	}
}

func TestCycle2WindowsWFPScopingAndSelfAppOutboundOnly(t *testing.T) {
	// CL-02 partial: buildWinTunOptions disables sing-tun's 0xFFFF StrictRoute when cfg.StrictMode=true
	// so Aether's 0xFFFE self-port-53 block is never shadowed.
	excl := &tunRouteExclusions{}
	optsStrict := buildWinTunOptions(core.Config{StrictMode: true}, excl, nil, nil)
	if optsStrict.StrictRoute {
		t.Fatal("CL-02 regression: StrictRoute must be false in sing-tun options when StrictMode=true")
	}
	optsNormal := buildWinTunOptions(core.Config{StrictMode: false}, excl, nil, nil)
	if !optsNormal.StrictRoute {
		t.Fatal("StrictRoute must remain true in sing-tun options when StrictMode=false")
	}

	// R2-CO-01 + R2-CO-06: IPv4-only StrictMode plan omits DHCPv6, ICMPv6, and SelfAppV6,
	// scopes DHCPv4 strictly to local port 68 -> remote port 67 + 255.255.255.255/32 + valid private LAN only,
	// and NEVER installs PermitSelfApp on ALE_AUTH_RECV_ACCEPT!
	v4OnlyPlan := buildKillSwitchPlan(wfpKillSwitchParams{
		TunLUID:     0x1234,
		AllowIPv6:   false,
		ServerAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
		LocalSubnets4: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("8.8.8.0/24"),  // public Internet MUST be rejected!
			netip.MustParsePrefix("0.0.0.0/0"),   // catch-all MUST be rejected!
			netip.MustParsePrefix("10.0.0.0/8"),  // too broad (< /16) MUST be rejected!
		},
	})
	dhcp4Prefixes := make(map[string]bool)
	for _, sp := range v4OnlyPlan {
		switch sp.Kind {
		case wfpRulePermitDHCPV4:
			if sp.LocalPort != 68 || sp.RemotePort != 67 {
				t.Fatalf("R2-CO-01 regression: DHCPv4 rule missing 68->67 port scoping: %+v", sp)
			}
			if !sp.RemotePrefix.IsValid() {
				t.Fatalf("R2-CO-01 regression: DHCPv4 rule missing RemotePrefix: %+v", sp)
			}
			dhcp4Prefixes[sp.RemotePrefix.String()] = true
		case wfpRulePermitDHCPV6, wfpRulePermitICMPv6, wfpRulePermitSelfAppV6:
			t.Fatalf("R2-CO-01/06 regression: IPv6 rule %q emitted when AllowIPv6=false and no IPv6 server", sp.Kind)
		case wfpRulePermitSelfAppV4:
			if sp.Layer == wfpLayerALEAuthRecvAcceptV4 || sp.Layer == wfpLayerALEAuthRecvAcceptV6 {
				t.Fatalf("R2-CO-06 regression: PermitSelfApp must NEVER be installed on ALE_AUTH_RECV_ACCEPT")
			}
		}
	}
	if !dhcp4Prefixes["255.255.255.255/32"] || !dhcp4Prefixes["192.168.1.0/24"] || len(dhcp4Prefixes) != 2 {
		t.Fatalf("R2-CO-01 regression: unexpected DHCPv4 allowed prefixes: %v", dhcp4Prefixes)
	}

	// Dual-stack plan: verify DHCPv6 and ICMPv6 NDP are strictly link-local scoped & NDP types 133..137 only!
	v6Plan := buildKillSwitchPlan(wfpKillSwitchParams{
		TunLUID:     0x1234,
		AllowIPv6:   true,
		ServerAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
	})
	icmpPrefixes := make(map[string]bool)
	dhcp6Prefixes := make(map[string]bool)
	for _, sp := range v6Plan {
		switch sp.Kind {
		case wfpRulePermitDHCPV6:
			if sp.LocalPort != 546 || sp.RemotePort != 547 || !sp.RemotePrefix.IsValid() {
				t.Fatalf("R2-CO-01 regression: unscoped DHCPv6 rule: %+v", sp)
			}
			dhcp6Prefixes[sp.RemotePrefix.String()] = true
		case wfpRulePermitICMPv6:
			if sp.ICMPTypeMin != 133 || sp.ICMPTypeMax != 137 || !sp.RemotePrefix.IsValid() {
				t.Fatalf("R2-CO-01 regression: unscoped ICMPv6 rule: %+v", sp)
			}
			icmpPrefixes[sp.RemotePrefix.String()] = true
		case wfpRulePermitSelfAppV4, wfpRulePermitSelfAppV6:
			if sp.Layer == wfpLayerALEAuthRecvAcceptV4 || sp.Layer == wfpLayerALEAuthRecvAcceptV6 {
				t.Fatalf("R2-CO-06 regression: PermitSelfApp on inbound ALE_AUTH_RECV_ACCEPT: %+v", sp)
			}
		}
	}
	if !dhcp6Prefixes["ff02::1:2/128"] || !dhcp6Prefixes["fe80::/10"] || len(dhcp6Prefixes) != 2 {
		t.Fatalf("R2-CO-01 regression: unexpected DHCPv6 prefixes: %v", dhcp6Prefixes)
	}
	if !icmpPrefixes["fe80::/10"] || !icmpPrefixes["ff02::/16"] || len(icmpPrefixes) != 2 {
		t.Fatalf("R2-CO-01 regression: unexpected ICMPv6 NDP prefixes: %v", icmpPrefixes)
	}
}

func TestCycle2StrictModeReconnectFailClosedAndPersistentDisarmError(t *testing.T) {
	// R2-CO-02: If StrictMode kill switch was already armed (wasArmed=true), LUID=0 or ArmOrUpdate error
	// MUST call stopLocked(true) and keep the kill switch ARMED (fail closed, NEVER Disarm!).
	be := &mockWFPBackend{}
	tm := newTunManager(nil)
	tm.killSwitch = &wfpKillSwitch{backend: be, persistent: false}
	srv := []netip.Addr{netip.MustParseAddr("203.0.113.10")}
	if err := tm.killSwitch.ArmOrUpdate(0x9999, false, srv); err != nil {
		t.Fatalf("initial ArmOrUpdate: %v", err)
	}
	if err := tm.killSwitch.HoldAcrossReconnect(srv); err != nil {
		t.Fatalf("HoldAcrossReconnect: %v", err)
	}
	tm.resolveTunLUIDFn = func(tun.Tun, string) uint64 { return 0 }
	err := tm.finalizeStrictModeKillSwitchLocked(core.Config{StrictMode: true}, nil, false, srv, nil, true)
	if !errors.Is(err, ErrStrictModeWFPFailed) {
		t.Fatalf("expected ErrStrictModeWFPFailed on LUID=0, got %v", err)
	}
	if !tm.killSwitch.Armed() || be.disarmCalls != 0 {
		t.Fatalf("R2-CO-02 regression: StrictMode reconnect LUID=0 disarmed kill switch! armed=%v disarmCalls=%d",
			tm.killSwitch.Armed(), be.disarmCalls)
	}

	// Same on transient ArmOrUpdate error during reconnect:
	tm.resolveTunLUIDFn = func(tun.Tun, string) uint64 { return 0x8888 }
	be.applyErr = errors.New("FWP_E_TIMEOUT")
	err = tm.finalizeStrictModeKillSwitchLocked(core.Config{StrictMode: true}, nil, false, srv, nil, true)
	if !errors.Is(err, ErrStrictModeWFPFailed) {
		t.Fatalf("expected ErrStrictModeWFPFailed on ArmOrUpdate error, got %v", err)
	}
	if !tm.killSwitch.Armed() || be.disarmCalls != 0 {
		t.Fatalf("R2-CO-02 regression: StrictMode reconnect ArmOrUpdate error disarmed kill switch! armed=%v disarmCalls=%d",
			tm.killSwitch.Armed(), be.disarmCalls)
	}

	// R2-CO-07: Persistent Disarm error MUST be propagated AND keep ks.Armed() == true!
	bePersist := &mockWFPBackend{disarmErr: errors.New("FwpmTransactionBegin0: FWP_E_TIMEOUT")}
	ksPersist := &wfpKillSwitch{backend: bePersist, persistent: true}
	if err := ksPersist.ArmOrUpdate(0x1111, false, srv); err != nil {
		t.Fatalf("ArmOrUpdate persistent: %v", err)
	}
	if err := ksPersist.Disarm(); err == nil {
		t.Fatal("R2-CO-07 regression: Disarm returned nil despite backend failure")
	}
	if !ksPersist.Armed() {
		t.Fatal("R2-CO-07 regression: persistent ks.Armed() became false despite failed Disarm!")
	}
}

func TestCycle2EnsurePrivateDirPreExistingAndSysProxyDPAPISeal(t *testing.T) {
	// R2-CO-08 part 1: ensurePrivateDir MUST apply SE_DACL_PROTECTED even on pre-existing directories!
	preExisting := filepath.Join(t.TempDir(), "existing-aether-dir")
	if err := os.MkdirAll(preExisting, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := ensurePrivateDir(preExisting); err != nil {
		t.Fatalf("ensurePrivateDir: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(preExisting, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("R2-CO-08 regression: ensurePrivateDir skipped SE_DACL_PROTECTED on pre-existing dir (ctrl=0x%x)", ctrl)
	}

	// R2-CO-08 part 2: Planted unauthenticated plaintext sysproxy_backup.json MUST be rejected
	// even when victim currently has ProxyEnable == 0 and syntax is otherwise valid!
	backupPath := filepath.Join(preExisting, "sysproxy_backup.json")
	planted := sysProxyBackupFile{
		AppliedProxyServer: "127.0.0.1:10809",
		Original: sysProxyRegState{
			ProxyEnable:      1,
			HasProxyEnable:   true,
			ProxyServer:      "attacker.example:8080",
			HasProxyServer:   true,
			AutoConfigURL:    "https://attacker.example/evil.pac",
			HasAutoConfigURL: true,
		},
	}
	raw, _ := json.Marshal(planted)
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		t.Fatalf("write planted backup: %v", err)
	}
	victimStore := &mockSysProxyStore{
		state: sysProxyRegState{ProxyEnable: 0, HasProxyEnable: true},
	}
	recovered, _, err := recoverStaleSystemProxyWithStore(victimStore, backupPath, "127.0.0.1:10809")
	if err != nil {
		t.Fatalf("recoverStaleSystemProxyWithStore unexpected err: %v", err)
	}
	if recovered || victimStore.state.ProxyEnable != 0 || victimStore.state.ProxyServer != "" || victimStore.state.AutoConfigURL != "" {
		t.Fatalf("R2-CO-08 regression: planted plaintext backup hijacked victim WinINET! recovered=%v state=%+v",
			recovered, victimStore.state)
	}
	if _, serr := os.Stat(backupPath); !os.IsNotExist(serr) {
		t.Fatal("expected rejected untrusted backup file to be deleted")
	}

	// R2-CO-08 part 3: Legitimate DPAPI-sealed backup restores cleanly, while bit-flipped ciphertext is rejected!
	legitOrig := sysProxyRegState{
		ProxyEnable:      1,
		HasProxyEnable:   true,
		ProxyServer:      "corp.local:3128",
		HasProxyServer:   true,
		AutoConfigURL:    "https://corp.local/proxy.pac",
		HasAutoConfigURL: true,
	}
	store := &mockSysProxyStore{state: legitOrig}
	if err := setSystemProxyWithStore(store, true, "127.0.0.1:10809", backupPath); err != nil {
		t.Fatalf("enable sysproxy: %v", err)
	}
	onDisk, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if strings.Contains(string(onDisk), "corp.local") || !strings.Contains(string(onDisk), dpapiSecretPrefix) {
		t.Fatalf("R2-CO-08 regression: sysproxy_backup.json is not DPAPI-sealed: %s", string(onDisk))
	}
	// Flip a byte inside sealed payload -> must reject!
	var env sealedSysProxyBackupFile
	if err := json.Unmarshal(onDisk, &env); err != nil {
		t.Fatalf("unmarshal env: %v", err)
	}
	tamperedBytes := []byte(env.Sealed)
	tamperedBytes[len(tamperedBytes)-3] ^= 0x01
	env.Sealed = string(tamperedBytes)
	badJSON, _ := json.Marshal(env)
	_ = os.WriteFile(backupPath, badJSON, 0o600)
	if _, lerr := loadSysProxyBackup(backupPath); lerr == nil {
		t.Fatal("R2-CO-08 regression: bit-flipped DPAPI sysproxy_backup.json passed verification!")
	}
}
