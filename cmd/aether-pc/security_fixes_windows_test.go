//go:build windows

package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	lastParams        wfpKillSwitchParams
	lastSpecs         []wfpFilterSpec
}

func (m *mockWFPBackend) Apply(params wfpKillSwitchParams, specs []wfpFilterSpec) error {
	m.applyCalls++
	m.lastParams = params
	m.lastSpecs = append([]wfpFilterSpec(nil), specs...)
	return nil
}

func (m *mockWFPBackend) Disarm() error {
	m.disarmCalls++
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
