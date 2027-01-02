//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/windows"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/netutil"
)

// isElevatedFn is overridable in unit tests so non-admin error handling is verified deterministically
// regardless of whether the test process runs elevated.
var isElevatedFn = isProcessElevatedWindows

func isProcessElevatedWindows() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func windowsSystem32Dir() string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		return sysDir
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		return filepath.Join(root, "System32")
	}
	return `C:\Windows\System32`
}

// findWintunDLL checks whether an external wintun.dll exists next to the executable or in System32.
//
// Packaging note (P1-2 / sing-tun@5db8792):
//   - sing-tun > v0.9.6 removes in-memory memmod DLL loading and strictly requires a signed external
//     wintun.dll beside aether-pc.exe (or in System32).
//   - While go.mod stays pinned at v0.9.6 until v0.9.7 is tagged, shipping a signed external
//     wintun.dll beside aether-pc.exe is strongly recommended now because embedded memmod fallback
//     is deprecated and external DLL loading avoids Defender/EDR in-memory DLL heuristics.
func findWintunDLL(exeDir, system32Dir string) string {
	candidates := []string{}
	if exeDir != "" {
		candidates = append(candidates, filepath.Join(exeDir, "wintun.dll"))
	}
	if system32Dir != "" {
		candidates = append(candidates, filepath.Join(system32Dir, "wintun.dll"))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// formatWintunEmbeddedDeprecationWarning returns an actionable non-fatal startup warning when no
// external wintun.dll is found beside aether-pc.exe or in System32.
func formatWintunEmbeddedDeprecationWarning(externalDLL string) string {
	if externalDLL != "" {
		return ""
	}
	return "WARN: external wintun.dll not found beside aether-pc.exe or in System32; using deprecated sing-tun v0.9.6 embedded memmod fallback (sing-tun > v0.9.6 removes memmod and requires signed wintun.dll beside aether-pc.exe; shipping external wintun.dll also avoids Windows Defender/EDR in-memory DLL heuristics — package with tools/package_windows.ps1)"
}

func checkWinTunPrereqs(elevated bool) error {
	if !elevated {
		return errors.New(errMsgWinTunAdmin)
	}
	return nil
}

func formatWinTunStartError(stage string, err error, externalDLL string) error {
	if err == nil {
		return nil
	}
	if externalDLL == "" {
		return fmt.Errorf("%s (внешний wintun.dll не найден — поместите подписанный wintun.dll рядом с aether-pc.exe; sing-tun > v0.9.6 удаляет встроенный memmod) [%s: %w]", errMsgWinTunAdmin, stage, err)
	}
	return fmt.Errorf("%s (wintun.dll найден: %s) [%s: %w]", errMsgWinTunAdmin, externalDLL, stage, err)
}

func isIPv6ConfigError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "ipv6") || strings.Contains(msg, "af_inet6")
}

func isWFPStartError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "fwpm") || strings.Contains(msg, "bfe")
}

const tunPacketHeadroom = 128 // >= IPv6(40) + UDP(8) + sing-tun PacketOffset; avoids realloc/copy in sing-tun WritePacket

var winUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

type winPhysicalIfState struct {
	ifMon    tun.DefaultInterfaceMonitor
	ifFinder *control.DefaultInterfaceFinder
	stackCtx context.Context

	mu       sync.Mutex
	lastName string
	lastIdx  int
}

func (s *winPhysicalIfState) remember(name string, idx int) {
	if idx <= 0 || name == "" || strings.EqualFold(name, winTunName) {
		return
	}
	s.mu.Lock()
	s.lastName = name
	s.lastIdx = idx
	s.mu.Unlock()
}

func (s *winPhysicalIfState) last() (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastName, s.lastIdx
}

type winTunFactory struct {
	newTun   func(opts tun.Options) (tun.Tun, error)
	newStack func(stack string, opts tun.StackOptions) (tun.Stack, error)
}

func defaultWinTunFactory() winTunFactory {
	return winTunFactory{
		newTun: func(opts tun.Options) (tun.Tun, error) {
			return tun.New(opts)
		},
		newStack: tun.NewStack,
	}
}

var ErrStrictModeWFPFailed = errors.New("strict mode / kill switch: WFP StrictRoute недоступен — подключение заблокировано для предотвращения утечки DNS")

func startWinTunWithFallbacks(
	stackCtx context.Context,
	baseOpts tun.Options,
	handler tun.Handler,
	ifFinder control.InterfaceFinder,
	dllPath string,
	factory winTunFactory,
	logf func(format string, args ...any),
) (tun.Tun, tun.Stack, tun.Options, error) {
	return startWinTunWithPolicy(stackCtx, baseOpts, false, handler, ifFinder, dllPath, factory, logf)
}

func startWinTunWithPolicy(
	stackCtx context.Context,
	baseOpts tun.Options,
	strictMode bool,
	handler tun.Handler,
	ifFinder control.InterfaceFinder,
	dllPath string,
	factory winTunFactory,
	logf func(format string, args ...any),
) (tun.Tun, tun.Stack, tun.Options, error) {
	if factory.newTun == nil {
		factory.newTun = func(opts tun.Options) (tun.Tun, error) {
			return tun.New(opts)
		}
	}
	if factory.newStack == nil {
		factory.newStack = tun.NewStack
	}
	if warn := formatWintunEmbeddedDeprecationWarning(dllPath); warn != "" && logf != nil {
		logf("%s", warn)
	}
	tryOnce := func(opts tun.Options) (tun.Tun, tun.Stack, string, error) {
		rawTun, nerr := factory.newTun(opts)
		if nerr != nil {
			return nil, nil, "create wintun adapter", nerr
		}
		stackOpts := tun.StackOptions{
			Context:                stackCtx,
			Tun:                    rawTun,
			TunOptions:             opts,
			UDPTimeout:             udpSessionIdleTimeout,
			ICMPTimeout:            30 * time.Second,
			Handler:                handler,
			Logger:                 logger.NOP(),
			ForwarderBindInterface: false,
			InterfaceFinder:        ifFinder,
		}
		st, serr := factory.newStack("system", stackOpts)
		if serr != nil {
			_ = rawTun.Close()
			return nil, nil, "init system stack", serr
		}
		if rerr := rawTun.Start(); rerr != nil {
			_ = st.Close()
			_ = rawTun.Close()
			return nil, nil, "apply routes", rerr
		}
		if serr := st.Start(); serr != nil {
			_ = st.Close()
			_ = rawTun.Close()
			return nil, nil, "start system stack", serr
		}
		return rawTun, st, "", nil
	}

	tryWithIPv6Fallback := func(opts tun.Options) (tun.Tun, tun.Stack, tun.Options, error) {
		rawTun, st, stage, err := tryOnce(opts)
		if err != nil && len(opts.Inet6Address) > 0 && isIPv6ConfigError(err) {
			if logf != nil {
				logf("Windows TUN: IPv6 unavailable during %s (%v), retrying IPv4-only", stage, err)
			}
			opts.Inet6Address = nil
			opts.Inet6RouteExcludeAddress = nil
			rawTun, st, stage, err = tryOnce(opts)
		}
		if err != nil {
			return nil, nil, opts, formatWinTunStartError(stage, err, dllPath)
		}
		return rawTun, st, opts, nil
	}

	rawTun, st, effOpts, err := tryWithIPv6Fallback(baseOpts)
	if err != nil && baseOpts.StrictRoute && isWFPStartError(err) {
		if strictMode {
			// IMPROVEMENT_PLAN §7.2/§7.3 + V2 §E2: NEVER silently weaken StrictRoute when StrictMode / Kill Switch is active!
			if logf != nil {
				logf("Windows TUN [STRICT/KILL-SWITCH]: WFP StrictRoute failed (%v) — refusing to connect with reduced DNS protection!", err)
			}
			return nil, nil, effOpts, fmt.Errorf("%w (%v)", ErrStrictModeWFPFailed, err)
		}
		if logf != nil {
			logf("Windows TUN: WFP StrictRoute unavailable (%v), retrying with AutoRoute only (reduced protection — enable Strict Mode for fail-closed Kill Switch)", err)
		}
		retryOpts := effOpts
		retryOpts.StrictRoute = false
		rawTun, st, effOpts, err = tryWithIPv6Fallback(retryOpts)
	}
	if err != nil {
		return nil, nil, effOpts, err
	}
	return rawTun, st, effOpts, nil
}

type tunManager struct {
	engine     *core.ClientEngine
	dns        *dnsCache
	dnsPool    *persistentDNSTunnel
	directIPs  *directIPTable
	dnsSem     chan struct{}
	killSwitch *wfpKillSwitch

	lifecycleMu sync.Mutex
	stackCtx    context.Context
	stackCancel context.CancelFunc
	stack       tun.Stack
	rawTun      tun.Tun
	netMon      tun.NetworkUpdateMonitor
	ifMon       tun.DefaultInterfaceMonitor
	ifMonCb     *list.Element[tun.DefaultInterfaceUpdateCallback]

	physIf              atomic.Pointer[winPhysicalIfState]
	exclusions          atomic.Pointer[tunRouteExclusions]
	active              atomic.Bool
	mailMode            atomic.Bool
	strictMode          atomic.Bool
	strictRouteDisabled atomic.Bool
	ipv6Disabled        atomic.Bool
	outerDNSRR          atomic.Uint32

	// resolveTunLUIDFn is overridable in tests to verify fail-closed StrictMode LUID/WFP handling (R2-CO-02).
	resolveTunLUIDFn func(rawTun tun.Tun, ifName string) uint64
}

// buildWinTunOptions constructs sing-tun options for Windows WinTun.
// CL-02: When cfg.StrictMode is true, disable sing-tun's 0xFFFF StrictRoute sublayer (which sets
// FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT on aether-pc.exe and would shadow our 0xFFFE self-DNS53 block)
// because Aether's dedicated WFP kill switch owns strict enforcement.
func buildWinTunOptions(
	cfg core.Config,
	excl *tunRouteExclusions,
	ifFinder control.InterfaceFinder,
	ifMon tun.DefaultInterfaceMonitor,
) tun.Options {
	return tun.Options{
		Name:                     winTunName,
		MTU:                      winTunMTU,
		Inet4Address:             []netip.Prefix{tunIPv4Prefix},
		Inet6Address:             []netip.Prefix{tunIPv6Prefix},
		AutoRoute:                true,
		StrictRoute:              !cfg.StrictMode,
		DNSMode:                  tun.DNSModeHijack,
		Inet4RouteExcludeAddress: excl.Inet4,
		Inet6RouteExcludeAddress: excl.Inet6,
		InterfaceFinder:          ifFinder,
		InterfaceMonitor:         ifMon,
		Logger:                   logger.NOP(),
	}
}

func resolveWinTunLUID(rawTun tun.Tun, ifName string) uint64 {
	if rawTun != nil {
		if lp, ok := rawTun.(interface{ LUID() uint64 }); ok {
			if luid := lp.LUID(); luid != 0 {
				return luid
			}
		}
	}
	for attempt := 0; attempt < 5; attempt++ {
		if netIf, err := net.InterfaceByName(ifName); err == nil && netIf.Index > 0 {
			if luid, lerr := interfaceIndexToLUID(netIf.Index); lerr == nil && luid != 0 {
				return luid
			}
		}
		if attempt < 4 {
			time.Sleep(40 * time.Millisecond)
		}
	}
	return 0
}

func collectPhysicalDHCPSubnets4(ifMon tun.DefaultInterfaceMonitor, ifFinder control.InterfaceFinder) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	addIf := func(di *control.Interface) {
		if di == nil || di.Index <= 0 || strings.EqualFold(di.Name, winTunName) {
			return
		}
		for _, a := range di.Addresses {
			pfx := a.Masked()
			if !isLocalDHCPv4Subnet(pfx) {
				continue
			}
			if _, dup := seen[pfx]; dup {
				continue
			}
			seen[pfx] = struct{}{}
			out = append(out, pfx)
		}
	}
	if ifMon != nil {
		addIf(ifMon.DefaultInterface())
	}
	if len(out) == 0 && ifFinder != nil {
		for _, iif := range ifFinder.Interfaces() {
			if isUsablePhysicalInterface(iif) {
				iifCopy := iif
				addIf(&iifCopy)
			}
		}
	}
	return out
}

func newTunManager(engine *core.ClientEngine) *tunManager {
	var dialFn func(ctx context.Context, target string) (io.ReadWriteCloser, error)
	if engine != nil {
		dialFn = engine.DialTargetContext
	}
	return &tunManager{
		engine:     engine,
		dns:        newDNSCache(),
		dnsPool:    newPersistentDNSTunnel(dialFn, defaultDNSUpstreams, defaultDNSTimeout),
		directIPs:  newDirectIPTable(),
		dnsSem:     make(chan struct{}, maxConcurrentDNS),
		killSwitch: newWFPKillSwitch(false),
	}
}

func (m *tunManager) Active() bool          { return m.active.Load() }
func (m *tunManager) KillSwitchArmed() bool { return m.killSwitch != nil && m.killSwitch.Armed() }
func (m *tunManager) SetPersistentKillSwitch(persistent bool) {
	if m.killSwitch != nil {
		m.killSwitch.SetPersistent(persistent)
	}
}

// Warning returns an explicit user-visible warning when Windows TUN degraded to
// StrictRoute=false (SMHNR DNS leak risk) or IPv4-only mode (AAAA filtering active).
func (m *tunManager) Warning() string {
	if !m.active.Load() {
		return ""
	}
	return formatTunWarning(m.strictRouteDisabled.Load(), m.ipv6Disabled.Load())
}

// CheckPrereqs verifies Windows elevation requirements without mutating any adapter or route.
func (m *tunManager) CheckPrereqs() error {
	return checkWinTunPrereqs(isElevatedFn())
}

func (m *tunManager) ResetNetwork() {
	m.directIPs.Clear()
	m.dnsPool.Reset()
	m.lifecycleMu.Lock()
	st := m.stack
	m.lifecycleMu.Unlock()
	if st != nil {
		st.ResetNetwork()
	}
}

func (m *tunManager) udpRelayActive() bool {
	return m.engine != nil && m.engine.UDPRelayEnabled()
}

// Start creates and activates the Windows WinTun adapter (sing-tun system stack) with strict
// server-IP & LAN route exclusions so outer Helix traffic never loops into TUN.
// On ANY error, all partially created resources/routes/monitors are rolled back cleanly.
func (m *tunManager) Start(cfg core.Config) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	// R2-CO-02: Remember whether StrictMode WFP kill switch was already armed (e.g. during Reconnect)
	// so any subsequent LUID lookup or ArmOrUpdate error fails CLOSED rather than disarming WFP!
	wasArmed := m.killSwitch != nil && m.killSwitch.Armed()

	// 1. Safe privilege check BEFORE touching any routes or WinTun adapter.
	if err := checkWinTunPrereqs(isElevatedFn()); err != nil {
		return err
	}

	exeDir := ""
	if exePath, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exePath)
	}
	dllPath := findWintunDLL(exeDir, windowsSystem32Dir())

	// CL-02: StrictMode forces SplitTunnel=false so no traffic bypasses the tunnel or WFP kill switch.
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}

	// 2. Resolve ServerHost to IPv4/IPv6 BEFORE creating TUN to prevent routing loops!
	excl, err := buildTunRouteExclusions(context.Background(), cfg, nil)
	if err != nil {
		return err
	}

	// Tear down any previous TUN instance cleanly before starting a fresh one,
	// preserving Aether's WFP kill-switch sublayer if StrictMode is enabled (CL-02).
	m.stopLocked(cfg.StrictMode)

	// 3. Start Windows network & default-interface monitors (required by sing-tun AutoRoute
	// AND used to bind direct split-tunnel sockets to the physical NIC via IP_UNICAST_IF).
	ifFinder := control.NewDefaultInterfaceFinder()
	netMon, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err != nil {
		return formatWinTunStartError("network monitor", err, dllPath)
	}
	ifMon, err := tun.NewDefaultInterfaceMonitor(netMon, logger.NOP(), tun.DefaultInterfaceMonitorOptions{
		InterfaceFinder: ifFinder,
	})
	if err != nil {
		_ = netMon.Close()
		return formatWinTunStartError("interface monitor", err, dllPath)
	}
	if err := netMon.Start(); err != nil {
		_ = netMon.Close()
		return formatWinTunStartError("start network monitor", err, dllPath)
	}
	if err := ifMon.Start(); err != nil {
		_ = ifMon.Close()
		_ = netMon.Close()
		return formatWinTunStartError("start interface monitor", err, dllPath)
	}
	cleanupMonitors := func() {
		_ = ifMon.Close()
		_ = netMon.Close()
	}

	tunOpts := buildWinTunOptions(cfg, excl, ifFinder, ifMon)

	// Pre-install exclusions, physical interface pointers, and physical-NIC outer dialer
	// BEFORE applying WinTun routes so multi-IP / DNS round-robin Helix legs NEVER loop into TUN (M-12).
	stackCtx, cancel := context.WithCancel(context.Background())
	m.exclusions.Store(excl)
	isMail := cfg.Carrier == core.CarrierMail
	m.mailMode.Store(isMail)
	if isMail {
		m.dnsPool.SetTimeout(mailCarrierDNSTimeout)
	} else {
		m.dnsPool.SetTimeout(defaultDNSTimeout)
	}
	physState := &winPhysicalIfState{ifMon: ifMon, ifFinder: ifFinder, stackCtx: stackCtx}
	if di := ifMon.DefaultInterface(); di != nil && di.Index > 0 && !strings.EqualFold(di.Name, winTunName) {
		physState.remember(di.Name, di.Index)
	}
	m.physIf.Store(physState)
	if m.engine != nil {
		m.engine.SetOuterDialer(m.dialOuterBypassTUN)
	}

	var logf func(string, ...any)
	if m.engine != nil {
		logf = m.engine.Logf
	}
	rawTun, st, effOpts, err := startWinTunWithPolicy(
		stackCtx,
		tunOpts,
		cfg.StrictMode,
		&winTunHandler{mgr: m},
		ifFinder,
		dllPath,
		defaultWinTunFactory(),
		logf,
	)
	if err != nil {
		cancel()
		if m.engine != nil {
			m.engine.SetOuterDialer(nil)
		}
		m.physIf.Store(nil)
		m.exclusions.Store(nil)
		cleanupMonitors()
		return err
	}

	cbElem := ifMon.RegisterCallback(func(di *control.Interface, _ int) {
		if di != nil && strings.EqualFold(di.Name, winTunName) {
			return
		}
		var netID string
		if di != nil && di.Index > 0 {
			if st := m.physIf.Load(); st != nil {
				st.remember(di.Name, di.Index)
			}
			// §2.4 + §2.5: Build local physical-network identity (interface + IPv4 subnet prefix)
			// so same-network route flaps preserve learned DialPolicy state while genuine network
			// switches reset/restore salted per-network working profiles.
			var pfx string
			for _, a := range di.Addresses {
				if a.Addr().Is4() && !a.Addr().IsLoopback() {
					pfx = a.Masked().String()
					break
				}
			}
			netID = fmt.Sprintf("win:%s#%d|%s", di.Name, di.Index, pfx)
		}
		m.ResetNetwork()
		if m.engine != nil {
			if netID != "" {
				m.engine.NotifyNetworkIdentity(netID)
			}
			m.engine.TriggerNetworkHandover()
		}
	})

	m.stackCtx = stackCtx
	m.stackCancel = cancel
	m.stack = st
	m.rawTun = rawTun
	m.netMon = netMon
	m.ifMon = ifMon
	m.ifMonCb = cbElem
	m.strictMode.Store(cfg.StrictMode)
	m.strictRouteDisabled.Store(!cfg.StrictMode && !effOpts.StrictRoute)
	m.ipv6Disabled.Store(len(effOpts.Inet6Address) == 0)

	// CL-02 / R2-CO-02: When StrictMode is enabled, arm Aether's dedicated default-deny WFP kill-switch
	// sublayer (covering ALL non-TUN IPv4/IPv6 ports including DoH/443 & DoT/853).
	if err := m.finalizeStrictModeKillSwitchLocked(cfg, rawTun, len(effOpts.Inet6Address) > 0, excl.ServerAddrs, collectPhysicalDHCPSubnets4(ifMon, ifFinder), wasArmed); err != nil {
		return err
	}

	m.active.Store(true)

	if m.engine != nil {
		srvStrs := make([]string, 0, len(excl.ServerAddrs))
		for _, a := range excl.ServerAddrs {
			srvStrs = append(srvStrs, a.String())
		}
		physName := "auto"
		if name, idx, _, ok := m.defaultPhysicalInterface(); ok {
			physName = fmt.Sprintf("%s#%d", name, idx)
		}
		dllNote := "embedded-memmod (deprecated)"
		if dllPath != "" {
			dllNote = dllPath
		}
		strictEnforced := effOpts.StrictRoute || (cfg.StrictMode && m.KillSwitchArmed())
		m.engine.Logf("Windows L3 TUN ACTIVE (%s, MTU=%d, system stack, wintun=%s, bypass=%s, strict=%v, wfp_ks=%v, ipv6=%v, excluded_srv=[%s], split=%v, udp_relay=%v)",
			winTunName, winTunMTU, dllNote, physName, strictEnforced, m.KillSwitchArmed(), len(effOpts.Inet6Address) > 0, strings.Join(srvStrs, ","), cfg.SplitTunnel, m.udpRelayActive())
		if warn := m.Warning(); warn != "" {
			m.engine.Logf("WARN: %s", warn)
		}
	}
	return nil
}

// finalizeStrictModeKillSwitchLocked arms or updates Aether's WFP kill switch after WinTun starts.
// R2-CO-02: If StrictMode reconnect already had the kill switch armed (wasArmed==true), any LUID
// lookup or ArmOrUpdate error tears down WinTun with stopLocked(true) and holds TunLUID=0 fail-closed!
func (m *tunManager) finalizeStrictModeKillSwitchLocked(
	cfg core.Config,
	rawTun tun.Tun,
	allowIPv6 bool,
	serverAddrs []netip.Addr,
	localSubnets4 []netip.Prefix,
	wasArmed bool,
) error {
	if cfg.StrictMode {
		lookup := m.resolveTunLUIDFn
		if lookup == nil {
			lookup = resolveWinTunLUID
		}
		tunLUID := lookup(rawTun, winTunName)
		if tunLUID == 0 {
			if wasArmed && m.killSwitch != nil {
				_ = m.killSwitch.HoldAcrossReconnect(serverAddrs)
			}
			m.stopLocked(wasArmed)
			return fmt.Errorf("%w (не удалось получить LUID интерфейса %s)", ErrStrictModeWFPFailed, winTunName)
		}
		if kerr := m.killSwitch.ArmOrUpdate(tunLUID, allowIPv6, serverAddrs, localSubnets4...); kerr != nil {
			if wasArmed && m.killSwitch != nil {
				_ = m.killSwitch.HoldAcrossReconnect(serverAddrs)
			}
			m.stopLocked(wasArmed)
			return fmt.Errorf("%w (%v)", ErrStrictModeWFPFailed, kerr)
		}
		return nil
	}
	if m.killSwitch != nil && m.killSwitch.Armed() {
		_ = m.killSwitch.Disarm()
	}
	return nil
}

// StopForReconnect tears down WinTun adapter & routes while keeping Aether's WFP kill-switch
// sublayer ARMED (TunLUID=0 -> blocks all non-Aether/non-loopback traffic) until the new TUN
// comes up (CL-02).
func (m *tunManager) StopForReconnect(cfg core.Config) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if cfg.StrictMode && m.killSwitch != nil && m.killSwitch.Armed() {
		var addrs []netip.Addr
		if excl := m.exclusions.Load(); excl != nil {
			addrs = excl.ServerAddrs
		}
		if err := m.killSwitch.HoldAcrossReconnect(addrs); err != nil && m.engine != nil {
			m.engine.Logf("WARN: WFP kill-switch reconnect hold error: %v", err)
		}
		m.stopLocked(true)
		return
	}
	m.stopLocked(false)
}

// Stop tears down Windows TUN cleanly, closing the WinTun adapter, disarming Aether's WFP
// kill-switch sublayer, removing all routes, and flushing Windows DNS cache.
func (m *tunManager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked(false)
}

func (m *tunManager) stopLocked(keepKillSwitch bool) {
	wasActive := m.active.Swap(false)
	m.mailMode.Store(false)
	if !keepKillSwitch {
		m.strictMode.Store(false)
	}
	m.strictRouteDisabled.Store(false)
	m.ipv6Disabled.Store(false)
	if m.engine != nil {
		m.engine.SetOuterDialer(nil)
	}
	m.directIPs.Clear()
	m.dns.Clear()
	m.dnsPool.Reset()
	m.physIf.Store(nil)
	m.exclusions.Store(nil)

	if m.ifMon != nil && m.ifMonCb != nil {
		m.ifMon.UnregisterCallback(m.ifMonCb)
		m.ifMonCb = nil
	}
	if m.stackCancel != nil {
		m.stackCancel()
		m.stackCancel = nil
	}
	m.stackCtx = nil
	if m.stack != nil {
		_ = m.stack.Close()
		m.stack = nil
	}
	if m.rawTun != nil {
		_ = m.rawTun.Close()
		m.rawTun = nil
	}
	if m.ifMon != nil {
		_ = m.ifMon.Close()
		m.ifMon = nil
	}
	if m.netMon != nil {
		_ = m.netMon.Close()
		m.netMon = nil
	}
	if !keepKillSwitch && m.killSwitch != nil && m.killSwitch.Armed() {
		if err := m.killSwitch.Disarm(); err != nil && m.engine != nil {
			m.engine.Logf("WARN: WFP kill-switch disarm error: %v", err)
		}
	}
	if wasActive && m.engine != nil {
		if keepKillSwitch && m.killSwitch != nil && m.killSwitch.Armed() {
			m.engine.Logf("Windows TUN stopped for reconnect (WFP Kill Switch remains ARMED)")
		} else {
			m.engine.Logf("Windows TUN stopped cleanly; routes & DNS cache restored")
		}
	}
}

func isUsablePhysicalInterface(iif control.Interface) bool {
	if iif.Index <= 0 || iif.Name == "" || strings.EqualFold(iif.Name, winTunName) {
		return false
	}
	if (iif.Flags&net.FlagUp) == 0 || (iif.Flags&net.FlagLoopback) != 0 {
		return false
	}
	for _, pfx := range iif.Addresses {
		addr := pfx.Addr().Unmap()
		if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
			continue
		}
		if tunIPv4Prefix.Contains(addr) {
			continue
		}
		return true
	}
	return false
}

func (m *tunManager) defaultPhysicalInterface() (name string, index int, finder control.InterfaceFinder, ok bool) {
	st := m.physIf.Load()
	if st == nil || st.ifMon == nil || st.ifFinder == nil {
		return "", -1, nil, false
	}
	if di := st.ifMon.DefaultInterface(); di != nil && di.Index > 0 && !strings.EqualFold(di.Name, winTunName) {
		st.remember(di.Name, di.Index)
		return di.Name, di.Index, st.ifFinder, true
	}
	// v8.2.5: During Windows handover/route flaps ifMon.DefaultInterface() can briefly return nil
	// or AetherTUN. Refresh the interface table, fall back to the cached physical NIC if still UP,
	// or pick an active non-TUN IPv4 physical interface so outer DoH/DoT & BenignSampler never fail!
	_ = st.ifFinder.Update()
	if di := st.ifMon.DefaultInterface(); di != nil && di.Index > 0 && !strings.EqualFold(di.Name, winTunName) {
		st.remember(di.Name, di.Index)
		return di.Name, di.Index, st.ifFinder, true
	}
	if lastName, lastIdx := st.last(); lastIdx > 0 {
		if iif, err := st.ifFinder.ByIndex(lastIdx); err == nil && iif != nil && !strings.EqualFold(iif.Name, winTunName) && (iif.Flags&net.FlagUp) != 0 {
			return iif.Name, iif.Index, st.ifFinder, true
		}
		if iif, err := st.ifFinder.ByName(lastName); err == nil && iif != nil && iif.Index > 0 && !strings.EqualFold(iif.Name, winTunName) && (iif.Flags&net.FlagUp) != 0 {
			st.remember(iif.Name, iif.Index)
			return iif.Name, iif.Index, st.ifFinder, true
		}
	}
	for _, iif := range st.ifFinder.Interfaces() {
		if isUsablePhysicalInterface(iif) {
			st.remember(iif.Name, iif.Index)
			return iif.Name, iif.Index, st.ifFinder, true
		}
	}
	return "", -1, nil, false
}

// dialDirectBypassTUN dials a direct TCP or UDP socket explicitly bound to the physical
// Windows default interface via IP_UNICAST_IF / IPV6_UNICAST_IF so direct Split-Tunnel
// traffic to public RU IPs or RU DNS servers NEVER loops back into WinTun.
func (m *tunManager) dialDirectBypassTUN(ctx context.Context, network, addr string) (net.Conn, error) {
	name, idx, finder, ok := m.defaultPhysicalInterface()
	if !ok {
		return nil, errors.New("physical default interface unavailable")
	}
	d := netutil.DisableMultipathTCPDialer(&net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   control.BindToInterface(finder, name, idx),
	})
	return d.DialContext(ctx, network, addr)
}

// dialOuterBypassTUN is installed via engine.SetOuterDialer while Windows TUN is active.
// It binds ALL outer Helix server connections (including multi-IP / DNS round-robin legs)
// strictly to the physical Windows NIC via IP_UNICAST_IF / IPV6_UNICAST_IF so outer legs
// can NEVER loop back into WinTun even when DNS rotates server IPs (M-12 / Code-F-05).
func (m *tunManager) dialOuterBypassTUN(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, splitErr := net.SplitHostPort(addr)
	ipLiteral, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	isLiteral := splitErr == nil && ipErr == nil

	name, idx, finder, ok := m.defaultPhysicalInterface()
	if !ok {
		// v8.2.5: If Windows TUN is not active (e.g. during startup/teardown), fall back cleanly to
		// standard NoMPTCP dialer rather than failing outer probes/DoH.
		if !m.active.Load() && m.physIf.Load() == nil {
			d := netutil.DisableMultipathTCPDialer(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second})
			return d.DialContext(ctx, network, addr)
		}
		// During a transient default-interface flap while TUN is active, only permit literal IPs
		// already in WinTun's OS route exclusion table so we never create a routing loop.
		if isLiteral {
			if excl := m.exclusions.Load(); excl != nil && excl.Contains(ipLiteral.Unmap()) {
				d := netutil.DisableMultipathTCPDialer(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second})
				return d.DialContext(ctx, network, addr)
			}
		}
		return nil, errors.New("physical default interface unavailable for outer TUN dial")
	}

	ctrl := control.BindToInterface(finder, name, idx)
	d := netutil.DisableMultipathTCPDialer(&net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   ctrl,
	})
	if isLiteral {
		return d.DialContext(ctx, network, addr)
	}

	// Whitelist Mail Drafts mode: NEVER waste 4s timing out against blocked foreign DoH/DoT
	// (1.1.1.1/8.8.8.8) when dialing domestic IMAP (e.g. imap.yandex.ru)! Try pre-resolved
	// IMAP IPs saved before TUN started FIRST, then domestic Yandex DoT bound to physical NIC.
	var err error
	if m.mailMode.Load() && splitErr == nil && host != "" && port != "" {
		if excl := m.exclusions.Load(); excl != nil && len(excl.ServerAddrs) > 0 {
			for _, srvIP := range excl.ServerAddrs {
				if ctx != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if c, derr := d.DialContext(ctx, network, net.JoinHostPort(srvIP.String(), port)); derr == nil {
					return c, nil
				} else {
					err = derr
				}
			}
		}
		physDomDial := func(rctx context.Context, rnet, raddr string) (net.Conn, error) {
			nd := netutil.DisableMultipathTCPDialer(&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   ctrl,
			})
			return nd.DialContext(rctx, rnet, raddr)
		}
		rctx, rcancel := context.WithTimeout(ctx, 4*time.Second)
		domIPs, derr := netutil.ResolveHostIPv4Secure(rctx, host, netutil.DomesticSecureDNSUpstreams, physDomDial)
		rcancel()
		if derr == nil && len(domIPs) > 0 {
			for _, dip := range domIPs {
				if c, cerr := d.DialContext(ctx, network, net.JoinHostPort(dip.String(), port)); cerr == nil {
					return c, nil
				} else {
					err = cerr
				}
			}
		} else if derr != nil {
			err = derr
		}
		return nil, err
	}

	// Hostname server: resolve via physical-NIC-bound encrypted DoH/DoT FIRST (immune to MSK-IX
	// plaintext UDP/53 NXDOMAIN hijacking and WinTun DNS hijack deadlock!), then dial resulting IP.
	physTCPDial := func(rctx context.Context, rnet, raddr string) (net.Conn, error) {
		nd := netutil.DisableMultipathTCPDialer(&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   ctrl,
		})
		return nd.DialContext(rctx, rnet, raddr)
	}
	if splitErr == nil && host != "" && port != "" {
		rctx, rcancel := context.WithTimeout(ctx, 4*time.Second)
		secIPs, serr := netutil.ResolveHostIPv4Secure(rctx, host, netutil.ForeignSecureDNSUpstreams, physTCPDial)
		rcancel()
		if serr == nil && len(secIPs) > 0 {
			for _, sip := range secIPs {
				if c, derr := d.DialContext(ctx, network, net.JoinHostPort(sip.String(), port)); derr == nil {
					return c, nil
				} else {
					err = derr
				}
			}
		} else {
			err = serr
		}
	}

	// Fallback if all encrypted DoH/DoT upstreams are unreachable: try pre-resolved
	// server IPs saved before TUN started, still strictly bound to the physical NIC.
	if excl := m.exclusions.Load(); excl != nil && splitErr == nil && port != "" {
		lastErr := err
		for _, srvIP := range excl.ServerAddrs {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c, derr := netutil.DisableMultipathTCPDialer(&net.Dialer{
				Timeout:   8 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   ctrl,
			}).DialContext(ctx, network, net.JoinHostPort(srvIP.String(), port))
			if derr == nil {
				return c, nil
			}
			lastErr = derr
		}
		if lastErr != nil {
			return nil, lastErr
		}
	}
	if err == nil {
		err = fmt.Errorf("failed to resolve/dial outer server %q via encrypted DoH/DoT", addr)
	}
	return nil, err
}

type proxyOnlyBridger interface {
	BridgeProxyOnly(io.ReadWriteCloser, string)
}

func (m *tunManager) bridgeDirectTCP(ctx context.Context, local net.Conn, dstAddr netip.Addr, target string) {
	// If destination is already excluded from WinTun's routing table (e.g. RFC1918 LAN),
	// delegate directly to engine.BridgeDirect so multi-homed LANs work and counters update.
	if excl := m.exclusions.Load(); excl != nil && excl.Contains(dstAddr) {
		m.engine.BridgeDirect(local, target)
		return
	}
	// Public Split-Tunnel direct IP (e.g. .ru website): bind socket to physical NIC via
	// IP_UNICAST_IF so Windows never routes it back into WinTun!
	netName := "tcp4"
	if dstAddr.Is6() {
		netName = "tcp6"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	remote, err := m.dialDirectBypassTUN(dialCtx, netName, target)
	cancel()
	if err != nil {
		// CL-13: If no physical interface is known right now (e.g. interface flap), fall back
		// strictly through the VPN proxy (never re-entering DialDirectContext in a WinTun loop!).
		if _, _, _, hasPhys := m.defaultPhysicalInterface(); !hasPhys {
			if pb, ok := any(m.engine).(proxyOnlyBridger); ok {
				pb.BridgeProxyOnly(local, target)
				return
			}
			if sr := m.engine.SplitRouter(); sr != nil && sr.Enabled() && sr.MatchIP(dstAddr) == core.RouteDirect {
				_ = local.Close()
				return
			}
			m.engine.Bridge(local, target)
			return
		}
		_ = local.Close()
		return
	}
	pipeConnsContext(ctx, local, remote)
}

// writePooledPacket copies payload into a sing pooled buffer with FrontHeadroom reserved
// so sing-tun can prepend IP+UDP headers in-place without extra allocation/copy (M-11 / M-23).
func writePooledPacket(writer N.PacketWriter, payload []byte, dst M.Socksaddr) error {
	headroom := tunPacketHeadroom
	if fh := N.CalculateFrontHeadroom(writer); fh > headroom {
		headroom = fh
	}
	b := buf.NewSize(headroom + len(payload))
	b.Advance(headroom)
	if _, err := b.Write(payload); err != nil {
		b.Release()
		return err
	}
	return writer.WritePacket(b, dst)
}

func (m *tunManager) handleDNSPacket(query []byte, destination M.Socksaddr, writer N.PacketWriter) {
	ipv6Off := m.ipv6Disabled.Load()
	if ipv6Off && isDNSAAAAQuery(query) {
		if nodata, ok := buildEmptyDNSNoErrorResponse(query); ok {
			_ = writePooledPacket(writer, nodata, destination)
			return
		}
	}

	var sr *core.SplitRouter
	if m.engine != nil {
		sr = m.engine.SplitRouter()
	}
	strictOn := m.strictMode.Load()
	splitOn := !strictOn && sr != nil && sr.Enabled()
	wantDirect := false
	qname := ""
	if splitOn {
		qname = parseDNSQuestionName(query)
		if qname != "" {
			wantDirect = sr.MatchDomain(qname) == core.RouteDirect
		}
	}

	if cached, authDirect, hit := m.dns.getWithMeta(query); hit {
		if ipv6Off {
			cached, _ = stripDNSAAAARecords(cached)
		}
		if splitOn {
			if addrs, ttl := extractDNSAnswerIPs(cached); len(addrs) > 0 {
				if wantDirect && authDirect {
					m.directIPs.MarkDirect(addrs, ttl, sr)
				} else if !wantDirect {
					m.directIPs.Unmark(addrs)
				}
			}
		}
		_ = writePooledPacket(writer, cached, destination)
		return
	}

	var parentCtx context.Context
	if st := m.physIf.Load(); st != nil && st.stackCtx != nil {
		parentCtx = st.stackCtx
	} else {
		parentCtx = context.Background()
	}

	var (
		resp           []byte
		err            error
		usedDirectDNS  bool
		directDNSAuth  bool
	)
	if wantDirect {
		dctx, cancel := context.WithTimeout(parentCtx, 2500*time.Millisecond)
		// CL-02 + CL-04: Disable plaintext UDP/53 fallback under StrictMode, and track whether
		// the direct response was obtained over authenticated encrypted DoT/DoH!
		resp, directDNSAuth, err = directSecureDNSQueryWithPolicy(dctx, qname, query, m.dialDirectBypassTUN, !strictOn)
		cancel()
		if err == nil && len(resp) >= 12 {
			usedDirectDNS = true
		}
	}
	if err != nil || len(resp) < 12 {
		resp, err = m.dnsPool.QueryContext(parentCtx, query)
		if err != nil || len(resp) < 12 {
			return
		}
	}
	if ipv6Off {
		resp, _ = stripDNSAAAARecords(resp)
	}
	if splitOn {
		if addrs, ttl := extractDNSAnswerIPs(resp); len(addrs) > 0 {
			if wantDirect {
				// CL-04: NEVER call MarkDirect on unauthenticated plaintext UDP/53 fallback replies!
				if usedDirectDNS && directDNSAuth {
					m.directIPs.MarkDirect(addrs, ttl, sr)
				}
			} else {
				m.directIPs.Unmark(addrs)
			}
		}
	}
	if !wantDirect || (usedDirectDNS && directDNSAuth) {
		m.dns.putWithMeta(query, resp, usedDirectDNS && directDNSAuth)
	}
	_ = writePooledPacket(writer, resp, destination)
}

// ---- sing-tun Handler Implementation ----

type winTunHandler struct {
	mgr *tunManager
}

var _ tun.Handler = (*winTunHandler)(nil)

func (h *winTunHandler) JudgeFlow(network uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
	return tun.FlowVerdict{
		Action: decideFlowAction(network, destination.Port(), h.mgr.udpRelayActive()),
	}
}

func (h *winTunHandler) NewDNSPacket(payload []byte, _ M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if len(payload) < 12 || len(payload) > dnsMaxMsgSize {
		return
	}
	// Copy payload synchronously before returning to sing-tun's reusable packet buffer.
	query := append([]byte(nil), payload...)
	select {
	case h.mgr.dnsSem <- struct{}{}:
		go func() {
			defer func() { <-h.mgr.dnsSem }()
			h.mgr.handleDNSPacket(query, destination, writer)
		}()
	default:
	}
}

func (h *winTunHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		if onClose != nil {
			onClose(nil)
		}
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetNoDelay(true)
	}
	target := destination.String()
	dstAddr := destination.Addr.Unmap()
	sr := h.mgr.engine.SplitRouter()
	if sr != nil && sr.Enabled() {
		if sr.IsForceProxyIP(dstAddr) {
			h.mgr.engine.Bridge(conn, target)
			return
		}
		if sr.MatchIP(dstAddr) == core.RouteDirect {
			h.mgr.bridgeDirectTCP(ctx, conn, dstAddr, target)
			return
		}
		if destination.Port == 443 || destination.Port == 8443 {
			sni, wrapped, err := peekClientHelloSNI(conn, sniPeekTimeout)
			if err != nil {
				_ = conn.Close()
				return
			}
			if decideTCPRoute(sr, h.mgr.directIPs, dstAddr, sni) == core.RouteDirect {
				h.mgr.bridgeDirectTCP(ctx, wrapped, dstAddr, target)
			} else {
				h.mgr.engine.Bridge(wrapped, target)
			}
			return
		}
		if h.mgr.directIPs.Contains(dstAddr) {
			h.mgr.bridgeDirectTCP(ctx, conn, dstAddr, target)
			return
		}
	}
	h.mgr.engine.Bridge(conn, target)
}

func (h *winTunHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	if !h.mgr.udpRelayActive() {
		return
	}

	var flowFamily uint8
	if source.IsIP() {
		if source.Addr.Unmap().Is4() {
			flowFamily = 4
		} else {
			flowFamily = 6
		}
	} else if destination.IsIP() {
		if destination.Addr.Unmap().Is4() {
			flowFamily = 4
		} else {
			flowFamily = 6
		}
	}

	sr := h.mgr.engine.SplitRouter()
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	base := newSingPacketRelay(conn, flowFamily, int(winTunMTU))
	splitRelay := newWinUDPSplitRelay(sessionCtx, sessionCancel, h.mgr, sr, base, udpSessionIdleTimeout)
	defer splitRelay.Close()

	// Wire decideUDPRoute cleanly:
	// - Excluded direct UDP (LAN / RFC1918 / custom excluded CIDRs): handled by core's direct UDP socket.
	// - Public direct UDP (.ru / DNS-learned direct IPs): intercepted in splitRelay and sent via
	//   a physical-NIC-bound UDP socket (IP_UNICAST_IF / IPV6_UNICAST_IF) to prevent TUN loops!
	// - Proxy UDP: forwarded through Helix tunnel (cmdDATAGRAM / CmdRelayUDP).
	isDirect := func(dst core.UDPAddr) bool {
		if !dst.Addr.IsValid() {
			return false
		}
		addr := dst.Addr.Unmap()
		if decideUDPRoutePort(sr, h.mgr.directIPs, addr, dst.Port) != core.RouteDirect {
			return false
		}
		excl := h.mgr.exclusions.Load()
		return excl != nil && excl.Contains(addr)
	}
	// Pass idleTimeout=0 to BridgeUDPWithRoute because splitRelay runs a unified idle watchdog
	// covering ALL three paths (physical-NIC direct, LAN direct, and Helix tunnel).
	_ = h.mgr.engine.BridgeUDPWithRoute(sessionCtx, splitRelay, isDirect, 0)
}

// winUDPSplitRelay wraps singPacketRelay to route public direct Split-Tunnel UDP packets
// (such as .ru gaming/VoIP/STUN) over a physical-NIC-bound UDP socket (IP_UNICAST_IF) while
// keeping LAN/excluded direct and proxied UDP flows in core.BridgeUDPWithRoute.
type winUDPSplitRelay struct {
	ctx    context.Context
	cancel context.CancelFunc
	mgr    *tunManager
	sr     *core.SplitRouter
	base   *singPacketRelay

	writeMu   sync.Mutex
	physMu    sync.Mutex
	physConn  net.PacketConn
	physV6    bool
	physWg    sync.WaitGroup
	closed    bool
	closeOnce sync.Once
	lastAct   atomic.Int64
	stopIdle  func()
}

var _ core.PacketRelay = (*winUDPSplitRelay)(nil)

func newWinUDPSplitRelay(
	ctx context.Context,
	cancel context.CancelFunc,
	mgr *tunManager,
	sr *core.SplitRouter,
	base *singPacketRelay,
	idleTimeout time.Duration,
) *winUDPSplitRelay {
	r := &winUDPSplitRelay{
		ctx:    ctx,
		cancel: cancel,
		mgr:    mgr,
		sr:     sr,
		base:   base,
	}
	r.lastAct.Store(time.Now().UnixNano())
	if idleTimeout > 0 {
		r.stopIdle = startWinUDPIdleWatchdog(ctx, cancel, idleTimeout, &r.lastAct)
	}
	return r
}

func startWinUDPIdleWatchdog(ctx context.Context, cancel context.CancelFunc, idleTimeout time.Duration, lastAct *atomic.Int64) func() {
	var once sync.Once
	done := make(chan struct{})
	stop := func() { once.Do(func() { close(done) }) }
	checkEvery := idleTimeout / 3
	if checkEvery < 500*time.Millisecond {
		checkEvery = 500 * time.Millisecond
	}
	if checkEvery > 5*time.Second {
		checkEvery = 5 * time.Second
	}
	go func() {
		t := time.NewTicker(checkEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(time.Unix(0, lastAct.Load())) >= idleTimeout {
					cancel()
					return
				}
			}
		}
	}()
	return stop
}

func (r *winUDPSplitRelay) ensurePhysUDPConn(isV6 bool) (net.PacketConn, error) {
	r.physMu.Lock()
	if r.closed || r.ctx.Err() != nil {
		r.physMu.Unlock()
		return nil, net.ErrClosed
	}
	if r.physConn != nil {
		if r.physV6 != isV6 {
			r.physMu.Unlock()
			return nil, errors.New("udp address family mismatch on physical socket")
		}
		pc := r.physConn
		r.physMu.Unlock()
		return pc, nil
	}
	r.physMu.Unlock()

	name, idx, finder, ok := r.mgr.defaultPhysicalInterface()
	if !ok {
		return nil, errors.New("physical default interface unavailable")
	}
	udpNet, bindAddr := "udp4", "0.0.0.0:0"
	if isV6 {
		udpNet, bindAddr = "udp6", "[::]:0"
	}
	lc := net.ListenConfig{
		Control: control.BindToInterface(finder, name, idx),
	}
	pc, err := lc.ListenPacket(r.ctx, udpNet, bindAddr)
	if err != nil {
		return nil, err
	}

	r.physMu.Lock()
	if r.closed || r.ctx.Err() != nil {
		r.physMu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if r.physConn != nil {
		existing := r.physConn
		r.physMu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	r.physConn = pc
	r.physV6 = isV6
	r.physWg.Add(1)
	r.physMu.Unlock()

	go func(conn net.PacketConn) {
		defer r.physWg.Done()
		bp := winUDPBufPool.Get().(*[]byte)
		defer winUDPBufPool.Put(bp)
		pktBuf := *bp
		for {
			rn, fromAddr, rerr := conn.ReadFrom(pktBuf)
			if rerr != nil {
				if r.ctx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
					return
				}
				continue
			}
			r.lastAct.Store(time.Now().UnixNano())
			ua, ok := fromAddr.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			if !ap.IsValid() {
				continue
			}
			src := core.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			_ = r.WritePacket(pktBuf[:rn], src)
		}
	}(pc)

	return pc, nil
}

func (r *winUDPSplitRelay) ReadPacket(p []byte) (int, core.UDPAddr, error) {
	for {
		n, dst, err := r.base.ReadPacket(p)
		if err != nil {
			return 0, core.UDPAddr{}, err
		}
		r.lastAct.Store(time.Now().UnixNano())

		if r.sr != nil && r.sr.Enabled() && dst.Addr.IsValid() {
			addr := dst.Addr.Unmap()
			if decideUDPRoutePort(r.sr, r.mgr.directIPs, addr, dst.Port) == core.RouteDirect {
				excl := r.mgr.exclusions.Load()
				if excl == nil || !excl.Contains(addr) {
					// Public direct Split-Tunnel UDP (.ru / DNS-learned direct IP):
					// send via physical-NIC-bound UDP socket so it NEVER loops into WinTun.
					if ap, ok := dst.AddrPort(); ok {
						if pc, derr := r.ensurePhysUDPConn(addr.Is6()); derr == nil {
							_, _ = pc.WriteTo(p[:n], net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, ap.Port())))
							continue
						}
					}
					// If physical NIC is temporarily unavailable, fall through to Helix tunnel
					// (isDirect returns false for non-excluded IPs -> safe tunnel fallback, zero loop).
				}
			}
		}
		return n, dst, nil
	}
}

func (r *winUDPSplitRelay) WritePacket(payload []byte, src core.UDPAddr) error {
	r.lastAct.Store(time.Now().UnixNano())
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	return r.base.WritePacket(payload, src)
}

func (r *winUDPSplitRelay) Close() error {
	var baseErr error
	r.closeOnce.Do(func() {
		if r.stopIdle != nil {
			r.stopIdle()
		}
		r.physMu.Lock()
		r.closed = true
		pc := r.physConn
		r.physConn = nil
		r.physMu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
		baseErr = r.base.Close()
		r.physWg.Wait()
	})
	return baseErr
}

// singPacketRelay adapts sing-tun's N.PacketConn to core.PacketRelay cleanly.
type singPacketRelay struct {
	conn       N.PacketConn
	flowFamily uint8 // 4 = IPv4, 6 = IPv6, 0 = accept either valid IP
	mtu        int   // default int(winTunMTU)
	headroom   int   // reserved front headroom for sing-tun IP+UDP header prepend
}

var _ core.PacketRelay = (*singPacketRelay)(nil)

func newSingPacketRelay(conn N.PacketConn, flowFamily uint8, mtu int) *singPacketRelay {
	if mtu <= 0 {
		mtu = int(winTunMTU)
	}
	headroom := tunPacketHeadroom
	if conn != nil {
		if fh := N.CalculateFrontHeadroom(conn); fh > headroom {
			headroom = fh
		}
	}
	return &singPacketRelay{
		conn:       conn,
		flowFamily: flowFamily,
		mtu:        mtu,
		headroom:   headroom,
	}
}

func (r *singPacketRelay) ReadPacket(p []byte) (int, core.UDPAddr, error) {
	b := buf.With(p)
	dst, err := r.conn.ReadPacket(b)
	if err != nil {
		return 0, core.UDPAddr{}, err
	}
	n := b.Len()
	if b.Start() != 0 && n > 0 {
		copy(p[:n], b.Bytes())
	}
	var ua core.UDPAddr
	if dst.IsIP() {
		ua = core.UDPAddrFromAddrPort(dst.AddrPort())
	} else {
		ua = core.UDPAddrFromHostPort(dst.Fqdn, dst.Port)
	}
	return n, ua, nil
}

func (r *singPacketRelay) WritePacket(payload []byte, src core.UDPAddr) error {
	ap, ok := src.AddrPort()
	if !ok || !ap.Addr().IsValid() {
		// Non-IP (e.g. ATYP=3 domain) cannot be encoded in an L3 TUN IP header; drop cleanly.
		return nil
	}
	srcAddr := ap.Addr().Unmap()

	// Guard against IPv4/IPv6 family mismatch corrupting sing-tun's IP header (M-23 / Code-F-13).
	if r.flowFamily == 4 && !srcAddr.Is4() {
		return nil
	}
	if r.flowFamily == 6 && !srcAddr.Is6() {
		return nil
	}

	// Drop single jumbo UDP packets exceeding TUN MTU cleanly instead of failing WritePacket
	// and triggering bridgeCancel() for the entire UDP session (M-23 / Code-F-13).
	mtu := r.mtu
	if mtu <= 0 {
		mtu = int(winTunMTU)
	}
	hdrOverhead := 28 // IPv4(20) + UDP(8)
	if srcAddr.Is6() {
		hdrOverhead = 48 // IPv6(40) + UDP(8)
	}
	if len(payload) > mtu-hdrOverhead {
		return nil
	}

	headroom := r.headroom
	if headroom <= 0 {
		headroom = tunPacketHeadroom
		if fh := N.CalculateFrontHeadroom(r.conn); fh > headroom {
			headroom = fh
		}
	}
	b := buf.NewSize(headroom + len(payload))
	b.Advance(headroom)
	if _, err := b.Write(payload); err != nil {
		b.Release()
		return err
	}
	dst := M.SocksaddrFromNetIP(netip.AddrPortFrom(srcAddr, ap.Port()))
	return r.conn.WritePacket(b, dst)
}

func (r *singPacketRelay) Close() error {
	return r.conn.Close()
}
