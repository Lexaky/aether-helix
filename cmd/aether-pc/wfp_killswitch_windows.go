//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CL-02: Dedicated Aether WFP Kill-Switch Sublayer.
// Unlike sing-tun's StrictRoute (which only blocks remote port 53 and tears down on
// every reconnect/TUN stop), this sublayer installs a true default-deny block rule on
// ALE_AUTH_CONNECT_V4/V6 (and ALE_AUTH_RECV_ACCEPT_V4/V6), permitting strictly:
//   - Loopback (127.0.0.0/8, ::1/128)
//   - DHCPv4/DHCPv6 & ICMPv6 NDP (so physical NIC retains lease)
//   - Current executable (aether-pc.exe, with remote port 53 blocked to prevent plaintext DNS leaks)
//   - Active WinTun interface LUID (IPv4, plus IPv6 only when IPv6 TUN is enabled)
//
// It remains armed ACROSS reconnects (StopForReconnect -> engine.Start -> tun.Start)
// and supports an opt-in -persistent-killswitch mode paired with -clear-killswitch.

var (
	aetherWFPProviderGUID = windows.GUID{
		Data1: 0xa7e30101,
		Data2: 0x7d4f,
		Data3: 0x4e2a,
		Data4: [8]byte{0x9b, 0x10, 0xae, 0x74, 0xe8, 0x00, 0x00, 0x01},
	}
	aetherWFPSubLayerGUID = windows.GUID{
		Data1: 0xa7e30102,
		Data2: 0x7d4f,
		Data3: 0x4e2a,
		Data4: [8]byte{0x9b, 0x10, 0xae, 0x74, 0xe8, 0x00, 0x00, 0x02},
	}

	// Official Windows SDK WFP layer & condition GUIDs.
	wfpLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	wfpLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	wfpLayerALEAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	wfpLayerALEAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}
	wfpCondALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	wfpCondIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	wfpCondIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	wfpCondIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	wfpCondIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
)

const (
	wfpRPCAuthnDefault          uint32 = 0xFFFFFFFF
	wfpSessionFlagDynamic       uint32 = 0x00000001
	wfpProviderFlagPersistent   uint32 = 0x00000001
	wfpSubLayerFlagPersistent   uint32 = 0x00000001
	wfpFilterFlagPersistent     uint32 = 0x00000001
	wfpFilterFlagClearAction    uint32 = 0x00000008
	wfpActionBlock              uint32 = 0x00001001
	wfpActionPermit             uint32 = 0x00001002
	wfpMatchEqual               uint32 = 0
	wfpTypeUint8                uint32 = 1
	wfpTypeUint16               uint32 = 2
	wfpTypeUint32               uint32 = 3
	wfpTypeUint64               uint32 = 4
	wfpTypeByteBlob             uint32 = 12
	wfpTypeV4AddrMask           uint32 = 256
	wfpTypeV6AddrMask           uint32 = 257
	wfpErrAlreadyExists         uint32 = 0x80320009
	wfpErrFilterNotFound        uint32 = 0x80320003
	wfpErrSubLayerNotFound      uint32 = 0x80320007
	wfpErrProviderNotFound      uint32 = 0x80320005
	wfpIPProtoUDP               uint8  = 17
	wfpIPProtoICMPv6            uint8  = 58
)

type wfpDisplayData struct {
	Name        *uint16
	Description *uint16
}

type wfpByteBlob struct {
	Size uint32
	Data *uint8
}

type wfpSession struct {
	SessionKey           windows.GUID
	DisplayData          wfpDisplayData
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

type wfpProvider struct {
	ProviderKey  windows.GUID
	DisplayData  wfpDisplayData
	Flags        uint32
	ProviderData wfpByteBlob
	ServiceName  *uint16
}

type wfpSubLayer struct {
	SubLayerKey  windows.GUID
	DisplayData  wfpDisplayData
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData wfpByteBlob
	Weight       uint16
}

type wfpValue struct {
	Type  uint32
	Value uintptr
}

type wfpFilterCondition struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue wfpValue
}

type wfpAction struct {
	Type  uint32
	Value windows.GUID
}

type wfpFilter struct {
	FilterKey           windows.GUID
	DisplayData         wfpDisplayData
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        wfpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              wfpValue
	NumFilterConditions uint32
	FilterCondition     *wfpFilterCondition
	Action              wfpAction
	Offset1             [4]byte
	Context             windows.GUID
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     wfpValue
}

type wfpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type wfpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

var (
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	modIphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procFwpmEngineOpen0          = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0         = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0    = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0   = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0    = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0         = modFwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0 = modFwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0         = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0 = modFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0           = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0    = modFwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnum0    = modFwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0          = modFwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnum0   = modFwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIDFromFile0    = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0          = modFwpuclnt.NewProc("FwpmFreeMemory0")
	procConvertIfIndexToLuid     = modIphlpapi.NewProc("ConvertInterfaceIndexToLuid")
)

func interfaceIndexToLUID(ifIndex int) (uint64, error) {
	if ifIndex <= 0 {
		return 0, errors.New("invalid interface index")
	}
	var luid uint64
	r1, _, _ := procConvertIfIndexToLuid.Call(uintptr(uint32(ifIndex)), uintptr(unsafe.Pointer(&luid)))
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid(%d): %w", ifIndex, windows.Errno(r1))
	}
	return luid, nil
}

// wfpKillSwitchParams describes the exact policy to apply to Aether's WFP sublayer.
type wfpKillSwitchParams struct {
	Persistent  bool
	TunLUID     uint64       // 0 while reconnecting (blocks all non-Aether/non-loopback traffic!)
	AllowIPv6   bool         // true only when IPv6 TUN is active; false blocks all non-loopback IPv6
	ServerAddrs []netip.Addr // optional resolved server/carrier endpoints (informational / strict pinning)
}

type wfpRuleKind string

const (
	wfpRulePermitLoopbackV4    wfpRuleKind = "permit_loopback_v4"
	wfpRulePermitLoopbackV6    wfpRuleKind = "permit_loopback_v6"
	wfpRulePermitDHCPV4        wfpRuleKind = "permit_dhcp_v4"
	wfpRulePermitDHCPV6        wfpRuleKind = "permit_dhcp_v6"
	wfpRulePermitICMPv6        wfpRuleKind = "permit_icmpv6"
	wfpRuleBlockSelfPort53V4   wfpRuleKind = "block_self_dns53_v4"
	wfpRuleBlockSelfPort53V6   wfpRuleKind = "block_self_dns53_v6"
	wfpRulePermitSelfAppV4     wfpRuleKind = "permit_self_app_v4"
	wfpRulePermitSelfAppV6     wfpRuleKind = "permit_self_app_v6"
	wfpRulePermitServerIPv4    wfpRuleKind = "permit_server_v4"
	wfpRulePermitServerIPv6    wfpRuleKind = "permit_server_v6"
	wfpRulePermitTunLUIDV4     wfpRuleKind = "permit_tun_luid_v4"
	wfpRulePermitTunLUIDV6     wfpRuleKind = "permit_tun_luid_v6"
	wfpRuleDefaultDenyConnect4 wfpRuleKind = "default_deny_connect_v4"
	wfpRuleDefaultDenyConnect6 wfpRuleKind = "default_deny_connect_v6"
	wfpRuleDefaultDenyRecv4    wfpRuleKind = "default_deny_recv_v4"
	wfpRuleDefaultDenyRecv6    wfpRuleKind = "default_deny_recv_v6"
)

// wfpFilterSpec is a testable declarative rule specification compiled into Win32 FWPM_FILTER0.
type wfpFilterSpec struct {
	Kind       wfpRuleKind
	Name       string
	Layer      windows.GUID
	Action     uint32
	Weight     uint8
	Persistent bool
	TunLUID    uint64
	RemoteAddr netip.Addr
}

// buildKillSwitchPlan computes the complete ordered WFP filter plan for Aether's sublayer.
// Pure function so unit tests verify every security invariant without mutating live host WFP.
func buildKillSwitchPlan(p wfpKillSwitchParams) []wfpFilterSpec {
	specs := make([]wfpFilterSpec, 0, 20+len(p.ServerAddrs)*2)
	add := func(kind wfpRuleKind, name string, layer windows.GUID, action uint32, weight uint8) {
		specs = append(specs, wfpFilterSpec{
			Kind:       kind,
			Name:       name,
			Layer:      layer,
			Action:     action,
			Weight:     weight,
			Persistent: p.Persistent,
			TunLUID:    p.TunLUID,
		})
	}

	// 1. Loopback always permitted (SOCKS5/HTTP local proxy + local IPC) on Connect & RecvAccept.
	add(wfpRulePermitLoopbackV4, "Aether KS Permit Loopback V4 Out", wfpLayerALEAuthConnectV4, wfpActionPermit, 15)
	add(wfpRulePermitLoopbackV4, "Aether KS Permit Loopback V4 In", wfpLayerALEAuthRecvAcceptV4, wfpActionPermit, 15)
	add(wfpRulePermitLoopbackV6, "Aether KS Permit Loopback V6 Out", wfpLayerALEAuthConnectV6, wfpActionPermit, 15)
	add(wfpRulePermitLoopbackV6, "Aether KS Permit Loopback V6 In", wfpLayerALEAuthRecvAcceptV6, wfpActionPermit, 15)

	// 2. DHCP + ICMPv6 NDP so physical NIC retains network lease while kill-switch is armed.
	add(wfpRulePermitDHCPV4, "Aether KS Permit DHCPv4", wfpLayerALEAuthConnectV4, wfpActionPermit, 14)
	add(wfpRulePermitDHCPV6, "Aether KS Permit DHCPv6", wfpLayerALEAuthConnectV6, wfpActionPermit, 14)
	add(wfpRulePermitICMPv6, "Aether KS Permit ICMPv6 NDP", wfpLayerALEAuthConnectV6, wfpActionPermit, 14)

	// 3. Never allow plaintext port 53 even from aether-pc.exe when StrictMode kill-switch is active.
	add(wfpRuleBlockSelfPort53V4, "Aether KS Block Self DNS53 V4", wfpLayerALEAuthConnectV4, wfpActionBlock, 14)
	add(wfpRuleBlockSelfPort53V6, "Aether KS Block Self DNS53 V6", wfpLayerALEAuthConnectV6, wfpActionBlock, 14)

	// 4. Permit aether-pc.exe outer tunnel traffic (and explicitly permit resolved server IPs when known).
	add(wfpRulePermitSelfAppV4, "Aether KS Permit Self App V4 Out", wfpLayerALEAuthConnectV4, wfpActionPermit, 13)
	add(wfpRulePermitSelfAppV6, "Aether KS Permit Self App V6 Out", wfpLayerALEAuthConnectV6, wfpActionPermit, 13)
	add(wfpRulePermitSelfAppV4, "Aether KS Permit Self App V4 In", wfpLayerALEAuthRecvAcceptV4, wfpActionPermit, 13)
	add(wfpRulePermitSelfAppV6, "Aether KS Permit Self App V6 In", wfpLayerALEAuthRecvAcceptV6, wfpActionPermit, 13)

	seen := make(map[netip.Addr]struct{}, len(p.ServerAddrs))
	for _, rawIP := range p.ServerAddrs {
		ip := rawIP.Unmap()
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		if ip.Is4() {
			specs = append(specs, wfpFilterSpec{
				Kind:       wfpRulePermitServerIPv4,
				Name:       "Aether KS Permit Server V4 " + ip.String(),
				Layer:      wfpLayerALEAuthConnectV4,
				Action:     wfpActionPermit,
				Weight:     13,
				Persistent: p.Persistent,
				RemoteAddr: ip,
			})
		} else {
			specs = append(specs, wfpFilterSpec{
				Kind:       wfpRulePermitServerIPv6,
				Name:       "Aether KS Permit Server V6 " + ip.String(),
				Layer:      wfpLayerALEAuthConnectV6,
				Action:     wfpActionPermit,
				Weight:     13,
				Persistent: p.Persistent,
				RemoteAddr: ip,
			})
		}
	}

	// 5. Permit traffic routed through active WinTun LUID (omitted when TunLUID == 0 during reconnect!).
	if p.TunLUID != 0 {
		add(wfpRulePermitTunLUIDV4, "Aether KS Permit WinTun LUID V4 Out", wfpLayerALEAuthConnectV4, wfpActionPermit, 12)
		add(wfpRulePermitTunLUIDV4, "Aether KS Permit WinTun LUID V4 In", wfpLayerALEAuthRecvAcceptV4, wfpActionPermit, 12)
		if p.AllowIPv6 {
			add(wfpRulePermitTunLUIDV6, "Aether KS Permit WinTun LUID V6 Out", wfpLayerALEAuthConnectV6, wfpActionPermit, 12)
			add(wfpRulePermitTunLUIDV6, "Aether KS Permit WinTun LUID V6 In", wfpLayerALEAuthRecvAcceptV6, wfpActionPermit, 12)
		}
	}

	// 6. REAL DEFAULT-DENY BLOCK RULES across ALL ports & protocols (including DoH/443, DoT/853, raw NIC binds!).
	add(wfpRuleDefaultDenyConnect4, "Aether KS Default Deny V4 Out", wfpLayerALEAuthConnectV4, wfpActionBlock, 1)
	add(wfpRuleDefaultDenyConnect6, "Aether KS Default Deny V6 Out", wfpLayerALEAuthConnectV6, wfpActionBlock, 1)
	add(wfpRuleDefaultDenyRecv4, "Aether KS Default Deny V4 In", wfpLayerALEAuthRecvAcceptV4, wfpActionBlock, 1)
	add(wfpRuleDefaultDenyRecv6, "Aether KS Default Deny V6 In", wfpLayerALEAuthRecvAcceptV6, wfpActionBlock, 1)

	return specs
}

type wfpKillSwitchBackend interface {
	Apply(params wfpKillSwitchParams, specs []wfpFilterSpec) error
	Disarm() error
	ClearPersistent() error
}

// wfpKillSwitch manages the lifecycle of Aether's dedicated WFP kill-switch sublayer.
type wfpKillSwitch struct {
	mu         sync.Mutex
	backend    wfpKillSwitchBackend
	armed      bool
	persistent bool
	lastParams wfpKillSwitchParams
}

func newWFPKillSwitch(persistent bool) *wfpKillSwitch {
	return &wfpKillSwitch{
		backend:    &winWFPBackend{},
		persistent: persistent,
	}
}

func (k *wfpKillSwitch) Armed() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed
}

func (k *wfpKillSwitch) SetPersistent(persistent bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	k.persistent = persistent
	k.mu.Unlock()
}

func (k *wfpKillSwitch) ArmOrUpdate(tunLUID uint64, allowIPv6 bool, serverAddrs []netip.Addr) error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	params := wfpKillSwitchParams{
		Persistent:  k.persistent,
		TunLUID:     tunLUID,
		AllowIPv6:   allowIPv6,
		ServerAddrs: append([]netip.Addr(nil), serverAddrs...),
	}
	specs := buildKillSwitchPlan(params)
	if err := k.backend.Apply(params, specs); err != nil {
		return err
	}
	k.armed = true
	k.lastParams = params
	return nil
}

// HoldAcrossReconnect keeps the kill-switch sublayer armed while tearing down WinTun (TunLUID=0),
// blocking all non-Aether/non-loopback traffic until the replacement WinTun comes up (CL-02).
func (k *wfpKillSwitch) HoldAcrossReconnect(serverAddrs []netip.Addr) error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.armed {
		return nil
	}
	addrs := serverAddrs
	if len(addrs) == 0 {
		addrs = k.lastParams.ServerAddrs
	}
	params := wfpKillSwitchParams{
		Persistent:  k.persistent,
		TunLUID:     0,
		AllowIPv6:   false,
		ServerAddrs: append([]netip.Addr(nil), addrs...),
	}
	specs := buildKillSwitchPlan(params)
	if err := k.backend.Apply(params, specs); err != nil {
		return err
	}
	k.lastParams = params
	return nil
}

func (k *wfpKillSwitch) Disarm() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	err := k.backend.Disarm()
	k.armed = false
	k.lastParams = wfpKillSwitchParams{}
	return err
}

// ClearPersistentWFPKillSwitch removes any persistent Aether WFP filters, sublayer,
// and provider left behind in Windows BFE (CLI -clear-killswitch recovery flag, CL-02).
func ClearPersistentWFPKillSwitch() error {
	b := &winWFPBackend{}
	return b.ClearPersistent()
}

// ---- Win32 fwpuclnt.dll Backend ----

type winWFPBackend struct {
	engine     uintptr
	persistent bool
	filterIDs  []uint64
}

func makeDisplayData(name, desc string) wfpDisplayData {
	n, _ := windows.UTF16PtrFromString(name)
	d, _ := windows.UTF16PtrFromString(desc)
	return wfpDisplayData{Name: n, Description: d}
}

func fwpmOpenEngine(persistent bool) (uintptr, error) {
	var sess wfpSession
	sess.DisplayData = makeDisplayData("Aether Kill Switch Session", "Aether-Helix WFP Fail-Closed Kill Switch")
	if !persistent {
		sess.Flags = wfpSessionFlagDynamic
	}
	var eng uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(wfpRPCAuthnDefault),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&eng)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0: %w (0x%x)", windows.Errno(r1), r1)
	}
	return eng, nil
}

func fwpmCloseEngine(eng uintptr) {
	if eng != 0 {
		_, _, _ = procFwpmEngineClose0.Call(eng)
	}
}

func fwpmTxnBegin(eng uintptr) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(eng, 0)
	if r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: %w (0x%x)", windows.Errno(r1), r1)
	}
	return nil
}

func fwpmTxnCommit(eng uintptr) error {
	r1, _, _ := procFwpmTransactionCommit0.Call(eng)
	if r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0: %w (0x%x)", windows.Errno(r1), r1)
	}
	return nil
}

func fwpmTxnAbort(eng uintptr) {
	_, _, _ = procFwpmTransactionAbort0.Call(eng)
}

func fwpmGetSelfAppID() (*wfpByteBlob, error) {
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("os.Executable: %w", err)
	}
	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}
	var appID *wfpByteBlob
	r1, _, _ := procFwpmGetAppIDFromFile0.Call(
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(&appID)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0: %w (0x%x)", windows.Errno(r1), r1)
	}
	return appID, nil
}

func fwpmDeleteAllSubLayerFilters(eng uintptr) error {
	var enumHandle uintptr
	r1, _, _ := procFwpmFilterCreateEnum0.Call(eng, 0, uintptr(unsafe.Pointer(&enumHandle)))
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterCreateEnumHandle0: %w (0x%x)", windows.Errno(r1), r1)
	}
	defer procFwpmFilterDestroyEnum0.Call(eng, enumHandle)

	for {
		var entries **wfpFilter
		var numReturned uint32
		r1, _, _ := procFwpmFilterEnum0.Call(
			eng,
			enumHandle,
			256,
			uintptr(unsafe.Pointer(&entries)),
			uintptr(unsafe.Pointer(&numReturned)),
		)
		if r1 != 0 {
			return fmt.Errorf("FwpmFilterEnum0: %w (0x%x)", windows.Errno(r1), r1)
		}
		if numReturned == 0 || entries == nil {
			if entries != nil {
				_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
			}
			break
		}
		ptrs := unsafe.Slice(entries, numReturned)
		for _, f := range ptrs {
			if f != nil && f.SubLayerKey == aetherWFPSubLayerGUID {
				dr1, _, _ := procFwpmFilterDeleteById0.Call(eng, uintptr(f.FilterId))
				if dr1 != 0 && uint32(dr1) != wfpErrFilterNotFound {
					_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
					return fmt.Errorf("FwpmFilterDeleteById0(%d): %w", f.FilterId, windows.Errno(dr1))
				}
			}
		}
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries)))
		if numReturned < 256 {
			break
		}
	}
	return nil
}

func (b *winWFPBackend) ensureProviderAndSubLayerLocked(eng uintptr, persistent bool) error {
	prov := wfpProvider{
		ProviderKey: aetherWFPProviderGUID,
		DisplayData: makeDisplayData("Aether-Helix VPN", "Aether-Helix Kill-Switch WFP Provider"),
	}
	if persistent {
		prov.Flags = wfpProviderFlagPersistent
	}
	r1, _, _ := procFwpmProviderAdd0.Call(eng, uintptr(unsafe.Pointer(&prov)), 0)
	if r1 != 0 && uint32(r1) != wfpErrAlreadyExists {
		return fmt.Errorf("FwpmProviderAdd0: %w (0x%x)", windows.Errno(r1), r1)
	}

	sub := wfpSubLayer{
		SubLayerKey: aetherWFPSubLayerGUID,
		DisplayData: makeDisplayData("Aether-Helix Kill Switch", "Default-deny non-TUN kill-switch sublayer"),
		ProviderKey: &aetherWFPProviderGUID,
		Weight:      0xFFFE,
	}
	if persistent {
		sub.Flags = wfpSubLayerFlagPersistent
	}
	r1, _, _ = procFwpmSubLayerAdd0.Call(eng, uintptr(unsafe.Pointer(&sub)), 0)
	if r1 != 0 && uint32(r1) != wfpErrAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0: %w (0x%x)", windows.Errno(r1), r1)
	}
	return nil
}

func (b *winWFPBackend) Apply(params wfpKillSwitchParams, specs []wfpFilterSpec) error {
	major, _, _ := windows.RtlGetNtVersionNumbers()
	if major < 10 {
		return fmt.Errorf("FwpmEngineOpen0: Windows 10+ required for WFP kill switch (detected NT %d)", major)
	}

	if b.engine != 0 && b.persistent != params.Persistent {
		_ = b.Disarm()
	}
	if b.engine == 0 {
		eng, err := fwpmOpenEngine(params.Persistent)
		if err != nil {
			return err
		}
		b.engine = eng
		b.persistent = params.Persistent
	}

	appID, err := fwpmGetSelfAppID()
	if err != nil {
		return err
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appID)))

	// Single atomic WFP transaction: add new rules, remove superseded rules, zero leak gap!
	if err := fwpmTxnBegin(b.engine); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTxnAbort(b.engine)
		}
	}()

	if err := b.ensureProviderAndSubLayerLocked(b.engine, params.Persistent); err != nil {
		return err
	}

	// Remove any prior filters owned by our sublayer inside the same transaction.
	for _, oldID := range b.filterIDs {
		r1, _, _ := procFwpmFilterDeleteById0.Call(b.engine, uintptr(oldID))
		if r1 != 0 && uint32(r1) != wfpErrFilterNotFound {
			return fmt.Errorf("FwpmFilterDeleteById0(%d): %w", oldID, windows.Errno(r1))
		}
	}
	if params.Persistent && len(b.filterIDs) == 0 {
		// Clean up any leftover persistent filters from a previous crashed run inside this txn.
		if err := fwpmDeleteAllSubLayerFilters(b.engine); err != nil {
			return err
		}
	}

	// Keep pointed-to condition structs alive across the syscall loop.
	var (
		loopV4    = wfpV4AddrAndMask{Addr: 0x7f000000, Mask: 0xff000000}
		loopV6    = wfpV6AddrAndMask{Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, PrefixLength: 128}
		tunLUID64 = params.TunLUID
		keepV4    []*wfpV4AddrAndMask
		keepV6    []*wfpV6AddrAndMask
		newIDs    = make([]uint64, 0, len(specs))
	)

	for _, sp := range specs {
		var conds []wfpFilterCondition
		switch sp.Kind {
		case wfpRulePermitLoopbackV4:
			conds = []wfpFilterCondition{{
				FieldKey:       wfpCondIPRemoteAddress,
				MatchType:      wfpMatchEqual,
				ConditionValue: wfpValue{Type: wfpTypeV4AddrMask, Value: uintptr(unsafe.Pointer(&loopV4))},
			}}
		case wfpRulePermitLoopbackV6:
			conds = []wfpFilterCondition{{
				FieldKey:       wfpCondIPRemoteAddress,
				MatchType:      wfpMatchEqual,
				ConditionValue: wfpValue{Type: wfpTypeV6AddrMask, Value: uintptr(unsafe.Pointer(&loopV6))},
			}}
		case wfpRulePermitDHCPV4:
			conds = []wfpFilterCondition{
				{
					FieldKey:       wfpCondIPProtocol,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeUint8, Value: uintptr(wfpIPProtoUDP)},
				},
				{
					FieldKey:       wfpCondIPRemotePort,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeUint16, Value: uintptr(uint16(67))},
				},
			}
		case wfpRulePermitDHCPV6:
			conds = []wfpFilterCondition{
				{
					FieldKey:       wfpCondIPProtocol,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeUint8, Value: uintptr(wfpIPProtoUDP)},
				},
				{
					FieldKey:       wfpCondIPRemotePort,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeUint16, Value: uintptr(uint16(547))},
				},
			}
		case wfpRulePermitICMPv6:
			conds = []wfpFilterCondition{{
				FieldKey:       wfpCondIPProtocol,
				MatchType:      wfpMatchEqual,
				ConditionValue: wfpValue{Type: wfpTypeUint8, Value: uintptr(wfpIPProtoICMPv6)},
			}}
		case wfpRuleBlockSelfPort53V4, wfpRuleBlockSelfPort53V6:
			conds = []wfpFilterCondition{
				{
					FieldKey:       wfpCondALEAppID,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeByteBlob, Value: uintptr(unsafe.Pointer(appID))},
				},
				{
					FieldKey:       wfpCondIPRemotePort,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeUint16, Value: uintptr(uint16(53))},
				},
			}
		case wfpRulePermitSelfAppV4, wfpRulePermitSelfAppV6:
			conds = []wfpFilterCondition{{
				FieldKey:       wfpCondALEAppID,
				MatchType:      wfpMatchEqual,
				ConditionValue: wfpValue{Type: wfpTypeByteBlob, Value: uintptr(unsafe.Pointer(appID))},
			}}
		case wfpRulePermitServerIPv4:
			a4 := sp.RemoteAddr.As4()
			v4 := &wfpV4AddrAndMask{Addr: binary.BigEndian.Uint32(a4[:]), Mask: 0xFFFFFFFF}
			keepV4 = append(keepV4, v4)
			conds = []wfpFilterCondition{
				{
					FieldKey:       wfpCondALEAppID,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeByteBlob, Value: uintptr(unsafe.Pointer(appID))},
				},
				{
					FieldKey:       wfpCondIPRemoteAddress,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeV4AddrMask, Value: uintptr(unsafe.Pointer(v4))},
				},
			}
		case wfpRulePermitServerIPv6:
			v6 := &wfpV6AddrAndMask{Addr: sp.RemoteAddr.As16(), PrefixLength: 128}
			keepV6 = append(keepV6, v6)
			conds = []wfpFilterCondition{
				{
					FieldKey:       wfpCondALEAppID,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeByteBlob, Value: uintptr(unsafe.Pointer(appID))},
				},
				{
					FieldKey:       wfpCondIPRemoteAddress,
					MatchType:      wfpMatchEqual,
					ConditionValue: wfpValue{Type: wfpTypeV6AddrMask, Value: uintptr(unsafe.Pointer(v6))},
				},
			}
		case wfpRulePermitTunLUIDV4, wfpRulePermitTunLUIDV6:
			conds = []wfpFilterCondition{{
				FieldKey:       wfpCondIPLocalInterface,
				MatchType:      wfpMatchEqual,
				ConditionValue: wfpValue{Type: wfpTypeUint64, Value: uintptr(unsafe.Pointer(&tunLUID64))},
			}}
		case wfpRuleDefaultDenyConnect4, wfpRuleDefaultDenyConnect6, wfpRuleDefaultDenyRecv4, wfpRuleDefaultDenyRecv6:
			conds = nil
		}

		f := wfpFilter{
			DisplayData: makeDisplayData(sp.Name, "Aether-Helix StrictMode Kill Switch"),
			ProviderKey: &aetherWFPProviderGUID,
			LayerKey:    sp.Layer,
			SubLayerKey: aetherWFPSubLayerGUID,
			Weight:      wfpValue{Type: wfpTypeUint8, Value: uintptr(sp.Weight)},
			Action:      wfpAction{Type: sp.Action},
		}
		if sp.Persistent {
			f.Flags |= wfpFilterFlagPersistent
		}
		if sp.Action == wfpActionPermit && (sp.Kind == wfpRulePermitSelfAppV4 || sp.Kind == wfpRulePermitSelfAppV6 || sp.Kind == wfpRulePermitLoopbackV4 || sp.Kind == wfpRulePermitLoopbackV6) {
			f.Flags |= wfpFilterFlagClearAction
		}
		if len(conds) > 0 {
			f.NumFilterConditions = uint32(len(conds))
			f.FilterCondition = &conds[0]
		}
		var fid uint64
		r1, _, _ := procFwpmFilterAdd0.Call(
			b.engine,
			uintptr(unsafe.Pointer(&f)),
			0,
			uintptr(unsafe.Pointer(&fid)),
		)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(&f)
		if r1 != 0 {
			return fmt.Errorf("FwpmFilterAdd0(%s): %w (0x%x)", sp.Name, windows.Errno(r1), r1)
		}
		newIDs = append(newIDs, fid)
	}

	runtime.KeepAlive(&loopV4)
	runtime.KeepAlive(&loopV6)
	runtime.KeepAlive(&tunLUID64)
	runtime.KeepAlive(keepV4)
	runtime.KeepAlive(keepV6)
	if err := fwpmTxnCommit(b.engine); err != nil {
		return err
	}
	committed = true
	b.filterIDs = newIDs
	return nil
}

func (b *winWFPBackend) Disarm() error {
	if b.engine == 0 {
		if b.persistent {
			return b.ClearPersistent()
		}
		return nil
	}
	eng := b.engine
	wasPersistent := b.persistent
	b.engine = 0
	b.filterIDs = nil

	var firstErr error
	if err := fwpmTxnBegin(eng); err == nil {
		if err := fwpmDeleteAllSubLayerFilters(eng); err != nil && firstErr == nil {
			firstErr = err
		}
		if r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(eng, uintptr(unsafe.Pointer(&aetherWFPSubLayerGUID))); r1 != 0 && uint32(r1) != wfpErrSubLayerNotFound && firstErr == nil {
			firstErr = fmt.Errorf("FwpmSubLayerDeleteByKey0: %w", syscall.Errno(r1))
		}
		if r1, _, _ := procFwpmProviderDeleteByKey0.Call(eng, uintptr(unsafe.Pointer(&aetherWFPProviderGUID))); r1 != 0 && uint32(r1) != wfpErrProviderNotFound && firstErr == nil {
			firstErr = fmt.Errorf("FwpmProviderDeleteByKey0: %w", syscall.Errno(r1))
		}
		if err := fwpmTxnCommit(eng); err != nil {
			fwpmTxnAbort(eng)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	fwpmCloseEngine(eng)
	if wasPersistent && firstErr != nil {
		return b.ClearPersistent()
	}
	return firstErr
}

func (b *winWFPBackend) ClearPersistent() error {
	eng, err := fwpmOpenEngine(true)
	if err != nil {
		return err
	}
	defer fwpmCloseEngine(eng)

	if err := fwpmTxnBegin(eng); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTxnAbort(eng)
		}
	}()

	if err := fwpmDeleteAllSubLayerFilters(eng); err != nil {
		return err
	}
	if r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(eng, uintptr(unsafe.Pointer(&aetherWFPSubLayerGUID))); r1 != 0 && uint32(r1) != wfpErrSubLayerNotFound {
		return fmt.Errorf("FwpmSubLayerDeleteByKey0: %w (0x%x)", windows.Errno(r1), r1)
	}
	if r1, _, _ := procFwpmProviderDeleteByKey0.Call(eng, uintptr(unsafe.Pointer(&aetherWFPProviderGUID))); r1 != 0 && uint32(r1) != wfpErrProviderNotFound {
		return fmt.Errorf("FwpmProviderDeleteByKey0: %w (0x%x)", windows.Errno(r1), r1)
	}
	if err := fwpmTxnCommit(eng); err != nil {
		return err
	}
	committed = true
	return nil
}
