package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/xhttp_carrier"
)

// ExternalLegDialer allows platform layers (e.g. Android :vpn CronetCarrier over Unix socket)
// to provide a live external physical carrier leg to ClientEngine's Helix-Conflux dialer.
type ExternalLegDialer func(ctx context.Context, cfg Config) (io.ReadWriteCloser, error)

// ProbeReport holds live Self-Probe diagnostics across active Aether carriers.
type ProbeReport struct {
	TCPProbeOK   bool    `json:"tcp_probe_ok"`
	TCPRTTMs     float64 `json:"tcp_rtt_ms"`
	MasqueOK     bool    `json:"masque_ok"`
	MasqueRTTMs  float64 `json:"masque_rtt_ms"`
	ObscuraOK    bool    `json:"obscura_ok"`
	ObscuraRTTMs float64 `json:"obscura_rtt_ms"`
	Recommended  string  `json:"recommended"`
	CheckedAt    string  `json:"checked_at"`
}

// EngineStatus is serialized to the PC Web Dashboard & Android Material UI.
type EngineStatus struct {
	Running          bool         `json:"running"`
	ActiveCarrier    CarrierMode  `json:"active_carrier"`
	Configured       CarrierMode  `json:"configured_carrier"`
	StealthProfile   string       `json:"stealth_profile,omitempty"`
	DesyncMode       string       `json:"desync_mode,omitempty"`
	StallEscalations int64        `json:"stall_escalations,omitempty"`
	ServerHost        string       `json:"server_host"`
	ActiveEndpoint    string       `json:"active_endpoint,omitempty"`
	ActiveTier        string       `json:"active_tier,omitempty"`
	EndpointCount     int          `json:"endpoint_count,omitempty"`
	SocksAddr         string       `json:"socks_addr"`
	HTTPAddr         string       `json:"http_addr"`
	TxBytes          int64        `json:"tx_bytes"`
	RxBytes          int64        `json:"rx_bytes"`
	ActiveConns      int64        `json:"active_conns"`
	TotalConns       int64        `json:"total_conns"`
	DirectConns       int64        `json:"direct_conns,omitempty"`
	SplitTunnel       bool         `json:"split_tunnel,omitempty"`
	UDPRelay          bool         `json:"udp_relay"`
	UDPFastPathActive bool         `json:"udp_fast_path_active,omitempty"`
	UDPFastPathRTTMs  int64        `json:"udp_fast_path_rtt_ms,omitempty"`
	UDPActiveSessions int64        `json:"udp_active_sessions,omitempty"`
	Failovers         int64        `json:"failovers"`
	UptimeSec        int64        `json:"uptime_sec"`
	HelixCarrier     string       `json:"helix_carrier,omitempty"`
	HelixLegs        int          `json:"helix_legs,omitempty"`
	HelixHandovers   int64        `json:"helix_handovers,omitempty"`
	HelixRotations   int64        `json:"helix_rotations,omitempty"`
	HelixZeroRTT     int64        `json:"helix_zero_rtt,omitempty"`
	HelixCover       int64        `json:"helix_cover_cells,omitempty"`
	HelixPQEpochs    uint32       `json:"helix_pq_epochs,omitempty"`
	HelixSPQREpochs  uint32       `json:"helix_spqr_epochs,omitempty"`
	HelixRLNCRec     int64        `json:"helix_rlnc_recovered,omitempty"`
	HelixSTORMP0     int64        `json:"helix_storm_p0_mirrored,omitempty"`
	FECSent          int64        `json:"fec_sent,omitempty"`
	FECRecovered     int64        `json:"fec_recovered,omitempty"`
	Version          string                    `json:"version,omitempty"`
	LastConnectErr   string                    `json:"last_connect_err,omitempty"`
	LastProbe        *ProbeReport              `json:"last_probe,omitempty"`
	Telemetry        *telemetry.CollectorStats `json:"telemetry,omitempty"`
	Logs             []string                  `json:"logs"`
}

type dialAttemptCtxKey struct{}

func withDialAttemptID(ctx context.Context, id uint64) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, dialAttemptCtxKey{}, id)
}

func dialAttemptIDFromContext(ctx context.Context) uint64 {
	if ctx == nil {
		return 0
	}
	if id, ok := ctx.Value(dialAttemptCtxKey{}).(uint64); ok {
		return id
	}
	return 0
}

type helixDialFlight struct {
	done chan struct{}
	sess *conflux.Session
	err  error
}

type ClientEngine struct {
	startStopMu sync.Mutex // AUD-20: serializes Start()/Stop() lifecycle transitions

	mu            sync.Mutex
	cfg           Config
	running       bool
	startedAt     time.Time
	activeCarrier CarrierMode
	runCtx        context.Context
	runCancel     context.CancelFunc
	extDialers    map[string]ExternalLegDialer
	outerDialerMu sync.RWMutex
	outerDialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	lowMemoryMode atomic.Bool

	socksLn net.Listener
	httpLn  net.Listener

	// Persistent carrier sessions (single-flight dial runs outside sessMu, AUD-20)
	sessMu      sync.Mutex
	helixSess   *conflux.Session
	helixFlight *helixDialFlight
	udpSidecar  *udpsidecar.Client
	anytlsPool  *anytls_tcp.ClientPool
	opt         optClientCarriers
	failoverMgr atomic.Pointer[FailoverManager]
	stopGen     atomic.Uint64

	// Stage 1 StallBreaker + fast torst ClientHello-RST escalation state
	// (level 0=none, 1=tlsrec_soft, 2=tlsrec, 3+=tlsrec + AltSNIs rotation)
	desyncMu                sync.Mutex
	desyncLevel             atomic.Int32
	activeSNIIdx            atomic.Int32
	stallEscalations        atomic.Int64
	lastDesyncEscalateUnix  atomic.Int64
	curtainBurstCount       int
	curtainBurstStartUnix   int64
	lastIPCurtainRotateUnix int64
	lastStallSNIRotateUnix  int64
	sniCooldown             map[string]time.Time
	udpAttachActive         atomic.Bool
	forceClassicOuterPQ     atomic.Bool
	pqTimeoutStreak         atomic.Int32
	desyncTimeoutStreak     atomic.Int32
	desyncSuppressedUntil   atomic.Int64
	nextDialAttemptID       atomic.Uint64
	lastPQStrikeAttempt     atomic.Uint64
	lastDesyncStrikeAttempt atomic.Uint64
	lastConnectErr          string

	// Telemetry
	txBytes           atomic.Int64
	rxBytes           atomic.Int64
	activeConns       atomic.Int64
	totalConns        atomic.Int64
	directConns       atomic.Int64
	failovers         atomic.Int64
	udpRelayEnabled   atomic.Bool
	udpActiveSessions atomic.Int64
	splitRouter       atomic.Pointer[SplitRouter]

	lastProbe     *ProbeReport
	probeCancelMu sync.Mutex
	probeSeq      int
	probeCancels  map[int]context.CancelFunc
	logMu                sync.Mutex
	logs                 []string
	Diag                 *diag.Recorder
	telemetryMu          sync.Mutex
	Telemetry            *telemetry.Collector
	benignSampler        *telemetry.BenignSampler
	disableBenignSampler atomic.Bool
}

func NewClientEngine() *ClientEngine {
	return NewClientEngineWithDiag("")
}

func NewClientEngineWithDiag(diagLogPath string) *ClientEngine {
	eng := &ClientEngine{
		Diag: diag.NewRecorder("client", diagLogPath),
	}
	eng.udpRelayEnabled.Store(true)
	return eng
}

// SetTelemetry attaches (or replaces) an R0 field telemetry collector on the client engine.
func (e *ClientEngine) SetTelemetry(col *telemetry.Collector) {
	e.telemetryMu.Lock()
	prev := e.Telemetry
	e.Telemetry = col
	e.telemetryMu.Unlock()
	if prev != nil && prev != col {
		prev.Close()
	}
}

// SetTelemetryDir initializes a bounded daily-rotated R0 field telemetry collector in dir.
func (e *ClientEngine) SetTelemetryDir(dir, hostRole string, lowMem, groupReadable bool) error {
	col, err := telemetry.NewCollector(telemetry.Config{
		Dir:           dir,
		HostRole:      hostRole,
		LowMemory:     lowMem,
		GroupReadable: groupReadable,
	})
	if err != nil {
		return err
	}
	e.SetTelemetry(col)
	return nil
}

// DisableBenignSampler disables periodic public open-world HTTPS sampling (useful in isolated tests).
func (e *ClientEngine) DisableBenignSampler(disable bool) {
	e.disableBenignSampler.Store(disable)
}

func (e *ClientEngine) getTelemetry() *telemetry.Collector {
	e.telemetryMu.Lock()
	col := e.Telemetry
	e.telemetryMu.Unlock()
	return col
}

// CloseTelemetry flushes and closes the attached R0 field telemetry collector.
func (e *ClientEngine) CloseTelemetry() {
	e.telemetryMu.Lock()
	sampler := e.benignSampler
	e.benignSampler = nil
	col := e.Telemetry
	e.Telemetry = nil
	e.telemetryMu.Unlock()
	if sampler != nil {
		sampler.Stop()
	}
	if col != nil {
		col.Close()
	}
}

// SetNetworkType updates the client's active physical network tag ("wifi"|"cellular"|"ethernet"|"unknown")
// for Stage-3 cross-network splits and notifies the open-world benign sampler.
func (e *ClientEngine) SetNetworkType(netType, reason string) {
	e.telemetryMu.Lock()
	col := e.Telemetry
	sampler := e.benignSampler
	e.telemetryMu.Unlock()
	if col == nil {
		return
	}
	prev := col.NetType()
	next := col.SetNetType(netType)
	if next != prev || reason != "" {
		col.RecordEvent(telemetry.DPIEvent{
			Kind:    "net_change",
			Carrier: "system",
			Detail: map[string]any{
				"prev_net_type": prev,
				"net_type":      next,
				"reason":        reason,
			},
		})
	}
	if sampler != nil && next != prev && next != "unknown" {
		sampler.NotifyNetworkChange()
	}
}

// SetExternalLegDialer registers (or removes when fn==nil) a platform-provided Helix leg dialer
// such as Android :vpn CronetCarrier bridged over a local Unix socket.
func (e *ClientEngine) SetExternalLegDialer(name string, fn ExternalLegDialer) {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.extDialers == nil {
		e.extDialers = make(map[string]ExternalLegDialer)
	}
	if fn == nil {
		delete(e.extDialers, name)
	} else {
		e.extDialers[name] = fn
	}
}

// SetOuterDialer sets (or clears when fn==nil) a custom outbound TCP dialer used for ALL
// outer Helix/Reality server connections (e.g. Windows TUN binding outer traffic to the physical NIC
// so DNS round-robin / multi-IP servers can never create a routing loop into WinTun, M-12).
func (e *ClientEngine) SetOuterDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	e.outerDialerMu.Lock()
	e.outerDialer = fn
	e.outerDialerMu.Unlock()
}

func (e *ClientEngine) getOuterDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	e.outerDialerMu.RLock()
	fn := e.outerDialer
	e.outerDialerMu.RUnlock()
	return fn
}

// SetLowMemoryMode enables compact Conflux receive windows and memory caps (8 MiB stream / 16 MiB session)
// for memory-constrained environments such as Android's 48 MiB GOMEMLIMIT.
func (e *ClientEngine) SetLowMemoryMode(enabled bool) {
	e.lowMemoryMode.Store(enabled)
}

func (e *ClientEngine) Logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	e.logMu.Lock()
	e.logs = append(e.logs, line)
	if len(e.logs) > 80 {
		e.logs = e.logs[len(e.logs)-80:]
	}
	e.logMu.Unlock()
}

// CurrentDesyncMode returns the active Reality desync mode:
// level 0 = reality.DesyncNone, level 1 = reality.DesyncTLSRecSoft, level >= 2 = reality.DesyncTLSRec.
func (e *ClientEngine) CurrentDesyncMode() string {
	switch e.desyncLevel.Load() {
	case 0:
		return reality.DesyncNone
	case 1:
		return reality.DesyncTLSRecSoft
	default:
		return reality.DesyncTLSRec
	}
}

func initialDesyncLevel(mode string) int32 {
	switch NormalizeDesyncMode(mode) {
	case DesyncPresetTLSRecSoft:
		return 1
	case DesyncPresetTLSRec:
		return 2
	default:
		return 0
	}
}

// validateServerPins strictly validates configured ServerStaticPub (spub) and ServerCertPin (certpin)
// so malformed or corrupted pinning parameters ALWAYS fail closed instead of silently downgrading to PSK-only (CODE-P1-07).
func validateServerPins(cfg Config) (spub []byte, certPin string, err error) {
	if raw := strings.TrimSpace(cfg.ServerStaticPub); raw != "" {
		spub, err = DecodeKey32(raw)
		if err != nil || len(spub) != 32 {
			if err == nil {
				err = fmt.Errorf("expected 32-byte key, got %d bytes", len(spub))
			}
			return nil, "", fmt.Errorf("invalid server_static_pub (spub): %w", err)
		}
	}
	if raw := strings.TrimSpace(cfg.ServerCertPin); raw != "" {
		pinBytes, perr := DecodeKey32(raw)
		if perr != nil || len(pinBytes) != 32 {
			if perr == nil {
				perr = fmt.Errorf("expected 32-byte SHA-256 pin, got %d bytes", len(pinBytes))
			}
			return nil, "", fmt.Errorf("invalid cert_pin: %w", perr)
		}
		certPin = raw
	}
	return spub, certPin, nil
}

func (e *ClientEngine) buildRealityDialOptions(cfg Config) (reality.DialOptions, error) {
	spub, certPin, err := validateServerPins(cfg)
	if err != nil {
		return reality.DialOptions{}, err
	}
	shortID, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return reality.DialOptions{}, err
	}
	var wrapWire func(net.Conn, reality.WireDialInfo) net.Conn
	if col := e.getTelemetry(); col != nil {
		stealthProf := NormalizeStealthProfile(cfg.StealthProfile)
		wrapWire = func(raw net.Conn, info reality.WireDialInfo) net.Conn {
			carrier := "h2"
			if info.Direct {
				carrier = "direct"
			}
			return col.WrapConn(raw, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:      "helix_client",
					Carrier:    carrier,
					Profile:    stealthProf,
					Workload:   "live_vpn",
					SNI:        info.SNI,
					DesyncMode: info.DesyncMode,
					OuterPQ:    info.OuterPQ,
				},
				ServerSide: false,
				KeepSNI:    true,
			})
		}
	}
	return reality.DialOptions{
		ServerCertPin:   certPin,
		ServerStaticPub: spub,
		ShortID:         shortID,
		MultiUserAuth:   cfg.MultiUserAuth && shortID != ([8]byte{}),
		DialContext:     e.getOuterDialer(),
		WrapWireConn:    wrapWire,
		DesyncMode:      e.CurrentDesyncMode(),
		OSProfile:       reality.OSProfileAuto,
		DisableOuterPQ:  !cfg.OuterPQ || e.forceClassicOuterPQ.Load(),
	}, nil
}

// dialSNICandidates returns the ordered SNI list for Reality outer dials.
// Merges cfg.SNI, cfg.AltSNIs, and any live Signed Server Statement AltSNIs (fm.ManifestAltSNIs()).
// When cfg.AltSNIs is empty and cfg.SNI is part of reality.DefaultDonors (e.g. a saved legacy
// URI with en.wikipedia.org), the other DefaultDonors SNIs are automatically appended so a
// silent ISP SNI blackhole recovers cleanly without manual URI edits.
func (e *ClientEngine) dialSNICandidates(cfg Config) []string {
	var manifestSNIs []string
	if fm := e.getFailoverManager(); fm != nil {
		manifestSNIs = fm.ManifestAltSNIs()
	}
	candidates := make([]string, 0, 1+len(cfg.AltSNIs)+len(manifestSNIs)+len(reality.DefaultDonors))
	seen := make(map[string]struct{}, 16)
	addSNI := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		low := strings.ToLower(s)
		if _, dup := seen[low]; dup {
			return
		}
		seen[low] = struct{}{}
		candidates = append(candidates, s)
	}
	addSNI(cfg.SNI)
	for _, alt := range cfg.AltSNIs {
		addSNI(alt)
	}
	for _, malt := range manifestSNIs {
		addSNI(malt)
	}
	if !cfg.MultiUserAuth && len(cfg.AltSNIs) == 0 && len(manifestSNIs) == 0 && cfg.SNI != "" {
		primaryLow := strings.ToLower(strings.TrimSpace(cfg.SNI))
		inDefaultPool := false
		defaultHosts := make([]string, 0, len(reality.DefaultDonors))
		for _, d := range reality.DefaultDonors {
			h := d
			if parsed, _, err := net.SplitHostPort(d); err == nil && parsed != "" {
				h = parsed
			}
			defaultHosts = append(defaultHosts, h)
			if strings.EqualFold(h, primaryLow) {
				inDefaultPool = true
			}
		}
		if inDefaultPool {
			for _, h := range defaultHosts {
				addSNI(h)
			}
		}
	}
	if len(candidates) > 1 && strings.TrimSpace(cfg.ShortID) != "" {
		if uid, err := ParseShortID(cfg.ShortID); err == nil && uid != ([8]byte{}) {
			var epoch uint64
			if fm := e.getFailoverManager(); fm != nil {
				epoch = fm.ManifestEpoch()
			}
			// Stage 5 (R7 Block-A-Mole, IMPROVEMENT_PLAN §4.1):
			// Enforce strict k-anonymous subset containment for multi-user URIs!
			// Never append the full remaining pool behind the user's k-subset; instead,
			// restrict active candidates to DeriveUserSNISubset(pool, uid, epoch, k=8)
			// and rotate fresh subsets solely via SignedServerStatement epoch updates.
			if cfg.MultiUserAuth {
				if len(manifestSNIs) > 0 {
					candidates = reality.DeriveUserSNISubset(candidates, uid, epoch, reality.DefaultUserSNISubsetSize)
				} else if len(candidates) > reality.DefaultUserSNISubsetSize {
					candidates = reality.DeriveUserSNISubset(candidates, uid, epoch, reality.DefaultUserSNISubsetSize)
				}
			} else if len(cfg.AltSNIs) > 0 || len(manifestSNIs) > 0 {
				candidates = reality.OrderUserSNIsWithFallback(candidates, uid, epoch, reality.DefaultUserSNISubsetSize)
			} else if len(candidates) > 2 {
				tail := reality.OrderUserSNIsWithFallback(candidates[1:], uid, epoch, reality.DefaultUserSNISubsetSize)
				candidates = append([]string{candidates[0]}, tail...)
			}
		}
	}
	return candidates
}

// currentDialSNI returns the active SNI, rotating through dialSNICandidates when
// StallBreaker/torst escalation or silent SNI-blackhole timeout advances activeSNIIdx,
// while skipping any SNIs currently in failure cooldown (unless all are cooled).
func (e *ClientEngine) currentDialSNI(cfg Config) string {
	candidates := e.dialSNICandidates(cfg)
	if len(candidates) <= 1 {
		if len(candidates) == 1 {
			return candidates[0]
		}
		return cfg.SNI
	}
	if e.desyncLevel.Load() < 3 && e.activeSNIIdx.Load() == 0 {
		// Still respect cooldown on primary SNI if it recently timed out / blackholed.
		e.desyncMu.Lock()
		primaryCooled := len(e.sniCooldown) > 0 && time.Now().Before(e.sniCooldown[strings.ToLower(candidates[0])])
		e.desyncMu.Unlock()
		if !primaryCooled {
			return candidates[0]
		}
	}
	rawIdx := int(e.activeSNIIdx.Load())
	if rawIdx < 0 {
		rawIdx = -rawIdx
	}
	start := rawIdx % len(candidates)
	now := time.Now()
	e.desyncMu.Lock()
	if len(e.sniCooldown) > 0 {
		for off := 0; off < len(candidates); off++ {
			cand := candidates[(start+off)%len(candidates)]
			if !now.Before(e.sniCooldown[strings.ToLower(cand)]) {
				e.desyncMu.Unlock()
				return cand
			}
		}
	}
	e.desyncMu.Unlock()
	return candidates[start]
}

func (e *ClientEngine) markSNICooldownLocked(sni string, d time.Duration) {
	key := strings.ToLower(strings.TrimSpace(sni))
	if key == "" {
		return
	}
	if e.sniCooldown == nil {
		e.sniCooldown = make(map[string]time.Time, 8)
	}
	e.sniCooldown[key] = time.Now().Add(d)
}

func (e *ClientEngine) onHealthyRealityDial(cfg Config) {
	e.pqTimeoutStreak.Store(0)
	e.desyncTimeoutStreak.Store(0)
	e.lastPQStrikeAttempt.Store(0)
	e.lastDesyncStrikeAttempt.Store(0)
	base := initialDesyncLevel(cfg.DesyncMode)
	cur := e.desyncLevel.Load()
	if cur <= base {
		return
	}
	lastEsc := e.lastDesyncEscalateUnix.Load()
	now := time.Now().Unix()
	if lastEsc > 0 && now-lastEsc >= 600 {
		e.desyncMu.Lock()
		if e.desyncLevel.Load() > base && time.Now().Unix()-e.lastDesyncEscalateUnix.Load() >= 600 {
			e.desyncLevel.Add(-1)
			e.lastDesyncEscalateUnix.Store(now)
		}
		e.desyncMu.Unlock()
	}
}

func isDialTimeoutErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

// handleSNITimeoutRotation rotates activeSNIIdx when a 1-segment ClientHello hits a silent
// ISP/TSPU SNI blackhole timeout (e.g. Rostelecom GPON silently dropping en.wikipedia.org).
// Only advances when the failed SNI still matches the currently selected SNI so concurrent
// Happy Eyeballs legs never double-skip a healthy fallback SNI.
func (e *ClientEngine) handleSNITimeoutRotation(failedSNI string, dialErr error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	candidates := e.dialSNICandidates(cfg)
	if len(candidates) <= 1 {
		return
	}
	e.desyncMu.Lock()
	curIdx := int(e.activeSNIIdx.Load()) % len(candidates)
	if curIdx < 0 {
		curIdx = -curIdx
	}
	if failedSNI != "" && !strings.EqualFold(candidates[curIdx], failedSNI) {
		e.desyncMu.Unlock()
		return
	}
	if failedSNI != "" {
		e.markSNICooldownLocked(failedSNI, 5*time.Minute)
	}
	newRaw := e.activeSNIIdx.Add(1)
	nextIdx := int(newRaw) % len(candidates)
	if nextIdx < 0 {
		nextIdx = -nextIdx
	}
	// Skip cooled candidates if another uncooled SNI is available.
	now := time.Now()
	for off := 0; off < len(candidates); off++ {
		tryIdx := (nextIdx + off) % len(candidates)
		if !now.Before(e.sniCooldown[strings.ToLower(candidates[tryIdx])]) {
			nextIdx = tryIdx
			e.activeSNIIdx.Store(int32(tryIdx))
			break
		}
	}
	nextSNI := candidates[nextIdx]
	e.stallEscalations.Add(1)
	e.desyncMu.Unlock()

	e.Logf("ClientHello timed out on sni=%s (possible TSPU SNI blackhole: %v) -> rotating next dial to sni=%s",
		failedSNI, dialErr, nextSNI)
	if col := e.getTelemetry(); col != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "sni_timeout_rotate",
			Carrier:    "helix",
			SNI:        failedSNI,
			DesyncMode: e.CurrentDesyncMode(),
			OuterPQ:    &pq,
			ErrClass:   diag.ClassifyError(dialErr),
			Error:      errStr,
			Detail: map[string]any{
				"failed_sni": failedSNI,
				"next_sni":   nextSNI,
			},
		})
	}
	if e.Diag != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "sni_timeout_rotate",
			Error:   errStr,
			Detail: map[string]any{
				"failed_sni": failedSNI,
				"next_sni":   nextSNI,
			},
		})
	}
}

// handleFastTorstEscalation immediately escalates outer Reality desync on ClientHello TCP RST / abrupt EOF
// (level 0 -> tlsrec_soft, level 1 -> tlsrec, level 2+ -> rotate AltSNIs) without waiting for StallBreaker.
func (e *ClientEngine) handleFastTorstEscalation(dialErr error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	prevSNI := e.currentDialSNI(cfg)

	e.desyncMu.Lock()
	e.stallEscalations.Add(1)
	e.lastDesyncEscalateUnix.Store(time.Now().Unix())
	// v8.2.7: If this ISP/TSPU recently dropped fragmented ClientHellos, keep 1-segment DesyncNone
	// and rotate SNI directly instead of re-entering a fragmentation death spiral.
	if initialDesyncLevel(cfg.DesyncMode) == 0 && time.Now().Unix() < e.desyncSuppressedUntil.Load() {
		e.desyncLevel.Store(0)
		e.markSNICooldownLocked(prevSNI, 2*time.Minute)
		e.activeSNIIdx.Add(1)
		e.desyncMu.Unlock()
		nextSNI := e.currentDialSNI(cfg)
		e.Logf("Fast torst (fragmentation suppressed): ClientHello RST/EOF -> keeping 1-segment DesyncNone, rotating SNI %s -> %s (err=%v)",
			prevSNI, nextSNI, dialErr)
		return
	}
	prev := e.desyncLevel.Load()
	var next int32
	switch {
	case prev <= 0:
		next = 1
		e.desyncLevel.Store(1)
	case prev == 1:
		next = 2
		e.desyncLevel.Store(2)
	default:
		next = 3
		e.desyncLevel.Store(3)
		e.markSNICooldownLocked(prevSNI, 2*time.Minute)
		e.activeSNIIdx.Add(1)
	}
	mode := e.CurrentDesyncMode()
	e.desyncMu.Unlock()

	nextSNI := e.currentDialSNI(cfg)
	e.Logf("Fast torst: ClientHello RST/EOF -> escalating next dial to desync=%s (level=%d, sni=%s, err=%v)",
		mode, next, nextSNI, dialErr)
	if col := e.getTelemetry(); col != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "torst_escalate",
			Carrier:    "helix",
			SNI:        prevSNI,
			DesyncMode: mode,
			OuterPQ:    &pq,
			ErrClass:   diag.ClassifyError(dialErr),
			Error:      errStr,
			Detail: map[string]any{
				"desync_level": next,
				"next_sni":     nextSNI,
			},
		})
	}
	if e.Diag != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "torst_escalate",
			Error:   errStr,
			Detail: map[string]any{
				"desync_level": next,
				"desync_mode":  mode,
				"next_sni":     nextSNI,
			},
		})
	}
}

// handleStallEscalation escalates next Reality dials ONLY on genuine early TSPU curtains
// (wire-confirmed ackedBytes <= 64 KiB && rxBytes <= 128 KiB). Mid-stream congestion stalls
// after substantial traffic replace the hung leg without forcing tlsrec or burning healthy SNIs.
// When 3+ curtains hit within 45s (IP-level curtain / mobile whitelist), SNI rotation is throttled
// to once per 30s so the entire SNI pool is not burned during an IP-level block (v8.2.5).
func (e *ClientEngine) handleStallEscalation(legID uint64, carrier string, txBytes, ackedBytes, rxBytes int64, curtain bool) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	prevSNI := e.currentDialSNI(cfg)

	const (
		maxCurtainAckedBytes int64 = 64 * 1024
		maxCurtainRxBytes    int64 = 128 * 1024
	)
	if !curtain || ackedBytes > maxCurtainAckedBytes || rxBytes > maxCurtainRxBytes {
		e.Logf("Leg congestion stall (leg=%d carrier=%s tx=%dB acked=%dB rx=%dB curtain=%v) -> replacing leg on same SNI=%s without desync escalation",
			legID, carrier, txBytes, ackedBytes, rxBytes, curtain, prevSNI)
		if col := e.getTelemetry(); col != nil {
			pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
			col.RecordEvent(telemetry.DPIEvent{
				Kind:       "leg_congestion_stall",
				Carrier:    carrier,
				SNI:        prevSNI,
				DesyncMode: e.CurrentDesyncMode(),
				OuterPQ:    &pq,
				TxBytes:    txBytes,
				RxBytes:    rxBytes,
				ErrClass:   "congestion_stall",
				Detail: map[string]any{
					"leg_id":      legID,
					"curtain":     curtain,
					"acked_bytes": ackedBytes,
					"rx_bytes":    rxBytes,
				},
			})
		}
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Level:   "info",
				Carrier: "helix",
				Kind:    "leg_congestion_stall",
				Detail: map[string]any{
					"leg_id":      legID,
					"leg_carrier": carrier,
					"tx_bytes":    txBytes,
					"acked_bytes": ackedBytes,
					"rx_bytes":    rxBytes,
					"curtain":     curtain,
					"sni":         prevSNI,
				},
			})
		}
		return
	}

	e.desyncMu.Lock()
	nowSec := time.Now().Unix()
	prev := e.desyncLevel.Load()
	suppressed := initialDesyncLevel(cfg.DesyncMode) == 0 && nowSec < e.desyncSuppressedUntil.Load()
	willRotateSNI := suppressed || prev >= 2

	// Debounce rapid parallel-leg SNI burn whenever this event would rotate the SNI
	// (both at level >= 3 AND while fragmentation suppression is active, IMPROVEMENT_PLAN §2.1).
	if willRotateSNI && e.lastStallSNIRotateUnix > 0 && nowSec-e.lastDesyncEscalateUnix.Load() < 3 {
		e.desyncMu.Unlock()
		return
	}
	if e.curtainBurstStartUnix == 0 || nowSec-e.curtainBurstStartUnix > 45 {
		e.curtainBurstStartUnix = nowSec
		e.curtainBurstCount = 1
	} else {
		e.curtainBurstCount++
	}
	burstCount := e.curtainBurstCount

	// IP-level curtain / mobile whitelist guard (v8.2.5 + v8.2.8 §2.1): if >=3 curtains occurred
	// within 45s and this event would rotate SNI (whether at level >= 3 or during fragmentation
	// suppression), throttle further SNI burns to once per 30s while xmuxPacer applies backoff.
	if willRotateSNI && burstCount >= 3 && e.lastIPCurtainRotateUnix > 0 && nowSec-e.lastIPCurtainRotateUnix < 30 {
		mode := e.CurrentDesyncMode()
		e.desyncMu.Unlock()
		e.Logf("IP-curtain/whitelist backoff active (leg=%d burst=%d tx=%dB acked=%dB rx=%dB) -> holding SNI=%s without burning pool",
			legID, burstCount, txBytes, ackedBytes, rxBytes, prevSNI)
		if col := e.getTelemetry(); col != nil {
			pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
			col.RecordEvent(telemetry.DPIEvent{
				Kind:       "ip_curtain_backoff",
				Carrier:    carrier,
				SNI:        prevSNI,
				DesyncMode: mode,
				OuterPQ:    &pq,
				TxBytes:    txBytes,
				RxBytes:    rxBytes,
				ErrClass:   "ip_curtain_backoff",
				Detail: map[string]any{
					"leg_id":      legID,
					"burst_count": burstCount,
					"acked_bytes": ackedBytes,
					"rx_bytes":    rxBytes,
				},
			})
		}
		return
	}

	e.stallEscalations.Add(1)
	e.lastDesyncEscalateUnix.Store(nowSec)
	var next int32
	// v8.2.7: When fragmentation is suppressed (ISP drops multi-segment ClientHellos), rotate SNI
	// while keeping clean 1-segment ClientHellos (desyncLevel=0) instead of re-fragmenting.
	if suppressed {
		next = 0
		e.desyncLevel.Store(0)
		e.markSNICooldownLocked(prevSNI, 2*time.Minute)
		e.activeSNIIdx.Add(1)
		e.lastStallSNIRotateUnix = nowSec
		if burstCount >= 2 {
			e.lastIPCurtainRotateUnix = nowSec
		}
	} else if prev < 2 {
		next = 2
		e.desyncLevel.Store(2)
	} else {
		next = 3
		e.desyncLevel.Store(3)
		e.markSNICooldownLocked(prevSNI, 2*time.Minute)
		e.activeSNIIdx.Add(1)
		e.lastStallSNIRotateUnix = nowSec
		if burstCount >= 2 {
			e.lastIPCurtainRotateUnix = nowSec
		}
	}
	mode := e.CurrentDesyncMode()
	e.desyncMu.Unlock()

	nextSNI := e.currentDialSNI(cfg)
	e.Logf("StallBreaker triggered (leg=%d carrier=%s tx=%dB acked=%dB rx=%dB curtain=%v) -> escalating next dial to desync=%s (level=%d, sni=%s)",
		legID, carrier, txBytes, ackedBytes, rxBytes, curtain, mode, next, nextSNI)
	if col := e.getTelemetry(); col != nil {
		pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "stall_escalate",
			Carrier:    carrier,
			SNI:        prevSNI,
			DesyncMode: mode,
			OuterPQ:    &pq,
			TxBytes:    txBytes,
			RxBytes:    rxBytes,
			ErrClass:   "stall_16kb",
			Detail: map[string]any{
				"leg_id":       legID,
				"curtain":      curtain,
				"acked_bytes":  ackedBytes,
				"rx_bytes":     rxBytes,
				"desync_level": next,
				"next_sni":     nextSNI,
			},
		})
	}
	if e.Diag != nil {
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "stall_escalate",
			Detail: map[string]any{
				"leg_id":       legID,
				"leg_carrier":  carrier,
				"tx_bytes":     txBytes,
				"acked_bytes":  ackedBytes,
				"rx_bytes":     rxBytes,
				"curtain":      curtain,
				"desync_level": next,
				"desync_mode":  mode,
				"next_sni":     nextSNI,
			},
		})
	}
}

// TriggerNetworkHandover proactively refreshes active Helix legs on mobile Wi-Fi <-> LTE roaming.
func (e *ClientEngine) TriggerNetworkHandover() {
	e.desyncMu.Lock()
	e.curtainBurstCount = 0
	e.curtainBurstStartUnix = 0
	e.lastIPCurtainRotateUnix = 0
	e.lastStallSNIRotateUnix = 0
	e.desyncMu.Unlock()
	if col := e.getTelemetry(); col != nil {
		col.RecordEvent(telemetry.DPIEvent{
			Kind:    "handover",
			Carrier: "helix",
		})
	}
	e.sessMu.Lock()
	hs := e.helixSess
	e.sessMu.Unlock()
	if hs != nil && !hs.IsClosed() {
		e.Logf("Network change detected -> proactive Helix make-before-break handover")
		hs.TriggerNetworkHandover()
	}
}

func (e *ClientEngine) Status() EngineStatus {
	e.mu.Lock()
	cfg := e.cfg
	running := e.running
	ac := e.activeCarrier
	st := e.startedAt
	pr := e.lastProbe
	lastConnErr := e.lastConnectErr
	e.mu.Unlock()

	e.logMu.Lock()
	logsCopy := append([]string(nil), e.logs...)
	e.logMu.Unlock()

	var up int64
	if running {
		up = int64(time.Since(st).Seconds())
	}
	var hCar string
	var hLegs int
	var hHO, hRot, h0RTT, hCov, hRLNC, hSTORM, fecS, fecR int64
	var hEp, hSPQR uint32
	e.sessMu.Lock()
	if e.helixSess != nil {
		hCar = e.helixSess.ActiveCarrier()
		hLegs = e.helixSess.ActiveLegCount()
		hHO = e.helixSess.Handovers.Load()
		hRot = e.helixSess.Rotations.Load()
		h0RTT = e.helixSess.ZeroRTTResumes.Load()
		hCov = e.helixSess.CoverCellsSent.Load()
		hRLNC = e.helixSess.RLNCRecovered.Load()
		hSTORM = e.helixSess.STORMP0Mirrored.Load()
		hEp = e.helixSess.PQEpochs.Load()
		hSPQR = e.helixSess.SPQREpochs.Load()
	}
	var udpFastActive bool
	var udpFastRTTMs int64
	if e.udpSidecar != nil {
		udpFastActive = e.udpSidecar.Healthy()
		udpFastRTTMs = e.udpSidecar.RTT().Milliseconds()
	}
	fecS, fecR = e.optCarrierStatsLocked()
	e.sessMu.Unlock()

	var activeEpName, activeTier string
	var epCount int
	var activeHost = cfg.ServerHost
	if cfg.Carrier == CarrierMail {
		activeHost = cfg.EffectiveMailIMAPAddr()
	}
	if fm := e.getFailoverManager(); fm != nil {
		epCount = fm.Count()
		_, ep := fm.Active()
		activeEpName = ep.Name
		activeTier = ep.Tier
		if cfg.Carrier != CarrierMail && ep.ServerHost != "" {
			activeHost = ep.ServerHost
		}
	}

	var telStats *telemetry.CollectorStats
	if col := e.getTelemetry(); col != nil {
		stCopy := col.Stats()
		telStats = &stCopy
	}

	return EngineStatus{
		Version:           "8.2.7",
		LastConnectErr:    lastConnErr,
		Running:           running,
		ActiveCarrier:     ac,
		Configured:        cfg.Carrier,
		StealthProfile:    NormalizeStealthProfile(cfg.StealthProfile),
		DesyncMode:        e.CurrentDesyncMode(),
		StallEscalations:  e.stallEscalations.Load(),
		ServerHost:        activeHost,
		ActiveEndpoint:    activeEpName,
		ActiveTier:        activeTier,
		EndpointCount:     epCount,
		SocksAddr:         cfg.SocksAddr,
		HTTPAddr:         cfg.HTTPAddr,
		TxBytes:          e.txBytes.Load(),
		RxBytes:          e.rxBytes.Load(),
		ActiveConns:      e.activeConns.Load(),
		TotalConns:       e.totalConns.Load(),
		DirectConns:       e.directConns.Load(),
		SplitTunnel:       cfg.SplitTunnel,
		UDPRelay:          e.udpRelayEnabled.Load(),
		UDPFastPathActive: udpFastActive,
		UDPFastPathRTTMs:  udpFastRTTMs,
		UDPActiveSessions: e.udpActiveSessions.Load(),
		Failovers:         e.failovers.Load(),
		UptimeSec:        up,
		HelixCarrier:     hCar,
		HelixLegs:        hLegs,
		HelixHandovers:   hHO,
		HelixRotations:   hRot,
		HelixZeroRTT:     h0RTT,
		HelixCover:       hCov,
		HelixPQEpochs:    hEp,
		HelixSPQREpochs:  hSPQR,
		HelixRLNCRec:     hRLNC,
		HelixSTORMP0:     hSTORM,
		FECSent:          fecS,
		FECRecovered:     fecR,
		LastProbe:        pr,
		Telemetry:        telStats,
		Logs:             logsCopy,
	}
}

// RunSelfProbe tests Reality TCP/HTTPS (+ optional UDP carriers in full_carriers builds) against the server.
// Only invoked on explicit user-triggered diagnostics (never auto-fired on CarrierAuto Start, DPI-P0-7).
func (e *ClientEngine) RunSelfProbe(cfg Config) ProbeReport {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.RunSelfProbeContext(parent, cfg)
}

// RunSelfProbeContext runs explicit Self-Probe diagnostics bound to parent ctx so Stop() cancels in-flight probes (MEM-P2-1).
func (e *ClientEngine) RunSelfProbeContext(parent context.Context, cfg Config) ProbeReport {
	rep := ProbeReport{CheckedAt: time.Now().Format(time.RFC3339), Recommended: string(CarrierHelix)}
	if parent == nil {
		parent = context.Background()
	}
	if _, err := e.buildRealityDialOptions(cfg); err != nil {
		e.Logf("Self-Probe rejected (invalid pins): %v", err)
		return rep
	}
	tcpAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)

	e.Logf("Self-Probe: testing Reality TCP/HTTPS (%s, SNI=%s)...", tcpAddr, sni)
	t0 := time.Now()
	probeKey := sha256.Sum256([]byte("aether-selfprobe-" + cfg.PSK))
	aead, _ := chacha20poly1305.New(probeKey[:])
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ct := aead.Seal(nonce, nonce, []byte("AETHER-PROBE-V1"), nil)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return e.dialRealityConn(ctx, cfg, tcpAddr, sni, false)
		},
	}
	defer tr.CloseIdleConnections()

	probeCtx, cancel := context.WithTimeout(parent, 6*time.Second)
	e.probeCancelMu.Lock()
	e.probeSeq++
	probeID := e.probeSeq
	if e.probeCancels == nil {
		e.probeCancels = make(map[int]context.CancelFunc)
	}
	e.probeCancels[probeID] = cancel
	e.probeCancelMu.Unlock()
	defer func() {
		e.probeCancelMu.Lock()
		delete(e.probeCancels, probeID)
		e.probeCancelMu.Unlock()
		cancel()
	}()
	cli := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	if req, rerr := http.NewRequestWithContext(probeCtx, http.MethodPost, fmt.Sprintf("https://%s/api/v1/probe", sni), bytes.NewReader(ct)); rerr == nil {
		req.Header.Set("Content-Type", "application/octet-stream")
		if resp, err := cli.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if len(body) > 12+chacha20poly1305.Overhead {
				if dec, err := aead.Open(nil, body[:12], body[12:], nil); err == nil && string(dec) == "AETHER-OK-V1" {
					rep.TCPProbeOK = true
					rep.TCPRTTMs = float64(time.Since(t0).Milliseconds())
				}
			}
		}
	}

	if probeCtx.Err() == nil {
		e.probeOptCarriers(cfg, &rep)
	}

	e.mu.Lock()
	e.lastProbe = &rep
	e.mu.Unlock()
	e.Logf("Self-Probe done: TCP=%v(%.0fms) MASQUE=%v(%.0fms) Obscura=%v(%.0fms) -> %s",
		rep.TCPProbeOK, rep.TCPRTTMs, rep.MasqueOK, rep.MasqueRTTMs, rep.ObscuraOK, rep.ObscuraRTTMs, rep.Recommended)
	if e.Diag != nil {
		e.Diag.Record(diag.Event{
			Carrier: "probe",
			Kind:    "self_probe",
			Detail: map[string]any{
				"tcp_ok":      rep.TCPProbeOK,
				"tcp_ms":      rep.TCPRTTMs,
				"masque_ok":   rep.MasqueOK,
				"masque_ms":   rep.MasqueRTTMs,
				"obscura_ok":  rep.ObscuraOK,
				"obscura_ms":  rep.ObscuraRTTMs,
				"recommended": rep.Recommended,
			},
		})
	}
	return rep
}

// ProbeMailCarrierContext verifies IMAP login, capabilities (IDLE/LITERAL+/UIDPLUS),
// folder resolution, and a signed draft write->read->delete round-trip using the active outer dialer.
func (e *ClientEngine) ProbeMailCarrierContext(parent context.Context, cfg Config) (*mail_carrier.ProbeResult, error) {
	if parent == nil {
		parent = context.Background()
	}
	mcfg := cfg.MailCarrierConfig()
	mcfg.DialContext = e.getOuterDialer()
	mcfg.Logf = e.Logf

	pctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	res, err := mail_carrier.Probe(pctx, mcfg, true)
	if err != nil {
		e.Logf("Mail-Probe FAIL (%s / %s): %v", mcfg.ServerAddr, mcfg.Username, err)
	} else {
		e.Logf("Mail-Probe OK (%s, connect=%.0fms, draftRTT=%.0fms, tx=%s, rx=%s, caps=[%s])",
			res.ServerAddr, res.ConnectMs, res.DraftRTTMs, res.TxFolder, res.RxFolder, res.Capabilities)
	}
	if e.Diag != nil {
		ev := diag.Event{
			Carrier: "mail",
			Kind:    "mail_probe",
			Target:  mcfg.ServerAddr,
			Detail: map[string]any{
				"provider":      mcfg.Provider,
				"ok":            res != nil && res.OK,
				"connect_ms":    0.0,
				"draft_rtt_ms":  0.0,
				"capabilities":  "",
				"single_folder": res != nil && res.SingleFolder,
			},
		}
		if res != nil {
			ev.Detail["connect_ms"] = res.ConnectMs
			ev.Detail["draft_rtt_ms"] = res.DraftRTTMs
			ev.Detail["capabilities"] = res.Capabilities
		}
		if err != nil {
			ev.Level = "warn"
			ev.Error = err.Error()
		}
		e.Diag.Record(ev)
	}
	return res, err
}

func (e *ClientEngine) Start(cfg Config) error {
	e.startStopMu.Lock()
	defer e.startStopMu.Unlock()

	e.stopLocked()

	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = NormalizeDesyncMode(cfg.DesyncMode)
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	if cfg.SNI == "" {
		cfg.SNI = defaultSNIFromDonor()
	}

	// CODE-P1-07 / M-01: Fail closed immediately if ServerStaticPub (spub), ServerCertPin (certpin),
	// ShortID, or production PSK entropy is invalid.
	if _, err := e.buildRealityDialOptions(cfg); err != nil {
		return err
	}
	if cfg.Carrier == CarrierMail {
		if err := cfg.MailCarrierConfig().Validate(); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.ServerHost) == "" {
			cfg.ServerHost = cfg.EffectiveMailIMAPHost()
		}
	}
	if !isLoopbackTestHost(cfg.ServerHost) && !(cfg.Carrier == CarrierMail && isLoopbackTestHost(cfg.EffectiveMailIMAPHost())) {
		if err := ValidatePSK(cfg.PSK); err != nil {
			return err
		}
	}
	// CODE-P0-06: Explicit cronet mode strictly requires a valid WebPKI domain host (never raw IP).
	if cfg.Carrier == CarrierCronet && !IsCronetEligible(cfg) {
		return fmt.Errorf("cronet carrier requires a WebPKI domain host (not raw IP %q)", cfg.ServerHost)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	e.desyncLevel.Store(initialDesyncLevel(cfg.DesyncMode))
	e.activeSNIIdx.Store(0)
	e.forceClassicOuterPQ.Store(false)
	e.pqTimeoutStreak.Store(0)
	e.desyncTimeoutStreak.Store(0)
	e.desyncSuppressedUntil.Store(0)
	e.lastPQStrikeAttempt.Store(0)
	e.lastDesyncStrikeAttempt.Store(0)
	e.desyncMu.Lock()
	e.sniCooldown = nil
	e.curtainBurstCount = 0
	e.curtainBurstStartUnix = 0
	e.lastIPCurtainRotateUnix = 0
	e.lastStallSNIRotateUnix = 0
	e.desyncMu.Unlock()
	e.udpRelayEnabled.Store(cfg.UDPRelay)

	e.mu.Lock()
	e.cfg = cfg
	e.startedAt = time.Now()
	e.runCtx = runCtx
	e.runCancel = runCancel
	e.lastConnectErr = ""
	e.mu.Unlock()
	e.sessMu.Lock()
	e.failoverMgr.Store(NewFailoverManager(cfg))
	e.sessMu.Unlock()
	e.splitRouter.Store(NewSplitRouter(cfg))

	selected := cfg.Carrier
	if selected == CarrierAuto || selected == "" || selected == CarrierCronet || selected == CarrierXHTTP || selected == CarrierMail {
		// DPI-P0-7 / DPI-P1-03: Connect directly to Helix (Direct / XHTTP / Mail / H2Connect fallback)
		// without firing a telltale parallel 4ms Go-H2 Self-Probe socket on startup!
		selected = CarrierHelix
	}

	e.mu.Lock()
	e.activeCarrier = selected
	e.mu.Unlock()

	if selected == CarrierMasque || selected == CarrierObscura {
		// If optional UDP carrier isn't compiled in slim build, fall back seamlessly to Helix v7.2!
		if _, err := e.openOptStream(selected); err != nil {
			e.Logf("Carrier [%s] unavailable (%v), falling back to Aether-Helix v7.2...", selected, err)
			e.failovers.Add(1)
			selected = CarrierHelix
		}
	}
	// AUD-01: NEVER silently downgrade from Helix to unencrypted AnyTLS on warmup failure!
	if selected == CarrierHelix {
		if _, err := e.ensureHelix(); err != nil {
			e.Logf("Aether-Helix warmup deferred (%v); staying strictly on Helix (no plaintext downgrade)", err)
		}
	}

	socksLn, err := netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.SocksAddr)
	if err != nil {
		e.stopLocked()
		return fmt.Errorf("listen socks5 %s: %w", cfg.SocksAddr, err)
	}
	httpLn, err := netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.HTTPAddr)
	if err != nil {
		_ = socksLn.Close()
		e.stopLocked()
		return fmt.Errorf("listen http %s: %w", cfg.HTTPAddr, err)
	}

	e.mu.Lock()
	e.activeCarrier = selected
	e.socksLn = socksLn
	e.httpLn = httpLn
	e.running = true
	e.mu.Unlock()

	e.Logf("Aether v7.6 connected via [%s] (stealth=%s, desync=%s, split_tunnel=%v, udp_relay=%v) | SOCKS5=%s | HTTP=%s",
		selected, cfg.StealthProfile, e.CurrentDesyncMode(), cfg.SplitTunnel, cfg.UDPRelay, cfg.SocksAddr, cfg.HTTPAddr)
	if e.Diag != nil {
		e.Diag.Record(diag.Event{
			Carrier: string(selected),
			Kind:    "engine_start",
			Detail: map[string]any{
				"configured":      cfg.Carrier,
				"host":            cfg.ServerHost,
				"tcp_port":        cfg.TCPPort,
				"sni":             cfg.SNI,
				"stealth_profile": cfg.StealthProfile,
			},
		})
	}
	obs := func(proto, target string, tx, rx int64, ttfbMs, durMs float64, err error) {
		if e.Diag == nil {
			return
		}
		e.mu.Lock()
		ac := string(e.activeCarrier)
		e.mu.Unlock()
		if ttfbMs > 0 {
			e.Diag.Record(diag.Event{Carrier: ac, Kind: "ttfb", Target: target, DurationMs: ttfbMs, Detail: map[string]any{"proto": proto}})
		}
		ev := diag.Event{
			Carrier:    ac,
			Kind:       "stream_done",
			Target:     target,
			TxBytes:    tx,
			RxBytes:    rx,
			DurationMs: durMs,
			Detail:     map[string]any{"proto": proto},
		}
		if err != nil {
			ev.Level = "warn"
			ev.Error = err.Error()
		} else if rx == 0 && tx > 0 {
			ev.Level = "warn"
			ev.Error = "zero_rx_bytes"
			ev.ErrClass = "zero_rx"
		}
		e.Diag.Record(ev)
	}
	var socksUDPFn UDPRelayFunc
	if cfg.UDPRelay {
		socksUDPFn = func(assocCtx context.Context, local PacketRelay) error {
			return e.BridgeUDPWithRoute(assocCtx, local, nil, 0)
		}
	}
	go ServeSOCKS5WithUDPContext(runCtx, socksLn, e.DialTarget, socksUDPFn, &e.txBytes, &e.rxBytes, &e.activeConns, e.Logf, obs)
	go ServeHTTPProxyObservedContext(runCtx, httpLn, e.DialTarget, &e.txBytes, &e.rxBytes, &e.activeConns, e.Logf, obs)

	if col := e.getTelemetry(); col != nil {
		if col.HostRole() == "pc" {
			col.SetNetType(telemetry.DetectLocalNetType())
		}
		if col.Dir() != "" && !isLoopbackTestHost(cfg.ServerHost) && cfg.Carrier != CarrierMail && !e.disableBenignSampler.Load() {
			osProf := reality.OSProfileAuto
			if col.HostRole() == "android" {
				osProf = reality.OSProfileAndroid
			} else if col.HostRole() == "pc" {
				osProf = reality.OSProfileDesktop
			}
			sampler := telemetry.StartBenignSampler(runCtx, telemetry.BenignSamplerConfig{
				Collector: col,
				DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
					if fn := e.getOuterDialer(); fn != nil {
						return fn(dctx, network, addr)
					}
					return netutil.NewNoMPTCPDialer(10 * time.Second).DialContext(dctx, network, addr)
				},
				OSProfile: osProf,
			})
			e.telemetryMu.Lock()
			prev := e.benignSampler
			e.benignSampler = sampler
			e.telemetryMu.Unlock()
			if prev != nil {
				prev.Stop()
			}
		}
		// Periodic 15-minute client health & DPI pressure heartbeat (bound strictly to runCtx).
		go func(ctx context.Context, col *telemetry.Collector) {
			emit := func(kind string) {
				if col.HostRole() == "pc" {
					col.SetNetType(telemetry.DetectLocalNetType())
				}
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				st := e.Status()
				pq := cfg.OuterPQ && !e.forceClassicOuterPQ.Load()
				col.RecordEvent(telemetry.DPIEvent{
					Kind:       kind,
					Carrier:    string(st.ActiveCarrier),
					SNI:        e.currentDialSNI(cfg),
					DesyncMode: st.DesyncMode,
					OuterPQ:    &pq,
					TxBytes:    st.TxBytes,
					RxBytes:    st.RxBytes,
					Detail: map[string]any{
						"helix_carrier":       st.HelixCarrier,
						"helix_legs":          st.HelixLegs,
						"helix_handovers":     st.HelixHandovers,
						"helix_rotations":     st.HelixRotations,
						"stall_escalations":   st.StallEscalations,
						"failovers":           st.Failovers,
						"udp_fast_path":       st.UDPFastPathActive,
						"udp_fast_path_rttms": st.UDPFastPathRTTMs,
						"direct_conns":        st.DirectConns,
						"total_conns":         st.TotalConns,
						"goroutines":          runtime.NumGoroutine(),
						"heap_mb":             float64(ms.HeapAlloc) / (1024.0 * 1024.0),
					},
				})
			}
			emit("client_started")
			t := time.NewTicker(15 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					emit("health_heartbeat")
				}
			}
		}(runCtx, col)
	}
	return nil
}

func (e *ClientEngine) Stop() {
	e.startStopMu.Lock()
	defer e.startStopMu.Unlock()
	e.stopLocked()
}

func (e *ClientEngine) stopLocked() {
	e.stopGen.Add(1)

	e.mu.Lock()
	wasRunning := e.running
	e.running = false
	sln := e.socksLn
	hln := e.httpLn
	rc := e.runCancel
	e.socksLn = nil
	e.httpLn = nil
	e.runCancel = nil
	e.mu.Unlock()

	if rc != nil {
		rc()
	}
	e.telemetryMu.Lock()
	sampler := e.benignSampler
	e.benignSampler = nil
	e.telemetryMu.Unlock()
	if sampler != nil {
		sampler.Stop()
	}
	// MEM-P2-1: Cancel any in-flight RunSelfProbe calls immediately on Stop() even if Start() was not called.
	e.probeCancelMu.Lock()
	var activeProbes []context.CancelFunc
	for id, fn := range e.probeCancels {
		activeProbes = append(activeProbes, fn)
		delete(e.probeCancels, id)
	}
	e.probeCancelMu.Unlock()
	for _, fn := range activeProbes {
		fn()
	}
	if sln != nil {
		_ = sln.Close()
	}
	if hln != nil {
		_ = hln.Close()
	}

	e.sessMu.Lock()
	if e.udpSidecar != nil {
		_ = e.udpSidecar.Close()
		e.udpSidecar = nil
	}
	if e.helixSess != nil {
		_ = e.helixSess.Close()
		e.helixSess = nil
	}
	if e.anytlsPool != nil {
		e.anytlsPool.Close()
		e.anytlsPool = nil
	}
	e.closeOptCarriersLocked()
	e.sessMu.Unlock()

	if wasRunning {
		e.Logf("Aether disconnected cleanly.")
	}
}

func (e *ClientEngine) onRealityDialTimeout(ctx context.Context, cfg Config, sni string, rOpts reality.DialOptions, dialErr error) {
	// IMPROVEMENT_PLAN §2.2: Never blame SNI, desync, or OuterPQ when raw TCP connect itself
	// failed before any TLS ClientHello bytes were sent (unreachable server / endpoint outage).
	if phase, ok := reality.ErrorDialPhase(dialErr); ok && phase == reality.DialPhaseTCPConnect {
		e.Logf("TCP connect timed out before ClientHello (%v) -> leaving SNI/desync/PQ unchanged (endpoint-level failure)", dialErr)
		return
	}

	// Always rotate past a timed-out/blackholed SNI first.
	e.handleSNITimeoutRotation(sni, dialErr)

	// IMPROVEMENT_PLAN §2.3: Deduplicate Happy Eyeballs parallel legs (direct + h2connect) by
	// dial attempt ID so one failed connection attempt counts as at most 1 strike.
	attemptID := dialAttemptIDFromContext(ctx)

	// v8.2.7 Fragmentation Death-Spiral Breaker: RU ISP TSPU middleboxes drop trailing TCP
	// segments of fragmented ClientHellos (observed as incomplete peeked_bytes on VPS). If 2
	// consecutive dials time out while auto-desync is active (desyncLevel > 0), revert to clean
	// 1-segment DesyncNone immediately, clear cooldowns on SNIs that failed only while fragmented,
	// and suppress auto-fragmentation for 10 minutes on this network.
	if rOpts.DesyncMode != reality.DesyncNone && initialDesyncLevel(cfg.DesyncMode) == 0 {
		if attemptID == 0 || e.lastDesyncStrikeAttempt.Swap(attemptID) != attemptID {
			streak := e.desyncTimeoutStreak.Add(1)
			if streak >= 2 {
				e.desyncMu.Lock()
				wasLevel := e.desyncLevel.Swap(0)
				e.desyncTimeoutStreak.Store(0)
				e.desyncSuppressedUntil.Store(time.Now().Add(10 * time.Minute).Unix())
				e.sniCooldown = nil
				e.desyncMu.Unlock()
				if wasLevel > 0 {
					e.Logf("Fragmented ClientHello (%s) timed out %dx (possible TSPU multi-segment drop) -> reverting to 1-segment DesyncNone and suppressing fragmentation for 10m",
						rOpts.DesyncMode, streak)
					if e.Diag != nil {
						e.Diag.Record(diag.Event{
							Level:   "warn",
							Carrier: "helix",
							Kind:    "desync_fallback_single_seg",
							Error:   dialErr.Error(),
							Detail: map[string]any{
								"prev_desync_mode":  rOpts.DesyncMode,
								"prev_desync_level": wasLevel,
								"timeout_streak":    streak,
								"sni":               sni,
							},
						})
					}
				}
			}
		}
	}

	// If opt-in OuterPQ (2-segment ~1750B ClientHello) is enabled and times out twice (or on a
	// single-SNI server), fall back to 1-segment Chrome X25519 while keeping inner HLX9 ML-KEM-768.
	if !rOpts.DisableOuterPQ {
		if attemptID == 0 || e.lastPQStrikeAttempt.Swap(attemptID) != attemptID {
			streak := e.pqTimeoutStreak.Add(1)
			if streak >= 2 || len(e.dialSNICandidates(cfg)) <= 1 {
				if e.forceClassicOuterPQ.CompareAndSwap(false, true) {
					e.desyncMu.Lock()
					e.sniCooldown = nil
					e.desyncMu.Unlock()
					e.Logf("Outer PQ ClientHello timed out %dx (%v); switching to 1-segment Chrome X25519 + inner HLX9 ML-KEM-768", streak, dialErr)
					if col := e.getTelemetry(); col != nil {
						pq := false
						col.RecordEvent(telemetry.DPIEvent{
							Kind:       "pq_fallback_classical",
							Carrier:    "helix",
							SNI:        sni,
							DesyncMode: rOpts.DesyncMode,
							OuterPQ:    &pq,
							ErrClass:   diag.ClassifyError(dialErr),
							Error:      dialErr.Error(),
						})
					}
				}
			}
		}
	}
}

func (e *ClientEngine) dialRealityConn(ctx context.Context, cfg Config, addr, sni string, direct bool) (net.Conn, error) {
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}
	conn, err := reality.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, direct, rOpts)
	if err == nil {
		e.onHealthyRealityDial(cfg)
	} else {
		phase, hasPhase := reality.ErrorDialPhase(err)
		if hasPhase && phase == reality.DialPhaseTCPConnect {
			return nil, err
		}
		if ctx.Err() == nil && reality.IsClientHelloRSTOrEOF(err) {
			e.handleFastTorstEscalation(err)
		} else if isDialTimeoutErr(err) {
			e.onRealityDialTimeout(ctx, cfg, sni, rOpts, err)
		}
	}
	return conn, err
}

func (e *ClientEngine) dialSingleHelixCarrier(ctx context.Context, cfg Config, c string) (io.ReadWriteCloser, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	addr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}

	// CODE-P0-06: Never fire Android Cronet against raw-IP or self-signed Reality servers.
	if c == "cronet" && !IsCronetEligible(cfg) {
		return nil, fmt.Errorf("cronet leg disabled for non-WebPKI endpoint %q", cfg.ServerHost)
	}

	// Check registered platform-external leg dialers first (e.g. Android CronetCarrier)
	e.mu.Lock()
	extFn := e.extDialers[c]
	e.mu.Unlock()
	if extFn != nil {
		return extFn(ctx, cfg)
	}

	if c == "direct" {
		dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		conn, derr := e.dialRealityConn(dctx, cfg, addr, sni, true)
		cancel()
		if derr != nil {
			return nil, derr
		}
		// Phase B (ZTB v2 Bridge): Skip Hop-1 outer EKM wrapping when relaying through an untrusted
		// domestic bridge so E2E HLX9 X-Wing (pinned strictly to ExitStaticPub) completes cleanly!
		if strings.TrimSpace(cfg.ExitStaticPub) != "" || strings.TrimSpace(cfg.ExitPSK) != "" {
			return conn, nil
		}
		// Stage 2: Bind outer Reality TLS 1.3 RFC 5705 EKM directly into inner HLX9 handshake.
		return reality.WrapEKMConn(conn), nil
	}
	if c == "h2connect" {
		conn, derr := h2connect.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, h2connect.DialOptions{
			RealityOpts:       rOpts,
			DisguiseHeaders:   true,
			EnableDataPadding: true,
			HandshakeTimeout:  5 * time.Second,
		})
		if derr != nil {
			phase, hasPhase := reality.ErrorDialPhase(derr)
			if !hasPhase || phase != reality.DialPhaseTCPConnect {
				if ctx.Err() == nil && reality.IsClientHelloRSTOrEOF(derr) {
					e.handleFastTorstEscalation(derr)
				} else if isDialTimeoutErr(derr) {
					e.onRealityDialTimeout(ctx, cfg, sni, rOpts, derr)
				}
			}
		} else {
			e.onHealthyRealityDial(cfg)
		}
		return conn, derr
	}
	if c == "mail" {
		mcfg := cfg.MailCarrierConfig()
		mcfg.DialContext = e.getOuterDialer()
		mcfg.Logf = e.Logf
		return mail_carrier.Dial(ctx, mcfg)
	}
	if c == "xhttp" {
		downHost := strings.TrimSpace(cfg.XHTTPDownHost)
		if downHost != "" && !strings.Contains(downHost, ":") {
			downHost = fmt.Sprintf("%s:%d", downHost, cfg.TCPPort)
		}
		var anonEp uint64
		var anonEK []byte
		if fm := e.getFailoverManager(); fm != nil {
			if ep, ek, ok := fm.ManifestAnonPQWire(); ok {
				anonEp = ep
				anonEK = ek
			}
		}
		st, xerr := xhttp_carrier.Dial(ctx, xhttp_carrier.DialOptions{
			BasePath:           cfg.XHTTPPath,
			UploadHost:         addr,
			DownloadHost:       downHost,
			SNI:                sni,
			DialIP:             cfg.XHTTPDialIP,
			PSK:                cfg.PSK,
			UserID:             rOpts.ShortID,
			MultiUserAuth:      rOpts.MultiUserAuth,
			ServerStaticPub:    rOpts.ServerStaticPub,
			AnonPQEpoch:        anonEp,
			AnonPQEK:           anonEK,
			DialContext:        rOpts.DialContext,
			InsecureSkipVerify: cfg.XHTTPInsecureSkipVerify,
			HandshakeTimeout:   8 * time.Second,
		})
		if xerr != nil && anonEp > 0 {
			// If a long-offline client tried an evicted PQ anonymity epoch, clear cached epoch so retry re-syncs cleanly.
			if fm := e.getFailoverManager(); fm != nil {
				fm.ClearManifestAnonPQKey()
			}
		}
		return st, xerr
	}
	var raw io.ReadWriteCloser
	switch c {
	case "anytls":
		// CODE-P2-06: Per-leg ClientPool MUST NOT spawn idle background connections or stall Happy Eyeballs cancel.
		pool := anytls_tcp.NewClientPoolWithOptions(addr, sni, cfg.PSK, anytls_tcp.PoolOptions{
			RealityOpts:    rOpts,
			EnableIdlePool: false,
		})
		st, serr := pool.OpenStream(ctx)
		if serr != nil {
			pool.Close()
			err = serr
		} else {
			raw = &anytlsOwnedStream{ReadWriteCloser: st, pool: pool}
		}
	case "huma":
		raw = netguise_huma.DialWithOptions(addr, sni, cfg.PSK, netguise_huma.ClientOptions{
			RealityOpts: rOpts,
		})
	default:
		raw, err = e.dialOptHelixCarrier(ctx, cfg, c)
	}
	if err != nil {
		return nil, err
	}
	// CODE-P2-06: Bind ctx cancellation immediately so losing Happy Eyeballs legs (including Huma) abort promptly.
	stopCtx := context.AfterFunc(ctx, func() { _ = raw.Close() })
	wd := time.AfterFunc(8*time.Second, func() { _ = raw.Close() })
	err = WriteHelixLegHeader(raw)
	if err == nil {
		err = ReadConnectReply(raw)
	}
	wd.Stop()
	stopCtx()
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return raw, nil
}

// happyEyeballsStagger bounds how long dialHelixLeg waits for the primary carrier before
// starting a staggered fallback race. Set >= 1800ms so Reality's emulated DonorTLSms (~150-350ms)
// + DAITA pacing never triggers a telltale spurious 2nd TCP/TLS socket that aborts mid-handshake
// (DPI-P0-NEW-01), while an early error on leg 1 still triggers immediate failover.
const happyEyeballsStagger = 1800 * time.Millisecond

// dialHelixLeg implements N19 Happy Eyeballs (RFC 8305) staggered carrier race (max 2 concurrent attempts).
func (e *ClientEngine) dialHelixLeg(cfg Config, preferred string) (io.ReadWriteCloser, string, error) {
	baseOrder := defaultHelixOrder(preferred)
	e.mu.Lock()
	var customExt []string
	hasCronet := false
	for name := range e.extDialers {
		if name == "cronet" {
			hasCronet = true
			continue
		}
		customExt = append(customExt, name)
	}
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}

	// Whitelist Mail Mode strict isolation: NEVER race Happy Eyeballs against Cronet, direct TCP,
	// or any custom external dialer (zero non-IMAP packets even when ServerHost is a domain/empty).
	var order []string
	if preferred == "mail" {
		order = []string{"mail"}
	} else {
		// CODE-P0-06: Gate Android Cronet strictly to eligible WebPKI domain/CDN endpoints
		// (never against raw-IP Reality self-signed servers, and never stealing Happy Eyeballs slot 1 from h2connect!).
		cronetAllowed := hasCronet && IsCronetEligible(cfg)
		order = make([]string, 0, len(baseOrder)+len(customExt)+1)
		if preferred == "cronet" && cronetAllowed {
			order = append(order, "cronet")
			order = append(order, baseOrder...)
			order = append(order, customExt...)
		} else if len(baseOrder) >= 2 {
			// Slot 0: primary (direct), Slot 1: h2connect (uTLS Chrome 133 + Reality + EKM)
			order = append(order, baseOrder[0], baseOrder[1])
			order = append(order, customExt...)
			if cronetAllowed {
				order = append(order, "cronet")
			}
			order = append(order, baseOrder[2:]...)
		} else {
			order = append(order, baseOrder...)
			order = append(order, customExt...)
			if cronetAllowed {
				order = append(order, "cronet")
			}
		}
	}

	initialSNI := e.currentDialSNI(cfg)
	type dialRes struct {
		conn    io.ReadWriteCloser
		carrier string
		err     error
	}
	ctx, cancel := context.WithCancel(withDialAttemptID(runCtx, e.nextDialAttemptID.Add(1)))
	resCh := make(chan dialRes, 2)
	launched := 1
	go func(c string) {
		conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
		resCh <- dialRes{conn: conn, carrier: c, err: err}
	}(order[0])

	var lastErr error
	stagger := happyEyeballsStagger
	timer := time.NewTimer(stagger)
	completed := 0
	for completed < launched {
		select {
		case r := <-resCh:
			completed++
			if r.err == nil && r.conn != nil {
				timer.Stop()
				cancel()
				if completed < launched {
					go func() {
						if r2 := <-resCh; r2.conn != nil {
							_ = r2.conn.Close()
						}
					}()
				}
				return r.conn, r.carrier, nil
			}
			lastErr = r.err
			if launched == 1 && len(order) >= 2 {
				timer.Stop()
				launched = 2
				go func(c string) {
					conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
					resCh <- dialRes{conn: conn, carrier: c, err: err}
				}(order[1])
			}
		case <-timer.C:
			if launched == 1 && len(order) >= 2 {
				launched = 2
				go func(c string) {
					conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
					resCh <- dialRes{conn: conn, carrier: c, err: err}
				}(order[1])
			}
		}
	}
	timer.Stop()
	cancel()

	// If a silent TSPU SNI blackhole rotated activeSNIIdx away from initialSNI, immediately
	// retry the fastest zero-overhead "direct" leg on the newly rotated SNI(s) before slow fallbacks!
	if curSNI := e.currentDialSNI(cfg); curSNI != "" && !strings.EqualFold(curSNI, initialSNI) {
		maxRot := len(e.dialSNICandidates(cfg)) - 1
		if maxRot > 3 {
			maxRot = 3
		}
		for i := 0; i < maxRot; i++ {
			if runCtx.Err() != nil {
				return nil, "", runCtx.Err()
			}
			rotCtx := withDialAttemptID(runCtx, e.nextDialAttemptID.Add(1))
			conn, err := e.dialSingleHelixCarrier(rotCtx, cfg, "direct")
			if err == nil {
				return conn, "direct", nil
			}
			lastErr = err
		}
	}

	if len(order) > 2 {
		for _, c := range order[2:] {
			if runCtx.Err() != nil {
				return nil, "", runCtx.Err()
			}
			conn, err := e.dialSingleHelixCarrier(runCtx, cfg, c)
			if err == nil {
				return conn, c, nil
			}
			lastErr = err
		}
	}
	return nil, "", fmt.Errorf("all helix physical carriers failed: %w", lastErr)
}

type anytlsOwnedStream struct {
	io.ReadWriteCloser
	pool *anytls_tcp.ClientPool
}

func (a *anytlsOwnedStream) Close() error {
	err := a.ReadWriteCloser.Close()
	a.pool.Close()
	return err
}

func (e *ClientEngine) getFailoverManager() *FailoverManager {
	return e.failoverMgr.Load()
}

// NotifyNetworkChange clears failover/SNI cooldowns, resets desync escalation for the new network,
// and triggers lazy recovery check after Wi-Fi <-> LTE transitions.
func (e *ClientEngine) NotifyNetworkChange() {
	if fm := e.getFailoverManager(); fm != nil {
		fm.ResetCooldowns()
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	e.desyncMu.Lock()
	e.desyncLevel.Store(initialDesyncLevel(cfg.DesyncMode))
	e.activeSNIIdx.Store(0)
	e.forceClassicOuterPQ.Store(false)
	e.pqTimeoutStreak.Store(0)
	e.desyncTimeoutStreak.Store(0)
	e.desyncSuppressedUntil.Store(0)
	e.lastPQStrikeAttempt.Store(0)
	e.lastDesyncStrikeAttempt.Store(0)
	e.curtainBurstCount = 0
	e.curtainBurstStartUnix = 0
	e.lastIPCurtainRotateUnix = 0
	e.lastStallSNIRotateUnix = 0
	e.sniCooldown = nil
	e.desyncMu.Unlock()
}

func (e *ClientEngine) makeOuterUDPDialer() func(ctx context.Context, addr string) (*net.UDPConn, error) {
	outer := e.getOuterDialer()
	if outer == nil {
		return nil
	}
	return func(ctx context.Context, addr string) (*net.UDPConn, error) {
		c, err := outer(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		if uc, ok := c.(*net.UDPConn); ok {
			return uc, nil
		}
		_ = c.Close()
		raddr, rerr := net.ResolveUDPAddr("udp", addr)
		if rerr != nil {
			return nil, rerr
		}
		return net.DialUDP("udp", nil, raddr)
	}
}

func (e *ClientEngine) dialSessionForEndpoint(baseCfg Config, fm *FailoverManager, epIdx int, ep EndpointConfig) (*conflux.Session, error) {
	epCfg := baseCfg.ConfigForEndpoint(ep)
	exitSpubStr := ep.EffectiveExitStaticPub(baseCfg)
	exitPSK := ep.EffectiveExitPSK(baseCfg)

	var exitSpubBytes []byte
	if exitSpubStr != "" {
		var err error
		exitSpubBytes, err = DecodeKey32(exitSpubStr)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s invalid exit_static_pub: %w", ep.Name, err)
		}
	}

	mpCfg := conflux.DefaultMultiPathConfig()
	mpCfg.StealthProfile = NormalizeStealthProfile(epCfg.StealthProfile)
	mpCfg.XMUX = conflux.DefaultXMUXConfig()
	mpCfg.OnStall = func(ev conflux.StallEvent) {
		e.handleStallEscalation(ev.LegID, ev.Carrier, ev.TxBytes, ev.AckedBytes, ev.RxBytes, ev.CurtainDetected)
		if fm != nil {
			curIdx, _ := fm.Active()
			_ = fm.RecordOutcome(curIdx, false, 0)
		}
	}
	if e.lowMemoryMode.Load() || (runtime.GOOS == "linux" && (runtime.GOARCH == "arm64" || runtime.GOARCH == "arm")) {
		mpCfg.TargetLegs = 1
		mpCfg.MaxLegs = 4
		mpCfg.LowMemoryMode = true
		mpCfg.SessionReceiveWindow = 8 << 20
		mpCfg.MaxSessionRxBytes = 16 << 20
	}

	normStealth := NormalizeStealthProfile(epCfg.StealthProfile)
	hOpts := helix_crypto.Options{
		ServerStaticPub:          exitSpubBytes,
		RequireExplicitServerKey: exitSpubStr != "",
		StealthProfile:           normStealth,
		EnableScheduleDriven:     normStealth == StealthDAITAMax,
	}
	if epCfg.MultiUserAuth && fm != nil {
		if ep, ek, ok := fm.ManifestAnonPQWire(); ok {
			if uid, uerr := ParseShortID(epCfg.ShortID); uerr == nil && uid != ([8]byte{}) {
				hOpts.AnonPQUserID = uid
				hOpts.AnonPQEpoch = ep
				hOpts.AnonPQEK = ek
			}
		}
	}

	preferred := "direct"
	if epCfg.Carrier == CarrierMail {
		preferred = "mail"
	} else if epCfg.Carrier == CarrierXHTTP || NormalizeTier(ep.Tier) == TierCDN {
		preferred = "xhttp"
	} else if epCfg.Carrier == CarrierCronet {
		preferred = "cronet"
	}
	if preferred == "mail" {
		// Whitelist IMAP Drafts profile: 1 persistent Conflux leg backed by multi-lane parallel
		// IMAP APPEND workers inside mail_carrier, zero XMUX stream-reuse/time/byte rotations,
		// zero decoy Maybenot drafts, generous 45s timeouts, and a 4 MiB stream window.
		mpCfg.TargetLegs = 1
		mpCfg.MaxLegs = 1
		mpCfg.RotateInterval = 0
		mpCfg.RotateBytes = 0
		mpCfg.XMUX = conflux.XMUXConfig{Enabled: false}
		mpCfg.EnableMaybenot = false
		mpCfg.EnableSplitPath = false
		mpCfg.EnableCrossPathRLNC = false
		mpCfg.EnableSTORM = false
		mpCfg.RTOMin = 3 * time.Second
		mpCfg.PongTimeout = 45 * time.Second
		mpCfg.StallTimeout = 45 * time.Second
		mpCfg.OnStall = nil
		if mpCfg.StreamReceiveWindow < 4<<20 {
			mpCfg.StreamReceiveWindow = 4 << 20
		}
	}

	curIdx := epIdx
	curEp := ep
	curEpCfg := epCfg
	curPref := preferred
	var legStateMu sync.Mutex

	return conflux.NewClientSessionWithConfig(exitPSK, hOpts, mpCfg, func() (io.ReadWriteCloser, string, error) {
		legStateMu.Lock()
		idx := curIdx
		dialCfg := curEpCfg
		pref := curPref
		legStateMu.Unlock()

		tDial := time.Now()
		conn, carrier, derr := e.dialHelixLeg(dialCfg, pref)
		if derr == nil {
			if fm != nil {
				fm.RecordOutcome(idx, true, float64(time.Since(tDial).Microseconds())/1000.0)
			}
			return conn, carrier, nil
		}

		if fm != nil && baseCfg.Carrier != CarrierMail {
			fm.RecordOutcome(idx, false, 0)
			// Phase B Zero-Drop Same-Exit Continuity: if an alternate endpoint (e.g., RU ZTB v2 Bridge)
			// reaches the EXACT same ExitStaticPub, attach a live Conflux leg via the alternate route!
			if altIdx, altEp, ok := fm.SameExitAlternate(); ok {
				altCfg := baseCfg.ConfigForEndpoint(altEp)
				altPref := "direct"
				if altCfg.Carrier == CarrierMail {
					altPref = "mail"
				} else if altCfg.Carrier == CarrierXHTTP || NormalizeTier(altEp.Tier) == TierCDN {
					altPref = "xhttp"
				}
				tAlt := time.Now()
				altConn, altCarrier, altErr := e.dialHelixLeg(altCfg, altPref)
				if altErr == nil {
					fm.RecordOutcome(altIdx, true, float64(time.Since(tAlt).Microseconds())/1000.0)
					if changed, _ := fm.SetActive(altIdx); changed {
						e.failovers.Add(1)
						e.Logf("Phase B Zero-Drop Same-Exit failover: %s (%s) -> %s (%s) [Conflux session preserved!]",
							curEp.Name, curEp.Tier, altEp.Name, altEp.Tier)
					}
					legStateMu.Lock()
					curIdx = altIdx
					curEp = altEp
					curEpCfg = altCfg
					curPref = altPref
					legStateMu.Unlock()
					return altConn, altCarrier, nil
				}
				fm.RecordOutcome(altIdx, false, 0)
			}
		}
		return nil, "", derr
	})
}

// ensureHelix initializes or reuses the Helix-Conflux session using single-flight dialing
// OUTSIDE e.sessMu so Status(), Stop(), and concurrent callers never block on WAN RTT (AUD-20).
func (e *ClientEngine) ensureHelix() (*conflux.Session, error) {
	return e.ensureHelixContext(context.Background())
}

func (e *ClientEngine) ensureHelixContext(ctx context.Context) (*conflux.Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.sessMu.Lock()
	if e.helixSess != nil && !e.helixSess.IsClosed() {
		hs := e.helixSess
		e.sessMu.Unlock()
		return hs, nil
	}
	if fl := e.helixFlight; fl != nil {
		e.sessMu.Unlock()
		select {
		case <-fl.done:
			return fl.sess, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &helixDialFlight{done: make(chan struct{})}
	e.helixFlight = fl
	gen := e.stopGen.Load()
	fm := e.failoverMgr.Load()
	e.sessMu.Unlock()

	e.mu.Lock()
	cfg := e.cfg
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	if fm == nil {
		fm = NewFailoverManager(cfg)
	}

	activeIdx, activeEp := fm.Active()
	activeEpCfg := cfg.ConfigForEndpoint(activeEp)
	if _, _, pinErr := validateServerPins(activeEpCfg); pinErr != nil {
		e.sessMu.Lock()
		if e.helixFlight == fl {
			e.helixFlight = nil
		}
		e.sessMu.Unlock()
		fl.err = pinErr
		close(fl.done)
		return nil, fl.err
	}

	// Run single-flight session setup in a background goroutine so a caller whose ctx cancels
	// (e.g. Android DNS Reset()) returns immediately without blocking on WAN RTT!
	go func() {
		t0 := time.Now()
		usedIdx, usedEp := activeIdx, activeEp
		sess, err := e.dialSessionForEndpoint(cfg, fm, activeIdx, activeEp)

		// Phase B Event-Driven Tiered Failover: only when primary fails AND multiple endpoints exist,
		// run bounded tiered burst probe (Stage 1 direct -> Stage 2 cdn -> Stage 3 bridge) without 20s beacons!
		// Never fail over out of strict Whitelist Mail mode onto direct VPS/CDN endpoints.
		if err != nil && fm.Count() > 1 && runCtx.Err() == nil && cfg.Carrier != CarrierMail {
			fm.RecordOutcome(activeIdx, false, 0)
			bestIdx, bestEp, bestRTT, selErr := fm.SelectBestEndpoint(runCtx, activeIdx, func(pCtx context.Context, _ int, cand EndpointConfig) (time.Duration, error) {
				pt0 := time.Now()
				candCfg := cfg.ConfigForEndpoint(cand)
				pref := "direct"
				if candCfg.Carrier == CarrierMail {
					pref = "mail"
				} else if candCfg.Carrier == CarrierXHTTP || NormalizeTier(cand.Tier) == TierCDN {
					pref = "xhttp"
				}
				c, cerr := e.dialSingleHelixCarrier(pCtx, candCfg, pref)
				if cerr != nil {
					return 0, cerr
				}
				_ = c.Close()
				return time.Since(pt0), nil
			})
			if selErr == nil && bestIdx >= 0 {
				if changed, _ := fm.SetActive(bestIdx); changed {
					e.failovers.Add(1)
					e.Logf("Phase B Tiered Failover: %s (%s) -> %s (%s, probe=%dms)",
						activeEp.Name, activeEp.Tier, bestEp.Name, bestEp.Tier, bestRTT.Milliseconds())
				}
				usedIdx, usedEp = bestIdx, bestEp
				sess, err = e.dialSessionForEndpoint(cfg, fm, usedIdx, usedEp)
			}
		}
		durMs := float64(time.Since(t0).Milliseconds())

		e.sessMu.Lock()
		if e.helixFlight == fl {
			e.helixFlight = nil
		}
		if err == nil {
			if e.stopGen.Load() != gen {
				e.sessMu.Unlock()
				_ = sess.Close()
				fl.err = errors.New("engine stopped during helix session setup")
				close(fl.done)
				return
			}
			e.helixSess = sess
			fl.sess = sess
			if e.udpSidecar != nil {
				_ = e.udpSidecar.Close()
				e.udpSidecar = nil
			}
		} else {
			fl.err = err
		}
		e.sessMu.Unlock()
		close(fl.done)

		if err == nil {
			// v8.1: Install E2E Conflux control-plane extension handler for:
			//   - CmdManifest (0x0E): Signed Server Statement (Swell ePrint 2026/2924) auto-updating pool/SNIs!
			//   - CmdUDPMigrate (0x0F): Stork direct-UDP connection migration (arXiv:2610.06179) from Stage 2/3!
			exitSpubB, _ := DecodeKey32(usedEp.EffectiveExitStaticPub(cfg))
			exitPSK := usedEp.EffectiveExitPSK(cfg)
			sess.SetControlExtensionHandler(func(targetSess *conflux.Session, cmd byte, payload []byte) {
				switch cmd {
				case conflux.CmdManifest:
					stmt, uerr := helix_crypto.UnmarshalSignedStatement(payload)
					if uerr != nil {
						return
					}
					if applied, m, aerr := fm.ApplySignedManifest(stmt, exitSpubB); aerr == nil && applied {
						e.Logf("Aether-Manifest v8.1 applied signed statement (epoch=%d, endpoints=%d, altSNIs=%d, caps=%v)",
							m.Epoch, len(m.Endpoints), len(m.AltSNIs), m.Capabilities)
					}
				case conflux.CmdUDPMigrate:
					// Whitelist Mail mode must NEVER send direct UDP packets to the VPS IP!
					if usedEp.Carrier == CarrierMail || cfg.Carrier == CarrierMail {
						return
					}
					if (!cfg.UDPFastPath && cfg.UDPBulkPacingMbps <= 0) || NormalizeStealthProfile(cfg.StealthProfile) == StealthDAITAMax {
						return
					}
					// Direct tier already attaches UDP-Sidecar directly via wantUDP; skip redundant
					// Stork migration race on Direct unless no direct attach is active and UDP is down!
					if NormalizeTier(usedEp.Tier) == TierDirect && e.udpAttachActive.Load() {
						return
					}
					offer, oerr := udpsidecar.UnmarshalMigrationOffer(payload)
					if oerr != nil {
						return
					}
					e.sessMu.Lock()
					alreadyHealthy := e.udpSidecar != nil && e.udpSidecar.Healthy()
					stillCurrent := e.stopGen.Load() == gen && e.helixSess == targetSess
					e.sessMu.Unlock()
					if !stillCurrent || alreadyHealthy {
						return
					}
					if !e.udpAttachActive.CompareAndSwap(false, true) {
						return
					}
					defer e.udpAttachActive.Store(false)
					mCtx, mCancel := context.WithTimeout(runCtx, 2*time.Second)
					defer mCancel()
					uc, rtt, merr := udpsidecar.AttachMigratedClient(mCtx, offer, targetSess, udpsidecar.ClientOptions{
						ServerStaticPub: exitSpubB,
						FallbackKey:     exitPSK,
						EnableFEC:       true,
						SendCPSWarmup:   true,
						DialUDP:         e.makeOuterUDPDialer(),
					})
					if merr != nil {
						return
					}
					e.sessMu.Lock()
					if e.stopGen.Load() != gen || e.helixSess != targetSess {
						e.sessMu.Unlock()
						_ = uc.Close()
						return
					}
					if e.udpSidecar != nil {
						_ = e.udpSidecar.Close()
					}
					e.udpSidecar = uc
					e.sessMu.Unlock()
					e.Logf("Stork v8.1 migrated UDP fast-path directly to Exit %s/udp (rtt=%dms, SW-RLNC+Olympus)",
						offer.DirectAddr(), rtt.Milliseconds())
				}
			})

			// Phase C: Optionally attach lightweight stateless Helix-UDP-Sidecar (LWO/CPS + SW-RLNC + Olympus bulk)
			// on direct endpoints when enabled and NOT in DAITA-Max stealth profile!
			wantUDP := (cfg.UDPFastPath || cfg.UDPBulkPacingMbps > 0) &&
				NormalizeStealthProfile(cfg.StealthProfile) != StealthDAITAMax &&
				NormalizeTier(usedEp.Tier) == TierDirect &&
				usedEp.Carrier != CarrierMail &&
				cfg.Carrier != CarrierMail
			if wantUDP && e.udpAttachActive.CompareAndSwap(false, true) {
				uPort := usedEp.UDPPort
				if uPort == 0 {
					uPort = cfg.UDPSidecarPort
				}
				if uPort == 0 {
					uPort = usedEp.TCPPort
				}
				uAddr := fmt.Sprintf("%s:%d", usedEp.ServerHost, uPort)
				spubB, _ := DecodeKey32(usedEp.EffectiveExitStaticPub(cfg))
				go func(targetSess *conflux.Session, addr string, spub []byte, fallbackKey string, expectedGen uint64) {
					defer e.udpAttachActive.Store(false)
					pCtx, pCancel := context.WithTimeout(runCtx, 2*time.Second)
					defer pCancel()
					uc, uerr := udpsidecar.AttachClient(pCtx, addr, targetSess, udpsidecar.ClientOptions{
						ServerStaticPub: spub,
						FallbackKey:     fallbackKey,
						EnableFEC:       true,
						SendCPSWarmup:   true,
						DialUDP:         e.makeOuterUDPDialer(),
					})
					if uerr != nil {
						return
					}
					e.sessMu.Lock()
					if e.stopGen.Load() != expectedGen || e.helixSess != targetSess {
						e.sessMu.Unlock()
						_ = uc.Close()
						return
					}
					if e.udpSidecar != nil {
						_ = e.udpSidecar.Close()
					}
					e.udpSidecar = uc
					e.sessMu.Unlock()
					if uc.Healthy() {
						e.Logf("Phase C Helix-UDP-Sidecar active on %s/udp (rtt=%dms, LWO+GF256-FEC, brutal=%dMbps)",
							addr, uc.RTT().Milliseconds(), cfg.UDPBulkPacingMbps)
					} else {
						e.Logf("Phase C Helix-UDP-Sidecar probed %s/udp -> blocked/unreachable; seamless TCP fallback active", addr)
					}
				}(sess, uAddr, spubB, usedEp.EffectiveExitPSK(cfg), gen)
			}
		}

		if err != nil {
			e.mu.Lock()
			e.lastConnectErr = err.Error()
			e.mu.Unlock()
			if e.Diag != nil {
				e.Diag.Record(diag.Event{Level: "error", Carrier: "helix", Kind: "session_err", DurationMs: durMs, Error: err.Error()})
			}
			return
		}
		e.mu.Lock()
		e.lastConnectErr = ""
		e.mu.Unlock()
		e.Logf("Aether-Helix v8.0 ready (HLX9/HLC9 Canonical X-Wing | Endpoint=%s[%s] via [%s], sid=%s, %.0fms)",
			usedEp.Name, usedEp.Tier, sess.ActiveCarrier(), sess.IDHex[:8], durMs)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Carrier:    "helix",
				Kind:       "session_ok",
				SessionID:  sess.IDHex[:8],
				DurationMs: durMs,
				Detail: map[string]any{
					"pq":              "X-Wing(X25519+Kemeleon-ML-KEM-768)",
					"multipath":       true,
					"via":             sess.ActiveCarrier(),
					"endpoint":        usedEp.Name,
					"tier":            usedEp.Tier,
					"stealth_profile": cfg.StealthProfile,
				},
			})
		}
	}()

	select {
	case <-fl.done:
		return fl.sess, fl.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *ClientEngine) ensureAnyTLS() (*anytls_tcp.ClientPool, error) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if e.anytlsPool != nil {
		return e.anytlsPool, nil
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}
	e.anytlsPool = anytls_tcp.NewClientPoolWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), e.currentDialSNI(cfg), cfg.PSK, anytls_tcp.PoolOptions{
		RealityOpts:    rOpts,
		EnableIdlePool: true,
	})
	return e.anytlsPool, nil
}

// ActiveAnyTLSPaddingMD5 returns the MD5 digest of the active AnyTLS v2 PaddingScheme (if initialized).
func (e *ClientEngine) ActiveAnyTLSPaddingMD5() string {
	e.sessMu.Lock()
	pool := e.anytlsPool
	e.sessMu.Unlock()
	if pool == nil {
		return ""
	}
	return pool.PaddingSchemeMD5()
}

// nextFailoverCarrier defines safe failover transitions.
// AUD-01: NEVER silently downgrade from CarrierHelix to unencrypted CarrierAnyTLS or CarrierHuma!
func nextFailoverCarrier(c CarrierMode) (CarrierMode, bool) {
	switch c {
	case CarrierMasque:
		return CarrierHelix, true
	case CarrierObscura:
		return CarrierHelix, true
	default:
		return "", false
	}
}

// SplitRouter returns the active immutable SplitRouter for the current engine session.
func (e *ClientEngine) SplitRouter() *SplitRouter {
	return e.splitRouter.Load()
}

// DialDirectContext opens a direct (non-tunneled) TCP connection to target, used by Split Tunneling.
func (e *ClientEngine) DialDirectContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	t0 := time.Now()
	d := netutil.DisableMultipathTCPDialer(&net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	})
	conn, err := d.DialContext(ctx, "tcp", target)
	durMs := float64(time.Since(t0).Milliseconds())
	if err != nil {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: "direct", Kind: "stream_err", Target: target, DurationMs: durMs, Error: err.Error()})
		}
		return nil, err
	}
	e.directConns.Add(1)
	if e.Diag != nil {
		e.Diag.Record(diag.Event{Carrier: "direct", Kind: "stream_ok", Target: target, DurationMs: durMs})
	}
	// Stage 3 R0: Passively capture anonymized TLS record shapes on direct Split-Tunnel HTTPS flows
	// (KeepSNI=false -> ZERO user browsing domains/URLs ever written; non-TLS silently dropped).
	if col := e.getTelemetry(); col != nil {
		if _, port, perr := net.SplitHostPort(target); perr == nil && (port == "443" || port == "8443") {
			return col.WrapConn(conn, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:         "benign_direct",
					Carrier:       "direct_tls",
					Profile:       "benign",
					Workload:      "real_direct",
					ControlSource: "split_direct",
				},
				ServerSide: false,
				KeepSNI:    false,
				DropNonTLS: true,
			}), nil
		}
	}
	return conn, nil
}

// DialTarget opens a proxied (or split-tunnel direct) TCP connection to `target` ("host:port").
func (e *ClientEngine) DialTarget(target string) (io.ReadWriteCloser, error) {
	return e.DialTargetContext(context.Background(), target)
}

// DialTargetContext opens a proxied (or split-tunnel direct) TCP connection to `target` ("host:port") respecting ctx cancellation (MEM-P1-5).
func (e *ClientEngine) DialTargetContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.totalConns.Add(1)
	if sr := e.splitRouter.Load(); sr != nil && sr.MatchTarget(target) == RouteDirect {
		return e.DialDirectContext(ctx, target)
	}
	e.mu.Lock()
	cfg := e.cfg
	carrier := e.activeCarrier
	e.mu.Unlock()

	openAndConnect := func(c CarrierMode) (io.ReadWriteCloser, bool, error) {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		var st io.ReadWriteCloser
		var err error
		switch c {
		case CarrierHelix:
			hs, derr := e.ensureHelixContext(ctx)
			if derr != nil {
				return nil, ctx.Err() == nil, derr
			}
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			// Phase C (Mode 2): When UDPBulkPacingMbps > 0 and UDP-Sidecar is healthy,
			// route streams over Brutal-paced reliable UDP (with instant fallback to TCP Conflux)!
			if cfg.UDPBulkPacingMbps > 0 {
				e.sessMu.Lock()
				uc := e.udpSidecar
				e.sessMu.Unlock()
				if uc != nil && uc.Healthy() {
					if bst, berr := uc.OpenBulkStream(cfg.UDPBulkPacingMbps); berr == nil {
						if werr := WriteConnectHeader(bst, target); werr == nil {
							if rerr := ReadConnectReply(bst); rerr == nil {
								return bst, false, nil
							}
						}
						_ = bst.Close()
					}
				}
			}
			st, err = hs.OpenStreamWithTarget(target)
			if err != nil {
				expired := hs.SessionExpired()
				e.sessMu.Lock()
				if e.helixSess == hs {
					_ = hs.Close()
					e.helixSess = nil
				}
				e.sessMu.Unlock()
				// v8.1.1: If the prior Helix session auto-closed (e.g. server idle eviction / restart),
				// transparently reconnect a fresh Conflux session ONCE instead of failing over to slower carriers!
				if ctx.Err() == nil && (expired || hs.IsClosed()) {
					if fresh, ferr := e.ensureHelixContext(ctx); ferr == nil {
						if st2, serr := fresh.OpenStreamWithTarget(target); serr == nil {
							return st2, false, nil
						}
					}
				}
				return nil, true, err
			}
			if ctx.Err() != nil {
				_ = st.Close()
				return nil, false, ctx.Err()
			}
			return st, false, nil

		case CarrierMasque, CarrierObscura:
			st, err = e.openOptStream(c)
			if err != nil {
				return nil, true, err
			}

		case CarrierAnyTLS:
			pool, perr := e.ensureAnyTLS()
			if perr != nil {
				return nil, false, perr
			}
			st, err = pool.OpenStream(ctx)
			if err != nil {
				return nil, ctx.Err() == nil, err
			}

		case CarrierHuma:
			rOpts, rerr := e.buildRealityDialOptions(cfg)
			if rerr != nil {
				return nil, false, rerr
			}
			st = netguise_huma.DialWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), e.currentDialSNI(cfg), cfg.PSK, netguise_huma.ClientOptions{
				RealityOpts: rOpts,
			})
		default:
			return nil, false, fmt.Errorf("unknown carrier %s", c)
		}

		deadline := 7 * time.Second
		if c == CarrierHuma {
			deadline = 12 * time.Second
		}
		if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Now().Add(deadline))
		}
		stopCtx := context.AfterFunc(ctx, func() { _ = st.Close() })
		watchdog := time.AfterFunc(deadline, func() { _ = st.Close() })
		err = WriteConnectHeader(st, target)
		if err == nil {
			err = ReadConnectReply(st)
		}
		watchdog.Stop()
		stopCtx()
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			_ = st.Close()
			isCarrierErr := ctx.Err() == nil && !bytes.Contains([]byte(err.Error()), []byte("remote dial rejected"))
			if isCarrierErr {
				e.resetOptCarrierOnErr(c)
			}
			return nil, isCarrierErr, err
		}
		if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Time{})
		}
		return st, false, nil
	}

	t0 := time.Now()
	st, isCarrierErr, err := openAndConnect(carrier)
	for err != nil && isCarrierErr && cfg.Carrier == CarrierAuto {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "error", Carrier: string(carrier), Kind: "stream_err", Target: target, DurationMs: float64(time.Since(t0).Milliseconds()), Error: err.Error()})
		}
		next, ok := nextFailoverCarrier(carrier)
		if !ok {
			break
		}
		e.failovers.Add(1)
		e.Logf("Carrier [%s] failed (%v) -> safe failover to [%s]", carrier, err, next)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: string(carrier), Kind: "failover", Target: target, Error: err.Error(), Detail: map[string]any{"to": next}})
		}
		e.mu.Lock()
		e.activeCarrier = next
		e.mu.Unlock()
		carrier = next
		st, isCarrierErr, err = openAndConnect(carrier)
	}
	if err != nil {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "error", Carrier: string(carrier), Kind: "stream_err", Target: target, DurationMs: float64(time.Since(t0).Milliseconds()), Error: err.Error()})
		}
		return nil, err
	}
	if e.Diag != nil {
		e.Diag.Record(diag.Event{Carrier: string(carrier), Kind: "stream_ok", Target: target, DurationMs: float64(time.Since(t0).Milliseconds())})
	}
	return st, nil
}

// FetchServerDiag queries the remote server's authenticated /api/v1/diag endpoint over verified Reality HTTP/2
// using an RFC 5705 EKM + nonce-bound HMAC token (AUD-01: zero static tokens transmitted before TLS verification).
func (e *ClientEngine) FetchServerDiag(cfg Config) (*diag.Snapshot, error) {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.FetchServerDiagContext(parent, cfg)
}

// FetchServerDiagContext queries /api/v1/diag bound to parent ctx so UI/Stop cancellation aborts promptly (M-24).
func (e *ClientEngine) FetchServerDiagContext(parent context.Context, cfg Config) (*diag.Snapshot, error) {
	if parent == nil {
		parent = context.Background()
	}
	tcpAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)
	dctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	tlsConn, err := e.dialRealityConn(dctx, cfg, tcpAddr, sni, false)
	if err != nil {
		return nil, err
	}
	defer tlsConn.Close()

	ekm, err := extractConnEKM(tlsConn, DiagEKMLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("diag ekm: %w", err)
	}
	nonceHex, err := GenerateDiagNonce()
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		return nil, fmt.Errorf("diag h2 conn: %w", err)
	}
	defer cc.Close()

	req, err := http.NewRequestWithContext(dctx, http.MethodGet, fmt.Sprintf("https://%s/api/v1/diag", sni), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Aether-Diag-Nonce", nonceHex)
	req.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC(cfg.PSK, ekm, nonceHex, http.MethodGet, "/api/v1/diag"))

	resp, err := cc.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server diag HTTP %d", resp.StatusCode)
	}
	var snap diag.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return nil, fmt.Errorf("server diag decode: %w", err)
	}
	return &snap, nil
}

// BuildDiagBundle creates a unified PC + Server diagnostic bundle with automatic cross-side correlation.
func (e *ClientEngine) BuildDiagBundle(cfg Config) diag.Bundle {
	return e.BuildDiagBundleContext(context.Background(), cfg)
}

// BuildDiagBundleContext creates a unified PC + Server diagnostic bundle respecting ctx cancellation (M-24).
func (e *ClientEngine) BuildDiagBundleContext(ctx context.Context, cfg Config) diag.Bundle {
	cliSnap := e.Diag.Snapshot()
	bundle := diag.Bundle{
		ExportedAt: time.Now().Format(time.RFC3339),
		Client:     cliSnap,
	}
	if cfg.ServerHost != "" && cfg.PSK != "" {
		srvSnap, err := e.FetchServerDiagContext(ctx, cfg)
		if err != nil {
			bundle.ServerFetchErr = err.Error()
		} else {
			bundle.Server = srvSnap
		}
	}
	bundle.Correlated = diag.CorrelateSnapshots(&bundle.Client, bundle.Server)
	return bundle
}

// CarrierTestResult holds a single carrier's automated stress-test output.
type CarrierTestResult struct {
	Carrier     string  `json:"carrier"`
	ConnectOK   bool    `json:"connect_ok"`
	ConnectMs   float64 `json:"connect_ms"`
	ExampleOK   bool    `json:"example_ok"`
	ExampleMs   float64 `json:"example_ms"`
	InstagramOK bool    `json:"instagram_ok"`
	InstagramMs float64 `json:"instagram_ms"`
	ParallelOK  int     `json:"parallel_ok"`
	ParallelTot int     `json:"parallel_total"`
	KeepaliveOK bool    `json:"keepalive_5s_ok"`
	Error       string  `json:"error,omitempty"`
}

// RunDiagnosticSelfTest exercises Helix v7.5, AnyTLS v2, and NetGuise-Huma v2 (+ optional UDP in full_carriers builds).
func (e *ClientEngine) RunDiagnosticSelfTest(cfg Config) []CarrierTestResult {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.RunDiagnosticSelfTestContext(parent, cfg)
}

// RunDiagnosticSelfTestContext runs the carrier diagnostic matrix bound to parent ctx (M-24).
func (e *ClientEngine) RunDiagnosticSelfTestContext(parent context.Context, cfg Config) []CarrierTestResult {
	if parent == nil {
		parent = context.Background()
	}
	e.Logf("Diag Self-Test: starting carrier matrix (Helix v7.6 / AnyTLS v2 / NetGuise-Huma v2)...")
	results := make([]CarrierTestResult, 0, 3)

	fetchTLS := func(open func() (io.ReadWriteCloser, error), host string) (bool, float64, error) {
		if parent.Err() != nil {
			return false, 0, parent.Err()
		}
		t0 := time.Now()
		st, err := open()
		if err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		defer st.Close()
		stopParent := context.AfterFunc(parent, func() { _ = st.Close() })
		defer stopParent()
		wd := time.AfterFunc(15*time.Second, func() { _ = st.Close() })
		defer wd.Stop()
		err = WriteConnectHeader(st, host+":443")
		if err == nil {
			err = ReadConnectReply(st)
		}
		if err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		// AUD-35: enforce real system certificate verification for external HTTPS test targets.
		tc := tls.Client(rwcConn{st}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		_ = tc.SetDeadline(time.Now().Add(12 * time.Second))
		if err := tc.Handshake(); err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
		buf := make([]byte, 512)
		n, err := tc.Read(buf)
		_ = tc.Close()
		ms := float64(time.Since(t0).Milliseconds())
		if n > 0 && bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
			return true, ms, nil
		}
		if err == nil {
			err = fmt.Errorf("non-HTTP response (%d bytes)", n)
		}
		return false, ms, err
	}

	// CODE-P1-07: Validate ServerStaticPub and ServerCertPin fail-closed before running any carrier test.
	spubBytes, _, pinErr := validateServerPins(cfg)
	rOpts, optErr := e.buildRealityDialOptions(cfg)
	if pinErr != nil {
		optErr = pinErr
	}

	// 1. Aether-Helix v7.5
	{
		res := CarrierTestResult{Carrier: "helix", ParallelTot: 3}
		t0 := time.Now()
		var hs *conflux.Session
		var err error
		if optErr != nil {
			err = optErr
		} else if parent.Err() != nil {
			err = parent.Err()
		} else {
			testMP := conflux.DefaultMultiPathConfig()
			testMP.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
			hs, err = conflux.NewClientSessionWithConfig(cfg.PSK, helix_crypto.Options{
				ServerStaticPub:          spubBytes,
				RequireExplicitServerKey: strings.TrimSpace(cfg.ServerStaticPub) != "",
				StealthProfile:           NormalizeStealthProfile(cfg.StealthProfile),
			}, testMP, func() (io.ReadWriteCloser, string, error) {
				return e.dialHelixLeg(cfg, "direct")
			})
		}
		res.ConnectMs = float64(time.Since(t0).Milliseconds())
		if err != nil {
			res.Error = err.Error()
		} else {
			res.ConnectOK = true
			fetchZeroRTT := func(host string) (bool, float64, error) {
				if parent.Err() != nil {
					return false, 0, parent.Err()
				}
				t1 := time.Now()
				st, oerr := hs.OpenStreamWithTarget(host + ":443")
				if oerr != nil {
					return false, float64(time.Since(t1).Milliseconds()), oerr
				}
				defer st.Close()
				stopParent := context.AfterFunc(parent, func() { _ = st.Close() })
				defer stopParent()
				wd := time.AfterFunc(15*time.Second, func() { _ = st.Close() })
				defer wd.Stop()
				tc := tls.Client(rwcConn{st}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
				if err := tc.Handshake(); err != nil {
					return false, float64(time.Since(t1).Milliseconds()), err
				}
				_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
				buf := make([]byte, 512)
				n, rerr := tc.Read(buf)
				_ = tc.Close()
				ms := float64(time.Since(t1).Milliseconds())
				if n > 0 && bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
					return true, ms, nil
				}
				if rerr == nil {
					rerr = fmt.Errorf("non-HTTP response (%d bytes)", n)
				}
				return false, ms, rerr
			}
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchZeroRTT("example.com")
			res.InstagramOK, res.InstagramMs, e2 = fetchZeroRTT("www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchZeroRTT("example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchZeroRTT("example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
			_ = hs.Close()
		}
		results = append(results, res)
	}

	// 2. AnyTLS v2
	{
		res := CarrierTestResult{Carrier: "anytls", ParallelTot: 3}
		if optErr != nil {
			res.Error = optErr.Error()
		} else if parent.Err() != nil {
			res.Error = parent.Err().Error()
		} else {
			pool := anytls_tcp.NewClientPoolWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), cfg.SNI, cfg.PSK, anytls_tcp.PoolOptions{
				RealityOpts:    rOpts,
				EnableIdlePool: false,
			})
			open := func() (io.ReadWriteCloser, error) { return pool.OpenStream(parent) }
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchTLS(open, "example.com")
			res.ConnectOK = res.ExampleOK
			res.ConnectMs = res.ExampleMs
			res.InstagramOK, res.InstagramMs, e2 = fetchTLS(open, "www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchTLS(open, "example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchTLS(open, "example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
			pool.Close()
		}
		results = append(results, res)
	}

	// 3. NetGuise-Huma v2 (AUD-33: real parallel check instead of hardcoded ParallelOK=3)
	{
		res := CarrierTestResult{Carrier: "huma", ParallelTot: 3}
		if optErr != nil {
			res.Error = optErr.Error()
		} else {
			open := func() (io.ReadWriteCloser, error) {
				return netguise_huma.DialWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), cfg.SNI, cfg.PSK, netguise_huma.ClientOptions{
					RealityOpts: rOpts,
				}), nil
			}
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchTLS(open, "example.com")
			res.ConnectOK = res.ExampleOK
			res.ConnectMs = res.ExampleMs
			res.InstagramOK, res.InstagramMs, e2 = fetchTLS(open, "www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchTLS(open, "example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchTLS(open, "example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
		}
		results = append(results, res)
	}

	results = append(results, e.optSelfTest(cfg, fetchTLS)...)
	e.Logf("Diag Self-Test finished across %d carriers", len(results))
	return results
}

type rwcConn struct{ io.ReadWriteCloser }

func (rwcConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (rwcConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (rwcConn) SetDeadline(t time.Time) error      { return nil }
func (rwcConn) SetReadDeadline(t time.Time) error  { return nil }
func (rwcConn) SetWriteDeadline(t time.Time) error { return nil }

// Bridge dials `target` through the active Aether carrier (or directly if matched by Split Tunneling)
// and splices it bidirectionally with `local`, updating live TX/RX/ActiveConns counters (used by Android TUN stack).
func (e *ClientEngine) Bridge(local io.ReadWriteCloser, target string) {
	defer local.Close()
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	remote, err := e.DialTargetContext(runCtx, target)
	if err != nil {
		return
	}
	defer remote.Close()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	pipeBidirectionalContext(runCtx, local, remote, &e.txBytes, &e.rxBytes)
}

// BridgeDirect dials `target` directly (bypassing the Helix tunnel) and splices it bidirectionally with `local`
// (used by Android TUN when DNS-IP or TLS-SNI Split Tunneling selects direct bypass).
func (e *ClientEngine) BridgeDirect(local io.ReadWriteCloser, target string) {
	defer local.Close()
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	e.totalConns.Add(1)
	remote, err := e.DialDirectContext(runCtx, target)
	if err != nil {
		return
	}
	defer remote.Close()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	pipeBidirectionalContext(runCtx, local, remote, &e.txBytes, &e.rxBytes)
}
