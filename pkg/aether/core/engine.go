package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/version"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	Running           bool                      `json:"running"`
	ActiveCarrier     CarrierMode               `json:"active_carrier"`
	Configured        CarrierMode               `json:"configured_carrier"`
	StealthProfile    string                    `json:"stealth_profile,omitempty"`
	DesyncMode        string                    `json:"desync_mode,omitempty"`
	StallEscalations  int64                     `json:"stall_escalations,omitempty"`
	ServerHost        string                    `json:"server_host"`
	ActiveEndpoint    string                    `json:"active_endpoint,omitempty"`
	ActiveTier        string                    `json:"active_tier,omitempty"`
	EndpointCount     int                       `json:"endpoint_count,omitempty"`
	SocksAddr         string                    `json:"socks_addr"`
	HTTPAddr          string                    `json:"http_addr"`
	TxBytes           int64                     `json:"tx_bytes"`
	RxBytes           int64                     `json:"rx_bytes"`
	ActiveConns       int64                     `json:"active_conns"`
	TotalConns        int64                     `json:"total_conns"`
	DirectConns       int64                     `json:"direct_conns,omitempty"`
	SplitTunnel       bool                      `json:"split_tunnel,omitempty"`
	UDPRelay          bool                      `json:"udp_relay"`
	UDPFastPathActive bool                      `json:"udp_fast_path_active,omitempty"`
	UDPFastPathRTTMs  int64                     `json:"udp_fast_path_rtt_ms,omitempty"`
	UDPActiveSessions int64                     `json:"udp_active_sessions,omitempty"`
	Failovers         int64                     `json:"failovers"`
	UptimeSec         int64                     `json:"uptime_sec"`
	HelixCarrier      string                    `json:"helix_carrier,omitempty"`
	HelixLegs         int                       `json:"helix_legs,omitempty"`
	HelixHandovers    int64                     `json:"helix_handovers,omitempty"`
	HelixRotations    int64                     `json:"helix_rotations,omitempty"`
	HelixZeroRTT      int64                     `json:"helix_zero_rtt,omitempty"`
	HelixCover        int64                     `json:"helix_cover_cells,omitempty"`
	HelixPQEpochs     uint32                    `json:"helix_pq_epochs,omitempty"`
	HelixSPQREpochs   uint32                    `json:"helix_spqr_epochs,omitempty"`
	HelixRLNCRec      int64                     `json:"helix_rlnc_recovered,omitempty"`
	HelixSTORMP0      int64                     `json:"helix_storm_p0_mirrored,omitempty"`
	FECSent           int64                     `json:"fec_sent,omitempty"`
	FECRecovered      int64                     `json:"fec_recovered,omitempty"`
	Version           string                    `json:"version,omitempty"`
	LastConnectErr    string                    `json:"last_connect_err,omitempty"`
	LastConnectReason string                    `json:"last_connect_reason,omitempty"` // §7.1 plain-language diagnostic reason
	UpdateNotice      string                    `json:"update_notice,omitempty"`       // §6.4 notice-only signed update banner
	LastProbe         *ProbeReport              `json:"last_probe,omitempty"`
	Telemetry         *telemetry.CollectorStats `json:"telemetry,omitempty"`
	Logs              []string                  `json:"logs"`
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

type dialDesyncCtxKey struct{}

// withDialDesync makes the Reality dials under ctx use mode instead of the policy's current choice.
func withDialDesync(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, dialDesyncCtxKey{}, mode)
}

func dialDesyncFromContext(ctx context.Context) (string, bool) {
	mode, ok := ctx.Value(dialDesyncCtxKey{}).(string)
	return mode, ok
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
	opt         optClientCarriers
	failoverMgr atomic.Pointer[FailoverManager]
	stopGen     atomic.Uint64

	// Single-mutex dial state machine & local salted per-network memory (IMPROVEMENT_PLAN §2.4-§2.6, V2 §C1-§C4)
	policy            *DialPolicy
	dialLogMu         sync.Mutex
	dialLog           *DialDecisionLogger
	bandit            *DialBandit
	banditMode        atomic.Value // DialBanditMode ("off" | "shadow" | "active")
	lastConnMu        sync.Mutex
	lastConnArm       DialArm
	lastConnAt        time.Time
	lastConnAttempt   uint64
	carrierWinsMu     sync.Mutex
	carrierWins       map[string]int64
	udpAttachActive   atomic.Bool
	certPinIdx        atomic.Int32 // CO-07: active index into dual ECDSA/RSA SPKI ServerCertPin list
	lastConnectErr    string
	lastConnectReason string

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

	lastProbe            *ProbeReport
	probeCancelMu        sync.Mutex
	probeSeq             int
	probeCancels         map[int]context.CancelFunc
	logMu                sync.Mutex
	logs                 []string
	Diag                       *diag.Recorder
	telemetryMu                sync.Mutex
	Telemetry                  *telemetry.Collector
	benignSampler              *telemetry.BenignSampler
	EnableActiveBenignSampling bool        // CO-09: Explicit opt-in for active open-world HTTPS sampling (default false)
	enableBenignSampler        atomic.Bool // CO-09: Thread-safe runtime opt-in toggle
	disableBenignSampler       atomic.Bool
}

func NewClientEngine() *ClientEngine {
	return NewClientEngineWithDiag("")
}

func NewClientEngineWithDiag(diagLogPath string) *ClientEngine {
	eng := &ClientEngine{
		policy:      NewDialPolicy(nil),
		bandit:      NewDialBandit(nil, nil),
		carrierWins: make(map[string]int64, 6),
		Diag:        diag.NewRecorder("client", diagLogPath),
	}
	eng.banditMode.Store(string(DialBanditOff))
	eng.udpRelayEnabled.Store(true)
	return eng
}

// DialPolicy returns the engine's single-mutex Reality dial state machine (§2.6).
func (e *ClientEngine) DialPolicy() *DialPolicy {
	if e.policy == nil {
		e.policy = NewDialPolicy(nil)
	}
	return e.policy
}

// AttachNetworkProfileStore attaches a local 0600 file backing DialPolicy's salted
// per-network profiles across restarts (§C2).
func (e *ClientEngine) AttachNetworkProfileStore(path string) error {
	return e.DialPolicy().AttachStore(path)
}

// SetDialLogPath enables opt-in local JSONL dial decision logging at path (§C1).
// Pass empty string to disable file logging.
func (e *ClientEngine) SetDialLogPath(path string) error {
	e.dialLogMu.Lock()
	prev := e.dialLog
	if strings.TrimSpace(path) == "" {
		e.dialLog = nil
		e.dialLogMu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		return nil
	}
	l, err := NewDialDecisionLogger(path)
	if err != nil {
		e.dialLogMu.Unlock()
		return err
	}
	e.dialLog = l
	e.dialLogMu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}
	return nil
}

// SetDialLogHook attaches an in-memory synchronous observer to the dial decision logger (useful in tests & CI).
func (e *ClientEngine) SetDialLogHook(fn func(DialDecisionRecord)) {
	e.dialLogMu.Lock()
	if e.dialLog == nil {
		e.dialLog, _ = NewDialDecisionLogger("")
	}
	l := e.dialLog
	e.dialLogMu.Unlock()
	l.SetHook(fn)
}

// CloseDialLog flushes and closes any open opt-in dial decision log file.
func (e *ClientEngine) CloseDialLog() {
	e.dialLogMu.Lock()
	l := e.dialLog
	e.dialLog = nil
	e.dialLogMu.Unlock()
	if l != nil {
		_ = l.Close()
	}
}

// DialBandit returns the engine's contextual Thompson-sampling dial bandit (§C4).
func (e *ClientEngine) DialBandit() *DialBandit {
	if e.bandit == nil {
		e.bandit = NewDialBandit(nil, nil)
	}
	return e.bandit
}

// SetDialBanditMode configures bandit rollout mode: "off" (default), "shadow", or "active" (§C4).
func (e *ClientEngine) SetDialBanditMode(mode DialBanditMode) {
	e.banditMode.Store(string(NormalizeDialBanditMode(string(mode))))
}

// DialBanditMode returns the active bandit rollout mode.
func (e *ClientEngine) DialBanditMode() DialBanditMode {
	if v, ok := e.banditMode.Load().(string); ok && v != "" {
		return NormalizeDialBanditMode(v)
	}
	return DialBanditOff
}

// CarrierWinCounts returns a copy of physical carrier win counters observed by this engine (§8.2).
func (e *ClientEngine) CarrierWinCounts() map[string]int64 {
	e.carrierWinsMu.Lock()
	defer e.carrierWinsMu.Unlock()
	out := make(map[string]int64, len(e.carrierWins))
	for k, v := range e.carrierWins {
		out[k] = v
	}
	return out
}

func (e *ClientEngine) recordCarrierWin(carrier string) {
	if carrier == "" {
		return
	}
	e.carrierWinsMu.Lock()
	if e.carrierWins == nil {
		e.carrierWins = make(map[string]int64, 6)
	}
	e.carrierWins[carrier]++
	e.carrierWinsMu.Unlock()
}

func (e *ClientEngine) currentNetType() string {
	if col := e.getTelemetry(); col != nil {
		if nt := col.NetType(); nt != "" {
			return nt
		}
	}
	return "unknown"
}

func (e *ClientEngine) recordDialDecision(
	attemptID uint64,
	dctx DialContext,
	allowed []DialArm,
	chosen DialArm,
	choiceProb float64,
	selectorMode string,
	shadowArm *DialArm,
	shadowProb float64,
	ttfbMs int64,
	dialErr error,
) {
	success := dialErr == nil
	phaseStr := ""
	errClass := ""
	if dialErr != nil {
		if ph, ok := reality.ErrorDialPhase(dialErr); ok {
			phaseStr = string(ph)
		}
		errClass = diag.ClassifyError(dialErr)
	}
	// Always feed outcome back to bandit so shadow/active posteriors stay calibrated.
	e.DialBandit().Observe(dctx, chosen, DialOutcome{
		Success: success,
		TTFBMs:  ttfbMs,
	})
	if success {
		e.lastConnMu.Lock()
		e.lastConnArm = chosen
		e.lastConnAt = time.Now()
		e.lastConnAttempt = attemptID
		e.lastConnMu.Unlock()
		e.recordCarrierWin(chosen.Carrier)
	}

	e.dialLogMu.Lock()
	dl := e.dialLog
	e.dialLogMu.Unlock()
	if dl == nil {
		return
	}
	dl.Log(DialDecisionRecord{
		AttemptID:    attemptID,
		NetType:      dctx.NetType,
		NetKey:       dctx.NetKey,
		HourUTC:      dctx.HourUTC,
		LastErrPhase: dctx.LastErrPhase,
		AllowedArms:  allowed,
		ChosenArm:    chosen,
		ChoiceProb:   choiceProb,
		SelectorMode: selectorMode,
		ShadowArm:    shadowArm,
		ShadowProb:   shadowProb,
		EndPhase:     formatEndPhase(success, phaseStr, dialErr),
		Success:      success,
		TTFBMs:       ttfbMs,
		ErrClass:     errClass,
	})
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

// SetEnableActiveBenignSampling explicitly opts in or out of active open-world HTTPS sampling (CO-09).
// Active benign sampling is OFF by default so enabling telemetry logging never initiates unrequested
// outbound probes to third-party domains.
func (e *ClientEngine) SetEnableActiveBenignSampling(enable bool) {
	e.enableBenignSampler.Store(enable)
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

// TriggerNetworkHandover proactively refreshes active Helix legs on mobile Wi-Fi <-> LTE roaming.
func (e *ClientEngine) TriggerNetworkHandover() {
	e.DialPolicy().ResetCurtainCounters()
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
	lastConnReason := e.lastConnectReason
	e.mu.Unlock()

	updateNotice := ""
	if fm := e.getFailoverManager(); fm != nil {
		updateNotice = fm.ManifestUpdateNotice(version.Version)
	}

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
		Version:           version.Version,
		LastConnectErr:    lastConnErr,
		LastConnectReason: lastConnReason,
		UpdateNotice:      updateNotice,
		Running:           running,
		ActiveCarrier:     ac,
		Configured:        cfg.Carrier,
		StealthProfile:    NormalizeStealthProfile(cfg.StealthProfile),
		DesyncMode:        e.CurrentDesyncMode(),
		StallEscalations:  e.DialPolicy().StallEscalations(),
		ServerHost:        activeHost,
		ActiveEndpoint:    activeEpName,
		ActiveTier:        activeTier,
		EndpointCount:     epCount,
		SocksAddr:         cfg.SocksAddr,
		HTTPAddr:          cfg.HTTPAddr,
		TxBytes:           e.txBytes.Load(),
		RxBytes:           e.rxBytes.Load(),
		ActiveConns:       e.activeConns.Load(),
		TotalConns:        e.totalConns.Load(),
		DirectConns:       e.directConns.Load(),
		SplitTunnel:       cfg.SplitTunnel,
		UDPRelay:          e.udpRelayEnabled.Load(),
		UDPFastPathActive: udpFastActive,
		UDPFastPathRTTMs:  udpFastRTTMs,
		UDPActiveSessions: e.udpActiveSessions.Load(),
		Failovers:         e.failovers.Load(),
		UptimeSec:         up,
		HelixCarrier:      hCar,
		HelixLegs:         hLegs,
		HelixHandovers:    hHO,
		HelixRotations:    hRot,
		HelixZeroRTT:      h0RTT,
		HelixCover:        hCov,
		HelixPQEpochs:     hEp,
		HelixSPQREpochs:   hSPQR,
		HelixRLNCRec:      hRLNC,
		HelixSTORMP0:      hSTORM,
		FECSent:           fecS,
		FECRecovered:      fecR,
		LastProbe:         pr,
		Telemetry:         telStats,
		Logs:              logsCopy,
	}
}

func (e *ClientEngine) Start(cfg Config) error {
	e.startStopMu.Lock()
	defer e.startStopMu.Unlock()

	e.stopLocked()

	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = NormalizeDesyncMode(cfg.DesyncMode)
	// R2-NC-31: Reject out-of-range ports on top-level Config and Endpoints[] before startup.
	if err := validateConfigPorts(cfg); err != nil {
		return err
	}
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	if cfg.SNI == "" {
		cfg.SNI = defaultSNIFromDonor()
	}
	// CO-01: Force split tunneling OFF under StrictMode and reject overbroad DirectDomains.
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}
	for _, rule := range cfg.DirectDomains {
		if err := ValidateDirectDomainRule(rule); err != nil {
			return err
		}
	}
	// TR-11: Reject test-only insecure switches unless target host is loopback.
	if err := validateTestOnlyInsecureFlags(cfg); err != nil {
		return err
	}
	// CO-01 / CL-06: Enforce strict loopback bind on non-empty SocksAddr/HTTPAddr (empty disables listening).
	socksAddr := strings.TrimSpace(cfg.SocksAddr)
	httpAddr := strings.TrimSpace(cfg.HTTPAddr)
	if !cfg.AllowNonLoopbackProxyForTest {
		if socksAddr != "" && !IsLoopbackListenAddr(socksAddr) {
			return fmt.Errorf("socks_addr %q must be a loopback address (127.0.0.1 or ::1)", cfg.SocksAddr)
		}
		if httpAddr != "" && !IsLoopbackListenAddr(httpAddr) {
			return fmt.Errorf("http_addr %q must be a loopback address (127.0.0.1 or ::1)", cfg.HTTPAddr)
		}
	}
	cfg.SocksAddr = socksAddr
	cfg.HTTPAddr = httpAddr

	// CODE-P1-07 / M-01 / CO-03: Fail closed immediately if ServerStaticPub (spub), ServerCertPin (certpin),
	// ShortID, or production PSK entropy is invalid across top-level config AND ALL Endpoints[0..N].
	e.certPinIdx.Store(0)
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
	if err := validateAllEndpoints(cfg, false); err != nil {
		return err
	}
	// CODE-P0-06 / CL-09: Explicit cronet mode strictly requires a valid unpinned WebPKI domain host.
	if cfg.Carrier == CarrierCronet && !IsCronetEligible(cfg) {
		return fmt.Errorf("cronet carrier requires an unpinned WebPKI domain host (not raw IP or pinned Reality host %q)", cfg.ServerHost)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	e.DialPolicy().ResetForStart(cfg.DesyncMode)
	e.udpRelayEnabled.Store(cfg.UDPRelay)

	e.mu.Lock()
	e.cfg = cfg
	e.startedAt = time.Now()
	e.runCtx = runCtx
	e.runCancel = runCancel
	e.lastConnectErr = ""
	e.lastConnectReason = ""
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

	if selected == CarrierMasque || selected == CarrierObscura ||
		(!fullCarriersEnabled && (selected == CarrierAnyTLS || selected == CarrierHuma)) {
		// If optional carrier isn't compiled in slim build, fall back seamlessly to Aether-Helix!
		if _, _, err := e.openOptStream(context.Background(), selected); err != nil {
			e.Logf("Carrier [%s] unavailable (%v), falling back to Aether-Helix...", selected, err)
			e.failovers.Add(1)
			selected = CarrierHelix
			e.mu.Lock()
			e.activeCarrier = selected
			e.mu.Unlock()
		}
	}
	// AUD-01: NEVER silently downgrade from Helix to unencrypted AnyTLS on warmup failure!
	if selected == CarrierHelix {
		if _, err := e.ensureHelix(); err != nil {
			e.Logf("Aether-Helix warmup deferred (%v); staying strictly on Helix (no plaintext downgrade)", err)
		}
	}

	var socksLn, httpLn net.Listener
	if cfg.SocksAddr != "" {
		var err error
		socksLn, err = netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.SocksAddr)
		if err != nil {
			e.stopLocked()
			return fmt.Errorf("listen socks5 %s: %w", cfg.SocksAddr, err)
		}
	}
	if cfg.HTTPAddr != "" {
		var err error
		httpLn, err = netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.HTTPAddr)
		if err != nil {
			if socksLn != nil {
				_ = socksLn.Close()
			}
			e.stopLocked()
			return fmt.Errorf("listen http %s: %w", cfg.HTTPAddr, err)
		}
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
			ev.Error = diag.SanitizeError(err)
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
	if socksLn != nil {
		go ServeSOCKS5WithUDPContext(runCtx, socksLn, e.DialTarget, socksUDPFn, &e.txBytes, &e.rxBytes, &e.activeConns, e.Logf, obs)
	}
	if httpLn != nil {
		go ServeHTTPProxyObservedContext(runCtx, httpLn, e.DialTarget, &e.txBytes, &e.rxBytes, &e.activeConns, e.Logf, obs)
	}

	if col := e.getTelemetry(); col != nil {
		if col.HostRole() == "pc" {
			col.SetNetType(telemetry.DetectLocalNetType())
		}
		// CO-09: Require explicit opt-in (EnableActiveBenignSampling / SetEnableActiveBenignSampling)
		// in addition to gating OFF under StrictMode / loopback / CarrierMail / explicit disable.
		if (e.EnableActiveBenignSampling || e.enableBenignSampler.Load()) &&
			col.Dir() != "" && !cfg.StrictMode && !isLoopbackTestHost(cfg.ServerHost) && cfg.Carrier != CarrierMail && !e.disableBenignSampler.Load() {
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
					return netutil.NewNoMPTCPDialer(10*time.Second).DialContext(dctx, network, addr)
				},
				OSProfile: osProf,
				OuterPQ:   cfg.OuterPQ,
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
				pq := cfg.OuterPQ && !e.DialPolicy().ForceClassicOuterPQ()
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
	e.closeOptCarriersLocked()
	e.sessMu.Unlock()

	if wasRunning {
		e.Logf("Aether disconnected cleanly.")
	}
}
