package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/version"
)

var Version = version.Version

const (

	DefaultMaxFileBytes     int64 = 16 << 20  // 16 MiB per rotated file (PC/VPS)
	DefaultMaxTotalBytes    int64 = 128 << 20 // 128 MiB hard directory cap (PC/VPS)
	LowMemMaxFileBytes      int64 = 8 << 20   // 8 MiB per rotated file (Android)
	LowMemMaxTotalBytes     int64 = 32 << 20  // 32 MiB hard directory cap (Android)
	DefaultRetentionDays          = 7
	DefaultMaxRecordsFlow         = 256
	LowMemMaxRecordsFlow          = 160
	defaultQueueCapacity          = 256
	lowMemQueueCapacity           = 128
)

// Config controls bounded on-disk field telemetry collection for Stage 3 (R0 open-world multi-day benchmark).
type Config struct {
	Dir               string // Output directory for daily rotated JSONL files (empty = in-memory counters only)
	HostRole          string // "vps" | "pc" | "android"
	NetType           string // Initial network type: "wifi" | "cellular" | "ethernet" | "vps" | "unknown"
	MaxFileBytes      int64
	MaxTotalBytes     int64
	RetentionDays     int
	MaxRecordsPerFlow int
	LowMemory         bool
	GroupReadable     bool // Use 0640 file mode (useful for Android app external dir / adb pull)
}

// FlowMeta tags each captured outer TLS flow with multi-day/multi-network R0 metadata.
// Strictly compatible with tools/dpi_adversary/analyze_dpi.py and eval_v811_matched.py.
type FlowMeta struct {
	Label         string `json:"label"`                    // e.g. "helix_client", "helix_vps_direct", "vps_probe_fallback", "benign_open_world", "benign_direct"
	Carrier       string `json:"carrier"`                  // e.g. "direct", "h2connect", "anytls", "huma", "xhttp", "benign_h2", "direct_tls", "fallback"
	Profile       string `json:"profile,omitempty"`        // "balanced" | "daita-max" | "benign"
	Workload      string `json:"workload,omitempty"`       // e.g. "live_vpn", "small_get", "web_html", "medium_get", "real_direct", "probe"
	ControlSource string `json:"control_source,omitempty"` // e.g. "open_world_chrome133", "split_direct"
	SNI           string `json:"sni,omitempty"`            // Reality cover SNI or curated benign target; ALWAYS empty for user benign_direct flows
	HostRole      string `json:"host_role"`                // "vps" | "pc" | "android"
	DayUTC        string `json:"day_utc"`                  // "YYYY-MM-DD" (for strict cross-day splits)
	NetType       string `json:"net_type"`                 // "wifi" | "cellular" | "ethernet" | "vps" | "unknown"
	DesyncMode    string `json:"desync_mode,omitempty"`
	OuterPQ       bool   `json:"outer_pq"`
	AuthMode      string `json:"auth_mode,omitempty"` // VPS: "direct" | "http" | "fallback_*"
	PeerHash      string `json:"peer_hash,omitempty"` // VPS: 16-hex salted BLAKE3(salt||ip), never raw IP
	Version       string `json:"version,omitempty"`
}

// TLSRecordEntry records one outer TLS record header + TCP chunk framing (ZERO payload bytes).
type TLSRecordEntry struct {
	TsUs    int64  `json:"ts_us"`
	Dir     string `json:"dir"` // canonical "c2s" | "s2c"
	TLSType uint8  `json:"tls_type"`
	TLSVer  uint16 `json:"tls_ver"`
	TLSLen  int    `json:"tls_len"`
	TCPLen  int    `json:"tcp_len"`
}

// ClientHelloSummary captures non-sensitive ClientHello structural metadata (ZERO SessionID/Random/raw hex).
type ClientHelloSummary struct {
	RecordCount    int      `json:"record_count"`
	RecordLens     []int    `json:"record_lens,omitempty"`
	InterRecordUs  []int64  `json:"inter_record_us,omitempty"`
	TotalHSLen     int      `json:"total_hs_len"`
	SNI            string   `json:"sni,omitempty"`
	ALPN           []string `json:"alpn,omitempty"`
	HasALPS17613   bool     `json:"has_alps_17613"`
	KeyShareGroups []string `json:"key_share_groups,omitempty"`
}

// ServerHelloSummary captures non-sensitive ServerHello metadata (ZERO Random/raw hex).
type ServerHelloSummary struct {
	RecordLen     int    `json:"record_len"`
	CipherSuite   string `json:"cipher_suite,omitempty"`
	SelectedGroup string `json:"selected_group,omitempty"`
	NegotiatedPQ  bool   `json:"negotiated_pq"`
	IsHRR         bool   `json:"is_hrr,omitempty"`
}

// TLSAlertEntry captures plaintext TLS 0x15 alerts observed on the wire.
type TLSAlertEntry struct {
	TsUs  int64  `json:"ts_us"`
	Dir   string `json:"dir"`
	Level uint8  `json:"level"`
	Desc  uint8  `json:"desc"`
}

// HandshakeTiming captures microsecond TLS 1.3 handshake milestones relative to flow start.
type HandshakeTiming struct {
	CHFirstUs           int64 `json:"ch_first_us"`
	CHCompleteUs        int64 `json:"ch_complete_us"`
	SHFirstUs           int64 `json:"sh_first_us"`
	ServerFlightDoneUs  int64 `json:"server_flight_done_us"`
	SHRTTUs             int64 `json:"sh_rtt_us"`
	ClientFinishedUs    int64 `json:"client_finished_us"`
	PostCFServerFirstUs int64 `json:"post_cf_server_first_us"`
	PostCFServerDeltaUs int64 `json:"post_cf_server_delta_us"`
}

// CloseInfo captures TCP teardown timing and error classification (critical for TSPU RST/16KB stall detection).
type CloseInfo struct {
	C2SEOFUs       int64  `json:"c2s_eof_us,omitempty"`
	S2CEOFUs       int64  `json:"s2c_eof_us,omitempty"`
	C2SErr         string `json:"c2s_err,omitempty"`
	S2CErr         string `json:"s2c_err,omitempty"`
	ErrClass       string `json:"err_class,omitempty"`
	BytesBeforeErr int64  `json:"bytes_before_err,omitempty"`
	SnapshotEarly  bool   `json:"snapshot_early,omitempty"`
}

// FlowRecord is one JSONL line in traces_YYYY-MM-DD.jsonl (100% compatible with eval_v811_matched.py).
type FlowRecord struct {
	FlowID               string              `json:"flow_id"`
	Meta                 FlowMeta            `json:"meta"`
	StartUnixUs          int64               `json:"start_unix_us"`
	DurationUs           int64               `json:"duration_us"`
	C2SBytes             int64               `json:"c2s_bytes"`
	S2CBytes             int64               `json:"s2c_bytes"`
	C2STCPSegs           int                 `json:"c2s_tcp_segs"`
	S2CTCPSegs           int                 `json:"s2c_tcp_segs"`
	ClientHello          *ClientHelloSummary `json:"client_hello,omitempty"`
	ServerHello          *ServerHelloSummary `json:"server_hello,omitempty"`
	HasCCSC2S            bool                `json:"has_ccs_c2s"`
	HasCCSS2C            bool                `json:"has_ccs_s2c"`
	Alerts               []TLSAlertEntry     `json:"alerts,omitempty"`
	ServerFlightAppLens  []int               `json:"server_flight_app_lens,omitempty"`
	PostCFAppLensS2C     []int               `json:"post_cf_app_lens_s2c,omitempty"`
	ClientFinishedRecLen int                 `json:"client_finished_rec_len,omitempty"`
	HandshakeTiming      HandshakeTiming     `json:"handshake_timing"`
	CloseInfo            CloseInfo           `json:"close_info"`
	TLSRecords           []TLSRecordEntry    `json:"tls_records"`
}

// DPIEvent is one JSONL line in dpi_events_YYYY-MM-DD.jsonl for network/DPI forensics.
type DPIEvent struct {
	TS         string         `json:"ts"`
	UnixMs     int64          `json:"unix_ms"`
	DayUTC     string         `json:"day_utc"`
	HostRole   string         `json:"host_role"`
	NetType    string         `json:"net_type"`
	Version    string         `json:"version"`
	Kind       string         `json:"kind"`
	Carrier    string         `json:"carrier,omitempty"`
	SNI        string         `json:"sni,omitempty"`
	DesyncMode string         `json:"desync_mode,omitempty"`
	OuterPQ    *bool          `json:"outer_pq,omitempty"`
	FlowID     string         `json:"flow_id,omitempty"`
	DurationMs float64        `json:"dur_ms,omitempty"`
	TxBytes    int64          `json:"tx_bytes,omitempty"`
	RxBytes    int64          `json:"rx_bytes,omitempty"`
	ErrClass   string         `json:"err_class,omitempty"`
	Error      string         `json:"error,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// CollectorStats exposes live field-collector telemetry to TUI, Android UI, and /api/v1/telemetry/stats.
type CollectorStats struct {
	Enabled           bool   `json:"enabled"`
	Dir               string `json:"dir,omitempty"`
	HostRole          string `json:"host_role"`
	NetType           string `json:"net_type"`
	DayUTC            string `json:"day_utc"`
	Version           string `json:"version"`
	TracesWritten     int64  `json:"traces_written"`
	HelixFlows        int64  `json:"helix_flows"`
	BenignDirectFlows int64  `json:"benign_direct_flows"`
	BenignProbeFlows  int64  `json:"benign_probe_flows"`
	VPSProbeFlows     int64  `json:"vps_probe_flows"`
	EventsWritten     int64  `json:"events_written"`
	Dropped           int64  `json:"dropped"`
	DiskBytes         int64  `json:"disk_bytes"`
	FileCount         int    `json:"file_count"`
}

type writeItem struct {
	stream string // "traces" | "dpi_events"
	dayUTC string
	line   []byte
}

type streamFile struct {
	day   string
	path  string
	file  *os.File
	bytes int64
}

// Collector asynchronously persists bounded, daily-rotated field wire traces and DPI events.
type Collector struct {
	cfg      Config
	bootSalt [32]byte
	fileMode os.FileMode

	netType atomic.Value // string

	ch        chan writeItem
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
	sendMu    sync.RWMutex // held for reading while sending on ch, for writing while closing it

	tracesWritten     atomic.Int64
	helixFlows        atomic.Int64
	benignDirectFlows atomic.Int64
	benignProbeFlows  atomic.Int64
	vpsProbeFlows     atomic.Int64
	eventsWritten     atomic.Int64
	dropped           atomic.Int64

	diskMu    sync.Mutex
	diskBytes int64
	fileCount int
	lastScan  time.Time
	files     map[string]*streamFile

	// CO-10: Token-bucket rate limiter bounding unauthenticated vps_probe FlowRecord writes
	// so active probers cannot fill MaxTotalBytes and evict authentic VPN traces.
	probeFlowMu     sync.Mutex
	probeFlowTokens float64
	probeFlowLast   time.Time
}

// NormalizeNetType canonicalizes network type tags for clean cross-network splits.
func NormalizeNetType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "wifi", "wi-fi", "wlan":
		return "wifi"
	case "cellular", "lte", "5g", "4g", "mobile", "cell":
		return "cellular"
	case "ethernet", "eth", "lan", "wired":
		return "ethernet"
	case "vps", "server", "datacenter":
		return "vps"
	default:
		return "unknown"
	}
}

// NewCollector creates a bounded asynchronous field telemetry collector.
func NewCollector(cfg Config) (*Collector, error) {
	if strings.TrimSpace(cfg.HostRole) == "" {
		cfg.HostRole = "pc"
	}
	cfg.HostRole = strings.ToLower(strings.TrimSpace(cfg.HostRole))
	if cfg.MaxFileBytes <= 0 {
		if cfg.LowMemory {
			cfg.MaxFileBytes = LowMemMaxFileBytes
		} else {
			cfg.MaxFileBytes = DefaultMaxFileBytes
		}
	}
	if cfg.MaxTotalBytes <= 0 {
		if cfg.LowMemory {
			cfg.MaxTotalBytes = LowMemMaxTotalBytes
		} else {
			cfg.MaxTotalBytes = DefaultMaxTotalBytes
		}
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = DefaultRetentionDays
	}
	if cfg.MaxRecordsPerFlow <= 0 {
		if cfg.LowMemory {
			cfg.MaxRecordsPerFlow = LowMemMaxRecordsFlow
		} else {
			cfg.MaxRecordsPerFlow = DefaultMaxRecordsFlow
		}
	}
	qCap := defaultQueueCapacity
	if cfg.LowMemory {
		qCap = lowMemQueueCapacity
	}

	mode := os.FileMode(0600)
	if cfg.GroupReadable {
		mode = 0640
	}

	dir := strings.TrimSpace(cfg.Dir)
	if dir != "" {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return nil, fmt.Errorf("telemetry mkdir %s: %w", dir, err)
		}
	}
	cfg.Dir = dir

	c := &Collector{
		cfg:             cfg,
		fileMode:        mode,
		ch:              make(chan writeItem, qCap),
		files:           make(map[string]*streamFile, 2),
		probeFlowTokens: 10.0,
		probeFlowLast:   time.Now(),
	}
	_, _ = rand.Read(c.bootSalt[:])

	initNet := NormalizeNetType(cfg.NetType)
	if initNet == "unknown" {
		switch cfg.HostRole {
		case "vps":
			initNet = "vps"
		case "pc":
			initNet = DetectLocalNetType()
		}
	}
	c.netType.Store(initNet)

	if dir != "" {
		c.refreshDiskUsage()
		c.wg.Add(1)
		go c.writerLoop()
	}
	return c, nil
}

// HostRole returns the collector's host role ("vps", "pc", or "android").
func (c *Collector) HostRole() string {
	if c == nil {
		return ""
	}
	return c.cfg.HostRole
}

// Dir returns the output directory (empty if disk writing is disabled).
func (c *Collector) Dir() string {
	if c == nil {
		return ""
	}
	return c.cfg.Dir
}

// MaxRecordsPerFlow returns the per-flow TLS record capture limit.
func (c *Collector) MaxRecordsPerFlow() int {
	if c == nil || c.cfg.MaxRecordsPerFlow <= 0 {
		return DefaultMaxRecordsFlow
	}
	return c.cfg.MaxRecordsPerFlow
}

// SetNetType atomically updates the active network type tag ("wifi"|"cellular"|"ethernet"|"vps"|"unknown").
func (c *Collector) SetNetType(nt string) string {
	if c == nil {
		return "unknown"
	}
	norm := NormalizeNetType(nt)
	c.netType.Store(norm)
	return norm
}

// NetType returns the current canonical network type tag.
func (c *Collector) NetType() string {
	if c == nil {
		return "unknown"
	}
	if v, ok := c.netType.Load().(string); ok && v != "" {
		return v
	}
	return "unknown"
}

// HashPeer returns a per-boot salted 16-hex anonymous correlation ID for remote IP strings.
// Raw client/probe IP addresses are NEVER persisted to telemetry JSONL files.
func (c *Collector) HashPeer(ip string) string {
	if c == nil {
		return ""
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("aether-peer-hash-v1:"))
	_, _ = h.Write(c.bootSalt[:])
	_, _ = h.Write([]byte(ip))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

var reDayUTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func sanitizeDayUTC(dayUTC string, fallback time.Time) string {
	d := strings.TrimSpace(dayUTC)
	if reDayUTC.MatchString(d) {
		if _, err := time.Parse("2006-01-02", d); err == nil {
			return d
		}
	}
	return fallback.UTC().Format("2006-01-02")
}

func (c *Collector) allowProbeFlow() bool {
	const (
		probeFlowBurst  = 10.0
		probeFlowPerSec = 5.0
	)
	c.probeFlowMu.Lock()
	defer c.probeFlowMu.Unlock()
	now := time.Now()
	if c.probeFlowLast.IsZero() {
		c.probeFlowLast = now
		c.probeFlowTokens = probeFlowBurst
	}
	elapsed := now.Sub(c.probeFlowLast).Seconds()
	if elapsed > 0 {
		c.probeFlowTokens += elapsed * probeFlowPerSec
		if c.probeFlowTokens > probeFlowBurst {
			c.probeFlowTokens = probeFlowBurst
		}
		c.probeFlowLast = now
	}
	if c.probeFlowTokens < 1.0 {
		return false
	}
	c.probeFlowTokens -= 1.0
	return true
}

// RecordFlow enqueues one sanitized FlowRecord asynchronously (non-blocking; drops if queue is full).
func (c *Collector) RecordFlow(rec FlowRecord) {
	if c == nil || c.closed.Load() {
		return
	}
	// CO-10: Rate-limit unauthenticated fallback probe FlowRecord writes (max 5/s, burst 10)
	// so probers cannot evict authentic VPN traces from the 128 MiB telemetry quota.
	if strings.HasPrefix(rec.Meta.Label, "vps_probe") && !c.allowProbeFlow() {
		c.dropped.Add(1)
		return
	}
	now := time.Now().UTC()
	rec.Meta.DayUTC = sanitizeDayUTC(rec.Meta.DayUTC, now)
	rec.Meta.SNI = sanitizeSNI(rec.Meta.SNI)
	if rec.Meta.HostRole == "" {
		rec.Meta.HostRole = c.cfg.HostRole
	}
	if rec.Meta.NetType == "" || rec.Meta.NetType == "unknown" {
		rec.Meta.NetType = c.NetType()
	}
	if rec.Meta.Version == "" {
		rec.Meta.Version = Version
	}
	if rec.ClientHello != nil {
		chCopy := *rec.ClientHello
		chCopy.SNI = sanitizeSNI(chCopy.SNI)
		if len(chCopy.ALPN) > 0 {
			clean := make([]string, 0, min(len(chCopy.ALPN), maxALPNEntries))
			for _, a := range chCopy.ALPN {
				if len(clean) >= maxALPNEntries {
					break
				}
				if ca := sanitizeALPN([]byte(a)); ca != "" {
					clean = append(clean, ca)
				}
			}
			chCopy.ALPN = clean
		}
		if len(chCopy.KeyShareGroups) > maxKeyShareGroups {
			chCopy.KeyShareGroups = append([]string(nil), chCopy.KeyShareGroups[:maxKeyShareGroups]...)
		}
		rec.ClientHello = &chCopy
	}
	rec.CloseInfo.C2SErr = diag.SanitizeErrorString(rec.CloseInfo.C2SErr)
	rec.CloseInfo.S2CErr = diag.SanitizeErrorString(rec.CloseInfo.S2CErr)

	c.tracesWritten.Add(1)
	switch {
	case strings.HasPrefix(rec.Meta.Label, "helix"):
		c.helixFlows.Add(1)
	case rec.Meta.Label == "benign_direct":
		c.benignDirectFlows.Add(1)
	case strings.HasPrefix(rec.Meta.Label, "benign"):
		c.benignProbeFlows.Add(1)
	case strings.HasPrefix(rec.Meta.Label, "vps_probe"):
		c.vpsProbeFlows.Add(1)
	}

	if c.cfg.Dir == "" {
		return
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		c.dropped.Add(1)
		return
	}
	raw = append(raw, '\n')
	c.enqueue(writeItem{stream: "traces", dayUTC: rec.Meta.DayUTC, line: raw})
}

// RecordEvent enqueues one redacted DPI/network/health event asynchronously (non-blocking).
func (c *Collector) RecordEvent(ev DPIEvent) {
	if c == nil || c.closed.Load() {
		return
	}
	now := time.Now().UTC()
	if ev.TS == "" {
		ev.TS = now.Format(time.RFC3339Nano)
	}
	if ev.UnixMs == 0 {
		ev.UnixMs = now.UnixMilli()
	}
	ev.DayUTC = sanitizeDayUTC(ev.DayUTC, now)
	ev.SNI = sanitizeSNI(ev.SNI)
	if ev.HostRole == "" {
		ev.HostRole = c.cfg.HostRole
	}
	if ev.NetType == "" || ev.NetType == "unknown" {
		ev.NetType = c.NetType()
	}
	if ev.Version == "" {
		ev.Version = Version
	}
	ev.Error = diag.SanitizeErrorString(ev.Error)
	// CO-08: Use deep recursive redaction shared with diag.Recorder.
	ev.Detail = diag.RedactDetailMap(ev.Detail)

	c.eventsWritten.Add(1)
	if c.cfg.Dir == "" {
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		c.dropped.Add(1)
		return
	}
	raw = append(raw, '\n')
	c.enqueue(writeItem{stream: "dpi_events", dayUTC: ev.DayUTC, line: raw})
}

func (c *Collector) enqueue(it writeItem) {
	c.sendMu.RLock()
	defer c.sendMu.RUnlock()
	if c.closed.Load() {
		c.dropped.Add(1)
		return
	}
	select {
	case c.ch <- it:
	default:
		c.dropped.Add(1)
	}
}

// Stats returns a snapshot of current collector counters and on-disk footprint.
func (c *Collector) Stats() CollectorStats {
	if c == nil {
		return CollectorStats{Enabled: false, Version: Version}
	}
	c.diskMu.Lock()
	if c.cfg.Dir != "" && time.Since(c.lastScan) > 15*time.Second {
		c.diskMu.Unlock()
		c.refreshDiskUsage()
		c.diskMu.Lock()
	}
	dBytes := c.diskBytes
	fCnt := c.fileCount
	c.diskMu.Unlock()

	return CollectorStats{
		Enabled:           c.cfg.Dir != "",
		Dir:               c.cfg.Dir,
		HostRole:          c.cfg.HostRole,
		NetType:           c.NetType(),
		DayUTC:            time.Now().UTC().Format("2006-01-02"),
		Version:           Version,
		TracesWritten:     c.tracesWritten.Load(),
		HelixFlows:        c.helixFlows.Load(),
		BenignDirectFlows: c.benignDirectFlows.Load(),
		BenignProbeFlows:  c.benignProbeFlows.Load(),
		VPSProbeFlows:     c.vpsProbeFlows.Load(),
		EventsWritten:     c.eventsWritten.Load(),
		Dropped:           c.dropped.Load(),
		DiskBytes:         dBytes,
		FileCount:         fCnt,
	}
}

// Close flushes all queued records and shuts down the background writer goroutine cleanly.
func (c *Collector) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.sendMu.Lock()
		c.closed.Store(true)
		close(c.ch)
		c.sendMu.Unlock()
		c.wg.Wait()
	})
}

func (c *Collector) writerLoop() {
	defer c.wg.Done()
	defer c.closeAllFiles()

	writesSincePrune := 0
	for it := range c.ch {
		if err := c.writeOne(it); err != nil {
			c.dropped.Add(1)
			continue
		}
		writesSincePrune++
		if writesSincePrune >= 64 {
			writesSincePrune = 0
			c.pruneDirectory()
		}
	}
	c.pruneDirectory()
}

func (c *Collector) closeAllFiles() {
	for k, sf := range c.files {
		if sf != nil && sf.file != nil {
			_ = sf.file.Close()
		}
		delete(c.files, k)
	}
}

func (c *Collector) openStreamFile(stream, dayUTC string) (*streamFile, error) {
	// CO-13: Strictly validate stream name and dayUTC against YYYY-MM-DD, and reject symlinks!
	if stream != "traces" && stream != "dpi_events" {
		return nil, fmt.Errorf("telemetry: invalid stream %q", stream)
	}
	dayUTC = sanitizeDayUTC(dayUTC, time.Now().UTC())
	sf := c.files[stream]
	if sf != nil && sf.day == dayUTC && sf.file != nil {
		return sf, nil
	}
	if sf != nil && sf.file != nil {
		_ = sf.file.Close()
		delete(c.files, stream)
	}
	if err := os.MkdirAll(c.cfg.Dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(c.cfg.Dir, fmt.Sprintf("%s_%s.jsonl", stream, dayUTC))
	if fi, lerr := os.Lstat(path); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("telemetry: refusing non-regular/symlink path %s", path)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, c.fileMode)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(c.fileMode)
	}
	var sz int64
	if fi, serr := f.Stat(); serr == nil {
		sz = fi.Size()
	}
	sf = &streamFile{day: dayUTC, path: path, file: f, bytes: sz}
	c.files[stream] = sf
	return sf, nil
}

func (c *Collector) rotateStreamFile(stream string, sf *streamFile) error {
	if sf == nil {
		return nil
	}
	if sf.file != nil {
		_ = sf.file.Close()
		sf.file = nil
	}
	// Rename current file to unique millisecond suffix so multiple rotations per day never clobber data.
	rotPath := fmt.Sprintf("%s.%d.rot", sf.path, time.Now().UTC().UnixMilli())
	_ = os.Rename(sf.path, rotPath)
	delete(c.files, stream)
	c.pruneDirectory()
	return nil
}

func (c *Collector) writeOne(it writeItem) error {
	sf, err := c.openStreamFile(it.stream, it.dayUTC)
	if err != nil {
		return err
	}
	if sf.bytes+int64(len(it.line)) > c.cfg.MaxFileBytes && sf.bytes > 0 {
		_ = c.rotateStreamFile(it.stream, sf)
		sf, err = c.openStreamFile(it.stream, it.dayUTC)
		if err != nil {
			return err
		}
	}
	n, err := sf.file.Write(it.line)
	if err != nil {
		return err
	}
	sf.bytes += int64(n)
	c.diskMu.Lock()
	c.diskBytes += int64(n)
	c.diskMu.Unlock()
	return nil
}

type dirEntryInfo struct {
	path    string
	size    int64
	modTime time.Time
	active  bool
}

func (c *Collector) pruneDirectory() {
	if c.cfg.Dir == "" {
		return
	}
	entries, err := os.ReadDir(c.cfg.Dir)
	if err != nil {
		return
	}
	activePaths := make(map[string]struct{}, len(c.files))
	for _, sf := range c.files {
		if sf != nil && sf.path != "" {
			activePaths[sf.path] = struct{}{}
		}
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -c.cfg.RetentionDays)

	var list []dirEntryInfo
	var total int64
	for _, de := range entries {
		if de.IsDir() || de.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := de.Name()
		if !strings.HasPrefix(name, "traces_") && !strings.HasPrefix(name, "dpi_events_") {
			continue
		}
		full := filepath.Join(c.cfg.Dir, name)
		fi, serr := de.Info()
		if serr != nil {
			continue
		}
		_, isActive := activePaths[full]
		if !isActive && fi.ModTime().Before(cutoff) {
			_ = os.Remove(full)
			continue
		}
		total += fi.Size()
		list = append(list, dirEntryInfo{
			path:    full,
			size:    fi.Size(),
			modTime: fi.ModTime(),
			active:  isActive,
		})
	}

	if total > c.cfg.MaxTotalBytes {
		sort.Slice(list, func(i, j int) bool {
			return list[i].modTime.Before(list[j].modTime)
		})
		var kept []dirEntryInfo
		for _, item := range list {
			if total > c.cfg.MaxTotalBytes && !item.active {
				if os.Remove(item.path) == nil {
					total -= item.size
					continue
				}
			}
			kept = append(kept, item)
		}
		list = kept
	}

	c.diskMu.Lock()
	c.diskBytes = total
	c.fileCount = len(list)
	c.lastScan = time.Now()
	c.diskMu.Unlock()
}

func (c *Collector) refreshDiskUsage() {
	if c.cfg.Dir == "" {
		return
	}
	entries, err := os.ReadDir(c.cfg.Dir)
	if err != nil {
		return
	}
	var total int64
	var cnt int
	for _, de := range entries {
		if de.IsDir() || de.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := de.Name()
		if !strings.HasPrefix(name, "traces_") && !strings.HasPrefix(name, "dpi_events_") {
			continue
		}
		if fi, serr := de.Info(); serr == nil {
			total += fi.Size()
			cnt++
		}
	}
	c.diskMu.Lock()
	c.diskBytes = total
	c.fileCount = cnt
	c.lastScan = time.Now()
	c.diskMu.Unlock()
}

func newFlowID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
