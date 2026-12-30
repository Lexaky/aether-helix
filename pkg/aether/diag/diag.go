package diag

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// AuthToken derives the PSK-bound header token for authenticated /api/v1/diag queries.
// Unauthenticated callers hitting /api/v1/diag get the normal cover site (0% probe leak).
func AuthToken(psk string) string {
	h := sha256.Sum256([]byte("aether-diag-v1-" + psk))
	return hex.EncodeToString(h[:16])
}

// Event is a single structured diagnostic record logged to memory ring buffer + JSONL file.
type Event struct {
	TS         string         `json:"ts"`
	UnixMs     int64          `json:"unix_ms"`
	Side       string         `json:"side"`                 // "client" | "server"
	Level      string         `json:"level"`                // "info" | "warn" | "error"
	Carrier    string         `json:"carrier"`              // "masque" | "obscura" | "huma" | "proxy" | "system" | "probe"
	Kind       string         `json:"kind"`                 // e.g. "dial_ok", "dial_err", "migrate_ok", "migrate_fail", "ice_state", "stream_err", "failover"
	SessionID  string         `json:"sid,omitempty"`
	Target     string         `json:"target,omitempty"`
	Peer       string         `json:"peer,omitempty"`
	DurationMs float64        `json:"dur_ms,omitempty"`
	TxBytes    int64          `json:"tx_bytes,omitempty"`
	RxBytes    int64          `json:"rx_bytes,omitempty"`
	ErrClass   string         `json:"err_class,omitempty"`
	Error      string         `json:"error,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// CarrierMetrics aggregates live health statistics per carrier.
type CarrierMetrics struct {
	Carrier           string         `json:"carrier"`
	SessionsStarted   int64          `json:"sessions_started"`
	SessionsFailed    int64          `json:"sessions_failed"`
	SessionsClosed    int64          `json:"sessions_closed"`
	StreamsOK         int64          `json:"streams_ok"`
	StreamsFailed     int64          `json:"streams_failed"`
	ActiveStreams     int64          `json:"active_streams"`
	TxBytes           int64          `json:"tx_bytes"`
	RxBytes           int64          `json:"rx_bytes"`
	ConnectP50Ms      float64        `json:"connect_p50_ms"`
	ConnectP95Ms      float64        `json:"connect_p95_ms"`
	TTFBP50Ms         float64        `json:"ttfb_p50_ms"`
	TTFBP95Ms         float64        `json:"ttfb_p95_ms"`
	SuccessRatePct    float64        `json:"success_rate_pct"`
	ErrorBreakdown    map[string]int `json:"error_breakdown"`
	LastError         string         `json:"last_error,omitempty"`
	LastErrorAt       string         `json:"last_error_at,omitempty"`
	Extra             map[string]any `json:"extra,omitempty"`
}

// Finding represents an automatically diagnosed ecosystem issue with probable root cause.
type Finding struct {
	Severity string `json:"severity"` // "critical" | "warn" | "info"
	Carrier  string `json:"carrier"`
	Code     string `json:"code"`
	Summary  string `json:"summary"`
	Hint     string `json:"hint"`
}

// Snapshot is returned by /api/v1/diag (server) and /api/diag (PC client).
type Snapshot struct {
	GeneratedAt  string                    `json:"generated_at"`
	Side         string                    `json:"side"`
	UptimeSec    int64                     `json:"uptime_sec"`
	GoVersion    string                    `json:"go_version"`
	OSArch       string                    `json:"os_arch"`
	Goroutines   int                       `json:"goroutines"`
	MemAllocMB   float64                   `json:"mem_alloc_mb"`
	LogFile      string                    `json:"log_file"`
	TotalEvents  int64                     `json:"total_events"`
	TotalErrors  int64                     `json:"total_errors"`
	Carriers     map[string]CarrierMetrics `json:"carriers"`
	Findings     []Finding                 `json:"findings"`
	RecentErrors []Event                   `json:"recent_errors"`
	RecentEvents []Event                   `json:"recent_events"`
}

// Bundle combines PC client + VPS server snapshots for unified root-cause debugging.
type Bundle struct {
	ExportedAt    string    `json:"exported_at"`
	Client        Snapshot  `json:"client"`
	Server        *Snapshot `json:"server,omitempty"`
	ServerFetchErr string   `json:"server_fetch_error,omitempty"`
	Correlated    []Finding `json:"correlated_findings"`
}

type carrierState struct {
	m            CarrierMetrics
	connectMs    []float64
	ttfbMs       []float64
}

const (
	maxRingEvents = 600
	maxRingErrors = 200
	maxSamples    = 256
	maxLogBytes   = 10 * 1024 * 1024 // 10 MB auto-rotation
)

type Recorder struct {
	side        string
	startedAt   time.Time
	privacySalt [32]byte // CO-08: per-recorder random salt for hashing Target/Peer before storage

	mu          sync.Mutex
	logPath     string
	logFile     *os.File
	logBytes    int64
	totalEvents int64
	totalErrors int64
	events      []Event
	errors      []Event
	carriers    map[string]*carrierState
}

func NewRecorder(side, logPath string) *Recorder {
	r := &Recorder{
		side:      side,
		startedAt: time.Now(),
		logPath:   logPath,
		events:    make([]Event, 0, maxRingEvents),
		errors:    make([]Event, 0, maxRingErrors),
		carriers:  make(map[string]*carrierState),
	}
	_, _ = rand.Read(r.privacySalt[:])
	for _, c := range []string{"helix", "anytls", "obscura", "huma", "masque", "proxy"} {
		r.ensureCarrierLocked(c)
	}
	if logPath != "" {
		r.openLogLocked()
	}
	return r
}

func (r *Recorder) openLogLocked() {
	if r.logPath == "" {
		return
	}
	// CO-13: Use 0700 dir perms, reject symlinks/non-regular targets, and enforce 0600 file perms.
	if err := os.MkdirAll(filepath.Dir(r.logPath), 0o700); err != nil {
		return
	}
	if fi, err := os.Lstat(r.logPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
	}
	f, err := os.OpenFile(r.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}
	if fi, err := f.Stat(); err == nil {
		r.logBytes = fi.Size()
	}
	r.logFile = f
}

func (r *Recorder) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.logFile != nil {
		_ = r.logFile.Close()
		r.logFile = nil
	}
}

func (r *Recorder) LogPath() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.logPath
}

func (r *Recorder) ensureCarrierLocked(carrier string) *carrierState {
	if carrier == "" {
		carrier = "system"
	}
	cs, ok := r.carriers[carrier]
	if !ok {
		cs = &carrierState{
			m: CarrierMetrics{
				Carrier:        carrier,
				ErrorBreakdown: make(map[string]int),
				Extra:          make(map[string]any),
			},
		}
		r.carriers[carrier] = cs
	}
	return cs
}

// ClassifyError maps raw Go/network errors to stable diagnostic buckets.
func ClassifyError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "no recent network activity"):
		return "quic_idle_timeout"
	case strings.Contains(s, "handshake") && strings.Contains(s, "timeout"):
		return "handshake_timeout"
	case strings.Contains(s, "context deadline exceeded") || strings.Contains(s, "i/o timeout") || strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "ice") && (strings.Contains(s, "fail") || strings.Contains(s, "disconnect")):
		return "webrtc_ice_failed"
	case strings.Contains(s, "connection reset") || strings.Contains(s, "wsarecv") || strings.Contains(s, "forcibly closed"):
		return "tcp_reset"
	case strings.Contains(s, "connection refused"):
		return "conn_refused"
	case strings.Contains(s, "broken pipe") || strings.Contains(s, "closed pipe") || strings.Contains(s, "use of closed"):
		return "closed_pipe"
	case strings.Contains(s, "eof"):
		return "eof"
	case strings.Contains(s, "connect header") || strings.Contains(s, "bad connect"):
		return "proxy_header_err"
	case strings.Contains(s, "remote dial failed") || strings.Contains(s, "no such host"):
		return "upstream_dial_err"
	case strings.Contains(s, "application error") || strings.Contains(s, "stream") && strings.Contains(s, "canceled"):
		return "quic_stream_reset"
	case strings.Contains(s, "tls") || strings.Contains(s, "certificate") || strings.Contains(s, "alert"):
		return "tls_error"
	case strings.Contains(s, "replay"):
		return "replay_rejected"
	default:
		return "other"
	}
}

func appendSample(sl []float64, v float64) []float64 {
	if v <= 0 {
		return sl
	}
	if len(sl) >= maxSamples {
		copy(sl, sl[1:])
		sl[len(sl)-1] = v
		return sl
	}
	return append(sl, v)
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(int(cp[idx]*10)) / 10.0
}

var (
	reSecretQuotedKV    = regexp.MustCompile(`(?i)\b(psk|exit_psk|upstream_psk|admin_psk|bridge_relay_psk|sec|secret|token|password|pass|mail_pass|seed|identity_seed|server_seed|prev_server_seed|key)\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	reSecretKV          = regexp.MustCompile(`(?i)\b(psk|exit_psk|upstream_psk|admin_psk|bridge_relay_psk|sec|secret|token|password|pass|mail_pass|seed|identity_seed|server_seed|prev_server_seed|key)\s*[:=]\s*([^\s&;,"'\\]+)`)
	reSecretJSON        = regexp.MustCompile(`(?i)"(psk|exit_psk|upstream_psk|admin_psk|bridge_relay_psk|secret|token|password|pass|mail_pass|seed|identity_seed|server_seed|prev_server_seed|authorization)"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	reSecretEscapedJSON = regexp.MustCompile(`(?i)\\"(psk|exit_psk|upstream_psk|admin_psk|bridge_relay_psk|secret|token|password|pass|mail_pass|seed|identity_seed|server_seed|prev_server_seed|authorization)\\"\s*:\s*\\"([^"\\]*)\\"`)
	reBearerToken       = regexp.MustCompile(`(?i)\bBearer\s+([^\s"';,\\]+)`)
	reAetherURI         = regexp.MustCompile(`(?i)aether(?:-pool)?://[^\s"'\\]+`)
	reProxyUserinfo     = regexp.MustCompile(`(?i)((?:https?|socks5h?|socks4a?|imaps?|smtps?)://)([^\s/@"'\\]+)@`)
	reIMAPLogin         = regexp.MustCompile(`(?i)\bLOGIN\s+"?([^\s"']+)"?\s+"?([^\s"'\r\n]+)"?`)
	reHex32             = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	reB64Token          = regexp.MustCompile(`[A-Za-z0-9+/_-]{43,}={0,2}`)

	reNetOpTuple   = regexp.MustCompile(`(?i)\b(read|write|dial|accept|connect|listen)\s+(tcp[46]?|udp[46]?|ip[46]?)\s+\S+->\S+:`)
	reNetOpSingle  = regexp.MustCompile(`(?i)\b(read|write|dial|accept|connect|listen)\s+(tcp[46]?|udp[46]?|ip[46]?)\s+(?:\[[^\]]+\]|[^\s:]+):\d+:`)
	reDNSLookupErr = regexp.MustCompile(`(?i)\blookup\s+\S+(?:\s+on\s+\S+)?:`)
	reSSRFDetail   = regexp.MustCompile(`(?i)ssrf:\s*upstream dial to private/internal IP blocked(?::[^\n;]*)?`)
	reNoIPForHost  = regexp.MustCompile(`(?i)(no (?:compatible )?IP address(?:es)? for )"[^"]*"`)
	reIPv4Cand     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	reIPv6Bracket  = regexp.MustCompile(`\[[0-9a-fA-F:.]+(?:%[^\]]+)?\](?::\d{1,5})?`)
	reIPv6Bare     = regexp.MustCompile(`(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9_.-]+)?`)
)

func isB64Char(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '+' || b == '/'
}

func looksLike32BBase64Key(tok string) bool {
	core := strings.TrimRight(tok, "=")
	if len(core) < 43 {
		return false
	}
	slashCnt := strings.Count(core, "/")
	if slashCnt > 8 {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasSym bool
	for i := 0; i < len(core); i++ {
		c := core[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-' || c == '+' || c == '/':
			hasSym = true
		}
	}
	if slashCnt > 0 {
		// Require upper+lower+digit mix when '/' is present to avoid matching filesystem/URL paths.
		if !strings.Contains(tok, "+") && !strings.HasSuffix(tok, "=") {
			for _, pfx := range []string{"/var/", "/etc/", "/usr/", "/home/", "/tmp/", "/opt/", "/Users/", "/api/"} {
				if strings.HasPrefix(core, pfx) {
					return false
				}
			}
		}
		return hasUpper && hasLower && hasDigit
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	return classes >= 3 || (hasDigit && (hasUpper || hasLower))
}

func redactBase64Key43(s string) string {
	idxs := reB64Token.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, span := range idxs {
		start, end := span[0], span[1]
		if start > 0 && (isB64Char(s[start-1]) || s[start-1] == '.') {
			continue
		}
		if end < len(s) && (isB64Char(s[end]) || s[end] == '=' || s[end] == '.') {
			continue
		}
		tok := s[start:end]
		if !looksLike32BBase64Key(tok) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("<redacted-b64key>")
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// RedactSecrets masks PSKs, per-user secrets, mailbox passwords, proxy userinfo, IMAP LOGIN credentials,
// Bearer tokens, identity seeds, aether:// / aether-pool:// URIs (case-insensitive), %q-quoted KV secrets,
// 32+ hex keys/PSKs, and base64/base64url keys before persisting events or exporting bundles (CO-08 / R2-NC-29).
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	s = reAetherURI.ReplaceAllString(s, "aether://<redacted>")
	s = reProxyUserinfo.ReplaceAllString(s, "${1}<redacted>@")
	s = reIMAPLogin.ReplaceAllString(s, "LOGIN <redacted> <redacted>")
	s = reBearerToken.ReplaceAllString(s, "Bearer <redacted>")
	s = reSecretEscapedJSON.ReplaceAllString(s, `\"${1}\":\"<redacted>\"`)
	s = reSecretJSON.ReplaceAllString(s, `"${1}":"<redacted>"`)
	s = reSecretQuotedKV.ReplaceAllString(s, `${1}="<redacted>"`)
	s = reSecretKV.ReplaceAllString(s, "${1}=<redacted>")
	s = reHex32.ReplaceAllString(s, "<redacted-hex>")
	s = redactBase64Key43(s)
	return s
}

func redactIPv4Literals(s string) string {
	return reIPv4Cand.ReplaceAllStringFunc(s, func(tok string) string {
		host := tok
		if idx := strings.LastIndexByte(tok, ':'); idx > 0 {
			host = tok[:idx]
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
			return "<redacted-ip>"
		}
		return tok
	})
}

func redactIPv6Literals(s string) string {
	s = reIPv6Bracket.ReplaceAllStringFunc(s, func(tok string) string {
		inner := tok
		if end := strings.IndexByte(tok, ']'); end > 1 {
			inner = tok[1:end]
		}
		if ip, err := netip.ParseAddr(inner); err == nil && ip.Is6() {
			return "<redacted-ip>"
		}
		return tok
	})
	return reIPv6Bare.ReplaceAllStringFunc(s, func(tok string) string {
		if ip, err := netip.ParseAddr(tok); err == nil && ip.Is6() {
			return "<redacted-ip>"
		}
		return tok
	})
}

// SanitizeErrorString redacts secrets AND strips raw client/destination IPs, socket tuples,
// and DNS lookup targets from error strings before storing in diagnostics or telemetry (R2-NC-29).
func SanitizeErrorString(s string) string {
	if s == "" {
		return s
	}
	s = RedactSecrets(s)
	s = reSSRFDetail.ReplaceAllString(s, "ssrf: upstream dial to private/internal IP blocked")
	s = reNetOpTuple.ReplaceAllString(s, "$1 $2 <redacted-addr>:")
	s = reNetOpSingle.ReplaceAllString(s, "$1 $2 <redacted-addr>:")
	s = reDNSLookupErr.ReplaceAllString(s, "lookup <redacted-host>:")
	s = reNoIPForHost.ReplaceAllString(s, `${1}"<redacted-host>"`)
	s = redactIPv4Literals(s)
	s = redactIPv6Literals(s)
	return s
}

// SanitizeError unwraps *net.OpError, *net.DNSError, and *url.Error to strip raw IPs and hostnames
// while preserving diagnostic error classes and syscall causes (R2-NC-29).
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil {
		inner := strings.TrimSpace(dnsErr.Err)
		if inner == "" {
			inner = "dns lookup failed"
		}
		return SanitizeErrorString("lookup <redacted-host>: " + inner)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil {
		prefix := strings.TrimSpace(opErr.Op + " " + opErr.Net)
		if opErr.Err != nil {
			inner := SanitizeError(opErr.Err)
			if prefix != "" {
				return SanitizeErrorString(prefix + ": " + inner)
			}
			return inner
		}
		return SanitizeErrorString(prefix)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		if urlErr.Err != nil {
			return SanitizeErrorString(urlErr.Op + ": " + SanitizeError(urlErr.Err))
		}
		return SanitizeErrorString(urlErr.Op + ": url error")
	}
	return SanitizeErrorString(err.Error())
}

func isSensitiveKey(k string) bool {
	kl := strings.ToLower(strings.TrimSpace(k))
	for _, needle := range []string{
		"psk", "secret", "token", "password", "mail_pass", "seed",
		"bearer", "authorization", "auth_header", "privkey", "private_key",
		"cookie", "credential", "proxy_url", "mail_proxy",
	} {
		if strings.Contains(kl, needle) {
			return true
		}
	}
	return kl == "uri" || kl == "pass" || kl == "key"
}

func redactAnyValue(v any) any {
	if v == nil {
		return nil
	}
	switch tv := v.(type) {
	case bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64:
		return v
	case string:
		return RedactSecrets(tv)
	case []byte:
		return RedactSecrets(string(tv))
	case error:
		return SanitizeError(tv)
	case fmt.Stringer:
		return RedactSecrets(tv.String())
	case map[string]any:
		return RedactDetailMap(tv)
	case map[string]string:
		if len(tv) == 0 {
			return tv
		}
		out := make(map[string]string, len(tv))
		for k, val := range tv {
			if isSensitiveKey(k) {
				out[k] = "<redacted>"
			} else {
				out[k] = RedactSecrets(val)
			}
		}
		return out
	case []string:
		out := make([]string, len(tv))
		for i, item := range tv {
			out[i] = RedactSecrets(item)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactAnyValue(item)
		}
		return out
	default:
		rv := reflect.ValueOf(v)
		if rv.Kind() == reflect.String {
			return RedactSecrets(rv.String())
		}
		if jb, err := json.Marshal(v); err == nil {
			var generic any
			if uerr := json.Unmarshal(jb, &generic); uerr == nil {
				return redactAnyValue(generic)
			}
		}
		return RedactSecrets(fmt.Sprintf("%+v", v))
	}
}

// RedactDetailMap recursively redacts sensitive keys and secret patterns in diagnostic/telemetry detail maps (CO-08).
func RedactDetailMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = "<redacted>"
			continue
		}
		out[k] = redactAnyValue(v)
	}
	return out
}

func (r *Recorder) hashPrivacy(domain, value string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(r.privacySalt[:])
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
	sum := h.Sum(nil)
	return "h:" + hex.EncodeToString(sum[:6])
}

func (r *Recorder) redactTarget(target string) string {
	t := strings.TrimSpace(target)
	if t == "" || strings.HasPrefix(t, "h:") {
		return t
	}
	switch t {
	case "PING", "UDP_RELAY", "UDP_DATAGRAM", "UDP_ASSOCIATE":
		return t
	}
	if host, port, err := net.SplitHostPort(t); err == nil && host != "" {
		return r.hashPrivacy("target", host) + ":" + port
	}
	return r.hashPrivacy("target", t)
}

func (r *Recorder) redactPeer(peer string) string {
	p := strings.TrimSpace(peer)
	if p == "" || strings.HasPrefix(p, "h:") {
		return p
	}
	if host, _, err := net.SplitHostPort(p); err == nil && host != "" {
		p = host
	}
	return r.hashPrivacy("peer", p)
}

// Record stores an Event, redacting/hashing sensitive fields (CO-08), updates carrier aggregates,
// and appends it to the JSONL file.
func (r *Recorder) Record(ev Event) {
	ev.Target = r.redactTarget(ev.Target)
	ev.Peer = r.redactPeer(ev.Peer)
	ev.SessionID = RedactSecrets(ev.SessionID)
	if ev.ErrClass == "" && ev.Error != "" {
		ev.ErrClass = ClassifyError(fmt.Errorf("%s", ev.Error))
	}
	ev.Error = SanitizeErrorString(ev.Error)
	ev.Detail = RedactDetailMap(ev.Detail)
	now := time.Now()
	if ev.TS == "" {
		ev.TS = now.Format("2006-01-02T15:04:05.000Z07:00")
	}
	if ev.UnixMs == 0 {
		ev.UnixMs = now.UnixMilli()
	}
	if ev.Side == "" {
		ev.Side = r.side
	}
	if ev.Level == "" {
		if ev.Error != "" {
			ev.Level = "error"
		} else {
			ev.Level = "info"
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.totalEvents++
	if ev.Level == "error" {
		r.totalErrors++
	}

	// Ring buffer append
	if len(r.events) >= maxRingEvents {
		copy(r.events, r.events[1:])
		r.events[len(r.events)-1] = ev
	} else {
		r.events = append(r.events, ev)
	}
	if ev.Level == "error" || ev.Level == "warn" {
		if len(r.errors) >= maxRingErrors {
			copy(r.errors, r.errors[1:])
			r.errors[len(r.errors)-1] = ev
		} else {
			r.errors = append(r.errors, ev)
		}
	}

	// Update per-carrier aggregates
	if ev.Carrier != "" {
		cs := r.ensureCarrierLocked(ev.Carrier)
		switch ev.Kind {
		case "session_ok":
			cs.m.SessionsStarted++
			if ev.DurationMs > 0 {
				cs.connectMs = appendSample(cs.connectMs, ev.DurationMs)
			}
		case "session_err":
			cs.m.SessionsFailed++
		case "session_close":
			cs.m.SessionsClosed++
		case "stream_open":
			cs.m.ActiveStreams++
		case "stream_ok":
			cs.m.StreamsOK++
			if ev.DurationMs > 0 {
				cs.connectMs = appendSample(cs.connectMs, ev.DurationMs)
			}
		case "stream_done":
			if cs.m.ActiveStreams > 0 {
				cs.m.ActiveStreams--
			}
			cs.m.TxBytes += ev.TxBytes
			cs.m.RxBytes += ev.RxBytes
		case "stream_err", "dial_err", "proxy_err":
			cs.m.StreamsFailed++
		case "ttfb":
			if ev.DurationMs > 0 {
				cs.ttfbMs = appendSample(cs.ttfbMs, ev.DurationMs)
			}
		}
		if ev.Error != "" {
			cls := ev.ErrClass
			if cls == "" {
				cls = "other"
			}
			cs.m.ErrorBreakdown[cls]++
			cs.m.LastError = ev.Error
			cs.m.LastErrorAt = ev.TS
		}
	}

	// Persist to rotating JSONL file
	if r.logFile != nil {
		if b, err := json.Marshal(ev); err == nil {
			b = append(b, '\n')
			n, _ := r.logFile.Write(b)
			r.logBytes += int64(n)
			if r.logBytes >= maxLogBytes {
				_ = r.logFile.Close()
				rotPath := r.logPath + ".1"
				if fi, lerr := os.Lstat(rotPath); lerr != nil || (fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()) {
					_ = os.Rename(r.logPath, rotPath)
				}
				r.logFile = nil
				r.logBytes = 0
				r.openLogLocked()
			}
		}
	}
}

// SetExtra attaches a carrier-specific live diagnostic gauge (redacting sensitive keys/values, CO-08).
func (r *Recorder) SetExtra(carrier, key string, val any) {
	if isSensitiveKey(key) {
		val = "<redacted>"
	} else {
		val = redactAnyValue(val)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cs := r.ensureCarrierLocked(carrier)
	cs.m.Extra[key] = val
}

// IncExtra atomically increments an int64 carrier gauge.
func (r *Recorder) IncExtra(carrier, key string, delta int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cs := r.ensureCarrierLocked(carrier)
	cur, _ := cs.m.Extra[key].(int64)
	cs.m.Extra[key] = cur + delta
}

// Reset clears in-memory metrics and ring buffers (keeps JSONL history on disk).
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = r.events[:0]
	r.errors = r.errors[:0]
	r.totalEvents = 0
	r.totalErrors = 0
	r.carriers = make(map[string]*carrierState)
	for _, c := range []string{"helix", "anytls", "obscura", "huma", "masque", "proxy"} {
		r.ensureCarrierLocked(c)
	}
}

func (r *Recorder) Snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	outCar := make(map[string]CarrierMetrics, len(r.carriers))
	for k, cs := range r.carriers {
		m := cs.m
		m.ErrorBreakdown = make(map[string]int, len(cs.m.ErrorBreakdown))
		for ek, ev := range cs.m.ErrorBreakdown {
			m.ErrorBreakdown[ek] = ev
		}
		m.Extra = make(map[string]any, len(cs.m.Extra))
		for ek, ev := range cs.m.Extra {
			m.Extra[ek] = ev
		}
		m.ConnectP50Ms = percentile(cs.connectMs, 0.50)
		m.ConnectP95Ms = percentile(cs.connectMs, 0.95)
		m.TTFBP50Ms = percentile(cs.ttfbMs, 0.50)
		m.TTFBP95Ms = percentile(cs.ttfbMs, 0.95)
		tot := m.StreamsOK + m.StreamsFailed
		if tot > 0 {
			m.SuccessRatePct = float64(int(float64(m.StreamsOK)/float64(tot)*1000)) / 10.0
		} else if m.SessionsStarted+m.SessionsFailed > 0 {
			m.SuccessRatePct = float64(int(float64(m.SessionsStarted)/float64(m.SessionsStarted+m.SessionsFailed)*1000)) / 10.0
		} else {
			m.SuccessRatePct = 100.0
		}
		outCar[k] = m
	}

	evCopy := append([]Event(nil), r.events...)
	errCopy := append([]Event(nil), r.errors...)
	snap := Snapshot{
		GeneratedAt:  time.Now().Format(time.RFC3339),
		Side:         r.side,
		UptimeSec:    int64(time.Since(r.startedAt).Seconds()),
		GoVersion:    runtime.Version(),
		OSArch:       runtime.GOOS + "/" + runtime.GOARCH,
		Goroutines:   runtime.NumGoroutine(),
		MemAllocMB:   float64(int(float64(ms.Alloc)/(1024*1024)*10)) / 10.0,
		LogFile:      r.logPath,
		TotalEvents:  r.totalEvents,
		TotalErrors:  r.totalErrors,
		Carriers:     outCar,
		RecentErrors: errCopy,
		RecentEvents: evCopy,
	}
	snap.Findings = AnalyzeSnapshot(&snap)
	return snap
}

// AnalyzeSnapshot runs automated root-cause heuristics on a client or server snapshot.
func AnalyzeSnapshot(s *Snapshot) []Finding {
	var out []Finding
	if s == nil {
		return out
	}

	// 1. MASQUE diagnostics
	if m, ok := s.Carriers["masque"]; ok {
		if m.ErrorBreakdown["quic_idle_timeout"] > 0 {
			out = append(out, Finding{
				Severity: "critical",
				Carrier:  "masque",
				Code:     "MASQUE_UDP_IDLE_OR_DROP",
				Summary:  fmt.Sprintf("MASQUE потерял соединение по UDP idle timeout (%d раз)", m.ErrorBreakdown["quic_idle_timeout"]),
				Hint:     "Провайдер/NAT режет UDP-сессию или сбрасывает NAT-маппинг после миграции QUICstep. Проверьте direct_rx_pkts и KeepAlive.",
			})
		}
		if mf, _ := asInt64(m.Extra["migrate_probe_fail"]); mf > 0 {
			out = append(out, Finding{
				Severity: "critical",
				Carrier:  "masque",
				Code:     "MASQUE_MIGRATION_FAILED",
				Summary:  fmt.Sprintf("QUICstep миграция на прямой UDP не получила ответа (%d раз)", mf),
				Hint:     "HTTPS bootstrap прошёл, но прямой UDP 1-RTT заблокирован ТСПУ/файрволом или не дошёл PATH_CHALLENGE.",
			})
		}
		if m.StreamsFailed > 0 && m.SuccessRatePct < 85 {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "masque",
				Code:     "MASQUE_HIGH_STREAM_ERRORS",
				Summary:  fmt.Sprintf("MASQUE: успешность потоков %.1f%% (%d ошибок)", m.SuccessRatePct, m.StreamsFailed),
				Hint:     "Проверьте last_error и стабильность UDP-канала; при >20% ошибок стоит переключиться на Obscura-RTP или Huma v2.",
			})
		}
	}

	// 2. Obscura-RTP diagnostics
	if o, ok := s.Carriers["obscura"]; ok {
		if o.ErrorBreakdown["webrtc_ice_failed"] > 0 || o.SessionsFailed > 0 {
			out = append(out, Finding{
				Severity: "critical",
				Carrier:  "obscura",
				Code:     "OBSCURA_ICE_OR_DTLS_FAIL",
				Summary:  fmt.Sprintf("Obscura-RTP: сбой ICE/DTLS-SRTP (%d отказов сессии)", o.SessionsFailed),
				Hint:     "Возможен блок UDP :8444, симметричный NAT без STUN или разрыв DTLS-сессии.",
			})
		}
		if id, _ := asInt64(o.Extra["ice_disconnects"]); id > 0 {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "obscura",
				Code:     "OBSCURA_ICE_DISCONNECT",
				Summary:  fmt.Sprintf("Obscura-RTP: зафиксировано %d обрывов ICE-соединения", id),
				Hint:     "После перехода ICE в disconnected/failed сессия должна автоматически пересоздаваться при следующем запросе.",
			})
		}
		rt, _ := asInt64(o.Extra["sack_retransmits"])
		totTx, _ := asInt64(o.Extra["pkts_tx_total"])
		retxPct := 0.0
		if totTx > 0 {
			retxPct = float64(rt) / float64(totTx) * 100.0
		}
		if rt > 50 && (totTx == 0 || retxPct > 3.0) {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "obscura",
				Code:     "OBSCURA_HIGH_RETRANSMITS",
				Summary:  fmt.Sprintf("Obscura-FEC: повышенные SACK-ретрансмиты (%d / %.1f%%) — потери UDP >3%%", rt, retxPct),
				Hint:     "Снизьте video_ppf (например, с 5 до 3) или проверьте потери UDP у провайдера.",
			})
		}
		if o.StreamsFailed > 0 && o.SuccessRatePct < 85 {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "obscura",
				Code:     "OBSCURA_STREAM_ERRORS",
				Summary:  fmt.Sprintf("Obscura-RTP: успешность потоков %.1f%% (%d ошибок)", o.SuccessRatePct, o.StreamsFailed),
				Hint:     "Вероятно, фоновая WebRTC-сессия умерла без авто-переподключения или истёк таймаут ARQ.",
			})
		}
	}

	// 3. NetGuise-Huma v2 diagnostics
	if h, ok := s.Carriers["huma"]; ok {
		if h.ConnectP95Ms > 4000 {
			out = append(out, Finding{
				Severity: "info",
				Carrier:  "huma",
				Code:     "HUMA_HIGH_LATENCY",
				Summary:  fmt.Sprintf("NetGuise-Huma v2: p95 открытия потока %.0f мс", h.ConnectP95Ms),
				Hint:     "Ожидаемо для строгого GET-only стелс-режима с паузами 35–55 мс и маленьким аплинком в Cookie.",
			})
		}
		if h.ErrorBreakdown["tcp_reset"] > 2 || h.ErrorBreakdown["timeout"] > 2 {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "huma",
				Code:     "HUMA_TCP_INTERRUPTS",
				Summary:  fmt.Sprintf("NetGuise-Huma v2: TCP сбросы=%d, таймауты=%d", h.ErrorBreakdown["tcp_reset"], h.ErrorBreakdown["timeout"]),
				Hint:     "Проверьте, не режет ли провайдер порт :8443 или текущий внешний SNI.",
			})
		}
	}

	// 4. Proxy / upstream diagnostics
	if p, ok := s.Carriers["proxy"]; ok {
		if p.ErrorBreakdown["upstream_dial_err"] > 0 {
			out = append(out, Finding{
				Severity: "warn",
				Carrier:  "proxy",
				Code:     "UPSTREAM_DIAL_FAILURES",
				Summary:  fmt.Sprintf("Сервер не смог достучаться до целевых сайтов (%d раз)", p.ErrorBreakdown["upstream_dial_err"]),
				Hint:     "Проверьте DNS/исходящую сеть на VPS или блокировку конкретного IP целевым сайтом.",
			})
		}
		if p.ErrorBreakdown["proxy_header_err"] > 0 {
			out = append(out, Finding{
				Severity: "critical",
				Carrier:  "proxy",
				Code:     "PROXY_HEADER_CORRUPTION",
				Summary:  fmt.Sprintf("Ошибки декодирования заголовка туннеля (%d раз)", p.ErrorBreakdown["proxy_header_err"]),
				Hint:     "Возможна рассинхронизация потока/обрыв записи в носителе (часто при полузакрытом стриме).",
			})
		}
	}

	if len(out) == 0 {
		out = append(out, Finding{
			Severity: "info",
			Carrier:  "system",
			Code:     "ALL_HEALTHY",
			Summary:  "Критических аномалий не обнаружено.",
			Hint:     "Если проблема воспроизводится — прогоните стресс-тест 3 носителей и экспортируйте бандл.",
		})
	}
	return out
}

// CorrelateSnapshots compares PC client + VPS server snapshots to localize asymmetric drops.
func CorrelateSnapshots(cli *Snapshot, srv *Snapshot) []Finding {
	out := append([]Finding(nil), AnalyzeSnapshot(cli)...)
	if srv == nil {
		return out
	}
	for _, f := range AnalyzeSnapshot(srv) {
		if f.Code == "ALL_HEALTHY" {
			continue
		}
		f.Summary = "[SERVER] " + f.Summary
		out = append(out, f)
	}

	cm, okC := cli.Carriers["masque"]
	sm, okS := srv.Carriers["masque"]
	if okC && okS {
		cBoot, _ := asInt64(cm.Extra["bootstrap_ok"])
		sMig, _ := asInt64(sm.Extra["migrated_peers"])
		if cBoot > 0 && sMig == 0 && cm.SessionsFailed > 0 {
			out = append(out, Finding{
				Severity: "critical",
				Carrier:  "masque",
				Code:     "ASYMMETRIC_UDP_DROP",
				Summary:  "Корреляция ПК↔Сервер: HTTPS bootstrap доходит до сервера, но сервер НЕ видит мигрировавшие 1-RTT UDP пакеты!",
				Hint:     "ТСПУ или файрвол сети клиента блокирует UDP :8443 без предварительного QUIC Initial.",
			})
		}
	}
	return out
}

func asInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	case float64:
		return int64(t), true
	default:
		return 0, false
	}
}

// AnalyzeJSONLFile parses a server or client JSONL log file offline (used by `aether-server -analyze <path>`).
func AnalyzeJSONLFile(path string) (Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return Snapshot{}, err
	}
	defer f.Close()

	rec := NewRecorder("offline", "")
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err == nil {
			if ev.Side != "" && rec.side == "offline" {
				rec.side = ev.Side
			}
			rec.Record(ev)
		}
	}
	snap := rec.Snapshot()
	snap.LogFile = path
	return snap, sc.Err()
}
