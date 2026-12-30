package telemetry

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/diag"
)

const (
	maxHSAssembleBytes = 8192 // Hard cap for plaintext ClientHello/ServerHello parsing buffer
	maxAlertEntries    = 8
	maxServerFlightRec = 16
	maxPostCFRects     = 16
	maxALPNEntries     = 8  // R2-NC-33: cap ClientHello ALPN list length
	maxALPNLen         = 32 // R2-NC-33: cap individual ALPN entry length
	maxKeyShareGroups  = 8  // R2-NC-33: cap ClientHello key_share groups
	maxHSRecordLens    = 32 // R2-NC-33: cap recorded ClientHello fragment lengths
)

// TapOptions configures one raw-TCP TLS wire-tap wrapper.
type TapOptions struct {
	Meta       FlowMeta
	ServerSide bool // true on VPS (Read=c2s, Write=s2c), false on clients (Write=c2s, Read=s2c)
	KeepSNI    bool // false on user benign_direct flows so ZERO browsing domains ever touch disk
	DropNonTLS bool // true on benign_direct passive tap to silently skip non-TLS TCP flows
	MaxRecords int  // 0 = use collector default (256 normal / 160 low-mem)
}

type dirParser struct {
	hdr         [5]byte
	hdrPos      int
	rem         int
	curType     uint8
	curVer      uint16
	curLen      int
	curStartUs  int64
	curFirstSeg int

	// Plaintext handshake / alert capture (strictly bounded, freed after handshake completes)
	hsAccum       []byte
	hsRecLens     []int
	hsInterRecUs  []int64
	lastHSRecUs   int64
	hsDone        bool
	alertBuf      [2]byte
	alertPos      int
	firstByteSeen bool
	firstByte     byte
}

// TapConn wraps a raw TCP net.Conn to capture outer TLS 1.3 record-length/timing metadata
// with ZERO payload retention and near-zero fast-path overhead once MaxRecords is captured.
type TapConn struct {
	net.Conn
	col  *Collector
	opts TapOptions

	flowID      string
	startTime   time.Time
	startUnixUs int64
	maxRecords  int

	// Lock-free fast-path counters (used throughout full flow lifetime)
	captureDone atomic.Bool
	suppressed  atomic.Bool
	flushed     atomic.Bool
	closed      atomic.Bool

	c2sBytes   atomic.Int64
	s2cBytes   atomic.Int64
	c2sTCPSegs atomic.Int64
	s2cTCPSegs atomic.Int64

	// Protected by mu ONLY during first MaxRecords + Close/UpdateMeta
	mu               sync.Mutex
	meta             FlowMeta
	c2s              dirParser
	s2c              dirParser
	records          []TLSRecordEntry
	chSummary        *ClientHelloSummary
	shSummary        *ServerHelloSummary
	hasCCSC2S        bool
	hasCCSS2C        bool
	alerts           []TLSAlertEntry
	sfAppLens        []int
	postCFAppLensS2C []int
	cfRecLen         int
	seenS2CApp       bool
	seenCF           bool
	timing           HandshakeTiming
	closeInfo        CloseInfo
}

// WrapConn wraps a raw TCP connection with a zero-payload TLS wire-tap linked to c.
// Returns raw untouched if c == nil or raw == nil.
func (c *Collector) WrapConn(raw net.Conn, opts TapOptions) *TapConn {
	if c == nil || raw == nil {
		return nil
	}
	maxRec := opts.MaxRecords
	if maxRec <= 0 {
		maxRec = c.MaxRecordsPerFlow()
	}
	now := time.Now().UTC()
	meta := opts.Meta
	if meta.DayUTC == "" {
		meta.DayUTC = now.Format("2006-01-02")
	}
	if meta.HostRole == "" {
		meta.HostRole = c.HostRole()
	}
	if meta.NetType == "" || meta.NetType == "unknown" {
		meta.NetType = c.NetType()
	}
	if !opts.KeepSNI {
		meta.SNI = ""
	}
	if meta.Version == "" {
		meta.Version = Version
	}
	return &TapConn{
		Conn:        raw,
		col:         c,
		opts:        opts,
		flowID:      newFlowID(),
		startTime:   now,
		startUnixUs: now.UnixMicro(),
		maxRecords:  maxRec,
		meta:        meta,
		records:     make([]TLSRecordEntry, 0, min(64, maxRec)),
	}
}

// Unwrap exposes the underlying net.Conn so reality can reach *net.TCPConn for SetNoDelay,
// TCP_NOTSENT_LOWAT, SetLinger(0), and CloseWrite without losing TCP-level parity!
func (t *TapConn) Unwrap() net.Conn {
	if t == nil {
		return nil
	}
	return t.Conn
}

// FlowID returns the random 16-hex identifier of this tapped flow.
func (t *TapConn) FlowID() string {
	if t == nil {
		return ""
	}
	return t.flowID
}

// Suppress marks this tapped flow as suppressed (e.g. rate-limited unauthenticated fallback probe)
// so no FlowRecord or flow_close_summary is emitted and capture buffers are freed immediately (CO-10).
func (t *TapConn) Suppress() {
	if t == nil {
		return
	}
	t.suppressed.Store(true)
	t.captureDone.Store(true)
	t.mu.Lock()
	t.releaseScratchLocked()
	t.records = nil
	t.alerts = nil
	t.sfAppLens = nil
	t.postCFAppLensS2C = nil
	t.mu.Unlock()
}

// UpdateMeta updates flow metadata safely (e.g., when VPS classifies a connection after ClientHello).
func (t *TapConn) UpdateMeta(fn func(*FlowMeta)) {
	if t == nil || fn == nil {
		return
	}
	t.mu.Lock()
	fn(&t.meta)
	if !t.opts.KeepSNI {
		t.meta.SNI = ""
	}
	t.mu.Unlock()
}

// Read observes incoming bytes on the raw TCP socket.
func (t *TapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if t.opts.ServerSide {
		if n > 0 {
			t.c2sBytes.Add(int64(n))
			t.c2sTCPSegs.Add(1)
			if !t.captureDone.Load() && !t.suppressed.Load() {
				t.observe("c2s", p[:n])
			}
		}
		if err != nil {
			t.recordDirErr("c2s", err)
		}
	} else {
		if n > 0 {
			t.s2cBytes.Add(int64(n))
			t.s2cTCPSegs.Add(1)
			if !t.captureDone.Load() && !t.suppressed.Load() {
				t.observe("s2c", p[:n])
			}
		}
		if err != nil {
			t.recordDirErr("s2c", err)
		}
	}
	return n, err
}

// Write observes outgoing bytes on the raw TCP socket.
func (t *TapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if t.opts.ServerSide {
		if n > 0 {
			t.s2cBytes.Add(int64(n))
			t.s2cTCPSegs.Add(1)
			if !t.captureDone.Load() && !t.suppressed.Load() {
				t.observe("s2c", p[:n])
			}
		}
		if err != nil {
			t.recordDirErr("s2c", err)
		}
	} else {
		if n > 0 {
			t.c2sBytes.Add(int64(n))
			t.c2sTCPSegs.Add(1)
			if !t.captureDone.Load() && !t.suppressed.Load() {
				t.observe("c2s", p[:n])
			}
		}
		if err != nil {
			t.recordDirErr("c2s", err)
		}
	}
	return n, err
}

// Close closes the underlying connection and flushes either the full FlowRecord (if not flushed early)
// or a compact flow_close_summary DPIEvent for long-lived connections.
func (t *TapConn) Close() error {
	err := t.Conn.Close()
	if !t.closed.CompareAndSwap(false, true) {
		return err
	}
	if t.suppressed.Load() {
		return err
	}
	if t.flushed.CompareAndSwap(false, true) {
		t.emitFlowLocked(false)
	} else {
		t.emitLongFlowCloseSummary()
	}
	return err
}

func (t *TapConn) recordDirErr(dir string, err error) {
	if err == nil {
		return
	}
	// Ignore harmless transient deadline timeouts during normal idle polling unless connection closes.
	var ne net.Error
	isTimeout := errors.As(err, &ne) && ne.Timeout()

	nowUs := time.Since(t.startTime).Microseconds()
	sanitizedErr := diag.SanitizeError(err)
	t.mu.Lock()
	if dir == "c2s" {
		if t.closeInfo.C2SEOFUs == 0 {
			t.closeInfo.C2SEOFUs = nowUs
		}
		if t.closeInfo.C2SErr == "" && (!isTimeout || !errors.Is(err, io.EOF)) {
			t.closeInfo.C2SErr = sanitizedErr
		}
	} else {
		if t.closeInfo.S2CEOFUs == 0 {
			t.closeInfo.S2CEOFUs = nowUs
		}
		if t.closeInfo.S2CErr == "" && (!isTimeout || !errors.Is(err, io.EOF)) {
			t.closeInfo.S2CErr = sanitizedErr
		}
	}
	if t.closeInfo.ErrClass == "" && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.closeInfo.ErrClass = diag.ClassifyError(err)
		t.closeInfo.BytesBeforeErr = t.c2sBytes.Load() + t.s2cBytes.Load()
	}
	t.mu.Unlock()
}

func (t *TapConn) observe(dir string, chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	nowUs := time.Since(t.startTime).Microseconds()
	segLen := len(chunk)

	t.mu.Lock()
	if t.captureDone.Load() || t.suppressed.Load() {
		t.mu.Unlock()
		return
	}
	dp := &t.c2s
	if dir == "s2c" {
		dp = &t.s2c
	}
	if !dp.firstByteSeen {
		dp.firstByteSeen = true
		dp.firstByte = chunk[0]
		if dir == "c2s" && t.opts.DropNonTLS && chunk[0] != 0x16 {
			t.suppressed.Store(true)
			t.captureDone.Store(true)
			t.releaseScratchLocked()
			t.mu.Unlock()
			return
		}
	}

	shouldEarlyFlush := false
	for i := 0; i < len(chunk); {
		if dp.rem > 0 {
			take := len(chunk) - i
			if take > dp.rem {
				take = dp.rem
			}
			t.consumePayloadLocked(dir, dp, chunk[i:i+take], nowUs)
			dp.rem -= take
			i += take
			if dp.rem == 0 {
				if t.finishRecordLocked(dir, dp, nowUs) {
					shouldEarlyFlush = true
					break
				}
			}
			continue
		}

		need := 5 - dp.hdrPos
		take := len(chunk) - i
		if take > need {
			take = need
		}
		copy(dp.hdr[dp.hdrPos:], chunk[i:i+take])
		dp.hdrPos += take
		i += take
		if dp.hdrPos < 5 {
			break
		}
		dp.hdrPos = 0

		recType := dp.hdr[0]
		recVer := binary.BigEndian.Uint16(dp.hdr[1:3])
		recLen := int(binary.BigEndian.Uint16(dp.hdr[3:5]))
		// Validate TLS record framing (0x14..0x17, major version 0x03, len <= 16384+256).
		if recType < 0x14 || recType > 0x17 || (recVer>>8) != 0x03 || recLen > 18432 {
			if t.opts.DropNonTLS && len(t.records) == 0 {
				t.suppressed.Store(true)
			}
			t.captureDone.Store(true)
			t.releaseScratchLocked()
			t.mu.Unlock()
			return
		}
		dp.curType = recType
		dp.curVer = recVer
		dp.curLen = recLen
		dp.curStartUs = nowUs
		dp.curFirstSeg = segLen
		dp.alertPos = 0
		dp.rem = recLen

		if recLen == 0 {
			if t.finishRecordLocked(dir, dp, nowUs) {
				shouldEarlyFlush = true
				break
			}
		}
	}
	t.mu.Unlock()

	if shouldEarlyFlush && t.flushed.CompareAndSwap(false, true) {
		t.emitFlowLocked(true)
	}
}

func (t *TapConn) consumePayloadLocked(dir string, dp *dirParser, data []byte, nowUs int64) {
	switch dp.curType {
	case 0x16:
		if !dp.hsDone && len(dp.hsAccum) < maxHSAssembleBytes {
			room := maxHSAssembleBytes - len(dp.hsAccum)
			if len(data) < room {
				room = len(data)
			}
			dp.hsAccum = append(dp.hsAccum, data[:room]...)
		}
	case 0x15:
		if dp.alertPos < 2 {
			take := 2 - dp.alertPos
			if len(data) < take {
				take = len(data)
			}
			copy(dp.alertBuf[dp.alertPos:], data[:take])
			dp.alertPos += take
		}
	}
}

func (t *TapConn) finishRecordLocked(dir string, dp *dirParser, nowUs int64) (hitLimit bool) {
	t.records = append(t.records, TLSRecordEntry{
		TsUs:    dp.curStartUs,
		Dir:     dir,
		TLSType: dp.curType,
		TLSVer:  dp.curVer,
		TLSLen:  dp.curLen,
		TCPLen:  dp.curFirstSeg,
	})

	switch dp.curType {
	case 0x16:
		if dir == "c2s" {
			if t.timing.CHFirstUs == 0 {
				t.timing.CHFirstUs = dp.curStartUs
			}
			if !dp.hsDone {
				if dp.lastHSRecUs > 0 && len(dp.hsInterRecUs) < maxHSRecordLens {
					dp.hsInterRecUs = append(dp.hsInterRecUs, dp.curStartUs-dp.lastHSRecUs)
				}
				dp.lastHSRecUs = dp.curStartUs
				if len(dp.hsRecLens) < maxHSRecordLens {
					dp.hsRecLens = append(dp.hsRecLens, dp.curLen)
				}
				if ch := tryParseClientHelloSummary(dp.hsAccum, dp.hsRecLens, dp.hsInterRecUs, t.opts.KeepSNI); ch != nil {
					t.chSummary = ch
					t.timing.CHCompleteUs = nowUs
					dp.hsDone = true
					dp.hsAccum = nil
				}
			}
		} else {
			if t.timing.SHFirstUs == 0 {
				t.timing.SHFirstUs = dp.curStartUs
				if t.timing.CHCompleteUs > 0 && dp.curStartUs >= t.timing.CHCompleteUs {
					t.timing.SHRTTUs = dp.curStartUs - t.timing.CHCompleteUs
				} else if t.timing.CHFirstUs > 0 && dp.curStartUs >= t.timing.CHFirstUs {
					t.timing.SHRTTUs = dp.curStartUs - t.timing.CHFirstUs
				}
			}
			if !dp.hsDone {
				if sh := tryParseServerHelloSummary(dp.hsAccum, dp.curLen); sh != nil {
					t.shSummary = sh
					if !sh.IsHRR {
						dp.hsDone = true
					}
					dp.hsAccum = nil
				}
			}
		}
	case 0x14:
		if dir == "c2s" {
			t.hasCCSC2S = true
		} else {
			t.hasCCSS2C = true
		}
	case 0x15:
		if dp.alertPos >= 2 && len(t.alerts) < maxAlertEntries {
			t.alerts = append(t.alerts, TLSAlertEntry{
				TsUs:  dp.curStartUs,
				Dir:   dir,
				Level: dp.alertBuf[0],
				Desc:  dp.alertBuf[1],
			})
		}
	case 0x17:
		if dir == "s2c" {
			t.seenS2CApp = true
			if !t.seenCF {
				t.timing.ServerFlightDoneUs = nowUs
				if len(t.sfAppLens) < maxServerFlightRec {
					t.sfAppLens = append(t.sfAppLens, dp.curLen)
				}
			} else {
				if t.timing.PostCFServerFirstUs == 0 {
					t.timing.PostCFServerFirstUs = dp.curStartUs
					if t.timing.ClientFinishedUs > 0 && dp.curStartUs >= t.timing.ClientFinishedUs {
						t.timing.PostCFServerDeltaUs = dp.curStartUs - t.timing.ClientFinishedUs
					}
				}
				if len(t.postCFAppLensS2C) < maxPostCFRects {
					t.postCFAppLensS2C = append(t.postCFAppLensS2C, dp.curLen)
				}
			}
		} else if t.seenS2CApp && !t.seenCF && dp.curLen <= 96 {
			t.seenCF = true
			t.cfRecLen = dp.curLen
			t.timing.ClientFinishedUs = dp.curStartUs
			// Handshake complete; release any leftover HS buffers immediately.
			t.c2s.hsDone = true
			t.c2s.hsAccum = nil
			t.s2c.hsDone = true
			t.s2c.hsAccum = nil
		}
	}

	if len(t.records) >= t.maxRecords {
		t.captureDone.Store(true)
		t.releaseScratchLocked()
		return true
	}
	return false
}

func (t *TapConn) releaseScratchLocked() {
	t.c2s.hsAccum = nil
	t.c2s.hsRecLens = nil
	t.c2s.hsInterRecUs = nil
	t.s2c.hsAccum = nil
	t.s2c.hsRecLens = nil
	t.s2c.hsInterRecUs = nil
}

func (t *TapConn) emitFlowLocked(early bool) {
	t.mu.Lock()
	// Skip totally empty zero-byte / zero-record sockets unless an explicit error occurred.
	if len(t.records) == 0 && t.closeInfo.ErrClass == "" && t.c2sBytes.Load() == 0 && t.s2cBytes.Load() == 0 {
		t.releaseScratchLocked()
		t.mu.Unlock()
		return
	}
	ci := t.closeInfo
	ci.SnapshotEarly = early
	rec := FlowRecord{
		FlowID:               t.flowID,
		Meta:                 t.meta,
		StartUnixUs:          t.startUnixUs,
		DurationUs:           time.Since(t.startTime).Microseconds(),
		C2SBytes:             t.c2sBytes.Load(),
		S2CBytes:             t.s2cBytes.Load(),
		C2STCPSegs:           int(t.c2sTCPSegs.Load()),
		S2CTCPSegs:           int(t.s2cTCPSegs.Load()),
		ClientHello:          t.chSummary,
		ServerHello:          t.shSummary,
		HasCCSC2S:            t.hasCCSC2S,
		HasCCSS2C:            t.hasCCSS2C,
		Alerts:               append([]TLSAlertEntry(nil), t.alerts...),
		ServerFlightAppLens:  append([]int(nil), t.sfAppLens...),
		PostCFAppLensS2C:     append([]int(nil), t.postCFAppLensS2C...),
		ClientFinishedRecLen: t.cfRecLen,
		HandshakeTiming:      t.timing,
		CloseInfo:            ci,
		TLSRecords:           t.records,
	}
	// Release slice references so long-lived legs hold ~0 heap after early flush!
	t.records = nil
	t.alerts = nil
	t.sfAppLens = nil
	t.postCFAppLensS2C = nil
	t.releaseScratchLocked()
	t.mu.Unlock()

	t.col.RecordFlow(rec)
}

func (t *TapConn) emitLongFlowCloseSummary() {
	t.mu.Lock()
	meta := t.meta
	ci := t.closeInfo
	t.mu.Unlock()

	pq := meta.OuterPQ
	errMsg := ci.S2CErr
	if errMsg == "" {
		errMsg = ci.C2SErr
	}
	t.col.RecordEvent(DPIEvent{
		Kind:       "flow_close_summary",
		Carrier:    meta.Carrier,
		SNI:        meta.SNI,
		DesyncMode: meta.DesyncMode,
		OuterPQ:    &pq,
		FlowID:     t.flowID,
		DurationMs: float64(time.Since(t.startTime).Milliseconds()),
		TxBytes:    t.c2sBytes.Load(),
		RxBytes:    t.s2cBytes.Load(),
		ErrClass:   ci.ErrClass,
		Error:      errMsg,
		Detail: map[string]any{
			"label":            meta.Label,
			"auth_mode":        meta.AuthMode,
			"bytes_before_err": ci.BytesBeforeErr,
		},
	})
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func groupName(g uint16) string {
	switch g {
	case uint16(tls.X25519):
		return "X25519(0x001d)"
	case uint16(tls.CurveP256):
		return "P256(0x0017)"
	case uint16(tls.CurveP384):
		return "P384(0x0018)"
	case uint16(tls.CurveP521):
		return "P521(0x0019)"
	case uint16(tls.X25519MLKEM768):
		return "X25519MLKEM768(0x11ec)"
	case 0x6399:
		return "X25519Kyber768Draft00(0x6399)"
	default:
		if isGREASE(g) {
			return fmt.Sprintf("GREASE(0x%04x)", g)
		}
		return fmt.Sprintf("0x%04x", g)
	}
}

func cipherName(cs uint16) string {
	switch cs {
	case tls.TLS_AES_128_GCM_SHA256:
		return "0x1301"
	case tls.TLS_AES_256_GCM_SHA384:
		return "0x1302"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "0x1303"
	default:
		return fmt.Sprintf("0x%04x", cs)
	}
}

var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// sanitizeSNI clamps SNI to <=253 bytes of printable RFC 1035 hostname ASCII ([A-Za-z0-9.-]) (CO-10).
func sanitizeSNI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) > 253 {
		raw = raw[:253]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeALPN clamps an ALPN protocol identifier to <=maxALPNLen printable ASCII bytes (0x21..0x7e) (R2-NC-33).
func sanitizeALPN(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) > maxALPNLen {
		raw = raw[:maxALPNLen]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// tryParseClientHelloSummary extracts safe structural metadata from a reassembled ClientHello.
// Returns nil until the full handshake length is buffered. Never copies SessionID or Random!
func tryParseClientHelloSummary(hs []byte, recLens []int, interUs []int64, keepSNI bool) *ClientHelloSummary {
	if len(hs) < 4 || hs[0] != 0x01 {
		return nil
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen <= 0 || hsLen > maxHSAssembleBytes-4 {
		return nil
	}
	if len(hs) < 4+hsLen {
		return nil
	}
	body := hs[4 : 4+hsLen]
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(body) < 35 {
		return nil
	}
	pos := 34
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+2 > len(body) {
		return nil
	}
	pos += sidLen
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(body) {
		return nil
	}
	pos += csLen
	compLen := int(body[pos])
	pos++
	if pos+compLen > len(body) {
		return nil
	}
	pos += compLen

	sum := &ClientHelloSummary{
		RecordCount:   len(recLens),
		RecordLens:    append([]int(nil), recLens...),
		InterRecordUs: append([]int64(nil), interUs...),
		TotalHSLen:    4 + hsLen,
	}
	if pos+2 > len(body) {
		return sum
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		extData := body[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000: // SNI
			if keepSNI && len(extData) >= 5 {
				nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
				if 5+nameLen <= len(extData) && extData[2] == 0x00 {
					sum.SNI = sanitizeSNI(string(extData[5 : 5+nameLen]))
				}
			}
		case 0x0010: // ALPN
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[:2]))
				p := 2
				lim := min(2+listLen, len(extData))
				for p < lim && len(sum.ALPN) < maxALPNEntries {
					l := int(extData[p])
					p++
					if l == 0 || p+l > lim {
						break
					}
					if clean := sanitizeALPN(extData[p : p+l]); clean != "" {
						sum.ALPN = append(sum.ALPN, clean)
					}
					p += l
				}
			}
		case 17613, 17513: // ALPS
			sum.HasALPS17613 = true
		case 0x0033: // key_share
			if len(extData) >= 2 {
				ksLen := int(binary.BigEndian.Uint16(extData[:2]))
				p := 2
				lim := min(2+ksLen, len(extData))
				for p+4 <= lim && len(sum.KeyShareGroups) < maxKeyShareGroups {
					g := binary.BigEndian.Uint16(extData[p : p+2])
					kl := int(binary.BigEndian.Uint16(extData[p+2 : p+4]))
					p += 4 + kl
					if p > lim {
						break
					}
					sum.KeyShareGroups = append(sum.KeyShareGroups, groupName(g))
				}
			}
		}
	}
	return sum
}

// tryParseServerHelloSummary extracts non-sensitive ServerHello fields (cipher, selected group, PQ, HRR).
func tryParseServerHelloSummary(hs []byte, recLen int) *ServerHelloSummary {
	if len(hs) < 4 || hs[0] != 0x02 {
		return nil
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen <= 0 || hsLen > maxHSAssembleBytes-4 {
		return nil
	}
	if len(hs) < 4+hsLen {
		return nil
	}
	body := hs[4 : 4+hsLen]
	// legacy_version (2) + random (32) + sid_len (1)
	if len(body) < 35 {
		return nil
	}
	isHRR := true
	for i := 0; i < 32; i++ {
		if body[2+i] != hrrMagicRandom[i] {
			isHRR = false
			break
		}
	}
	pos := 34
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+3 > len(body) {
		return nil
	}
	pos += sidLen
	cs := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3 // cipher_suite (2) + compression (1)

	sum := &ServerHelloSummary{
		RecordLen:   recLen,
		CipherSuite: cipherName(cs),
		IsHRR:       isHRR,
	}
	if pos+2 > len(body) {
		return sum
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := min(pos+extTotal, len(body))
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		extData := body[pos : pos+extLen]
		pos += extLen
		if extType == 0x0033 && len(extData) >= 2 {
			g := binary.BigEndian.Uint16(extData[:2])
			sum.SelectedGroup = groupName(g)
			sum.NegotiatedPQ = (g == uint16(tls.X25519MLKEM768) || g == 0x6399)
		}
	}
	return sum
}
