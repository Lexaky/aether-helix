package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/reality"
)

// TCPSegment captures a single raw TCP read on the wire.
type TCPSegment struct {
	TsUs       int64   `json:"ts_us"`
	Dir        string  `json:"dir"`
	TCPLen     int     `json:"tcp_len"`
	FirstBytes string  `json:"first_bytes"`
	Entropy    float64 `json:"entropy"`
}

// TLSRecordLog captures a single reassembled TLS record observed on the raw TCP wire.
type TLSRecordLog struct {
	TsUs       int64   `json:"ts_us"`
	Dir        string  `json:"dir"`
	TLSType    uint8   `json:"tls_type"`
	TLSVer     uint16  `json:"tls_ver"`
	TLSLen     int     `json:"tls_len"`
	TCPLen     int     `json:"tcp_len"`
	FirstBytes string  `json:"first_bytes"`
	Entropy    float64 `json:"entropy"`
	RawHSHex   string  `json:"raw_hs_hex,omitempty"`
}

// ClientHelloMeta stores parsed TLS ClientHello forensics (including JA4 & tlsrec split details).
type ClientHelloMeta struct {
	JA4            string   `json:"ja4"`
	RecordCount    int      `json:"record_count"`
	RecordLens     []int    `json:"record_lens"`
	InterRecordUs  []int64  `json:"inter_record_us,omitempty"`
	TotalHSLen     int      `json:"total_hs_len"`
	SNI            string   `json:"sni"`
	ALPN           []string `json:"alpn,omitempty"`
	SessionIDLen   int      `json:"session_id_len"`
	SessionIDHex   string   `json:"session_id_hex,omitempty"`
	CipherCount    int      `json:"cipher_count"`
	ExtCount       int      `json:"ext_count"`
	Extensions     []string `json:"extensions,omitempty"`
	HasALPS17613   bool     `json:"has_alps_17613"`
	HasRenegFF01   bool     `json:"has_reneg_ff01"`
	KeyShareGroups []string `json:"key_share_groups,omitempty"`
	SplitInsideSNI bool     `json:"split_inside_sni"`
	SNIOffsetRange [2]int   `json:"sni_offset_range,omitempty"`
	RawPrefixHex   string   `json:"raw_prefix_hex,omitempty"`
}

// ServerHelloMeta stores parsed TLS ServerHello forensics (JA4S, exact extensions, PQ curve, cipher).
type ServerHelloMeta struct {
	JA4S           string   `json:"ja4s"`
	RecordLen      int      `json:"record_len"`
	LegacyVersion  string   `json:"legacy_version"`
	SupportedVer   string   `json:"supported_version"`
	CipherSuite    string   `json:"cipher_suite"`
	SelectedGroup  string   `json:"selected_group"`
	NegotiatedPQ   bool     `json:"negotiated_pq"`
	SessionIDLen   int      `json:"session_id_len"`
	Extensions     []string `json:"extensions,omitempty"`
	RawHex         string   `json:"raw_hex,omitempty"`
}

// TLSAlertLog captures a plaintext TLS 0x15 alert record.
type TLSAlertLog struct {
	TsUs  int64  `json:"ts_us"`
	Dir   string `json:"dir"`
	Level uint8  `json:"level"`
	Desc  uint8  `json:"desc"`
}

// HandshakeTiming captures exact microsecond timestamps of TLS handshake milestones.
type HandshakeTiming struct {
	CHFirstUs            int64 `json:"ch_first_us"`
	CHCompleteUs         int64 `json:"ch_complete_us"`
	SHFirstUs            int64 `json:"sh_first_us"`
	ServerFlightDoneUs   int64 `json:"server_flight_done_us"`
	SHRTTUs              int64 `json:"sh_rtt_us"`
	ClientFinishedUs     int64 `json:"client_finished_us"`
	PostCFServerFirstUs  int64 `json:"post_cf_server_first_us"`
	PostCFServerDeltaUs  int64 `json:"post_cf_server_delta_us"`
}

// CloseInfo records exact TCP teardown characteristics.
type CloseInfo struct {
	C2SEOFUs int64  `json:"c2s_eof_us"`
	S2CEOFUs int64  `json:"s2c_eof_us"`
	C2SErr   string `json:"c2s_err,omitempty"`
	S2CErr   string `json:"s2c_err,omitempty"`
}

// FlowMeta tags a captured connection with experimental metadata.
type FlowMeta struct {
	Label         string `json:"label"`
	Carrier       string `json:"carrier"`
	Profile       string `json:"profile"`
	Workload      string `json:"workload"`
	ControlSource string `json:"control_source,omitempty"`
	Target        string `json:"target,omitempty"`
	SNI           string `json:"sni,omitempty"`
	PairID        string `json:"pair_id,omitempty"`
	Arm           string `json:"arm,omitempty"`
	Order         string `json:"order,omitempty"`
}

// FlowRecord is the complete wire-tap JSONL record for one live TCP flow.
type FlowRecord struct {
	FlowID               string           `json:"flow_id"`
	Meta                 FlowMeta         `json:"meta"`
	PostHSRecordIdx      *int             `json:"post_hs_record_idx,omitempty"`
	StartUnixUs          int64            `json:"start_unix_us"`
	DurationUs           int64            `json:"duration_us"`
	C2SBytes             int64            `json:"c2s_bytes"`
	S2CBytes             int64            `json:"s2c_bytes"`
	C2STCPSegs           int              `json:"c2s_tcp_segs"`
	S2CTCPSegs           int              `json:"s2c_tcp_segs"`
	ClientHello          *ClientHelloMeta `json:"client_hello,omitempty"`
	ServerHello          *ServerHelloMeta `json:"server_hello,omitempty"`
	HasCCSC2S            bool             `json:"has_ccs_c2s"`
	HasCCSS2C            bool             `json:"has_ccs_s2c"`
	Alerts               []TLSAlertLog    `json:"alerts,omitempty"`
	ServerFlightAppLens  []int            `json:"server_flight_app_lens,omitempty"`
	PostCFAppLensS2C     []int            `json:"post_cf_app_lens_s2c,omitempty"`
	ClientFinishedRecLen int              `json:"client_finished_rec_len,omitempty"`
	HandshakeTiming      HandshakeTiming  `json:"handshake_timing"`
	CloseInfo            CloseInfo        `json:"close_info"`
	TLSRecords           []TLSRecordLog   `json:"tls_records"`
	TCPSegments          []TCPSegment     `json:"tcp_segments,omitempty"`
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, v := range b {
		counts[v]++
	}
	n := float64(len(b))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*10000) / 10000
}

func firstHex(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return hex.EncodeToString(b)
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

func cipherNameHex(cs uint16) string {
	switch cs {
	case tls.TLS_AES_128_GCM_SHA256:
		return "0x1301(TLS_AES_128_GCM_SHA256)"
	case tls.TLS_AES_256_GCM_SHA384:
		return "0x1302(TLS_AES_256_GCM_SHA384)"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "0x1303(TLS_CHACHA20_POLY1305_SHA256)"
	default:
		return fmt.Sprintf("0x%04x", cs)
	}
}

func tlsVerName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3(0x0304)"
	case 0x0303:
		return "TLS1.2(0x0303)"
	case 0x0302:
		return "TLS1.1(0x0302)"
	case 0x0301:
		return "TLS1.0(0x0301)"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// ParseClientHelloHS parses a reassembled ClientHello handshake body (starting at 0x01)
// and computes official FoxIO JA4 plus full extension/key_share/SNI forensics.
func ParseClientHelloHS(hs []byte, recLens []int, interRecUs []int64) *ClientHelloMeta {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil
	}
	meta := &ClientHelloMeta{
		RecordCount:   len(recLens),
		RecordLens:    append([]int(nil), recLens...),
		InterRecordUs: append([]int64(nil), interRecUs...),
		TotalHSLen:    len(hs),
		RawPrefixHex:  firstHex(hs, 64),
	}

	legacyVer := binary.BigEndian.Uint16(hs[4:6])
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos++
	meta.SessionIDLen = sidLen
	if pos+sidLen > len(hs) {
		return meta
	}
	if sidLen > 0 {
		meta.SessionIDHex = hex.EncodeToString(hs[pos : pos+sidLen])
	}
	pos += sidLen
	if pos+2 > len(hs) {
		return meta
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+csLen > len(hs) {
		return meta
	}
	var ciphers []uint16
	for i := 0; i+1 < csLen; i += 2 {
		c := binary.BigEndian.Uint16(hs[pos+i : pos+i+2])
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	meta.CipherCount = len(ciphers)
	pos += csLen
	if pos+1 > len(hs) {
		return meta
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return meta
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		extsEnd = len(hs)
	}

	maxSupportedVer := legacyVer
	var ja4Exts []uint16
	var allNonGreaseExts []uint16
	var sigAlgs []uint16
	var sniStart, sniEnd int

	for pos+4 <= extsEnd {
		et := binary.BigEndian.Uint16(hs[pos : pos+2])
		el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		es := pos + 4
		ee := es + el
		if ee > extsEnd {
			break
		}
		meta.Extensions = append(meta.Extensions, fmt.Sprintf("0x%04x(%d)", et, el))
		if !isGREASE(et) {
			allNonGreaseExts = append(allNonGreaseExts, et)
			if et != 0x0000 && et != 0x0010 { // FoxIO JA4 excludes SNI (0x0000) & ALPN (0x0010) from ext hash
				ja4Exts = append(ja4Exts, et)
			}
		}
		switch et {
		case 0x0000: // SNI
			if el >= 5 {
				nameLen := int(binary.BigEndian.Uint16(hs[es+3 : es+5]))
				if es+5+nameLen <= ee {
					meta.SNI = string(hs[es+5 : es+5+nameLen])
					sniStart = es + 5
					sniEnd = es + 5 + nameLen
					meta.SNIOffsetRange = [2]int{sniStart, sniEnd}
				}
			}
		case 0x0010: // ALPN
			if el >= 2 {
				apEnd := es + 2 + int(binary.BigEndian.Uint16(hs[es:es+2]))
				if apEnd > ee {
					apEnd = ee
				}
				ap := es + 2
				for ap < apEnd {
					pl := int(hs[ap])
					ap++
					if ap+pl <= apEnd {
						meta.ALPN = append(meta.ALPN, string(hs[ap:ap+pl]))
					}
					ap += pl
				}
			}
		case 0x000d: // signature_algorithms
			if el >= 2 {
				sl := int(binary.BigEndian.Uint16(hs[es : es+2]))
				for i := 0; i+1 < sl && es+2+i+2 <= ee; i += 2 {
					sigAlgs = append(sigAlgs, binary.BigEndian.Uint16(hs[es+2+i:es+2+i+2]))
				}
			}
		case 0x002b: // supported_versions
			if el >= 1 {
				vl := int(hs[es])
				for i := 0; i+1 < vl && es+1+i+2 <= ee; i += 2 {
					v := binary.BigEndian.Uint16(hs[es+1+i : es+1+i+2])
					if !isGREASE(v) && v > maxSupportedVer {
						maxSupportedVer = v
					}
				}
			}
		case 0x0033: // key_share
			if el >= 2 {
				kl := int(binary.BigEndian.Uint16(hs[es : es+2]))
				kp := es + 2
				ke := kp + kl
				if ke > ee {
					ke = ee
				}
				for kp+4 <= ke {
					g := binary.BigEndian.Uint16(hs[kp : kp+2])
					gl := int(binary.BigEndian.Uint16(hs[kp+2 : kp+4]))
					meta.KeyShareGroups = append(meta.KeyShareGroups, fmt.Sprintf("%s:%dB", groupName(g), gl))
					kp += 4 + gl
				}
			}
		case 0x44cd: // ALPS 17613
			meta.HasALPS17613 = true
		case 0xff01: // renegotiation_info
			meta.HasRenegFF01 = true
		}
		pos = ee
	}

	meta.ExtCount = len(allNonGreaseExts)
	if len(recLens) >= 2 && sniStart > 0 && recLens[0] > sniStart && recLens[0] < sniEnd {
		meta.SplitInsideSNI = true
	}

	// Compute FoxIO JA4: t<ver><sni><cc><ec><alpn>_<cHash12>_<eHash12>
	verStr := "00"
	switch maxSupportedVer {
	case 0x0304:
		verStr = "13"
	case 0x0303:
		verStr = "12"
	case 0x0302:
		verStr = "11"
	case 0x0301:
		verStr = "10"
	}
	sniChar := "i"
	if meta.SNI != "" {
		sniChar = "d"
	}
	alpn2 := "00"
	if len(meta.ALPN) > 0 && len(meta.ALPN[0]) > 0 {
		a0 := meta.ALPN[0]
		alpn2 = string([]byte{a0[0], a0[len(a0)-1]})
	}
	cc := len(ciphers)
	if cc > 99 {
		cc = 99
	}
	ec := len(allNonGreaseExts)
	if ec > 99 {
		ec = 99
	}

	sortedC := append([]uint16(nil), ciphers...)
	sort.Slice(sortedC, func(i, j int) bool { return sortedC[i] < sortedC[j] })
	cStrs := make([]string, len(sortedC))
	for i, c := range sortedC {
		cStrs[i] = fmt.Sprintf("%04x", c)
	}
	cHash := "000000000000"
	if len(cStrs) > 0 {
		sum := sha256.Sum256([]byte(strings.Join(cStrs, ",")))
		cHash = hex.EncodeToString(sum[:6])
	}

	sortedE := append([]uint16(nil), ja4Exts...)
	sort.Slice(sortedE, func(i, j int) bool { return sortedE[i] < sortedE[j] })
	eStrs := make([]string, len(sortedE))
	for i, e := range sortedE {
		eStrs[i] = fmt.Sprintf("%04x", e)
	}
	sStrs := make([]string, len(sigAlgs))
	for i, sa := range sigAlgs {
		sStrs[i] = fmt.Sprintf("%04x", sa)
	}
	eInput := strings.Join(eStrs, ",")
	if len(sStrs) > 0 {
		eInput += "_" + strings.Join(sStrs, ",")
	}
	eHash := "000000000000"
	if len(eStrs) > 0 || len(sStrs) > 0 {
		sum := sha256.Sum256([]byte(eInput))
		eHash = hex.EncodeToString(sum[:6])
	}

	meta.JA4 = fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", verStr, sniChar, cc, ec, alpn2, cHash, eHash)
	return meta
}

// ParseServerHelloFull parses a raw TLS 0x16 ServerHello record (with 5-byte header).
func ParseServerHelloFull(rec []byte) *ServerHelloMeta {
	info, ok := reality.ParseServerHelloRecord(rec)
	if !ok {
		return nil
	}
	exts := make([]string, len(info.Extensions))
	for i, e := range info.Extensions {
		exts[i] = fmt.Sprintf("0x%04x", e)
	}
	sidLen := 0
	if len(rec) >= 5+4+2+32+1 {
		sidLen = int(rec[5+4+2+32])
	}
	return &ServerHelloMeta{
		JA4S:          reality.ComputeJA4S(info),
		RecordLen:     info.RecordLen,
		LegacyVersion: tlsVerName(info.LegacyVersion),
		SupportedVer:  tlsVerName(info.SupportedVersion),
		CipherSuite:   cipherNameHex(info.CipherSuite),
		SelectedGroup: groupName(uint16(info.SelectedGroup)),
		NegotiatedPQ:  info.SelectedGroup == tls.X25519MLKEM768,
		SessionIDLen:  sidLen,
		Extensions:    exts,
		RawHex:        hex.EncodeToString(rec),
	}
}

// tlsStreamParser parses TLS records incrementally from one direction of a TCP stream.
type tlsStreamParser struct {
	dir           string
	buf           []byte
	broken        bool
	chBuf         []byte
	chRecLens     []int
	chRecTsUs     []int64
	chExpectedLen int
	chParsed      bool
	shParsed      bool
}

func (p *tlsStreamParser) feed(chunk []byte, tsUs int64, flow *FlowRecord, mu *sync.Mutex) {
	if p.broken || len(chunk) == 0 {
		return
	}
	p.buf = append(p.buf, chunk...)
	tcpLen := len(chunk)
	for len(p.buf) >= 5 {
		rtype := p.buf[0]
		rver := binary.BigEndian.Uint16(p.buf[1:3])
		rlen := int(binary.BigEndian.Uint16(p.buf[3:5]))
		if (rtype < 0x14 || rtype > 0x17) || (p.buf[1] != 0x03) || rlen > 18432 {
			p.broken = true
			return
		}
		if len(p.buf) < 5+rlen {
			return
		}
		fullRec := make([]byte, 5+rlen)
		copy(fullRec, p.buf[:5+rlen])
		payload := fullRec[5:]
		p.buf = p.buf[5+rlen:]

		recLog := TLSRecordLog{
			TsUs:       tsUs,
			Dir:        p.dir,
			TLSType:    rtype,
			TLSVer:     rver,
			TLSLen:     rlen,
			TCPLen:     tcpLen,
			FirstBytes: firstHex(payload, 16),
			Entropy:    shannonEntropy(payload),
		}
		if rtype == 0x16 || rtype == 0x15 || rtype == 0x14 {
			if len(fullRec) <= 4096 {
				recLog.RawHSHex = hex.EncodeToString(fullRec)
			} else {
				recLog.RawHSHex = hex.EncodeToString(fullRec[:512])
			}
		}

		mu.Lock()
		flow.TLSRecords = append(flow.TLSRecords, recLog)

		switch rtype {
		case 0x14:
			if p.dir == "c2s" {
				flow.HasCCSC2S = true
			} else {
				flow.HasCCSS2C = true
			}
		case 0x15:
			if len(payload) >= 2 {
				flow.Alerts = append(flow.Alerts, TLSAlertLog{
					TsUs:  tsUs,
					Dir:   p.dir,
					Level: payload[0],
					Desc:  payload[1],
				})
			}
		case 0x16:
			if p.dir == "c2s" && !p.chParsed {
				if len(p.chRecLens) == 0 {
					flow.HandshakeTiming.CHFirstUs = tsUs
				}
				p.chRecLens = append(p.chRecLens, rlen)
				p.chRecTsUs = append(p.chRecTsUs, tsUs)
				p.chBuf = append(p.chBuf, payload...)
				if p.chExpectedLen == 0 && len(p.chBuf) >= 4 && p.chBuf[0] == 0x01 {
					hsLen := (int(p.chBuf[1]) << 16) | (int(p.chBuf[2]) << 8) | int(p.chBuf[3])
					p.chExpectedLen = 4 + hsLen
				}
				if p.chExpectedLen > 0 && len(p.chBuf) >= p.chExpectedLen {
					p.chParsed = true
					flow.HandshakeTiming.CHCompleteUs = tsUs
					var inter []int64
					for i := 1; i < len(p.chRecTsUs); i++ {
						inter = append(inter, p.chRecTsUs[i]-p.chRecTsUs[i-1])
					}
					flow.ClientHello = ParseClientHelloHS(p.chBuf[:p.chExpectedLen], p.chRecLens, inter)
				}
			} else if p.dir == "s2c" && !p.shParsed {
				if sh := ParseServerHelloFull(fullRec); sh != nil {
					p.shParsed = true
					flow.ServerHello = sh
					flow.HandshakeTiming.SHFirstUs = tsUs
					if flow.HandshakeTiming.CHCompleteUs > 0 {
						flow.HandshakeTiming.SHRTTUs = tsUs - flow.HandshakeTiming.CHCompleteUs
					} else {
						flow.HandshakeTiming.SHRTTUs = tsUs - flow.HandshakeTiming.CHFirstUs
					}
				}
			}
		case 0x17:
			if p.dir == "s2c" {
				if flow.HandshakeTiming.ClientFinishedUs == 0 {
					flow.ServerFlightAppLens = append(flow.ServerFlightAppLens, rlen)
					flow.HandshakeTiming.ServerFlightDoneUs = tsUs
				} else {
					if flow.HandshakeTiming.PostCFServerFirstUs == 0 {
						flow.HandshakeTiming.PostCFServerFirstUs = tsUs
						flow.HandshakeTiming.PostCFServerDeltaUs = tsUs - flow.HandshakeTiming.ClientFinishedUs
					}
					if len(flow.PostCFAppLensS2C) < 12 {
						flow.PostCFAppLensS2C = append(flow.PostCFAppLensS2C, rlen)
					}
				}
			} else if p.dir == "c2s" {
				if flow.HandshakeTiming.ClientFinishedUs == 0 && flow.ServerHello != nil && rlen <= 96 {
					flow.HandshakeTiming.ClientFinishedUs = tsUs
					flow.ClientFinishedRecLen = rlen
				}
			}
		}
		mu.Unlock()
	}
}

// WireTap is a transparent raw TCP MITM proxy that logs every segment and TLS record.
type WireTap struct {
	ln       net.Listener
	target   string
	metaMu   sync.RWMutex
	curMeta  FlowMeta
	keepSegs bool

	flowsMu sync.Mutex
	flows   []*FlowRecord
	jsonlW  *os.File
	jsonlMu sync.Mutex

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}

	activeMu  sync.Mutex
	activeRec *FlowRecord
	activeRL  *sync.Mutex

	seq  atomic.Int64
	wg   sync.WaitGroup
	stop chan struct{}
}

func NewWireTap(target string, jsonlPath string, keepSegs bool) (*WireTap, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var jf *os.File
	if jsonlPath != "" {
		jf, err = os.OpenFile(jsonlPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	w := &WireTap{
		ln:       ln,
		target:   target,
		keepSegs: keepSegs,
		jsonlW:   jf,
		conns:    make(map[net.Conn]struct{}),
		stop:     make(chan struct{}),
	}
	go w.acceptLoop()
	return w, nil
}

func (w *WireTap) Addr() string {
	return w.ln.Addr().String()
}

func (w *WireTap) Port() int {
	return w.ln.Addr().(*net.TCPAddr).Port
}

func (w *WireTap) SetMeta(m FlowMeta) {
	w.metaMu.Lock()
	w.curMeta = m
	w.metaMu.Unlock()
}

func (w *WireTap) ResetFlows() []*FlowRecord {
	w.flowsMu.Lock()
	out := w.flows
	w.flows = nil
	w.flowsMu.Unlock()
	return out
}

func (w *WireTap) WaitActive() {
	w.wg.Wait()
}

func (w *WireTap) trackConn(c net.Conn, add bool) {
	w.connsMu.Lock()
	if add {
		w.conns[c] = struct{}{}
	} else {
		delete(w.conns, c)
	}
	w.connsMu.Unlock()
}

func (w *WireTap) ForceCloseActive() {
	w.connsMu.Lock()
	for c := range w.conns {
		_ = c.Close()
	}
	w.connsMu.Unlock()
}

func (w *WireTap) Close() error {
	close(w.stop)
	err := w.ln.Close()
	w.ForceCloseActive()
	w.wg.Wait()
	if w.jsonlW != nil {
		_ = w.jsonlW.Close()
	}
	return err
}

func (w *WireTap) acceptLoop() {
	for {
		cli, err := w.ln.Accept()
		if err != nil {
			return
		}
		w.metaMu.RLock()
		meta := w.curMeta
		w.metaMu.RUnlock()
		id := fmt.Sprintf("f%05d", w.seq.Add(1))
		w.wg.Add(1)
		go func(c net.Conn, fm FlowMeta, fid string) {
			defer w.wg.Done()
			w.handleConn(c, fm, fid)
		}(cli, meta, id)
	}
}

// MarkActiveHandshakeDone stamps the exact TLS handshake boundary index directly from
// the client TLS state machine (IMPROVEMENT_PLAN_V2 §A3.6 — never relies on <=96B guessing).
func (w *WireTap) MarkActiveHandshakeDone() {
	w.activeMu.Lock()
	rec := w.activeRec
	rl := w.activeRL
	w.activeMu.Unlock()
	if rec == nil || rl == nil {
		return
	}
	rl.Lock()
	if rec.PostHSRecordIdx == nil {
		idx := len(rec.TLSRecords)
		rec.PostHSRecordIdx = &idx
	}
	rl.Unlock()
}

func (w *WireTap) handleConn(cli net.Conn, meta FlowMeta, flowID string) {
	w.trackConn(cli, true)
	defer func() {
		w.trackConn(cli, false)
		_ = cli.Close()
	}()
	if tc, ok := cli.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tStart := time.Now()
	srv, err := net.DialTimeout("tcp", w.target, 8*time.Second)
	if err != nil {
		return
	}
	w.trackConn(srv, true)
	defer func() {
		w.trackConn(srv, false)
		_ = srv.Close()
	}()
	if tc, ok := srv.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	rec := &FlowRecord{
		FlowID:      flowID,
		Meta:        meta,
		StartUnixUs: tStart.UnixMicro(),
	}
	var recMu sync.Mutex
	w.activeMu.Lock()
	w.activeRec = rec
	w.activeRL = &recMu
	w.activeMu.Unlock()
	defer func() {
		w.activeMu.Lock()
		if w.activeRec == rec {
			w.activeRec = nil
			w.activeRL = nil
		}
		w.activeMu.Unlock()
	}()

	pipeDir := func(src, dst net.Conn, dir string) {
		parser := &tlsStreamParser{dir: dir}
		buf := make([]byte, 65536)
		for {
			n, rerr := src.Read(buf)
			nowUs := time.Since(tStart).Microseconds()
			if n > 0 {
				chunk := buf[:n]
				recMu.Lock()
				if dir == "c2s" {
					rec.C2SBytes += int64(n)
					rec.C2STCPSegs++
				} else {
					rec.S2CBytes += int64(n)
					rec.S2CTCPSegs++
				}
				if w.keepSegs && len(rec.TCPSegments) < 1500 {
					rec.TCPSegments = append(rec.TCPSegments, TCPSegment{
						TsUs:       nowUs,
						Dir:        dir,
						TCPLen:     n,
						FirstBytes: firstHex(chunk, 16),
						Entropy:    shannonEntropy(chunk),
					})
				}
				recMu.Unlock()

				parser.feed(chunk, nowUs, rec, &recMu)

				off := 0
				for off < n {
					wn, werr := dst.Write(chunk[off:n])
					if wn > 0 {
						off += wn
					}
					if werr != nil {
						rerr = werr
						break
					}
				}
			}
			if rerr != nil {
				recMu.Lock()
				if dir == "c2s" {
					rec.CloseInfo.C2SEOFUs = nowUs
					if rerr != io.EOF {
						rec.CloseInfo.C2SErr = rerr.Error()
					}
				} else {
					rec.CloseInfo.S2CEOFUs = nowUs
					if rerr != io.EOF {
						rec.CloseInfo.S2CErr = rerr.Error()
					}
				}
				recMu.Unlock()
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
	}

	var dirWG sync.WaitGroup
	dirWG.Add(2)
	go func() { defer dirWG.Done(); pipeDir(cli, srv, "c2s") }()
	go func() { defer dirWG.Done(); pipeDir(srv, cli, "s2c") }()
	dirWG.Wait()

	rec.DurationUs = time.Since(tStart).Microseconds()

	w.flowsMu.Lock()
	w.flows = append(w.flows, rec)
	w.flowsMu.Unlock()

	if w.jsonlW != nil {
		b, merr := json.Marshal(rec)
		if merr == nil {
			w.jsonlMu.Lock()
			_, _ = w.jsonlW.Write(append(b, '\n'))
			w.jsonlMu.Unlock()
		}
	}
}
