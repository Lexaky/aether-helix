package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/netutil"
)

const (
	maxDirectIPTableItems = 2048
	minDirectIPTTL        = 30 * time.Second
	maxDirectIPTTL        = 600 * time.Second
	maxClientHelloPeek    = 16 * 1024 // M-24 / F-16: support multi-record & large PQ+ticket ClientHellos up to 16 KiB
	maxClientHelloRecords = 4         // M-24 / F-16: reassemble up to 4 consecutive TLS Handshake (0x16) records
	sniPeekTimeout        = 200 * time.Millisecond
)

// Domestic UDP fallback used ONLY for .ru / RU GeoDNS when encrypted Yandex DoT (77.88.8.8:853)
// is unavailable. Foreign 1.1.1.1:53 / 8.8.8.8:53 plaintext UDP is NEVER used over Russian ISPs
// to prevent MSK-IX UDP/53 NXDOMAIN hijacking (v8.2.4).
// CL-04: Answers obtained from this plaintext fallback MUST NEVER populate directIPTable.
var defaultDirectDNSUpstreams = []string{
	"77.88.8.8:53",
	"77.88.8.1:53",
}

// domesticDirectPrefixes enumerates verified RU/CIS domestic allocations eligible for
// DNS-learned directIPTable entries (CL-04). Prevents a malicious or compromised direct domain
// from injecting arbitrary foreign/STUN/bogon/C2 IP addresses into the split-tunnel bypass cache.
var domesticDirectPrefixes = []netip.Prefix{
	// Yandex (AS13238)
	netip.MustParsePrefix("5.45.192.0/18"),
	netip.MustParsePrefix("5.255.192.0/18"),
	netip.MustParsePrefix("37.9.64.0/18"),
	netip.MustParsePrefix("37.140.128.0/18"),
	netip.MustParsePrefix("77.88.0.0/18"),
	netip.MustParsePrefix("84.201.128.0/18"),
	netip.MustParsePrefix("87.250.224.0/19"),
	netip.MustParsePrefix("93.158.128.0/18"),
	netip.MustParsePrefix("95.108.128.0/17"),
	netip.MustParsePrefix("141.8.128.0/18"),
	netip.MustParsePrefix("178.154.128.0/17"),
	netip.MustParsePrefix("213.180.192.0/19"),
	netip.MustParsePrefix("2a02:6b8::/32"),
	// VK / Mail.ru (AS47541 / AS47542 / AS47764)
	netip.MustParsePrefix("87.240.128.0/18"),
	netip.MustParsePrefix("94.100.176.0/20"),
	netip.MustParsePrefix("95.142.192.0/20"),
	netip.MustParsePrefix("95.213.0.0/16"),
	netip.MustParsePrefix("128.140.168.0/21"),
	netip.MustParsePrefix("185.16.148.0/22"),
	netip.MustParsePrefix("185.32.248.0/22"),
	netip.MustParsePrefix("217.20.144.0/20"),
	netip.MustParsePrefix("217.69.128.0/20"),
	netip.MustParsePrefix("2a00:1148::/32"),
	// Sber / T-Bank / Alfa / VTB / Gosuslugi / Rostelecom / Ozon / WB / MTS / Selectel / RuNet
	netip.MustParsePrefix("5.188.0.0/16"),
	netip.MustParsePrefix("31.177.64.0/18"),
	netip.MustParsePrefix("46.61.0.0/16"),
	netip.MustParsePrefix("79.137.128.0/17"),
	netip.MustParsePrefix("80.249.128.0/19"),
	netip.MustParsePrefix("81.19.64.0/19"),
	netip.MustParsePrefix("85.26.128.0/17"),
	netip.MustParsePrefix("89.108.64.0/18"),
	netip.MustParsePrefix("91.194.226.0/23"),
	netip.MustParsePrefix("91.213.144.0/22"),
	netip.MustParsePrefix("94.127.0.0/16"),
	netip.MustParsePrefix("109.207.0.0/18"),
	netip.MustParsePrefix("178.248.232.0/21"),
	netip.MustParsePrefix("185.71.76.0/22"),
	netip.MustParsePrefix("185.157.96.0/22"),
	netip.MustParsePrefix("188.93.56.0/21"),
	netip.MustParsePrefix("188.127.224.0/19"),
	netip.MustParsePrefix("188.170.0.0/16"),
	netip.MustParsePrefix("193.104.0.0/16"),
	netip.MustParsePrefix("194.54.14.0/23"),
	netip.MustParsePrefix("194.84.0.0/16"),
	netip.MustParsePrefix("194.186.0.0/16"),
	netip.MustParsePrefix("195.208.0.0/16"),
	netip.MustParsePrefix("212.11.128.0/19"),
	netip.MustParsePrefix("212.193.0.0/16"),
	netip.MustParsePrefix("213.59.0.0/16"),
	netip.MustParsePrefix("217.12.96.0/20"),
	netip.MustParsePrefix("2a00:1370::/32"),
	netip.MustParsePrefix("2a00:f940::/32"),
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	testNet1Prefix  = netip.MustParsePrefix("192.0.2.0/24")
	testNet2Prefix  = netip.MustParsePrefix("198.51.100.0/24")
	testNet3Prefix  = netip.MustParsePrefix("203.0.113.0/24")
	docV6Prefix     = netip.MustParsePrefix("2001:db8::/32")
)

func isBogonOrNonPublicAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
		if cgnatPrefix.Contains(a) || benchmarkPrefix.Contains(a) ||
			testNet1Prefix.Contains(a) || testNet2Prefix.Contains(a) || testNet3Prefix.Contains(a) {
			return true
		}
	} else if docV6Prefix.Contains(a) {
		return true
	}
	return false
}

func isVerifiedDomesticDirectIP(a netip.Addr) bool {
	a = a.Unmap()
	if isBogonOrNonPublicAddr(a) {
		return false
	}
	for _, p := range domesticDirectPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// isBlockedDirectUDPPort keeps QUIC (443) and STUN/TURN/WebRTC ports inside the tunnel
// so DNS-learned directIPTable entries can never leak WebRTC/STUN or QUIC directly (CL-04).
func isBlockedDirectUDPPort(port uint16) bool {
	switch port {
	case 443, 3478, 3479, 5349:
		return true
	}
	return port >= 19302 && port <= 19309
}

// parseDNSQuestionName extracts the first question's QNAME as a lowercase dotted string
// (without trailing dot), safely guarding against malformed labels or pointer loops.
func parseDNSQuestionName(msg []byte) string {
	if len(msg) <= 12 {
		return ""
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return ""
	}
	off := 12
	var b strings.Builder
	b.Grow(64)
	steps := 0
	for off < len(msg) {
		steps++
		if steps > 128 {
			return ""
		}
		l := int(msg[off])
		if l == 0 {
			return b.String()
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return ""
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if ptr < 12 || ptr >= len(msg) || ptr == off {
				return ""
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(msg) {
			return ""
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for i := 0; i < l; i++ {
			ch := msg[off+1+i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			b.WriteByte(ch)
		}
		if b.Len() > 255 {
			return ""
		}
		off += 1 + l
	}
	return ""
}

// extractDNSAnswerIPs parses all A (IPv4) and AAAA (IPv6) records from a valid NOERROR DNS response,
// returning the resolved addresses and a clamped TTL suitable for Split Tunneling IP tracking.
func extractDNSAnswerIPs(resp []byte) ([]netip.Addr, time.Duration) {
	if len(resp) < 12 {
		return nil, 0
	}
	// Must be QR=1, TC=0, RCODE=0 (NOERROR).
	if resp[2]&0x80 == 0 || resp[2]&0x02 != 0 || resp[3]&0x0F != 0 {
		return nil, 0
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return nil, 0
	}

	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return nil, 0
		}
		off += 4
	}

	var addrs []netip.Addr
	var minTTL uint32
	hasTTL := false
	for a := 0; a < anCount; a++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+10 > len(resp) {
			return addrs, clampDirectIPTTL(minTTL, hasTTL)
		}
		rrType := binary.BigEndian.Uint16(resp[off : off+2])
		rrClass := binary.BigEndian.Uint16(resp[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(resp[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			return addrs, clampDirectIPTTL(minTTL, hasTTL)
		}
		if rrClass == 1 {
			switch {
			case rrType == 1 && rdLen == 4: // A
				if addr, ok := netip.AddrFromSlice(resp[off : off+4]); ok {
					addrs = append(addrs, addr)
					if !hasTTL || ttl < minTTL {
						minTTL = ttl
						hasTTL = true
					}
				}
			case rrType == 28 && rdLen == 16: // AAAA
				if addr, ok := netip.AddrFromSlice(resp[off : off+16]); ok {
					addrs = append(addrs, addr.Unmap())
					if !hasTTL || ttl < minTTL {
						minTTL = ttl
						hasTTL = true
					}
				}
			}
		}
		off += rdLen
	}
	return addrs, clampDirectIPTTL(minTTL, hasTTL)
}

func clampDirectIPTTL(minTTL uint32, hasTTL bool) time.Duration {
	if !hasTTL || minTTL == 0 {
		return minDirectIPTTL
	}
	d := time.Duration(minTTL) * time.Second
	if d < minDirectIPTTL {
		return minDirectIPTTL
	}
	if d > maxDirectIPTTL {
		return maxDirectIPTTL
	}
	return d
}

// directIPTable tracks recently DNS-resolved IP addresses belonging to Split-Tunnel direct domains.
// Bounded in size and TTL-expiring to fit comfortably inside Android's 48 MiB GOMEMLIMIT.
type directIPTable struct {
	mu      sync.RWMutex
	entries map[netip.Addr]time.Time
	nowFn   func() time.Time
}

func newDirectIPTable() *directIPTable {
	return &directIPTable{
		entries: make(map[netip.Addr]time.Time, 256),
		nowFn:   time.Now,
	}
}

func (t *directIPTable) now() time.Time {
	if t.nowFn != nil {
		return t.nowFn()
	}
	return time.Now()
}

func (t *directIPTable) MarkDirect(addrs []netip.Addr, ttl time.Duration, router *core.SplitRouter) {
	if t == nil || len(addrs) == 0 {
		return
	}
	if ttl < minDirectIPTTL {
		ttl = minDirectIPTTL
	}
	if ttl > maxDirectIPTTL {
		ttl = maxDirectIPTTL
	}
	now := t.now()
	exp := now.Add(ttl)

	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= maxDirectIPTableItems {
		for k, v := range t.entries {
			if now.After(v) {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= maxDirectIPTableItems {
			for k := range t.entries {
				delete(t.entries, k)
				if len(t.entries) <= (maxDirectIPTableItems*3)/4 {
					break
				}
			}
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() {
			continue
		}
		if router != nil && router.IsForceProxyIP(a) {
			continue
		}
		// CL-04: Only verified domestic public prefixes may enter the dynamic bypass table.
		if !isVerifiedDomesticDirectIP(a) {
			continue
		}
		t.entries[a] = exp
	}
}

func (t *directIPTable) Unmark(addrs []netip.Addr) {
	if t == nil || len(addrs) == 0 {
		return
	}
	t.mu.Lock()
	for _, a := range addrs {
		delete(t.entries, a.Unmap())
	}
	t.mu.Unlock()
}

func (t *directIPTable) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	now := t.now()
	t.mu.RLock()
	exp, ok := t.entries[addr]
	t.mu.RUnlock()
	return ok && !now.After(exp)
}

func (t *directIPTable) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.entries)
	t.mu.Unlock()
}

// directSecureDNSQueryAuth resolves a Split-Tunnel direct domain using encrypted IP-pinned DoT/DoH
// and reports whether the answer was cryptographically authenticated (DoT/DoH = true, plaintext UDP/53 = false).
// CL-04: Callers MUST NOT call MarkDirect on unauthenticated plaintext fallback answers.
func directSecureDNSQueryAuth(ctx context.Context, qname string, query []byte) ([]byte, bool, error) {
	if netutil.IsDomesticRUDomain(qname) {
		if resp, err := netutil.QueryWireSecureDNS(ctx, query, netutil.DomesticSecureDNSUpstreams, nil); err == nil {
			return resp, true, nil
		}
		resp, err := directUDPDNSQuery(ctx, query, defaultDirectDNSUpstreams)
		return resp, false, err
	}
	resp, err := netutil.QueryWireSecureDNS(ctx, query, netutil.ForeignSecureDNSUpstreams, nil)
	return resp, err == nil, err
}

// directSecureDNSQuery preserves the legacy signature for callers that do not inspect authentication state.
func directSecureDNSQuery(ctx context.Context, qname string, query []byte) ([]byte, error) {
	resp, _, err := directSecureDNSQueryAuth(ctx, qname, query)
	return resp, err
}

func firstDNSQuestionType(msg []byte) (uint16, bool) {
	if len(msg) < 17 {
		return 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return 0, false
	}
	off, ok := skipDNSName(msg, 12)
	if !ok || off+4 > len(msg) {
		return 0, false
	}
	return binary.BigEndian.Uint16(msg[off : off+2]), true
}

func isDNSAAAAQuery(msg []byte) bool {
	qtype, ok := firstDNSQuestionType(msg)
	return ok && qtype == 28
}

func isDNSSVCBOrHTTPSQuery(msg []byte) bool {
	qtype, ok := firstDNSQuestionType(msg)
	return ok && (qtype == 64 || qtype == 65)
}

// buildEmptyDNSNoErrorResponse synthesizes a valid NOERROR/NODATA DNS response for
// suppressed AAAA / SVCB / HTTPS queries when IPv6 TUN capture is disabled (CL-10).
func buildEmptyDNSNoErrorResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(query[4:6]))
	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(query, off)
		if !ok || off+4 > len(query) {
			return nil
		}
		off += 4
	}
	resp := make([]byte, off)
	copy(resp, query[:off])
	resp[2] = 0x80 | (query[2] & 0x01) // QR=1, preserve RD
	resp[3] = 0x80                     // RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[4:6], uint16(qdCount))
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// expandDNSName decompresses an RFC 1035 wire-format domain name starting at off into an
// uncompressed label sequence ending with 0x00, returning nextOff right after the field in msg (R2-CO-09).
func expandDNSName(msg []byte, off int) ([]byte, int, bool) {
	if off < 0 || off >= len(msg) {
		return nil, 0, false
	}
	var out []byte
	cur := off
	nextOff := -1
	steps := 0
	for cur < len(msg) {
		steps++
		if steps > 128 {
			return nil, 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			out = append(out, 0)
			if nextOff < 0 {
				nextOff = cur + 1
			}
			return out, nextOff, true
		}
		if l&0xC0 == 0xC0 {
			if cur+2 > len(msg) {
				return nil, 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr < 12 || ptr >= len(msg) || ptr == cur {
				return nil, 0, false
			}
			if nextOff < 0 {
				nextOff = cur + 2
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || cur+1+l > len(msg) || len(out)+1+l+1 > 255 {
			return nil, 0, false
		}
		out = append(out, msg[cur:cur+1+l]...)
		cur += 1 + l
	}
	return nil, 0, false
}

// stripSVCBIPv6Hint parses RFC 9460 SVCB (64) / HTTPS (65) RDATA, decompresses TargetName so
// compression pointers never break, and removes SvcParamKey 6 (ipv6hint) while preserving
// alpn, ipv4hint, ech, etc. (CL-10 / R2-CO-09).
func stripSVCBIPv6Hint(msg []byte, rdataOff, rdLen int) (newRData []byte, stripped bool, ok bool) {
	end := rdataOff + rdLen
	if rdataOff < 0 || rdLen < 3 || end > len(msg) {
		return nil, false, false
	}
	priority := binary.BigEndian.Uint16(msg[rdataOff : rdataOff+2])
	targetName, nextOff, tok := expandDNSName(msg, rdataOff+2)
	if !tok || nextOff > end {
		return nil, false, false
	}
	out := make([]byte, 0, rdLen)
	out = append(out, msg[rdataOff:rdataOff+2]...)
	out = append(out, targetName...)
	if priority == 0 {
		// AliasMode carries no SvcParams.
		return out, false, true
	}
	off := nextOff
	for off < end {
		if off+4 > end {
			return nil, false, false
		}
		key := binary.BigEndian.Uint16(msg[off : off+2])
		valLen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		off += 4
		if off+valLen > end {
			return nil, false, false
		}
		if key == 6 { // omit ipv6hint (RFC 9460 SvcParamKey 6)
			stripped = true
			off += valLen
			continue
		}
		out = binary.BigEndian.AppendUint16(out, key)
		out = binary.BigEndian.AppendUint16(out, uint16(valLen))
		out = append(out, msg[off:off+valLen]...)
		off += valLen
	}
	return out, stripped, true
}

// stripDNSIPv6Records strips AAAA (28) RRs and SVCB/HTTPS (64/65) ipv6hint parameters
// from a wire-format DNS response when IPv6 TUN capture is disabled, fully decompressing
// owner names and RDATA domain names across Answer/Authority/Additional so RFC 1035
// compression pointers are NEVER corrupted (CL-10 / R2-CO-09).
func stripDNSIPv6Records(resp []byte) []byte {
	if len(resp) < 12 || resp[2]&0x80 == 0 {
		return resp
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	nsCount := int(binary.BigEndian.Uint16(resp[8:10]))
	arCount := int(binary.BigEndian.Uint16(resp[10:12]))

	off := 12
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSName(resp, off)
		if !ok || off+4 > len(resp) {
			return resp
		}
		off += 4
	}
	qEnd := off

	// Fast first pass: if no IN/AAAA or SVCB/HTTPS ipv6hint (or malformed SVCB/HTTPS) exists,
	// return resp untouched with zero allocations.
	hasIPv6Leak := false
	scanOff := qEnd
	totalRRs := anCount + nsCount + arCount
	for i := 0; i < totalRRs; i++ {
		var ok bool
		scanOff, ok = skipDNSName(resp, scanOff)
		if !ok || scanOff+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[scanOff : scanOff+2])
		rrClass := binary.BigEndian.Uint16(resp[scanOff+2 : scanOff+4])
		rdLen := int(binary.BigEndian.Uint16(resp[scanOff+8 : scanOff+10]))
		scanOff += 10
		if scanOff+rdLen > len(resp) {
			break
		}
		if rrClass == 1 {
			if rrType == 28 {
				hasIPv6Leak = true
				break
			}
			if rrType == 64 || rrType == 65 {
				_, stripped, valid := stripSVCBIPv6Hint(resp, scanOff, rdLen)
				if stripped || !valid {
					hasIPv6Leak = true
					break
				}
			}
		}
		scanOff += rdLen
	}
	if !hasIPv6Leak {
		return resp
	}

	out := make([]byte, 0, len(resp))
	out = append(out, resp[:qEnd]...)

	filterSection := func(count int) (uint16, bool) {
		var kept uint16
		for i := 0; i < count; i++ {
			owner, nextOff, ok := expandDNSName(resp, off)
			if !ok || nextOff+10 > len(resp) {
				return kept, false
			}
			rrType := binary.BigEndian.Uint16(resp[nextOff : nextOff+2])
			rrClass := binary.BigEndian.Uint16(resp[nextOff+2 : nextOff+4])
			ttl := binary.BigEndian.Uint32(resp[nextOff+4 : nextOff+8])
			rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
			rdataOff := nextOff + 10
			if rdataOff+rdLen > len(resp) {
				return kept, false
			}
			off = rdataOff + rdLen

			if rrType == 28 && rrClass == 1 {
				continue
			}

			var rdata []byte
			switch rrType {
			case 64, 65: // SVCB, HTTPS — decompress target & strip SvcParamKey 6 (ipv6hint)
				if rrClass == 1 {
					cleaned, _, valid := stripSVCBIPv6Hint(resp, rdataOff, rdLen)
					if !valid {
						continue
					}
					rdata = cleaned
				} else {
					rdata = resp[rdataOff : rdataOff+rdLen]
				}
			case 2, 5, 12: // NS, CNAME, PTR
				exp, _, ok := expandDNSName(resp, rdataOff)
				if !ok {
					continue
				}
				rdata = exp
			case 15: // MX
				if rdLen < 3 {
					continue
				}
				exp, _, ok := expandDNSName(resp, rdataOff+2)
				if !ok {
					continue
				}
				rdata = make([]byte, 0, 2+len(exp))
				rdata = append(rdata, resp[rdataOff:rdataOff+2]...)
				rdata = append(rdata, exp...)
			case 33: // SRV
				if rdLen < 7 {
					continue
				}
				exp, _, ok := expandDNSName(resp, rdataOff+6)
				if !ok {
					continue
				}
				rdata = make([]byte, 0, 6+len(exp))
				rdata = append(rdata, resp[rdataOff:rdataOff+6]...)
				rdata = append(rdata, exp...)
			case 6: // SOA
				mname, mNext, ok := expandDNSName(resp, rdataOff)
				if !ok {
					continue
				}
				rname, rNext, ok := expandDNSName(resp, mNext)
				if !ok || rNext+20 > rdataOff+rdLen {
					continue
				}
				rdata = make([]byte, 0, len(mname)+len(rname)+20)
				rdata = append(rdata, mname...)
				rdata = append(rdata, rname...)
				rdata = append(rdata, resp[rNext:rNext+20]...)
			default:
				rdata = resp[rdataOff : rdataOff+rdLen]
			}
			if len(rdata) > 65535 {
				continue
			}
			out = append(out, owner...)
			out = binary.BigEndian.AppendUint16(out, rrType)
			out = binary.BigEndian.AppendUint16(out, rrClass)
			out = binary.BigEndian.AppendUint32(out, ttl)
			out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
			out = append(out, rdata...)
			kept++
		}
		return kept, true
	}

	newAN, ok1 := filterSection(anCount)
	newNS, ok2 := filterSection(nsCount)
	newAR, ok3 := filterSection(arCount)
	if !ok1 || !ok2 || !ok3 {
		return resp
	}
	binary.BigEndian.PutUint16(out[6:8], newAN)
	binary.BigEndian.PutUint16(out[8:10], newNS)
	binary.BigEndian.PutUint16(out[10:12], newAR)
	return out
}

// directUDPDNSQuery resolves a Split-Tunnel direct domain via direct UDP DNS (bypassing TUN automatically
// on Android because libaether_core.so runs under the disallowed app package UID).
func directUDPDNSQuery(ctx context.Context, query []byte, upstreams []string) ([]byte, error) {
	if len(query) < 12 || len(query) > dnsMaxMsgSize {
		return nil, errDNSBadQuery
	}
	if len(upstreams) == 0 {
		upstreams = defaultDirectDNSUpstreams
	}
	var lastErr error
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	for _, up := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c, err := d.DialContext(ctx, "udp", up)
		if err != nil {
			lastErr = err
			continue
		}
		dl := time.Now().Add(900 * time.Millisecond)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = c.SetDeadline(dl)
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n < 12 || buf[0] != query[0] || buf[1] != query[1] || buf[2]&0x80 == 0 || buf[2]&0x02 != 0 {
			lastErr = errDNSBadResponse
			continue
		}
		return buf[:n], nil
	}
	if lastErr == nil {
		lastErr = io.ErrUnexpectedEOF
	}
	return nil, lastErr
}

// prefixedConn replays peeked ClientHello bytes before reading from the underlying net.Conn,
// while preserving CloseWrite() for clean TCP half-close propagation.
type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixedConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// extractClientHelloSNI parses up to 4 consecutive TLS Handshake (0x16) records containing a
// ClientHello handshake (up to 16 KiB total) and returns the lowercase SNI hostname
// (or "" if absent, incomplete, or not a TLS ClientHello).
func extractClientHelloSNI(data []byte) string {
	if len(data) < 9 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	firstRecLen := int(binary.BigEndian.Uint16(data[3:5]))
	if firstRecLen <= 0 {
		return ""
	}
	var hs []byte
	// Zero-copy fast path when a single TLS record contains the full ClientHello.
	if 5+firstRecLen <= len(data) && firstRecLen >= 4 {
		rec0 := data[5 : 5+firstRecLen]
		if rec0[0] != 0x01 {
			return ""
		}
		hsLen0 := int(rec0[1])<<16 | int(rec0[2])<<8 | int(rec0[3])
		if hsLen0 < 38 || 4+hsLen0 > maxClientHelloPeek {
			return ""
		}
		if 4+hsLen0 <= len(rec0) {
			hs = rec0[:4+hsLen0]
		}
	}
	// Multi-record ClientHello reassembly (up to maxClientHelloRecords TLS 0x16 records / 16 KiB).
	if hs == nil {
		var assembled []byte
		off := 0
		hsTotalExpected := 0
		for recCount := 0; recCount < maxClientHelloRecords && off+5 <= len(data); recCount++ {
			if data[off] != 0x16 || data[off+1] != 0x03 {
				break
			}
			recLen := int(binary.BigEndian.Uint16(data[off+3 : off+5]))
			if recLen <= 0 || off+5+recLen > len(data) || len(assembled)+recLen > maxClientHelloPeek {
				break
			}
			assembled = append(assembled, data[off+5:off+5+recLen]...)
			off += 5 + recLen
			if hsTotalExpected == 0 && len(assembled) >= 4 {
				if assembled[0] != 0x01 {
					return ""
				}
				hsLen := int(assembled[1])<<16 | int(assembled[2])<<8 | int(assembled[3])
				if hsLen < 38 || 4+hsLen > maxClientHelloPeek {
					return ""
				}
				hsTotalExpected = 4 + hsLen
			}
			if hsTotalExpected > 0 && len(assembled) >= hsTotalExpected {
				hs = assembled[:hsTotalExpected]
				break
			}
		}
		if hs == nil {
			return ""
		}
	}
	if len(hs) < 42 || hs[0] != 0x01 { // HandshakeType ClientHello
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || 4+hsLen > len(hs) {
		return ""
	}
	body := hs[4 : 4+hsLen]
	// 2B legacy_version + 32B random
	off := 34
	if off >= len(body) {
		return ""
	}
	// Session ID
	sidLen := int(body[off])
	off += 1 + sidLen
	if off+2 > len(body) {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + csLen
	if off+1 > len(body) {
		return ""
	}
	// Compression Methods
	cmLen := int(body[off])
	off += 1 + cmLen
	if off+2 > len(body) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		return ""
	}
	exts := body[off : off+extTotal]
	eOff := 0
	for eOff+4 <= len(exts) {
		extType := binary.BigEndian.Uint16(exts[eOff : eOff+2])
		extLen := int(binary.BigEndian.Uint16(exts[eOff+2 : eOff+4]))
		eOff += 4
		if eOff+extLen > len(exts) {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			sniExt := exts[eOff : eOff+extLen]
			if len(sniExt) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(sniExt[0:2]))
			if 2+listLen > len(sniExt) {
				return ""
			}
			sOff := 2
			end := 2 + listLen
			for sOff+3 <= end {
				nameType := sniExt[sOff]
				nameLen := int(binary.BigEndian.Uint16(sniExt[sOff+1 : sOff+3]))
				sOff += 3
				if sOff+nameLen > end {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 && nameLen <= 255 {
					return strings.ToLower(string(sniExt[sOff : sOff+nameLen]))
				}
				sOff += nameLen
			}
			return ""
		}
		eOff += extLen
	}
	return ""
}

// clientHelloPeekProgress inspects buffered raw wire bytes and reports whether enough TLS
// Handshake records have been read to parse a complete ClientHello (up to 4 records / 16 KiB).
// Returns (done, stopImmediately).
func clientHelloPeekProgress(raw []byte) (complete bool, stop bool) {
	if len(raw) < 5 {
		return false, false
	}
	if raw[0] != 0x16 || raw[1] != 0x03 {
		return false, true // Not TLS handshake -> return immediately with zero latency
	}
	off := 0
	hsBytes := 0
	hsTotalExpected := 0
	var hsHdr [4]byte
	hsHdrLen := 0
	for rec := 0; rec < maxClientHelloRecords; rec++ {
		if off+5 > len(raw) {
			return false, false
		}
		if raw[off] != 0x16 || raw[off+1] != 0x03 {
			return false, true
		}
		recLen := int(binary.BigEndian.Uint16(raw[off+3 : off+5]))
		if recLen <= 0 || off+5+recLen > maxClientHelloPeek {
			return false, true
		}
		if off+5+recLen > len(raw) {
			return false, false // Need more bytes for current record
		}
		recPayload := raw[off+5 : off+5+recLen]
		if hsHdrLen < 4 {
			copied := copy(hsHdr[hsHdrLen:], recPayload)
			hsHdrLen += copied
			if hsHdrLen == 4 {
				if hsHdr[0] != 0x01 {
					return false, true // Not ClientHello
				}
				hsLen := int(hsHdr[1])<<16 | int(hsHdr[2])<<8 | int(hsHdr[3])
				if hsLen < 38 || 4+hsLen > maxClientHelloPeek {
					return false, true
				}
				hsTotalExpected = 4 + hsLen
			}
		}
		hsBytes += recLen
		off += 5 + recLen
		if hsTotalExpected > 0 && hsBytes >= hsTotalExpected {
			return true, false
		}
	}
	return false, true // Exceeded maxClientHelloRecords without completing ClientHello
}

// peekClientHelloSNI reads the initial TLS ClientHello (across up to 4 TLS records / 16 KiB)
// from conn without losing any bytes.
// On timeout (e.g. non-TLS server-speaks-first protocol), it returns ("", wrappedConn, nil) safely.
func peekClientHelloSNI(conn net.Conn, timeout time.Duration) (string, net.Conn, error) {
	if timeout <= 0 {
		timeout = sniPeekTimeout
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, maxClientHelloPeek)
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
			if complete, stop := clientHelloPeekProgress(buf[:total]); complete || stop {
				break
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if total == 0 {
				return "", conn, err
			}
			break
		}
	}
	if total == 0 {
		return "", conn, nil
	}
	peeked := append([]byte(nil), buf[:total]...)
	sni := extractClientHelloSNI(peeked)
	return sni, &prefixedConn{Conn: conn, prefix: peeked}, nil
}
