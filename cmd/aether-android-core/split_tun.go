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
var defaultDirectDNSUpstreams = []string{
	"77.88.8.8:53",
	"77.88.8.1:53",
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

// directSecureDNSQuery resolves a Split-Tunnel direct domain using encrypted IP-pinned DoT/DoH
// (immune to MSK-IX plaintext UDP/53 hijacking):
//   - Domestic .ru/RU domains -> encrypted Yandex DoT (77.88.8.8:853) with domestic 77.88.8.8:53 fallback
//   - Non-RU direct domains   -> strictly encrypted Foreign DoH/DoT (1.1.1.1:443 / 8.8.8.8:443 / 9.9.9.9:443)
func directSecureDNSQuery(ctx context.Context, qname string, query []byte) ([]byte, error) {
	if netutil.IsDomesticRUDomain(qname) {
		if resp, err := netutil.QueryWireSecureDNS(ctx, query, netutil.DomesticSecureDNSUpstreams, nil); err == nil {
			return resp, nil
		}
		return directUDPDNSQuery(ctx, query, defaultDirectDNSUpstreams)
	}
	return netutil.QueryWireSecureDNS(ctx, query, netutil.ForeignSecureDNSUpstreams, nil)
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
