package netutil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxSecureDNSWireSize = 9000
	defaultSecureDNSTime = 2500 * time.Millisecond
)

var (
	ErrSecureDNSBadQuery    = errors.New("netutil/dns: malformed or oversized DNS query")
	ErrSecureDNSBadResponse = errors.New("netutil/dns: invalid DNS wire response")
	ErrSecureDNSNoAnswers   = errors.New("netutil/dns: no IP answers in DNS response")
)

// SecureDNSUpstream defines an IP-pinned encrypted DNS-over-HTTPS (RFC 8484) or DNS-over-TLS (RFC 7858)
// resolver that requires ZERO bootstrap plaintext UDP/53 queries (immune to MSK-IX UDP/53 hijacking).
type SecureDNSUpstream struct {
	Mode       string // "doh" | "dot"
	Addr       string // Literal "ip:port", e.g. "1.1.1.1:443" or "77.88.8.8:853"
	ServerName string // Strict TLS SNI & WebPKI certificate hostname
	Path       string // DoH HTTP path (defaults to "/dns-query")
}

// ForeignSecureDNSUpstreams are IP-pinned encrypted foreign resolvers immune to ISP plaintext UDP/53 hijacking.
var ForeignSecureDNSUpstreams = []SecureDNSUpstream{
	{Mode: "doh", Addr: "1.1.1.1:443", ServerName: "cloudflare-dns.com", Path: "/dns-query"},
	{Mode: "doh", Addr: "8.8.8.8:443", ServerName: "dns.google", Path: "/dns-query"},
	{Mode: "doh", Addr: "9.9.9.9:443", ServerName: "dns.quad9.net", Path: "/dns-query"},
	{Mode: "dot", Addr: "1.1.1.1:853", ServerName: "cloudflare-dns.com"},
	{Mode: "dot", Addr: "8.8.8.8:853", ServerName: "dns.google"},
}

// DomesticSecureDNSUpstreams are IP-pinned encrypted Russian resolvers (Yandex DoT) for domestic .ru GeoDNS.
var DomesticSecureDNSUpstreams = []SecureDNSUpstream{
	{Mode: "dot", Addr: "77.88.8.8:853", ServerName: "common.dot.dns.yandex.net"},
	{Mode: "dot", Addr: "77.88.8.1:853", ServerName: "common.dot.dns.yandex.net"},
}

var (
	platformRootsOnce sync.Once
	platformRootsPool *x509.CertPool
)

// PlatformRootCAs returns the OS root CA pool augmented with Android's official Conscrypt/system
// certificate directories (/apex/com.android.conscrypt/cacerts on Android 14+ and
// /system/etc/security/cacerts on Android 8-13), which CGO_ENABLED=0 GOOS=linux Go does not scan.
func PlatformRootCAs() *x509.CertPool {
	platformRootsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if runtime.GOOS == "linux" {
			loadCACertDir(pool, "/apex/com.android.conscrypt/cacerts")
			loadCACertDir(pool, "/system/etc/security/cacerts")
		}
		platformRootsPool = pool
	})
	return platformRootsPool
}

func loadCACertDir(pool *x509.CertPool, dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	loaded := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, de.Name()))
		if rerr != nil || len(data) == 0 {
			continue
		}
		if pool.AppendCertsFromPEM(data) {
			loaded++
		}
	}
	return loaded
}

// IsDomesticRUDomain returns true for Russian TLD / domestic GeoDNS domains that benefit from
// domestic encrypted Yandex DoT resolution during Split Tunneling.
func IsDomesticRUDomain(qname string) bool {
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if q == "" {
		return false
	}
	for _, sfx := range []string{
		".ru", ".su", ".xn--p1ai", ".moscow", ".xn--80adxhks", ".yandex",
		".vk.com", ".vk.me", ".userapi.com", ".mycdn.me", ".sberbank.com",
	} {
		if q == strings.TrimPrefix(sfx, ".") || strings.HasSuffix(q, sfx) {
			return true
		}
	}
	return false
}

// QueryWireSecureDNS sends a raw RFC 1035 DNS wire query over IP-pinned DoH (RFC 8484) or DoT (RFC 7858)
// with strict WebPKI TLS validation, trying each upstream in order until a valid response is returned.
func QueryWireSecureDNS(
	ctx context.Context,
	query []byte,
	upstreams []SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]byte, error) {
	return queryWireSecureDNSWithRoots(ctx, query, upstreams, dialContext, PlatformRootCAs())
}

// isRetryableDNSRCODE returns true for upstream server/policy error RCODEs
// (FORMERR=1, SERVFAIL=2, NOTIMP=4, REFUSED=5) that should trigger failover to
// remaining healthy secure DNS upstreams (R2-CR-14).
func isRetryableDNSRCODE(rcode byte) bool {
	switch rcode {
	case 1, 2, 4, 5:
		return true
	default:
		return false
	}
}

func queryWireSecureDNSWithRoots(
	ctx context.Context,
	query []byte,
	upstreams []SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	roots *x509.CertPool,
) ([]byte, error) {
	if len(query) < 12 || len(query) > maxSecureDNSWireSize {
		return nil, ErrSecureDNSBadQuery
	}
	if len(upstreams) == 0 {
		upstreams = ForeignSecureDNSUpstreams
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var lastErr error
	var lastRCODEResp []byte
	for _, u := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx, cancel := context.WithTimeout(ctx, defaultSecureDNSTime)
		var (
			resp []byte
			err  error
		)
		switch strings.ToLower(strings.TrimSpace(u.Mode)) {
		case "dot":
			resp, err = queryOneDoT(attemptCtx, query, u, dialContext, roots)
		default:
			resp, err = queryOneDoH(attemptCtx, query, u, dialContext, roots)
		}
		cancel()
		if err == nil {
			rcode := resp[3] & 0x0F
			if isRetryableDNSRCODE(rcode) {
				lastRCODEResp = resp
				lastErr = fmt.Errorf("%s(%s): dns rcode=%d", u.Mode, u.Addr, rcode)
				continue
			}
			return resp, nil
		}
		lastErr = fmt.Errorf("%s(%s): %w", u.Mode, u.Addr, err)
	}
	if lastRCODEResp != nil {
		return lastRCODEResp, nil
	}
	if lastErr == nil {
		lastErr = io.ErrUnexpectedEOF
	}
	return nil, lastErr
}

func queryOneDoH(
	ctx context.Context,
	query []byte,
	u SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	roots *x509.CertPool,
) ([]byte, error) {
	path := u.Path
	if path == "" {
		path = "/dns-query"
	}
	dialFn := dialContext
	if dialFn == nil {
		d := NewNoMPTCPDialer(defaultSecureDNSTime)
		dialFn = d.DialContext
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialFn(dctx, "tcp", u.Addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: u.ServerName,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   defaultSecureDNSTime,
		ResponseHeaderTimeout: defaultSecureDNSTime,
	}
	defer tr.CloseIdleConnections()

	reqURL := fmt.Sprintf("https://%s%s", u.ServerName, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSecureDNSWireSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSecureDNSWireSize {
		return nil, ErrSecureDNSBadResponse
	}
	if err := validateWireDNSResponse(query, body); err != nil {
		return nil, err
	}
	return body, nil
}

func queryOneDoT(
	ctx context.Context,
	query []byte,
	u SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	roots *x509.CertPool,
) ([]byte, error) {
	dialFn := dialContext
	if dialFn == nil {
		d := NewNoMPTCPDialer(defaultSecureDNSTime)
		dialFn = d.DialContext
	}
	raw, err := dialFn(ctx, "tcp", u.Addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	dl := time.Now().Add(defaultSecureDNSTime)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = raw.SetDeadline(dl)

	tconn := tls.Client(raw, &tls.Config{
		ServerName: u.ServerName,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	defer tconn.Close()

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := tconn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(tconn, lenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rlen < 12 || rlen > maxSecureDNSWireSize {
		return nil, ErrSecureDNSBadResponse
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(tconn, resp); err != nil {
		return nil, err
	}
	if err := validateWireDNSResponse(query, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// ValidateWireDNSResponse validates that resp is a non-truncated DNS response matching
// query's transaction ID and (when QDCOUNT >= 1) its exact QDCOUNT and Question labels/QTYPE/QCLASS (RL-12 / R2-CR-14).
func ValidateWireDNSResponse(query, resp []byte) error {
	if len(query) < 12 || len(resp) < 12 || resp[0] != query[0] || resp[1] != query[1] {
		return ErrSecureDNSBadResponse
	}
	// QR=1 (response) and TC=0 (not truncated)
	if resp[2]&0x80 == 0 || resp[2]&0x02 != 0 {
		return ErrSecureDNSBadResponse
	}
	qQD := int(binary.BigEndian.Uint16(query[4:6]))
	rQD := int(binary.BigEndian.Uint16(resp[4:6]))
	if qQD > 0 {
		if rQD != qQD {
			return ErrSecureDNSBadResponse
		}
		qLabels, qOff, okQ := readDNSWireLabels(query, 12)
		if !okQ || qOff+4 > len(query) {
			return ErrSecureDNSBadQuery
		}
		rLabels, rOff, okR := readDNSWireLabels(resp, 12)
		if !okR || rOff+4 > len(resp) {
			return ErrSecureDNSBadResponse
		}
		if !dnsLabelsEqualFold(qLabels, rLabels) ||
			binary.BigEndian.Uint16(query[qOff:qOff+2]) != binary.BigEndian.Uint16(resp[rOff:rOff+2]) ||
			binary.BigEndian.Uint16(query[qOff+2:qOff+4]) != binary.BigEndian.Uint16(resp[rOff+2:rOff+4]) {
			return ErrSecureDNSBadResponse
		}
	}
	return nil
}

func validateWireDNSResponse(query, resp []byte) error {
	return ValidateWireDNSResponse(query, resp)
}

// BuildDNSQuery builds an RFC 1035 wire-format DNS query for host and qtype (1=A, 28=AAAA).
func BuildDNSQuery(host string, qtype uint16) ([]byte, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(h) > 253 {
		return nil, ErrSecureDNSBadQuery
	}
	var id [2]byte
	_, _ = rand.Read(id[:])

	buf := make([]byte, 12, 64)
	buf[0], buf[1] = id[0], id[1]
	buf[2] = 0x01 // RD=1
	buf[5] = 0x01 // QDCOUNT=1

	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, ErrSecureDNSBadQuery
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, 1) // IN
	return buf, nil
}

// ParseDNSResponseIPs extracts all A (IPv4) and AAAA (IPv6) answer IPs from a valid NOERROR wire response.
func ParseDNSResponseIPs(resp []byte) ([]netip.Addr, error) {
	if len(resp) < 12 || resp[2]&0x80 == 0 || resp[2]&0x02 != 0 {
		return nil, ErrSecureDNSBadResponse
	}
	rcode := resp[3] & 0x0F
	if rcode != 0 {
		return nil, fmt.Errorf("dns rcode=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	var qType uint16
	for q := 0; q < qdCount; q++ {
		var ok bool
		off, ok = skipDNSWireName(resp, off)
		if !ok || off+4 > len(resp) {
			return nil, ErrSecureDNSBadResponse
		}
		if q == 0 && qdCount == 1 {
			qType = binary.BigEndian.Uint16(resp[off : off+2])
		}
		off += 4
	}
	var ips []netip.Addr
	for a := 0; a < anCount; a++ {
		var ok bool
		off, ok = skipDNSWireName(resp, off)
		if !ok || off+10 > len(resp) {
			return nil, ErrSecureDNSBadResponse
		}
		rrType := binary.BigEndian.Uint16(resp[off : off+2])
		rrClass := binary.BigEndian.Uint16(resp[off+2 : off+4])
		rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdLen > len(resp) {
			return nil, ErrSecureDNSBadResponse
		}
		if rrClass == 1 {
			if rrType == 1 {
				if rdLen != 4 {
					return nil, ErrSecureDNSBadResponse
				}
				if qType == 0 || qType == 1 || qType == 255 {
					if addr, ok := netip.AddrFromSlice(resp[off : off+4]); ok {
						ips = append(ips, addr.Unmap())
					}
				}
			} else if rrType == 28 {
				if rdLen != 16 {
					return nil, ErrSecureDNSBadResponse
				}
				if qType == 0 || qType == 28 || qType == 255 {
					if addr, ok := netip.AddrFromSlice(resp[off : off+16]); ok {
						ips = append(ips, addr.Unmap())
					}
				}
			}
		}
		off += rdLen
	}
	if len(ips) == 0 {
		return nil, ErrSecureDNSNoAnswers
	}
	return ips, nil
}

func readDNSWireLabels(msg []byte, off int) ([]string, int, bool) {
	var labels []string
	cur := off
	nextOff := -1
	jumped := false
	totalLen := 0
	for steps := 0; steps < 128; steps++ {
		if cur >= len(msg) {
			return nil, 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			if !jumped {
				nextOff = cur + 1
			}
			return labels, nextOff, true
		}
		if l&0xC0 == 0xC0 {
			if cur+2 > len(msg) {
				return nil, 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return nil, 0, false
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 || l > 63 || cur+1+l > len(msg) {
			return nil, 0, false
		}
		totalLen += l + 1
		if totalLen > 255 {
			return nil, 0, false
		}
		labels = append(labels, string(msg[cur+1:cur+1+l]))
		cur += 1 + l
	}
	return nil, 0, false
}

func dnsLabelsEqualFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func readDNSWireName(msg []byte, off int) (string, int, bool) {
	labels, nextOff, ok := readDNSWireLabels(msg, off)
	if !ok {
		return "", 0, false
	}
	return strings.Join(labels, "."), nextOff, true
}

func skipDNSWireName(msg []byte, off int) (int, bool) {
	steps := 0
	for off < len(msg) {
		steps++
		if steps > 128 {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(msg) {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// ResolveHostIPv4Secure resolves host to IPv4 addresses via encrypted IP-pinned DoH/DoT.
func ResolveHostIPv4Secure(
	ctx context.Context,
	host string,
	upstreams []SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]netip.Addr, error) {
	return resolveHostIPv4SecureWithRoots(ctx, host, upstreams, dialContext, PlatformRootCAs())
}

func resolveHostIPv4SecureWithRoots(
	ctx context.Context,
	host string,
	upstreams []SecureDNSUpstream,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	roots *x509.CertPool,
) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]")); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			return nil, ErrSecureDNSNoAnswers
		}
		return []netip.Addr{ip}, nil
	}
	q, err := BuildDNSQuery(host, 1) // Type A
	if err != nil {
		return nil, err
	}
	resp, err := queryWireSecureDNSWithRoots(ctx, q, upstreams, dialContext, roots)
	if err != nil {
		return nil, err
	}
	all, err := ParseDNSResponseIPs(resp)
	if err != nil {
		return nil, err
	}
	v4 := make([]netip.Addr, 0, len(all))
	for _, addr := range all {
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = append(v4, addr)
		}
	}
	if len(v4) == 0 {
		return nil, ErrSecureDNSNoAnswers
	}
	return v4, nil
}
