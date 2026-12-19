package whitelist

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

// ProbeTarget defines one whitelisted or fallback network primitive to probe empirically.
type ProbeTarget struct {
	Category string `json:"category"` // sfu_turn | serverless | dns | deaddrop | push_video | direct
	Name     string `json:"name"`
	Kind     string `json:"kind"` // tls | stun | dns_udp | doh | tcp | ipv6
	Address  string `json:"address"`
	SNI      string `json:"sni,omitempty"`
	Query    string `json:"query,omitempty"`
}

// ProbeResult captures live empirical reachability and timing for one whitelist primitive.
type ProbeResult struct {
	Category string  `json:"category"`
	Name     string  `json:"name"`
	Kind     string  `json:"kind"`
	Address  string  `json:"address"`
	OK       bool    `json:"ok"`
	RTTMs    float64 `json:"rtt_ms"`
	Detail   string  `json:"detail,omitempty"`
	Error    string  `json:"error,omitempty"`
}

// DefaultRussianWhitelistTargets returns the comprehensive matrix of zero-VPS whitelist
// primitives (SFU/TURN, Yandex Serverless Free Tier, Recursive/DoH DNS, IMAP/WebDAV/S3,
// Video/Push platforms, IPv6, and Direct NL VPS) for empirical probing.
func DefaultRussianWhitelistTargets(vpsAddr string) []ProbeTarget {
	targets := []ProbeTarget{
		// 1. WebRTC SFU / TURN platforms (Class 1)
		{Category: "sfu_turn", Name: "VK Calls HTTPS", Kind: "tls", Address: "calls.vk.com:443", SNI: "calls.vk.com"},
		{Category: "sfu_turn", Name: "VK STUN/TURN UDP 3478", Kind: "stun", Address: "stun.vk.com:3478"},
		{Category: "sfu_turn", Name: "Yandex Telemost HTTPS", Kind: "tls", Address: "telemost.yandex.ru:443", SNI: "telemost.yandex.ru"},
		{Category: "sfu_turn", Name: "Wildberries / WB Stream HTTPS", Kind: "tls", Address: "www.wildberries.ru:443", SNI: "www.wildberries.ru"},
		{Category: "sfu_turn", Name: "DION VKS HTTPS", Kind: "tls", Address: "dion.vc:443", SNI: "dion.vc"},
		{Category: "sfu_turn", Name: "Bitrix24 HTTPS", Kind: "tls", Address: "www.bitrix24.ru:443", SNI: "www.bitrix24.ru"},

		// 2. Serverless Free Tier & Object Storage (Class 2 - CensorLess PETS'26)
		{Category: "serverless", Name: "Yandex Cloud Functions", Kind: "tls", Address: "functions.yandexcloud.net:443", SNI: "functions.yandexcloud.net"},
		{Category: "serverless", Name: "Yandex Object Storage", Kind: "tls", Address: "storage.yandexcloud.net:443", SNI: "storage.yandexcloud.net"},
		{Category: "serverless", Name: "Yandex Cloud Console", Kind: "tls", Address: "yandex.cloud:443", SNI: "yandex.cloud"},

		// 3. Recursive DNS & DoH (Class 3 - Slipstream Multipath)
		{Category: "dns", Name: "Yandex DNS 77.88.8.8 (EDNS0 TXT)", Kind: "dns_udp", Address: "77.88.8.8:53", Query: "yandex.ru"},
		{Category: "dns", Name: "Yandex DNS 77.88.8.1 (EDNS0 TXT)", Kind: "dns_udp", Address: "77.88.8.1:53", Query: "vk.com"},
		{Category: "dns", Name: "Yandex DoH (RFC 8484)", Kind: "doh", Address: "https://common.dot.dns.yandex.net/dns-query", Query: "yandex.ru"},

		// 4. Dead-Drop API / IMAP / WebDAV (Class 5/6)
		{Category: "deaddrop", Name: "Yandex IMAP TLS (Drafts+IDLE)", Kind: "tls", Address: "imap.yandex.ru:993", SNI: "imap.yandex.ru"},
		{Category: "deaddrop", Name: "Mail.ru IMAP TLS (Drafts+IDLE)", Kind: "tls", Address: "imap.mail.ru:993", SNI: "imap.mail.ru"},
		{Category: "deaddrop", Name: "Yandex Disk WebDAV HTTPS", Kind: "tls", Address: "webdav.yandex.ru:443", SNI: "webdav.yandex.ru"},
		{Category: "deaddrop", Name: "VK API HTTPS", Kind: "tls", Address: "api.vk.com:443", SNI: "api.vk.com"},

		// 5. CovertCast Video & CenPush Notification Infrastructure (Class 4/5)
		{Category: "push_video", Name: "VK Video Live HTTPS", Kind: "tls", Address: "vkvideo.ru:443", SNI: "vkvideo.ru"},
		{Category: "push_video", Name: "Rutube HTTPS", Kind: "tls", Address: "rutube.ru:443", SNI: "rutube.ru"},
		{Category: "push_video", Name: "RuStore Push API", Kind: "tls", Address: "vkpns.rustore.ru:443", SNI: "vkpns.rustore.ru"},

		// 6. IPv6 & Direct Baseline
		{Category: "direct", Name: "IPv6 Yandex Check", Kind: "ipv6", Address: "yandex.ru:443", SNI: "yandex.ru"},
	}
	if vpsAddr != "" {
		targets = append(targets, ProbeTarget{
			Category: "direct",
			Name:     "Direct NL VPS TCP",
			Kind:     "tcp",
			Address:  vpsAddr,
		})
	}
	return targets
}

// newProbeDialer returns a net.Dialer that falls back to Yandex recursive DNS (77.88.8.8:53)
// when running as a static CGO_ENABLED=0 binary on Android (where /etc/resolv.conf does not exist).
func newProbeDialer(dnsFallback string) *net.Dialer {
	if dnsFallback == "" {
		return &net.Dialer{}
	}
	return &net.Dialer{
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "udp", dnsFallback)
			},
		},
	}
}

// RunProbeMatrixWithDNS probes all targets concurrently, optionally using an explicit DNS server
// (essential for static Android CLI binaries where /etc/resolv.conf is absent).
func RunProbeMatrixWithDNS(ctx context.Context, targets []ProbeTarget, perTargetTimeout time.Duration, dnsServer string) []ProbeResult {
	if perTargetTimeout <= 0 {
		perTargetTimeout = 4 * time.Second
	}
	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t ProbeTarget) {
			defer wg.Done()
			tctx, cancel := context.WithTimeout(ctx, perTargetTimeout)
			defer cancel()
			results[idx] = probeSingle(tctx, t, dnsServer)
		}(i, tgt)
	}
	wg.Wait()
	return results
}

// RunProbeMatrix probes all targets concurrently with bounded timeout and returns sorted results.
func RunProbeMatrix(ctx context.Context, targets []ProbeTarget, perTargetTimeout time.Duration) []ProbeResult {
	return RunProbeMatrixWithDNS(ctx, targets, perTargetTimeout, "")
}

func probeSingle(ctx context.Context, t ProbeTarget, dnsServer string) ProbeResult {
	res := ProbeResult{
		Category: t.Category,
		Name:     t.Name,
		Kind:     t.Kind,
		Address:  t.Address,
	}
	start := time.Now()
	nd := newProbeDialer(dnsServer)
	switch t.Kind {
	case "tls":
		sni := t.SNI
		if sni == "" {
			sni, _, _ = net.SplitHostPort(t.Address)
		}
		d := &tls.Dialer{
			NetDialer: nd,
			Config:    &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		}
		c, err := d.DialContext(ctx, "tcp", t.Address)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		tc := c.(*tls.Conn)
		cs := tc.ConnectionState()
		ip := ""
		if ra := c.RemoteAddr(); ra != nil {
			ip = ra.String()
		}
		_ = c.Close()
		res.OK = true
		res.Detail = fmt.Sprintf("TLS=0x%x ALPN=%q peer=%s", cs.Version, cs.NegotiatedProtocol, ip)

	case "tcp":
		c, err := nd.DialContext(ctx, "tcp", t.Address)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		ip := c.RemoteAddr().String()
		_ = c.Close()
		res.OK = true
		res.Detail = "peer=" + ip

	case "ipv6":
		sni := t.SNI
		if sni == "" {
			sni, _, _ = net.SplitHostPort(t.Address)
		}
		d := &tls.Dialer{
			NetDialer: nd,
			Config:    &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		}
		c, err := d.DialContext(ctx, "tcp6", t.Address)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		ip := c.RemoteAddr().String()
		_ = c.Close()
		res.OK = true
		res.Detail = "ipv6=" + ip

	case "stun":
		ok, detail, err := probeSTUNBinding(ctx, nd, t.Address)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = ok
		res.Detail = detail

	case "dns_udp":
		q := t.Query
		if q == "" {
			q = "yandex.ru"
		}
		respLen, rcode, err := probeDNSEDNS0TXT(ctx, nd, t.Address, q)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = rcode == 0
		res.Detail = fmt.Sprintf("EDNS0-TXT rcode=%d respBytes=%d", rcode, respLen)

	case "doh":
		q := t.Query
		if q == "" {
			q = "yandex.ru"
		}
		respLen, status, err := probeDoHTXT(ctx, nd, t.Address, q)
		res.RTTMs = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = status == http.StatusOK && respLen >= 12
		res.Detail = fmt.Sprintf("HTTP=%d dnsRespBytes=%d", status, respLen)

	default:
		res.Error = "unknown probe kind: " + t.Kind
	}
	return res
}

// probeSTUNBinding sends a standard RFC 5389/8489 STUN Binding Request over UDP
// and verifies a Binding Success Response (0x0101) with matching Transaction ID.
func probeSTUNBinding(ctx context.Context, nd *net.Dialer, addr string) (bool, string, error) {
	c, err := nd.DialContext(ctx, "udp", addr)
	if err != nil {
		return false, "", err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001)        // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)             // Length 0
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)    // Magic Cookie
	if _, err := rand.Read(req[8:20]); err != nil {
		return false, "", err
	}
	if _, err := c.Write(req[:]); err != nil {
		return false, "", err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return false, "", err
	}
	if n < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 || !bytes.Equal(buf[8:20], req[8:20]) {
		return false, "", fmt.Errorf("unexpected STUN reply len=%d type=0x%04x", n, binary.BigEndian.Uint16(buf[0:2]))
	}
	return true, fmt.Sprintf("STUN-OK peer=%s bytes=%d", c.RemoteAddr().String(), n), nil
}

// buildProbeDNSQuery builds a minimal RFC 1035 TXT query with RFC 6891 EDNS0 OPT (4096B UDP).
func buildProbeDNSQuery(domain string, qtype uint16) ([]byte, uint16) {
	var tx [2]byte
	_, _ = rand.Read(tx[:])
	id := binary.BigEndian.Uint16(tx[:])

	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)
	buf.Write(hdr[:])

	writeDNSName(&buf, domain)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qtype)
	binary.BigEndian.PutUint16(qt[2:4], 1) // IN
	buf.Write(qt[:])

	// EDNS0 OPT RR: root(0x00), type=41(0x0029), UDP payload=4096(0x1000), extRcode=0, rdlen=0
	buf.Write([]byte{0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	return buf.Bytes(), id
}

func writeDNSName(buf *bytes.Buffer, name string) {
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			lbl := name[start:i]
			if len(lbl) > 0 {
				if len(lbl) > 63 {
					lbl = lbl[:63]
				}
				buf.WriteByte(byte(len(lbl)))
				buf.WriteString(lbl)
			}
			start = i + 1
		}
	}
	buf.WriteByte(0)
}

func probeDNSEDNS0TXT(ctx context.Context, nd *net.Dialer, resolverAddr, domain string) (int, int, error) {
	c, err := nd.DialContext(ctx, "udp", resolverAddr)
	if err != nil {
		return 0, -1, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	wire, id := buildProbeDNSQuery(domain, 16) // TXT=16
	if _, err := c.Write(wire); err != nil {
		return 0, -1, err
	}
	resp := make([]byte, 4096)
	n, err := c.Read(resp)
	if err != nil {
		return 0, -1, err
	}
	if n < 12 || binary.BigEndian.Uint16(resp[0:2]) != id {
		return n, -1, fmt.Errorf("invalid DNS reply len=%d", n)
	}
	rcode := int(resp[3] & 0x0F)
	return n, rcode, nil
}

func probeDoHTXT(ctx context.Context, nd *net.Dialer, dohURL, domain string) (int, int, error) {
	wire, _ := buildProbeDNSQuery(domain, 16)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wire))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	cli := &http.Client{
		Transport: &http.Transport{DialContext: nd.DialContext},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return 0, resp.StatusCode, err
	}
	return len(body), resp.StatusCode, nil
}

// RankProbeCategories summarizes pass counts and fastest RTT per whitelist category.
func RankProbeCategories(results []ProbeResult) map[string]struct {
	Passed   int     `json:"passed"`
	Total    int     `json:"total"`
	MinRTTMs float64 `json:"min_rtt_ms"`
} {
	out := make(map[string]struct {
		Passed   int     `json:"passed"`
		Total    int     `json:"total"`
		MinRTTMs float64 `json:"min_rtt_ms"`
	})
	for _, r := range results {
		st := out[r.Category]
		st.Total++
		if r.OK {
			st.Passed++
			if st.MinRTTMs == 0 || r.RTTMs < st.MinRTTMs {
				st.MinRTTMs = r.RTTMs
			}
		}
		out[r.Category] = st
	}
	return out
}

// FormatProbeTable renders a clean human-readable probe table sorted by category & RTT.
func FormatProbeTable(results []ProbeResult) string {
	cp := append([]ProbeResult(nil), results...)
	sort.SliceStable(cp, func(i, j int) bool {
		if cp[i].Category != cp[j].Category {
			return cp[i].Category < cp[j].Category
		}
		return cp[i].RTTMs < cp[j].RTTMs
	})
	var b bytes.Buffer
	fmt.Fprintf(&b, "%-11s | %-34s | %-4s | %8s | %s\n", "CATEGORY", "TARGET", "OK", "RTT(ms)", "DETAIL / ERROR")
	fmt.Fprintf(&b, "%s\n", "------------+------------------------------------+------+----------+--------------------------------------------")
	for _, r := range cp {
		okStr := "FAIL"
		info := r.Error
		if r.OK {
			okStr = "PASS"
			info = r.Detail
		}
		fmt.Fprintf(&b, "%-11s | %-34s | %-4s | %8.1f | %s\n", r.Category, r.Name, okStr, r.RTTMs, info)
	}
	return b.String()
}
