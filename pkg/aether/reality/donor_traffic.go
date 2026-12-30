package reality

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/aether/netutil"
)

// =============================================================================
// Helix v7.6 P1-A (CenShaper, arXiv:2611.31016) + P2-B (IETF 127 MTC Readiness):
//   1. Per-Donor Empirical HTTP/2 Traffic Profiler (ProbeDonorTrafficProfile)
//   2. Merkle Tree Certificate (MTC) & Multi-Record PQC Certificate Flight Readiness
// =============================================================================

const (
	// CertFormatX509 represents classic X.509 TLS 1.3 certificates (~1.2..8 KB).
	CertFormatX509 = "x509"
	// CertFormatMTCCompact represents compact Merkle Tree Certificates (IETF 127
	// draft-ietf-plants-merkle-tree-certs, typically < 1200 B inclusion proof or MTC OID).
	CertFormatMTCCompact = "mtc_compact"
	// CertFormatPQCChain represents large ML-DSA / SLH-DSA post-quantum X.509 chains
	// (> 8192 B, often spanning 2 TLS 1.3 records of 16 KB + tail).
	CertFormatPQCChain = "pqc_chain"

	// MaxPQCCertDERBudget caps synthesized parity DER size to 32 KiB so 2027 PQC chains
	// (15-30 KB) can be emulated cleanly without unbounded memory allocation.
	MaxPQCCertDERBudget = 32768

	// DefaultTrafficProbeSamples is the default number of lightweight HTTP/2 GETs per
	// Per-Donor traffic probe (CenShaper: 3-5 real requests to the exact active donor).
	DefaultTrafficProbeSamples = 3
)

var (
	// IETF 127 / Chrome Root Program Merkle Tree Certificate / Trust Anchor OIDs.
	mtcExtensionOIDs = []asn1.ObjectIdentifier{
		{1, 3, 6, 1, 5, 5, 7, 1, 35},
		{1, 3, 6, 1, 4, 1, 11129, 2, 1, 29},
	}

	defaultDonorProbePaths = []string{
		"/",
		"/robots.txt",
		"/favicon.ico",
		"/index.html",
		"/sitemap.xml",
	}
)

// ClassifyDonorCertFormat classifies a donor's TLS 1.3 Certificate flight into classic X.509,
// compact Merkle Tree Certificate (IETF 127 MTC), or large multi-record PQC certificate chain.
func ClassifyDonorCertFormat(certTotalBytes int, leaf *x509.Certificate) string {
	if leaf != nil {
		for _, ext := range leaf.Extensions {
			for _, oid := range mtcExtensionOIDs {
				if ext.Id.Equal(oid) {
					return CertFormatMTCCompact
				}
			}
		}
	}
	if certTotalBytes > 0 && certTotalBytes < 1200 {
		return CertFormatMTCCompact
	}
	if certTotalBytes > 8192 {
		return CertFormatPQCChain
	}
	return CertFormatX509
}

func isTLS13FinishedRecordLen(n int) bool {
	// RFC 8446 Finished: 4B hsHdr + 32B(SHA-256)/48B(SHA-384) verify_data + 1B innerType + 16B AEAD tag.
	return n == 53 || n == 69
}

// parsePreCFServerFlight parses pre-ClientFinished TLS 1.3 ApplicationData records:
//   - Classic 4-record flight: [EncExt, Cert, CertVerify, Finished, (in-flight tickets...)]
//   - 2027 Multi-Record PQC Cert flight: [EncExt, CertPart1(~16KB), CertPart2, ..., CertVerify, Finished, ...]
func parsePreCFServerFlight(preCFAppDataLens []int) (certFirstLen, certTotalLen, certVerifyLen, finishedLen, certRecords int) {
	if len(preCFAppDataLens) < 4 {
		return 0, 0, 0, 0, 0
	}
	// Detect multi-record TLS 1.3 Certificate (>16KB ML-DSA chain split across >=2 records).
	// In TLS 1.3, max record plaintext is 16384B (+17B AEAD+type = 16401B).
	certIdx := 1
	certTotalLen = preCFAppDataLens[certIdx]
	certFirstLen = preCFAppDataLens[certIdx]
	certRecords = 1
	for certIdx+3 < len(preCFAppDataLens) && preCFAppDataLens[certIdx] >= 15800 {
		// Stop if certIdx is already the final full-size cert record followed immediately by
		// CertVerify and ServerFinished (53B/69B), avoiding swallowing CertVerify on exact-16KiB certs (RL-05).
		if isTLS13FinishedRecordLen(preCFAppDataLens[certIdx+2]) &&
			!isTLS13FinishedRecordLen(preCFAppDataLens[certIdx+3]) &&
			preCFAppDataLens[certIdx+1] < 15800 {
			break
		}
		certIdx++
		certTotalLen += preCFAppDataLens[certIdx]
		certRecords++
		if certRecords >= 8 {
			break
		}
	}
	if certIdx+2 < len(preCFAppDataLens) {
		certVerifyLen = preCFAppDataLens[certIdx+1]
		finishedLen = preCFAppDataLens[certIdx+2]
	}
	return certFirstLen, certTotalLen, certVerifyLen, finishedLen, certRecords
}

// targetCertDERLenForFlightBytes computes the exact single-certificate DER length needed so
// Go's TLS 1.3 Certificate handshake flight totals `eff` encrypted record payload bytes across
// 1..N 16 KiB records (accounting for 13B Certificate header/entry overhead + 17B AEAD+type per record, RL-05).
func targetCertDERLenForFlightBytes(eff int) int {
	if eff <= 300 {
		return 0
	}
	const maxEncRec = 16384 + 17
	k := (eff + maxEncRec - 1) / maxEncRec
	if k < 1 {
		k = 1
	}
	derLen := eff - 13 - 17*k
	if k > 1 && derLen+13 <= (k-1)*16384 {
		k--
		derLen = eff - 13 - 17*k
	}
	if derLen < 0 {
		return 0
	}
	return derLen
}

// certFlightRecordCount computes the exact number of TLS 1.3 encrypted 0x17 records
// Go's crypto/tls emits for the Certificate handshake message carrying cert (RL-05).
func certFlightRecordCount(cert tls.Certificate) int {
	if len(cert.Certificate) == 0 {
		return 1
	}
	// RFC 8446 §4.4.2 Certificate handshake message length:
	//   4(hsHdr) + 1(reqCtxLen=0) + 3(certListLen) + sum_i(3(certLen) + len(der_i) + 2(extLen=0))
	msgLen := 8
	for _, der := range cert.Certificate {
		msgLen += 5 + len(der)
	}
	recs := (msgLen + 16383) / 16384
	if recs < 1 {
		recs = 1
	}
	return recs
}

// EffectiveCertTargetLen returns the calibrated target TLS Certificate record/flight byte length
// bounded safely for classic X.509, compact MTC (<1200B), and large 2027 PQC chains (<=32KB).
func (p *DonorProfile) EffectiveCertTargetLen() int {
	if p == nil {
		return 0
	}
	v := p.CertFlightTotalBytes
	if v <= 0 {
		v = p.TargetCertRecLen
	}
	if v <= 300 {
		return 0
	}
	if v > MaxPQCCertDERBudget {
		v = MaxPQCCertDERBudget
	}
	return v
}

// trafficWireTapConn captures post-TLS bidirectional TLS 1.3 ApplicationData (0x17) record
// sizes, inter-arrival times (ms), and burst lengths for CenShaper per-donor traffic profiling.
type trafficWireTapConn struct {
	net.Conn
	postTLS atomic.Bool

	mu          sync.Mutex
	txBuf       []byte
	rxBuf       []byte
	lastTxAt    time.Time
	lastRxAt    time.Time
	c2sRecs     []int
	c2sIAT      []uint16
	s2cRecs     []int
	s2cIAT      []uint16
	bursts      []int
	curBurstDir int // 1=c2s, -1=s2c
	curBurstLen int
}

func clampIATMs(d time.Duration) uint16 {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	if ms > 5000 {
		return 5000
	}
	return uint16(ms)
}

func (c *trafficWireTapConn) recordDirectionLocked(dir int) {
	if c.curBurstDir == 0 {
		c.curBurstDir = dir
		c.curBurstLen = 1
		return
	}
	if c.curBurstDir == dir {
		c.curBurstLen++
		return
	}
	if c.curBurstLen > 0 {
		c.bursts = append(c.bursts, c.curBurstLen)
	}
	c.curBurstDir = dir
	c.curBurstLen = 1
}

func (c *trafficWireTapConn) consumeRecordsLocked(buf *[]byte, dir int, now time.Time) {
	for len(*buf) >= 5 {
		recType := (*buf)[0]
		rlen := int(binary.BigEndian.Uint16((*buf)[3:5]))
		if len(*buf) < 5+rlen {
			break
		}
		if recType == 0x17 && rlen >= 24 { // Exclude 19B close_notify alerts
			if dir > 0 {
				var iat uint16
				if !c.lastTxAt.IsZero() {
					iat = clampIATMs(now.Sub(c.lastTxAt))
				}
				c.lastTxAt = now
				c.c2sRecs = append(c.c2sRecs, rlen)
				c.c2sIAT = append(c.c2sIAT, iat)
				c.recordDirectionLocked(1)
			} else {
				var iat uint16
				if !c.lastRxAt.IsZero() {
					iat = clampIATMs(now.Sub(c.lastRxAt))
				}
				c.lastRxAt = now
				c.s2cRecs = append(c.s2cRecs, rlen)
				c.s2cIAT = append(c.s2cIAT, iat)
				c.recordDirectionLocked(-1)
			}
		}
		rem := len(*buf) - (5 + rlen)
		if rem == 0 {
			*buf = (*buf)[:0]
		} else {
			copy(*buf, (*buf)[5+rlen:])
			*buf = (*buf)[:rem]
		}
	}
}

func (c *trafficWireTapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.postTLS.Load() {
		now := time.Now()
		c.mu.Lock()
		c.txBuf = append(c.txBuf, p[:n]...)
		c.consumeRecordsLocked(&c.txBuf, +1, now)
		c.mu.Unlock()
	}
	return n, err
}

func (c *trafficWireTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.postTLS.Load() {
		now := time.Now()
		c.mu.Lock()
		c.rxBuf = append(c.rxBuf, p[:n]...)
		c.consumeRecordsLocked(&c.rxBuf, -1, now)
		c.mu.Unlock()
	}
	return n, err
}

func (c *trafficWireTapConn) snapshot(donorAddr, sni string) *morph.DonorTrafficProfile {
	c.mu.Lock()
	defer c.mu.Unlock()
	bursts := append([]int(nil), c.bursts...)
	if c.curBurstLen > 0 {
		bursts = append(bursts, c.curBurstLen)
	}
	var c2sSum, s2cSum int64
	for _, v := range c.c2sRecs {
		c2sSum += int64(v)
	}
	for _, v := range c.s2cRecs {
		s2cSum += int64(v)
	}
	dirRatio := float32(0.22)
	if c2sSum+s2cSum > 0 {
		dirRatio = float32(float64(c2sSum) / float64(c2sSum+s2cSum))
		if dirRatio < 0.05 {
			dirRatio = 0.05
		} else if dirRatio > 0.95 {
			dirRatio = 0.95
		}
	}
	var iatSum int64
	var iatCnt int64
	for _, v := range c.c2sIAT {
		if v > 0 {
			iatSum += int64(v)
			iatCnt++
		}
	}
	for _, v := range c.s2cIAT {
		if v > 0 {
			iatSum += int64(v)
			iatCnt++
		}
	}
	meanIAT := uint16(15)
	if iatCnt > 0 {
		avg := iatSum / iatCnt
		if avg < 2 {
			avg = 2
		}
		if avg > 500 {
			avg = 500
		}
		meanIAT = uint16(avg)
	}
	return &morph.DonorTrafficProfile{
		DonorSNI:     sni,
		DonorAddr:    donorAddr,
		C2SRecords:   append([]int(nil), c.c2sRecs...),
		C2SIATMs:     append([]uint16(nil), c.c2sIAT...),
		S2CRecords:   append([]int(nil), c.s2cRecs...),
		S2CIATMs:     append([]uint16(nil), c.s2cIAT...),
		BurstLengths: bursts,
		DirRatio50ms: dirRatio,
		MeanIATMs:    meanIAT,
		ProbedAt:     time.Now(),
	}
}

// ProbeDonorTrafficProfile performs `sampleCount` (default 3, max 5) real lightweight HTTP/2
// (or HTTP/1.1 fallback) GET requests against the exact active Reality donor using Chrome 133
// uTLS and captures its empirical post-TLS record-size, burst, and IAT profile (CenShaper).
// Enforces post-DNS SSRF IP filtering via netutil.SafeDialControl (RL-06).
func ProbeDonorTrafficProfile(ctx context.Context, donorAddr, sni string, sampleCount int) (*morph.DonorTrafficProfile, error) {
	return probeDonorTrafficProfile(ctx, donorAddr, sni, sampleCount, false)
}

// ProbeDonorTrafficProfileAllowPrivate is identical to ProbeDonorTrafficProfile with an
// explicit allowPrivate toggle for local loopback unit tests (RL-06).
func ProbeDonorTrafficProfileAllowPrivate(ctx context.Context, donorAddr, sni string, sampleCount int, allowPrivate bool) (*morph.DonorTrafficProfile, error) {
	return probeDonorTrafficProfile(ctx, donorAddr, sni, sampleCount, allowPrivate)
}

func probeDonorTrafficProfile(ctx context.Context, donorAddr, sni string, sampleCount int, allowPrivate bool) (*morph.DonorTrafficProfile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDL := ctx.Deadline(); !hasDL {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if sampleCount <= 0 {
		sampleCount = DefaultTrafficProbeSamples
	}
	if sampleCount > len(defaultDonorProbePaths) {
		sampleCount = len(defaultDonorProbePaths)
	}
	if sni == "" {
		if h, _, err := net.SplitHostPort(donorAddr); err == nil {
			sni = h
		} else {
			sni = strings.Split(donorAddr, ":")[0]
		}
	}

	spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
	if err != nil {
		return nil, err
	}
	raw, err := netutil.NewSafeNoMPTCPDialer(3*time.Second, allowPrivate).DialContext(ctx, "tcp", donorAddr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tap := &trafficWireTapConn{Conn: raw}
	uconn := utls.UClient(tap, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("donor traffic probe TLS handshake: %w", err)
	}
	// Start recording strictly post-TLS ApplicationData (never TLS handshake records!)
	tap.postTLS.Store(true)

	alpn := uconn.ConnectionState().NegotiatedProtocol
	if alpn == "h2" {
		tr := &http2.Transport{}
		cc, err := tr.NewClientConn(uconn)
		if err != nil {
			return nil, fmt.Errorf("donor traffic probe h2 client conn: %w", err)
		}
		defer cc.Close()
		for i := 0; i < sampleCount; i++ {
			if ctx.Err() != nil {
				break
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+defaultDonorProbePaths[i], nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
			resp, err := cc.RoundTrip(req)
			if err != nil {
				break
			}
			// Read up to 16 KiB per response so we capture realistic H2 DATA records without pulling MBs.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
		}
	} else {
		br := bufio.NewReader(uconn)
		for i := 0; i < sampleCount; i++ {
			if ctx.Err() != nil {
				break
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+defaultDonorProbePaths[i], nil)
			if err != nil {
				continue
			}
			req.Host = sni
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
			if err := req.Write(uconn); err != nil {
				break
			}
			resp, err := http.ReadResponse(br, req)
			if err != nil {
				break
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			if resp.Close {
				break
			}
		}
	}

	tp := tap.snapshot(donorAddr, sni)
	if !tp.Valid() {
		return nil, fmt.Errorf("donor %s traffic probe collected insufficient post-TLS samples (c2s=%d s2c=%d)",
			donorAddr, len(tp.C2SRecords), len(tp.S2CRecords))
	}
	return tp, nil
}
