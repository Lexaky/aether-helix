package reality

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/aether/netutil"
)

// Module 5: Aether-Reality v3 — Byte-Exact TLS 1.3 + PQ/JA4S Handshake Parity (Aparecium Defense)
//
// Proves & enforces record-by-record AND ServerHello/JA4S parity between:
//   (A) Real donor TLS 1.3 ServerFlight probed with the EXACT SAME uTLS Chrome 133 ClientHello
//       (including PQ X25519MLKEM768 + X25519 + ALPS 17613)
//   (B) Unauthenticated Zero-Parse Fallback Splice through our server
//   (C) Authenticated Aether-Helix TLS 1.3 ServerFlight (matching classical vs PQ key_share,
//       exact ±0B ServerHello length & JA4S, matching RSA-2048/ECDSA key type, exact ±0B encrypted
//       Certificate record length, 0 extra NewSessionTicket records, and Reality cert auth binding!)

// RealityProofOID is the standard CT SCT-List OID used for realistic X.509 certificate sizing
// and encrypted-in-TLS1.3 cryptographic Reality peer binding.
var RealityProofOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// ServerHelloInfo contains parsed metadata from a raw TLS ServerHello record.
type ServerHelloInfo struct {
	RecordLen        int
	LegacyVersion    uint16
	SupportedVersion uint16
	CipherSuite      uint16
	SelectedGroup    tls.CurveID
	Extensions       []uint16
	ALPN             string
}

type DonorProfile struct {
	DonorAddr               string
	SNI                     string
	TargetCertRecLen        int
	CertFlightTotalBytes    int    // v7.6 MTC/PQC readiness: total encrypted Certificate flight bytes across 1..N records
	CertRecordCount         int    // RL-05: exact number of TLS 1.3 0x17 records spanning the donor's Certificate flight
	CertFormat              string // v7.6 MTC/PQC readiness: "x509" | "mtc_compact" | "pqc_chain"
	CertVerifyRecLen        int
	FinishedRecLen          int
	ServerHelloLen          int
	CipherSuite             uint16
	SelectedGroup           tls.CurveID
	NegotiatedPQ            bool
	JA4S                    string
	ExtOrder                []uint16
	ServerFlightAppDataLens []int
	CoalescedFlight         bool
	IsRSA                   bool
	SendTickets             bool
	TicketCount             int
	InFlightTicketCount     int
	InFlightTicketLens      []int
	PostCFTicketLens        []int
	DeferTicketsPostCF      bool
	CertCN                  string
	CertDNSNames            []string
	DonorTCPms              float64
	DonorTLSms              float64
	RecordLens              []int
	TrafficProfile          *morph.DonorTrafficProfile // v7.6 CenShaper empirical H2 traffic footprint
	ProbedAt                time.Time
}

// isNonNilSigner guards against typed-nil crypto.Signer values (e.g. (*rsa.PrivateKey)(nil)
// passed inside an interface), preventing nil-pointer panics in Public()/Sign().
func isNonNilSigner(s crypto.Signer) bool {
	if s == nil {
		return false
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return !v.IsNil()
	default:
		return true
	}
}

// IsGoTLSServerParityCompatible reports whether a donor's ServerHello and encrypted initial
// flight can be matched byte-for-byte by Go's stdlib TLS 1.3 server (CipherSuite 0x1301,
// ServerHello extension order [0x002b, 0x0033], and 4-record non-coalesced ServerFlight).
func IsGoTLSServerParityCompatible(info ServerHelloInfo, preCFAppDataCount int) bool {
	if info.SupportedVersion != tls.VersionTLS13 {
		return false
	}
	if info.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		return false
	}
	if len(info.Extensions) != 2 || info.Extensions[0] != 0x002b || info.Extensions[1] != 0x0033 {
		return false
	}
	if preCFAppDataCount < 4 {
		return false
	}
	return true
}

// IsServerParityCompatible reports whether prof matches Go's stdlib TLS 1.3 ServerHello JA4S,
// cipher suite (0x1301 / 53B Finished), and non-coalesced 4-record ServerFlight.
func (p *DonorProfile) IsServerParityCompatible() bool {
	if p == nil || p.CoalescedFlight {
		return false
	}
	if p.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		return false
	}
	if len(p.ExtOrder) != 2 || p.ExtOrder[0] != 0x002b || p.ExtOrder[1] != 0x0033 {
		return false
	}
	return len(p.ServerFlightAppDataLens) >= 4
}

// captureConn captures the exact ClientHello wire bytes emitted by utls.UClient.
type captureConn struct {
	written []byte
}

func (c *captureConn) Read(_ []byte) (int, error) { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error) {
	c.written = append(c.written, p...)
	return len(p), nil
}
func (c *captureConn) Close() error                       { return nil }
func (c *captureConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(_ time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(_ time.Time) error { return nil }

// buildProbeClientHello generates the EXACT SAME uTLS Chrome 133 ClientHello (including PQ
// X25519MLKEM768 + X25519 + ALPS 17613) that authenticated clients send on the wire!
func buildProbeClientHello(sni string) ([]byte, error) {
	spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
	if err != nil {
		return nil, err
	}
	cc := &captureConn{}
	uconn := utls.UClient(cc, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, err
	}
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, err
	}
	_ = uconn.Handshake() // writes ClientHello to cc, then gets io.EOF on Read
	if len(cc.written) < 64 || cc.written[0] != 0x16 {
		return nil, errors.New("failed to capture uTLS Chrome 133 ClientHello")
	}
	return cc.written, nil
}

// ParseServerHelloRecord parses a raw TLS 0x16 ServerHello record (including 5B record header)
// and extracts version, cipher suite, negotiated key_share group, and extension list.
func ParseServerHelloRecord(rec []byte) (ServerHelloInfo, bool) {
	var info ServerHelloInfo
	if len(rec) < 5+4+2+32+1+2+1 || rec[0] != 0x16 {
		return info, false
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if recLen < 42 || 5+recLen > len(rec) {
		return info, false
	}
	hs := rec[5 : 5+recLen]
	if hs[0] != 0x02 { // HandshakeType ServerHello
		return info, false
	}
	info.RecordLen = recLen
	info.LegacyVersion = binary.BigEndian.Uint16(hs[4:6])
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+3 > len(hs) {
		return info, false
	}
	info.CipherSuite = binary.BigEndian.Uint16(hs[pos : pos+2])
	pos += 3 // cipher_suite (2) + compression_method (1)
	if pos+2 > len(hs) {
		return info, true
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		extsEnd = len(hs)
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			break
		}
		info.Extensions = append(info.Extensions, extType)
		switch extType {
		case 0x002b: // supported_versions
			if extLen == 2 {
				info.SupportedVersion = binary.BigEndian.Uint16(hs[extStart : extStart+2])
			}
		case 0x0033: // key_share
			if extLen >= 2 {
				info.SelectedGroup = tls.CurveID(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			}
		case 0x0010: // ALPN (if sent in ServerHello for TLS 1.2)
			if extLen >= 4 {
				pLen := int(hs[extStart+2])
				if extStart+3+pLen <= extEnd {
					info.ALPN = string(hs[extStart+3 : extStart+3+pLen])
				}
			}
		}
		pos = extEnd
	}
	if info.SupportedVersion == 0 {
		info.SupportedVersion = info.LegacyVersion
	}
	return info, true
}

// ComputeJA4S computes the JA4S server fingerprint string (e.g. "t130200_1301_a56c5b993250")
// from a parsed ServerHelloInfo.
func ComputeJA4S(info ServerHelloInfo) string {
	ver := "00"
	switch info.SupportedVersion {
	case tls.VersionTLS13:
		ver = "13"
	case tls.VersionTLS12:
		ver = "12"
	case tls.VersionTLS11:
		ver = "11"
	case tls.VersionTLS10:
		ver = "10"
	}
	extCount := len(info.Extensions)
	if extCount > 99 {
		extCount = 99
	}
	alpn := "00"
	if len(info.ALPN) >= 2 {
		alpn = string([]byte{info.ALPN[0], info.ALPN[len(info.ALPN)-1]})
	} else if len(info.ALPN) == 1 {
		alpn = info.ALPN + info.ALPN
	}
	extStrs := make([]string, len(info.Extensions))
	for i, e := range info.Extensions {
		extStrs[i] = fmt.Sprintf("%04x", e)
	}
	extHash := "000000000000"
	if len(extStrs) > 0 {
		sum := sha256.Sum256([]byte(strings.Join(extStrs, ",")))
		extHash = hex.EncodeToString(sum[:6])
	}
	return fmt.Sprintf("t%s%02d%s_%04x_%s", ver, extCount, alpn, info.CipherSuite, extHash)
}

// CurvePreferencesForProfile returns the server tls.Config.CurvePreferences that match the donor's
// negotiated key_share group so authenticated and fallback ServerHello match JA4S and exact length (±0B).
func CurvePreferencesForProfile(prof *DonorProfile) []tls.CurveID {
	if prof == nil {
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	}
	if prof.NegotiatedPQ || prof.SelectedGroup == tls.X25519MLKEM768 {
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	}
	// Donor negotiated classical key exchange (no PQ) -> constrain server tls.Config to classical curves
	// so authenticated ServerHello (~122B) matches fallback ServerHello (~122B) and JA4S to ±0B!
	// Note (M-06 / OC-03): When a classical donor forces X25519/P256 here, IsOuterPQConn() returns false
	// so helix_crypto automatically falls back from HLC8-Compact to full HLX8 (inner ML-KEM-768 + X25519)
	// to preserve post-quantum HNDL protection!
	switch prof.SelectedGroup {
	case tls.CurveP256:
		// Strict single-curve match so Go tls.Server emits the exact same HRR + P-256
		// ServerHello as a P-256-only donor (adding X25519 here would skip HRR -> 34B TLSident diff!).
		return []tls.CurveID{tls.CurveP256}
	case tls.CurveP384:
		return []tls.CurveID{tls.CurveP384}
	default:
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	}
}

type probeObservedRecord struct {
	recType byte
	recLen  int
	raw     []byte
	postCF  bool
}

// probeWireTapConn observes raw TLS records on both sides of a full uTLS Chrome 133 handshake
// (including post-ClientFinished NewSessionTicket records) without altering wire bytes.
type probeWireTapConn struct {
	net.Conn
	mu           sync.Mutex
	clientWrites int
	chSentAt     time.Time
	firstRespMs  float64
	postCF       atomic.Bool
	rxBuf        []byte
	records      []probeObservedRecord
}

func containsTLSRecordType(p []byte, want byte) bool {
	for i := 0; i+5 <= len(p); {
		rtype := p[i]
		rlen := int(binary.BigEndian.Uint16(p[i+3 : i+5]))
		if rtype == want {
			return true
		}
		if rlen <= 0 || i+5+rlen > len(p) {
			break
		}
		i += 5 + rlen
	}
	return false
}

func (c *probeWireTapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.clientWrites++
	if c.clientWrites == 1 {
		c.chSentAt = time.Now()
	} else if c.clientWrites >= 2 && containsTLSRecordType(p, 0x17) {
		// ClientFinished in TLS 1.3 is always an encrypted 0x17 record (whereas a 2nd
		// ClientHello after HelloRetryRequest is 0x16/0x14 and must NOT flip postCF!).
		c.postCF.Store(true)
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *probeWireTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		isPostCF := c.postCF.Load()
		c.mu.Lock()
		if c.firstRespMs == 0 && !c.chSentAt.IsZero() {
			c.firstRespMs = float64(time.Since(c.chSentAt).Microseconds()) / 1000.0
		}
		c.rxBuf = append(c.rxBuf, p[:n]...)
		for len(c.rxBuf) >= 5 {
			rlen := int(binary.BigEndian.Uint16(c.rxBuf[3:5]))
			if len(c.rxBuf) < 5+rlen {
				break
			}
			rec := probeObservedRecord{
				recType: c.rxBuf[0],
				recLen:  rlen,
				postCF:  isPostCF,
			}
			if c.rxBuf[0] == 0x16 {
				rec.raw = append([]byte(nil), c.rxBuf[:5+rlen]...)
			}
			c.records = append(c.records, rec)
			rem := len(c.rxBuf) - (5 + rlen)
			if rem == 0 {
				c.rxBuf = c.rxBuf[:0]
			} else {
				copy(c.rxBuf, c.rxBuf[5+rlen:])
				c.rxBuf = c.rxBuf[:rem]
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

type probeTicketCounterCache struct {
	mu          sync.Mutex
	inFlightCnt int
	postCFCnt   int
	tap         *probeWireTapConn
}

func (c *probeTicketCounterCache) Get(_ string) (*utls.ClientSessionState, bool) { return nil, false }
func (c *probeTicketCounterCache) Put(_ string, cs *utls.ClientSessionState) {
	if cs == nil {
		return
	}
	c.mu.Lock()
	if c.tap != nil && c.tap.postCF.Load() {
		c.postCFCnt++
	} else {
		c.inFlightCnt++
	}
	c.mu.Unlock()
}

// ProbeDonorProfile connects once to donorAddr using the EXACT SAME uTLS Chrome 133 ClientHello
// (including PQ X25519MLKEM768 + ALPS 17613), completes the full TLS 1.3 handshake through
// ClientFinished, and waits briefly to capture post-CF NewSessionTicket records, ServerHello JA4S,
// CipherSuite (0x1301 vs 0x1302), Certificate length, key type, and real TCP/TLS RTT.
// Enforces post-DNS SSRF IP filtering via netutil.SafeDialControl (RL-06).
func ProbeDonorProfile(donorAddr, sni string) (*DonorProfile, error) {
	return probeDonorProfile(donorAddr, sni, false)
}

// ProbeDonorProfileAllowPrivate is identical to ProbeDonorProfile with an explicit allowPrivate
// toggle for local loopback unit tests (RL-06).
func ProbeDonorProfileAllowPrivate(donorAddr, sni string, allowPrivate bool) (*DonorProfile, error) {
	return probeDonorProfile(donorAddr, sni, allowPrivate)
}

func probeDonorProfile(donorAddr, sni string, allowPrivate bool) (*DonorProfile, error) {
	if sni == "" {
		host, _, err := net.SplitHostPort(donorAddr)
		if err == nil {
			sni = host
		} else {
			sni = strings.Split(donorAddr, ":")[0]
		}
	}
	spec, _, err := ChooseClientHelloSpec(OSProfileDesktop)
	if err != nil {
		return nil, err
	}

	// Resolve DNS before timing TCP handshake so DonorTCPms reflects real TCP SYN/ACK RTT,
	// not cold DNS lookup latency. SafeDialControl still validates the resolved IP prior to connect(2).
	dialAddr := donorAddr
	if tcpAddr, rerr := net.ResolveTCPAddr("tcp", donorAddr); rerr == nil && tcpAddr != nil {
		dialAddr = tcpAddr.String()
	}

	t0 := time.Now()
	c, err := netutil.NewSafeNoMPTCPDialer(2500*time.Millisecond, allowPrivate).DialContext(context.Background(), "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tcpMs := float64(time.Since(t0).Microseconds()) / 1000.0

	tap := &probeWireTapConn{Conn: c}
	ticketCache := &probeTicketCounterCache{tap: tap}
	uconn := utls.UClient(tap, &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
		ClientSessionCache:          ticketCache,
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}

	_ = c.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	hsErr := uconn.Handshake()
	if hsErr == nil {
		// Wait briefly after ClientFinished so the donor's post-handshake NewSessionTicket
		// record(s) arrive and are decrypted/counted by uTLS's ClientSessionCache.
		_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		tmp := make([]byte, 4096)
		for {
			n, rerr := uconn.Read(tmp)
			if n > 0 || rerr != nil {
				break
			}
		}
	}
	_ = c.SetDeadline(time.Time{})

	tap.mu.Lock()
	records := append([]probeObservedRecord(nil), tap.records...)
	tlsMs := tap.firstRespMs
	tap.mu.Unlock()

	if len(records) == 0 {
		if hsErr != nil {
			return nil, fmt.Errorf("donor %s TLS 1.3 probe failed: %w", donorAddr, hsErr)
		}
		return nil, fmt.Errorf("donor %s returned empty TLS flight", donorAddr)
	}

	var recLens []int
	var preCFAppDataLens []int
	var postCFAppDataLens []int
	var shInfo ServerHelloInfo
	var hasSH bool
	for _, rec := range records {
		if !rec.postCF {
			recLens = append(recLens, rec.recLen)
		}
		if rec.recType == 0x16 && !hasSH {
			if parsed, ok := ParseServerHelloRecord(rec.raw); ok {
				shInfo = parsed
				hasSH = true
			}
		}
		if rec.recType == 0x17 {
			if rec.postCF {
				// Exclude 19B encrypted close_notify alert records (2B alert + 1B type + 16B tag).
				if rec.recLen >= 34 {
					postCFAppDataLens = append(postCFAppDataLens, rec.recLen)
				}
			} else {
				preCFAppDataLens = append(preCFAppDataLens, rec.recLen)
			}
		}
	}
	if len(preCFAppDataLens) == 0 {
		return nil, fmt.Errorf("donor %s did not return TLS 1.3 encrypted flight", donorAddr)
	}

	ticketCache.mu.Lock()
	inFlightTickets := ticketCache.inFlightCnt
	postCFTickets := ticketCache.postCFCnt
	ticketCache.mu.Unlock()

	// Trim postCFAppDataLens to the exact number of verified NewSessionTicket messages
	// observed by uTLS (so any trailing H2 SETTINGS frame is excluded).
	var verifiedPostCFTicketLens []int
	if postCFTickets > 0 {
		limit := postCFTickets
		if limit > len(postCFAppDataLens) {
			limit = len(postCFAppDataLens)
		}
		verifiedPostCFTicketLens = append([]int(nil), postCFAppDataLens[:limit]...)
	}

	prof := &DonorProfile{
		DonorAddr:               donorAddr,
		SNI:                     sni,
		DonorTCPms:              tcpMs,
		DonorTLSms:              tlsMs,
		RecordLens:              recLens,
		ServerFlightAppDataLens: preCFAppDataLens,
		InFlightTicketCount:     inFlightTickets,
		PostCFTicketLens:        verifiedPostCFTicketLens,
		ProbedAt:                time.Now(),
	}
	if hasSH {
		prof.ServerHelloLen = shInfo.RecordLen
		prof.CipherSuite = shInfo.CipherSuite
		prof.SelectedGroup = shInfo.SelectedGroup
		prof.NegotiatedPQ = shInfo.SelectedGroup == tls.X25519MLKEM768
		prof.JA4S = ComputeJA4S(shInfo)
		prof.ExtOrder = append([]uint16(nil), shInfo.Extensions...)
	}
	var leafCert *x509.Certificate
	if hsErr == nil {
		cs := uconn.ConnectionState()
		if len(cs.PeerCertificates) > 0 {
			leaf := cs.PeerCertificates[0]
			leafCert = leaf
			prof.CertCN = leaf.Subject.CommonName
			prof.CertDNSNames = append([]string(nil), leaf.DNSNames...)
			if _, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
				prof.IsRSA = true
			}
		}
	}

	// Standard 4-record TLS 1.3 encrypted flight OR 2027 multi-record PQC Certificate flight:
	// [EncExt, Cert(1..N records), CertVerify, Finished] (+ optional NewSessionTicket)
	if len(preCFAppDataLens) >= 4 {
		certFirst, certTotal, cvLen, finLen, certRecs := parsePreCFServerFlight(preCFAppDataLens)
		prof.TargetCertRecLen = certFirst
		prof.CertFlightTotalBytes = certTotal
		prof.CertRecordCount = certRecs
		prof.CertFormat = ClassifyDonorCertFormat(certTotal, leafCert)
		prof.CertVerifyRecLen = cvLen
		prof.FinishedRecLen = finLen
		if hsErr != nil {
			prof.IsRSA = prof.CertVerifyRecLen >= 200
		}
		baseFlightRecs := 3 + certRecs
		if len(preCFAppDataLens) > baseFlightRecs {
			if inFlightTickets == 0 {
				inFlightTickets = len(preCFAppDataLens) - baseFlightRecs
				prof.InFlightTicketCount = inFlightTickets
			}
			inFlightLimit := inFlightTickets
			if inFlightLimit > len(preCFAppDataLens)-baseFlightRecs {
				inFlightLimit = len(preCFAppDataLens) - baseFlightRecs
			}
			if inFlightLimit > 0 {
				prof.InFlightTicketLens = append([]int(nil), preCFAppDataLens[baseFlightRecs:baseFlightRecs+inFlightLimit]...)
			}
		}
		prof.TicketCount = inFlightTickets + len(verifiedPostCFTicketLens)
		if prof.TicketCount == 0 && postCFTickets > 0 {
			prof.TicketCount = postCFTickets
		}
		prof.SendTickets = prof.TicketCount > 0
		prof.DeferTicketsPostCF = inFlightTickets == 0 && (len(verifiedPostCFTicketLens) > 0 || postCFTickets > 0)
	} else {
		// Coalesced single-record flight (e.g., BoringSSL/Cloudflare): match overall cert budget
		prof.CoalescedFlight = true
		largest := preCFAppDataLens[0]
		for _, v := range preCFAppDataLens {
			if v > largest {
				largest = v
			}
		}
		prof.TargetCertRecLen = largest - 180
		if prof.TargetCertRecLen < 350 {
			prof.TargetCertRecLen = 1200
		}
		prof.CertFlightTotalBytes = prof.TargetCertRecLen
		prof.CertRecordCount = 1
		prof.CertFormat = ClassifyDonorCertFormat(prof.CertFlightTotalBytes, leafCert)
		if prof.CipherSuite == tls.TLS_AES_256_GCM_SHA384 {
			prof.FinishedRecLen = 69
		} else {
			prof.FinishedRecLen = 53
		}
		prof.TicketCount = len(verifiedPostCFTicketLens)
		if prof.TicketCount == 0 && postCFTickets > 0 {
			prof.TicketCount = postCFTickets
		}
		prof.SendTickets = prof.TicketCount > 0
		prof.DeferTicketsPostCF = prof.SendTickets
	}
	return prof, nil
}

// =============================================================================
// AUD-01: Reality Cryptographic Certificate Proof & SPKI/DER Pinning Helpers
// =============================================================================

func computeCertPSKProof(psk string, clientRandom, sid, spkiDER, serialBytes []byte) [32]byte {
	key := deriveKey(psk)
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("aether-reality-cert-bind-psk-v1"))
	_, _ = h.Write(clientRandom)
	_, _ = h.Write(sid)
	_, _ = h.Write(spkiDER)
	_, _ = h.Write(serialBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func computeCertX25519Proof(sharedSecret, clientRandom, sid, spkiDER, serialBytes []byte) [32]byte {
	var key [32]byte
	copy(key[:], sharedSecret)
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("aether-reality-cert-bind-x25519-v1"))
	_, _ = h.Write(clientRandom)
	_, _ = h.Write(sid)
	_, _ = h.Write(spkiDER)
	_, _ = h.Write(serialBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func extractRealityProofPayload(leaf *x509.Certificate) ([]byte, bool) {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(RealityProofOID) {
			var payload []byte
			if _, err := asn1.Unmarshal(ext.Value, &payload); err == nil && len(payload) >= 32 {
				return payload, true
			}
		}
	}
	return nil, false
}

// CertSPKIPinSHA256 returns the lowercase hex SHA-256 of the leaf certificate's SubjectPublicKeyInfo.
// Stable across per-connection Reality certificates signed by the same listener keypair.
func CertSPKIPinSHA256(cert tls.Certificate) (string, error) {
	var pub any
	if cert.Leaf != nil {
		pub = cert.Leaf.PublicKey
	} else if len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return "", err
		}
		pub = leaf.PublicKey
	} else if s, ok := cert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(s) {
		pub = s.Public()
	} else {
		return "", errors.New("certificate missing public key")
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

// parsePinBytes parses a single 32-byte SHA-256 pin from hex, standard base64, raw base64, or base64url
// (optionally prefixed with "sha256:" or "sha256/").
func parsePinBytes(pin string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(pin)
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimPrefix(s, "sha256/")
	s = strings.TrimSpace(s)
	if len(s) == 64 {
		b, err := hex.DecodeString(s)
		if err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, nil
		}
	}
	return out, fmt.Errorf("invalid SHA-256 cert pin %q", pin)
}

// parsePinList parses 1..4 comma-separated 32-byte SHA-256 pins (e.g. dual "ecdsaPin,rsaPin" SPKI pins,
// CO-07 / XV-CO-02) so all Reality callers accept dual ECDSA+RSA pins natively on the first handshake.
func parsePinList(pinSpec string) ([][32]byte, error) {
	raw := strings.TrimSpace(pinSpec)
	if raw == "" {
		return nil, fmt.Errorf("invalid SHA-256 cert pin %q", pinSpec)
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 4 {
		return nil, fmt.Errorf("too many SHA-256 cert pins (%d > 4)", len(parts))
	}
	out := make([][32]byte, 0, len(parts))
	for _, p := range parts {
		b, err := parsePinBytes(p)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// VerifyCertPin verifies rawCert DER against one or more comma-separated SHA-256 pins (CO-07 / XV-CO-02),
// matching either the full leaf certificate DER SHA-256 OR the leaf SubjectPublicKeyInfo (SPKI) SHA-256
// in constant time across all configured pins.
func VerifyCertPin(rawCert []byte, pin string) error {
	wants, err := parsePinList(pin)
	if err != nil {
		return err
	}
	if len(rawCert) == 0 {
		return ErrPeerVerificationFailed
	}
	derSum := sha256.Sum256(rawCert)
	var spkiSum [32]byte
	hasSPKI := false
	if leaf, perr := x509.ParseCertificate(rawCert); perr == nil && len(leaf.RawSubjectPublicKeyInfo) > 0 {
		spkiSum = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		hasSPKI = true
	}
	matched := 0
	for i := range wants {
		matched |= subtle.ConstantTimeCompare(derSum[:], wants[i][:])
		if hasSPKI {
			matched |= subtle.ConstantTimeCompare(spkiSum[:], wants[i][:])
		}
	}
	if matched == 1 {
		return nil
	}
	return ErrPeerVerificationFailed
}

// parityMaterial holds a pre-generated keypair and calibrated padding budget so per-connection
// Reality-authenticated certificates can be minted in <1ms with exact ±0B Certificate record length!
type parityMaterial struct {
	sni          string
	priv         any
	pub          any
	spkiDER      []byte
	spkiPinHex   string
	isRSA        bool
	targetDERLen int
	basePadLen   int
}

func newParityMaterial(sni string, prof *DonorProfile, fallbackCert tls.Certificate) (*parityMaterial, error) {
	return newParityMaterialWithKeys(sni, prof, fallbackCert, nil, nil)
}

func newParityMaterialWithKeys(sni string, prof *DonorProfile, fallbackCert tls.Certificate, rsaKey crypto.Signer, prev *parityMaterial) (*parityMaterial, error) {
	if sni == "" {
		sni = defaultDonorSNI()
	}
	var priv, pub any
	var isRSA bool

	if prof != nil {
		isRSA = prof.IsRSA
		if isRSA {
			if prev != nil && prev.isRSA && prev.priv != nil && prev.pub != nil {
				priv, pub = prev.priv, prev.pub
			} else if isNonNilSigner(rsaKey) {
				if rp, ok := rsaKey.Public().(*rsa.PublicKey); ok && rp != nil {
					priv, pub = rsaKey, rp
				}
			} else if signer, ok := fallbackCert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(signer) {
				if rp, ok := signer.Public().(*rsa.PublicKey); ok && rp != nil {
					priv, pub = fallbackCert.PrivateKey, rp
				}
			}
			if priv == nil {
				rk, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					return nil, err
				}
				priv, pub = rk, &rk.PublicKey
			}
		} else {
			if prev != nil && !prev.isRSA && prev.priv != nil && prev.pub != nil {
				priv, pub = prev.priv, prev.pub
			} else if signer, ok := fallbackCert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(signer) {
				if ep, ok := signer.Public().(*ecdsa.PublicKey); ok && ep != nil {
					priv, pub = fallbackCert.PrivateKey, ep
				}
			}
			if priv == nil {
				ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					return nil, err
				}
				priv, pub = ek, &ek.PublicKey
			}
		}
	} else if prev != nil && prev.priv != nil && prev.pub != nil {
		priv, pub, isRSA = prev.priv, prev.pub, prev.isRSA
	} else if signer, ok := fallbackCert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(signer) {
		priv = fallbackCert.PrivateKey
		pub = signer.Public()
		_, isRSA = pub.(*rsa.PublicKey)
	} else {
		ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		priv, pub = ek, &ek.PublicKey
	}

	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	pinSum := sha256.Sum256(spkiDER)

	targetDERLen := targetCertDERLenForFlightBytes(prof.EffectiveCertTargetLen())

	mat := &parityMaterial{
		sni:          sni,
		priv:         priv,
		pub:          pub,
		spkiDER:      spkiDER,
		spkiPinHex:   hex.EncodeToString(pinSum[:]),
		isRSA:        isRSA,
		targetDERLen: targetDERLen,
		basePadLen:   64, // room for [32B PSK proof][32B X25519 proof]
	}

	// Pre-calibrate basePadLen ONCE so per-connection mintBoundCert hits ±0B immediately!
	if targetDERLen > 0 {
		padLen := 512
		for attempt := 0; attempt < 24; attempt++ {
			der, err := mat.createDER(padLen, nil)
			if err != nil {
				break
			}
			diff := targetDERLen - len(der)
			if diff == 0 {
				mat.basePadLen = padLen
				break
			}
			padLen += diff
			if padLen < 64 {
				mat.basePadLen = 64
				break
			}
			mat.basePadLen = padLen
		}
	}
	return mat, nil
}

// recalibrate returns a new immutable parityMaterial reusing m's EXACT signing keypair and
// SPKI pin (so certpin NEVER changes across donor rotations or parity refreshes!) while
// updating the leaf SNI and recalibrating basePadLen for ±0B TargetCertRecLen parity.
func (m *parityMaterial) recalibrate(sni string, prof *DonorProfile) *parityMaterial {
	if m == nil {
		return nil
	}
	if sni == "" {
		sni = m.sni
	}
	targetDERLen := targetCertDERLenForFlightBytes(prof.EffectiveCertTargetLen())
	next := &parityMaterial{
		sni:          sni,
		priv:         m.priv,
		pub:          m.pub,
		spkiDER:      m.spkiDER,
		spkiPinHex:   m.spkiPinHex,
		isRSA:        m.isRSA,
		targetDERLen: targetDERLen,
		basePadLen:   64,
	}
	if targetDERLen > 0 {
		padLen := 512
		for attempt := 0; attempt < 24; attempt++ {
			der, err := next.createDER(padLen, nil)
			if err != nil {
				break
			}
			diff := targetDERLen - len(der)
			if diff == 0 {
				next.basePadLen = padLen
				break
			}
			padLen += diff
			if padLen < 64 {
				next.basePadLen = 64
				break
			}
			next.basePadLen = padLen
		}
	}
	return next
}

// =============================================================================
// RFC 8446 2nd NewSessionTicket Record Builder (eliminates 1-ticket vs 2-ticket s2c[0] delta)
// =============================================================================

// tls13KeyLogCapture implements io.Writer for tls.Config.KeyLogWriter strictly in memory
// to capture SERVER_TRAFFIC_SECRET_0 during a single handshake so a 2nd valid TLS 1.3
// NewSessionTicket record can be emitted with exact length parity and zero persistent key storage.
type tls13KeyLogCapture struct {
	mu             sync.Mutex
	serverTraffic0 []byte
	disabled       bool
}

func (k *tls13KeyLogCapture) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.disabled || len(k.serverTraffic0) > 0 {
		return len(p), nil
	}
	const prefix = "SERVER_TRAFFIC_SECRET_0 "
	line := strings.TrimSpace(string(p))
	if !strings.HasPrefix(line, prefix) {
		return len(p), nil
	}
	fields := strings.Fields(line)
	if len(fields) == 3 && fields[0] == "SERVER_TRAFFIC_SECRET_0" {
		if sec, err := hex.DecodeString(fields[2]); err == nil && len(sec) >= 32 {
			k.serverTraffic0 = sec
		}
	}
	return len(p), nil
}

func (k *tls13KeyLogCapture) TakeSecret() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	sec := k.serverTraffic0
	k.serverTraffic0 = nil
	k.disabled = true
	return sec
}

func (k *tls13KeyLogCapture) Wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.serverTraffic0)
	k.serverTraffic0 = nil
	k.disabled = true
}

func tls13HKDFExpandLabel(hashFn func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	return hkdf.Expand(hashFn, secret, string(info), length)
}

// buildTLS13NewSessionTicketRecord constructs a complete, RFC 8446-valid encrypted TLS 1.3 0x17
// record wrapping a NewSessionTicket (0x04) handshake message at the specified server application
// traffic sequence number seq, sized to exact targetRecLen bytes (±0B when targetRecLen >= 36).
func buildTLS13NewSessionTicketRecord(cipherSuite uint16, serverTrafficSecret []byte, seq uint64, ticketNonce []byte, targetRecLen int) ([]byte, error) {
	if len(serverTrafficSecret) < 32 {
		return nil, errors.New("reality: missing TLS 1.3 server traffic secret")
	}
	var (
		hashFn   func() hash.Hash
		keyLen   int
		makeAEAD func([]byte) (cipher.AEAD, error)
	)
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		hashFn = sha256.New
		keyLen = 16
		makeAEAD = func(k []byte) (cipher.AEAD, error) {
			blk, err := aes.NewCipher(k)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(blk)
		}
	case tls.TLS_AES_256_GCM_SHA384:
		hashFn = sha512.New384
		keyLen = 32
		makeAEAD = func(k []byte) (cipher.AEAD, error) {
			blk, err := aes.NewCipher(k)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(blk)
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		hashFn = sha256.New
		keyLen = 32
		makeAEAD = chacha20poly1305.New
	default:
		return nil, fmt.Errorf("reality: unsupported TLS 1.3 cipher suite 0x%04x", cipherSuite)
	}

	key, err := tls13HKDFExpandLabel(hashFn, serverTrafficSecret, "key", keyLen)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	iv, err := tls13HKDFExpandLabel(hashFn, serverTrafficSecret, "iv", 12)
	if err != nil {
		return nil, err
	}
	defer clear(iv)

	aead, err := makeAEAD(key)
	if err != nil {
		return nil, err
	}

	if len(ticketNonce) == 0 {
		ticketNonce = []byte{0x01}
	}
	if len(ticketNonce) > 255 {
		ticketNonce = ticketNonce[:255]
	}

	// Wire length of encrypted 0x17 NewSessionTicket record:
	//   4(hsHdr) + 4(lifetime) + 4(ageAdd) + 1(nonceLen) + len(nonce) + 2(ticketLen) + labelLen + 2(extLen)
	//   + 1(innerType 0x16) + 16(AEAD tag) = 34 + len(nonce) + labelLen.
	overhead := 34 + len(ticketNonce)
	labelLen := targetRecLen - overhead
	if targetRecLen <= overhead {
		labelLen = 192
	}
	if labelLen < 1 {
		labelLen = 1
	}
	if labelLen > 4096 {
		labelLen = 4096
	}

	label := make([]byte, labelLen)
	if _, err := rand.Read(label); err != nil {
		return nil, err
	}
	var ageAdd [4]byte
	if _, err := rand.Read(ageAdd[:]); err != nil {
		return nil, err
	}

	bodyLen := 4 + 4 + 1 + len(ticketNonce) + 2 + labelLen + 2
	inner := make([]byte, 0, 4+bodyLen+1)
	inner = append(inner, 0x04, byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen))
	// 7-day lifetime matching Go crypto/tls maxSessionTicketLifetime (604800s).
	const ticketLifetimeSec = uint32(7 * 24 * 3600)
	inner = binary.BigEndian.AppendUint32(inner, ticketLifetimeSec)
	inner = append(inner, ageAdd[:]...)
	inner = append(inner, byte(len(ticketNonce)))
	inner = append(inner, ticketNonce...)
	inner = binary.BigEndian.AppendUint16(inner, uint16(labelLen))
	inner = append(inner, label...)
	inner = append(inner, 0x00, 0x00) // empty extensions
	inner = append(inner, 0x16)       // TLS 1.3 inner content type: Handshake

	var nonce [12]byte
	copy(nonce[:], iv)
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBuf[i]
	}

	ctLen := len(inner) + aead.Overhead()
	out := make([]byte, 5, 5+ctLen)
	out[0] = 0x17
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(ctLen))
	out = aead.Seal(out, nonce[:], inner, out[:5])
	return out, nil
}

// desiredTicketParity computes the target ticket count (0..2) and exact encrypted record lengths
// for Ticket #1 and (when count == 2) Ticket #2 from a calibrated DonorProfile.
func desiredTicketParity(prof *DonorProfile) (count, len1, len2 int) {
	if prof == nil || !prof.SendTickets {
		return 0, 0, 0
	}
	var lens []int
	if len(prof.InFlightTicketLens) > 0 {
		lens = append(lens, prof.InFlightTicketLens...)
	} else if prof.InFlightTicketCount > 0 && len(prof.ServerFlightAppDataLens) >= 4 {
		// RL-05: Compute exact pre-ticket flight boundary dynamically instead of assuming
		// 1-record Certificate (4 records), so >16 KiB multi-record PQC certs never slice ServerFinished!
		_, _, _, _, certRecs := parsePreCFServerFlight(prof.ServerFlightAppDataLens)
		if certRecs < 1 {
			certRecs = 1
		}
		baseFlightRecs := 3 + certRecs
		if len(prof.ServerFlightAppDataLens) > baseFlightRecs {
			lim := prof.InFlightTicketCount
			if lim > len(prof.ServerFlightAppDataLens)-baseFlightRecs {
				lim = len(prof.ServerFlightAppDataLens) - baseFlightRecs
			}
			lens = append(lens, prof.ServerFlightAppDataLens[baseFlightRecs:baseFlightRecs+lim]...)
		}
	}
	if len(prof.PostCFTicketLens) > 0 {
		lens = append(lens, prof.PostCFTicketLens...)
	}

	count = prof.TicketCount
	if count <= 0 {
		count = prof.InFlightTicketCount + len(prof.PostCFTicketLens)
	}
	if count <= 0 {
		count = 1
	}
	if count > 2 {
		count = 2
	}
	if len(lens) >= 1 {
		len1 = lens[0]
	}
	if count >= 2 {
		if len(lens) >= 2 {
			len2 = lens[1]
		} else {
			len2 = len1
		}
	}
	return count, len1, len2
}

func (m *parityMaterial) createDER(padLen int, buildPrefix func(serialBytes []byte) []byte) ([]byte, error) {
	// Pin serial high bit in [0x40..0x7F] so ASN.1 INTEGER length is ALWAYS exact 8 bytes!
	var sb [8]byte
	_, _ = rand.Read(sb[:])
	sb[0] = (sb[0] & 0x3F) | 0x40
	serial := new(big.Int).SetBytes(sb[:])

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: m.sni, Organization: []string{"CDN Edge Services"}},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * time.Hour * 24),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{m.sni},
	}
	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		if buildPrefix != nil {
			prefix := buildPrefix(serial.Bytes())
			copy(pad, prefix)
		}
		val, _ := asn1.Marshal(pad)
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:    RealityProofOID,
			Value: val,
		}}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, m.pub, m.priv)
}

// mintBoundCert mints a per-connection TLS 1.3 leaf certificate binding the server's keypair to
// this connection's ClientHello.Random, SessionID, PSK, and (when available) X25519 ServerStaticKey,
// while preserving exact ±0B Certificate record length parity!
func (m *parityMaterial) mintBoundCert(clientRandom, sid, cliX25519Pub []byte, psk string, srvStaticPriv *ecdh.PrivateKey) (tls.Certificate, error) {
	var sharedSecret []byte
	defer func() {
		if len(sharedSecret) > 0 {
			clear(sharedSecret)
		}
	}()
	if srvStaticPriv != nil && len(cliX25519Pub) == 32 {
		if cpub, err := ecdh.X25519().NewPublicKey(cliX25519Pub); err == nil {
			if ss, err := srvStaticPriv.ECDH(cpub); err == nil {
				sharedSecret = ss
			}
		}
	}

	buildPrefix := func(serialBytes []byte) []byte {
		var out [64]byte
		_, _ = rand.Read(out[:])
		if srvStaticPriv != nil {
			// M-01 / M-18 (OC-07): When server static key is configured, emit ONLY the X25519
			// ECDH-bound cert proof (keep out[:32] random — zero weak PSK-only cert proof!).
			if len(sharedSecret) == 32 {
				p2 := computeCertX25519Proof(sharedSecret, clientRandom, sid, m.spkiDER, serialBytes)
				copy(out[32:64], p2[:])
			}
			return out[:]
		}
		p1 := computeCertPSKProof(psk, clientRandom, sid, m.spkiDER, serialBytes)
		copy(out[:32], p1[:])
		return out[:]
	}

	padLen := m.basePadLen
	if padLen < 64 {
		padLen = 64
	}
	if m.targetDERLen <= 0 {
		der, err := m.createDER(padLen, buildPrefix)
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: m.priv}, nil
	}

	var der []byte
	var err error
	for attempt := 0; attempt < 12; attempt++ {
		der, err = m.createDER(padLen, buildPrefix)
		if err != nil {
			return tls.Certificate{}, err
		}
		diff := m.targetDERLen - len(der)
		if diff == 0 {
			break
		}
		padLen += diff
		if padLen < 64 {
			padLen = 64
			der, err = m.createDER(padLen, buildPrefix)
			if err != nil {
				return tls.Certificate{}, err
			}
			break
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: m.priv}, nil
}

// GenerateParityCert builds an ephemeral TLS 1.3 certificate whose encrypted TLS 1.3 Certificate record
// matches prof.TargetCertRecLen to ±0 bytes, and whose key type (RSA-2048 vs ECDSA P-256) matches prof.IsRSA!
func GenerateParityCert(sni string, prof *DonorProfile) (tls.Certificate, error) {
	if sni == "" {
		sni = "www.microsoft.com"
	}
	var priv any
	var pub any
	var err error
	if prof != nil && prof.IsRSA {
		rk, rerr := rsa.GenerateKey(rand.Reader, 2048)
		if rerr != nil {
			return tls.Certificate{}, rerr
		}
		priv, pub = rk, &rk.PublicKey
	} else {
		ek, eerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if eerr != nil {
			return tls.Certificate{}, eerr
		}
		priv, pub = ek, &ek.PublicKey
	}

	// In Go TLS 1.3, the encrypted Certificate record for a 1-cert chain is ALWAYS:
	//   len(certDER) + 4(hsHdr) + 1(ctx) + 3(listLen) + 3(entryLen) + 2(extLen) + 1(innerType) + 16(AEAD tag) = len(certDER) + 30
	targetDERLen := targetCertDERLenForFlightBytes(prof.EffectiveCertTargetLen())

	makeDER := func(padLen int) ([]byte, error) {
		var sb [8]byte
		_, _ = rand.Read(sb[:])
		sb[0] = (sb[0] & 0x3F) | 0x40
		serial := new(big.Int).SetBytes(sb[:])
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: sni, Organization: []string{"CDN Edge Services"}},
			NotBefore:    time.Now().Add(-24 * time.Hour),
			NotAfter:     time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{sni},
		}
		if padLen > 0 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			val, _ := asn1.Marshal(pad)
			tmpl.ExtraExtensions = []pkix.Extension{{
				Id:    RealityProofOID,
				Value: val,
			}}
		}
		return x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	}

	if targetDERLen <= 0 {
		der, err := makeDER(0)
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
	}

	padLen := 512
	var der []byte
	for attempt := 0; attempt < 24; attempt++ {
		der, err = makeDER(padLen)
		if err != nil {
			return tls.Certificate{}, err
		}
		diff := targetDERLen - len(der)
		if diff == 0 {
			break
		}
		padLen += diff
		if padLen < 16 {
			padLen = 0
			der, err = makeDER(0)
			if err != nil {
				return tls.Certificate{}, err
			}
			break
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}
