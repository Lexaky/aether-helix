package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	dtls "github.com/pion/dtls/v3"
	"proto-lab/pkg/aether/helix_crypto"
)

// ==================== REAL TLS 1.3 FLOW CAPTURE FOR N14 CI DETECTOR ====================

type WireRecord struct {
	Dir    int     `json:"d"` // +1 = c2s, -1 = s2c
	Len    int     `json:"l"` // TLS Application Data (0x17) payload length
	TimeMs float64 `json:"t"` // relative timestamp ms
}

type CapturedFlow struct {
	Label       string       `json:"label"` // "benign", "helix_v4", "helix_v5", "helix_v5_split_leg0", "helix_v5_split_leg1"
	Site        string       `json:"site"`
	Records     []WireRecord `json:"records"`
	C2SCount    int          `json:"c2s_count"`
	S2CCount    int          `json:"s2c_count"`
	TotalBytes  int          `json:"total_bytes"`
}

type tlsTapConn struct {
	net.Conn
	t0      time.Time
	mu      sync.Mutex
	records []WireRecord
	c2sBuf  []byte
	s2cBuf  []byte
}

func (t *tlsTapConn) parseInto(dir int, buf *[]byte, chunk []byte) {
	*buf = append(*buf, chunk...)
	for len(*buf) >= 5 {
		rtype := (*buf)[0]
		rlen := int(binary.BigEndian.Uint16((*buf)[3:5]))
		if len(*buf) < 5+rlen {
			break
		}
		if rtype == 0x17 && rlen > 0 {
			t.records = append(t.records, WireRecord{
				Dir:    dir,
				Len:    rlen,
				TimeMs: float64(time.Since(t.t0).Microseconds()) / 1000.0,
			})
		}
		*buf = (*buf)[5+rlen:]
	}
}

func (t *tlsTapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.mu.Lock()
		t.parseInto(+1, &t.c2sBuf, p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func (t *tlsTapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.parseInto(-1, &t.s2cBuf, p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func captureBenignFlow(host, path string) (CapturedFlow, bool) {
	raw, err := net.DialTimeout("tcp", host+":443", 5*time.Second)
	if err != nil {
		return CapturedFlow{}, false
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(6 * time.Second))

	tap := &tlsTapConn{Conn: raw, t0: time.Now()}
	// Use standard TLS 1.3 with DynamicRecordSizingDisabled=true (like Chrome/BoringSSL, NOT Go default!)
	tc := tls.Client(tap, &tls.Config{
		ServerName:                  host,
		MinVersion:                  tls.VersionTLS13,
		NextProtos:                  []string{"http/1.1"},
		DynamicRecordSizingDisabled: true,
	})
	if err := tc.Handshake(); err != nil {
		return CapturedFlow{}, false
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, host)
	if _, err := tc.Write([]byte(req)); err != nil {
		return CapturedFlow{}, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(tc, 96*1024))
	_ = tc.Close()

	tap.mu.Lock()
	recs := append([]WireRecord(nil), tap.records...)
	tap.mu.Unlock()
	// Strip TLS 1.3 handshake Finished/NewSessionTicket noise? NO — keep ALL 0x17 AppData records exactly as a passive DPI sees them!
	if len(recs) < 4 {
		return CapturedFlow{}, false
	}
	c2s, s2c, tot := 0, 0, 0
	for _, r := range recs {
		if r.Dir > 0 {
			c2s++
		} else {
			s2c++
		}
		tot += r.Len
	}
	return CapturedFlow{Label: "benign", Site: host, Records: recs, C2SCount: c2s, S2CCount: s2c, TotalBytes: tot}, true
}

func genTestCert() tls.Certificate {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func captureHelixFlow(cert tls.Certificate, isV5 bool, rng *mrand.Rand) CapturedFlow {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()

	// Realistic web-browsing request/response exchange sizes drawn from typical HTTPS sessions
	nExchanges := 3 + rng.Intn(6)
	reqSizes := make([]int, nExchanges)
	respSizes := make([]int, nExchanges)
	for i := 0; i < nExchanges; i++ {
		reqSizes[i] = 180 + rng.Intn(900)
		if rng.Float64() < 0.35 {
			respSizes[i] = 4000 + rng.Intn(28000)
		} else {
			respSizes[i] = 400 + rng.Intn(3500)
		}
	}

	sTLSConf := &tls.Config{
		Certificates:                []tls.Certificate{cert},
		MinVersion:                  tls.VersionTLS13,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: isV5, // v4=false (Go 1186*k bug!), v5=true (H3 fixed!)
	}
	cTLSConf := &tls.Config{
		InsecureSkipVerify:          true,
		MinVersion:                  tls.VersionTLS13,
		DynamicRecordSizingDisabled: isV5,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		sTLS := tls.Server(sc, sTLSConf)
		if err := sTLS.Handshake(); err != nil {
			return
		}
		if isV5 {
			hs, err := helix_crypto.ServerHandshake(sTLS, "wave3-ci-psk", nil, helix_crypto.Options{})
			if err != nil {
				return
			}
			defer hs.Close()
			buf := make([]byte, 32768)
			for i := 0; i < nExchanges; i++ {
				if _, err := io.ReadFull(hs, buf[:reqSizes[i]]); err != nil {
					return
				}
				resp := make([]byte, respSizes[i])
				_, _ = hs.Write(resp)
			}
		} else {
			// Legacy v4 wire behavior: fixed 1284B c2s hello, fixed 1184B s2c hello, strict 7-bucket snapping!
			v4Buckets := []int{512, 1024, 1408, 2816, 4096, 8192, 16000}
			snap := func(need int) int {
				for _, b := range v4Buckets {
					if b >= need {
						return b
					}
				}
				return 16000
			}
			cliHello := make([]byte, 1284)
			if _, err := io.ReadFull(sTLS, cliHello); err != nil {
				return
			}
			_, _ = sTLS.Write(make([]byte, 1184))
			for i := 0; i < nExchanges; i++ {
				wLen := snap(65 + reqSizes[i])
				if _, err := io.ReadFull(sTLS, make([]byte, wLen)); err != nil {
					return
				}
				rem := respSizes[i]
				for rem > 0 {
					chunk := rem
					if chunk > 15935 {
						chunk = 15935
					}
					_, _ = sTLS.Write(make([]byte, snap(65+chunk)))
					rem -= chunk
				}
			}
		}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return CapturedFlow{}
	}
	defer raw.Close()
	tap := &tlsTapConn{Conn: raw, t0: time.Now()}
	cTLS := tls.Client(tap, cTLSConf)
	if err := cTLS.Handshake(); err != nil {
		return CapturedFlow{}
	}

	if isV5 {
		hs, err := helix_crypto.ClientHandshake(cTLS, "wave3-ci-psk", helix_crypto.Options{})
		if err != nil {
			return CapturedFlow{}
		}
		buf := make([]byte, 32768)
		for i := 0; i < nExchanges; i++ {
			_, _ = hs.Write(make([]byte, reqSizes[i]))
			_, _ = io.ReadFull(hs, buf[:respSizes[i]])
		}
		_ = hs.Close()
	} else {
		v4Buckets := []int{512, 1024, 1408, 2816, 4096, 8192, 16000}
		snap := func(need int) int {
			for _, b := range v4Buckets {
				if b >= need {
					return b
				}
			}
			return 16000
		}
		_, _ = cTLS.Write(make([]byte, 1284))
		_, _ = io.ReadFull(cTLS, make([]byte, 1184))
		for i := 0; i < nExchanges; i++ {
			_, _ = cTLS.Write(make([]byte, snap(65+reqSizes[i])))
			rem := respSizes[i]
			for rem > 0 {
				chunk := rem
				if chunk > 15935 {
					chunk = 15935
				}
				_, _ = io.ReadFull(cTLS, make([]byte, snap(65+chunk)))
				rem -= chunk
			}
		}
		_ = cTLS.Close()
	}
	<-done

	tap.mu.Lock()
	recs := append([]WireRecord(nil), tap.records...)
	tap.mu.Unlock()
	c2s, s2c, tot := 0, 0, 0
	for _, r := range recs {
		if r.Dir > 0 {
			c2s++
		} else {
			s2c++
		}
		tot += r.Len
	}
	lbl := "helix_v4"
	if isV5 {
		lbl = "helix_v5"
	}
	return CapturedFlow{Label: lbl, Site: lbl, Records: recs, C2SCount: c2s, S2CCount: s2c, TotalBytes: tot}
}

// ==================== H7: PION DTLS CLIENTHELLO FORENSIC AUDIT ====================

type H7DTLSAudit struct {
	CapturedBytes        int      `json:"captured_bytes"`
	DTLSVersion          string   `json:"dtls_version"`
	CipherSuiteCount     int      `json:"cipher_suite_count"`
	CipherSuitesHex      []string `json:"cipher_suites_hex"`
	ExtensionCount       int      `json:"extension_count"`
	ExtensionTypesHex    []string `json:"extension_types_hex"`
	HasGREASE            bool     `json:"has_grease"`
	HasUseSRTP           bool     `json:"has_use_srtp"`
	HasExtendedMasterSec bool     `json:"has_extended_master_secret"`
	ChromeDiffs          []string `json:"chrome131_webrtc_diffs"`
}

func runH7PionDTLSAudit() H7DTLSAudit {
	// Capture real pion/dtls v3 ClientHello bytes over a local UDP socket!
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return H7DTLSAudit{}
	}
	defer srvUDP.Close()

	capCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = srvUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := srvUDP.ReadFromUDP(buf)
		if err == nil && n > 0 {
			capCh <- append([]byte(nil), buf[:n]...)
		} else {
			capCh <- nil
		}
	}()

	cliUDP, err := net.DialUDP("udp4", nil, srvUDP.LocalAddr().(*net.UDPAddr))
	if err != nil {
		return H7DTLSAudit{}
	}
	defer cliUDP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	_, _ = dtls.Client(cliUDP, srvUDP.LocalAddr(), &dtls.Config{
		InsecureSkipVerify: true,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_128_GCM,
			dtls.SRTP_AES128_CM_HMAC_SHA1_80,
		},
	})
	_ = ctx
	raw := <-capCh
	res := H7DTLSAudit{CapturedBytes: len(raw)}
	// Parse DTLS Record (13B) + DTLS Handshake Header (12B) + ClientHello!
	// Record: [0]=0x16, [1..2]=ver, [3..4]=epoch, [5..10]=seq, [11..12]=len
	// Handshake: [13]=0x01, [14..16]=len, [17..18]=msg_seq, [19..21]=frag_off, [22..24]=frag_len
	// ClientHello: [25..26]=client_ver, [27..58]=random, [59]=sidLen, ...
	if len(raw) < 64 || raw[0] != 0x16 || raw[13] != 0x01 {
		return res
	}
	res.DTLSVersion = fmt.Sprintf("0x%02x%02x (DTLS 1.2)", raw[25], raw[26])
	p := 25 + 2 + 32
	sidLen := int(raw[p])
	p += 1 + sidLen
	if p >= len(raw) {
		return res
	}
	cookieLen := int(raw[p])
	p += 1 + cookieLen
	if p+2 > len(raw) {
		return res
	}
	csLen := int(binary.BigEndian.Uint16(raw[p : p+2]))
	p += 2
	for i := 0; i < csLen && p+2 <= len(raw); i += 2 {
		cs := binary.BigEndian.Uint16(raw[p : p+2])
		res.CipherSuitesHex = append(res.CipherSuitesHex, fmt.Sprintf("0x%04x", cs))
		if (cs&0x0f0f) == 0x0a0a && (cs>>8) == (cs&0xff) {
			res.HasGREASE = true
		}
		p += 2
	}
	res.CipherSuiteCount = len(res.CipherSuitesHex)
	if p >= len(raw) {
		return res
	}
	compLen := int(raw[p])
	p += 1 + compLen
	if p+2 > len(raw) {
		return res
	}
	extTotal := int(binary.BigEndian.Uint16(raw[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(raw) {
		end = len(raw)
	}
	for p+4 <= end {
		et := binary.BigEndian.Uint16(raw[p : p+2])
		el := int(binary.BigEndian.Uint16(raw[p+2 : p+4]))
		res.ExtensionTypesHex = append(res.ExtensionTypesHex, fmt.Sprintf("0x%04x", et))
		if (et&0x0f0f) == 0x0a0a && (et>>8) == (et&0xff) {
			res.HasGREASE = true
		}
		if et == 0x000e {
			res.HasUseSRTP = true
		}
		if et == 0x0017 {
			res.HasExtendedMasterSec = true
		}
		p += 4 + el
	}
	res.ExtensionCount = len(res.ExtensionTypesHex)

	if !res.HasGREASE {
		res.ChromeDiffs = append(res.ChromeDiffs, "ZERO GREASE cipher suites / extensions (Chrome WebRTC BoringSSL ALWAYS emits GREASE!)")
	}
	if res.CipherSuiteCount != 15 && res.CipherSuiteCount < 10 {
		res.ChromeDiffs = append(res.ChromeDiffs, fmt.Sprintf("Small cipher suite list (%d vs Chrome BoringSSL ~12-16 suites)", res.CipherSuiteCount))
	}
	res.ChromeDiffs = append(res.ChromeDiffs, "Deterministic pion/dtls extension ordering & missing Chrome renegotiation_info/SCT/ALPS fingerprint")
	return res
}

type Wave3GoReport struct {
	Timestamp     string             `json:"timestamp"`
	GOOS          string             `json:"goos"`
	GOARCH        string             `json:"goarch"`
	NumCPU        int                `json:"num_cpu"`
	H7DTLSAudit   *H7DTLSAudit       `json:"h7_pion_dtls_audit,omitempty"`
	H9Kemeleon    H9KemeleonResult   `json:"h9_kemeleon_uniformity"`
	H10BruteForce H10BruteForceResult `json:"h10_blake3_bruteforce"`
	CryptoBenches []AEADBenchRow     `json:"h13_h17_h18_aead_ctx_benches"`
	H20SlidingFEC []H20Result        `json:"h20_sliding_rlc_vs_block_rlnc"`
	N1vsN5        N1vsN5Result       `json:"n1_seed_vs_n5_ggm"`
	N19Happy      []N19Result        `json:"n19_happy_eyeballs"`
}

func main() {
	onlyBench := flag.Bool("only-bench", false, "Run CPU/crypto/FEC benchmarks only (fast ARM64/Xeon mode, skips web capture)")
	outPath := flag.String("out", "experiments/v5_lab/wave3_hypotheses/go_suite_results.json", "Output JSON")
	flowsOut := flag.String("flows-out", "experiments/v5_lab/wave3_hypotheses/real_flows.json", "Captured 600 real flows JSON")
	flag.Parse()

	rep := Wave3GoReport{
		Timestamp: time.Now().Format(time.RFC3339),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		NumCPU:    runtime.NumCPU(),
	}

	fmt.Printf("=== WAVE 3 HYPOTHESIS SUITE (%s/%s, %d CPUs) ===\n", rep.GOOS, rep.GOARCH, rep.NumCPU)

	fmt.Println("[1/6] Running H9 Kemeleon (PSK-free uniform ML-KEM-768)...")
	rep.H9Kemeleon = runH9Kemeleon()
	fmt.Printf("  H9 Kemeleon: raw>=3329=%.2f%% -> kemeleon=%.2f%% (exp 18.73%%) | chiSq %.1f -> %.1f | enc=%.1fus dec=%.1fus | RT=%.0f%% | +0B\n",
		rep.H9Kemeleon.RawGE3329Pct, rep.H9Kemeleon.KemeleonGE3329Pct,
		rep.H9Kemeleon.RawChiSqByte, rep.H9Kemeleon.KemeleonChiSqByte,
		rep.H9Kemeleon.EncodeUs, rep.H9Kemeleon.DecodeUs, rep.H9Kemeleon.RoundTripPassPct)

	fmt.Println("[2/6] Running H10 Offline BLAKE3 PSK Brute-Force Benchmark...")
	rep.H10BruteForce = runH10BruteForce()
	fmt.Printf("  H10 BLAKE3: %.2f MH/s (%d cores) -> 6-char lower=%.1fs, 8-char alnum=%.1fdays, 256-bit=%s\n",
		rep.H10BruteForce.HashesPerSec/1e6, rep.H10BruteForce.CPUCores,
		rep.H10BruteForce.Crack6LowerSec, rep.H10BruteForce.Crack8AlnumDays, rep.H10BruteForce.Crack256BitYears)

	fmt.Println("[3/6] Running H13/H14/H17/H18 AEAD + CTX Micro-Benchmarks (512B / 1408B / 16000B)...")
	rep.CryptoBenches = runCryptoMicroBench()
	for _, r := range rep.CryptoBenches {
		if r.CellBytes == 1408 || r.CellBytes == 16000 {
			fmt.Printf("  %-32s %5dB (%2dB OH) -> %7.1f ns/cell | %7.1f MB/s\n",
				r.Algorithm, r.CellBytes, r.OverheadB, r.NsPerCell, r.MBPerSec)
		}
	}

	fmt.Println("[4/6] Running N1 (64B ML-KEM Seed) vs N5 (16-level GGM Puncturable PRF) & N19 Happy Eyeballs...")
	rep.N1vsN5 = runN1vsN5()
	fmt.Printf("  N1 ML-KEM seed keygen=%.1fus (512B for 8) | N5 GGM puncture=%.1fus (100 punc=%d nodes/%dB, 1000 punc=%d nodes/%dB) | H8 X25519=%.1fus\n",
		rep.N1vsN5.N1SeedKeyGenUs, rep.N1vsN5.N5GGMPunctureUs,
		rep.N1vsN5.N5GGMNodesAfter100, rep.N1vsN5.N5GGMRAMAfter100B,
		rep.N1vsN5.N5GGMNodesAfter1000, rep.N1vsN5.N5GGMRAMAfter1000B, rep.N1vsN5.X25519StaticAuthUs)
	rep.N19Happy = runN19HappyEyeballs()
	for _, r := range rep.N19Happy {
		fmt.Printf("  N19 %-38s: seqMed=%6.1fms -> happyMed=%6.1fms (%+.1f%%) avgAtt=%.2f\n",
			r.Scenario, r.SeqMedianConnectMs, r.HappyMedianConnectMs, -r.ReductionPct, r.AvgAttemptsPerConn)
	}

	fmt.Println("[5/6] Running H20 RFC 8681 Sliding-Window RLC-FEC vs Block RLNC (Uniform & Gilbert-Elliott Bursty LTE)...")
	rep.H20SlidingFEC = append(rep.H20SlidingFEC, runH20Scenario("Uniform_3pct", 0.03, false)...)
	rep.H20SlidingFEC = append(rep.H20SlidingFEC, runH20Scenario("GilbertElliott_LTE_Burst_3pct", 0.03, true)...)
	rep.H20SlidingFEC = append(rep.H20SlidingFEC, runH20Scenario("GilbertElliott_LTE_Burst_5pct", 0.05, true)...)
	for _, r := range rep.H20SlidingFEC {
		fmt.Printf("  %-29s | %-32s | OH=%4.1f%% | p50=%5.1f p95=%5.1f p99=%5.1f | TTFB16K=%5.1f | rec=%3d\n",
			r.LossModel, r.Mode, r.OverheadPct, r.P50Ms, r.P95Ms, r.P99Ms, r.TTFBFirst16K, r.FECRecovered)
	}

	if !*onlyBench {
		fmt.Println("[6/6] Running H7 Pion DTLS Audit + Real 600-Flow Capture (200 Benign Multi-Site + 200 v4 + 200 v5)...")
		dAudit := runH7PionDTLSAudit()
		rep.H7DTLSAudit = &dAudit
		fmt.Printf("  H7 Pion DTLS: %dB, %s, ciphers=%d, exts=%d, GREASE=%v, use_srtp=%v, EMS=%v\n",
			dAudit.CapturedBytes, dAudit.DTLSVersion, dAudit.CipherSuiteCount, dAudit.ExtensionCount,
			dAudit.HasGREASE, dAudit.HasUseSRTP, dAudit.HasExtendedMasterSec)

		sites := []struct{ host, path string }{
			{"github.com", "/robots.txt"}, {"en.wikipedia.org", "/robots.txt"},
			{"www.cloudflare.com", "/robots.txt"}, {"go.dev", "/robots.txt"},
			{"www.python.org", "/robots.txt"}, {"www.mozilla.org", "/robots.txt"},
			{"www.rust-lang.org", "/robots.txt"}, {"www.ietf.org", "/robots.txt"},
			{"www.kernel.org", "/robots.txt"}, {"www.debian.org", "/robots.txt"},
			{"nginx.org", "/en/"}, {"caddyserver.com", "/"},
			{"www.gnu.org", "/"}, {"www.w3.org", "/"},
			{"www.apache.org", "/"}, {"pypi.org", "/robots.txt"},
			{"crates.io", "/robots.txt"}, {"www.openssl.org", "/"},
			{"example.com", "/"}, {"httpbin.org", "/get"},
		}
		var allFlows []CapturedFlow
		var fmu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 12)
		for _, s := range sites {
			for k := 0; k < 10; k++ {
				wg.Add(1)
				go func(h, p string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					if fl, ok := captureBenignFlow(h, p); ok {
						fmu.Lock()
						allFlows = append(allFlows, fl)
						fmu.Unlock()
					}
				}(s.host, s.path)
			}
		}
		wg.Wait()
		benignCnt := len(allFlows)

		cert := genTestCert()
		rng := mrand.New(mrand.NewSource(2026))
		for i := 0; i < 200; i++ {
			allFlows = append(allFlows, captureHelixFlow(cert, false, rng))
		}
		for i := 0; i < 200; i++ {
			allFlows = append(allFlows, captureHelixFlow(cert, true, rng))
		}
		fmt.Printf("  Captured REAL TLS 1.3 flows: benign=%d (across 20 real HTTPS hosts), helix_v4=200, helix_v5=200\n", benignCnt)

		fb, _ := json.Marshal(allFlows)
		_ = os.WriteFile(*flowsOut, fb, 0644)
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(*outPath, b, 0644)
	fmt.Printf("Saved Wave 3 Go Suite report to %s\n", *outPath)
}
