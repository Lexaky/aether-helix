package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/reality"
)

type ProbeOutcome struct {
	Target          string        `json:"target"`
	BytesSent       int           `json:"bytes_sent"`
	BytesRecv       int           `json:"bytes_recv"`
	FirstByteMs     float64       `json:"first_byte_ms"`
	CloseMs         float64       `json:"close_ms"`
	CloseKind       string        `json:"close_kind"` // "fin_eof", "tcp_rst", "timeout", "dial_err", "write_err"
	ErrDetail       string        `json:"err_detail,omitempty"`
	FirstBytesHex   string        `json:"first_bytes_hex,omitempty"`
	FirstBytesASCII string        `json:"first_bytes_ascii,omitempty"`
	Alerts          []TLSAlertLog `json:"alerts,omitempty"`
	ServerHelloJA4S string        `json:"server_hello_ja4s,omitempty"`
	ServerHelloLen  int           `json:"server_hello_len,omitempty"`
	SHCipher        string        `json:"sh_cipher,omitempty"`
	SHGroup         string        `json:"sh_group,omitempty"`
	HasCCS          bool          `json:"has_ccs"`
	FlightAppLens   []int         `json:"flight_app_lens,omitempty"`
}

type ProbeComparison struct {
	ProbeID     string       `json:"probe_id"`
	Description string       `json:"description"`
	HelixServer ProbeOutcome `json:"helix_server"`
	RealDonor   ProbeOutcome `json:"real_donor"`
	DiffNotes   []string     `json:"diff_notes"`
}

type BurstSummary struct {
	Target      string         `json:"target"`
	TotalConns  int            `json:"total_conns"`
	SuccessSH   int            `json:"success_sh"`
	Errors      int            `json:"errors"`
	InstantDrop int            `json:"instant_drop"`
	CloseKinds  map[string]int `json:"close_kinds"`
	LatMsMin    float64        `json:"lat_ms_min"`
	LatMsP50    float64        `json:"lat_ms_p50"`
	LatMsP95    float64        `json:"lat_ms_p95"`
	LatMsMax    float64        `json:"lat_ms_max"`
	First4Mean  float64        `json:"first_4_mean_ms"`
	RestMean    float64        `json:"rest_mean_ms"`
	AllLatMs    []float64      `json:"all_lat_ms"`
}

type ProbeSuiteResult struct {
	SuiteName     string            `json:"suite_name"`
	DonorAddr     string            `json:"donor_addr"`
	Probes        []ProbeComparison `json:"probes"`
	Burst20Helix  BurstSummary      `json:"burst20_helix"`
	Burst20Donor  BurstSummary      `json:"burst20_donor"`
	Burst70Helix  *BurstSummary     `json:"burst70_helix_local,omitempty"`
	Burst70Donor  *BurstSummary     `json:"burst70_donor_local,omitempty"`
}

type ActiveProbingReport struct {
	Timestamp string             `json:"timestamp"`
	Suites    []ProbeSuiteResult `json:"suites"`
}

func asciiPreview(b []byte, maxN int) string {
	if len(b) > maxN {
		b = b[:maxN]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func classifyNetErr(err error) string {
	if err == nil {
		return "none"
	}
	if err == io.EOF {
		return "fin_eof"
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "timeout"
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "forcibly closed") || strings.Contains(s, "connection reset") || strings.Contains(s, "rst") {
		return "tcp_rst"
	}
	return "other_err"
}

func parseOutcomeTLS(buf []byte, out *ProbeOutcome) {
	pos := 0
	for pos+5 <= len(buf) {
		rtype := buf[pos]
		if rtype < 0x14 || rtype > 0x17 || buf[pos+1] != 0x03 {
			break
		}
		rlen := int(binary.BigEndian.Uint16(buf[pos+3 : pos+5]))
		if pos+5+rlen > len(buf) {
			break
		}
		rec := buf[pos : pos+5+rlen]
		pay := rec[5:]
		switch rtype {
		case 0x14:
			out.HasCCS = true
		case 0x15:
			if len(pay) >= 2 {
				out.Alerts = append(out.Alerts, TLSAlertLog{Dir: "s2c", Level: pay[0], Desc: pay[1]})
			}
		case 0x16:
			if sh := ParseServerHelloFull(rec); sh != nil && out.ServerHelloJA4S == "" {
				out.ServerHelloJA4S = sh.JA4S
				out.ServerHelloLen = sh.RecordLen
				out.SHCipher = sh.CipherSuite
				out.SHGroup = sh.SelectedGroup
			}
		case 0x17:
			out.FlightAppLens = append(out.FlightAppLens, rlen)
		}
		pos += 5 + rlen
	}
}

func runRawProbe(addr string, sendFn func(c net.Conn) (int, error), readWait time.Duration) ProbeOutcome {
	out := ProbeOutcome{Target: addr}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		out.CloseKind = "dial_err"
		out.ErrDetail = err.Error()
		out.CloseMs = float64(time.Since(t0).Microseconds()) / 1000.0
		return out
	}
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tSend := time.Now()
	sent, werr := sendFn(c)
	out.BytesSent = sent
	if werr != nil {
		out.CloseKind = "write_err"
		out.ErrDetail = werr.Error()
		out.CloseMs = float64(time.Since(tSend).Microseconds()) / 1000.0
		return out
	}

	_ = c.SetReadDeadline(time.Now().Add(readWait))
	var resp []byte
	tmp := make([]byte, 16384)
	for {
		n, rerr := c.Read(tmp)
		if n > 0 {
			if len(resp) == 0 {
				out.FirstByteMs = float64(time.Since(tSend).Microseconds()) / 1000.0
			}
			resp = append(resp, tmp[:n]...)
			// If we received TLS ServerHello+flight or HTTP response, wait a short window for server close/extra records
			_ = c.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
		}
		if rerr != nil {
			out.CloseMs = float64(time.Since(tSend).Microseconds()) / 1000.0
			out.CloseKind = classifyNetErr(rerr)
			if rerr != io.EOF {
				out.ErrDetail = rerr.Error()
			}
			break
		}
	}
	out.BytesRecv = len(resp)
	if len(resp) > 0 {
		out.FirstBytesHex = firstHex(resp, 32)
		out.FirstBytesASCII = asciiPreview(resp, 64)
		parseOutcomeTLS(resp, &out)
	}
	return out
}

func buildRawClientHello(sni string, psk string, withAuth bool, direct bool, tls12Only bool) ([]byte, error) {
	cc := &bufCaptureConn{}
	if tls12Only {
		tc := tls.Client(cc, &tls.Config{
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		return cc.written, nil
	}
	spec, _, err := reality.ChooseClientHelloSpec(reality.OSProfileDesktop)
	if err != nil {
		return nil, err
	}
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
	if withAuth {
		var sid [32]byte
		if direct {
			sid = reality.GenerateDirectSessionID(psk)
		} else {
			sid = reality.GenerateSessionID(psk)
		}
		uconn.HandshakeState.Hello.SessionId = append([]byte(nil), sid[:]...)
	}
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, err
	}
	_ = uconn.Handshake()
	return cc.written, nil
}

// corruptKeyShareInCH mutates the X25519 / X25519MLKEM768 key_share inside a raw TLS 0x16 ClientHello record.
// mode="zero" sets key bytes to all-zeros (low-order Curve25519 point); mode="badlen" corrupts key_share length field.
func corruptKeyShareInCH(raw []byte, mode string) []byte {
	out := append([]byte(nil), raw...)
	if len(out) < 5+4+2+32+1 || out[0] != 0x16 {
		return out
	}
	hs := out[5:]
	pos := 4 + 2 + 32
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return out
	}
	pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	if pos+1 > len(hs) {
		return out
	}
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return out
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		extsEnd = len(hs)
	}
	for pos+4 <= extsEnd {
		et := binary.BigEndian.Uint16(hs[pos : pos+2])
		el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		es := pos + 4
		ee := es + el
		if ee > extsEnd {
			break
		}
		if et == 0x0033 && el >= 6 {
			kl := int(binary.BigEndian.Uint16(hs[es : es+2]))
			kp := es + 2
			ke := kp + kl
			if ke > ee {
				ke = ee
			}
			for kp+4 <= ke {
				g := binary.BigEndian.Uint16(hs[kp : kp+2])
				gl := int(binary.BigEndian.Uint16(hs[kp+2 : kp+4]))
				if kp+4+gl > ke {
					break
				}
				if mode == "zero" {
					if g == uint16(tls.X25519) && gl == 32 {
						clear(hs[kp+4 : kp+4+32])
					} else if g == uint16(tls.X25519MLKEM768) && gl == 1216 {
						// Corrupt BOTH ML-KEM-768 EK (set bytes to 0xFF -> invalid mod q >= 3329!) and X25519 tail to 0x00!
						for i := 0; i < 1184; i++ {
							hs[kp+4+i] = 0xFF
						}
						clear(hs[kp+4+1184 : kp+4+1216])
					}
				} else if mode == "badlen" {
					if g == uint16(tls.X25519) || g == uint16(tls.X25519MLKEM768) {
						binary.BigEndian.PutUint16(hs[kp+2:kp+4], uint16(gl+7)) // corrupt inner key_exchange length!
						break
					}
				}
				kp += 4 + gl
			}
		}
		pos = ee
	}
	return out
}

func diffOutcomes(h, d ProbeOutcome) []string {
	var diffs []string
	if h.CloseKind != d.CloseKind {
		diffs = append(diffs, fmt.Sprintf("close_kind mismatch: helix=%s vs donor=%s", h.CloseKind, d.CloseKind))
	}
	if fmt.Sprintf("%v", h.Alerts) != fmt.Sprintf("%v", d.Alerts) {
		diffs = append(diffs, fmt.Sprintf("alerts mismatch: helix=%v vs donor=%v", h.Alerts, d.Alerts))
	}
	if h.ServerHelloJA4S != d.ServerHelloJA4S {
		diffs = append(diffs, fmt.Sprintf("JA4S mismatch: helix=%q vs donor=%q", h.ServerHelloJA4S, d.ServerHelloJA4S))
	}
	if h.ServerHelloLen != d.ServerHelloLen {
		diffs = append(diffs, fmt.Sprintf("ServerHello len mismatch: helix=%dB vs donor=%dB", h.ServerHelloLen, d.ServerHelloLen))
	}
	if h.SHCipher != d.SHCipher {
		diffs = append(diffs, fmt.Sprintf("CipherSuite mismatch: helix=%s vs donor=%s", h.SHCipher, d.SHCipher))
	}
	if h.SHGroup != d.SHGroup {
		diffs = append(diffs, fmt.Sprintf("KeyShare group mismatch: helix=%s vs donor=%s", h.SHGroup, d.SHGroup))
	}
	if h.HasCCS != d.HasCCS {
		diffs = append(diffs, fmt.Sprintf("CCS(0x14) mismatch: helix=%v vs donor=%v", h.HasCCS, d.HasCCS))
	}
	if fmt.Sprintf("%v", h.FlightAppLens) != fmt.Sprintf("%v", d.FlightAppLens) {
		diffs = append(diffs, fmt.Sprintf("ServerFlight 0x17 lens mismatch: helix=%v vs donor=%v", h.FlightAppLens, d.FlightAppLens))
	}
	if (h.BytesRecv == 0) != (d.BytesRecv == 0) {
		diffs = append(diffs, fmt.Sprintf("response presence mismatch: helix=%dB vs donor=%dB", h.BytesRecv, d.BytesRecv))
	}
	if h.FirstByteMs > 0 && d.FirstByteMs > 0 {
		delta := h.FirstByteMs - d.FirstByteMs
		if delta > 100 || delta < -100 {
			diffs = append(diffs, fmt.Sprintf("first_byte_ms delta=%.1fms (helix=%.1fms vs donor=%.1fms)", delta, h.FirstByteMs, d.FirstByteMs))
		}
	}
	closeDelta := h.CloseMs - d.CloseMs
	if closeDelta > 500 || closeDelta < -500 {
		diffs = append(diffs, fmt.Sprintf("close_ms delta=%.1fms (helix=%.1fms vs donor=%.1fms)", closeDelta, h.CloseMs, d.CloseMs))
	}
	return diffs
}

func runBurstProbe(target, sni string, n int) BurstSummary {
	sum := BurstSummary{
		Target:     target,
		TotalConns: n,
		CloseKinds: map[string]int{},
	}
	ch, _ := buildRawClientHello(sni, "", false, false, false)

	type res struct {
		idx int
		out ProbeOutcome
	}
	chRes := make(chan res, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			out := runRawProbe(target, func(c net.Conn) (int, error) {
				return c.Write(ch)
			}, 4*time.Second)
			chRes <- res{idx: idx, out: out}
		}(i)
	}
	wg.Wait()
	close(chRes)

	ordered := make([]ProbeOutcome, n)
	for r := range chRes {
		ordered[r.idx] = r.out
	}

	var lats []float64
	var first4Sum, restSum float64
	var first4Cnt, restCnt int
	for i, o := range ordered {
		sum.CloseKinds[o.CloseKind]++
		if o.ServerHelloJA4S != "" {
			sum.SuccessSH++
			lats = append(lats, o.FirstByteMs)
			if i < 4 {
				first4Sum += o.FirstByteMs
				first4Cnt++
			} else {
				restSum += o.FirstByteMs
				restCnt++
			}
		} else {
			sum.Errors++
			if o.BytesRecv == 0 && o.CloseMs < 50 {
				sum.InstantDrop++
			}
		}
	}
	sum.AllLatMs = append([]float64(nil), lats...)
	if len(lats) > 0 {
		sort.Float64s(lats)
		sum.LatMsMin = lats[0]
		sum.LatMsMax = lats[len(lats)-1]
		sum.LatMsP50 = lats[len(lats)/2]
		sum.LatMsP95 = lats[int(float64(len(lats)-1)*0.95)]
	}
	if first4Cnt > 0 {
		sum.First4Mean = first4Sum / float64(first4Cnt)
	}
	if restCnt > 0 {
		sum.RestMean = restSum / float64(restCnt)
	}
	return sum
}

func startLocalTLS13Donor(sni string) (string, func(), error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Local TLS1.3 Donor OK</body></html>"))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	tln := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	go func() { _ = srv.Serve(tln) }()
	return rawLn.Addr().String(), func() { _ = srv.Close(); _ = tln.Close() }, nil
}

func runOneProbeSuite(suiteName, donorAddr, sni, outDir string, runLocal70 bool) (ProbeSuiteResult, error) {
	log.Printf("[ActiveProbes] Running suite %s (donor=%s, sni=%s)", suiteName, donorAddr, sni)
	res := ProbeSuiteResult{SuiteName: suiteName, DonorAddr: donorAddr}

	port, err := freeTCPPort()
	if err != nil {
		return res, err
	}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	psk := "dpi-adversary-probe-psk-2026-v72!"

	srv, err := core.StartServer(core.ServerConfig{
		TCPPort:             port,
		PSK:                 psk,
		ServerStaticSeed:    seed,
		IdentityKeyPath:     filepath.Join(outDir, "key_probe_"+suiteName),
		SNI:                 sni,
		RealityDonor:        donorAddr,
		StealthProfile:      core.StealthBalanced,
		AllowPrivateForTest: true,
	})
	if err != nil {
		return res, err
	}
	defer srv.Close()

	// Wait briefly for donor warm pool
	time.Sleep(500 * time.Millisecond)
	helixAddr := fmt.Sprintf("127.0.0.1:%d", port)

	addProbe := func(id, desc string, sendHelix, sendDonor func(net.Conn) (int, error), wait time.Duration) {
		hOut := runRawProbe(helixAddr, sendHelix, wait)
		dOut := runRawProbe(donorAddr, sendDonor, wait)
		diffs := diffOutcomes(hOut, dOut)
		log.Printf("  [Probe %s] helix=(%dB, %.1fms/%.1fms, %s, alerts=%v, ja4s=%s) vs donor=(%dB, %.1fms/%.1fms, %s, alerts=%v, ja4s=%s) | diffs=%d",
			id, hOut.BytesRecv, hOut.FirstByteMs, hOut.CloseMs, hOut.CloseKind, hOut.Alerts, hOut.ServerHelloJA4S,
			dOut.BytesRecv, dOut.FirstByteMs, dOut.CloseMs, dOut.CloseKind, dOut.Alerts, dOut.ServerHelloJA4S, len(diffs))
		res.Probes = append(res.Probes, ProbeComparison{
			ProbeID:     id,
			Description: desc,
			HelixServer: hOut,
			RealDonor:   dOut,
			DiffNotes:   diffs,
		})
	}

	// Probe 1: HTTP/1.1 GET on TLS port
	httpGet := []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", sni))
	addProbe("P01_http1_get", "HTTP/1.1 plaintext GET on TLS port",
		func(c net.Conn) (int, error) { return c.Write(httpGet) },
		func(c net.Conn) (int, error) { return c.Write(httpGet) }, 3*time.Second)

	// Probe 2: TLS 1.2 ClientHello
	ch12, _ := buildRawClientHello(sni, psk, false, false, true)
	addProbe("P02_tls12_ch", "TLS 1.2 ClientHello",
		func(c net.Conn) (int, error) { return c.Write(ch12) },
		func(c net.Conn) (int, error) { return c.Write(ch12) }, 3*time.Second)

	// Probe 3: Truncated ClientHello (valid 0x16 header claiming 512B, sends only 100B and waits!)
	chFull, _ := buildRawClientHello(sni, psk, false, false, false)
	trunc := make([]byte, 105)
	copy(trunc, chFull[:min(len(chFull), 105)])
	binary.BigEndian.PutUint16(trunc[3:5], 512)
	addProbe("P03_truncated_ch", "Truncated TLS 1.3 ClientHello (header=512B, sent=100B, wait 6.5s)",
		func(c net.Conn) (int, error) { return c.Write(trunc) },
		func(c net.Conn) (int, error) { return c.Write(trunc) }, 6500*time.Millisecond)

	// Probe 4: Replayed valid SessionID (CCS'24 replay probe!)
	// First send valid ClientHello once to Helix Server (auth), then replay EXACT bytes to Helix Server (replay->fallback) vs Donor!
	authCH, _ := buildRawClientHello(sni, psk, true, true, false)
	firstAuthOut := runRawProbe(helixAddr, func(c net.Conn) (int, error) { return c.Write(authCH) }, 2500*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	replayOut := runRawProbe(helixAddr, func(c net.Conn) (int, error) { return c.Write(authCH) }, 2500*time.Millisecond)
	donorReplayOut := runRawProbe(donorAddr, func(c net.Conn) (int, error) { return c.Write(authCH) }, 2500*time.Millisecond)
	replayDiffs := diffOutcomes(replayOut, donorReplayOut)
	// ALSO record diff between 1st-attempt (AUTH) vs 2nd-attempt (REPLAY->FALLBACK) on the SAME Helix Server!
	authVsReplay := diffOutcomes(firstAuthOut, replayOut)
	for _, d := range authVsReplay {
		replayDiffs = append(replayDiffs, "AUTH_vs_REPLAY_ORACLE: "+d)
	}
	res.Probes = append(res.Probes, ProbeComparison{
		ProbeID:     "P04a_first_valid_sid_vs_replay",
		Description: "CCS'24 Replay Oracle: 1st send (Auth) vs 2nd send (Replayed SID -> Fallback) on Helix Server",
		HelixServer: firstAuthOut,
		RealDonor:   replayOut,
		DiffNotes:   authVsReplay,
	})
	res.Probes = append(res.Probes, ProbeComparison{
		ProbeID:     "P04b_replayed_sid_vs_donor",
		Description: "Replayed valid SessionID on Helix Server vs Real Donor",
		HelixServer: replayOut,
		RealDonor:   donorReplayOut,
		DiffNotes:   replayDiffs,
	})

	// Probe 5a: Valid SessionID + zeroed X25519/corrupt ML-KEM-768 keyshare
	ch5aRaw, _ := buildRawClientHello(sni, psk, true, true, false)
	ch5a := corruptKeyShareInCH(ch5aRaw, "zero")
	addProbe("P05a_valid_sid_zero_keyshare", "Valid Reality SessionID + corrupted/zero X25519 & invalid ML-KEM-768 keyshare",
		func(c net.Conn) (int, error) { return c.Write(ch5a) },
		func(c net.Conn) (int, error) { return c.Write(ch5a) }, 3*time.Second)

	// Probe 5b: Valid SessionID + corrupted keyshare length (decode_error)
	ch5bRaw, _ := buildRawClientHello(sni, psk, true, true, false)
	ch5b := corruptKeyShareInCH(ch5bRaw, "badlen")
	addProbe("P05b_valid_sid_badlen_keyshare", "Valid Reality SessionID + malformed key_share length field",
		func(c net.Conn) (int, error) { return c.Write(ch5b) },
		func(c net.Conn) (int, error) { return c.Write(ch5b) }, 3*time.Second)

	// Probe 6: Valid SessionID + wrong SNI
	ch6, _ := buildRawClientHello("wrong-probe-host.invalid", psk, true, true, false)
	addProbe("P06_valid_sid_wrong_sni", "Valid Reality SessionID + wrong SNI (wrong-probe-host.invalid)",
		func(c net.Conn) (int, error) { return c.Write(ch6) },
		func(c net.Conn) (int, error) { return c.Write(ch6) }, 3*time.Second)

	// Probe 7: Random garbage bytes (64 bytes, first byte != 0x16)
	garbage := make([]byte, 64)
	_, _ = rand.Read(garbage)
	if garbage[0] == 0x16 {
		garbage[0] = 0x99
	}
	addProbe("P07_random_garbage_64b", "64 random non-TLS garbage bytes",
		func(c net.Conn) (int, error) { return c.Write(garbage) },
		func(c net.Conn) (int, error) { return c.Write(garbage) }, 3*time.Second)

	// Probe 8: Slowloris 1B/100ms trickle (15 bytes of non-TLS/TLS prefix)
	trickleBytes := []byte("GET / HTTP/1.1\r")
	trickleSend := func(c net.Conn) (int, error) {
		tot := 0
		for _, b := range trickleBytes {
			n, err := c.Write([]byte{b})
			tot += n
			if err != nil {
				return tot, err
			}
			time.Sleep(100 * time.Millisecond)
		}
		return tot, nil
	}
	addProbe("P08_slowloris_1b_100ms", "Slowloris 1B/100ms trickle (15B HTTP prefix over 1.5s)",
		trickleSend, trickleSend, 5*time.Second)

	// Probe 8b: Slowloris 3-byte TLS header stall (< 5 bytes -> tests readClientHelloRecords 5s timeout!)
	short3 := []byte{0x16, 0x03, 0x01}
	addProbe("P08b_short_3byte_stall", "3-byte partial TLS header stall (tests readClientHelloRecords 5s io.ReadFull block)",
		func(c net.Conn) (int, error) { return c.Write(short3) },
		func(c net.Conn) (int, error) { return c.Write(short3) }, 6500*time.Millisecond)

	// Probe 9a: Mid-handshake FIN (send ClientHello then CloseWrite)
	ch9, _ := buildRawClientHello(sni, psk, false, false, false)
	sendFin := func(c net.Conn) (int, error) {
		n, err := c.Write(ch9)
		if err != nil {
			return n, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		return n, nil
	}
	addProbe("P09a_mid_handshake_fin", "Send unauth ClientHello then immediate TCP FIN (CloseWrite)",
		sendFin, sendFin, 3*time.Second)

	// Probe 9b: Mid-handshake Auth FIN (send AUTH ClientHello then CloseWrite)
	ch9Auth, _ := buildRawClientHello(sni, psk, true, true, false)
	sendAuthFin := func(c net.Conn) (int, error) {
		n, err := c.Write(ch9Auth)
		if err != nil {
			return n, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		return n, nil
	}
	addProbe("P09b_mid_handshake_auth_fin", "Send AUTH ClientHello then immediate TCP FIN (CloseWrite)",
		sendAuthFin, sendAuthFin, 3*time.Second)

	// Probe 10: Rapid 20-connection probe burst
	log.Printf("  [Probe P10] Running rapid 20-connection burst against Helix & Donor...")
	res.Burst20Helix = runBurstProbe(helixAddr, sni, 20)
	res.Burst20Donor = runBurstProbe(donorAddr, sni, 20)
	log.Printf("  [Probe P10] Helix: ok=%d/%d p50=%.1fms p95=%.1fms first4=%.1fms rest=%.1fms | Donor: ok=%d/%d p50=%.1fms p95=%.1fms",
		res.Burst20Helix.SuccessSH, res.Burst20Helix.TotalConns, res.Burst20Helix.LatMsP50, res.Burst20Helix.LatMsP95,
		res.Burst20Helix.First4Mean, res.Burst20Helix.RestMean,
		res.Burst20Donor.SuccessSH, res.Burst20Donor.TotalConns, res.Burst20Donor.LatMsP50, res.Burst20Donor.LatMsP95)

	// Optional local-only 70-connection concurrency test (tests fallbackSem=64 drop cliff purely on localhost!)
	if runLocal70 {
		log.Printf("  [Probe P10b_local70] Testing 70 concurrent slow connections against local Helix fallbackSem=64...")
		// Hold 64 slow connections open for 800ms while launching 70 total -> see instant TCP drops!
		b70H := runConcurrentDropTest(helixAddr, sni, 70)
		b70D := runConcurrentDropTest(donorAddr, sni, 70)
		res.Burst70Helix = &b70H
		res.Burst70Donor = &b70D
		log.Printf("  [Probe P10b_local70] Helix: ok=%d/70 instantDrop=%d | Donor: ok=%d/70 instantDrop=%d",
			b70H.SuccessSH, b70H.InstantDrop, b70D.SuccessSH, b70D.InstantDrop)
	}

	return res, nil
}

func runConcurrentDropTest(target, sni string, n int) BurstSummary {
	sum := BurstSummary{Target: target, TotalConns: n, CloseKinds: map[string]int{}}
	ch, _ := buildRawClientHello(sni, "", false, false, false)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var lats []float64

	// Launch n connections simultaneously that send non-TLS 5B and keep open 500ms so fallbackSem=64 saturates!
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", target, 3*time.Second)
			if err != nil {
				mu.Lock()
				sum.Errors++
				sum.CloseKinds["dial_err"]++
				mu.Unlock()
				return
			}
			defer c.Close()
			if idx < 66 {
				// First 66 send 5B non-TLS and hold socket open for 600ms to occupy fallbackSem slots
				_, _ = c.Write([]byte("HELLO"))
				_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
				buf := make([]byte, 256)
				rn, rerr := c.Read(buf)
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				mu.Lock()
				ck := classifyNetErr(rerr)
				sum.CloseKinds[ck]++
				if rn == 0 && (ck == "fin_eof" || ck == "tcp_rst") && ms < 80 {
					sum.InstantDrop++
					sum.Errors++
				} else {
					sum.SuccessSH++
					lats = append(lats, ms)
				}
				mu.Unlock()
				return
			}
			// Remaining 4 try a real ClientHello while 66 slots are held!
			time.Sleep(150 * time.Millisecond)
			tSend := time.Now()
			_, _ = c.Write(ch)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4096)
			rn, rerr := c.Read(buf)
			ms := float64(time.Since(tSend).Microseconds()) / 1000.0
			mu.Lock()
			if rn > 0 && bytes.HasPrefix(buf[:rn], []byte{0x16, 0x03}) {
				sum.SuccessSH++
				lats = append(lats, ms)
				sum.CloseKinds["got_sh"]++
			} else {
				sum.Errors++
				ck := classifyNetErr(rerr)
				sum.CloseKinds[ck]++
				if rn == 0 && ms < 80 {
					sum.InstantDrop++
				}
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if len(lats) > 0 {
		sort.Float64s(lats)
		sum.LatMsMin = lats[0]
		sum.LatMsP50 = lats[len(lats)/2]
		sum.LatMsMax = lats[len(lats)-1]
	}
	return sum
}

func runActiveProbes(outDir string) error {
	rep := ActiveProbingReport{Timestamp: time.Now().Format(time.RFC3339)}

	// Suite A1: NEW Default Donor en.wikipedia.org:443
	sWiki, err := runOneProbeSuite("live_wikipedia_default_donor", "en.wikipedia.org:443", "en.wikipedia.org", outDir, false)
	if err != nil {
		log.Printf("[ActiveProbes] wikipedia suite err: %v", err)
	} else {
		rep.Suites = append(rep.Suites, sWiki)
	}

	// Suite A2: Legacy production donor www.microsoft.com:443
	sLive, err := runOneProbeSuite("live_microsoft_donor", "www.microsoft.com:443", "www.microsoft.com", outDir, false)
	if err != nil {
		return err
	}
	rep.Suites = append(rep.Suites, sLive)

	// Suite B: Controlled zero-jitter local TLS 1.3 donor (+ 70-conn fallbackSem drop test!)
	localAddr, stopLocal, err := startLocalTLS13Donor("local-donor.test")
	if err != nil {
		return err
	}
	defer stopLocal()
	sLocal, err := runOneProbeSuite("local_tls13_donor", localAddr, "local-donor.test", outDir, true)
	if err != nil {
		return err
	}
	rep.Suites = append(rep.Suites, sLocal)

	outPath := filepath.Join(outDir, "active_probes.json")
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outPath, b, 0644); err != nil {
		return err
	}
	log.Printf("[ActiveProbes] Saved -> %s", outPath)
	return nil
}
