package reality

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"proto-lab/pkg/aether/netutil"
)

// =============================================================================
// R8: Multi-Stack TLSident / Reality Parity Matrix Harness (arXiv:2612.18289)
//
// Deterministically verifies Reality Listener handshake & active-probing parity
// across distinct TLS 1.3 server stack configurations (PQ ECDSA, PQ RSA-2048,
// classical X25519/nginx, classical P-256/edge, plus automatic demotion of
// parity-incompatible non-0x1301 donors).
// =============================================================================

// TLSidentStackResult captures all parity, active-probing, and latency checks for one stack profile.
type TLSidentStackResult struct {
	StackName             string  `json:"stack_name"`
	SNI                   string  `json:"sni"`
	ParityExpected        bool    `json:"parity_expected"`
	ParityCompatible      bool    `json:"parity_compatible"`
	DemotedAutomatically  bool    `json:"demoted_automatically,omitempty"`
	DonorJA4S             string  `json:"donor_ja4s"`
	FallbackJA4S          string  `json:"fallback_ja4s"`
	AuthJA4S              string  `json:"auth_ja4s"`
	JA4SMatch             bool    `json:"ja4s_match"`
	DonorServerHelloLen   int     `json:"donor_server_hello_len"`
	FallbackServerHelloLen int    `json:"fallback_server_hello_len"`
	AuthServerHelloLen    int     `json:"auth_server_hello_len"`
	ServerHelloLenDiff    int     `json:"server_hello_len_diff"`
	ReplaySplicedCleanly  bool    `json:"replay_spliced_cleanly"`
	MalformedProbesPassed int     `json:"malformed_probes_passed"`
	MalformedProbesTotal  int     `json:"malformed_probes_total"`
	LocalTLSAlerts        int     `json:"local_tls_alerts"`
	AuthHandshakeMs       float64 `json:"auth_handshake_ms"`
	FallbackHandshakeMs   float64 `json:"fallback_handshake_ms"`
	Passed                bool    `json:"passed"`
	Error                 string  `json:"error,omitempty"`
}

// TLSidentMatrixReport is the reproducible JSON output consumed by tools/ci_stealth_gate.py.
type TLSidentMatrixReport struct {
	SpecVersion           string                `json:"spec_version"`
	GeneratedAtUTC        string                `json:"generated_at_utc"`
	Mode                  string                `json:"mode"` // "deterministic_offline" | "live_donor_pool"
	TotalStacks           int                   `json:"total_stacks"`
	PassedStacks          int                   `json:"passed_stacks"`
	GoroutineDeltaAfter50 int                   `json:"goroutine_delta_after_50_probes"`
	AllPassed             bool                  `json:"all_passed"`
	Stacks                []TLSidentStackResult `json:"stacks"`
}

type mockTLSStackSpec struct {
	Name        string
	SNI         string
	UseRSA      bool
	Curves      []tls.CurveID
	ForceCipher uint16 // 0 = default Go 1.3 (0x1301 for AES-GCM capable clients); non-zero = synthetic non-parity ServerHello
}

func generateMockStackCert(sni string, useRSA bool) (tls.Certificate, error) {
	var priv any
	var pub any
	if useRSA {
		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv, pub = rk, &rk.PublicKey
	} else {
		ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv, pub = ek, &ek.PublicKey
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// startMockTLSStackDonor spins up a local TLS 1.3 donor matching spec (or a non-0x1301 synthetic donor).
func startMockTLSStackDonor(ctx context.Context, spec mockTLSStackSpec) (string, func(), error) {
	ln, err := netutil.ListenTCPNoMPTCP(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	cert, err := generateMockStackCert(spec.SNI, spec.UseRSA)
	if err != nil {
		_ = ln.Close()
		return "", nil, err
	}
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2", "http/1.1"},
		CurvePreferences: spec.Curves,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if spec.ForceCipher != 0 {
					// Emit a minimal RFC 8446 ServerHello advertising spec.ForceCipher (e.g. 0x1303 ChaCha20)
					// + 1 coalesced AppData record so ProbeDonorProfile deterministically marks it non-parity!
					tmp := make([]byte, 4096)
					_, _ = conn.Read(tmp)
					sh := buildSyntheticServerHello(spec.ForceCipher, tls.X25519)
					appRec := make([]byte, 5+120)
					appRec[0] = 0x17
					appRec[1] = 0x03
					appRec[2] = 0x03
					binary.BigEndian.PutUint16(appRec[3:5], 120)
					_, _ = conn.Write(append(sh, appRec...))
					return
				}
				tc := tls.Server(conn, tlsCfg)
				if err := tc.Handshake(); err == nil {
					buf := make([]byte, 256)
					_ = tc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					_, _ = tc.Read(buf)
				}
			}(c)
		}
	}()

	stop := func() {
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), stop, nil
}

func buildSyntheticServerHello(cipherSuite uint16, group tls.CurveID) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(tls.VersionTLS12))
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	body.WriteByte(32)
	body.Write(make([]byte, 32))
	_ = binary.Write(&body, binary.BigEndian, cipherSuite)
	body.WriteByte(0x00)
	// Extensions: supported_versions (0x002b -> 0x0304) + key_share (0x0033 -> X25519 32B)
	var exts bytes.Buffer
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(4+32))
	_ = binary.Write(&exts, binary.BigEndian, uint16(group))
	_ = binary.Write(&exts, binary.BigEndian, uint16(32))
	exts.Write(make([]byte, 32))
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x02
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// tapServerHelloOnce runs a single Chrome-133 uTLS handshake against addr (optionally authenticated via DialDirectWithOptions)
// and captures ServerHelloInfo, JA4S, local TLS alerts (0x15), and handshake duration.
func tapHandshakeJA4S(ctx context.Context, addr, sni, psk string, authed bool, dOpts DialOptions) (info ServerHelloInfo, ja4s string, alerts int, hsMs float64, capturedCH []byte, err error) {
	t0 := time.Now()
	var capturedMu sync.Mutex
	var chBytes []byte
	var shInfo ServerHelloInfo
	var hasSH bool
	var alertCount int

	wrapTap := func(c net.Conn) net.Conn {
		return &matrixTapConn{
			Conn: c,
			onWrite: func(b []byte) {
				capturedMu.Lock()
				if len(chBytes) == 0 && len(b) > 5 && b[0] == 0x16 {
					chBytes = append([]byte(nil), b...)
				}
				capturedMu.Unlock()
			},
			onRecord: func(rtype byte, raw []byte) {
				capturedMu.Lock()
				if rtype == 0x15 {
					alertCount++
				} else if rtype == 0x16 && !hasSH {
					if parsed, ok := ParseServerHelloRecord(raw); ok {
						shInfo = parsed
						hasSH = true
					}
				}
				capturedMu.Unlock()
			},
		}
	}

	if authed {
		dOpts.DialContext = func(dctx context.Context, network, address string) (net.Conn, error) {
			raw, derr := netutil.NewNoMPTCPDialer(2*time.Second).DialContext(dctx, network, address)
			if derr != nil {
				return nil, derr
			}
			return wrapTap(raw), nil
		}
		conn, derr := DialRealityWithOptions(ctx, addr, sni, psk, true, dOpts)
		hsMs = float64(time.Since(t0).Microseconds()) / 1000.0
		if derr != nil {
			return ServerHelloInfo{}, "", alertCount, hsMs, nil, derr
		}
		_ = conn.Close()
	} else {
		raw, derr := netutil.NewNoMPTCPDialer(2*time.Second).DialContext(ctx, "tcp", addr)
		if derr != nil {
			return ServerHelloInfo{}, "", 0, 0, nil, derr
		}
		defer raw.Close()
		tc := wrapTap(raw)
		spec, _, serr := ChooseClientHelloSpec(OSProfileDesktop)
		if serr != nil {
			return ServerHelloInfo{}, "", 0, 0, nil, serr
		}
		uconn := utls.UClient(tc, &utls.Config{
			ServerName:                  sni,
			InsecureSkipVerify:          true,
			NextProtos:                  []string{"h2", "http/1.1"},
			DynamicRecordSizingDisabled: true,
		}, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			return ServerHelloInfo{}, "", 0, 0, nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		derr = uconn.Handshake()
		hsMs = float64(time.Since(t0).Microseconds()) / 1000.0
		if derr != nil {
			return ServerHelloInfo{}, "", alertCount, hsMs, nil, derr
		}
		_ = uconn.Close()
	}

	capturedMu.Lock()
	defer capturedMu.Unlock()
	if !hasSH {
		return ServerHelloInfo{}, "", alertCount, hsMs, chBytes, errors.New("no ServerHello observed")
	}
	return shInfo, ComputeJA4S(shInfo), alertCount, hsMs, chBytes, nil
}

type matrixTapConn struct {
	net.Conn
	onWrite  func([]byte)
	onRecord func(rtype byte, raw []byte)
	rxBuf    []byte
}

func (m *matrixTapConn) Write(p []byte) (int, error) {
	if m.onWrite != nil {
		m.onWrite(p)
	}
	return m.Conn.Write(p)
}

func (m *matrixTapConn) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if n > 0 {
		m.rxBuf = append(m.rxBuf, p[:n]...)
		for len(m.rxBuf) >= 5 {
			rlen := int(binary.BigEndian.Uint16(m.rxBuf[3:5]))
			if len(m.rxBuf) < 5+rlen {
				break
			}
			raw := append([]byte(nil), m.rxBuf[:5+rlen]...)
			if m.onRecord != nil {
				m.onRecord(raw[0], raw)
			}
			rem := len(m.rxBuf) - (5 + rlen)
			if rem == 0 {
				m.rxBuf = m.rxBuf[:0]
			} else {
				copy(m.rxBuf, m.rxBuf[5+rlen:])
				m.rxBuf = m.rxBuf[:rem]
			}
		}
	}
	return n, err
}

// RunDeterministicTLSidentMatrix executes the R8 multi-stack TLSident active-probing &
// Reality parity matrix completely offline (zero external network dependency -> flake-free CI).
func RunDeterministicTLSidentMatrix(ctx context.Context) (TLSidentMatrixReport, error) {
	specs := []mockTLSStackSpec{
		{
			Name:   "go_pq_ecdsa_0x1301",
			SNI:    "github.com",
			UseRSA: false,
			Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		},
		{
			Name:   "go_pq_rsa2048_0x1301",
			SNI:    "www.figma.com",
			UseRSA: true,
			Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		},
		{
			Name:   "nginx_openssl_classical_x25519_0x1301",
			SNI:    "www.kernel.org",
			UseRSA: false,
			Curves: []tls.CurveID{tls.X25519},
		},
		{
			Name:   "edge_classical_p256_0x1301",
			SNI:    "www.fastly.com",
			UseRSA: false,
			Curves: []tls.CurveID{tls.CurveP256},
		},
		{
			Name:        "non_parity_chacha_0x1303_demoted",
			SNI:         "nonparity.example",
			UseRSA:      false,
			Curves:      []tls.CurveID{tls.X25519},
			ForceCipher: tls.TLS_CHACHA20_POLY1305_SHA256,
		},
	}

	report := TLSidentMatrixReport{
		SpecVersion:    "Aether-Helix-v8.2.1",
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Mode:           "deterministic_offline",
		TotalStacks:    len(specs),
		AllPassed:      true,
	}

	var goodDonorAddr string
	for _, sp := range specs {
		res := TLSidentStackResult{
			StackName:      sp.Name,
			SNI:            sp.SNI,
			ParityExpected: sp.ForceCipher == 0,
		}
		donorAddr, stopDonor, err := startMockTLSStackDonor(ctx, sp)
		if err != nil {
			res.Error = fmt.Sprintf("start mock donor: %v", err)
			report.AllPassed = false
			report.Stacks = append(report.Stacks, res)
			continue
		}

		// Probe local loopback mock donor profile (allowPrivate=true strictly for offline matrix mock)
		prof, perr := ProbeDonorProfileAllowPrivate(donorAddr, sp.SNI, true)
		if perr != nil || prof == nil {
			res.Error = fmt.Sprintf("ProbeDonorProfile: %v", perr)
			stopDonor()
			report.AllPassed = false
			report.Stacks = append(report.Stacks, res)
			continue
		}
		res.DonorJA4S = prof.JA4S
		res.DonorServerHelloLen = prof.ServerHelloLen
		res.ParityCompatible = prof.IsServerParityCompatible()

		// Non-parity stack check: MUST be detected as !ParityCompatible AND auto-demoted by DonorPool!
		if sp.ForceCipher != 0 {
			liveGoodAddr, stopLiveGood, gerr := startMockTLSStackDonor(ctx, mockTLSStackSpec{
				Name:   "backup_good_0x1301",
				SNI:    "github.com",
				Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			})
			if gerr != nil {
				res.Error = fmt.Sprintf("start live backup donor: %v", gerr)
				stopDonor()
				report.AllPassed = false
				report.Stacks = append(report.Stacks, res)
				continue
			}
			pool := NewDonorPool([]string{donorAddr, liveGoodAddr}, DonorPoolOptions{AllowPrivateForTest: true})
			pickedAddr, _, _, ok := pool.ProbeAndSelectInitial(nil)
			// Also test active demotion if non-parity donor were somehow active
			pool2 := NewDonorPool([]string{donorAddr, liveGoodAddr}, DonorPoolOptions{AllowPrivateForTest: true})
			_, activeOK := pool2.ProbeActive()
			stopLiveGood()
			res.DemotedAutomatically = !res.ParityCompatible && ok && pickedAddr == liveGoodAddr && !activeOK
			res.Passed = res.DemotedAutomatically
			if !res.Passed {
				res.Error = fmt.Sprintf("non-parity donor not demoted: parity=%v picked=%s want=%s activeOK=%v", res.ParityCompatible, pickedAddr, liveGoodAddr, activeOK)
				report.AllPassed = false
			} else {
				report.PassedStacks++
			}
			stopDonor()
			report.Stacks = append(report.Stacks, res)
			continue
		}

		if goodDonorAddr == "" {
			goodDonorAddr = donorAddr
		}

		// Start real Aether-Reality Listener backed by this stack donor!
		rlRawLn, lerr := netutil.ListenTCPNoMPTCP(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			res.Error = fmt.Sprintf("listen reality: %v", lerr)
			stopDonor()
			report.AllPassed = false
			report.Stacks = append(report.Stacks, res)
			continue
		}
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		srvKey, _ := deriveServerStaticKeyFromSeed(seed)
		srvPub := srvKey.PublicKey().Bytes()
		const psk = "r8-tlsident-matrix-psk-2026"
		cert, _ := GenerateParityCert(sp.SNI, prof)

		rl := NewListenerWithOptions(rlRawLn, cert, psk, donorAddr, nil, ListenerOptions{
			ServerStaticSeed:         seed,
			DisableTrafficProbe:      true,
			AllowPrivateDonorForTest: true,
		})
		// Wait briefly for initial donor parity probe to settle
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			if rl.DonorProfile() != nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		var acceptWG sync.WaitGroup
		acceptWG.Add(1)
		go func() {
			defer acceptWG.Done()
			for {
				c, aerr := rl.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		// 1. Authenticated Chrome 133 client vs Reality Listener
		authSH, authJA4S, authAlerts, authMs, capturedCH, aerr := tapHandshakeJA4S(ctx, rl.Addr().String(), sp.SNI, psk, true, DialOptions{
			ServerStaticPub: srvPub,
			ServerCertPin:   rl.CertPinSHA256(),
		})
		// 2. Unauthenticated Fallback Chrome 133 prober vs Reality Listener
		fbSH, fbJA4S, fbAlerts, fbMs, _, ferr := tapHandshakeJA4S(ctx, rl.Addr().String(), sp.SNI, "", false, DialOptions{})

		res.AuthJA4S = authJA4S
		res.FallbackJA4S = fbJA4S
		res.AuthServerHelloLen = authSH.RecordLen
		res.FallbackServerHelloLen = fbSH.RecordLen
		res.AuthHandshakeMs = float64(int(authMs*100)) / 100.0
		res.FallbackHandshakeMs = float64(int(fbMs*100)) / 100.0
		res.LocalTLSAlerts = authAlerts + fbAlerts

		if aerr != nil || ferr != nil {
			res.Error = fmt.Sprintf("handshake err: auth=%v fallback=%v", aerr, ferr)
		} else {
			res.JA4SMatch = (authJA4S != "" && authJA4S == fbJA4S && fbJA4S == res.DonorJA4S)
			diff := authSH.RecordLen - fbSH.RecordLen
			if diff < 0 {
				diff = -diff
			}
			res.ServerHelloLenDiff = diff
		}

		// 3. Active Replay Probe: replay captured authenticated ClientHello -> MUST splice to donor (zero auth increment)!
		authBeforeReplay := rl.AuthedCount.Load()
		if len(capturedCH) > 5 {
			rc, rerr := netutil.NewNoMPTCPDialer(2*time.Second).DialContext(ctx, "tcp", rl.Addr().String())
			if rerr == nil {
				_ = rc.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = rc.Write(capturedCH)
				resp := make([]byte, 2048)
				rn, _ := rc.Read(resp)
				_ = rc.Close()
				if parsed, ok := ParseServerHelloRecord(resp[:rn]); ok {
					res.ReplaySplicedCleanly = (ComputeJA4S(parsed) == res.DonorJA4S) && (rl.AuthedCount.Load() == authBeforeReplay)
				}
			}
		}

		// 4. Malformed / Edge TLSident active probes -> MUST NEVER emit local alerts or authenticate!
		edgeProbes := [][]byte{
			[]byte("GET / HTTP/1.1\r\nHost: " + sp.SNI + "\r\n\r\n"),
			[]byte("SSH-2.0-OpenSSH_9.9\r\n"),
			{0x16, 0x03, 0x00, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
			{0x16, 0x03, 0x01, 0x00, 0x00},
			{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0xde, 0xad, 0xbe, 0xef},
		}
		res.MalformedProbesTotal = len(edgeProbes)
		authBeforeMalformed := rl.AuthedCount.Load()
		for _, wire := range edgeProbes {
			c, derr := netutil.NewNoMPTCPDialer(2*time.Second).DialContext(ctx, "tcp", rl.Addr().String())
			if derr != nil {
				continue
			}
			_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			_, _ = c.Write(wire)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_, _ = io.ReadAll(c)
			_ = c.Close()
			if rl.AuthedCount.Load() == authBeforeMalformed {
				res.MalformedProbesPassed++
			}
		}

		_ = rl.Close()
		acceptWG.Wait()
		stopDonor()

		res.Passed = res.Error == "" &&
			res.ParityCompatible &&
			res.JA4SMatch &&
			res.ServerHelloLenDiff == 0 &&
			res.LocalTLSAlerts == 0 &&
			res.ReplaySplicedCleanly &&
			res.MalformedProbesPassed == res.MalformedProbesTotal
		if res.Passed {
			report.PassedStacks++
		} else {
			report.AllPassed = false
		}
		report.Stacks = append(report.Stacks, res)
	}

	return report, nil
}
