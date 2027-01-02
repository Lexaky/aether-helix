package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	utls "github.com/refraction-networking/utls"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/reality"
)

type HandshakeSummary struct {
	Mode                 string         `json:"mode"`
	Trials               int            `json:"trials"`
	Successes            int            `json:"successes"`
	Errors               []string       `json:"errors,omitempty"`
	JA4Values            map[string]int `json:"ja4_values"`
	JA4SValues           map[string]int `json:"ja4s_values"`
	SHRecordLens         map[int]int    `json:"sh_record_lens"`
	CipherSuites         map[string]int `json:"cipher_suites"`
	SelectedGroups       map[string]int `json:"selected_groups"`
	SHExtOrders          map[string]int `json:"sh_ext_orders"`
	ALPNValues           map[string]int `json:"alpn_values"`
	HasCCSS2CCount       int            `json:"has_ccs_s2c_count"`
	HasCCSC2SCount       int            `json:"has_ccs_c2s_count"`
	ServerFlightPatterns map[string]int `json:"server_flight_patterns"`
	PostCFTicketPatterns map[string]int `json:"post_cf_ticket_patterns"`
	CHRecordCountDist    map[int]int    `json:"ch_record_count_dist"`
	SplitInsideSNICount  int            `json:"split_inside_sni_count"`
	SHRTTUsMin           int64          `json:"sh_rtt_us_min"`
	SHRTTUsP50           int64          `json:"sh_rtt_us_p50"`
	SHRTTUsMean          float64        `json:"sh_rtt_us_mean"`
	SHRTTUsP95           int64          `json:"sh_rtt_us_p95"`
	SHRTTUsMax           int64          `json:"sh_rtt_us_max"`
	SHRTTAllUs           []int64        `json:"sh_rtt_all_us"`
	SampleFlow           *FlowRecord    `json:"sample_flow,omitempty"`
}

type DonorHandshakeAudit struct {
	DonorAddr        string               `json:"donor_addr"`
	SNI              string               `json:"sni"`
	ProbedProfile    *reality.DonorProfile `json:"probed_profile"`
	DirectToDonor    HandshakeSummary     `json:"direct_to_donor"`
	FallbackSplice   HandshakeSummary     `json:"fallback_splice"`
	AuthHelixDirect  HandshakeSummary     `json:"auth_helix_direct"`
	AuthHelixHTTP    HandshakeSummary     `json:"auth_helix_http"`
	AuthTLSRecDesync *HandshakeSummary    `json:"auth_tlsrec_desync,omitempty"`
	AuthTCPSplit     *HandshakeSummary    `json:"auth_tcp_split,omitempty"`
}

type ClientHelloCompare struct {
	Name          string           `json:"name"`
	Meta          *ClientHelloMeta `json:"meta"`
	TotalWireLen  int              `json:"total_wire_len"`
	FirstRecLen   int              `json:"first_rec_len"`
}

type HandshakeForensicsReport struct {
	Timestamp          string               `json:"timestamp"`
	ClientHelloCompare []ClientHelloCompare `json:"client_hello_compare"`
	Donors             []DonorHandshakeAudit `json:"donors"`
}

func freeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func dialPlainChrome133(ctx context.Context, addr, sni string, rawPreset bool) (net.Conn, string, error) {
	return dialPlainChrome133Mode(ctx, addr, sni, rawPreset, false)
}

func dialPlainChrome133Mode(ctx context.Context, addr, sni string, rawPreset bool, disableOuterPQ bool) (net.Conn, string, error) {
	var d net.Dialer
	d.Timeout = 8 * time.Second
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	cfg := &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	}
	var uconn *utls.UConn
	if rawPreset {
		uconn = utls.UClient(raw, cfg, utls.HelloChrome_133)
	} else {
		spec, _, err := reality.ChooseClientHelloSpecForMode(reality.OSProfileDesktop, disableOuterPQ)
		if err != nil {
			_ = raw.Close()
			return nil, "", err
		}
		uconn = utls.UClient(raw, cfg, utls.HelloCustom)
		if err := uconn.ApplyPreset(&spec); err != nil {
			_ = raw.Close()
			return nil, "", err
		}
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	alpn := uconn.ConnectionState().NegotiatedProtocol
	return uconn, alpn, nil
}

type bufCaptureConn struct {
	written []byte
}

func (c *bufCaptureConn) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (c *bufCaptureConn) Write(p []byte) (int, error)        { c.written = append(c.written, p...); return len(p), nil }
func (c *bufCaptureConn) Close() error                       { return nil }
func (c *bufCaptureConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *bufCaptureConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *bufCaptureConn) SetDeadline(_ time.Time) error      { return nil }
func (c *bufCaptureConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *bufCaptureConn) SetWriteDeadline(_ time.Time) error { return nil }

func compareClientHellos(sni string) []ClientHelloCompare {
	captureSpec := func(name string, rawPreset bool, osProf string) ClientHelloCompare {
		cc := &bufCaptureConn{}
		cfg := &utls.Config{
			ServerName:                  sni,
			InsecureSkipVerify:          true,
			NextProtos:                  []string{"h2", "http/1.1"},
			DynamicRecordSizingDisabled: true,
		}
		var uconn *utls.UConn
		if rawPreset {
			uconn = utls.UClient(cc, cfg, utls.HelloChrome_133)
		} else {
			spec, _, err := reality.ChooseClientHelloSpec(osProf)
			if err != nil {
				return ClientHelloCompare{Name: name}
			}
			uconn = utls.UClient(cc, cfg, utls.HelloCustom)
			_ = uconn.ApplyPreset(&spec)
		}
		_ = uconn.Handshake()
		if len(cc.written) < 9 {
			return ClientHelloCompare{Name: name, TotalWireLen: len(cc.written)}
		}
		rlen := int(cc.written[3])<<8 | int(cc.written[4])
		hs := cc.written[5:]
		if rlen <= len(hs) {
			hs = hs[:rlen]
		}
		return ClientHelloCompare{
			Name:         name,
			Meta:         ParseClientHelloHS(hs, []int{rlen}, nil),
			TotalWireLen: len(cc.written),
			FirstRecLen:  rlen,
		}
	}
	return []ClientHelloCompare{
		captureSpec("raw_utls_HelloChrome_133", true, ""),
		captureSpec("reality_ChooseClientHelloSpec_desktop", false, reality.OSProfileDesktop),
		captureSpec("reality_ChooseClientHelloSpec_android", false, reality.OSProfileAndroid),
	}
}

func summarizeFlows(mode string, flows []*FlowRecord, alpns []string, errs []string) HandshakeSummary {
	s := HandshakeSummary{
		Mode:                 mode,
		Trials:               len(alpns) + len(errs),
		Successes:            len(alpns),
		Errors:               errs,
		JA4Values:            map[string]int{},
		JA4SValues:           map[string]int{},
		SHRecordLens:         map[int]int{},
		CipherSuites:         map[string]int{},
		SelectedGroups:       map[string]int{},
		SHExtOrders:          map[string]int{},
		ALPNValues:           map[string]int{},
		ServerFlightPatterns: map[string]int{},
		PostCFTicketPatterns: map[string]int{},
		CHRecordCountDist:    map[int]int{},
	}
	for _, a := range alpns {
		if a == "" {
			a = "<none>"
		}
		s.ALPNValues[a]++
	}
	var rtts []int64
	for i, f := range flows {
		if i == 0 {
			s.SampleFlow = f
		}
		if f.ClientHello != nil {
			s.JA4Values[f.ClientHello.JA4]++
			s.CHRecordCountDist[f.ClientHello.RecordCount]++
			if f.ClientHello.SplitInsideSNI {
				s.SplitInsideSNICount++
			}
		}
		if f.ServerHello != nil {
			s.JA4SValues[f.ServerHello.JA4S]++
			s.SHRecordLens[f.ServerHello.RecordLen]++
			s.CipherSuites[f.ServerHello.CipherSuite]++
			s.SelectedGroups[f.ServerHello.SelectedGroup]++
			s.SHExtOrders[fmt.Sprintf("%v", f.ServerHello.Extensions)]++
		}
		if f.HasCCSS2C {
			s.HasCCSS2CCount++
		}
		if f.HasCCSC2S {
			s.HasCCSC2SCount++
		}
		s.ServerFlightPatterns[fmt.Sprintf("%v", f.ServerFlightAppLens)]++
		s.PostCFTicketPatterns[fmt.Sprintf("%v", f.PostCFAppLensS2C)]++
		if f.HandshakeTiming.SHRTTUs > 0 {
			rtts = append(rtts, f.HandshakeTiming.SHRTTUs)
		}
	}
	if len(rtts) > 0 {
		s.SHRTTAllUs = append([]int64(nil), rtts...)
		sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
		s.SHRTTUsMin = rtts[0]
		s.SHRTTUsMax = rtts[len(rtts)-1]
		s.SHRTTUsP50 = rtts[len(rtts)/2]
		p95Idx := int(float64(len(rtts)-1) * 0.95)
		s.SHRTTUsP95 = rtts[p95Idx]
		var sum int64
		for _, v := range rtts {
			sum += v
		}
		s.SHRTTUsMean = float64(sum) / float64(len(rtts))
	}
	return s
}

func auditOneDonor(donorAddr, sni string, trials int, testDesync bool, outDir string) (DonorHandshakeAudit, error) {
	log.Printf("[HandshakeForensics] Starting donor audit for %s (SNI=%s, trials=%d)", donorAddr, sni, trials)
	audit := DonorHandshakeAudit{DonorAddr: donorAddr, SNI: sni}

	port, err := freeTCPPort()
	if err != nil {
		return audit, err
	}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	psk := "dpi-adversary-audit-psk-2026-v72!"

	// Verify Bonus P0 Fix: when testDesync is true on www.microsoft.com, leave IdentityKeyPath=""
	// to prove typed-nil (*rsa.PrivateKey)(nil) panic is fixed!
	idKeyPath := filepath.Join(outDir, "key_hs_"+sni)
	if donorAddr == "www.microsoft.com:443" {
		idKeyPath = ""
	}
	srv, err := core.StartServer(core.ServerConfig{
		TCPPort:             port,
		PSK:                 psk,
		ServerStaticSeed:    seed,
		IdentityKeyPath:     idKeyPath,
		SNI:                 sni,
		RealityDonor:        donorAddr,
		StealthProfile:      core.StealthBalanced,
		AllowPrivateForTest: true,
	})
	if err != nil {
		return audit, fmt.Errorf("start server for %s: %w", donorAddr, err)
	}
	defer srv.Close()

	// Also probe independently so we see exact DonorProfile values
	if prof, perr := reality.ProbeDonorProfile(donorAddr, sni); perr == nil {
		audit.ProbedProfile = prof
	}

	// Give donorPoolLoop 500ms to warm up connections
	time.Sleep(500 * time.Millisecond)

	jsonlPath := filepath.Join(outDir, fmt.Sprintf("handshake_%s.jsonl", sni))
	_ = os.Remove(jsonlPath)

	// Tap 1: Direct to Real Donor
	donorTap, err := NewWireTap(donorAddr, jsonlPath, true)
	if err != nil {
		return audit, err
	}
	defer donorTap.Close()

	// Tap 2: To Helix Server
	srvTap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", port), jsonlPath, true)
	if err != nil {
		return audit, err
	}
	defer srvTap.Close()

	spub := srv.ServerStaticPub()
	certPin := srv.CertPinHex()

	runBatch := func(tap *WireTap, mode string, n int, dial func(ctx context.Context, addr string) (net.Conn, string, error)) HandshakeSummary {
		tap.SetMeta(FlowMeta{Label: mode, Carrier: mode, SNI: sni, Target: donorAddr})
		var alpns []string
		var errs []string
		for i := 0; i < n; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			c, alpn, derr := dial(ctx, tap.Addr())
			cancel()
			if derr != nil {
				errs = append(errs, derr.Error())
				continue
			}
			alpns = append(alpns, alpn)
			// Wait 250ms reading passively so any post-ClientFinished NewSessionTicket arrives!
			_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			tmp := make([]byte, 4096)
			_, _ = c.Read(tmp)
			_ = c.Close()
			time.Sleep(40 * time.Millisecond)
		}
		time.Sleep(150 * time.Millisecond)
		flows := tap.ResetFlows()
		return summarizeFlows(mode, flows, alpns, errs)
	}

	// (b) Real Chrome-133 uTLS -> Real Donor directly
	audit.DirectToDonor = runBatch(donorTap, "direct_to_donor", trials, func(ctx context.Context, addr string) (net.Conn, string, error) {
		return dialPlainChrome133(ctx, addr, sni, true)
	})

	// (c) Unauth Chrome-133 uTLS -> Helix Server (Zero-Parse Fallback Splice)
	audit.FallbackSplice = runBatch(srvTap, "fallback_splice", trials, func(ctx context.Context, addr string) (net.Conn, string, error) {
		return dialPlainChrome133(ctx, addr, sni, true)
	})

	// (a1) Auth Helix Direct -> Helix Server
	audit.AuthHelixDirect = runBatch(srvTap, "auth_helix_direct", trials, func(ctx context.Context, addr string) (net.Conn, string, error) {
		c, derr := reality.DialRealityWithOptions(ctx, addr, sni, psk, true, reality.DialOptions{
			ServerCertPin:   certPin,
			ServerStaticPub: spub,
			OSProfile:       reality.OSProfileDesktop,
		})
		if derr != nil {
			return nil, "", derr
		}
		alpn := ""
		if uc, ok := c.(interface{ ConnectionState() utls.ConnectionState }); ok {
			alpn = uc.ConnectionState().NegotiatedProtocol
		} else if tc, ok := c.(*tls.Conn); ok {
			alpn = tc.ConnectionState().NegotiatedProtocol
		}
		return c, alpn, nil
	})

	// (a2) Auth Helix HTTP -> Helix Server
	audit.AuthHelixHTTP = runBatch(srvTap, "auth_helix_http", trials, func(ctx context.Context, addr string) (net.Conn, string, error) {
		c, derr := reality.DialRealityWithOptions(ctx, addr, sni, psk, false, reality.DialOptions{
			ServerCertPin:   certPin,
			ServerStaticPub: spub,
			OSProfile:       reality.OSProfileDesktop,
		})
		if derr != nil {
			return nil, "", derr
		}
		alpn := ""
		if uc, ok := c.(interface{ ConnectionState() utls.ConnectionState }); ok {
			alpn = uc.ConnectionState().NegotiatedProtocol
		}
		return c, alpn, nil
	})

	// (d) DesyncMode="tlsrec" & "tcp_split"
	if testDesync {
		tlsrecRes := runBatch(srvTap, "auth_tlsrec_desync", 5, func(ctx context.Context, addr string) (net.Conn, string, error) {
			c, derr := reality.DialRealityWithOptions(ctx, addr, sni, psk, true, reality.DialOptions{
				ServerCertPin:   certPin,
				ServerStaticPub: spub,
				DesyncMode:      reality.DesyncTLSRec,
				OSProfile:       reality.OSProfileDesktop,
			})
			if derr != nil {
				return nil, "", derr
			}
			alpn := ""
			if uc, ok := c.(interface{ ConnectionState() utls.ConnectionState }); ok {
				alpn = uc.ConnectionState().NegotiatedProtocol
			}
			return c, alpn, nil
		})
		audit.AuthTLSRecDesync = &tlsrecRes

		splitRes := runBatch(srvTap, "auth_tcp_split", 5, func(ctx context.Context, addr string) (net.Conn, string, error) {
			c, derr := reality.DialRealityWithOptions(ctx, addr, sni, psk, true, reality.DialOptions{
				ServerCertPin:   certPin,
				ServerStaticPub: spub,
				DesyncMode:      reality.DesyncTCPSplit,
				OSProfile:       reality.OSProfileDesktop,
			})
			if derr != nil {
				return nil, "", derr
			}
			alpn := ""
			if uc, ok := c.(interface{ ConnectionState() utls.ConnectionState }); ok {
				alpn = uc.ConnectionState().NegotiatedProtocol
			}
			return c, alpn, nil
		})
		audit.AuthTCPSplit = &splitRes
	}

	return audit, nil
}

func runHandshakeForensics(outDir string) error {
	rep := HandshakeForensicsReport{
		Timestamp:          time.Now().Format(time.RFC3339),
		ClientHelloCompare: compareClientHellos("www.microsoft.com"),
	}

	donors := []struct {
		addr       string
		sni        string
		trials     int
		testDesync bool
	}{
		{"en.wikipedia.org:443", "en.wikipedia.org", 10, true},
		{"www.microsoft.com:443", "www.microsoft.com", 10, true},
		{"www.cloudflare.com:443", "www.cloudflare.com", 5, false},
		{"ya.ru:443", "ya.ru", 5, false},
	}

	for _, d := range donors {
		aud, err := auditOneDonor(d.addr, d.sni, d.trials, d.testDesync, outDir)
		if err != nil {
			log.Printf("[HandshakeForensics] ERROR donor %s: %v", d.addr, err)
			continue
		}
		rep.Donors = append(rep.Donors, aud)
	}

	outPath := filepath.Join(outDir, "handshake_forensics.json")
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outPath, b, 0644); err != nil {
		return err
	}
	log.Printf("[HandshakeForensics] Saved -> %s", outPath)
	return nil
}
