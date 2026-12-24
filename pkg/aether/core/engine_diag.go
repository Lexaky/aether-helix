package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"io"
	"net"
	"net/http"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netguise_huma"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RunSelfProbe tests Reality TCP/HTTPS (+ optional UDP carriers in full_carriers builds) against the server.
// Only invoked on explicit user-triggered diagnostics (never auto-fired on CarrierAuto Start, DPI-P0-7).
func (e *ClientEngine) RunSelfProbe(cfg Config) ProbeReport {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.RunSelfProbeContext(parent, cfg)
}

// RunSelfProbeContext runs explicit Self-Probe diagnostics bound to parent ctx so Stop() cancels in-flight probes (MEM-P2-1).
func (e *ClientEngine) RunSelfProbeContext(parent context.Context, cfg Config) ProbeReport {
	rep := ProbeReport{CheckedAt: time.Now().Format(time.RFC3339), Recommended: string(CarrierHelix)}
	if parent == nil {
		parent = context.Background()
	}
	if _, err := e.buildRealityDialOptions(cfg); err != nil {
		e.Logf("Self-Probe rejected (invalid pins): %v", err)
		return rep
	}
	tcpAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)

	e.Logf("Self-Probe: testing Reality TCP/HTTPS (%s, SNI=%s)...", tcpAddr, sni)
	t0 := time.Now()
	probeKey := sha256.Sum256([]byte("aether-selfprobe-" + cfg.PSK))
	aead, _ := chacha20poly1305.New(probeKey[:])
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ct := aead.Seal(nonce, nonce, []byte("AETHER-PROBE-V1"), nil)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return e.dialRealityConn(ctx, cfg, tcpAddr, sni, false)
		},
	}
	defer tr.CloseIdleConnections()

	probeCtx, cancel := context.WithTimeout(parent, 6*time.Second)
	e.probeCancelMu.Lock()
	e.probeSeq++
	probeID := e.probeSeq
	if e.probeCancels == nil {
		e.probeCancels = make(map[int]context.CancelFunc)
	}
	e.probeCancels[probeID] = cancel
	e.probeCancelMu.Unlock()
	defer func() {
		e.probeCancelMu.Lock()
		delete(e.probeCancels, probeID)
		e.probeCancelMu.Unlock()
		cancel()
	}()
	cli := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	if req, rerr := http.NewRequestWithContext(probeCtx, http.MethodPost, fmt.Sprintf("https://%s/api/v1/probe", sni), bytes.NewReader(ct)); rerr == nil {
		req.Header.Set("Content-Type", "application/octet-stream")
		if resp, err := cli.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if len(body) > 12+chacha20poly1305.Overhead {
				if dec, err := aead.Open(nil, body[:12], body[12:], nil); err == nil && string(dec) == "AETHER-OK-V1" {
					rep.TCPProbeOK = true
					rep.TCPRTTMs = float64(time.Since(t0).Milliseconds())
				}
			}
		}
	}

	if probeCtx.Err() == nil {
		e.probeOptCarriers(cfg, &rep)
	}

	e.mu.Lock()
	e.lastProbe = &rep
	e.mu.Unlock()
	e.Logf("Self-Probe done: TCP=%v(%.0fms) MASQUE=%v(%.0fms) Obscura=%v(%.0fms) -> %s",
		rep.TCPProbeOK, rep.TCPRTTMs, rep.MasqueOK, rep.MasqueRTTMs, rep.ObscuraOK, rep.ObscuraRTTMs, rep.Recommended)
	if e.Diag != nil {
		e.Diag.Record(diag.Event{
			Carrier: "probe",
			Kind:    "self_probe",
			Detail: map[string]any{
				"tcp_ok":      rep.TCPProbeOK,
				"tcp_ms":      rep.TCPRTTMs,
				"masque_ok":   rep.MasqueOK,
				"masque_ms":   rep.MasqueRTTMs,
				"obscura_ok":  rep.ObscuraOK,
				"obscura_ms":  rep.ObscuraRTTMs,
				"recommended": rep.Recommended,
			},
		})
	}
	return rep
}

// ProbeMailCarrierContext verifies IMAP login, capabilities (IDLE/LITERAL+/UIDPLUS),
// folder resolution, and a signed draft write->read->delete round-trip using the active outer dialer.
func (e *ClientEngine) ProbeMailCarrierContext(parent context.Context, cfg Config) (*mail_carrier.ProbeResult, error) {
	if parent == nil {
		parent = context.Background()
	}
	mcfg := cfg.MailCarrierConfig()
	mcfg.DialContext = e.getOuterDialer()
	mcfg.Logf = e.Logf

	pctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	res, err := mail_carrier.Probe(pctx, mcfg, true)
	if err != nil {
		e.Logf("Mail-Probe FAIL (%s / %s): %v", mcfg.ServerAddr, mcfg.Username, err)
	} else {
		e.Logf("Mail-Probe OK (%s, connect=%.0fms, draftRTT=%.0fms, tx=%s, rx=%s, caps=[%s])",
			res.ServerAddr, res.ConnectMs, res.DraftRTTMs, res.TxFolder, res.RxFolder, res.Capabilities)
	}
	if e.Diag != nil {
		ev := diag.Event{
			Carrier: "mail",
			Kind:    "mail_probe",
			Target:  mcfg.ServerAddr,
			Detail: map[string]any{
				"provider":      mcfg.Provider,
				"ok":            res != nil && res.OK,
				"connect_ms":    0.0,
				"draft_rtt_ms":  0.0,
				"capabilities":  "",
				"single_folder": res != nil && res.SingleFolder,
			},
		}
		if res != nil {
			ev.Detail["connect_ms"] = res.ConnectMs
			ev.Detail["draft_rtt_ms"] = res.DraftRTTMs
			ev.Detail["capabilities"] = res.Capabilities
		}
		if err != nil {
			ev.Level = "warn"
			ev.Error = err.Error()
		}
		e.Diag.Record(ev)
	}
	return res, err
}

// FetchServerDiag queries the remote server's authenticated /api/v1/diag endpoint over verified Reality HTTP/2
// using an RFC 5705 EKM + nonce-bound HMAC token (AUD-01: zero static tokens transmitted before TLS verification).
func (e *ClientEngine) FetchServerDiag(cfg Config) (*diag.Snapshot, error) {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.FetchServerDiagContext(parent, cfg)
}

// FetchServerDiagContext queries /api/v1/diag bound to parent ctx so UI/Stop cancellation aborts promptly (M-24).
func (e *ClientEngine) FetchServerDiagContext(parent context.Context, cfg Config) (*diag.Snapshot, error) {
	if parent == nil {
		parent = context.Background()
	}
	tcpAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)
	dctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	tlsConn, err := e.dialRealityConn(dctx, cfg, tcpAddr, sni, false)
	if err != nil {
		return nil, err
	}
	defer tlsConn.Close()

	ekm, err := extractConnEKM(tlsConn, DiagEKMLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("diag ekm: %w", err)
	}
	nonceHex, err := GenerateDiagNonce()
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		return nil, fmt.Errorf("diag h2 conn: %w", err)
	}
	defer cc.Close()

	req, err := http.NewRequestWithContext(dctx, http.MethodGet, fmt.Sprintf("https://%s/api/v1/diag", sni), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Aether-Diag-Nonce", nonceHex)
	req.Header.Set("X-Aether-Diag-HMAC", ComputeDiagEKMHMAC(cfg.PSK, ekm, nonceHex, http.MethodGet, "/api/v1/diag"))

	resp, err := cc.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server diag HTTP %d", resp.StatusCode)
	}
	var snap diag.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return nil, fmt.Errorf("server diag decode: %w", err)
	}
	return &snap, nil
}

// BuildDiagBundle creates a unified PC + Server diagnostic bundle with automatic cross-side correlation.
func (e *ClientEngine) BuildDiagBundle(cfg Config) diag.Bundle {
	return e.BuildDiagBundleContext(context.Background(), cfg)
}

// BuildDiagBundleContext creates a unified PC + Server diagnostic bundle respecting ctx cancellation (M-24).
func (e *ClientEngine) BuildDiagBundleContext(ctx context.Context, cfg Config) diag.Bundle {
	cliSnap := e.Diag.Snapshot()
	bundle := diag.Bundle{
		ExportedAt: time.Now().Format(time.RFC3339),
		Client:     cliSnap,
	}
	if cfg.ServerHost != "" && cfg.PSK != "" {
		srvSnap, err := e.FetchServerDiagContext(ctx, cfg)
		if err != nil {
			bundle.ServerFetchErr = err.Error()
		} else {
			bundle.Server = srvSnap
		}
	}
	bundle.Correlated = diag.CorrelateSnapshots(&bundle.Client, bundle.Server)
	return bundle
}

// CarrierTestResult holds a single carrier's automated stress-test output.
type CarrierTestResult struct {
	Carrier     string  `json:"carrier"`
	ConnectOK   bool    `json:"connect_ok"`
	ConnectMs   float64 `json:"connect_ms"`
	ExampleOK   bool    `json:"example_ok"`
	ExampleMs   float64 `json:"example_ms"`
	InstagramOK bool    `json:"instagram_ok"`
	InstagramMs float64 `json:"instagram_ms"`
	ParallelOK  int     `json:"parallel_ok"`
	ParallelTot int     `json:"parallel_total"`
	KeepaliveOK bool    `json:"keepalive_5s_ok"`
	Error       string  `json:"error,omitempty"`
}

// RunDiagnosticSelfTest exercises Helix v7.5, AnyTLS v2, and NetGuise-Huma v2 (+ optional UDP in full_carriers builds).
func (e *ClientEngine) RunDiagnosticSelfTest(cfg Config) []CarrierTestResult {
	e.mu.Lock()
	parent := e.runCtx
	e.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	return e.RunDiagnosticSelfTestContext(parent, cfg)
}

// RunDiagnosticSelfTestContext runs the carrier diagnostic matrix bound to parent ctx (M-24).
func (e *ClientEngine) RunDiagnosticSelfTestContext(parent context.Context, cfg Config) []CarrierTestResult {
	if parent == nil {
		parent = context.Background()
	}
	e.Logf("Diag Self-Test: starting carrier matrix (Helix v7.6 / AnyTLS v2 / NetGuise-Huma v2)...")
	results := make([]CarrierTestResult, 0, 3)

	fetchTLS := func(open func() (io.ReadWriteCloser, error), host string) (bool, float64, error) {
		if parent.Err() != nil {
			return false, 0, parent.Err()
		}
		t0 := time.Now()
		st, err := open()
		if err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		defer st.Close()
		stopParent := context.AfterFunc(parent, func() { _ = st.Close() })
		defer stopParent()
		wd := time.AfterFunc(15*time.Second, func() { _ = st.Close() })
		defer wd.Stop()
		err = WriteConnectHeader(st, host+":443")
		if err == nil {
			err = ReadConnectReply(st)
		}
		if err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		// AUD-35: enforce real system certificate verification for external HTTPS test targets.
		tc := tls.Client(rwcConn{st}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		_ = tc.SetDeadline(time.Now().Add(12 * time.Second))
		if err := tc.Handshake(); err != nil {
			return false, float64(time.Since(t0).Milliseconds()), err
		}
		_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
		buf := make([]byte, 512)
		n, err := tc.Read(buf)
		_ = tc.Close()
		ms := float64(time.Since(t0).Milliseconds())
		if n > 0 && bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
			return true, ms, nil
		}
		if err == nil {
			err = fmt.Errorf("non-HTTP response (%d bytes)", n)
		}
		return false, ms, err
	}

	// CODE-P1-07: Validate ServerStaticPub and ServerCertPin fail-closed before running any carrier test.
	spubBytes, _, pinErr := validateServerPins(cfg)
	rOpts, optErr := e.buildRealityDialOptions(cfg)
	if pinErr != nil {
		optErr = pinErr
	}

	// 1. Aether-Helix v7.5
	{
		res := CarrierTestResult{Carrier: "helix", ParallelTot: 3}
		t0 := time.Now()
		var hs *conflux.Session
		var err error
		if optErr != nil {
			err = optErr
		} else if parent.Err() != nil {
			err = parent.Err()
		} else {
			testMP := conflux.DefaultMultiPathConfig()
			testMP.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
			hs, err = conflux.NewClientSessionWithConfig(cfg.PSK, helix_crypto.Options{
				ServerStaticPub:          spubBytes,
				RequireExplicitServerKey: strings.TrimSpace(cfg.ServerStaticPub) != "",
				StealthProfile:           NormalizeStealthProfile(cfg.StealthProfile),
			}, testMP, func() (io.ReadWriteCloser, string, error) {
				return e.dialHelixLeg(cfg, "direct")
			})
		}
		res.ConnectMs = float64(time.Since(t0).Milliseconds())
		if err != nil {
			res.Error = err.Error()
		} else {
			res.ConnectOK = true
			fetchZeroRTT := func(host string) (bool, float64, error) {
				if parent.Err() != nil {
					return false, 0, parent.Err()
				}
				t1 := time.Now()
				st, oerr := hs.OpenStreamWithTarget(host + ":443")
				if oerr != nil {
					return false, float64(time.Since(t1).Milliseconds()), oerr
				}
				defer st.Close()
				stopParent := context.AfterFunc(parent, func() { _ = st.Close() })
				defer stopParent()
				wd := time.AfterFunc(15*time.Second, func() { _ = st.Close() })
				defer wd.Stop()
				tc := tls.Client(rwcConn{st}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
				if err := tc.Handshake(); err != nil {
					return false, float64(time.Since(t1).Milliseconds()), err
				}
				_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
				buf := make([]byte, 512)
				n, rerr := tc.Read(buf)
				_ = tc.Close()
				ms := float64(time.Since(t1).Milliseconds())
				if n > 0 && bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
					return true, ms, nil
				}
				if rerr == nil {
					rerr = fmt.Errorf("non-HTTP response (%d bytes)", n)
				}
				return false, ms, rerr
			}
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchZeroRTT("example.com")
			res.InstagramOK, res.InstagramMs, e2 = fetchZeroRTT("www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchZeroRTT("example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchZeroRTT("example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
			_ = hs.Close()
		}
		results = append(results, res)
	}

	// 2. AnyTLS v2
	{
		res := CarrierTestResult{Carrier: "anytls", ParallelTot: 3}
		if optErr != nil {
			res.Error = optErr.Error()
		} else if parent.Err() != nil {
			res.Error = parent.Err().Error()
		} else {
			pool := anytls_tcp.NewClientPoolWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), cfg.SNI, cfg.PSK, anytls_tcp.PoolOptions{
				RealityOpts:    rOpts,
				EnableIdlePool: false,
			})
			open := func() (io.ReadWriteCloser, error) { return pool.OpenStream(parent) }
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchTLS(open, "example.com")
			res.ConnectOK = res.ExampleOK
			res.ConnectMs = res.ExampleMs
			res.InstagramOK, res.InstagramMs, e2 = fetchTLS(open, "www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchTLS(open, "example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchTLS(open, "example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
			pool.Close()
		}
		results = append(results, res)
	}

	// 3. NetGuise-Huma v2 (AUD-33: real parallel check instead of hardcoded ParallelOK=3)
	{
		res := CarrierTestResult{Carrier: "huma", ParallelTot: 3}
		if optErr != nil {
			res.Error = optErr.Error()
		} else {
			open := func() (io.ReadWriteCloser, error) {
				return netguise_huma.DialWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), cfg.SNI, cfg.PSK, netguise_huma.ClientOptions{
					RealityOpts: rOpts,
				}), nil
			}
			var e1, e2 error
			res.ExampleOK, res.ExampleMs, e1 = fetchTLS(open, "example.com")
			res.ConnectOK = res.ExampleOK
			res.ConnectMs = res.ExampleMs
			res.InstagramOK, res.InstagramMs, e2 = fetchTLS(open, "www.instagram.com")
			var wg sync.WaitGroup
			var okCnt atomic.Int32
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, _, _ := fetchTLS(open, "example.com"); ok {
						okCnt.Add(1)
					}
				}()
			}
			wg.Wait()
			res.ParallelOK = int(okCnt.Load())
			res.KeepaliveOK, _, _ = fetchTLS(open, "example.com")
			if e1 != nil {
				res.Error = "example: " + e1.Error()
			} else if e2 != nil {
				res.Error = "instagram: " + e2.Error()
			}
		}
		results = append(results, res)
	}

	results = append(results, e.optSelfTest(cfg, fetchTLS)...)
	e.Logf("Diag Self-Test finished across %d carriers", len(results))
	return results
}
