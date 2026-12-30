package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"runtime"
	"strings"
	"sync"
	"time"
)

func (e *ClientEngine) makeOuterUDPDialer() func(ctx context.Context, addr string) (*net.UDPConn, error) {
	outer := e.getOuterDialer()
	if outer == nil {
		return nil
	}
	return func(ctx context.Context, addr string) (*net.UDPConn, error) {
		c, err := outer(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		if uc, ok := c.(*net.UDPConn); ok {
			return uc, nil
		}
		_ = c.Close()
		// CO-05: NEVER silently drop a wrapped outerDialer conn and fall back to raw net.DialUDP outside outerDialer!
		return nil, fmt.Errorf("outer UDP dialer returned unsupported conn type %T (refusing raw net.DialUDP fallback)", c)
	}
}

// isAllowedUDPMigrationOffer strictly validates Stork CmdUDPMigrate offers (CO-05):
// accepts ONLY literal public IPs matching a configured server/endpoint or verified signed manifest DirectUDPHost,
// rejecting hostnames, loopback, RFC1918/private/blocked IPs, StrictMode, Stage 2/3 CDN/Bridge (unless opted in), and Mail.
func isAllowedUDPMigrationOffer(offer udpsidecar.MigrationOffer, cfg Config, usedEp EndpointConfig, fm *FailoverManager) bool {
	if cfg.StrictMode {
		return false
	}
	if usedEp.Carrier == CarrierMail || cfg.Carrier == CarrierMail {
		return false
	}
	if NormalizeTier(usedEp.Tier) != TierDirect && !cfg.AllowDirectUDPMigration && !cfg.AllowDirectUDPMigrationForTest {
		return false
	}
	rawHost := strings.Trim(strings.TrimSpace(offer.DirectHost), "[]")
	if rawHost == "" || offer.DirectPort == 0 {
		return false
	}
	// Strictly literal IP only — never trigger DNS resolution from a migration offer!
	ip, err := netip.ParseAddr(rawHost)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	unmapped := ip.Unmap()
	if IsBlockedUpstreamIP(ip) {
		if !(cfg.AllowDirectUDPMigrationForTest && unmapped.IsLoopback()) {
			return false
		}
	}
	// Target IP MUST match a configured server/endpoint literal IP or verified signed manifest DirectUDPHost.
	matchHost := func(h string) bool {
		h = strings.Trim(strings.TrimSpace(h), "[]")
		if h == "" {
			return false
		}
		if parsed, perr := netip.ParseAddr(h); perr == nil && parsed.Unmap() == unmapped {
			return true
		}
		return false
	}
	if matchHost(cfg.ServerHost) || matchHost(usedEp.ServerHost) {
		return true
	}
	for _, ep := range cfg.Endpoints {
		if matchHost(ep.ServerHost) {
			return true
		}
	}
	if fm != nil {
		if matchHost(fm.ManifestDirectUDPHost()) {
			return true
		}
		for i := 0; i < fm.Count(); i++ {
			if ep, ok := fm.EndpointAt(i); ok && matchHost(ep.ServerHost) {
				return true
			}
		}
	}
	return false
}

func (e *ClientEngine) dialSessionForEndpoint(baseCfg Config, fm *FailoverManager, epIdx int, ep EndpointConfig) (*conflux.Session, error) {
	epCfg := baseCfg.ConfigForEndpoint(ep)
	exitSpubStr := ep.EffectiveExitStaticPub(baseCfg)
	exitPSK := ep.EffectiveExitPSK(baseCfg)

	var exitSpubBytes []byte
	if exitSpubStr != "" {
		var err error
		exitSpubBytes, err = DecodeKey32(exitSpubStr)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s invalid exit_static_pub: %w", ep.Name, err)
		}
	}

	mpCfg := conflux.DefaultMultiPathConfig()
	mpCfg.StealthProfile = NormalizeStealthProfile(epCfg.StealthProfile)
	mpCfg.XMUX = conflux.DefaultXMUXConfig()
	mpCfg.OnStall = func(ev conflux.StallEvent) {
		e.handleStallEscalation(ev.LegID, ev.Carrier, ev.TxBytes, ev.AckedBytes, ev.RxBytes, ev.CurtainDetected)
		if fm != nil {
			curIdx, _ := fm.Active()
			_ = fm.RecordOutcome(curIdx, false, 0)
		}
	}
	if e.lowMemoryMode.Load() || (runtime.GOOS == "linux" && (runtime.GOARCH == "arm64" || runtime.GOARCH == "arm")) {
		mpCfg.TargetLegs = 1
		mpCfg.MaxLegs = 4
		mpCfg.LowMemoryMode = true
		mpCfg.SessionReceiveWindow = 8 << 20
		mpCfg.MaxSessionRxBytes = 16 << 20
	}

	normStealth := NormalizeStealthProfile(epCfg.StealthProfile)
	hOpts := helix_crypto.Options{
		ServerStaticPub:          exitSpubBytes,
		RequireExplicitServerKey: exitSpubStr != "",
		StealthProfile:           normStealth,
		EnableScheduleDriven:     normStealth == StealthDAITAMax,
	}
	if epCfg.MultiUserAuth && fm != nil {
		if uid, uerr := ParseShortID(epCfg.ShortID); uerr == nil && uid != ([8]byte{}) {
			hOpts.AnonPQUserID = uid
			// XV-CP-01: Wire dynamic AnonPQProvider & OnAnonPQError so rotated R4 epochs propagate
			// seamlessly to future legs and stale epochs clear immediately on failure.
			mpCfg.AnonPQProvider = fm.ManifestAnonPQWire
			mpCfg.OnAnonPQError = func(failedEpoch uint64, _ error) {
				if failedEpoch > 0 {
					fm.ClearManifestAnonPQKey()
				}
			}
			if ep, ek, ok := fm.ManifestAnonPQWire(); ok {
				hOpts.AnonPQEpoch = ep
				hOpts.AnonPQEK = ek
			}
		}
	}

	preferred := "direct"
	if epCfg.Carrier == CarrierMail {
		preferred = "mail"
	} else if epCfg.Carrier == CarrierXHTTP || NormalizeTier(ep.Tier) == TierCDN {
		preferred = "xhttp"
	} else if epCfg.Carrier == CarrierCronet {
		preferred = "cronet"
	}
	if preferred == "mail" {
		// Whitelist IMAP Drafts profile: 1 persistent Conflux leg backed by multi-lane parallel
		// IMAP APPEND workers inside mail_carrier, zero XMUX stream-reuse/time/byte rotations,
		// zero decoy Maybenot drafts, generous 45s timeouts, and a 4 MiB stream window.
		mpCfg.TargetLegs = 1
		mpCfg.MaxLegs = 1
		mpCfg.RotateInterval = 0
		mpCfg.RotateBytes = 0
		mpCfg.XMUX = conflux.XMUXConfig{Enabled: false}
		mpCfg.EnableMaybenot = false
		mpCfg.EnableSplitPath = false
		mpCfg.EnableCrossPathRLNC = false
		mpCfg.EnableSTORM = false
		mpCfg.RTOMin = 3 * time.Second
		mpCfg.PongTimeout = 45 * time.Second
		mpCfg.StallTimeout = 45 * time.Second
		mpCfg.OnStall = nil
		if mpCfg.StreamReceiveWindow < 4<<20 {
			mpCfg.StreamReceiveWindow = 4 << 20
		}
	}

	curIdx := epIdx
	curEp := ep
	curEpCfg := epCfg
	curPref := preferred
	var legStateMu sync.Mutex

	return conflux.NewClientSessionWithConfig(exitPSK, hOpts, mpCfg, func() (io.ReadWriteCloser, string, error) {
		legStateMu.Lock()
		idx := curIdx
		dialCfg := curEpCfg
		pref := curPref
		legStateMu.Unlock()

		tDial := time.Now()
		conn, carrier, derr := e.dialHelixLeg(dialCfg, pref)
		if derr == nil {
			if fm != nil {
				fm.RecordOutcome(idx, true, float64(time.Since(tDial).Microseconds())/1000.0)
			}
			return conn, carrier, nil
		}

		if fm != nil && baseCfg.Carrier != CarrierMail {
			fm.RecordOutcome(idx, false, 0)
			// Phase B Zero-Drop Same-Exit Continuity: if an alternate endpoint (e.g., RU ZTB v2 Bridge)
			// reaches the EXACT same ExitStaticPub, attach a live Conflux leg via the alternate route!
			if altIdx, altEp, ok := fm.SameExitAlternate(); ok {
				altCfg := baseCfg.ConfigForEndpoint(altEp)
				altPref := "direct"
				if altCfg.Carrier == CarrierMail {
					altPref = "mail"
				} else if altCfg.Carrier == CarrierXHTTP || NormalizeTier(altEp.Tier) == TierCDN {
					altPref = "xhttp"
				}
				tAlt := time.Now()
				altConn, altCarrier, altErr := e.dialHelixLeg(altCfg, altPref)
				if altErr == nil {
					fm.RecordOutcome(altIdx, true, float64(time.Since(tAlt).Microseconds())/1000.0)
					if changed, _ := fm.SetActive(altIdx); changed {
						e.failovers.Add(1)
						e.Logf("Phase B Zero-Drop Same-Exit failover: %s (%s) -> %s (%s) [Conflux session preserved!]",
							curEp.Name, curEp.Tier, altEp.Name, altEp.Tier)
					}
					legStateMu.Lock()
					curIdx = altIdx
					curEp = altEp
					curEpCfg = altCfg
					curPref = altPref
					legStateMu.Unlock()
					return altConn, altCarrier, nil
				}
				fm.RecordOutcome(altIdx, false, 0)
			}
		}
		return nil, "", derr
	})
}

// ensureHelix initializes or reuses the Helix-Conflux session using single-flight dialing
// OUTSIDE e.sessMu so Status(), Stop(), and concurrent callers never block on WAN RTT (AUD-20).
func (e *ClientEngine) ensureHelix() (*conflux.Session, error) {
	return e.ensureHelixContext(context.Background())
}

func (e *ClientEngine) ensureHelixContext(ctx context.Context) (*conflux.Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.sessMu.Lock()
	if e.helixSess != nil && !e.helixSess.IsClosed() {
		hs := e.helixSess
		e.sessMu.Unlock()
		return hs, nil
	}
	if fl := e.helixFlight; fl != nil {
		e.sessMu.Unlock()
		select {
		case <-fl.done:
			return fl.sess, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &helixDialFlight{done: make(chan struct{})}
	e.helixFlight = fl
	gen := e.stopGen.Load()
	fm := e.failoverMgr.Load()
	e.sessMu.Unlock()

	e.mu.Lock()
	cfg := e.cfg
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	if fm == nil {
		fm = NewFailoverManager(cfg)
	}

	activeIdx, activeEp := fm.Active()
	activeEpCfg := cfg.ConfigForEndpoint(activeEp)
	if _, _, pinErr := validateServerPins(activeEpCfg); pinErr != nil {
		e.sessMu.Lock()
		if e.helixFlight == fl {
			e.helixFlight = nil
		}
		e.sessMu.Unlock()
		fl.err = pinErr
		close(fl.done)
		return nil, fl.err
	}

	// Run single-flight session setup in a background goroutine so a caller whose ctx cancels
	// (e.g. Android DNS Reset()) returns immediately without blocking on WAN RTT!
	go func() {
		t0 := time.Now()
		usedIdx, usedEp := activeIdx, activeEp
		var hadCachedAnonPQ bool
		if fm != nil && cfg.MultiUserAuth {
			if ep0, _, ok := fm.ManifestAnonPQWire(); ok && ep0 > 0 {
				hadCachedAnonPQ = true
			}
		}
		sess, err := e.dialSessionForEndpoint(cfg, fm, activeIdx, activeEp)
		// XV-CP-01 / R2-NC-19: Retry once after clearing stale AnonPQ epoch ONLY when the inner
		// handshake or XHTTP auth layer actually rejected the epoch (cleared via OnAnonPQError or
		// isXHTTPAuthOrEpochRejection), NEVER on transient CDN 502 / TCP RST / timeout errors!
		if err != nil && hadCachedAnonPQ && runCtx.Err() == nil && fm != nil {
			_, _, stillSet := fm.ManifestAnonPQWire()
			if !stillSet || isXHTTPAuthOrEpochRejection(err) {
				if stillSet {
					fm.ClearManifestAnonPQKey()
				}
				sess, err = e.dialSessionForEndpoint(cfg, fm, activeIdx, activeEp)
			}
		}

		// Phase B Event-Driven Tiered Failover: only when primary fails AND multiple endpoints exist,
		// run bounded tiered burst probe (Stage 1 direct -> Stage 2 cdn -> Stage 3 bridge) without 20s beacons!
		// Never fail over out of strict Whitelist Mail mode onto direct VPS/CDN endpoints.
		if err != nil && fm.Count() > 1 && runCtx.Err() == nil && cfg.Carrier != CarrierMail {
			fm.RecordOutcome(activeIdx, false, 0)
			bestIdx, bestEp, bestRTT, selErr := fm.SelectBestEndpoint(runCtx, activeIdx, func(pCtx context.Context, _ int, cand EndpointConfig) (time.Duration, error) {
				pt0 := time.Now()
				candCfg := cfg.ConfigForEndpoint(cand)
				pref := "direct"
				if candCfg.Carrier == CarrierMail {
					pref = "mail"
				} else if candCfg.Carrier == CarrierXHTTP || NormalizeTier(cand.Tier) == TierCDN {
					pref = "xhttp"
				}
				c, cerr := e.dialSingleHelixCarrier(pCtx, candCfg, pref)
				if cerr != nil {
					return 0, cerr
				}
				_ = c.Close()
				return time.Since(pt0), nil
			})
			if selErr == nil && bestIdx >= 0 {
				if changed, _ := fm.SetActive(bestIdx); changed {
					e.failovers.Add(1)
					e.Logf("Phase B Tiered Failover: %s (%s) -> %s (%s, probe=%dms)",
						activeEp.Name, activeEp.Tier, bestEp.Name, bestEp.Tier, bestRTT.Milliseconds())
				}
				usedIdx, usedEp = bestIdx, bestEp
				sess, err = e.dialSessionForEndpoint(cfg, fm, usedIdx, usedEp)
			}
		}
		durMs := float64(time.Since(t0).Milliseconds())

		e.sessMu.Lock()
		if e.helixFlight == fl {
			e.helixFlight = nil
		}
		if err == nil {
			if e.stopGen.Load() != gen {
				e.sessMu.Unlock()
				_ = sess.Close()
				fl.err = errors.New("engine stopped during helix session setup")
				close(fl.done)
				return
			}
			e.helixSess = sess
			fl.sess = sess
			if e.udpSidecar != nil {
				_ = e.udpSidecar.Close()
				e.udpSidecar = nil
			}
		} else {
			fl.err = err
		}
		e.sessMu.Unlock()
		close(fl.done)

		if err == nil {
			// v8.1: Install E2E Conflux control-plane extension handler for:
			//   - CmdManifest (0x0E): Signed Server Statement (Swell ePrint 2026/2924) auto-updating pool/SNIs!
			//   - CmdUDPMigrate (0x0F): Stork direct-UDP connection migration (arXiv:2610.06179) from Stage 2/3!
			exitSpubB, _ := DecodeKey32(usedEp.EffectiveExitStaticPub(cfg))
			exitPSK := usedEp.EffectiveExitPSK(cfg)
			sess.SetControlExtensionHandler(func(targetSess *conflux.Session, cmd byte, payload []byte) {
				switch cmd {
				case conflux.CmdManifest:
					stmt, uerr := helix_crypto.UnmarshalSignedStatement(payload)
					if uerr != nil {
						return
					}
					if applied, m, aerr := fm.ApplySignedManifest(stmt, exitSpubB); aerr != nil {
						e.Logf("Aether-Manifest v8.1 rejected signed statement: %v", aerr)
					} else if applied {
						// XV-CP-01: Push rotated ML-KEM-768 anonymity key directly into active session!
						if pqEp, pqEK, ok := fm.ManifestAnonPQWire(); ok {
							targetSess.UpdateAnonPQKey(pqEp, pqEK)
						}
						e.Logf("Aether-Manifest v8.1 applied signed statement (epoch=%d, endpoints=%d, altSNIs=%d, caps=%v)",
							m.Epoch, len(m.Endpoints), len(m.AltSNIs), m.Capabilities)
					}
				case conflux.CmdUDPMigrate:
					if (!cfg.UDPFastPath && cfg.UDPBulkPacingMbps <= 0) || NormalizeStealthProfile(cfg.StealthProfile) == StealthDAITAMax {
						return
					}
					// Direct tier already attaches UDP-Sidecar directly via wantUDP; skip redundant
					// Stork migration race on Direct unless no direct attach is active and UDP is down!
					if NormalizeTier(usedEp.Tier) == TierDirect && e.udpAttachActive.Load() {
						return
					}
					offer, oerr := udpsidecar.UnmarshalMigrationOffer(payload)
					if oerr != nil {
						return
					}
					// CO-05: Strictly validate Stork migration offer (literal public IP matching allowed endpoint,
					// never under StrictMode, CarrierMail, Stage 2/3 without explicit opt-in, loopback, or RFC1918).
					if !isAllowedUDPMigrationOffer(offer, cfg, usedEp, fm) {
						return
					}
					e.sessMu.Lock()
					alreadyHealthy := e.udpSidecar != nil && e.udpSidecar.Healthy()
					stillCurrent := e.stopGen.Load() == gen && e.helixSess == targetSess
					e.sessMu.Unlock()
					if !stillCurrent || alreadyHealthy {
						return
					}
					if !e.udpAttachActive.CompareAndSwap(false, true) {
						return
					}
					defer e.udpAttachActive.Store(false)
					mCtx, mCancel := context.WithTimeout(runCtx, 2*time.Second)
					defer mCancel()
					uc, rtt, merr := udpsidecar.AttachMigratedClient(mCtx, offer, targetSess, udpsidecar.ClientOptions{
						ServerStaticPub: exitSpubB,
						FallbackKey:     exitPSK,
						EnableFEC:       true,
						SendCPSWarmup:   true,
						DialUDP:         e.makeOuterUDPDialer(),
					})
					if merr != nil {
						return
					}
					e.sessMu.Lock()
					if e.stopGen.Load() != gen || e.helixSess != targetSess {
						e.sessMu.Unlock()
						_ = uc.Close()
						return
					}
					if e.udpSidecar != nil {
						_ = e.udpSidecar.Close()
					}
					e.udpSidecar = uc
					e.sessMu.Unlock()
					e.Logf("Stork v8.1 migrated UDP fast-path directly to Exit %s/udp (rtt=%dms, SW-RLNC+Olympus)",
						offer.DirectAddr(), rtt.Milliseconds())
				}
			})

			// Phase C: Optionally attach lightweight stateless Helix-UDP-Sidecar (LWO/CPS + SW-RLNC + Olympus bulk)
			// on direct endpoints when enabled and NOT in DAITA-Max stealth profile!
			wantUDP := (cfg.UDPFastPath || cfg.UDPBulkPacingMbps > 0) &&
				NormalizeStealthProfile(cfg.StealthProfile) != StealthDAITAMax &&
				NormalizeTier(usedEp.Tier) == TierDirect &&
				usedEp.Carrier != CarrierMail &&
				cfg.Carrier != CarrierMail
			if wantUDP && e.udpAttachActive.CompareAndSwap(false, true) {
				uPort := usedEp.UDPPort
				if uPort == 0 {
					uPort = cfg.UDPSidecarPort
				}
				if uPort == 0 {
					uPort = usedEp.TCPPort
				}
				uAddr := fmt.Sprintf("%s:%d", usedEp.ServerHost, uPort)
				spubB, _ := DecodeKey32(usedEp.EffectiveExitStaticPub(cfg))
				go func(targetSess *conflux.Session, addr string, spub []byte, fallbackKey string, expectedGen uint64) {
					defer e.udpAttachActive.Store(false)
					pCtx, pCancel := context.WithTimeout(runCtx, 2*time.Second)
					defer pCancel()
					uc, uerr := udpsidecar.AttachClient(pCtx, addr, targetSess, udpsidecar.ClientOptions{
						ServerStaticPub: spub,
						FallbackKey:     fallbackKey,
						EnableFEC:       true,
						SendCPSWarmup:   true,
						DialUDP:         e.makeOuterUDPDialer(),
					})
					if uerr != nil {
						return
					}
					e.sessMu.Lock()
					if e.stopGen.Load() != expectedGen || e.helixSess != targetSess {
						e.sessMu.Unlock()
						_ = uc.Close()
						return
					}
					if e.udpSidecar != nil {
						_ = e.udpSidecar.Close()
					}
					e.udpSidecar = uc
					e.sessMu.Unlock()
					if uc.Healthy() {
						e.Logf("Phase C Helix-UDP-Sidecar active on %s/udp (rtt=%dms, LWO+GF256-FEC, brutal=%dMbps)",
							addr, uc.RTT().Milliseconds(), cfg.UDPBulkPacingMbps)
					} else {
						e.Logf("Phase C Helix-UDP-Sidecar probed %s/udp -> blocked/unreachable; seamless TCP fallback active", addr)
					}
				}(sess, uAddr, spubB, usedEp.EffectiveExitPSK(cfg), gen)
			}
		}

		if err != nil {
			e.mu.Lock()
			e.lastConnectErr = err.Error()
			e.lastConnectReason = ExplainConnectError(err)
			e.mu.Unlock()
			if e.Diag != nil {
				e.Diag.Record(diag.Event{Level: "error", Carrier: "helix", Kind: "session_err", DurationMs: durMs, Error: diag.SanitizeError(err)})
			}
			return
		}
		e.mu.Lock()
		e.lastConnectErr = ""
		e.lastConnectReason = ""
		e.mu.Unlock()
		e.Logf("Aether-Helix v8.0 ready (HLX9/HLC9 Canonical X-Wing | Endpoint=%s[%s] via [%s], sid=%s, %.0fms)",
			usedEp.Name, usedEp.Tier, sess.ActiveCarrier(), sess.IDHex[:8], durMs)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Carrier:    "helix",
				Kind:       "session_ok",
				SessionID:  sess.IDHex[:8],
				DurationMs: durMs,
				Detail: map[string]any{
					"pq":              "X-Wing(X25519+Kemeleon-ML-KEM-768)",
					"multipath":       true,
					"via":             sess.ActiveCarrier(),
					"endpoint":        usedEp.Name,
					"tier":            usedEp.Tier,
					"stealth_profile": cfg.StealthProfile,
				},
			})
		}
	}()

	select {
	case <-fl.done:
		return fl.sess, fl.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// nextFailoverCarrier defines safe failover transitions.
// AUD-01: NEVER silently downgrade from CarrierHelix to unencrypted CarrierAnyTLS or CarrierHuma!
func nextFailoverCarrier(c CarrierMode) (CarrierMode, bool) {
	switch c {
	case CarrierMasque:
		return CarrierHelix, true
	case CarrierObscura:
		return CarrierHelix, true
	default:
		return "", false
	}
}

// SplitRouter returns the active immutable SplitRouter for the current engine session.
func (e *ClientEngine) SplitRouter() *SplitRouter {
	return e.splitRouter.Load()
}

// DialDirectContext opens a direct (non-tunneled) TCP connection to target, used by Split Tunneling.
// CO-12: Routes through e.getOuterDialer() when set so Windows/Android TUN bypass never loops.
func (e *ClientEngine) DialDirectContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	t0 := time.Now()
	var (
		conn net.Conn
		err  error
	)
	if outer := e.getOuterDialer(); outer != nil {
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		conn, err = outer(dctx, "tcp", target)
		cancel()
	} else {
		d := netutil.DisableMultipathTCPDialer(&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		})
		conn, err = d.DialContext(ctx, "tcp", target)
	}
	durMs := float64(time.Since(t0).Milliseconds())
	if err != nil {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: "direct", Kind: "stream_err", Target: target, DurationMs: durMs, Error: diag.SanitizeError(err)})
		}
		return nil, err
	}
	e.directConns.Add(1)
	if e.Diag != nil {
		e.Diag.Record(diag.Event{Carrier: "direct", Kind: "stream_ok", Target: target, DurationMs: durMs})
	}
	// Stage 3 R0: Passively capture anonymized TLS record shapes on direct Split-Tunnel HTTPS flows
	// (KeepSNI=false -> ZERO user browsing domains/URLs ever written; non-TLS silently dropped).
	if col := e.getTelemetry(); col != nil {
		if _, port, perr := net.SplitHostPort(target); perr == nil && (port == "443" || port == "8443") {
			return col.WrapConn(conn, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:         "benign_direct",
					Carrier:       "direct_tls",
					Profile:       "benign",
					Workload:      "real_direct",
					ControlSource: "split_direct",
				},
				ServerSide: false,
				KeepSNI:    false,
				DropNonTLS: true,
			}), nil
		}
	}
	return conn, nil
}

// DialTarget opens a proxied (or split-tunnel direct) TCP connection to `target` ("host:port").
func (e *ClientEngine) DialTarget(target string) (io.ReadWriteCloser, error) {
	return e.DialTargetContext(context.Background(), target)
}

// DialTargetContext opens a proxied (or split-tunnel direct) TCP connection to `target` ("host:port") respecting ctx cancellation (MEM-P1-5).
func (e *ClientEngine) DialTargetContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.totalConns.Add(1)
	if sr := e.splitRouter.Load(); sr != nil && sr.MatchTarget(target) == RouteDirect {
		return e.DialDirectContext(ctx, target)
	}
	return e.dialProxyOnlyContext(ctx, target)
}

// DialProxyOnlyContext opens a strictly tunneled (proxy-only) TCP connection to `target`,
// unconditionally bypassing SplitRouter (CL-13: prevents TUN routing loops on fallback).
func (e *ClientEngine) DialProxyOnlyContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	e.totalConns.Add(1)
	return e.dialProxyOnlyContext(ctx, target)
}

func (e *ClientEngine) dialProxyOnlyContext(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	e.mu.Lock()
	cfg := e.cfg
	carrier := e.activeCarrier
	e.mu.Unlock()

	openAndConnect := func(c CarrierMode) (io.ReadWriteCloser, bool, error) {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		var st io.ReadWriteCloser
		var err error
		switch c {
		case CarrierHelix:
			hs, derr := e.ensureHelixContext(ctx)
			if derr != nil {
				return nil, ctx.Err() == nil, derr
			}
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			// Phase C (Mode 2) / XV-NC-05: When UDPBulkPacingMbps > 0 and UDP-Sidecar is healthy,
			// route streams over Brutal-paced reliable UDP with a strict 3s deadline + ctx watchdog
			// so dropped UDP replies immediately fall back to TCP Conflux!
			if cfg.UDPBulkPacingMbps > 0 {
				e.sessMu.Lock()
				uc := e.udpSidecar
				e.sessMu.Unlock()
				if uc != nil && uc.Healthy() {
					if bst, berr := uc.OpenBulkStream(cfg.UDPBulkPacingMbps); berr == nil {
						_ = bst.SetDeadline(time.Now().Add(3 * time.Second))
						stopBstCtx := context.AfterFunc(ctx, func() { _ = bst.Close() })
						bstWD := time.AfterFunc(3*time.Second, func() { _ = bst.Close() })
						werr := WriteConnectHeader(bst, target)
						if werr == nil {
							werr = ReadConnectReply(bst)
						}
						bstWD.Stop()
						stopBstCtx()
						if werr == nil && ctx.Err() == nil {
							_ = bst.SetDeadline(time.Time{})
							return bst, false, nil
						}
						_ = bst.Close()
						if ctx.Err() != nil {
							return nil, false, ctx.Err()
						}
					}
				}
			}
			st, err = hs.OpenStreamWithTarget(target)
			if err != nil {
				expired := hs.SessionExpired()
				e.sessMu.Lock()
				if e.helixSess == hs {
					_ = hs.Close()
					e.helixSess = nil
				}
				e.sessMu.Unlock()
				// v8.1.1: If the prior Helix session auto-closed (e.g. server idle eviction / restart),
				// transparently reconnect a fresh Conflux session ONCE instead of failing over to slower carriers!
				if ctx.Err() == nil && (expired || hs.IsClosed()) {
					if fresh, ferr := e.ensureHelixContext(ctx); ferr == nil {
						if st2, serr := fresh.OpenStreamWithTarget(target); serr == nil {
							return st2, false, nil
						}
					}
				}
				return nil, true, err
			}
			if ctx.Err() != nil {
				_ = st.Close()
				return nil, false, ctx.Err()
			}
			return st, false, nil

		case CarrierMasque, CarrierObscura, CarrierAnyTLS, CarrierHuma:
			var retryable bool
			st, retryable, err = e.openOptStream(ctx, c)
			if err != nil {
				return nil, retryable, err
			}
		default:
			return nil, false, fmt.Errorf("unknown carrier %s", c)
		}

		deadline := 7 * time.Second
		if c == CarrierHuma {
			deadline = 12 * time.Second
		}
		if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Now().Add(deadline))
		}
		stopCtx := context.AfterFunc(ctx, func() { _ = st.Close() })
		watchdog := time.AfterFunc(deadline, func() { _ = st.Close() })
		err = WriteConnectHeader(st, target)
		if err == nil {
			err = ReadConnectReply(st)
		}
		watchdog.Stop()
		stopCtx()
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			_ = st.Close()
			isCarrierErr := ctx.Err() == nil && !bytes.Contains([]byte(err.Error()), []byte("remote dial rejected"))
			if isCarrierErr {
				e.resetOptCarrierOnErr(c)
			}
			return nil, isCarrierErr, err
		}
		if dl, ok := st.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Time{})
		}
		return st, false, nil
	}

	t0 := time.Now()
	st, isCarrierErr, err := openAndConnect(carrier)
	for err != nil && isCarrierErr && cfg.Carrier == CarrierAuto {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "error", Carrier: string(carrier), Kind: "stream_err", Target: target, DurationMs: float64(time.Since(t0).Milliseconds()), Error: diag.SanitizeError(err)})
		}
		next, ok := nextFailoverCarrier(carrier)
		if !ok {
			break
		}
		e.failovers.Add(1)
		e.Logf("Carrier [%s] failed (%v) -> safe failover to [%s]", carrier, err, next)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "warn", Carrier: string(carrier), Kind: "failover", Target: target, Error: diag.SanitizeError(err), Detail: map[string]any{"to": next}})
		}
		e.mu.Lock()
		e.activeCarrier = next
		e.mu.Unlock()
		carrier = next
		st, isCarrierErr, err = openAndConnect(carrier)
	}
	if err != nil {
		if e.Diag != nil {
			e.Diag.Record(diag.Event{Level: "error", Carrier: string(carrier), Kind: "stream_err", Target: target, DurationMs: float64(time.Since(t0).Milliseconds()), Error: diag.SanitizeError(err)})
		}
		return nil, err
	}
	if e.Diag != nil {
		e.Diag.Record(diag.Event{Carrier: string(carrier), Kind: "stream_ok", Target: target, DurationMs: float64(time.Since(t0).Milliseconds())})
	}
	return st, nil
}

type rwcConn struct{ io.ReadWriteCloser }

func (rwcConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (rwcConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (rwcConn) SetDeadline(t time.Time) error      { return nil }
func (rwcConn) SetReadDeadline(t time.Time) error  { return nil }
func (rwcConn) SetWriteDeadline(t time.Time) error { return nil }

// Bridge dials `target` through the active Aether carrier (or directly if matched by Split Tunneling)
// and splices it bidirectionally with `local`, updating live TX/RX/ActiveConns counters (used by Android TUN stack).
func (e *ClientEngine) Bridge(local io.ReadWriteCloser, target string) {
	defer local.Close()
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	remote, err := e.DialTargetContext(runCtx, target)
	if err != nil {
		return
	}
	defer remote.Close()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	pipeBidirectionalContext(runCtx, local, remote, &e.txBytes, &e.rxBytes)
}

// BridgeProxyOnly dials `target` strictly through the Aether proxy tunnel (bypassing SplitRouter)
// and splices it bidirectionally with `local` (CL-13: safe TUN fallback without direct-dial routing loop).
func (e *ClientEngine) BridgeProxyOnly(local io.ReadWriteCloser, target string) {
	defer local.Close()
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	remote, err := e.DialProxyOnlyContext(runCtx, target)
	if err != nil {
		return
	}
	defer remote.Close()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	pipeBidirectionalContext(runCtx, local, remote, &e.txBytes, &e.rxBytes)
}

// BridgeDirect dials `target` directly (bypassing the Helix tunnel) and splices it bidirectionally with `local`
// (used by Android TUN when DNS-IP or TLS-SNI Split Tunneling selects direct bypass).
func (e *ClientEngine) BridgeDirect(local io.ReadWriteCloser, target string) {
	defer local.Close()
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	e.totalConns.Add(1)
	remote, err := e.DialDirectContext(runCtx, target)
	if err != nil {
		return
	}
	defer remote.Close()
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	pipeBidirectionalContext(runCtx, local, remote, &e.txBytes, &e.rxBytes)
}
