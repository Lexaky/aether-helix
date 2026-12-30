package core

import (
	"context"
	"crypto/ed25519"
	"io"
	"log"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/version"
)

// StartServer boots the full Aether-Helix server through three cohesive stages
// (IMPROVEMENT_PLAN §8.1): configuration/identity bootstrap, transport listeners,
// and background rotation/telemetry lifecycle loops.
func StartServer(cfg ServerConfig) (*Server, error) {
	boot, err := prepareServerBootstrap(cfg)
	if err != nil {
		return nil, err
	}

	var srvRef atomic.Pointer[Server]
	ls, err := startServerListeners(boot, &srvRef)
	if err != nil {
		boot.cleanup()
		return nil, err
	}

	srv := &Server{
		cfg:                boot.cfg,
		ctx:                boot.ctx,
		cancel:             boot.cancel,
		startedAt:          time.Now(),
		httpSrv:            ls.httpSrv,
		http1Idle:          ls.http1Idle,
		realityLn:          ls.realityLn,
		opt:                ls.optSrv,
		helixReg:           ls.helixReg,
		udpSidecar:         ls.udpSidecarSrv,
		xhttpSrv:           ls.xhttpSrv,
		xhttpOriginHTTP:    ls.xhttpOriginHTTP,
		mailSrvs:           ls.mailSrvs,
		userStore:          boot.userStore,
		ownsUserStore:      boot.ownsUserStore,
		revokeUnsub:        ls.revokeUnsub,
		Diag:               boot.rec,
		Telemetry:          boot.telCol,
		serverStaticSeed:   append([]byte(nil), boot.seed...),
		serverStaticPub:    boot.srvPub,
		anonPQRing:         boot.anonPQRing,
		manifestPub:        boot.manifestPub,
		manifestPriv:       boot.manifestPriv,
		manifestWitness:    append([]ed25519.PrivateKey(nil), boot.cfg.ManifestWitnessKeys...),
		userManifestCache:  make(map[userManifestCacheKey][]byte),
		userManifestChains: make(map[userManifestChainKey]*userManifestChainState),
		userSyncedEpoch:    make(map[[8]byte]uint64),
		activeSessions:     make(map[[16]byte]*conflux.Session),
		activeSessionMail:  make(map[[16]byte]bool),
		certPinHex:         ls.certPinHex,
		certPin:            ls.certPin,
		certPinDualB64:     boot.certPinDualB64,
		effectiveSNI:       boot.cfg.SNI,
		realityDonor:       ls.activeDonor,
	}

	// Sign initial Epoch=1 Signed Server Statement (Swell ePrint 2026/2924).
	// RL-02 / XV-NC-02: When multi-user R7 subset containment is active (pool > 8), NEVER broadcast
	// the full donor pool in the global manifest; per-user subsets are signed on demand per session!
	globalAltSNIs := srv.AllowedAltSNIs()
	if srv.isR7PerUserSNIActive() {
		globalAltSNIs = nil
	}
	_, _ = srv.UpdateSignedManifest(helix_crypto.ServerManifest{
		Epoch:         1,
		AltSNIs:       globalAltSNIs,
		DirectUDPHost: strings.TrimSpace(boot.cfg.PublicIP),
		DirectUDPPort: ls.udpSidecarActualPort,
		XHTTPPath:     ls.xhttpSrv.BasePath(),
		Capabilities:  []string{"swrlnc", "olympus-rlcc", "uniproxy", "stork", "h2wf", "netguise", "hlx91", "akem-pq-fs", "akem-pq-wire", "manifest-chain"},
	})
	srvRef.Store(srv)

	startServerBackgroundLoops(srv, boot, ls)

	boot.rec.Record(diag.Event{
		Carrier: "system",
		Kind:    "server_started",
		Detail: map[string]any{
			"version":         "Aether-Helix v" + version.Version,
			"public_ip":       boot.cfg.PublicIP,
			"tcp_port":        boot.cfg.TCPPort,
			"sni":             boot.cfg.SNI,
			"reality_donor":   ls.activeDonor,
			"donor_pool_size": ls.poolSize,
			"stealth_profile": boot.cfg.StealthProfile,
			"spub_prefix":     srv.ServerStaticPubB64()[:min(8, len(srv.ServerStaticPubB64()))],
			"pq_algo":         "Helix-v8.3(HLXA/R4-PQAnonFS+R5-ManifestChain+R8-TLSident+SWRLNC-R6+OlympusRLCC-R6)",
			"carriers":        ls.optSrv.Banner(),
			"diag_log":        boot.cfg.DiagLogPath,
			"telemetry_dir":   boot.cfg.TelemetryDir,
		},
	})

	log.Printf("[Aether-Helix v%s Server] READY -> Reality+O1Users+R4Wire+R5Chain+R7Sub+R8Parity+R0Tel(%v)+NoMPTCP+(:%d/tcp -> %s, pool=%d) | XHTTP=%s(H2WF) | MailDrafts=%d | UDP-Sidecar=%v | Stealth=%s | %s",
		version.Version, boot.telCol != nil, boot.cfg.TCPPort, ls.activeDonor, ls.poolSize, ls.xhttpSrv.BasePath(), ls.mailCfgCount, ls.udpSidecarSrv != nil, boot.cfg.StealthProfile, ls.optSrv.Banner())
	return srv, nil
}

func startServerBackgroundLoops(srv *Server, boot *serverBootstrap, ls *serverListenerSet) {
	srvCtx := boot.ctx
	rec := boot.rec
	helixReg := ls.helixReg

	for _, retryCfg := range ls.mailRetryCfgs {
		srv.bgWG.Add(1)
		go func(ctx context.Context, s *Server, mcfg mail_carrier.Config) {
			defer s.bgWG.Done()
			provTag := mcfg.Provider
			onMailStream := func(st io.ReadWriteCloser) {
				rec.Record(diag.Event{Carrier: "mail", Kind: "session_ok", Detail: map[string]any{"via": "mail", "provider": provTag}})
				if err := helixReg.HandleCarrierLeg(st, "mail"); err != nil {
					rec.Record(diag.Event{Level: "warn", Carrier: "mail", Kind: "session_err", Error: diag.SanitizeError(err), Detail: map[string]any{"via": "mail", "provider": provTag}})
				}
			}
			backoff := 5 * time.Second
			firstAttempt := true
			for ctx.Err() == nil {
				if !firstAttempt {
					t := time.NewTimer(backoff)
					select {
					case <-ctx.Done():
						t.Stop()
						return
					case <-t.C:
					}
				}
				firstAttempt = false
				ms, merr := mail_carrier.StartServer(ctx, mcfg, onMailStream)
				if merr != nil {
					log.Printf("[Aether-Mail:%s] IMAP connect failed (%v); retrying in %s while :%d Reality stays active", mcfg.Provider, merr, backoff, boot.cfg.TCPPort)
					backoff = min(backoff*2, 60*time.Second)
					continue
				}
				s.mailMu.Lock()
				if ctx.Err() != nil {
					s.mailMu.Unlock()
					_ = ms.Close()
					return
				}
				s.mailSrvs = append(s.mailSrvs, ms)
				s.mailMu.Unlock()
				return
			}
		}(srvCtx, srv, retryCfg)
	}

	// R4-wire: Periodically rotate the ML-KEM-768 anonymity key ring (default 6h, 12h grace window).
	rotInterval := boot.cfg.AnonPQRotateInterval
	if rotInterval == 0 {
		rotInterval = 6 * time.Hour
	}
	if rotInterval > 0 {
		srv.bgWG.Add(1)
		go func(ctx context.Context, s *Server, interval time.Duration) {
			defer s.bgWG.Done()
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if ep, _, rerr := s.RotateAnonPQEpoch(); rerr == nil {
						log.Printf("[Aether-R4] Rotated ML-KEM-768 anonymity epoch -> %d (evicted expired keys wiped)", ep)
					}
				}
			}
		}(srvCtx, srv, rotInterval)
	}

	if boot.telCol != nil {
		srv.bgWG.Add(1)
		go func(ctx context.Context, s *Server, col *telemetry.Collector) {
			defer s.bgWG.Done()
			emit := func(kind string) {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				var anonEp uint64
				if s.anonPQRing != nil {
					if ep, _, ok := s.anonPQRing.Active(); ok {
						anonEp = ep
					}
				}
				det := map[string]any{
					"active_donor":   s.RealityDonor(),
					"manifest_epoch": s.SignedManifestEpoch(),
					"anon_pq_epoch":  anonEp,
					"goroutines":     runtime.NumGoroutine(),
					"heap_mb":        float64(ms.HeapAlloc) / (1024.0 * 1024.0),
				}
				if s.realityLn != nil {
					det["reality_authed"] = s.realityLn.AuthedCount.Load()
					det["reality_direct"] = s.realityLn.DirectCount.Load()
					det["reality_fallbacks"] = s.realityLn.FallbackCount.Load()
					det["sniff_dropped"] = s.realityLn.SniffDroppedCount.Load()
					det["fallback_dropped"] = s.realityLn.FallbackDroppedCount.Load()
					det["donor_rotations"] = s.realityLn.DonorRotationCount.Load()
				}
				col.RecordEvent(telemetry.DPIEvent{
					Kind:    kind,
					Carrier: "system",
					SNI:     s.EffectiveSNI(),
					Detail:  det,
				})
			}
			emit("vps_started")
			t := time.NewTicker(15 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					emit("health_heartbeat")
				}
			}
		}(srvCtx, srv, boot.telCol)
	}
}

// Close tears down all active listeners, proxy splices, stores, and diagnostic recorders cleanly.
func (s *Server) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	// R2-CR-10: Always unsubscribe Server's OnRevoke callback (even for non-owned external
	// ServerConfig.UserStore) so closures and auto-started reaper goroutines never leak.
	if s.revokeUnsub != nil {
		s.revokeUnsub()
	}
	if s.opt != nil {
		s.opt.Close()
	}
	var firstErr error
	if s.httpSrv != nil {
		if err := s.httpSrv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.http1Idle != nil {
		s.http1Idle.Close()
	}
	if s.realityLn != nil {
		_ = s.realityLn.Close()
	}
	if s.helixReg != nil {
		_ = s.helixReg.Close()
	}
	if s.udpSidecar != nil {
		_ = s.udpSidecar.Close()
	}
	if s.xhttpOriginHTTP != nil {
		_ = s.xhttpOriginHTTP.Close()
	}
	if s.xhttpSrv != nil {
		_ = s.xhttpSrv.Close()
	}
	s.mailMu.Lock()
	allMail := s.mailSrvs
	s.mailSrvs = nil
	s.mailMu.Unlock()
	for _, ms := range allMail {
		if ms != nil {
			_ = ms.Close()
		}
	}
	// R2-NC-32: Wait for all tracked background lifecycle goroutines (RotateAnonPQEpoch,
	// mail reconnect retries, telemetry heartbeats) to exit BEFORE closing key rings or wiping serverStaticSeed.
	s.bgWG.Wait()
	if s.ownsUserStore && s.userStore != nil {
		_ = s.userStore.Close()
	}
	if s.anonPQRing != nil {
		s.anonPQRing.Close()
	}
	if s.Telemetry != nil {
		s.Telemetry.Close()
	}
	if s.Diag != nil {
		s.Diag.Close()
	}
	s.seedMu.Lock()
	clear(s.serverStaticSeed)
	s.seedMu.Unlock()
	return firstErr
}
