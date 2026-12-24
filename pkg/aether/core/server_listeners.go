package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/xhttp_carrier"
	"proto-lab/pkg/fep"
)

// serverListenerSet holds all live transport listeners, registries, and handlers
// created during server startup (IMPROVEMENT_PLAN §8.1).
type serverListenerSet struct {
	httpSrv              *http.Server
	realityLn            *reality.Listener
	optSrv               *optServerCarriers
	helixReg             *conflux.ServerRegistry
	udpSidecarSrv        *udpsidecar.Server
	udpSidecarActualPort uint16
	xhttpSrv             *xhttp_carrier.Server
	xhttpOriginHTTP      *http.Server
	mailSrvs             []*mail_carrier.Server
	mailRetryCfgs        []mail_carrier.Config
	mailCfgCount         int
	humaSrv              *netguise_huma.Server
	anytlsSrv            *anytls_tcp.Server
	certPinHex           string
	certPin              [32]byte
	activeDonor          string
	poolSize             int
}

func startServerListeners(boot *serverBootstrap, srvRef *atomic.Pointer[Server]) (*serverListenerSet, error) {
	cfg := boot.cfg
	rec := boot.rec
	telCol := boot.telCol
	srvCtx := boot.ctx
	proxyOpts := boot.proxyOpts
	userStore := boot.userStore
	legacyPSK := boot.legacyPSK

	var anonUserLookup func([8]byte) (string, bool)
	if userStore != nil {
		anonUserLookup = userStore.LookupSecret
	}

	// Strict explicit server identity key enforcement by default (never silently fall back to PSK derivation).
	helixOpts := helix_crypto.Options{
		ServerStaticSeed:         boot.seed,
		PrevServerStaticSeed:     cfg.PrevServerStaticSeed,
		RequireExplicitServerKey: !cfg.AllowPSKServerKeyFallback,
		StealthProfile:           cfg.StealthProfile,
		EnableScheduleDriven:     cfg.StealthProfile == StealthDAITAMax,
		AnonPQRing:               boot.anonPQRing,
		AnonUserLookup:           anonUserLookup,
	}

	srvSessCfg := conflux.DefaultMultiPathConfig()
	srvSessCfg.StealthProfile = cfg.StealthProfile
	srvSessCfg.OnDatagram = func(sess *conflux.Session, flowID uint32, payload []byte) {
		handleServerUDPDatagram(srvCtx, sess, flowID, payload, rec, proxyOpts)
	}

	helixReg := conflux.NewServerRegistryWithConfig(legacyPSK, helixOpts, srvSessCfg, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "helix", rec, nil, proxyOpts)
	})

	// Phase C: Start lightweight zero-dependency Helix-UDP-Sidecar (LWO/CPS + SW-RLNC + Olympus RL-CC + Stork).
	var udpSidecarSrv *udpsidecar.Server
	var udpSidecarActualPort uint16
	if cfg.UDPSidecarPort >= 0 {
		uPort := cfg.UDPSidecarPort
		if uPort == 0 {
			uPort = cfg.TCPPort
		}
		us, uerr := udpsidecar.StartServer(fmt.Sprintf(":%d", uPort), boot.srvPub, cfg.PSK, func(sess *conflux.Session, bst *udpsidecar.BulkStream) {
			HandleServerStreamFullWithOptions(bst, "udp-brutal", rec, nil, proxyOpts)
		})
		if uerr != nil {
			log.Printf("[Aether-UDP-Sidecar] disabled on :%d/udp (%v); TCP fallback active", uPort, uerr)
		} else {
			udpSidecarSrv = us
			if ua, ok := us.Addr().(*net.UDPAddr); ok && ua.Port > 0 {
				udpSidecarActualPort = uint16(ua.Port)
			} else {
				udpSidecarActualPort = uint16(uPort)
			}
		}
	}

	// Register session lifecycle hooks for UDP-Sidecar binding, Signed Server Statement push (CmdManifest),
	// and Stork Direct-UDP Migration offer (CmdUDPMigrate, arXiv:2610.06179)!
	helixReg.SetSessionLifecycleHooks(
		func(sess *conflux.Session, master [32]byte) {
			if udpSidecarSrv != nil {
				_ = udpSidecarSrv.BindSession(sess, master)
			}
			if liveSrv := srvRef.Load(); liveSrv != nil {
				if ep := liveSrv.SignedManifestEpoch(); ep > 0 && sess.MarkManifestPushed(ep) {
					if mw := liveSrv.SignedManifestBytes(); len(mw) > 0 {
						_ = sess.SendControlExtension(conflux.CmdManifest, mw)
					}
				}
			}
			if udpSidecarSrv != nil && sess.ActiveCarrier() != "mail" && strings.TrimSpace(cfg.PublicIP) != "" && udpSidecarActualPort > 0 && sess.MarkUDPMigrateOffered() {
				if offer, oerr := udpsidecar.NewMigrationOffer(strings.TrimSpace(cfg.PublicIP), udpSidecarActualPort, 90*time.Second); oerr == nil {
					if rawOffer, merr := offer.Marshal(); merr == nil {
						_ = sess.SendControlExtension(conflux.CmdUDPMigrate, rawOffer)
					}
				}
			}
		},
		func(sid [16]byte) {
			if udpSidecarSrv != nil {
				udpSidecarSrv.UnbindSession(sid)
			}
		},
	)
	if userStore != nil {
		helixReg.SetUserCallbacks(userStore.TryAcquireSession, userStore.ReleaseSession)
		userStore.OnRevoke(func(uid [8]byte) {
			kicked := helixReg.KickUser(uid)
			rec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "user_revoked_kicked",
				Detail: map[string]any{
					"user_id": fmt.Sprintf("%x", uid[:]),
					"kicked":  kicked,
				},
			})
			log.Printf("[Aether-Users] Revoked user %x -> kicked %d active Conflux session(s)", uid[:], kicked)
		})
	}

	humaSrv := netguise_huma.NewServerWithOptions(cfg.PSK, netguise_huma.ServerOptions{}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "huma", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	humaSrv.SetDiag(rec)

	anytlsRC := fep.NewReplayCache()
	anytlsSrv := anytls_tcp.NewServerWithOptions(cfg.PSK, anytls_tcp.ServerOptions{
		PaddingScheme: cfg.AnyTLSPaddingScheme,
		AllowEKMAuth:  true,
		ReplayCache:   anytlsRC,
	}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "anytls", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	anytlsSrv.SetDiag(rec)

	probeKey := sha256.Sum256([]byte("aether-selfprobe-" + cfg.PSK))
	probeAEAD, _ := chacha20poly1305.New(probeKey[:])
	diagRC := fep.NewReplayCache()
	probeRC := fep.NewReplayCache()
	h2RC := fep.NewReplayCache()
	verifyDiag := func(r *http.Request) bool {
		return VerifyDiagEKMRequest(r, cfg.PSK, diagRC)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		anytlsSrv.HandleHTTP(w, r, humaSrv)
	})
	mux.HandleFunc("/api/v1/diag", func(w http.ResponseWriter, r *http.Request) {
		if !verifyDiag(r) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodDelete || (r.Method == http.MethodPost && r.URL.Query().Get("reset") == "1") {
			rec.Reset()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec.Snapshot())
	})
	mux.HandleFunc("/api/v1/telemetry/stats", func(w http.ResponseWriter, r *http.Request) {
		if !verifyDiag(r) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(telCol.Stats())
	})
	mux.HandleFunc("/api/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			humaSrv.ServeHTTP(w, r)
			return
		}
		ct, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || len(ct) < 12+chacha20poly1305.Overhead {
			humaSrv.ServeHTTP(w, r)
			return
		}
		plain, err := probeAEAD.Open(nil, ct[:12], ct[12:], nil)
		if err != nil || string(plain) != "AETHER-PROBE-V1" {
			humaSrv.ServeHTTP(w, r)
			return
		}
		var probeKey16 [16]byte
		probeTag := sha256.Sum256(append([]byte("probe:"), ct[:12]...))
		copy(probeKey16[:], probeTag[:16])
		if !probeRC.CheckAndAdd(probeKey16) {
			humaSrv.ServeHTTP(w, r)
			return
		}
		rec.Record(diag.Event{Carrier: "probe", Kind: "self_probe_ok", Peer: r.RemoteAddr})
		nonce := make([]byte, 12)
		_, _ = rand.Read(nonce)
		resp := probeAEAD.Seal(nonce, nonce, []byte("AETHER-OK-V1"), nil)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(resp)
	})
	mux.HandleFunc(h2connect.EndpointPath, h2connect.NewServerHandlerWithOptions(legacyPSK, h2connect.ServerOptions{
		CoverHandler:        humaSrv,
		ReplayCache:         h2RC,
		AcceptLegacyHeaders: true,
		UserResolver:        extractHTTPRequestUser,
	}, func(st io.ReadWriteCloser) {
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": "h2connect"}})
		if err := helixReg.HandleCarrierLeg(st, "h2connect"); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "h2connect"}})
		}
	}))

	// Phase D: CDN-compatible Helix-XHTTP Split-HTTP carrier.
	var xhttpUserLookup func([8]byte) (string, bool)
	if userStore != nil {
		xhttpUserLookup = userStore.LookupSecret
	}
	xhttpRC := fep.NewReplayCache()
	xhttpSrv := xhttp_carrier.NewServer(legacyPSK, xhttp_carrier.ServerOptions{
		BasePath:         cfg.XHTTPPath,
		ServerStaticPub:  boot.srvPub,
		ServerStaticPriv: boot.srvStaticPriv,
		AnonPQRing:       boot.anonPQRing,
		UserLookup:       xhttpUserLookup,
		CoverHandler:     humaSrv,
		ReplayCache:      xhttpRC,
	}, func(st io.ReadWriteCloser) {
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": "xhttp"}})
		if err := helixReg.HandleCarrierLeg(st, "xhttp"); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "xhttp"}})
		}
	})
	mux.Handle(xhttpSrv.BasePath()+"/", xhttpSrv)

	var xhttpOriginHTTP *http.Server
	if originAddr := strings.TrimSpace(cfg.XHTTPOriginAddr); originAddr != "" {
		oLn, oErr := netutil.ListenTCPNoMPTCP(srvCtx, "tcp", originAddr)
		if oErr != nil {
			log.Printf("[Aether-XHTTP Origin] listen %s failed: %v", originAddr, oErr)
		} else {
			xhttpOriginHTTP = &http.Server{
				Handler:           xhttpSrv,
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() { _ = xhttpOriginHTTP.Serve(oLn) }()
			log.Printf("[Aether-XHTTP Origin] listening on http://%s%s (ready for Caddy/Nginx/Cloudflare Tunnel)",
				oLn.Addr().String(), xhttpSrv.BasePath())
		}
	}

	// Whitelist Mode: Optional IMAP4rev1 Drafts carrier(s).
	var mailSrvs []*mail_carrier.Server
	var mailRetryCfgs []mail_carrier.Config
	var rawMailCfgs []mail_carrier.Config
	if strings.TrimSpace(cfg.MailCarrier.Username) != "" || strings.TrimSpace(cfg.MailCarrier.Password) != "" {
		rawMailCfgs = append(rawMailCfgs, cfg.MailCarrier)
	}
	for _, extra := range cfg.MailCarriers {
		if strings.TrimSpace(extra.Username) != "" || strings.TrimSpace(extra.Password) != "" {
			rawMailCfgs = append(rawMailCfgs, extra)
		}
	}

	cleanupListeners := func() {
		for _, ms := range mailSrvs {
			_ = ms.Close()
		}
		if xhttpOriginHTTP != nil {
			_ = xhttpOriginHTTP.Close()
		}
		if xhttpSrv != nil {
			_ = xhttpSrv.Close()
		}
		if udpSidecarSrv != nil {
			_ = udpSidecarSrv.Close()
		}
		_ = helixReg.Close()
		_ = humaSrv.Close()
	}

	var mailCfgs []mail_carrier.Config
	seenMail := make(map[string]struct{}, len(rawMailCfgs))
	for _, mc := range rawMailCfgs {
		if strings.TrimSpace(mc.PSK) == "" {
			mc.PSK = cfg.PSK
		}
		mc = mc.Normalized()
		if err := mc.Validate(); err != nil {
			cleanupListeners()
			return nil, fmt.Errorf("mail carrier config (%s): %w", mc.Username, err)
		}
		dedupKey := strings.ToLower(mc.ServerAddr + "|" + mc.Username + "|" + mc.Channel)
		if _, dup := seenMail[dedupKey]; dup {
			continue
		}
		seenMail[dedupKey] = struct{}{}
		if mc.Logf == nil {
			mc.Logf = log.Printf
		}
		mailCfgs = append(mailCfgs, mc)
	}

	for _, mcfg := range mailCfgs {
		provTag := mcfg.Provider
		onMailStream := func(st io.ReadWriteCloser) {
			rec.Record(diag.Event{Carrier: "mail", Kind: "session_ok", Detail: map[string]any{"via": "mail", "provider": provTag}})
			if err := helixReg.HandleCarrierLeg(st, "mail"); err != nil {
				rec.Record(diag.Event{Level: "warn", Carrier: "mail", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "mail", "provider": provTag}})
			}
		}
		ms, merr := mail_carrier.StartServer(srvCtx, mcfg, onMailStream)
		if merr != nil {
			if cfg.AllowPrivateForTest {
				cleanupListeners()
				return nil, fmt.Errorf("start mail carrier (%s): %w", mcfg.Username, merr)
			}
			log.Printf("[Aether-Mail:%s] initial IMAP connect failed (%v); retrying in background while :%d Reality stays active", mcfg.Provider, merr, cfg.TCPPort)
			mailRetryCfgs = append(mailRetryCfgs, mcfg)
		} else {
			mailSrvs = append(mailSrvs, ms)
		}
	}

	optSrv, err := startOptServerCarriers(srvCtx, cfg, boot.cert, mux, humaSrv, helixReg, rec, verifyDiag)
	if err != nil {
		cleanupListeners()
		return nil, err
	}

	mux.Handle("/", humaSrv)

	var ln *reality.Listener
	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       0,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if ln != nil {
				if uid, sec, ok := ln.LookupConnUser(c); ok {
					return context.WithValue(ctx, httpConnUserKey{}, httpConnUserVal{userID: uid, userSecret: sec})
				}
			}
			return ctx
		},
		ConnState: func(c net.Conn, cs http.ConnState) {
			if (cs == http.StateClosed || cs == http.StateHijacked) && ln != nil {
				ln.ForgetConnUser(c)
			}
		},
	}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{
		MaxUploadBufferPerConnection: 16 << 20,
		MaxUploadBufferPerStream:     4 << 20,
		MaxReadFrameSize:             65536,
		IdleTimeout:                  0,
		ReadIdleTimeout:              45 * time.Second,
		PingTimeout:                  15 * time.Second,
	}); err != nil {
		optSrv.Close()
		cleanupListeners()
		return nil, err
	}

	rawLn, err := netutil.ListenTCPNoMPTCP(srvCtx, "tcp", fmt.Sprintf(":%d", cfg.TCPPort))
	if err != nil {
		optSrv.Close()
		cleanupListeners()
		return nil, fmt.Errorf("tcp listen :%d: %w", cfg.TCPPort, err)
	}

	var userLookupFn func([8]byte) (string, bool)
	if userStore != nil {
		userLookupFn = userStore.LookupSecret
	}
	var wrapWireFn func(net.Conn, string) (net.Conn, func(reality.WireConnVerdict))
	var onDonorEvFn func(kind, donor, detail string)
	if telCol != nil {
		stealthProf := cfg.StealthProfile
		wrapWireFn = func(raw net.Conn, remoteIP string) (net.Conn, func(reality.WireConnVerdict)) {
			peerHash := telCol.HashPeer(remoteIP)
			tap := telCol.WrapConn(raw, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:    "vps_incoming",
					Carrier:  "reality",
					Profile:  stealthProf,
					Workload: "live_vpn",
					PeerHash: peerHash,
				},
				ServerSide: true,
				KeepSNI:    true,
			})
			return tap, func(v reality.WireConnVerdict) {
				tap.UpdateMeta(func(m *telemetry.FlowMeta) {
					m.AuthMode = v.AuthMode
					if v.SNI != "" {
						m.SNI = v.SNI
					}
					switch v.AuthMode {
					case "direct":
						m.Label = "helix_vps_direct"
						m.Carrier = "direct"
					case "http":
						m.Label = "helix_vps_http"
						m.Carrier = "h2"
					default:
						m.Label = "vps_probe_fallback"
						m.Carrier = "fallback"
						m.Workload = "probe"
					}
				})
				if strings.HasPrefix(v.AuthMode, "fallback") {
					telCol.RecordEvent(telemetry.DPIEvent{
						Kind:    "vps_probe_fallback",
						Carrier: "fallback",
						SNI:     v.SNI,
						FlowID:  tap.FlowID(),
						Detail: map[string]any{
							"auth_mode": v.AuthMode,
							"donor":     v.Donor,
							"peer_hash": peerHash,
						},
					})
				}
			}
		}
		onDonorEvFn = func(kind, donor, detail string) {
			telCol.RecordEvent(telemetry.DPIEvent{
				Kind:    kind,
				Carrier: "reality",
				SNI:     donor,
				Detail:  map[string]any{"detail": detail},
			})
		}
	}

	ln = reality.NewListenerWithOptions(rawLn, boot.cert, legacyPSK, cfg.RealityDonor, rec, reality.ListenerOptions{
		ServerStaticSeed:      boot.seed,
		PrevServerStaticSeed:  cfg.PrevServerStaticSeed,
		AllowedShortIDs:       cfg.AllowedShortIDs,
		UserLookup:            userLookupFn,
		DonorList:             boot.donorList,
		DonorPool:             boot.donorPool,
		AutoScanDonor:         cfg.DonorAuto,
		ParityRefreshInterval: cfg.DonorRotationInterval,
		SkipInitialProbe:      boot.skipInitialProbe,
		SigningKeyRSA:         boot.rsaSigner,
		AllowedSNIs:           cfg.AllowedSNIs,
		WrapWireConn:          wrapWireFn,
		OnDonorEvent:          onDonorEvFn,
	})
	ln.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		leg := c
		via := "direct"
		if reality.IsBridgeRelayConn(c) {
			via = "ztb-direct"
		} else {
			leg = reality.WrapEKMConn(c)
		}
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Peer: c.RemoteAddr().String(), Detail: map[string]any{"via": via}})
		if err := helixReg.HandleCarrierLeg(leg, via); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": via}})
		}
	})
	go func() { _ = httpSrv.Serve(ln) }()

	certPin := boot.certPin
	pinHex := ln.CertPinSHA256()
	if pinBytes, perr := DecodeKey32(pinHex); perr == nil && len(pinBytes) == 32 {
		copy(certPin[:], pinBytes)
	}
	poolSize := 1
	if boot.donorPool != nil && boot.donorPool.Len() > 0 {
		poolSize = boot.donorPool.Len()
	}

	return &serverListenerSet{
		httpSrv:              httpSrv,
		realityLn:            ln,
		optSrv:               optSrv,
		helixReg:             helixReg,
		udpSidecarSrv:        udpSidecarSrv,
		udpSidecarActualPort: udpSidecarActualPort,
		xhttpSrv:             xhttpSrv,
		xhttpOriginHTTP:      xhttpOriginHTTP,
		mailSrvs:             mailSrvs,
		mailRetryCfgs:        mailRetryCfgs,
		mailCfgCount:         len(mailCfgs),
		humaSrv:              humaSrv,
		anytlsSrv:            anytlsSrv,
		certPinHex:           pinHex,
		certPin:              certPin,
		activeDonor:          ln.ActiveDonor(),
		poolSize:             poolSize,
	}, nil
}
