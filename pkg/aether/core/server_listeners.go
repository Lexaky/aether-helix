package core

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/xhttp_carrier"
	"proto-lab/pkg/fep"
)

// newStaticCoverHandler returns an inert static HTML cover response used on XHTTP,
// H2Connect, and admin endpoints so optional Huma/AnyTLS handlers are never exposed as cover (TR-02).
func newStaticCoverHandler() http.Handler {
	const page = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Edge Gateway</title></head><body><h1>Service Operational</h1></body></html>"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})
}

const maxXHTTPOriginConns = 1024

type boundedListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func newBoundedListener(ln net.Listener, maxConns int) net.Listener {
	if maxConns <= 0 {
		maxConns = maxXHTTPOriginConns
	}
	return &boundedListener{
		Listener: ln,
		sem:      make(chan struct{}, maxConns),
		done:     make(chan struct{}),
	}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &boundedConn{Conn: c, sem: l.sem}, nil
}

func (l *boundedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type boundedConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *boundedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.sem })
	return err
}

// probeLogLimiter bounds unauthenticated probe event recording rate so active probers cannot
// drown telemetry/diag storage (CO-10).
type probeLogLimiter struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64
	last   time.Time
}

func newProbeLogLimiter(burst, perSec float64) *probeLogLimiter {
	return &probeLogLimiter{tokens: burst, max: burst, rate: perSec, last: time.Now()}
}

func (p *probeLogLimiter) Allow() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(p.last).Seconds()
	p.last = now
	p.tokens += elapsed * p.rate
	if p.tokens > p.max {
		p.tokens = p.max
	}
	if p.tokens < 1.0 {
		return false
	}
	p.tokens -= 1.0
	return true
}

// sanitizeTelemetrySNI clamps SNI to 253 bytes of printable RFC 1035 ASCII ([A-Za-z0-9.-]) (CO-10).
func sanitizeTelemetrySNI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) > 253 {
		raw = raw[:253]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sessionTenantKey(sess *conflux.Session) string {
	if sess == nil {
		return ""
	}
	if uid, ok := sess.UserID(); ok && uid != ([8]byte{}) {
		return "user:" + hex.EncodeToString(uid[:])
	}
	return "sess:" + hex.EncodeToString(sess.ID[:])
}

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

	bindHost := ""
	if cfg.AllowPrivateForTest {
		bindHost = "127.0.0.1"
	}

	// Phase C: Start lightweight zero-dependency Helix-UDP-Sidecar (LWO/CPS + SW-RLNC + Bounded BBRv3 + Stork).
	var udpSidecarSrv *udpsidecar.Server
	var udpSidecarActualPort uint16
	if cfg.UDPSidecarPort >= 0 {
		uPort := cfg.UDPSidecarPort
		if uPort == 0 {
			uPort = cfg.TCPPort
		}
		us, uerr := udpsidecar.StartServer(fmt.Sprintf("%s:%d", bindHost, uPort), boot.srvPub, legacyPSK, func(sess *conflux.Session, bst *udpsidecar.BulkStream) {
			opts := proxyOpts
			opts.SessionKey = sessionTenantKey(sess)
			HandleServerStreamFullWithOptions(bst, "udp-brutal", rec, nil, opts)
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
	// XV-NC-04: Use SetOnSessionMasterWithCarrier (runs AFTER registerLeg so carrierName & HasCarrier("mail") are populated)
	// and NEVER send CmdUDPMigrate or DirectUDPHost/DirectUDPPort over "mail" sessions!
	helixReg.SetSessionLifecycleHooks(
		nil,
		func(sid [16]byte) {
			if udpSidecarSrv != nil {
				udpSidecarSrv.UnbindSession(sid)
			}
			if liveSrv := srvRef.Load(); liveSrv != nil {
				liveSrv.unregisterActiveSession(sid)
			}
		},
	)
	helixReg.SetOnSessionMasterWithCarrier(func(sess *conflux.Session, master [32]byte, carrierName string) {
		isMail := carrierName == "mail" || carrierName == "mail-imap" || sess.HasCarrier("mail") || sess.ActiveCarrier() == "mail"
		if userStore != nil {
			if uid, ok := sess.UserID(); ok && uid != ([8]byte{}) {
				userStore.TouchLastSeen(uid)
			}
		}
		if udpSidecarSrv != nil && !isMail {
			_ = udpSidecarSrv.BindSession(sess, master)
		}
		if liveSrv := srvRef.Load(); liveSrv != nil {
			liveSrv.registerActiveSession(sess, isMail)
			if ep := liveSrv.SignedManifestEpoch(); ep > 0 && sess.MarkManifestPushed(ep) {
				if mw := liveSrv.SignedManifestBytesForSession(sess, isMail); len(mw) > 0 {
					_ = sess.SendControlExtension(conflux.CmdManifest, mw)
				}
			}
		}
		if udpSidecarSrv != nil && !isMail && strings.TrimSpace(cfg.PublicIP) != "" && udpSidecarActualPort > 0 && sess.MarkUDPMigrateOffered() {
			if offer, oerr := udpsidecar.NewMigrationOffer(strings.TrimSpace(cfg.PublicIP), udpSidecarActualPort, 90*time.Second); oerr == nil {
				if regErr := udpSidecarSrv.RegisterMigrationOffer(sess.ID, offer); regErr == nil {
					if rawOffer, merr := offer.Marshal(); merr == nil {
						_ = sess.SendControlExtension(conflux.CmdUDPMigrate, rawOffer)
					}
				}
			}
		}
	})
	if userStore != nil {
		helixReg.SetUserCallbacks(userStore.TryAcquireSession, userStore.ReleaseSession)
		helixReg.SetUserValidator(userStore.IsUserActive)
	}

	// CO-02: Gate /api/v1/diag, /api/v1/telemetry/stats, and /api/v1/probe on dedicated AdminPSK
	// (which falls back to legacyPSK ONLY when DisableLegacyPSK is false; empty AdminPSK fails closed!).
	adminPSK := boot.adminPSK
	var probeAEAD cipher.AEAD
	if adminPSK != "" {
		probeKey := sha256.Sum256([]byte("aether-selfprobe-" + adminPSK))
		probeAEAD, _ = chacha20poly1305.New(probeKey[:])
	}
	diagRC := fep.NewReplayCache()
	probeRC := fep.NewReplayCache()
	h2RC := fep.NewReplayCache()
	verifyDiag := func(r *http.Request) bool {
		return VerifyDiagEKMRequest(r, adminPSK, diagRC)
	}

	staticCover := newStaticCoverHandler()
	mux := http.NewServeMux()
	optSrv, err := startOptServerCarriers(srvCtx, cfg, legacyPSK, boot.cert, mux, helixReg, rec, proxyOpts, verifyDiag)
	if err != nil {
		if udpSidecarSrv != nil {
			_ = udpSidecarSrv.Close()
		}
		_ = helixReg.Close()
		return nil, err
	}
	rootCoverHandler := optSrv.CoverHandler()

	mux.HandleFunc("/api/v1/diag", func(w http.ResponseWriter, r *http.Request) {
		if !verifyDiag(r) {
			staticCover.ServeHTTP(w, r)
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
			staticCover.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(telCol.Stats())
	})
	mux.HandleFunc("/api/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		if probeAEAD == nil || r.Method != http.MethodPost {
			staticCover.ServeHTTP(w, r)
			return
		}
		ct, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil || len(ct) < 12+chacha20poly1305.Overhead {
			staticCover.ServeHTTP(w, r)
			return
		}
		plain, err := probeAEAD.Open(nil, ct[:12], ct[12:], nil)
		if err != nil || string(plain) != "AETHER-PROBE-V1" {
			staticCover.ServeHTTP(w, r)
			return
		}
		var probeKey16 [16]byte
		probeTag := sha256.Sum256(append([]byte("probe:"), ct[:12]...))
		copy(probeKey16[:], probeTag[:16])
		if !probeRC.CheckAndAdd(probeKey16) {
			staticCover.ServeHTTP(w, r)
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
		CoverHandler:        staticCover,
		ReplayCache:         h2RC,
		AcceptLegacyHeaders: true,
		UserResolver:        makeHTTPRequestUserResolver(userStore),
	}, func(st io.ReadWriteCloser) {
		rec.Record(diag.Event{Carrier: "helix", Kind: "session_ok", Detail: map[string]any{"via": "h2connect"}})
		if err := helixReg.HandleCarrierLeg(st, "h2connect"); err != nil {
			rec.Record(diag.Event{Level: "warn", Carrier: "helix", Kind: "session_err", Error: err.Error(), Detail: map[string]any{"via": "h2connect"}})
		}
	}))

	// Phase D: CDN-compatible Helix-XHTTP Split-HTTP carrier.
	// TR-02: ALWAYS mount staticCover on XHTTP (NEVER humaSrv); CR-11: wire PrevServerStaticPub/Priv.
	var xhttpUserLookup func([8]byte) (string, bool)
	if userStore != nil {
		xhttpUserLookup = userStore.LookupSecret
	}
	xhttpRC := fep.NewReplayCache()
	xhttpSrv := xhttp_carrier.NewServer(legacyPSK, xhttp_carrier.ServerOptions{
		BasePath:             cfg.XHTTPPath,
		ServerStaticPub:      boot.srvPub,
		ServerStaticPriv:     boot.srvStaticPriv,
		PrevServerStaticPub:  boot.prevSrvPub,
		PrevServerStaticPriv: boot.prevSrvStaticPriv,
		AnonPQRing:           boot.anonPQRing,
		UserLookup:           xhttpUserLookup,
		CoverHandler:         staticCover,
		ReplayCache:          xhttpRC,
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
			// CO-04: Bound xhttpOriginHTTP concurrent connections and set sensible timeouts/header cap.
			boundedOriginLn := newBoundedListener(oLn, maxXHTTPOriginConns)
			xhttpOriginHTTP = &http.Server{
				Handler:           xhttpSrv,
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       120 * time.Second,
				MaxHeaderBytes:    64 << 10,
			}
			go func() { _ = xhttpOriginHTTP.Serve(boundedOriginLn) }()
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
		optSrv.Close()
	}

	var mailCfgs []mail_carrier.Config
	seenMail := make(map[string]struct{}, len(rawMailCfgs))
	for _, mc := range rawMailCfgs {
		if strings.TrimSpace(mc.PSK) == "" {
			if cfg.DisableLegacyPSK {
				cleanupListeners()
				return nil, fmt.Errorf("mail carrier (%s): explicit mail PSK required when disable_legacy_psk is enabled", mc.Username)
			}
			mc.PSK = legacyPSK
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

	mux.Handle("/", rootCoverHandler)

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

	rawLn, err := netutil.ListenTCPNoMPTCP(srvCtx, "tcp", fmt.Sprintf("%s:%d", bindHost, cfg.TCPPort))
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
		probeLimiter := newProbeLogLimiter(10, 5)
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
				cleanSNI := sanitizeTelemetrySNI(v.SNI)
				tap.UpdateMeta(func(m *telemetry.FlowMeta) {
					m.AuthMode = v.AuthMode
					if cleanSNI != "" {
						m.SNI = cleanSNI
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
				// CO-10: Rate-limit unauthenticated probe event logging to prevent telemetry flooding.
				if strings.HasPrefix(v.AuthMode, "fallback") && probeLimiter.Allow() {
					telCol.RecordEvent(telemetry.DPIEvent{
						Kind:    "vps_probe_fallback",
						Carrier: "fallback",
						SNI:     cleanSNI,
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
				SNI:     sanitizeTelemetrySNI(donor),
				Detail:  map[string]any{"detail": detail},
			})
		}
	}

	// RL-02 / XV-NC-02: Enforce per-user keyed R7 SNI subset on Reality listener when multi-user pool > 8.
	var userSNIValidator func(userID [8]byte, sni string) bool
	if userStore != nil {
		rawPool := make([]string, 0, 1+len(boot.donorList))
		if cfg.SNI != "" {
			rawPool = append(rawPool, cfg.SNI)
		}
		rawPool = append(rawPool, boot.donorList...)
		normPool := reality.NormalizeSNIPool(rawPool)
		if len(normPool) > reality.MinUserSNISubsetSize {
			seedCopy := append([]byte(nil), boot.seed...)
			userSNIValidator = func(uid [8]byte, sni string) bool {
				var ep uint64 = 1
				pool := normPool
				if liveSrv := srvRef.Load(); liveSrv != nil {
					if cur := liveSrv.SignedManifestEpoch(); cur > 0 {
						ep = cur
					}
					if livePool := liveSrv.fullSNIPool(); len(livePool) > reality.MinUserSNISubsetSize {
						pool = livePool
					}
				}
				if reality.IsSNIAllowedForUserKeyed(seedCopy, uid, ep, true, pool, reality.DefaultUserSNISubsetSize, sni) {
					return true
				}
				// Allow offline CLI-generated keyed epoch-0 URIs for first connect before manifest sync.
				if ep > 1 && reality.IsSNIAllowedForUserKeyed(seedCopy, uid, 0, false, pool, reality.DefaultUserSNISubsetSize, sni) {
					return true
				}
				return false
			}
		}
	}

	ln = reality.NewListenerWithOptions(rawLn, boot.cert, legacyPSK, cfg.RealityDonor, rec, reality.ListenerOptions{
		ServerStaticSeed:         boot.seed,
		PrevServerStaticSeed:     cfg.PrevServerStaticSeed,
		AllowedShortIDs:          cfg.AllowedShortIDs,
		UserLookup:               userLookupFn,
		UserSNIValidator:         userSNIValidator,
		BridgeRelayPSK:           cfg.BridgeRelayPSK,
		AllowBridgeRelay:         cfg.AllowBridgeRelay,
		AllowPrivateDonorForTest: cfg.AllowPrivateForTest,
		DonorList:                boot.donorList,
		DonorPool:                boot.donorPool,
		AutoScanDonor:            cfg.DonorAuto,
		ParityRefreshInterval:    cfg.DonorRotationInterval,
		SkipInitialProbe:         boot.skipInitialProbe,
		SigningKeyRSA:            boot.rsaSigner,
		AllowedSNIs:              cfg.AllowedSNIs,
		WrapWireConn:             wrapWireFn,
		OnDonorEvent:             onDonorEvFn,
	})
	if userStore != nil {
		// CO-02 / XV-CP-02: Wire full cross-transport revocation cascade across Conflux, Reality, XHTTP, and UDP-Sidecar!
		userStore.OnRevoke(func(uid [8]byte) {
			kConflux := helixReg.KickUser(uid)
			kReality := ln.KickUserConns(uid)
			kXHTTP := xhttpSrv.KickUser(uid)
			kUDP := 0
			if liveSrv := srvRef.Load(); liveSrv != nil {
				kUDP = liveSrv.unbindUserUDPSessions(uid)
			}
			rec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "user_revoked_kicked",
				Detail: map[string]any{
					"user_id": fmt.Sprintf("%x", uid[:]),
					"kicked":  kConflux + kReality + kXHTTP,
					"conflux": kConflux,
					"reality": kReality,
					"xhttp":   kXHTTP,
					"udp":     kUDP,
				},
			})
			log.Printf("[Aether-Users] Revoked user %x -> kicked conflux=%d reality=%d xhttp=%d udp=%d", uid[:], kConflux, kReality, kXHTTP, kUDP)
		})
	}
	ln.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		defer ln.ForgetConnUser(c)
		if userStore != nil {
			if uid, _, ok := ln.LookupConnUser(c); ok && uid != ([8]byte{}) {
				userStore.TouchLastSeen(uid)
			}
		}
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
		certPinHex:           pinHex,
		certPin:              certPin,
		activeDonor:          ln.ActiveDonor(),
		poolSize:             poolSize,
	}, nil
}
