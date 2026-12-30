package core

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"strings"
	"sync/atomic"

	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/users"
)

// serverBootstrap holds validated configuration, cryptographic identity keys,
// user store, R4 anonymity key ring, diagnostics/telemetry recorders, and donor pool
// prepared prior to binding network listeners (IMPROVEMENT_PLAN §8.1).
type serverBootstrap struct {
	cfg               ServerConfig
	explicitDonor     string
	seed              []byte
	srvPub            []byte
	srvStaticPriv     *ecdh.PrivateKey
	prevSrvPub        []byte
	prevSrvStaticPriv *ecdh.PrivateKey
	cert              tls.Certificate
	rsaKey            *rsa.PrivateKey
	rsaSigner         crypto.Signer
	certPin           [32]byte
	certPinDualB64    string

	ctx           context.Context
	cancel        context.CancelFunc
	rec           *diag.Recorder
	telCol        *telemetry.Collector
	proxyOpts     ProxyOptions
	userStore     *users.Store
	ownsUserStore bool
	legacyPSK     string
	adminPSK      string
	anonPQRing    *helix_crypto.AnonPQKeyRing
	manifestPub   ed25519.PublicKey
	manifestPriv  ed25519.PrivateKey

	donorPool        *reality.DonorPool
	donorList        []string
	skipInitialProbe bool
}

func (b *serverBootstrap) cleanup() {
	if b.cancel != nil {
		b.cancel()
	}
	if b.anonPQRing != nil {
		b.anonPQRing.Close()
	}
	if b.ownsUserStore && b.userStore != nil {
		_ = b.userStore.Close()
	}
	if b.telCol != nil {
		b.telCol.Close()
	}
	if b.rec != nil {
		b.rec.Close()
	}
}

// prepareServerBootstrap normalizes ServerConfig and initializes all server-side
// cryptographic identities, stores, and donor selection state before opening sockets.
func prepareServerBootstrap(cfg ServerConfig) (*serverBootstrap, error) {
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	explicitDonor := strings.TrimSpace(cfg.RealityDonor)
	if cfg.RealityDonor == "" {
		if cfg.DonorPool != nil {
			cfg.RealityDonor, _, _ = cfg.DonorPool.Active()
		} else if len(cfg.DonorCandidates) > 0 {
			cfg.RealityDonor = strings.TrimSpace(cfg.DonorCandidates[0])
		} else {
			cfg.RealityDonor = reality.DefaultDonor
		}
	}
	if cfg.SNI == "" {
		if host, _, err := net.SplitHostPort(cfg.RealityDonor); err == nil && host != "" && net.ParseIP(host) == nil {
			cfg.SNI = host
		} else {
			cfg.SNI = defaultSNIFromDonor()
		}
	}
	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}

	// AUD-08: Independent 32-byte server static X25519 identity seed (decoupled from PSK).
	seed := cfg.ServerStaticSeed
	if len(seed) == 0 {
		var err error
		seed, err = loadOrCreateServerSeed(cfg.IdentityKeyPath)
		if err != nil {
			return nil, fmt.Errorf("server identity seed: %w", err)
		}
	}
	srvPub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("derive server static pub: %w", err)
	}
	srvStaticPriv, err := helix_crypto.DeriveServerStaticKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("derive server static key: %w", err)
	}
	// CR-11: Derive previous static X25519 keypair for zero-reissue XHTTP key rotation grace.
	var prevSrvPub []byte
	var prevSrvStaticPriv *ecdh.PrivateKey
	if len(cfg.PrevServerStaticSeed) > 0 {
		prevSrvPub, err = helix_crypto.DeriveServerStaticPubFromSeed(cfg.PrevServerStaticSeed)
		if err != nil {
			return nil, fmt.Errorf("derive prev server static pub: %w", err)
		}
		prevSrvStaticPriv, err = helix_crypto.DeriveServerStaticKeyFromSeed(cfg.PrevServerStaticSeed)
		if err != nil {
			return nil, fmt.Errorf("derive prev server static key: %w", err)
		}
	}

	tlsKeyPath := ""
	rsaKeyPath := ""
	if p := strings.TrimSpace(cfg.IdentityKeyPath); p != "" {
		tlsKeyPath = p + ".tls"
		rsaKeyPath = p + ".rsa"
	}
	cert, err := loadOrCreateSelfSignedCert(cfg.SNI, tlsKeyPath)
	if err != nil {
		return nil, fmt.Errorf("cert: %w", err)
	}
	rsaKey, err := loadOrCreateRSASigningKey(rsaKeyPath)
	if err != nil {
		return nil, fmt.Errorf("rsa signing key: %w", err)
	}
	// CO-07: Use SPKI SHA-256 (matching reality.CertSPKIPinSHA256) instead of ephemeral leaf DER!
	certPin, err := certSPKIPinSHA256(cert)
	if err != nil {
		return nil, fmt.Errorf("cert spki pin: %w", err)
	}
	certPinDualB64 := EncodeKey32(certPin[:])
	if rsaKey != nil {
		if rsaPin, rerr := pubKeySPKIPinSHA256(&rsaKey.PublicKey); rerr == nil {
			certPinDualB64 = certPinDualB64 + "," + EncodeKey32(rsaPin[:])
		}
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	rec := diag.NewRecorder("server", cfg.DiagLogPath)
	proxyOpts := ProxyOptions{
		AllowPrivateForTest: cfg.AllowPrivateForTest,
		Context:             srvCtx,
	}

	// v8.0 Phase A: Optional lock-free O(1) per-user store with fsnotify hot-reload & instant session kick.
	userStore := cfg.UserStore
	ownsUserStore := false
	if userStore == nil && strings.TrimSpace(cfg.UsersFile) != "" {
		var uerr error
		userStore, uerr = users.NewStore(cfg.UsersFile)
		if uerr != nil {
			srvCancel()
			rec.Close()
			return nil, fmt.Errorf("users store %s: %w", cfg.UsersFile, uerr)
		}
		ownsUserStore = true
		if werr := userStore.StartWatch(func(err error) {
			log.Printf("[Aether-Users] hot-reload warning: %v", err)
		}); werr != nil {
			log.Printf("[Aether-Users] fsnotify watch unavailable (%v); SIGHUP reload still active", werr)
		}
	}
	// CO-02 / OP-02: Fail closed when DisableLegacyPSK is enabled — set legacyPSK = ""
	// UNCONDITIONALLY (never gate on userStore.HasUsers()!) and require UserStore/UsersFile.
	if cfg.DisableLegacyPSK && userStore == nil {
		srvCancel()
		rec.Close()
		return nil, fmt.Errorf("disable_legacy_psk requires UserStore or UsersFile")
	}
	// R2-CR-05 / R2N-CO-01: Wire per-user data-plane traffic accounting into ProxyOptions so
	// TCP, UDP relay, cmdDATAGRAM, and UDP-Sidecar BulkStream traffic enforces TrafficLimit quotas!
	if userStore != nil {
		var reapInFlight atomic.Bool
		proxyOpts.RecordTraffic = func(uid [8]byte, txBytes, rxBytes int64) {
			userStore.RecordTraffic(uid, txBytes, rxBytes)
			if srvCtx.Err() == nil && !userStore.IsUserActive(uid) && reapInFlight.CompareAndSwap(false, true) {
				go func() {
					defer reapInFlight.Store(false)
					userStore.ReapExpired()
				}()
			}
		}
	}
	legacyPSK := strings.TrimSpace(cfg.PSK)
	if cfg.DisableLegacyPSK {
		legacyPSK = ""
	}
	// Dedicated AdminPSK for /api/v1/diag, /api/v1/telemetry/stats, and /api/v1/probe;
	// falls back to legacyPSK ONLY when DisableLegacyPSK is false.
	adminPSK := strings.TrimSpace(cfg.AdminPSK)
	if adminPSK == "" && !cfg.DisableLegacyPSK {
		adminPSK = legacyPSK
	}
	// R2-NC-30: Enforce minimum 128-bit PSK entropy server-side for all configured non-empty PSKs in production.
	if !cfg.AllowPrivateForTest {
		failPSK := func(label string, err error) (*serverBootstrap, error) {
			srvCancel()
			if ownsUserStore && userStore != nil {
				_ = userStore.Close()
			}
			rec.Close()
			return nil, fmt.Errorf("invalid server %s: %w", label, err)
		}
		if legacyPSK != "" {
			if err := ValidatePSK(legacyPSK); err != nil {
				return failPSK("psk", err)
			}
		}
		if adminPSK != "" {
			if err := ValidatePSK(adminPSK); err != nil {
				return failPSK("admin_psk", err)
			}
		}
		if brPSK := strings.TrimSpace(cfg.BridgeRelayPSK); brPSK != "" {
			if err := ValidatePSK(brPSK); err != nil {
				return failPSK("bridge_relay_psk", err)
			}
		}
	}

	// R4 (ePrint 2026/1926 + PQLint ePrint 2026/3182): Epoch-rotated ML-KEM-768 anonymity key ring.
	anonPQRing, aerr := helix_crypto.NewAnonPQKeyRing(2)
	if aerr != nil {
		srvCancel()
		if ownsUserStore && userStore != nil {
			_ = userStore.Close()
		}
		rec.Close()
		return nil, fmt.Errorf("anon pq ring: %w", aerr)
	}

	// v8.1 P0.3 (Swell ePrint 2026/2924): Deterministic Ed25519 Signed Server Statement keypair.
	manifestPub, manifestPriv, merr := helix_crypto.DeriveManifestSigningKey(seed)
	if merr != nil {
		anonPQRing.Close()
		srvCancel()
		if ownsUserStore && userStore != nil {
			_ = userStore.Close()
		}
		rec.Close()
		return nil, fmt.Errorf("manifest key: %w", merr)
	}

	var telCol *telemetry.Collector
	if strings.TrimSpace(cfg.TelemetryDir) != "" {
		if tc, terr := telemetry.NewCollector(telemetry.Config{
			Dir:      cfg.TelemetryDir,
			HostRole: "vps",
			NetType:  "vps",
		}); terr != nil {
			log.Printf("[Aether-Telemetry] disabled (%s): %v", cfg.TelemetryDir, terr)
		} else {
			telCol = tc
		}
	}

	isLoopbackDonor := strings.HasPrefix(cfg.RealityDonor, "127.0.0.1:") || strings.HasPrefix(cfg.RealityDonor, "[::1]:")
	isLocalhostDonor := strings.HasPrefix(strings.ToLower(cfg.RealityDonor), "localhost:")
	skipInitialProbe := isLoopbackDonor && cfg.DonorPool == nil && len(cfg.DonorCandidates) == 0

	donorPool := cfg.DonorPool
	if donorPool == nil {
		if len(cfg.DonorCandidates) > 0 {
			cands := make([]string, 0, 1+len(cfg.DonorCandidates))
			if explicitDonor != "" {
				cands = append(cands, explicitDonor)
			}
			cands = append(cands, cfg.DonorCandidates...)
			donorPool = reality.NewDonorPool(cands, reality.DonorPoolOptions{
				AllowPrivateForTest: cfg.AllowPrivateForTest,
			})
		} else if (explicitDonor == "" || cfg.DonorAuto) && !isLoopbackDonor && !isLocalhostDonor {
			cands := make([]string, 0, 1+len(reality.DefaultDonors))
			if cfg.RealityDonor != "" {
				cands = append(cands, cfg.RealityDonor)
			}
			cands = append(cands, reality.DefaultDonors...)
			donorPool = reality.NewDonorPool(cands, reality.DonorPoolOptions{
				AllowPrivateForTest: cfg.AllowPrivateForTest,
			})
		}
	}
	donorList := cfg.DonorCandidates
	if len(donorList) == 0 && donorPool != nil {
		donorList = donorPool.Candidates()
	}

	var rsaSigner crypto.Signer
	if rsaKey != nil {
		rsaSigner = rsaKey
	}

	return &serverBootstrap{
		cfg:               cfg,
		explicitDonor:     explicitDonor,
		seed:              seed,
		srvPub:            srvPub,
		srvStaticPriv:     srvStaticPriv,
		prevSrvPub:        prevSrvPub,
		prevSrvStaticPriv: prevSrvStaticPriv,
		cert:              cert,
		rsaKey:            rsaKey,
		rsaSigner:         rsaSigner,
		certPin:           certPin,
		certPinDualB64:    certPinDualB64,
		ctx:               srvCtx,
		cancel:            srvCancel,
		rec:               rec,
		telCol:            telCol,
		proxyOpts:         proxyOpts,
		userStore:         userStore,
		ownsUserStore:     ownsUserStore,
		legacyPSK:         legacyPSK,
		adminPSK:          adminPSK,
		anonPQRing:        anonPQRing,
		manifestPub:       manifestPub,
		manifestPriv:      manifestPriv,
		donorPool:         donorPool,
		donorList:         donorList,
		skipInitialProbe:  skipInitialProbe,
	}, nil
}
