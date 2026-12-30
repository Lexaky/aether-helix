package ztb

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

// Helix-ZTB: Zero-Trust Domestic Bridge for Strict Whitelist Circumvention
//
// Runs on an untrusted domestic cloud VM (Yandex Cloud, VK Cloud, Selectel, Cloud.ru) inside
// TSPU-whitelisted Russian IP CIDRs without EVER holding E2E Helix PQ decryption keys:
//  1. Hop 1 (Client -> Bridge): Aether-Reality v2 (matching whitelisted domestic donor) + AnyTLS-TCP.
//     Unauthenticated scanners / TSPU probes transparently receive the real domestic donor's TLS 1.3 cert!
//  2. Zero-Trust Boundary: Bridge NEVER decrypts inner ObfuKEM(X25519+ML-KEM-768) or Helix-Conflux frames.
//     Zero user domains, zero DNS queries, zero plaintext ever exist in Bridge RAM or disk.
//  3. MUFFLER-Style Cross-Hop Decorrelation (Defeats SORM DeepCorr / DeepCoFFEA):
//     Re-slices Hop-1 quantized cells into independent Hop-2 chunk boundaries with bounded random
//     micro-jitter (2..12ms), destroying 1-to-1 packet-size & sub-millisecond timing correlation across hops.
//  4. Hop 2 (Bridge -> Foreign NL Server): Independent Aether-Reality v2 + AnyTLS-TCP over datacenter transit.

const (
	defaultMaxActiveStreams  = 512
	defaultMaxStreamsPerUser = 64
	defaultDialTimeout       = 10 * time.Second
	defaultIdleTimeout       = 5 * time.Minute
	defaultHTTPIdleTimeout   = 90 * time.Second
)

type Config struct {
	ListenAddr            string                       // e.g. ":443" or ":8443"
	BridgeSNI             string                       // e.g. "vk.com" or whitelisted domestic SNI
	BridgeDonor           string                       // e.g. "vk.com:443" or "github.com:443"
	BridgePSK             string                       // Hop-1 transport auth token (distinct from E2E Helix PQ PSK!)
	BridgeStaticSeed      []byte                       // Optional 32B static X25519 seed for Hop-1 ECDH-bound Reality (ZTB v2)
	BridgeUserLookup      func([8]byte) (string, bool)             // Optional O(1) per-user auth on Hop-1 RU bridge
	RecordTraffic         func(userID [8]byte, txDelta, rxDelta int64) bool // Optional per-user traffic accounting & quota hook (R2-CR-05; returns false when quota exceeded to abort stream)
	UpstreamAddr          string                       // e.g. "203.0.113.10:443"
	UpstreamSNI           string                       // e.g. "github.com" (Hop-2 outer SNI to foreign Exit server)
	UpstreamPSK           string                       // Hop-2 outer Reality transport auth token (required when UpstreamAddr != "")
	UpstreamStaticPub     []byte                       // 32B Exit server static X25519 pubkey for Hop-2 ECDH-bound Reality (ZTB v2)
	UpstreamCertPin       string                       // SHA-256 certpin of Exit server for Hop-2 MITM protection
	UpstreamShortID       [8]byte                      // Optional 8-byte ShortID / UserID on Exit server
	UpstreamMultiUser     bool                         // Use v8.0 O(1) per-user auth on Hop-2 to Exit server
	MaxJitterMs           int                          // Bounded MUFFLER cross-hop micro-jitter (default 8ms, <0 disables jitter)
	MaxActiveStreams      int                          // Concurrent relay stream cap (default 512)
	MaxStreamsPerUser     int                          // Per-user concurrent stream cap (default 64; R2-NC-03)
	IdleTimeout           time.Duration                // Per-stream idle read/write deadline (default 5m)
	AllowUnpinnedUpstream bool                         // Allow Hop-2 without UpstreamStaticPub/UpstreamCertPin (legacy testing only)
	DisableLegacyAnyTLS   bool                         // Disable HTTP/2 /api/v1/stream AnyTLS path (Direct Reality only)
	SkipInitialProbe         bool                         // Skip synchronous donor probe (fast unit tests / loopback donors)
	AllowPrivateDonorForTest bool                         // ONLY for local loopback unit tests: disables RL-06 post-DNS SSRF filter on Hop-1 donor dials (default false)
	OnInspectWire            func([]byte)                 // Optional test hook to verify 0 plaintext exposure inside Bridge
}

type bridgeUserCtxKey struct{}

type bridgeConnUser struct {
	uid     [8]byte
	sec     string
	hasUser bool
}

type trackedConnEntry struct {
	uid     [8]byte
	hasUser bool
}

type Bridge struct {
	cfg             Config
	httpSrv         *http.Server
	ln              *reality.Listener
	upPool          *anytls_tcp.ClientPool
	bridgeStaticPub []byte
	streamSem       chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	closed chan struct{}

	connMu      sync.Mutex
	connsClosed bool
	activeConns map[io.Closer]trackedConnEntry
	userStreams map[[8]byte]int

	closeOnce sync.Once
	closeErr  error

	ActiveStreams   atomic.Int64
	TotalStreams    atomic.Int64
	DirectStreams   atomic.Int64
	RechunkedWrites atomic.Int64
	BytesBridged    atomic.Int64
	RejectedStreams atomic.Int64
}

func Start(cfg Config) (*Bridge, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8443"
	}
	if cfg.BridgeSNI == "" {
		cfg.BridgeSNI = "github.com"
	}
	if cfg.BridgeDonor == "" {
		cfg.BridgeDonor = reality.DefaultDonor
	}
	if cfg.UpstreamSNI == "" {
		cfg.UpstreamSNI = "github.com"
	}
	// CF-03 + R2-NC-03: Never silently reuse BridgePSK for Hop-2 UpstreamPSK.
	if cfg.UpstreamAddr != "" && cfg.UpstreamPSK == "" {
		return nil, fmt.Errorf("ztb: UpstreamPSK must be non-empty when UpstreamAddr is set")
	}
	if cfg.UpstreamAddr != "" && cfg.BridgePSK != "" && cfg.UpstreamPSK == cfg.BridgePSK {
		return nil, fmt.Errorf("ztb: UpstreamPSK must be distinct from BridgePSK (CF-03/R2-NC-03)")
	}
	// CF-06 / XV-NC-03: Disable unpinned Hop-2 fallback by default.
	if cfg.UpstreamAddr != "" && !cfg.AllowUnpinnedUpstream && len(cfg.UpstreamStaticPub) == 0 && cfg.UpstreamCertPin == "" {
		return nil, fmt.Errorf("ztb: UpstreamStaticPub or UpstreamCertPin is required for pinned Hop-2")
	}
	if cfg.MaxJitterMs == 0 {
		cfg.MaxJitterMs = 8
	}
	if cfg.MaxJitterMs < 0 {
		cfg.MaxJitterMs = 0
	}
	if cfg.MaxActiveStreams <= 0 {
		cfg.MaxActiveStreams = defaultMaxActiveStreams
	}
	if cfg.MaxStreamsPerUser <= 0 {
		cfg.MaxStreamsPerUser = defaultMaxStreamsPerUser
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}

	cert, err := common.GenerateSelfSignedCert(cfg.BridgeSNI)
	if err != nil {
		return nil, fmt.Errorf("ztb cert: %w", err)
	}

	var bridgePub []byte
	if len(cfg.BridgeStaticSeed) >= 32 {
		bridgePub, err = helix_crypto.DeriveServerStaticPubFromSeed(cfg.BridgeStaticSeed)
		if err != nil {
			return nil, fmt.Errorf("ztb bridge static pub: %w", err)
		}
	}

	bctx, bcancel := context.WithCancel(context.Background())
	// CF-06 / XV-NC-03: Forward full Hop-2 Reality pinning and auth options into AnyTLS ClientPool.
	upPool := anytls_tcp.NewClientPoolWithOptions(cfg.UpstreamAddr, cfg.UpstreamSNI, cfg.UpstreamPSK, anytls_tcp.PoolOptions{
		RealityOpts: reality.DialOptions{
			ServerStaticPub:  cfg.UpstreamStaticPub,
			ServerCertPin:    cfg.UpstreamCertPin,
			ShortID:          cfg.UpstreamShortID,
			MultiUserAuth:    cfg.UpstreamMultiUser,
			BridgeRelay:      true,
			DisableOuterPQ:   true,
			HandshakeTimeout: defaultDialTimeout,
		},
	})

	b := &Bridge{
		cfg:             cfg,
		upPool:          upPool,
		bridgeStaticPub: bridgePub,
		streamSem:       make(chan struct{}, cfg.MaxActiveStreams),
		ctx:             bctx,
		cancel:          bcancel,
		closed:          make(chan struct{}),
		activeConns:     make(map[io.Closer]trackedConnEntry),
		userStreams:     make(map[[8]byte]int),
	}

	var anySrv *anytls_tcp.Server
	if !cfg.DisableLegacyAnyTLS && cfg.BridgePSK != "" {
		// XV-NC-03 / CF-06: Enforce RFC 5705 EKM channel-bound auth on Hop-1 AnyTLS.
		anySrv = anytls_tcp.NewServerWithOptions(cfg.BridgePSK, anytls_tcp.ServerOptions{
			AllowEKMAuth:   true,
			RequireEKMAuth: true,
		}, b.handleBridgeStream)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		if anySrv == nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		cu, _ := r.Context().Value(bridgeUserCtxKey{}).(bridgeConnUser)
		if cfg.BridgeUserLookup != nil {
			if !cu.hasUser || cu.sec == "" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))
				return
			}
			// R2-CR-04: Verify both live active status AND constant-time secret equality so
			// rotated-secret connections in the accept/handoff window cannot relay!
			liveSec, active := cfg.BridgeUserLookup(cu.uid)
			if !active || subtle.ConstantTimeCompare([]byte(liveSec), []byte(cu.sec)) != 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))
				return
			}
		}
		// R2-NC-03: Propagate authenticated bridgeConnUser from r.Context() directly into
		// handleBridgeStreamWithUser so MaxStreamsPerUser, trackConn/KickUser, and RecordTraffic
		// apply reliably on Hop-1 AnyTLS HTTP/2 streams!
		anySrv.HandleHTTPWithHandler(w, r, nil, func(st io.ReadWriteCloser) {
			b.handleBridgeStreamWithUser(st, cu)
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	rawLn, err := netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.ListenAddr)
	if err != nil {
		bcancel()
		upPool.Close()
		return nil, fmt.Errorf("ztb listen %s: %w", cfg.ListenAddr, err)
	}
	rln := reality.NewListenerWithOptions(rawLn, cert, cfg.BridgePSK, cfg.BridgeDonor, nil, reality.ListenerOptions{
		ServerStaticSeed:         cfg.BridgeStaticSeed,
		UserLookup:               cfg.BridgeUserLookup,
		SkipInitialProbe:         cfg.SkipInitialProbe,
		AllowPrivateDonorForTest: cfg.AllowPrivateDonorForTest,
	})

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       defaultHTTPIdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if uid, sec, ok := rln.LookupConnUser(c); ok {
				return context.WithValue(ctx, bridgeUserCtxKey{}, bridgeConnUser{uid: uid, sec: sec, hasUser: true})
			}
			return ctx
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				uid, _, hasUser := rln.LookupConnUser(c)
				if !b.trackConn(c, uid, hasUser) {
					_ = c.Close()
				}
			case http.StateClosed, http.StateHijacked:
				b.untrackConn(c)
				rln.ForgetConnUser(c)
			}
		},
	}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{
		IdleTimeout:                  defaultHTTPIdleTimeout,
		ReadIdleTimeout:              45 * time.Second,
		PingTimeout:                  15 * time.Second,
		MaxUploadBufferPerConnection: 4 << 20,
		MaxUploadBufferPerStream:     1 << 20,
		MaxReadFrameSize:             32768,
	}); err != nil {
		_ = rln.Close()
		bcancel()
		upPool.Close()
		return nil, err
	}

	// ZTB v2: Raw Direct Reality-to-Reality Zero-Trust Relay (zero HTTP/2 overhead, FlagBridgeRelay on Hop-2!)
	rln.SetDirectHandler(b.handleDirectStream)
	b.ln = rln
	b.httpSrv = httpSrv
	go func() { _ = httpSrv.Serve(rln) }()

	log.Printf("[Helix-ZTB v2 Bridge] READY (RAM-ONLY ZERO-TRUST) -> Listen(%s, donor=%s) ==[MUFFLER decorrelator]==> Upstream(%s)",
		rln.Addr().String(), cfg.BridgeDonor, cfg.UpstreamAddr)
	return b, nil
}

func (b *Bridge) Addr() net.Addr { return b.ln.Addr() }

// BridgeStaticPub returns the 32-byte X25519 static public key of Hop-1 (if BridgeStaticSeed was configured).
func (b *Bridge) BridgeStaticPub() []byte {
	if len(b.bridgeStaticPub) == 0 {
		return nil
	}
	out := make([]byte, len(b.bridgeStaticPub))
	copy(out, b.bridgeStaticPub)
	return out
}

// CertPinHex returns the SHA-256 SPKI pin of Hop-1's Reality listener.
func (b *Bridge) CertPinHex() string {
	if b.ln == nil {
		return ""
	}
	return b.ln.CertPinSHA256()
}

func (b *Bridge) trackConn(c io.Closer, uid [8]byte, hasUser bool) bool {
	if c == nil {
		return false
	}
	b.connMu.Lock()
	if b.connsClosed {
		b.connMu.Unlock()
		_ = c.Close()
		return false
	}
	b.activeConns[c] = trackedConnEntry{uid: uid, hasUser: hasUser}
	b.connMu.Unlock()
	return true
}

func (b *Bridge) untrackConn(c io.Closer) {
	if c == nil {
		return
	}
	b.connMu.Lock()
	delete(b.activeConns, c)
	b.connMu.Unlock()
}

// KickUser immediately terminates all in-flight Reality handshake, direct, and HTTP/2 bridge
// connections authenticated as userID (R2-CR-04).
func (b *Bridge) KickUser(userID [8]byte) int {
	if b == nil || userID == ([8]byte{}) {
		return 0
	}
	kicked := 0
	// R2-CR-04: Kick outer Reality listener conns FIRST so stalled handshakes and conns in
	// the onDirect/acceptCh handoff window before b.trackConn are killed immediately.
	if b.ln != nil {
		kicked += b.ln.KickUserConns(userID)
	}
	b.connMu.Lock()
	var victims []io.Closer
	for c, ent := range b.activeConns {
		if ent.hasUser && ent.uid == userID {
			victims = append(victims, c)
			delete(b.activeConns, c)
		}
	}
	b.connMu.Unlock()
	for _, c := range victims {
		_ = c.Close()
	}
	return kicked + len(victims)
}

func (b *Bridge) Close() error {
	b.closeOnce.Do(func() {
		close(b.closed)
		if b.cancel != nil {
			b.cancel()
		}
		b.connMu.Lock()
		b.connsClosed = true
		victims := make([]io.Closer, 0, len(b.activeConns))
		for c := range b.activeConns {
			victims = append(victims, c)
			delete(b.activeConns, c)
		}
		b.connMu.Unlock()
		for _, c := range victims {
			_ = c.Close()
		}
		if b.upPool != nil {
			b.upPool.Close()
		}
		if b.httpSrv != nil {
			_ = b.httpSrv.Close()
		}
		if b.ln != nil {
			if err := b.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				b.closeErr = err
			}
		}
	})
	return b.closeErr
}

func (b *Bridge) acquireStreamSlotFor(uid [8]byte, hasUser bool) bool {
	select {
	case <-b.closed:
		return false
	default:
	}
	if hasUser && b.cfg.MaxStreamsPerUser > 0 {
		b.connMu.Lock()
		if b.connsClosed || b.userStreams[uid] >= b.cfg.MaxStreamsPerUser {
			b.connMu.Unlock()
			b.RejectedStreams.Add(1)
			return false
		}
		b.userStreams[uid]++
		b.connMu.Unlock()
	}
	select {
	case b.streamSem <- struct{}{}:
		return true
	default:
		if hasUser && b.cfg.MaxStreamsPerUser > 0 {
			b.connMu.Lock()
			if n := b.userStreams[uid] - 1; n <= 0 {
				delete(b.userStreams, uid)
			} else {
				b.userStreams[uid] = n
			}
			b.connMu.Unlock()
		}
		b.RejectedStreams.Add(1)
		return false
	}
}

func (b *Bridge) releaseStreamSlotFor(uid [8]byte, hasUser bool) {
	<-b.streamSem
	if hasUser && b.cfg.MaxStreamsPerUser > 0 {
		b.connMu.Lock()
		if n := b.userStreams[uid] - 1; n <= 0 {
			delete(b.userStreams, uid)
		} else {
			b.userStreams[uid] = n
		}
		b.connMu.Unlock()
	}
}

// handleDirectStream implements ZTB v2 raw Reality-to-Reality relaying:
// Hop-1 (Client -> RU Bridge) is terminated by Reality Direct; Hop-2 (RU Bridge -> Foreign Exit)
// dials Exit over Reality Direct with FlagBridgeRelay=true, while MUFFLER decorrelates opaque E2E HLX9 bytes!
func (b *Bridge) handleDirectStream(hop1 net.Conn) {
	defer hop1.Close()

	uid, sec, hasUser := reality.ExtractAuthenticatedUser(hop1)
	// R2-CR-04: Re-verify live user active status AND constant-time secret equality after
	// Reality handshake before dialing Hop-2 (blocks rotated-secret handoff bypass).
	if b.cfg.BridgeUserLookup != nil {
		if hasUser {
			liveSec, active := b.cfg.BridgeUserLookup(uid)
			if !active || sec == "" || subtle.ConstantTimeCompare([]byte(liveSec), []byte(sec)) != 1 {
				b.RejectedStreams.Add(1)
				return
			}
		} else if b.cfg.BridgePSK == "" {
			b.RejectedStreams.Add(1)
			return
		}
	}
	if !b.acquireStreamSlotFor(uid, hasUser) {
		return
	}
	defer b.releaseStreamSlotFor(uid, hasUser)

	if !b.trackConn(hop1, uid, hasUser) {
		return
	}
	defer b.untrackConn(hop1)

	b.TotalStreams.Add(1)
	b.DirectStreams.Add(1)
	b.ActiveStreams.Add(1)
	defer b.ActiveStreams.Add(-1)

	dialCtx, cancel := context.WithTimeout(b.ctx, defaultDialTimeout)
	hop2, err := reality.DialRealityWithOptions(
		dialCtx,
		b.cfg.UpstreamAddr,
		b.cfg.UpstreamSNI,
		b.cfg.UpstreamPSK,
		true,
		reality.DialOptions{
			ServerStaticPub:  b.cfg.UpstreamStaticPub,
			ServerCertPin:    b.cfg.UpstreamCertPin,
			ShortID:          b.cfg.UpstreamShortID,
			MultiUserAuth:    b.cfg.UpstreamMultiUser,
			BridgeRelay:      true,
			DisableOuterPQ:   true,
			HandshakeTimeout: defaultDialTimeout,
		},
	)
	cancel()
	if err != nil {
		return
	}
	defer hop2.Close()
	if !b.trackConn(hop2, uid, hasUser) {
		return
	}
	defer b.untrackConn(hop2)

	b.relayBidirectional(hop1, hop2, uid, hasUser)
}

func (b *Bridge) handleBridgeStream(hop1 io.ReadWriteCloser) {
	uid, sec, hasUser := reality.ExtractAuthenticatedUser(hop1)
	b.handleBridgeStreamWithUser(hop1, bridgeConnUser{uid: uid, sec: sec, hasUser: hasUser})
}

func (b *Bridge) handleBridgeStreamWithUser(hop1 io.ReadWriteCloser, cu bridgeConnUser) {
	defer hop1.Close()
	uid, sec, hasUser := cu.uid, cu.sec, cu.hasUser
	if !hasUser {
		uid, sec, hasUser = reality.ExtractAuthenticatedUser(hop1)
	}
	// R2-CR-04: Re-verify live user active status AND constant-time secret equality before dialing Hop-2.
	if b.cfg.BridgeUserLookup != nil {
		if hasUser {
			liveSec, active := b.cfg.BridgeUserLookup(uid)
			if !active || sec == "" || subtle.ConstantTimeCompare([]byte(liveSec), []byte(sec)) != 1 {
				b.RejectedStreams.Add(1)
				return
			}
		} else if b.cfg.BridgePSK == "" {
			b.RejectedStreams.Add(1)
			return
		}
	}
	if !b.acquireStreamSlotFor(uid, hasUser) {
		return
	}
	defer b.releaseStreamSlotFor(uid, hasUser)

	if !b.trackConn(hop1, uid, hasUser) {
		return
	}
	defer b.untrackConn(hop1)

	b.TotalStreams.Add(1)
	b.ActiveStreams.Add(1)
	defer b.ActiveStreams.Add(-1)

	// Open independent Hop-2 leg to foreign Exit server (never decrypts E2E Helix PQ inside!)
	dialCtx, cancel := context.WithTimeout(b.ctx, defaultDialTimeout)
	hop2, err := b.upPool.OpenStream(dialCtx)
	cancel()
	if err != nil {
		return
	}
	defer hop2.Close()
	if !b.trackConn(hop2, uid, hasUser) {
		return
	}
	defer b.untrackConn(hop2)

	b.relayBidirectional(hop1, hop2, uid, hasUser)
}

func (b *Bridge) relayBidirectional(hop1, hop2 io.ReadWriteCloser, uid [8]byte, hasUser bool) {
	var lastActNs atomic.Int64
	lastActNs.Store(time.Now().UnixNano())

	idleTimeout := b.cfg.IdleTimeout
	var idleMu sync.Mutex
	var idleTimer *time.Timer
	stopped := false
	if idleTimeout > 0 {
		var schedule func(time.Duration)
		schedule = func(d time.Duration) {
			idleTimer = time.AfterFunc(d, func() {
				elapsed := time.Since(time.Unix(0, lastActNs.Load()))
				if elapsed >= idleTimeout {
					_ = hop1.Close()
					_ = hop2.Close()
					return
				}
				idleMu.Lock()
				if !stopped {
					rem := idleTimeout - elapsed
					if rem < time.Millisecond {
						rem = time.Millisecond
					}
					schedule(rem)
				}
				idleMu.Unlock()
			})
		}
		idleMu.Lock()
		schedule(idleTimeout)
		idleMu.Unlock()
		defer func() {
			idleMu.Lock()
			stopped = true
			if idleTimer != nil {
				idleTimer.Stop()
			}
			idleMu.Unlock()
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if b.decorrelateCopy(hop2, hop1, &lastActNs, uid, hasUser, true) {
			_ = hop1.Close()
		}
		_ = hop2.Close()
	}()
	go func() {
		defer wg.Done()
		if b.decorrelateCopy(hop1, hop2, &lastActNs, uid, hasUser, false) {
			_ = hop2.Close()
		}
		_ = hop1.Close()
	}()
	wg.Wait()
}

// decorrelateCopy re-slices opaque E2E-encrypted bytes into randomized chunk sizes with bounded
// MUFFLER micro-jitter to destroy SORM DeepCorr / DeepCoFFEA cross-hop size & IAT correlation!
// Returns quotaExceeded=true when cfg.RecordTraffic denies further traffic for uid (R2-CR-05).
func (b *Bridge) decorrelateCopy(dst io.Writer, src io.Reader, lastActNs *atomic.Int64, uid [8]byte, hasUser bool, isUpload bool) (quotaExceeded bool) {
	buf := make([]byte, 32768)
	var rb [4]byte
	idleTimeout := b.cfg.IdleTimeout
	srcDL, hasSrcDL := src.(interface{ SetReadDeadline(time.Time) error })
	dstDL, hasDstDL := dst.(interface{ SetWriteDeadline(time.Time) error })
	var jitterTimer *time.Timer
	defer func() {
		if jitterTimer != nil {
			jitterTimer.Stop()
		}
	}()

	for {
		if hasSrcDL && idleTimeout > 0 {
			_ = srcDL.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if lastActNs != nil {
				lastActNs.Store(time.Now().UnixNano())
			}
			data := buf[:n]
			if b.cfg.OnInspectWire != nil {
				b.cfg.OnInspectWire(data)
			}
			b.BytesBridged.Add(int64(n))
			// R2-CR-05: Enforce per-user traffic accounting & quota limit in both directions.
			if b.cfg.RecordTraffic != nil && hasUser {
				var txDelta, rxDelta int64
				if isUpload {
					txDelta = int64(n)
				} else {
					rxDelta = int64(n)
				}
				if !b.cfg.RecordTraffic(uid, txDelta, rxDelta) {
					return true
				}
			}

			// Re-slice across independent randomized boundaries (breaks 1:1 packet-size matching across hops!)
			off := 0
			for off < len(data) {
				_, _ = rand.Read(rb[:])
				// Randomized sub-chunk between 1200..9600 bytes (distinct from Hop-1 quantized cell grid!)
				chunkSz := 1200 + int(binary.BigEndian.Uint16(rb[0:2])%8400)
				end := off + chunkSz
				if end > len(data) {
					end = len(data)
				}
				if b.cfg.MaxJitterMs > 0 {
					var j int
					if b.cfg.MaxJitterMs <= 255 {
						j = int(rb[2]) % (b.cfg.MaxJitterMs + 1)
					} else {
						j = int(binary.BigEndian.Uint16(rb[2:4])) % (b.cfg.MaxJitterMs + 1)
					}
					if j > 0 {
						d := time.Duration(j) * time.Millisecond
						if jitterTimer == nil {
							jitterTimer = time.NewTimer(d)
						} else {
							if !jitterTimer.Stop() {
								select {
								case <-jitterTimer.C:
								default:
								}
							}
							jitterTimer.Reset(d)
						}
						select {
						case <-b.closed:
							return false
						case <-jitterTimer.C:
						}
					}
				}
				if hasDstDL && idleTimeout > 0 {
					_ = dstDL.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, werr := dst.Write(data[off:end]); werr != nil {
					return false
				}
				if lastActNs != nil {
					lastActNs.Store(time.Now().UnixNano())
				}
				b.RechunkedWrites.Add(1)
				off = end
			}
		}
		if rerr != nil {
			return false
		}
	}
}
