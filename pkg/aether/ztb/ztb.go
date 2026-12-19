package ztb

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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

type Config struct {
	ListenAddr         string                              // e.g. ":443" or ":8443"
	BridgeSNI          string                              // e.g. "vk.com" or whitelisted domestic SNI
	BridgeDonor        string                              // e.g. "vk.com:443" or "github.com:443"
	BridgePSK          string                              // Hop-1 transport auth token (distinct from E2E Helix PQ PSK!)
	BridgeStaticSeed   []byte                              // Optional 32B static X25519 seed for Hop-1 ECDH-bound Reality (ZTB v2)
	BridgeUserLookup   func([8]byte) (string, bool)        // Optional O(1) per-user auth on Hop-1 RU bridge
	UpstreamAddr       string                              // e.g. "2.26.137.58:443"
	UpstreamSNI        string                              // e.g. "github.com" (Hop-2 outer SNI to foreign Exit server)
	UpstreamPSK        string                              // Hop-2 outer Reality transport auth token
	UpstreamStaticPub  []byte                              // Optional 32B Exit server static X25519 pubkey for Hop-2 ECDH-bound Reality (ZTB v2)
	UpstreamCertPin    string                              // Optional SHA-256 certpin of Exit server for Hop-2 MITM protection
	UpstreamShortID    [8]byte                             // Optional 8-byte ShortID / UserID on Exit server
	UpstreamMultiUser  bool                                // Use v8.0 O(1) per-user auth on Hop-2 to Exit server
	MaxJitterMs        int                                 // Bounded MUFFLER cross-hop micro-jitter (default 8ms, <0 disables jitter)
	SkipInitialProbe   bool                                // Skip synchronous donor probe (fast unit tests / loopback donors)
	OnInspectWire      func([]byte)                        // Optional test hook to verify 0 plaintext exposure inside Bridge
}

type Bridge struct {
	cfg             Config
	httpSrv         *http.Server
	ln              *reality.Listener
	upPool          *anytls_tcp.ClientPool
	bridgeStaticPub []byte

	ActiveStreams   atomic.Int64
	TotalStreams    atomic.Int64
	DirectStreams   atomic.Int64
	RechunkedWrites atomic.Int64
	BytesBridged    atomic.Int64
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
	if cfg.UpstreamPSK == "" {
		cfg.UpstreamPSK = cfg.BridgePSK
	}
	if cfg.MaxJitterMs == 0 {
		cfg.MaxJitterMs = 8
	}
	if cfg.MaxJitterMs < 0 {
		cfg.MaxJitterMs = 0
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

	b := &Bridge{
		cfg:             cfg,
		upPool:          anytls_tcp.NewClientPool(cfg.UpstreamAddr, cfg.UpstreamSNI, cfg.UpstreamPSK),
		bridgeStaticPub: bridgePub,
	}

	anySrv := anytls_tcp.NewServer(cfg.BridgePSK, b.handleBridgeStream)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		anySrv.HandleHTTP(w, r, nil)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := http2.ConfigureServer(httpSrv, &http2.Server{
		MaxUploadBufferPerConnection: 4 << 20,
		MaxUploadBufferPerStream:     1 << 20,
		MaxReadFrameSize:             32768,
	}); err != nil {
		return nil, err
	}

	rawLn, err := netutil.ListenTCPNoMPTCP(context.Background(), "tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("ztb listen %s: %w", cfg.ListenAddr, err)
	}
	rln := reality.NewListenerWithOptions(rawLn, cert, cfg.BridgePSK, cfg.BridgeDonor, nil, reality.ListenerOptions{
		ServerStaticSeed: cfg.BridgeStaticSeed,
		UserLookup:       cfg.BridgeUserLookup,
		SkipInitialProbe: cfg.SkipInitialProbe,
	})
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

func (b *Bridge) Close() error {
	b.upPool.Close()
	if b.httpSrv != nil {
		_ = b.httpSrv.Close()
	}
	if b.ln != nil {
		return b.ln.Close()
	}
	return nil
}

// handleDirectStream implements ZTB v2 raw Reality-to-Reality relaying:
// Hop-1 (Client -> RU Bridge) is terminated by Reality Direct; Hop-2 (RU Bridge -> Foreign Exit)
// dials Exit over Reality Direct with FlagBridgeRelay=true, while MUFFLER decorrelates opaque E2E HLX9 bytes!
func (b *Bridge) handleDirectStream(hop1 net.Conn) {
	defer hop1.Close()
	b.TotalStreams.Add(1)
	b.DirectStreams.Add(1)
	b.ActiveStreams.Add(1)
	defer b.ActiveStreams.Add(-1)

	dialCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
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
			HandshakeTimeout: 6 * time.Second,
		},
	)
	cancel()
	if err != nil {
		return
	}
	defer hop2.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b.decorrelateCopy(hop2, hop1)
		_ = hop2.Close()
	}()
	go func() {
		defer wg.Done()
		b.decorrelateCopy(hop1, hop2)
		_ = hop1.Close()
	}()
	wg.Wait()
}

func (b *Bridge) handleBridgeStream(hop1 io.ReadWriteCloser) {
	defer hop1.Close()
	b.TotalStreams.Add(1)
	b.ActiveStreams.Add(1)
	defer b.ActiveStreams.Add(-1)

	// Open independent Hop-2 leg to foreign Exit server (never decrypts E2E Helix PQ inside!)
	hop2, err := b.upPool.OpenStream(context.Background())
	if err != nil {
		return
	}
	defer hop2.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b.decorrelateCopy(hop2, hop1)
		_ = hop2.Close()
	}()
	go func() {
		defer wg.Done()
		b.decorrelateCopy(hop1, hop2)
		_ = hop1.Close()
	}()
	wg.Wait()
}

// decorrelateCopy re-slices opaque E2E-encrypted bytes into randomized chunk sizes with bounded
// MUFFLER micro-jitter to destroy SORM DeepCorr / DeepCoFFEA cross-hop size & IAT correlation!
func (b *Bridge) decorrelateCopy(dst io.Writer, src io.Reader) {
	buf := make([]byte, 32768)
	var rb [4]byte
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			data := buf[:n]
			if b.cfg.OnInspectWire != nil {
				b.cfg.OnInspectWire(data)
			}
			b.BytesBridged.Add(int64(n))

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
					j := int(rb[2]) % (b.cfg.MaxJitterMs + 1)
					if j > 0 {
						time.Sleep(time.Duration(j) * time.Millisecond)
					}
				}
				if _, werr := dst.Write(data[off:end]); werr != nil {
					return
				}
				b.RechunkedWrites.Add(1)
				off = end
			}
		}
		if rerr != nil {
			return
		}
	}
}
