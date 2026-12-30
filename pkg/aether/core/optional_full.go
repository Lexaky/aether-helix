//go:build full_carriers

package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

const fullCarriersEnabled = true

var errOptionalCarrierDisabled = errors.New("carrier disabled in this build")

type optClientCarriers struct {
	anytlsPool *anytls_tcp.ClientPool
}

type anytlsOwnedStream struct {
	io.ReadWriteCloser
	pool *anytls_tcp.ClientPool
}

func (a *anytlsOwnedStream) Close() error {
	err := a.ReadWriteCloser.Close()
	a.pool.Close()
	return err
}

func (e *ClientEngine) closeOptCarriersLocked() {
	if e.opt.anytlsPool != nil {
		e.opt.anytlsPool.Close()
		e.opt.anytlsPool = nil
	}
}

func (e *ClientEngine) optCarrierStatsLocked() (int64, int64)         { return 0, 0 }
func (e *ClientEngine) probeOptCarriers(cfg Config, rep *ProbeReport) {}

func (e *ClientEngine) ensureAnyTLS() (*anytls_tcp.ClientPool, error) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if e.opt.anytlsPool != nil {
		return e.opt.anytlsPool, nil
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}
	e.opt.anytlsPool = anytls_tcp.NewClientPoolWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), e.currentDialSNI(cfg), cfg.PSK, anytls_tcp.PoolOptions{
		RealityOpts:    rOpts,
		EnableIdlePool: true,
	})
	return e.opt.anytlsPool, nil
}

// ActiveAnyTLSPaddingMD5 returns the MD5 digest of the active AnyTLS v2 PaddingScheme (if initialized).
func (e *ClientEngine) ActiveAnyTLSPaddingMD5() string {
	e.sessMu.Lock()
	pool := e.opt.anytlsPool
	e.sessMu.Unlock()
	if pool == nil {
		return ""
	}
	return pool.PaddingSchemeMD5()
}

func (e *ClientEngine) dialOptHelixCarrier(ctx context.Context, cfg Config, addr, sni string, rOpts reality.DialOptions, c string) (io.ReadWriteCloser, error) {
	switch c {
	case "anytls":
		pool := anytls_tcp.NewClientPoolWithOptions(addr, sni, cfg.PSK, anytls_tcp.PoolOptions{
			RealityOpts:    rOpts,
			EnableIdlePool: false,
		})
		st, serr := pool.OpenStream(ctx)
		if serr != nil {
			pool.Close()
			return nil, serr
		}
		return &anytlsOwnedStream{ReadWriteCloser: st, pool: pool}, nil
	case "huma":
		return netguise_huma.DialWithOptions(addr, sni, cfg.PSK, netguise_huma.ClientOptions{
			RealityOpts: rOpts,
		}), nil
	default:
		return nil, errOptionalCarrierDisabled
	}
}

func (e *ClientEngine) openOptStream(ctx context.Context, c CarrierMode) (io.ReadWriteCloser, bool, error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	switch c {
	case CarrierAnyTLS:
		pool, perr := e.ensureAnyTLS()
		if perr != nil {
			return nil, false, perr
		}
		st, err := pool.OpenStream(ctx)
		if err != nil {
			return nil, ctx.Err() == nil, err
		}
		return st, false, nil
	case CarrierHuma:
		rOpts, rerr := e.buildRealityDialOptions(cfg)
		if rerr != nil {
			return nil, false, rerr
		}
		return netguise_huma.DialWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), e.currentDialSNI(cfg), cfg.PSK, netguise_huma.ClientOptions{
			RealityOpts: rOpts,
		}), false, nil
	default:
		return nil, false, errOptionalCarrierDisabled
	}
}

func (e *ClientEngine) openOptUDPRelayStream(ctx context.Context, c CarrierMode) (io.ReadWriteCloser, error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	switch c {
	case CarrierAnyTLS:
		pool, perr := e.ensureAnyTLS()
		if perr != nil {
			return nil, perr
		}
		return pool.OpenStream(ctx)
	case CarrierHuma:
		rOpts, rerr := e.buildRealityDialOptions(cfg)
		if rerr != nil {
			return nil, rerr
		}
		return netguise_huma.DialWithOptions(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), e.currentDialSNI(cfg), cfg.PSK, netguise_huma.ClientOptions{
			RealityOpts: rOpts,
		}), nil
	default:
		return nil, errOptionalCarrierDisabled
	}
}

func (e *ClientEngine) resetOptCarrierOnErr(c CarrierMode) {
	if c == CarrierAnyTLS {
		e.sessMu.Lock()
		if e.opt.anytlsPool != nil {
			e.opt.anytlsPool.Close()
			e.opt.anytlsPool = nil
		}
		e.sessMu.Unlock()
	}
}

func (e *ClientEngine) optSelfTest(parent context.Context, cfg Config, rOpts reality.DialOptions, optErr error, fetchTLS func(func() (io.ReadWriteCloser, error), string) (bool, float64, error)) []CarrierTestResult {
	var results []CarrierTestResult

	// AnyTLS v2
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

	// NetGuise-Huma v2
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

	return results
}

func defaultHelixOrder(preferred string) []string {
	switch preferred {
	case "mail":
		return []string{"mail"}
	case "xhttp":
		return []string{"xhttp"}
	case "h2connect":
		return []string{"h2connect", "direct", "anytls", "huma"}
	case "anytls":
		return []string{"anytls", "direct", "h2connect", "huma"}
	case "huma":
		return []string{"huma", "direct", "h2connect", "anytls"}
	default:
		return []string{"direct", "h2connect", "anytls", "huma"}
	}
}

type optServerCarriers struct {
	humaSrv   *netguise_huma.Server
	anytlsSrv *anytls_tcp.Server
	cover     http.Handler
}

func legacyCarrierTenantOpts(base ProxyOptions, carrier string, st io.ReadWriteCloser) ProxyOptions {
	opts := base
	if opts.SessionKey != "" {
		return opts
	}
	if ra, ok := st.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := ra.RemoteAddr(); addr != nil {
			s := strings.TrimSpace(addr.String())
			if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
				opts.SessionKey = "legacy:" + carrier + ":" + host
				return opts
			}
			if s != "" && s != "<nil>" {
				opts.SessionKey = "legacy:" + carrier + ":" + s
				return opts
			}
		}
	}
	if sp, ok := st.(interface{ SessionID() string }); ok {
		if sid := strings.TrimSpace(sp.SessionID()); sid != "" {
			opts.SessionKey = "legacy:" + carrier + ":" + sid
			return opts
		}
	}
	opts.SessionKey = "legacy:" + carrier
	return opts
}

func startOptServerCarriers(_ context.Context, cfg ServerConfig, legacyPSK string, _ tls.Certificate, mux *http.ServeMux, helixReg *conflux.ServerRegistry, rec *diag.Recorder, proxyOpts ProxyOptions, _ func(*http.Request) bool) (*optServerCarriers, error) {
	staticCover := newStaticCoverHandler()
	// CO-02 / TR-02: Disable legacy-PSK-only Huma & AnyTLS carriers completely when legacyPSK is empty
	// (e.g. DisableLegacyPSK is enabled). NEVER fall back to raw cfg.PSK!
	if strings.TrimSpace(legacyPSK) == "" {
		return &optServerCarriers{cover: staticCover}, nil
	}

	humaSrv := netguise_huma.NewServerWithOptions(legacyPSK, netguise_huma.ServerOptions{}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "huma", rec, helixReg.HandleCarrierLeg, legacyCarrierTenantOpts(proxyOpts, "huma", st))
	})
	humaSrv.SetDiag(rec)

	anytlsRC := fep.NewReplayCache()
	anytlsSrv := anytls_tcp.NewServerWithOptions(legacyPSK, anytls_tcp.ServerOptions{
		PaddingScheme: cfg.AnyTLSPaddingScheme,
		AllowEKMAuth:  true,
		ReplayCache:   anytlsRC,
	}, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "anytls", rec, helixReg.HandleCarrierLeg, legacyCarrierTenantOpts(proxyOpts, "anytls", st))
	})
	anytlsSrv.SetDiag(rec)

	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		anytlsSrv.HandleHTTP(w, r, staticCover)
	})

	return &optServerCarriers{
		humaSrv:   humaSrv,
		anytlsSrv: anytlsSrv,
		cover:     staticCover,
	}, nil
}

func (o *optServerCarriers) CoverHandler() http.Handler {
	if o != nil && o.humaSrv != nil {
		return o.humaSrv
	}
	if o != nil && o.cover != nil {
		return o.cover
	}
	return newStaticCoverHandler()
}

func (o *optServerCarriers) SetAnyTLSPaddingScheme(raw string) error {
	if o == nil || o.anytlsSrv == nil {
		return fmt.Errorf("anytls server not initialized")
	}
	return o.anytlsSrv.SetPaddingScheme(raw)
}

func (o *optServerCarriers) Close() {
	if o != nil && o.humaSrv != nil {
		_ = o.humaSrv.Close()
	}
}

func (o *optServerCarriers) Banner() string {
	return "Full-v8.3 (Direct-Chrome133+ + H2Connect + XHTTP + Mail + UDP-Sidecar + AnyTLS-v2 + Huma)"
}
