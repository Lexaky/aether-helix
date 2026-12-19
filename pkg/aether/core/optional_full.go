//go:build full_carriers && !aether_slim

package core

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/masque_quicstep"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/obscura_rtp"
	"proto-lab/pkg/water"
)

type optClientCarriers struct {
	masqueCli   *masque_quicstep.Client
	obscuraSess *obscura_rtp.Session
}

type quicstepOwnedStream struct {
	io.ReadWriteCloser
	cli *masque_quicstep.Client
}

func (q *quicstepOwnedStream) Close() error {
	_ = q.ReadWriteCloser.Close()
	return q.cli.Close()
}

type obscuraOwnedStream struct {
	*obscura_rtp.Stream
	sess *obscura_rtp.Session
}

func (o *obscuraOwnedStream) Close() error {
	_ = o.Stream.Close()
	return o.sess.Close()
}

func defaultHelixOrder(preferred string) []string {
	switch preferred {
	case "xhttp":
		return []string{"xhttp"}
	case "quicstep":
		return []string{"quicstep", "direct", "h2connect", "obscura", "anytls", "huma"}
	case "h2connect":
		return []string{"h2connect", "direct", "quicstep", "obscura", "anytls", "huma"}
	case "obscura":
		return []string{"obscura", "direct", "h2connect", "quicstep", "anytls", "huma"}
	case "anytls":
		return []string{"anytls", "direct", "h2connect", "quicstep", "obscura", "huma"}
	case "huma":
		return []string{"huma", "direct", "h2connect", "quicstep", "anytls", "obscura"}
	default:
		return []string{"direct", "h2connect", "quicstep", "anytls", "obscura", "huma"}
	}
}

func (e *ClientEngine) closeOptCarriersLocked() {
	if e.opt.masqueCli != nil {
		_ = e.opt.masqueCli.Close()
		e.opt.masqueCli = nil
	}
	if e.opt.obscuraSess != nil {
		_ = e.opt.obscuraSess.Close()
		e.opt.obscuraSess = nil
	}
}

func (e *ClientEngine) optCarrierStatsLocked() (int64, int64) {
	if e.opt.obscuraSess != nil {
		return e.opt.obscuraSess.PktsFECSent.Load(), e.opt.obscuraSess.PktsFECRecovered.Load()
	}
	return 0, 0
}

func (e *ClientEngine) probeOptCarriers(cfg Config, rep *ProbeReport) {
	if !rep.TCPProbeOK {
		return
	}
	tcpAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	quicAddr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.QUICPort)

	t2 := time.Now()
	prof := obscura_rtp.DefaultProfile
	prof.PacketsPerFrame = cfg.VideoFPSPkt
	if sess, err := obscura_rtp.DialUTLS(tcpAddr, cfg.SNI, "/rtc/obscura", cfg.PSK, false, prof); err == nil {
		rep.ObscuraOK = true
		rep.ObscuraRTTMs = float64(time.Since(t2).Milliseconds())
		_ = sess.Close()
	}

	t1 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	qc, err := masque_quicstep.DialTwoChannelQUICstep(ctx, quicAddr, tcpAddr, cfg.SNI, cfg.QUICSNI, cfg.PSK, 0, 0)
	cancel()
	if err == nil {
		rep.MasqueOK = true
		rep.MasqueRTTMs = float64(time.Since(t1).Milliseconds())
		_ = qc.Close()
	}
}

func (e *ClientEngine) ensureMasque() (*masque_quicstep.Client, error) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if e.opt.masqueCli != nil && e.opt.masqueCli.Conn.Context().Err() == nil {
		return e.opt.masqueCli, nil
	}
	if e.opt.masqueCli != nil {
		_ = e.opt.masqueCli.Close()
		e.opt.masqueCli = nil
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli, err := masque_quicstep.DialTwoChannelQUICstep(
		ctx,
		fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.QUICPort),
		fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort),
		cfg.SNI, cfg.QUICSNI, cfg.PSK, 0, 0,
	)
	if err != nil {
		return nil, err
	}
	e.opt.masqueCli = cli
	return cli, nil
}

func (e *ClientEngine) ensureObscura() (*obscura_rtp.Session, error) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if e.opt.obscuraSess != nil && e.opt.obscuraSess.IsAlive() {
		return e.opt.obscuraSess, nil
	}
	if e.opt.obscuraSess != nil {
		_ = e.opt.obscuraSess.Close()
		e.opt.obscuraSess = nil
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	prof := obscura_rtp.DefaultProfile
	prof.PacketsPerFrame = cfg.VideoFPSPkt
	sess, err := obscura_rtp.DialUTLS(
		fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort),
		cfg.SNI, "/rtc/obscura", cfg.PSK, false, prof,
	)
	if err != nil {
		return nil, err
	}
	if e.Diag != nil {
		sess.SetDiag(e.Diag)
	}
	e.opt.obscuraSess = sess
	return sess, nil
}

func (e *ClientEngine) dialOptHelixCarrier(ctx context.Context, cfg Config, c string) (io.ReadWriteCloser, error) {
	switch c {
	case "quicstep":
		qctx, qcancel := context.WithTimeout(ctx, 7*time.Second)
		qcli, err := masque_quicstep.DialTwoChannelQUICstep(
			qctx,
			fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.QUICPort),
			fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort),
			cfg.SNI, cfg.QUICSNI, cfg.PSK, 0, 0,
		)
		if err != nil {
			qcancel()
			return nil, err
		}
		st, err := qcli.OpenStream(qctx)
		qcancel()
		if err != nil {
			_ = qcli.Close()
			return nil, err
		}
		return &quicstepOwnedStream{ReadWriteCloser: st, cli: qcli}, nil
	case "obscura":
		prof := obscura_rtp.DefaultProfile
		prof.PacketsPerFrame = cfg.VideoFPSPkt
		osess, err := obscura_rtp.DialUTLS(fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort), cfg.SNI, "/rtc/obscura", cfg.PSK, false, prof)
		if err != nil {
			return nil, err
		}
		if e.Diag != nil {
			osess.SetDiag(e.Diag)
		}
		st, err := osess.OpenStream()
		if err != nil {
			_ = osess.Close()
			return nil, err
		}
		return &obscuraOwnedStream{Stream: st, sess: osess}, nil
	default:
		return nil, fmt.Errorf("unknown optional carrier %s", c)
	}
}

func (e *ClientEngine) openOptStream(c CarrierMode) (io.ReadWriteCloser, error) {
	switch c {
	case CarrierMasque:
		cli, err := e.ensureMasque()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		st, err := cli.OpenStream(ctx)
		cancel()
		if err != nil {
			e.resetOptCarrierOnErr(CarrierMasque)
			return nil, err
		}
		return st, nil
	case CarrierObscura:
		sess, err := e.ensureObscura()
		if err != nil {
			return nil, err
		}
		st, err := sess.OpenStream()
		if err != nil {
			e.resetOptCarrierOnErr(CarrierObscura)
			return nil, err
		}
		return st, nil
	default:
		return nil, fmt.Errorf("unknown optional carrier %s", c)
	}
}

func (e *ClientEngine) resetOptCarrierOnErr(c CarrierMode) {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	if c == CarrierMasque && e.opt.masqueCli != nil {
		_ = e.opt.masqueCli.Close()
		e.opt.masqueCli = nil
	}
	if c == CarrierObscura && e.opt.obscuraSess != nil && !e.opt.obscuraSess.IsAlive() {
		_ = e.opt.obscuraSess.Close()
		e.opt.obscuraSess = nil
	}
}

func (e *ClientEngine) optSelfTest(cfg Config, fetchTLS func(func() (io.ReadWriteCloser, error), string) (bool, float64, error)) []CarrierTestResult {
	return nil
}

type optServerCarriers struct {
	qsSrv   *masque_quicstep.Server
	watmRT  *water.Runtime
	microRT *water.MicroRuntime
	watmLn  net.Listener
}

func startOptServerCarriers(srvCtx context.Context, cfg ServerConfig, cert tls.Certificate, mux *http.ServeMux, humaSrv *netguise_huma.Server, helixReg *conflux.ServerRegistry, rec *diag.Recorder, verifyDiag func(*http.Request) bool) (*optServerCarriers, error) {
	out := &optServerCarriers{}
	proxyOpts := ProxyOptions{AllowPrivateForTest: cfg.AllowPrivateForTest, Context: srvCtx}
	prof := obscura_rtp.DefaultProfile
	prof.PacketsPerFrame = cfg.VideoFPSPkt
	rtcSrv, err := obscura_rtp.NewServer(cfg.PublicIP, cfg.RTCPort, cfg.PSK, prof, func(st *obscura_rtp.Stream) {
		HandleServerStreamFullWithOptions(st, "obscura", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	if err != nil {
		return nil, fmt.Errorf("obscura-fec :%d/udp: %w", cfg.RTCPort, err)
	}
	rtcSrv.SetDiag(rec)

	qsSrv, err := masque_quicstep.NewServer(cfg.PublicIP, cfg.QUICPort, cert, cfg.PSK, 0, 0, func(st io.ReadWriteCloser) {
		HandleServerStreamFullWithOptions(st, "masque", rec, helixReg.HandleCarrierLeg, proxyOpts)
	})
	if err != nil {
		return nil, fmt.Errorf("masque-quicstep :%d/udp: %w", cfg.QUICPort, err)
	}
	qsSrv.SetDiag(rec)
	out.qsSrv = qsSrv

	rtcAuthTok := []byte(obscura_rtp.SignalAuthToken(cfg.PSK))
	mux.HandleFunc("/api/v1/quicstep", qsSrv.ServeBootstrapHTTP)
	mux.HandleFunc("/rtc/obscura", func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("X-Session-Token"))
		if r.Method != http.MethodPost || len(got) != len(rtcAuthTok) || subtle.ConstantTimeCompare(got, rtcAuthTok) != 1 {
			humaSrv.ServeHTTP(w, r)
			return
		}
		rtcSrv.ServeHTTP(w, r)
	})

	if microRT, microBundle, microErr := water.DefaultMicroTLORuntime(context.Background(), cfg.PSK); microErr == nil && microRT != nil {
		out.microRT = microRT
		mux.HandleFunc("/api/v1/watm", func(w http.ResponseWriter, r *http.Request) {
			if verifyDiag == nil || !verifyDiag(r) || microBundle == nil {
				humaSrv.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(microBundle)
		})
	}

	if cfg.WATMPort > 0 && cfg.WATMPath != "" {
		if rt, err := water.LoadWATM(context.Background(), cfg.WATMPath); err == nil {
			if wln, err := netutil.ListenTCPNoMPTCP(context.Background(), "tcp", fmt.Sprintf(":%d", cfg.WATMPort)); err == nil {
				out.watmRT = rt
				out.watmLn = wln
				go func() {
					for {
						c, err := wln.Accept()
						if err != nil {
							return
						}
						go func(raw net.Conn) {
							wc, err := rt.Wrap(raw)
							if err != nil {
								_ = raw.Close()
								return
							}
							HandleServerStreamFullWithOptions(wc, "watm", rec, nil, proxyOpts)
						}(c)
					}
				}()
				log.Printf("[Aether] WATER WASM carrier ready on :%d/tcp (%s)", cfg.WATMPort, cfg.WATMPath)
			}
		}
	}
	return out, nil
}

func (o *optServerCarriers) Close() {
	if o == nil {
		return
	}
	if o.watmLn != nil {
		_ = o.watmLn.Close()
	}
	if o.watmRT != nil {
		_ = o.watmRT.Close()
	}
	if o.microRT != nil {
		_ = o.microRT.Close()
	}
	if o.qsSrv != nil {
		_ = o.qsSrv.Close()
	}
}

func (o *optServerCarriers) Banner() string {
	return "Full-v7.2 (Direct-Chrome133+ + H2Connect + QUICstep + Obscura-FEC + WATER + AnyTLS-v2 + Huma)"
}
