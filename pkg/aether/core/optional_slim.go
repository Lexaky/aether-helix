//go:build !full_carriers

package core

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
)

// E7 Data-Driven Carrier Pruning (docs/research/experiments/E7-2026-12-26.md):
// Across 14,932 field Helix flows recorded in telemetry (36 JSONL trace files),
// `direct` accounted for 14,389 flows (96.36%) and `h2` (`h2connect`) for 543 (3.64%),
// while `anytls` and `huma` had 0 production wins (0.00%). They are therefore gated
// behind `//go:build full_carriers` to cut binary size, attack surface, and wasted
// fallback probes. Core slim builds ship: Direct Reality, H2Connect, XHTTP/CDN, Mail, UDP-Sidecar.
const fullCarriersEnabled = false

var errOptionalCarrierDisabled = errors.New("carrier disabled in slim build (rebuild with -tags full_carriers)")

type optClientCarriers struct{}

func (e *ClientEngine) closeOptCarriersLocked()                       {}
func (e *ClientEngine) optCarrierStatsLocked() (int64, int64)         { return 0, 0 }
func (e *ClientEngine) probeOptCarriers(cfg Config, rep *ProbeReport) {}

// ActiveAnyTLSPaddingMD5 returns "" in slim builds where AnyTLS v2 is gated behind full_carriers.
func (e *ClientEngine) ActiveAnyTLSPaddingMD5() string { return "" }

func (e *ClientEngine) dialOptHelixCarrier(ctx context.Context, cfg Config, addr, sni string, rOpts reality.DialOptions, c string) (io.ReadWriteCloser, error) {
	return nil, errOptionalCarrierDisabled
}

func (e *ClientEngine) openOptStream(ctx context.Context, c CarrierMode) (io.ReadWriteCloser, bool, error) {
	return nil, false, errOptionalCarrierDisabled
}

func (e *ClientEngine) openOptUDPRelayStream(ctx context.Context, c CarrierMode) (io.ReadWriteCloser, error) {
	return nil, errOptionalCarrierDisabled
}

func (e *ClientEngine) resetOptCarrierOnErr(c CarrierMode) {}

func (e *ClientEngine) optSelfTest(parent context.Context, cfg Config, rOpts reality.DialOptions, optErr error, fetchTLS func(func() (io.ReadWriteCloser, error), string) (bool, float64, error)) []CarrierTestResult {
	return nil
}

func defaultHelixOrder(preferred string) []string {
	switch preferred {
	case "mail":
		return []string{"mail"}
	case "xhttp":
		return []string{"xhttp"}
	case "h2connect":
		return []string{"h2connect", "direct"}
	default:
		return []string{"direct", "h2connect"}
	}
}

type optServerCarriers struct {
	cover http.Handler
}

func newStaticCoverHandler() http.Handler {
	const page = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Edge Gateway</title></head><body><h1>Service Operational</h1></body></html>"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})
}

func startOptServerCarriers(_ context.Context, _ ServerConfig, _ tls.Certificate, _ *http.ServeMux, _ *conflux.ServerRegistry, _ *diag.Recorder, _ ProxyOptions, _ func(*http.Request) bool) (*optServerCarriers, error) {
	return &optServerCarriers{cover: newStaticCoverHandler()}, nil
}

func (o *optServerCarriers) CoverHandler() http.Handler {
	if o != nil && o.cover != nil {
		return o.cover
	}
	return newStaticCoverHandler()
}

func (o *optServerCarriers) SetAnyTLSPaddingScheme(_ string) error {
	return errOptionalCarrierDisabled
}

func (o *optServerCarriers) Close() {}

func (o *optServerCarriers) Banner() string {
	return "Slim-v8.3 (Direct-Chrome133+ + H2Connect + XHTTP + Mail + UDP-Sidecar | E7 pruned anytls/huma)"
}
