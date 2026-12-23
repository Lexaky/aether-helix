package core

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/netguise_huma"
)

// Core production transport set: Direct Reality + XHTTP/CDN + UDP-Sidecar + H2Connect + AnyTLS-v2 + Huma.
var errOptionalCarrierDisabled = errors.New("carrier disabled in core build")

type optClientCarriers struct{}

func (e *ClientEngine) closeOptCarriersLocked()                      {}
func (e *ClientEngine) optCarrierStatsLocked() (int64, int64)        { return 0, 0 }
func (e *ClientEngine) probeOptCarriers(cfg Config, rep *ProbeReport) {}
func (e *ClientEngine) dialOptHelixCarrier(ctx context.Context, cfg Config, c string) (io.ReadWriteCloser, error) {
	return nil, errOptionalCarrierDisabled
}
func (e *ClientEngine) openOptStream(c CarrierMode) (io.ReadWriteCloser, error) {
	return nil, errOptionalCarrierDisabled
}
func (e *ClientEngine) resetOptCarrierOnErr(c CarrierMode) {}
func (e *ClientEngine) optSelfTest(cfg Config, fetchTLS func(func() (io.ReadWriteCloser, error), string) (bool, float64, error)) []CarrierTestResult {
	return nil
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

type optServerCarriers struct{}

func startOptServerCarriers(_ context.Context, cfg ServerConfig, cert tls.Certificate, mux *http.ServeMux, humaSrv *netguise_huma.Server, helixReg *conflux.ServerRegistry, rec *diag.Recorder, verifyDiag func(*http.Request) bool) (*optServerCarriers, error) {
	return &optServerCarriers{}, nil
}

func (o *optServerCarriers) Close() {}
func (o *optServerCarriers) Banner() string {
	return "Slim-v7.2 (Direct-Chrome133+ + H2Connect/Cronet + AnyTLS-v2 + Huma | -60% binary)"
}
