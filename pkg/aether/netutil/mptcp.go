package netutil

import (
	"context"
	"net"
	"time"
)

// NewNoMPTCPListenConfig returns a net.ListenConfig with Multipath TCP explicitly disabled.
//
// Background (Helix v7.6 P0 / Xray v26.10.31-v26.11.9):
// Starting with Go 1.24, net.ListenConfig enables MPTCP by default on Linux kernels with
// net.mptcp.enabled=1. An active DPI probe sending TCP SYN with Option 30 (MP_CAPABLE)
// receives SYN-ACK+MP_CAPABLE from an unhardened Go server while real donors (e.g.
// en.wikipedia.org / nginx) ignore Option 30 — creating an instant 1-packet L4 fingerprint.
func NewNoMPTCPListenConfig() net.ListenConfig {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc
}

// ListenTCPNoMPTCP listens on a TCP address with Multipath TCP explicitly disabled.
func ListenTCPNoMPTCP(ctx context.Context, network, addr string) (net.Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lc := NewNoMPTCPListenConfig()
	return lc.Listen(ctx, network, addr)
}

// NewNoMPTCPDialer returns a *net.Dialer with Multipath TCP explicitly disabled.
func NewNoMPTCPDialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	d.SetMultipathTCP(false)
	return d
}

// DisableMultipathTCPDialer explicitly disables Multipath TCP on an existing *net.Dialer
// (preserving custom Control, KeepAlive, LocalAddr, Resolver, etc.) and returns it.
func DisableMultipathTCPDialer(d *net.Dialer) *net.Dialer {
	if d == nil {
		d = &net.Dialer{}
	}
	d.SetMultipathTCP(false)
	return d
}
