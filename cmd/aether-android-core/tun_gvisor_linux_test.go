//go:build linux && with_gvisor

package main

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

type fakeGVisorTun struct {
	ep     *channel.Endpoint
	writes int
	closed bool
}

func (f *fakeGVisorTun) Read(_ []byte) (int, error)  { return 0, os.ErrClosed }
func (f *fakeGVisorTun) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeGVisorTun) Close() error {
	f.closed = true
	return nil
}
func (f *fakeGVisorTun) Name() (string, error) { return "tun0", nil }
func (f *fakeGVisorTun) Start() error          { return nil }
func (f *fakeGVisorTun) UpdateRouteOptions(_ tun.Options) error {
	return nil
}
func (f *fakeGVisorTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	f.writes++
	return pkt.Size(), nil
}
func (f *fakeGVisorTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return f.ep, stack.NICOptions{}, nil
}

func TestAndroidGVisorTunWrapperAndStackInit(t *testing.T) {
	if androidTunStackName != "gvisor" {
		t.Fatalf("expected androidTunStackName=gvisor under with_gvisor tag, got %q", androidTunStackName)
	}
	ep := channel.New(16, tunMTU, "")
	raw := &fakeGVisorTun{ep: ep}
	tracked, wrapped := wrapTrackedTun(raw)

	gt, ok := wrapped.(tun.GVisorTun)
	if !ok {
		t.Fatalf("wrapTrackedTun must preserve tun.GVisorTun interface for sing-tun gvisor stack")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := tun.NewStack(androidTunStackName, tun.StackOptions{
		Context: ctx,
		Tun:     wrapped,
		TunOptions: tun.Options{
			Name:         "tun0",
			MTU:          tunMTU,
			Inet4Address: []netip.Prefix{tunIPv4Prefix},
			Inet6Address: []netip.Prefix{tunIPv6Prefix},
			Logger:       logger.NOP(),
		},
		UDPTimeout:  5 * time.Second,
		ICMPTimeout: 5 * time.Second,
		Logger:      logger.NOP(),
	})
	if err != nil {
		t.Fatalf("tun.NewStack(gvisor) failed: %v", err)
	}
	if err := st.Start(); err != nil {
		t.Fatalf("gvisor stack.Start failed: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("gvisor stack.Close failed: %v", err)
	}
	if err := tracked.Close(); err != nil {
		t.Fatalf("tracked.Close failed: %v", err)
	}
	if _, err := gt.WritePacket(stack.NewPacketBuffer(stack.PacketBufferOptions{})); err != os.ErrClosed {
		t.Fatalf("expected os.ErrClosed after tracked.Close(), got %v", err)
	}
}
