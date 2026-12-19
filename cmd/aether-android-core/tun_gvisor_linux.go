//go:build linux && with_gvisor

package main

import (
	"os"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

// androidTunStackName selects pure user-space gVisor TCP/IP termination on Android.
// Unlike the "system" stack (which binds kernel TCP listeners on 10.88.0.1 / fd88::1 inside
// the VPN-excluded app UID and gets SYN-ACK blackholed by ColorOS/Oplus/Android 15-16 Wi-Fi
// policy routing & SLA rules), gVisor processes 100% of IPv4/IPv6 TCP in user space directly
// over the TUN fd with compact 32KiB/128KiB buffers and zero dependency on kernel ip rules.
const androidTunStackName = "gvisor"

type trackedGVisorLinuxTun struct {
	*trackedLinuxTun
	gvisor tun.GVisorTun
}

func (t *trackedGVisorLinuxTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	if t.closing.Load() {
		return 0, os.ErrClosed
	}
	t.wg.Add(1)
	defer t.wg.Done()
	return t.gvisor.WritePacket(pkt)
}

func (t *trackedGVisorLinuxTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.gvisor.NewEndpoint()
}

type trackedGVisorTun struct {
	*trackedTun
	gvisor tun.GVisorTun
}

func (t *trackedGVisorTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	if t.closing.Load() {
		return 0, os.ErrClosed
	}
	t.wg.Add(1)
	defer t.wg.Done()
	return t.gvisor.WritePacket(pkt)
}

func (t *trackedGVisorTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.gvisor.NewEndpoint()
}

func wrapTrackedTun(raw tun.Tun) (*trackedTun, tun.Tun) {
	tt := &trackedTun{Tun: raw}
	lt, isLinux := raw.(tun.LinuxTUN)
	gt, isGVisor := raw.(tun.GVisorTun)
	switch {
	case isLinux && isGVisor:
		return tt, &trackedGVisorLinuxTun{
			trackedLinuxTun: &trackedLinuxTun{trackedTun: tt, linux: lt},
			gvisor:          gt,
		}
	case isGVisor:
		return tt, &trackedGVisorTun{trackedTun: tt, gvisor: gt}
	case isLinux:
		return tt, &trackedLinuxTun{trackedTun: tt, linux: lt}
	default:
		return tt, tt
	}
}
