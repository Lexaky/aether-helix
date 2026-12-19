//go:build linux && !with_gvisor

package main

import tun "github.com/sagernet/sing-tun"

// Fallback for plain linux builds without -tags with_gvisor.
// Production Android APKs MUST be built with -tags "aether_slim with_gvisor".
const androidTunStackName = "system"

func wrapTrackedTun(raw tun.Tun) (*trackedTun, tun.Tun) {
	tt := &trackedTun{Tun: raw}
	if lt, ok := raw.(tun.LinuxTUN); ok {
		return tt, &trackedLinuxTun{trackedTun: tt, linux: lt}
	}
	return tt, tt
}
