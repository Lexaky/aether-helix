//go:build linux

package reality

import (
	"net"
	"syscall"
)

const (
	// tcpNotsentLowatOpt is Linux TCP_NOTSENT_LOWAT (25): bounds unsent kernel TCP send
	// queue backlog without modifying SO_SNDBUF (preserving Linux TCP autotuning & JA4T!).
	tcpNotsentLowatOpt    = 25
	serverTCPNotsentLowat = 128 * 1024 // 128 KiB (M-05 / Perf-F3)
)

func applyServerTCPNotsentLowat(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok || tc == nil {
		return
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowatOpt, serverTCPNotsentLowat)
	})
}
