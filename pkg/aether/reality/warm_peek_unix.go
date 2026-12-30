//go:build unix

package reality

import (
	"net"
	"syscall"
)

// isWarmConnStale performs a 0ms non-blocking MSG_PEEK liveness probe on an idle warm-pool
// TCP socket before writing any client bytes (RL-14: detects pre-reaped FIN/RST sockets
// without double-sending peeked payloads on nearby donors).
func isWarmConnStale(c net.Conn) bool {
	tc := unwrapTCPConn(c)
	if tc == nil {
		return false
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return false
	}
	stale := false
	if err := rc.Control(func(fd uintptr) {
		var buf [1]byte
		n, _, rerr := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
			return
		}
		// EOF (n == 0 && rerr == nil), RST/error (rerr != nil), or unexpected unread bytes (n > 0)
		// all indicate this warm socket must not be reused.
		_ = n
		stale = true
	}); err != nil {
		return true
	}
	return stale
}
