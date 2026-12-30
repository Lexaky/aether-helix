//go:build windows

package reality

import (
	"net"
	"runtime"
	"unsafe"
)

var procWSAPoll = ws2_32.NewProc("WSAPoll")

type wsaPollFD struct {
	fd      uintptr
	events  int16
	revents int16
}

const (
	winPollErr    int16 = 0x0001
	winPollHup    int16 = 0x0002
	winPollNval   int16 = 0x0004
	winPollRdNorm int16 = 0x0100
)

// isWarmConnStale performs a 0ms non-blocking liveness probe on an idle warm-pool TCP
// socket before writing any client bytes (RL-14: prevents double-sending peeked payloads
// when nearby donors reject malformed probes quickly).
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
		pfd := wsaPollFD{
			fd:     fd,
			events: winPollRdNorm,
		}
		r1, _, _ := procWSAPoll.Call(uintptr(unsafe.Pointer(&pfd)), 1, 0)
		runtime.KeepAlive(&pfd)
		if int32(r1) > 0 {
			if pfd.revents&(winPollErr|winPollHup|winPollNval|winPollRdNorm) != 0 {
				stale = true
			}
		} else if int32(r1) < 0 {
			stale = true
		}
	}); err != nil {
		return true
	}
	return stale
}
