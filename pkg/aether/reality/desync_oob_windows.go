//go:build windows

package reality

import (
	"net"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	ws2_32   = syscall.NewLazyDLL("ws2_32.dll")
	procSend = ws2_32.NewProc("send")
)

const winMsgOOB = 0x1

func sendTCPOOB(c net.Conn, b byte) error {
	tc := unwrapTCPConn(c)
	if tc == nil {
		return nil
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	buf := [1]byte{b}
	var sendErr error
	if err := rc.Control(func(fd uintptr) {
		r1, _, e1 := procSend.Call(fd, uintptr(unsafe.Pointer(&buf[0])), 1, winMsgOOB)
		runtime.KeepAlive(&buf)
		if int32(r1) < 0 {
			sendErr = e1
		}
	}); err != nil {
		return err
	}
	return sendErr
}
