//go:build linux || darwin || freebsd

package reality

import (
	"net"
	"syscall"
)

func sendTCPOOB(c net.Conn, b byte) error {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	if err := rc.Control(func(fd uintptr) {
		sendErr = syscall.Sendto(int(fd), []byte{b}, syscall.MSG_OOB, nil)
	}); err != nil {
		return err
	}
	return sendErr
}
