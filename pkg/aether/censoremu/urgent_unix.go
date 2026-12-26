//go:build linux || darwin || freebsd

package censoremu

import "syscall"

// urgentPending reports whether a TCP urgent byte is waiting on fd, without blocking.
func urgentPending(fd uintptr) bool {
	var b [1]byte
	n, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_OOB)
	return err == nil && n == 1
}
