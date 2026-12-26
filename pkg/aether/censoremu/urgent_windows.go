//go:build windows

package censoremu

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const siocAtMark = 0x40047307

// urgentPending reports whether a TCP urgent byte is waiting on fd, without blocking.
// Winsock defines SIOCATMARK as FALSE while out-of-band data is still unread.
func urgentPending(fd uintptr) bool {
	atMark := uint32(1)
	var returned uint32
	err := windows.WSAIoctl(windows.Handle(fd), siocAtMark, nil, 0,
		(*byte)(unsafe.Pointer(&atMark)), uint32(unsafe.Sizeof(atMark)), &returned, nil, 0)
	return err == nil && atMark == 0
}
