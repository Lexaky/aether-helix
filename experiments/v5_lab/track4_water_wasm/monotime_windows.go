//go:build windows

package waterv2

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procQueryPerformanceFreq = kernel32.NewProc("QueryPerformanceFrequency")
	procQueryPerformanceCnt  = kernel32.NewProc("QueryPerformanceCounter")
	qpcFreq                  int64
)

func init() {
	_, _, _ = procQueryPerformanceFreq.Call(uintptr(unsafe.Pointer(&qpcFreq)))
}

// MonoNow returns a high-resolution monotonic timestamp in nanoseconds via Windows QPC (~100ns precision).
func MonoNow() int64 {
	if qpcFreq <= 0 {
		return time.Now().UnixNano()
	}
	var cnt int64
	_, _, _ = procQueryPerformanceCnt.Call(uintptr(unsafe.Pointer(&cnt)))
	// Split quotient + remainder to prevent int64 overflow
	sec := cnt / qpcFreq
	rem := cnt % qpcFreq
	return sec*1_000_000_000 + (rem*1_000_000_000)/qpcFreq
}

// MonoSince returns elapsed duration since a MonoNow() reading.
func MonoSince(startNs int64) time.Duration {
	d := MonoNow() - startNs
	if d < 0 {
		return 0
	}
	return time.Duration(d)
}
