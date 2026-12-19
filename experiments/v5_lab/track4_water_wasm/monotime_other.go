//go:build !windows

package waterv2

import "time"

var monoOrigin = time.Now()

// MonoNow returns a high-resolution monotonic timestamp in nanoseconds.
func MonoNow() int64 {
	return time.Since(monoOrigin).Nanoseconds()
}

// MonoSince returns elapsed duration since a MonoNow() reading.
func MonoSince(startNs int64) time.Duration {
	d := MonoNow() - startNs
	if d < 0 {
		return 0
	}
	return time.Duration(d)
}
