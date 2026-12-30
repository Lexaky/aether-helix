//go:build linux

package main

import "syscall"

// applyPrivateUmask ensures all sockets, profiles, and temp files created by
// libaether_core.so default to owner-only permissions (0700/0600) before any
// goroutine or listener starts (CL-15).
func applyPrivateUmask() {
	syscall.Umask(0o077)
}
