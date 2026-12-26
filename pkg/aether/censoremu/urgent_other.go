//go:build !linux && !darwin && !freebsd && !windows

package censoremu

func urgentPending(uintptr) bool { return false }
