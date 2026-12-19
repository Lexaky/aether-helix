//go:build linux

package main

import (
	"fmt"
	"net"
	"syscall"
)

// verifyUnixPeerUID enforces Linux kernel SO_PEERCRED verification on Unix Domain Sockets,
// ensuring only same-UID processes (com.aether.vpn) can communicate with libaether_core.so.
func verifyUnixPeerUID(uc *net.UnixConn, expectedUID uint32) error {
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var (
		ucred *syscall.Ucred
		scErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, scErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("raw control: %w", err)
	}
	if scErr != nil {
		return fmt.Errorf("getsockopt SO_PEERCRED: %w", scErr)
	}
	if ucred == nil {
		return fmt.Errorf("empty SO_PEERCRED")
	}
	if ucred.Uid != expectedUID {
		return fmt.Errorf("unauthorized peer uid=%d (want %d)", ucred.Uid, expectedUID)
	}
	return nil
}
