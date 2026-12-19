//go:build !linux

package main

import "net"

// verifyUnixPeerUID is enforced via SO_PEERCRED on Linux/Android; on non-Linux hosts
// unit tests can inject custom peer verifiers on peerCredListener.
func verifyUnixPeerUID(_ *net.UnixConn, _ uint32) error {
	return nil
}
