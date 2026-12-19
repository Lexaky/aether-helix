//go:build !linux && !darwin && !freebsd && !windows

package reality

import "net"

func sendTCPOOB(_ net.Conn, _ byte) error {
	return nil
}
