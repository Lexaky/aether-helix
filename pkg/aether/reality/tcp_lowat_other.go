//go:build !linux

package reality

import "net"

func applyServerTCPNotsentLowat(_ net.Conn) {}
