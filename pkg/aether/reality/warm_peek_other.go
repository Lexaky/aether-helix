//go:build !unix && !windows

package reality

import "net"

func isWarmConnStale(_ net.Conn) bool {
	return false
}
