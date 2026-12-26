//go:build !linux

package main

import (
	"errors"
	"net"
)

// experimentalConn is only implemented on Linux and Android.
type experimentalConn struct {
	net.Conn
	mode string
}

func (c *experimentalConn) Write([]byte) (int, error) {
	return 0, errors.New("netprobe: mode " + c.mode + " needs linux or android")
}
