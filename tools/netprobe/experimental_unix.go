//go:build linux

package main

import (
	"bytes"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// experimentalConn applies candidate desync modes that are not part of the production dialer:
//
//	split_sni     TCP split inside the SNI, no urgent byte (control for tcp_oob)
//	oob_first     urgent byte right after the first ClientHello byte
//	disorder      first segment leaves with TTL=1, so the server gets it only as a retransmission
//	disorder_oob  disorder plus an urgent byte between the segments
type experimentalConn struct {
	net.Conn
	mode string
	done atomic.Bool
}

func (c *experimentalConn) control(fn func(fd int) error) error {
	raw := c.Conn
	if u, ok := raw.(interface{ NetConn() net.Conn }); ok {
		raw = u.NetConn()
	}
	sc, ok := raw.(syscall.Conn)
	if !ok {
		return syscall.EINVAL
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := rc.Control(func(fd uintptr) { opErr = fn(int(fd)) }); err != nil {
		return err
	}
	return opErr
}

func (c *experimentalConn) setTTL(ttl int) error {
	return c.control(func(fd int) error {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	})
}

func (c *experimentalConn) sendOOB() error {
	return c.control(func(fd int) error {
		return syscall.Sendto(fd, []byte{0}, syscall.MSG_OOB, nil)
	})
}

// sniMiddle returns an offset inside the hostname of the server_name extension, or 1.
func sniMiddle(p []byte) int {
	for i := 0; i+9 < len(p); i++ {
		// ext type 0x0000, ext len L+5, list len L+3, name type 0, name len L
		if p[i] != 0 || p[i+1] != 0 || p[i+6] != 0 {
			continue
		}
		extLen := int(p[i+2])<<8 | int(p[i+3])
		listLen := int(p[i+4])<<8 | int(p[i+5])
		nameLen := int(p[i+7])<<8 | int(p[i+8])
		if nameLen >= 4 && listLen == nameLen+3 && extLen == nameLen+5 && i+9+nameLen <= len(p) &&
			bytes.IndexByte(p[i+9:i+9+nameLen], '.') > 0 {
			return i + 9 + nameLen/2
		}
	}
	return 1
}

func (c *experimentalConn) Write(p []byte) (int, error) {
	if c.done.Swap(true) || len(p) < 2 {
		return c.Conn.Write(p)
	}
	at := sniMiddle(p)
	if c.mode == "oob_first" {
		at = 1
	}
	disorder := c.mode == "disorder" || c.mode == "disorder_oob"
	if disorder {
		if err := c.setTTL(1); err != nil {
			return 0, err
		}
	}
	if _, err := c.Conn.Write(p[:at]); err != nil {
		return 0, err
	}
	if c.mode == "oob_first" || c.mode == "disorder_oob" {
		if err := c.sendOOB(); err != nil {
			return at, err
		}
	}
	time.Sleep(2 * time.Millisecond)
	if disorder {
		if err := c.setTTL(64); err != nil {
			return at, err
		}
	}
	n, err := c.Conn.Write(p[at:])
	return at + n, err
}
