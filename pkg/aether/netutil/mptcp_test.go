package netutil

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestNoMPTCPConstructors(t *testing.T) {
	lc := NewNoMPTCPListenConfig()
	if lc.MultipathTCP() {
		t.Fatal("NewNoMPTCPListenConfig must report MultipathTCP() == false")
	}

	d := NewNoMPTCPDialer(3 * time.Second)
	if d.MultipathTCP() {
		t.Fatal("NewNoMPTCPDialer must report MultipathTCP() == false")
	}
	if d.Timeout != 3*time.Second {
		t.Fatalf("unexpected dialer timeout: got %v want 3s", d.Timeout)
	}

	custom := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	custom.SetMultipathTCP(true)
	DisableMultipathTCPDialer(custom)
	if custom.MultipathTCP() {
		t.Fatal("DisableMultipathTCPDialer must force MultipathTCP() == false")
	}
	if custom.Timeout != 5*time.Second || custom.KeepAlive != 30*time.Second {
		t.Fatal("DisableMultipathTCPDialer must preserve existing dialer fields")
	}
}

func TestListenTCPNoMPTCPRoundTrip(t *testing.T) {
	ln, err := ListenTCPNoMPTCP(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCPNoMPTCP: %v", err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		var b [4]byte
		_, err = c.Read(b[:])
		if err == nil {
			_, err = c.Write(b[:])
		}
		done <- err
	}()

	d := NewNoMPTCPDialer(2 * time.Second)
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var resp [4]byte
	if _, err := conn.Read(resp[:]); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(resp[:]) != "ping" {
		t.Fatalf("unexpected echo %q", string(resp[:]))
	}
	if err := <-done; err != nil {
		t.Fatalf("server goroutine: %v", err)
	}
}
