package reality

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

type netConnWrapper struct {
	net.Conn
}

func (w *netConnWrapper) NetConn() net.Conn { return w.Conn }

func TestUnwrapTCPConnAcrossDialPhaseAndNetConnWrappers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, aerr := ln.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()

	wrapped := &netConnWrapper{Conn: &dialPhaseConn{Conn: raw}}
	got := unwrapTCPConn(wrapped)
	if got == nil {
		t.Fatal("unwrapTCPConn returned nil for nested NetConn+dialPhaseConn around *net.TCPConn")
	}
	if got != raw {
		t.Fatalf("unwrapTCPConn returned unexpected conn: %p != %p", got, raw)
	}
	if err := sendTCPOOB(wrapped, 0x00); err != nil {
		t.Fatalf("sendTCPOOB through nested wrappers failed: %v", err)
	}
	<-done
}

func TestDesyncTCPOOBRealityDirectE2E(t *testing.T) {
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	srvKey, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("deriveServerStaticKeyFromSeed: %v", err)
	}
	const psk = "oob-e2e-test-psk-0123456789abcdef0123456789abcdef"

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cert, err := GenerateParityCert("github.com", nil)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("GenerateParityCert: %v", err)
	}
	rl := NewListenerWithOptions(rawLn, cert, psk, "127.0.0.1:1", nil, ListenerOptions{
		AllowedSNIs:      []string{"github.com"},
		ServerStaticSeed: seed,
		SkipInitialProbe: true,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), "github.com", psk, true, DialOptions{
		ServerStaticPub: srvKey.PublicKey().Bytes(),
		ServerCertPin:   rl.CertPinSHA256(),
		DesyncMode:      DesyncTCPOOB,
		DisableOuterPQ:  true,
	})
	if err != nil {
		t.Fatalf("DialRealityWithOptions(DesyncTCPOOB): %v", err)
	}
	defer cli.Close()

	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	if _, err := cli.Write(payload); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("cli.ReadFull: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("echo payload mismatch over DesyncTCPOOB")
	}
}
