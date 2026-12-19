package core

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSNITimeoutAutoRotationAndLegacyDefaultPoolFallback(t *testing.T) {
	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	// Simulate an existing saved client config whose primary SNI is en.wikipedia.org with empty AltSNIs.
	cfg.SNI = "en.wikipedia.org"
	cfg.AltSNIs = nil
	eng.mu.Lock()
	eng.cfg = cfg
	eng.mu.Unlock()

	cands := eng.dialSNICandidates(cfg)
	if len(cands) < 3 || cands[0] != "en.wikipedia.org" || cands[1] != "github.com" {
		t.Fatalf("expected legacy en.wikipedia.org to auto-expand default donor pool with github.com next, got %v", cands)
	}
	if got := eng.currentDialSNI(cfg); got != "en.wikipedia.org" {
		t.Fatalf("expected initial SNI en.wikipedia.org, got %q", got)
	}

	// context.Canceled MUST NOT trigger SNI rotation.
	if isDialTimeoutErr(context.Canceled) {
		t.Fatal("context.Canceled must not be classified as dial timeout")
	}

	// Simulate silent TSPU SNI blackhole timeout on en.wikipedia.org -> must rotate to github.com.
	eng.handleSNITimeoutRotation("en.wikipedia.org", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "github.com" {
		t.Fatalf("expected SNI rotation to github.com after timeout, got %q", got)
	}

	// A stale concurrent leg failing on en.wikipedia.org MUST NOT double-skip github.com!
	eng.handleSNITimeoutRotation("en.wikipedia.org", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "github.com" {
		t.Fatalf("stale failed SNI double-rotated past github.com to %q", got)
	}

	// A real timeout on github.com advances cleanly to the next candidate in expanded DefaultDonors (www.figma.com).
	eng.handleSNITimeoutRotation("github.com", context.DeadlineExceeded)
	if got := eng.currentDialSNI(cfg); got != "www.figma.com" {
		t.Fatalf("expected second SNI rotation to www.figma.com, got %q", got)
	}
	if len(cands) < 20 {
		t.Fatalf("expected expanded DefaultDonors SNI pool >= 20, got %d", len(cands))
	}

	// Verify dialRealityConn invokes handleSNITimeoutRotation on a real TCP timeout (silent blackhole mock).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open silently without replying (simulates ISP SNI blackhole!).
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()

	eng2 := NewClientEngine()
	cfg2 := DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg2.SNI = "en.wikipedia.org"
	cfg2.AltSNIs = []string{"github.com", "www.yahoo.com"}
	eng2.mu.Lock()
	eng2.cfg = cfg2
	eng2.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, derr := eng2.dialRealityConn(ctx, cfg2, ln.Addr().String(), "en.wikipedia.org", true)
	if derr == nil {
		t.Fatal("expected timeout error from silent blackhole listener")
	}
	if got := eng2.currentDialSNI(cfg2); got != "github.com" {
		t.Fatalf("expected dialRealityConn timeout to auto-rotate SNI to github.com, got %q (err=%v)", got, derr)
	}
}
