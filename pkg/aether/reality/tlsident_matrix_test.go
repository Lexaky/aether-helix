package reality

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"proto-lab/pkg/aether/netutil"
)

// TestR8TLSidentParityMatrix runs the full R8 multi-stack TLSident & Reality parity matrix
// offline (zero external network dependency -> deterministic PR CI gate!) and verifies
// goroutine leak absence across 50 rapid malformed/spliced active probes.
// Set AETHER_UPDATE_TLSIDENT_MATRIX=1 to write tools/dpi_adversary/data_v811/tlsident_matrix_v821.json.
func TestR8TLSidentParityMatrix(t *testing.T) {
	rep, err := RunDeterministicTLSidentMatrix(t.Context())
	if err != nil {
		t.Fatalf("RunDeterministicTLSidentMatrix: %v", err)
	}

	for _, s := range rep.Stacks {
		t.Logf("Stack %-38s | parity=%v ja4sMatch=%v shDiff=%dB replay=%v probes=%d/%d alerts=%d auth=%.1fms fb=%.1fms demoted=%v -> PASS=%v %s",
			s.StackName, s.ParityCompatible, s.JA4SMatch, s.ServerHelloLenDiff,
			s.ReplaySplicedCleanly, s.MalformedProbesPassed, s.MalformedProbesTotal,
			s.LocalTLSAlerts, s.AuthHandshakeMs, s.FallbackHandshakeMs, s.DemotedAutomatically, s.Passed, s.Error)
		if !s.Passed {
			t.Errorf("R8 TLSident matrix stack FAILED: %s (%s)", s.StackName, s.Error)
		}
	}

	// Post-Audit Leak Check: fire 50 rapid probe-and-abort connections into a fresh Reality listener,
	// close it, and confirm goroutines drain cleanly without leaking fallback splice goroutines!
	donorAddr, stopDonor, err := startMockTLSStackDonor(t.Context(), mockTLSStackSpec{
		Name:   "leak_check_donor",
		SNI:    "github.com",
		Curves: nil,
	})
	if err != nil {
		t.Fatalf("startMockTLSStackDonor(leak): %v", err)
	}
	rlRaw, err := netutil.ListenTCPNoMPTCP(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		stopDonor()
		t.Fatalf("listen: %v", err)
	}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	cert, _ := GenerateParityCert("github.com", nil)
	rl := NewListenerWithOptions(rlRaw, cert, "r8-leak-check-psk", donorAddr, nil, ListenerOptions{
		ServerStaticSeed:         seed,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
	})
	go func() {
		for {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	for i := 0; i < 50; i++ {
		c, derr := netutil.NewNoMPTCPDialer(1500*time.Millisecond).DialContext(t.Context(), "tcp", rl.Addr().String())
		if derr != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if i%2 == 0 {
			_, _ = c.Write([]byte("GET /probe HTTP/1.1\r\nHost: github.com\r\n\r\n"))
		} else {
			_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0xaa, 0xbb})
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}

	_ = rl.Close()
	stopDonor()

	var delta int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		delta = runtime.NumGoroutine() - baseGoroutines
		if delta <= 4 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	rep.GoroutineDeltaAfter50 = delta
	t.Logf("R8 Splice Leak Audit: base=%d after50_delta=%+d (threshold <= +4)", baseGoroutines, delta)
	if delta > 4 {
		t.Fatalf("R8 goroutine leak detected after 50 rapid TLSident probes: delta=%+d", delta)
	}

	if os.Getenv("AETHER_UPDATE_TLSIDENT_MATRIX") == "1" {
		outPath := filepath.Join("..", "..", "..", "tools", "dpi_adversary", "data_v811", "tlsident_matrix_v821.json")
		raw, merr := json.MarshalIndent(rep, "", "  ")
		if merr != nil {
			t.Fatalf("marshal matrix report: %v", merr)
		}
		raw = append(raw, '\n')
		if werr := os.WriteFile(outPath, raw, 0644); werr != nil {
			t.Fatalf("write matrix report %s: %v", outPath, werr)
		}
		t.Logf("Wrote deterministic R8 TLSident matrix report -> %s (%d bytes)", outPath, len(raw))
	}
}

// TestR8LiveDonorPoolParity probes real public donors from DefaultDonors for nightly / workflow_dispatch CI.
// Skipped during offline PR CI unless AETHER_LIVE_TLSIDENT=1 is set.
func TestR8LiveDonorPoolParity(t *testing.T) {
	if os.Getenv("AETHER_LIVE_TLSIDENT") != "1" {
		t.Skip("set AETHER_LIVE_TLSIDENT=1 to run live public donor parity probes (used by tlsident-nightly.yml)")
	}
	sample := []string{
		"github.com:443",
		"www.figma.com:443",
		"www.kubernetes.io:443",
		"www.netlify.com:443",
		"www.archlinux.org:443",
	}
	passed := 0
	for _, addr := range sample {
		host, _, _ := net.SplitHostPort(addr)
		prof, err := ProbeDonorProfile(addr, host)
		if err != nil {
			t.Logf("Live donor %-24s -> probe err: %v", addr, err)
			continue
		}
		compat := prof.IsServerParityCompatible()
		t.Logf("Live donor %-24s -> cipher=0x%04x ja4s=%s sh=%dB pq=%v coalesced=%v compat=%v rtt=%.1fms",
			addr, prof.CipherSuite, prof.JA4S, prof.ServerHelloLen, prof.NegotiatedPQ, prof.CoalescedFlight, compat, prof.DonorTLSms)
		if compat {
			passed++
		}
	}
	if passed < 3 {
		t.Fatalf("expected >=3/%d live DefaultDonors to be 0x1301 ParityCompatible, got %d", len(sample), passed)
	}
}
