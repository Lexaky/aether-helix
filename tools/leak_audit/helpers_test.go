package leak_audit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
)

type runtimeSnap struct {
	Goroutines   int
	HeapAlloc    uint64
	HeapInuse    uint64
	HeapObjects  uint64
	HeapSys      uint64
	Mallocs      uint64
	Frees        uint64
	PooledBufs   int64
	NumGC        uint32
	Timestamp    time.Time
}

func settleAndSnapshot() runtimeSnap {
	for i := 0; i < 4; i++ {
		runtime.GC()
		time.Sleep(15 * time.Millisecond)
	}
	debug.FreeOSMemory()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return runtimeSnap{
		Goroutines:  runtime.NumGoroutine(),
		HeapAlloc:   ms.HeapAlloc,
		HeapInuse:   ms.HeapInuse,
		HeapObjects: ms.HeapObjects,
		HeapSys:     ms.HeapSys,
		Mallocs:     ms.Mallocs,
		Frees:       ms.Frees,
		PooledBufs:  conflux.PooledBufInUse(),
		NumGC:       ms.NumGC,
		Timestamp:   time.Now(),
	}
}

func (s runtimeSnap) String() string {
	return fmt.Sprintf("G=%d HeapAlloc=%.2fMiB HeapInuse=%.2fMiB HeapObj=%d PooledBuf=%d",
		s.Goroutines,
		float64(s.HeapAlloc)/(1024*1024),
		float64(s.HeapInuse)/(1024*1024),
		s.HeapObjects,
		s.PooledBufs)
}

func waitForGoroutineSettle(baseline int, maxDelta int, timeout time.Duration) (runtimeSnap, time.Duration) {
	t0 := time.Now()
	deadline := t0.Add(timeout)
	var snap runtimeSnap
	for {
		snap = settleAndSnapshot()
		if snap.Goroutines <= baseline+maxDelta && snap.PooledBufs == 0 {
			return snap, time.Since(t0)
		}
		if time.Now().After(deadline) {
			return snap, time.Since(t0)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func dumpGoroutineSummary(t *testing.T, label string) string {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 1)
	}
	txt := buf.String()
	t.Logf("=== PPROF GOROUTINE SUMMARY [%s] (G=%d) ===\n%s", label, runtime.NumGoroutine(), txt)
	return txt
}

func writeProfileFiles(t *testing.T, prefix string) (gorFile, heapFile string) {
	t.Helper()
	dir := filepath.Join("profiles")
	_ = os.MkdirAll(dir, 0o755)

	gorFile = filepath.Join(dir, prefix+"_goroutine.txt")
	var gbuf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&gbuf, 1)
	}
	_ = os.WriteFile(gorFile, gbuf.Bytes(), 0o644)

	gorFull := filepath.Join(dir, prefix+"_goroutine_full.txt")
	var gfull bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&gfull, 2)
	}
	_ = os.WriteFile(gorFull, gfull.Bytes(), 0o644)

	heapFile = filepath.Join(dir, prefix+"_heap.pprof")
	runtime.GC()
	if f, err := os.Create(heapFile); err == nil {
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
	return gorFile, heapFile
}

// parseGoroutineGroups extracts grouped stack signatures from pprof debug=1 output.
func parseGoroutineGroups(pprofDebug1 string) map[string]int {
	out := make(map[string]int)
	blocks := strings.Split(pprofDebug1, "\n\n")
	for _, blk := range blocks {
		lines := strings.Split(strings.TrimSpace(blk), "\n")
		if len(lines) < 2 {
			continue
		}
		var cnt int
		if _, err := fmt.Sscanf(lines[0], "%d @", &cnt); err != nil {
			continue
		}
		// Build short key from top 3 stack lines
		var keyParts []string
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") {
				keyParts = append(keyParts, l)
				if len(keyParts) >= 4 {
					break
				}
			}
		}
		key := strings.Join(keyParts, " | ")
		out[key] += cnt
	}
	return out
}

func diffGoroutineGroups(before, after map[string]int) []string {
	type kv struct {
		k string
		d int
	}
	var diffs []kv
	for k, v := range after {
		d := v - before[k]
		if d > 0 {
			diffs = append(diffs, kv{k: k, d: d})
		}
	}
	sort.Slice(diffs, func(i, j int) bool { return diffs[i].d > diffs[j].d })
	var lines []string
	for _, item := range diffs {
		lines = append(lines, fmt.Sprintf("+%d: %s", item.d, item.k))
	}
	return lines
}

func captureGoroutineGroups() map[string]int {
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 1)
	}
	return parseGoroutineGroups(buf.String())
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pickFreePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// startLocalEchoServer starts a fast TCP echo server on 127.0.0.1:0.
func startLocalEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			go func(nc net.Conn) {
				defer func() {
					_ = nc.Close()
					mu.Lock()
					delete(conns, nc)
					mu.Unlock()
				}()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
}

// startLocalTLSDonor starts a local TLS 1.3 donor server on 127.0.0.1:0 for Reality fallback tests.
func startLocalTLSDonor(t *testing.T, holdOpen bool) (addr string, cert tls.Certificate, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "donor.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"donor.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	closed := make(chan struct{})
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			go func(nc net.Conn) {
				defer func() {
					_ = nc.Close()
					mu.Lock()
					delete(conns, nc)
					mu.Unlock()
				}()
				if holdOpen {
					// Simulate slow/hanging donor (slowloris target)
					buf := make([]byte, 4096)
					for {
						_ = nc.SetReadDeadline(time.Now().Add(30 * time.Second))
						_, rerr := nc.Read(buf)
						if rerr != nil {
							return
						}
						select {
						case <-closed:
							return
						default:
						}
					}
				}
				tc := tls.Server(nc, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, tc)
			}(c)
		}
	}()
	return rawLn.Addr().String(), cert, func() {
		close(closed)
		_ = rawLn.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
}
