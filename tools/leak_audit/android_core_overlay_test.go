//go:build leak_overlay

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/core"
)

func androidSettle() (int, uint64, uint64) {
	for i := 0; i < 4; i++ {
		runtime.GC()
		time.Sleep(15 * time.Millisecond)
	}
	debug.FreeOSMemory()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return runtime.NumGoroutine(), ms.HeapInuse, ms.HeapObjects
}

func androidDumpGoroutines(t *testing.T, prefix string) {
	t.Helper()
	var buf bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&buf, 1)
	}
	t.Logf("=== ANDROID PPROF GOROUTINES [%s] (G=%d) ===\n%s", prefix, runtime.NumGoroutine(), buf.String())
	dir := filepath.Join("..", "..", "tools", "leak_audit", "profiles")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, prefix+"_goroutine.txt"), buf.Bytes(), 0o644)
	var full bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&full, 2)
	}
	_ = os.WriteFile(filepath.Join(dir, prefix+"_goroutine_full.txt"), full.Bytes(), 0o644)
}

// TestLeakAudit_AndroidCore_500DNSQueriesHangingUpstream_RapidReset tests:
// 1. 500 concurrent DNS queries against hanging upstream + rapid Reset() storm
// 2. Hanging dialFn + Reset() storm (proving detached non-cancellable dialFn goroutine buildup!)
// 3. dnsCache 10,000-domain flood (proving strict maxDNSCacheItems=2048 ceiling)
// 4. cronetBridge 100 concurrent cancelled/hanging/error dials + Unix control API shutdown!
func TestLeakAudit_AndroidCore_500DNSQueriesHangingUpstream_RapidReset(t *testing.T) {
	baseG, baseHeap, baseObj := androidSettle()
	t.Logf("[BASELINE Android Core] G=%d HeapInuse=%.2fMiB Obj=%d", baseG, float64(baseHeap)/(1024*1024), baseObj)

	// --- Part 1: 500 concurrent queries with hanging upstream + rapid Reset() ---
	var connsCreated atomic.Int64
	tunnel := newPersistentDNSTunnel(func(_ string) (io.ReadWriteCloser, error) {
		connsCreated.Add(1)
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53", "8.8.8.8:53"}, 400*time.Millisecond)

	var wg sync.WaitGroup
	var errCount atomic.Int64
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			q := buildTestDNSQuery(uint16(id+1), fmt.Sprintf("hang-%d.example.com", id), 1)
			_, err := tunnel.Query(q)
			if err != nil {
				errCount.Add(1)
			}
		}(i)
	}

	// Hammer Reset() 20 times rapidly while 500 queries are hammering the hanging upstream!
	var maxResetDur time.Duration
	for r := 0; r < 20; r++ {
		time.Sleep(10 * time.Millisecond)
		t0 := time.Now()
		tunnel.Reset()
		rd := time.Since(t0)
		if rd > maxResetDur {
			maxResetDur = rd
		}
	}
	wg.Wait()
	tunnel.Reset()

	// Check internal maps & goroutines after Reset()
	tunnel.mu.Lock()
	nConns := len(tunnel.conns)
	nDialing := len(tunnel.dialing)
	tunnel.mu.Unlock()

	time.Sleep(150 * time.Millisecond)
	g1, h1, o1 := androidSettle()
	t.Logf("[Part 1: 500 hanging DNS + 20x Reset] errs=%d/500 connsDialed=%d maxReset=%v maps(conns=%d,dialing=%d) | G=%d(delta %+d) HeapInuse=%.2fMiB",
		errCount.Load(), connsCreated.Load(), maxResetDur, nConns, nDialing, g1, g1-baseG, float64(h1)/(1024*1024))
	if maxResetDur > 50*time.Millisecond {
		t.Errorf("Reset() slow: %v", maxResetDur)
	}
	if nConns != 0 || nDialing != 0 {
		t.Errorf("tunnel maps not empty after Reset: conns=%d dialing=%d", nConns, nDialing)
	}
	if g1 > baseG+4 {
		androidDumpGoroutines(t, "android_dns_500_hanging")
		t.Errorf("GOROUTINE LEAK in Part 1 DNS hanging+Reset: baseG=%d g1=%d", baseG, g1)
	}

	// --- Part 2: Hanging dialFn + rapid Reset() storm (verifies MEM-P1-5 cancellable dialCtx in newPersistentDNSTunnelContext!) ---
	dialRelease := make(chan struct{})
	var stuckDials atomic.Int64
	var canceledDials atomic.Int64
	tunnelDialHang := newPersistentDNSTunnelContext(func(ctx context.Context, _ string) (io.ReadWriteCloser, error) {
		stuckDials.Add(1)
		select {
		case <-ctx.Done():
			canceledDials.Add(1)
			return nil, ctx.Err()
		case <-dialRelease:
			return nil, errors.New("dial aborted")
		}
	}, []string{"1.1.1.1:53"}, 80*time.Millisecond)

	for round := 0; round < 30; round++ {
		var rwg sync.WaitGroup
		for q := 0; q < 5; q++ {
			rwg.Add(1)
			go func(id int) {
				defer rwg.Done()
				_, _ = tunnelDialHang.Query(buildTestDNSQuery(uint16(id+1), "dialhang.test", 1))
			}(q)
		}
		time.Sleep(15 * time.Millisecond)
		tunnelDialHang.Reset()
		rwg.Wait()
	}
	gDialHang, _, _ := androidSettle()
	t.Logf("[Part 2: 30x Reset during hanging ctx-dialFn] spawned=%d canceled=%d liveG=%d (delta %+d)",
		stuckDials.Load(), canceledDials.Load(), gDialHang, gDialHang-baseG)
	if gDialHang-baseG > 4 {
		androidDumpGoroutines(t, "android_dns_hanging_dial_storm")
		t.Errorf("LEAK: persistentDNSTunnelContext still leaked %d goroutines on Reset()!", gDialHang-baseG)
	}
	close(dialRelease)
	time.Sleep(50 * time.Millisecond)

	// --- Part 3: dnsCache 10,000 unique domains flood -> verify hard cap maxDNSCacheItems (2048) ---
	cache := newDNSCache()
	for i := 0; i < 10_000; i++ {
		q := buildTestDNSQuery(uint16(i+1), fmt.Sprintf("dom-%d.sub.example.org", i), 1)
		resp := buildTestDNSResponse(q, 0, false, []uint32{120})
		cache.put(q, resp)
	}
	cache.mu.RLock()
	cacheLen := len(cache.entries)
	cache.mu.RUnlock()
	t.Logf("[Part 3: dnsCache 10k flood] len=%d (cap=%d)", cacheLen, maxDNSCacheItems)
	if cacheLen > maxDNSCacheItems {
		t.Errorf("dnsCache exceeded maxDNSCacheItems=%d: got %d", maxDNSCacheItems, cacheLen)
	}

	// --- Part 4: cronetBridge + Unix Control API server concurrent torture + shutdown ---
	cronetSock := makeShortTempSock(t, "cr_leak.sock")
	crLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: cronetSock, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix cronet: %v", err)
	}
	var crMode atomic.Int32 // 0=ok, 1=hang, 2=reject
	var crConnsMu sync.Mutex
	var crConns []net.Conn
	go func() {
		for {
			uc, aerr := crLn.AcceptUnix()
			if aerr != nil {
				return
			}
			crConnsMu.Lock()
			crConns = append(crConns, uc)
			crConnsMu.Unlock()
			go func(c *net.UnixConn) {
				defer c.Close()
				br := bufio.NewReader(c)
				_, rerr := br.ReadBytes('\n')
				if rerr != nil {
					return
				}
				switch crMode.Load() {
				case 1:
					// Hang until client cancels/closes!
					_, _ = io.Copy(io.Discard, br)
				case 2:
					_, _ = c.Write([]byte("0HTTP 502 Bad Gateway\n"))
				default:
					_, _ = c.Write([]byte{1})
					_, _ = io.Copy(c, br)
				}
			}(uc)
		}
	}()

	token := "abcdef0123456789abcdef0123456789"
	bridge := newCronetBridge(cronetSock, token)
	cfg := core.DefaultConfig("127.0.0.1", "cronet-leak-psk")

	var crWG sync.WaitGroup
	for i := 0; i < 100; i++ {
		crWG.Add(1)
		go func(idx int) {
			defer crWG.Done()
			mode := idx % 3
			crMode.Store(int32(mode))
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			conn, derr := bridge.DialLeg(ctx, cfg)
			if derr == nil && conn != nil {
				_, _ = conn.Write([]byte("ping"))
				_ = conn.Close()
			}
		}(i)
	}
	crWG.Wait()
	_ = crLn.Close()
	crConnsMu.Lock()
	for _, c := range crConns {
		_ = c.Close()
	}
	crConnsMu.Unlock()

	// Part 5: Control API Unix socket server rapid request flood + shutdown
	apiSock := makeShortTempSock(t, "api_leak.sock")
	ctrlLn, err := newControlUnixListener(apiSock, uint32(os.Getuid()))
	if err != nil {
		t.Fatalf("newControlUnixListener: %v", err)
	}
	eng := core.NewClientEngine()
	tm := newTunManager(eng)
	mux := newControlMux(eng, tm, bridge)
	srv := &http.Server{Handler: requireAPIToken(token, mux), ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = srv.Serve(ctrlLn) }()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", apiSock)
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	var apiWG sync.WaitGroup
	for i := 0; i < 100; i++ {
		apiWG.Add(1)
		go func(idx int) {
			defer apiWG.Done()
			path := "/api/status"
			method := http.MethodGet
			if idx%5 == 0 {
				path = "/api/network-change"
				method = http.MethodPost
			}
			req, _ := http.NewRequest(method, "http://localhost"+path, nil)
			req.Header.Set(apiTokenHeader, token)
			resp, rerr := cli.Do(req)
			if rerr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(i)
	}
	apiWG.Wait()
	tr.CloseIdleConnections()

	tShut := time.Now()
	tm.Close()
	eng.Stop()
	_ = srv.Close()
	_ = ctrlLn.Close()
	shutDur := time.Since(tShut)

	time.Sleep(150 * time.Millisecond)
	finalG, finalHeap, finalObj := androidSettle()
	t.Logf("[FINAL Android Core shutdown=%v] G=%d(delta %+d) HeapInuse=%.2fMiB(delta %+.2fMiB) Obj=%d(delta %+d)",
		shutDur, finalG, finalG-baseG,
		float64(finalHeap)/(1024*1024), float64(int64(finalHeap)-int64(baseHeap))/(1024*1024),
		finalObj, int64(finalObj)-int64(baseObj))
	if finalG > baseG+4 {
		androidDumpGoroutines(t, "android_core_final_leak")
		t.Errorf("ANDROID CORE GOROUTINE LEAK: baseG=%d finalG=%d", baseG, finalG)
	}
	_ = o1
	_ = binary.BigEndian
	_ = strings.TrimSpace
	_ = json.Marshal
}
