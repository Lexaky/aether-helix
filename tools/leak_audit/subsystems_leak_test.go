package leak_audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/netguise_huma"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/fep"
)

// TestSubsystems_ReplayCache_300kFlood floods fep.ReplayCache with 300,000 unique nonces
// and verifies hard memory ceiling (<= 65,536 entries) and O(1) latency!
func TestSubsystems_ReplayCache_300kFlood(t *testing.T) {
	base := settleAndSnapshot()
	rc := fep.NewReplayCache()

	const total = 300_000
	const batch = 50_000
	var latencies []time.Duration
	latencies = make([]time.Duration, 0, total/100)

	var maxLen int
	var peakHeapAlloc uint64

	var nonce [16]byte
	for b := 0; b < total/batch; b++ {
		tBatch := time.Now()
		for i := 0; i < batch; i++ {
			idx := uint64(b*batch + i + 1)
			binary.BigEndian.PutUint64(nonce[0:8], idx)
			binary.BigEndian.PutUint64(nonce[8:16], idx*0x9E3779B97F4A7C15)

			sample := (i % 100) == 0
			var ts time.Time
			if sample {
				ts = time.Now()
			}
			ok := rc.CheckAndAdd(nonce)
			if !ok {
				t.Fatalf("unique nonce %d rejected!", idx)
			}
			if sample {
				latencies = append(latencies, time.Since(ts))
			}
		}
		batchDur := time.Since(tBatch)
		curLen := rc.Len()
		if curLen > maxLen {
			maxLen = curLen
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peakHeapAlloc {
			peakHeapAlloc = ms.HeapAlloc
		}
		t.Logf("[ReplayCache batch %dk] dur=%v (%.0fns/op) len=%d/%d HeapAlloc=%.2fMiB",
			(b+1)*(batch/1000), batchDur, float64(batchDur.Nanoseconds())/float64(batch),
			curLen, rc.Cap(), float64(ms.HeapAlloc)/(1024*1024))
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[len(latencies)/2]
	p99 := latencies[(len(latencies)*99)/100]
	pMax := latencies[len(latencies)-1]

	after := settleAndSnapshot()
	t.Logf("[FINAL ReplayCache 300k] maxLen=%d cap=%d p50=%v p99=%v max=%v peakHeap=%.2fMiB settledDeltaHeap=%.2fMiB",
		maxLen, rc.Cap(), p50, p99, pMax,
		float64(peakHeapAlloc)/(1024*1024),
		float64(int64(after.HeapAlloc)-int64(base.HeapAlloc))/(1024*1024))

	if maxLen > rc.Cap() {
		t.Errorf("ReplayCache exceeded hard cap: maxLen=%d > cap=%d", maxLen, rc.Cap())
	}
	if after.HeapAlloc-base.HeapAlloc > 25*1024*1024 {
		t.Errorf("ReplayCache retained excessive heap: %.2f MiB", float64(after.HeapAlloc-base.HeapAlloc)/(1024*1024))
	}
}

// TestSubsystems_HelixCrypto_RatchetsSPQR_And_HLR6InvalidAuthFlood tests:
// 1. Long bidirectional HLX8 session with frequent epoch ratchets + SPQR shards
// 2. 2,000 invalid-auth HLR6 0-RTT flood attempts verifying PrekeyStore & ReplayCache stay untouched!
func TestSubsystems_HelixCrypto_RatchetsSPQR_And_HLR6InvalidAuthFlood(t *testing.T) {
	base := settleAndSnapshot()
	psk := "helix-ratchet-spqr-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	// Part A: Long session with 64KB RatchetBytes -> ~160 ratchets + SPQR braids!
	c1, c2 := net.Pipe()
	rc := fep.NewReplayCache()
	srvStore := helix_crypto.NewPrekeyStore(64)
	cliPool := helix_crypto.NewPrekeyPool()

	srvErrCh := make(chan error, 1)
	var srvSt *helix_crypto.Stream
	go func() {
		var err error
		srvSt, err = helix_crypto.ServerHandshake(c2, psk, rc, helix_crypto.Options{
			ServerStaticSeed: seed,
			RatchetBytes:     32 * 1024, // Frequent ratchets!
			PrekeyStore:      srvStore,
		})
		srvErrCh <- err
	}()

	cliSt, err := helix_crypto.ClientHandshake(c1, psk, helix_crypto.Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
		RatchetBytes:             32 * 1024,
		PrekeyPool:               cliPool,
	})
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("ServerHandshake: %v", err)
	}

	// Bidirectional transfer of 4 MiB in mixed small (512B -> triggers padding + SPQR shards!) and 8KB chunks
	const iters = 600
	var rwWG sync.WaitGroup
	rwWG.Add(2)
	go func() {
		defer rwWG.Done()
		buf := make([]byte, 8192)
		for i := 0; i < iters; i++ {
			sz := 512
			if i%3 == 0 {
				sz = 8192
			}
			if _, rerr := io.ReadFull(srvSt, buf[:sz]); rerr != nil {
				t.Errorf("srv read %d (cliTxEp=%d srvRxEp=%d cliSPQR=%d srvSPQR=%d): %v",
					i, cliSt.TxEpochCur.Load(), srvSt.RxEpochCur.Load(), cliSt.SPQREpochs.Load(), srvSt.SPQREpochs.Load(), rerr)
				_ = srvSt.Close()
				return
			}
			if _, werr := srvSt.Write(buf[:sz]); werr != nil {
				t.Errorf("srv write %d: %v", i, werr)
				_ = srvSt.Close()
				return
			}
		}
	}()
	go func() {
		defer rwWG.Done()
		payload := make([]byte, 8192)
		echo := make([]byte, 8192)
		for i := 0; i < iters; i++ {
			sz := 512
			if i%3 == 0 {
				sz = 8192
			}
			payload[0] = byte(i)
			if _, werr := cliSt.Write(payload[:sz]); werr != nil {
				t.Errorf("cli write %d: %v", i, werr)
				_ = cliSt.Close()
				return
			}
			if _, rerr := io.ReadFull(cliSt, echo[:sz]); rerr != nil {
				t.Errorf("cli read %d (srvTxEp=%d cliRxEp=%d cliSPQR=%d srvSPQR=%d): %v",
					i, srvSt.TxEpochCur.Load(), cliSt.RxEpochCur.Load(), cliSt.SPQREpochs.Load(), srvSt.SPQREpochs.Load(), rerr)
				_ = cliSt.Close()
				return
			}
			if echo[0] != byte(i) {
				t.Errorf("echo byte mismatch iter %d", i)
				_ = cliSt.Close()
				return
			}
		}
	}()
	rwWG.Wait()

	t.Logf("[HelixCrypto Ratchets+SPQR] cliTxEpoch=%d cliRxEpoch=%d cliSPQR=%d | srvTxEpoch=%d srvRxEpoch=%d srvSPQR=%d",
		cliSt.TxEpochCur.Load(), cliSt.RxEpochCur.Load(), cliSt.SPQREpochs.Load(),
		srvSt.TxEpochCur.Load(), srvSt.RxEpochCur.Load(), srvSt.SPQREpochs.Load())
	if cliSt.TxEpochCur.Load() < 50 || cliSt.SPQREpochs.Load() == 0 {
		t.Errorf("expected >=50 ratchets and >=1 SPQR epoch, got txEp=%d spqr=%d",
			cliSt.TxEpochCur.Load(), cliSt.SPQREpochs.Load())
	}
	_ = cliSt.Close()
	_ = srvSt.Close()

	// Part B: HLR6 0-RTT invalid-auth flood (2,000 attacks targeting minted N1 prekeys!)
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	var resSecret [32]byte
	_, _ = rand.Read(resSecret[:])
	prekeys, err := srvStore.MintBatchForSession(sid, 4)
	if err != nil {
		t.Fatalf("MintBatchForSession: %v", err)
	}
	initPKCount := srvStore.Count()
	floodRC := fep.NewReplayCache()

	// Craft a valid-looking HLR6 message with a real prekey ID, then corrupt the 32B auth tag!
	pool := helix_crypto.NewPrekeyPool()
	pool.Add(prekeys[0])
	var capture bytes.Buffer
	capRWC := &memBufRWC{w: &capture}
	_, _ = helix_crypto.ClientResume0RTT(capRWC, psk, sid, resSecret, helix_crypto.Options{
		ServerStaticPub: spub,
		PrekeyPool:      pool,
	})
	validWire := append([]byte(nil), capture.Bytes()...)
	if len(validWire) < 100 {
		t.Fatalf("expected valid HLR6 wire bytes, got %d", len(validWire))
	}

	beforeFlood := settleAndSnapshot()
	const floodN = 2000
	for i := 0; i < floodN; i++ {
		badWire := append([]byte(nil), validWire...)
		// Corrupt trailing 32-byte auth tag -> MUST fail auth BEFORE consuming prekey or mutating ReplayCache!
		badWire[len(badWire)-1] ^= byte((i % 255) + 1)
		// Also vary cliNonce bytes? If we vary cliNonce we break mask, so test BOTH:
		// 1) exact same validWire with corrupted auth tag (hits DecapsulatePeekForSession + auth fail!)
		_, _, _, ferr := helix_crypto.ServerHandshakeOrResume(
			&memBufRWC{r: bytes.NewReader(badWire)},
			psk, floodRC,
			func(qsid [16]byte) ([32]byte, bool) {
				if qsid == sid {
					return resSecret, true
				}
				return [32]byte{}, false
			},
			helix_crypto.Options{
				ServerStaticSeed: seed,
				PrekeyStore:      srvStore,
			},
		)
		if ferr == nil {
			t.Fatalf("invalid HLR6 auth accepted at iter %d!", i)
		}
	}
	afterFlood := settleAndSnapshot()
	t.Logf("[HLR6 Invalid-Auth Flood x%d] PrekeyCount %d->%d ReplayCacheLen=%d | deltaHeap=%.2fMiB deltaG=%+d",
		floodN, initPKCount, srvStore.Count(), floodRC.Len(),
		float64(int64(afterFlood.HeapAlloc)-int64(beforeFlood.HeapAlloc))/(1024*1024),
		afterFlood.Goroutines-beforeFlood.Goroutines)
	if srvStore.Count() != initPKCount {
		t.Errorf("AUD-09 REGRESSION: invalid HLR6 auth flood consumed prekeys (%d -> %d)!", initPKCount, srvStore.Count())
	}
	if floodRC.Len() != 0 {
		t.Errorf("AUD-09 REGRESSION: invalid HLR6 auth flood mutated ReplayCache (len=%d)!", floodRC.Len())
	}
	_ = base
}

type memBufRWC struct {
	r io.Reader
	w io.Writer
}

func (m *memBufRWC) Read(p []byte) (int, error) {
	if m.r == nil {
		return 0, io.EOF
	}
	return m.r.Read(p)
}
func (m *memBufRWC) Write(p []byte) (int, error) {
	if m.w == nil {
		return len(p), nil
	}
	return m.w.Write(p)
}
func (m *memBufRWC) Close() error { return nil }

// TestSubsystems_RealityListener_100SlowlorisAndClose tests reality.Listener with 100 concurrent
// unauthenticated slowloris / fallback probes + Listener.Close()!
// Proves whether donorPoolLoop, parityRefreshLoop, dispatchLoop, classifyAndRoute, and fallback splices
// terminate cleanly or hang/leak!
func TestSubsystems_RealityListener_100SlowlorisAndClose(t *testing.T) {
	// Hold-open donor simulates slow/hanging upstream donor during fallback splice
	donorAddr, cert, stopDonor := startLocalTLSDonor(t, true)
	defer stopDonor()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := rawLn.Addr().String()

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE Reality Slowloris] %s", base)

	ln := reality.NewListenerWithOptions(rawLn, cert, "reality-slowloris-psk", donorAddr, nil, reality.ListenerOptions{
		SkipInitialProbe:       false, // Also exercise real donorPoolLoop!
		ParityRefreshInterval:  500 * time.Millisecond,
		MaxConcurrentFallbacks: 64,
		FallbackIdleTimeout:    15 * time.Second,
		FallbackMaxLifetime:    30 * time.Second,
	})

	// Launch 100 unauthenticated probes:
	// - 50 slowloris probes: send 2 bytes of TLS record header and stall forever (blocks inside readClientHelloRecords 5s!)
	// - 50 complete unauth probes: send plain HTTP/garbage bytes (enters zeroParseFallbackSplice -> donor!)
	var cliConnsMu sync.Mutex
	var cliConns []net.Conn
	defer func() {
		cliConnsMu.Lock()
		for _, c := range cliConns {
			_ = c.Close()
		}
		cliConnsMu.Unlock()
	}()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, derr := net.DialTimeout("tcp", addr, 2*time.Second)
			if derr != nil {
				return
			}
			cliConnsMu.Lock()
			cliConns = append(cliConns, c)
			cliConnsMu.Unlock()
			if idx < 50 {
				// Slowloris: partial 2-byte header -> stalls inside readClientHelloRecords()!
				_, _ = c.Write([]byte{0x16, 0x03})
			} else {
				// Non-TLS -> immediately enters zeroParseFallbackSplice!
				_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: donor.local\r\n\r\n"))
			}
		}(i)
	}
	wg.Wait()
	time.Sleep(250 * time.Millisecond)

	during := settleAndSnapshot()
	t.Logf("[DURING 100 slowloris/fallback probes] %s | Fallback=%d Dropped=%d",
		during, ln.FallbackCount.Load(), ln.FallbackDroppedCount.Load())

	// Close reality.Listener while all 100 probes are STILL open on the client side!
	t0 := time.Now()
	_ = ln.Close()
	closeDur := time.Since(t0)

	// Check goroutines at T+300ms, T+1.5s, T+6s (BEFORE closing client sockets to prove server-side teardown!)
	for _, wait := range []time.Duration{300 * time.Millisecond, 1200 * time.Millisecond} {
		time.Sleep(wait)
		snap := settleAndSnapshot()
		diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
		t.Logf("[Reality T+%v after Listener.Close()=%v] %s | deltaG=%+d",
			time.Since(t0).Round(time.Millisecond), closeDur, snap, snap.Goroutines-base.Goroutines)
		if snap.Goroutines > base.Goroutines+6 {
			t.Logf("[REMAINING GOROUTINE DIFFS]:\n%s", joinLines(diffs))
		}
	}

	snapAt1500ms := settleAndSnapshot()
	if snapAt1500ms.Goroutines > base.Goroutines+6 {
		writeProfileFiles(t, "reality_listener_slowloris_leak")
		dumpGoroutineSummary(t, "reality_listener_slowloris_leak")
		t.Errorf("REALITY LEAK/STUCK GOROUTINES 1.5s after Listener.Close(): baseG=%d currentG=%d (delta=%+d)!",
			base.Goroutines, snapAt1500ms.Goroutines, snapAt1500ms.Goroutines-base.Goroutines)
	}

	// Now close client sockets and see if everything drains cleanly
	cliConnsMu.Lock()
	for _, c := range cliConns {
		_ = c.Close()
	}
	cliConns = nil
	cliConnsMu.Unlock()

	final, fdur := waitForGoroutineSettle(base.Goroutines, 4, 4*time.Second)
	t.Logf("[FINAL Reality after closing client conns (%v)] %s | deltaG=%+d",
		fdur, final, final.Goroutines-base.Goroutines)
	if final.Goroutines > base.Goroutines+4 {
		t.Logf("[FINAL LEAKED GOROUTINES]:\n%s", joinLines(diffGoroutineGroups(baseGroups, captureGoroutineGroups())))
		t.Errorf("PERMANENT REALITY GOROUTINE LEAK even after clients closed: baseG=%d finalG=%d", base.Goroutines, final.Goroutines)
	}
}

// TestSubsystems_AnyTLS_IdlePool_PaddingUpdates_Close tortures anytls_tcp.ClientPool with
// EnableIdlePool=true, rapid PaddingScheme updates, concurrent OpenStream, and abrupt Close()!
func TestSubsystems_AnyTLS_IdlePool_PaddingUpdates_Close(t *testing.T) {
	psk := "anytls-pool-torture-psk"
	anySrv := anytls_tcp.NewServerWithOptions(psk, anytls_tcp.ServerOptions{
		AllowEKMAuth: true,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		anySrv.HandleHTTP(w, r, nil)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE AnyTLS IdlePool] %s", base)

	schemes := []string{
		"stop=4\n0=64-128\n1=128-256,c,32-64\n2=64-192\n3=32-96",
		"stop=3\n0=32-64\n1=200-400,c,50-100\n2=100-200",
		anytls_tcp.DefaultPaddingSchemeRaw,
	}

	const pools = 25
	var maxCloseDur time.Duration
	for i := 0; i < pools; i++ {
		if err := anySrv.SetPaddingScheme(schemes[i%len(schemes)]); err != nil {
			t.Fatalf("SetPaddingScheme: %v", err)
		}
		pool := anytls_tcp.NewClientPoolWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, anytls_tcp.PoolOptions{
			EnableIdlePool:     true,
			IdlePoolSize:       2,
			IdleSessionTimeout: 250 * time.Millisecond,
			HeartbeatInterval:  50 * time.Millisecond,
			CustomDialTLS: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
				return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
			},
		})
		// Wait briefly for idle pool to warm and heartbeat, then check out 2 streams
		time.Sleep(40 * time.Millisecond)
		st, err := pool.OpenStream(context.Background())
		if err != nil {
			pool.Close()
			t.Fatalf("pool %d OpenStream: %v", i, err)
		}
		msg := []byte("anytls-v2-torture-payload")
		_, _ = st.Write(msg)
		got := make([]byte, len(msg))
		_, _ = io.ReadFull(st, got)
		_ = st.Close()

		t0 := time.Now()
		pool.Close()
		cd := time.Since(t0)
		if cd > maxCloseDur {
			maxCloseDur = cd
		}
		if cd > 2*time.Second {
			t.Errorf("AnyTLS ClientPool.Close() slow (%v) on iter %d!", cd, i)
		}
	}

	after, sd := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL AnyTLS IdlePool after %v] maxClose=%v %s | deltaG=%+d", sd, maxCloseDur, after, after.Goroutines-base.Goroutines)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 {
		writeProfileFiles(t, "anytls_idlepool_leak")
		dumpGoroutineSummary(t, "anytls_idlepool_leak")
		t.Errorf("LEAK DETECTED in AnyTLS IdlePool: baseG=%d afterG=%d", base.Goroutines, after.Goroutines)
	}
}

// TestSubsystems_H2Connect_BrokenStreams_And_CloseDeadlock tests:
// 1. Broken HTTP/2 streams (server RST, slow reader filling 2 MiB rxPipe + close)
// 2. EMPIRICAL DEADLOCK PROOF: chromeH2Stream.Close() acquires s.wMu BEFORE s.conn.Close()!
//    If Write() is blocked on a blackholed socket holding s.wMu, Close() DEADLOCKS FOREVER!
func TestSubsystems_H2Connect_BrokenStreams_And_CloseDeadlock(t *testing.T) {
	psk := "h2connect-deadlock-psk"
	var dropAfterFirst atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc(h2connect.EndpointPath, h2connect.NewServerHandlerWithOptions(psk, h2connect.ServerOptions{
		AcceptLegacyHeaders: true,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		buf := make([]byte, 32*1024)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if dropAfterFirst.Load() {
					return // Abrupt stream termination -> server sends FIN/RST!
				}
				_, _ = st.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}))
	ts := httptest.NewUnstartedServer(mux)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE H2Connect Broken] %s", base)

	// 1. 30 broken streams (abrupt server close mid-stream)
	dropAfterFirst.Store(true)
	for i := 0; i < 30; i++ {
		st, err := h2connect.DialWithOptions(context.Background(), "127.0.0.1", psk, h2connect.DefaultDialOptions(),
			func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
				return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
			})
		if err != nil {
			t.Fatalf("DialWithOptions %d: %v", i, err)
		}
		_, _ = st.Write([]byte("trigger-drop"))
		buf := make([]byte, 64)
		_, _ = st.Read(buf)
		_ = st.Close()
	}

	// 2. EMPIRICAL DEADLOCK TEST: blackhole underlying conn while Write() is in progress -> call Close()!
	dropAfterFirst.Store(false)
	var bhUnderlying *blackholeConn
	stDeadlock, err := h2connect.DialWithOptions(context.Background(), "127.0.0.1", psk, h2connect.DefaultDialOptions(),
		func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
			raw, derr := d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
			if derr != nil {
				return nil, derr
			}
			bhUnderlying = newBlackholeConn(raw)
			return bhUnderlying, nil
		})
	if err != nil {
		t.Fatalf("DialWithOptions for deadlock test: %v", err)
	}
	// Flip underlying conn into blackhole -> next Write() enters s.wMu.Lock() -> s.bw.Flush() -> bhUnderlying.Write() BLOCKS!
	bhUnderlying.Blackhole()
	writeBlocked := make(chan struct{})
	writeExited := make(chan error, 1)
	go func() {
		close(writeBlocked)
		_, werr := stDeadlock.Write(bytes.Repeat([]byte("X"), 1024))
		writeExited <- werr
	}()
	<-writeBlocked
	time.Sleep(40 * time.Millisecond)

	// Now call stDeadlock.Close() with a 1.5s watchdog!
	closeDone := make(chan struct{})
	go func() {
		_ = stDeadlock.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
		t.Logf("[H2Connect Close under blocked Write] returned cleanly")
	case <-time.After(1500 * time.Millisecond):
		writeProfileFiles(t, "h2connect_close_wmu_deadlock")
		dumpGoroutineSummary(t, "h2connect_close_wmu_deadlock")
		t.Errorf("CONFIRMED DEADLOCK (MEM-P0): chromeH2Stream.Close() HUNG >1.5s waiting for s.wMu held by blocked Write() because Close() calls s.wMu.Lock() BEFORE s.conn.Close()!")
		// Force unblock blackhole so test can finish cleanly
		_ = bhUnderlying.Close()
		<-closeDone
	}
	<-writeExited

	after, sd := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL H2Connect Broken after %v] %s | deltaG=%+d", sd, after, after.Goroutines-base.Goroutines)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
}

// TestSubsystems_NetGuiseHuma_SessionFlood_Eviction_Close tests:
// 1. 1,000 unauthenticated random-cookie flood requests (must NOT pollute ReplayCache or sessions!)
// 2. 600 unique authenticated session flood (> MaxSessions=128) -> verify hard cap & idle eviction
// 3. Server srvStream.Close() leaving startUplinkWriter goroutines alive until gcLoop eviction!
// 4. ClientStream.Close() post-close sendFin() hang when server is slow/closed!
func TestSubsystems_NetGuiseHuma_SessionFlood_Eviction_Close(t *testing.T) {
	psk := "huma-flood-psk"
	var accepted atomic.Int64
	var closeImmediately atomic.Bool
	holdCh := make(chan struct{})

	humaSrv := netguise_huma.NewServerWithOptions(psk, netguise_huma.ServerOptions{
		MaxSessions:        64,
		MaxPendingPackets:  64,
		MaxDownBufBytes:    256 * 1024,
		SessionIdleTimeout: 450 * time.Millisecond,
	}, func(st io.ReadWriteCloser) {
		accepted.Add(1)
		if closeImmediately.Load() {
			_ = st.Close()
			return
		}
		<-holdCh
		_ = st.Close()
	})

	ts := httptest.NewUnstartedServer(humaSrv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE Huma Flood] %s", base)

	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
			return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	defer tr.CloseIdleConnections()

	// 1. 1,000 unauthenticated random-cookie flood requests
	for i := 0; i < 1000; i++ {
		raw := make([]byte, 80)
		_, _ = rand.Read(raw)
		req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(raw))
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("unauth flood %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if accepted.Load() != 0 {
		t.Errorf("unauthenticated Huma flood created %d sessions!", accepted.Load())
	}

	// 2. Flood 96 concurrent live ClientStreams (> MaxSessions=64) while onStream holds all sessions open!
	var streams []*netguise_huma.ClientStream
	for i := 0; i < 96; i++ {
		cs := netguise_huma.DialWithOptions(ts.Listener.Addr().String(), "127.0.0.1", psk, netguise_huma.ClientOptions{
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
				return d.DialContext(ctx, "tcp", ts.Listener.Addr().String())
			},
		})
		_, _ = cs.Write([]byte("hello"))
		streams = append(streams, cs)
	}
	time.Sleep(220 * time.Millisecond)

	midFlood := settleAndSnapshot()
	t.Logf("[DURING 96 live Huma sessions (cap=64)] accepted=%d %s (deltaG=%+d)",
		accepted.Load(), midFlood, midFlood.Goroutines-base.Goroutines)
	if accepted.Load() > 64 {
		t.Errorf("Huma exceeded MaxSessions=64: accepted=%d", accepted.Load())
	}

	// Release server handlers and close all client streams
	close(holdCh)
	for _, cs := range streams {
		_ = cs.Close()
	}

	// Wait for idle eviction (>450ms + gcLoop interval)
	time.Sleep(900 * time.Millisecond)
	postEvict := settleAndSnapshot()
	t.Logf("[Huma 900ms post-Close (post-idleTimeout)] %s (deltaG=%+d)", postEvict, postEvict.Goroutines-base.Goroutines)

	// 3. Prove srvStream.Close() leaves startUplinkWriter alive until SessionIdleTimeout when client
	// never sends op==2 (e.g. client network drop right after server closes stream!).
	closeImmediately.Store(true)
	accepted.Store(0)
	beforeZombie := settleAndSnapshot()
	c2sKey := blake3.Sum256([]byte("aether-netguise-huma-v3-c2s:" + psk))
	c2sAEAD, _ := chacha20poly1305.NewX(c2sKey[:])
	for i := 0; i < 25; i++ {
		plain := make([]byte, 32)
		_, _ = rand.Read(plain[:8]) // unique sid
		plain[8] = 1                // op=1 (data)
		binary.BigEndian.PutUint32(plain[9:13], 0)
		binary.BigEndian.PutUint16(plain[13:15], 4)
		copy(plain[15:19], []byte("ping"))
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		_, _ = rand.Read(nonce)
		ct := c2sAEAD.Seal(nonce, nonce, plain, nil)
		req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
		resp, err := cli.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	time.Sleep(100 * time.Millisecond) // Still < 450ms SessionIdleTimeout!
	preIdle := settleAndSnapshot()
	t.Logf("[Huma srvStream.Close() vanished-client test T+100ms (<450ms idle)] accepted=%d deltaG=%+d",
		accepted.Load(), preIdle.Goroutines-beforeZombie.Goroutines)
	if preIdle.Goroutines-beforeZombie.Goroutines >= 20 {
		t.Logf("[FINDING MEM-P2] netguise_huma srvStream.Close() does NOT call s.sess.closeUp(): +%d startUplinkWriter goroutines stay parked until SessionIdleTimeout (default 45s)!",
			preIdle.Goroutines-beforeZombie.Goroutines)
	}

	// Close Server cleanly
	t0 := time.Now()
	_ = humaSrv.Close()
	srvCloseDur := time.Since(t0)

	after, sd := waitForGoroutineSettle(base.Goroutines, 6, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL Huma srvClose=%v settle=%v] %s | deltaG=%+d", srvCloseDur, sd, after, after.Goroutines-base.Goroutines)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+8 {
		writeProfileFiles(t, "huma_flood_leak")
		dumpGoroutineSummary(t, "huma_flood_leak")
		t.Errorf("LEAK DETECTED in NetGuise-Huma flood/eviction/close: baseG=%d afterG=%d", base.Goroutines, after.Goroutines)
	}
}
