//go:build leak_overlay

package conflux

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

func cfSettle() (int, uint64, uint64, int64) {
	for i := 0; i < 4; i++ {
		runtime.GC()
		time.Sleep(15 * time.Millisecond)
	}
	debug.FreeOSMemory()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return runtime.NumGoroutine(), ms.HeapInuse, ms.HeapObjects, PooledBufInUse()
}

// TestLeakAudit_Conflux_ZombieStreamLeakAndTableExhaustion empirically proves whether
// late cmdDATA / cmdFIN frames arriving AFTER Stream.Close() removed the stream from s.streams
// resurrect ZOMBIE Stream entries in Session.streams (pinning PooledBufs AND permanently exhausting
// maxConcurrentStreams=4096 until Session.Close()!).
func TestLeakAudit_Conflux_ZombieStreamLeakAndTableExhaustion(t *testing.T) {
	psk := "zombie-stream-audit-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	c1, c2 := net.Pipe()
	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	cfg.EnableSYNCoalesce = false

	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		// Server reads request, writes 2KB response, AND writes a trailing 2KB chunk + FIN (defer st.Close())
		buf := make([]byte, 64)
		_, err := io.ReadFull(st, buf)
		if err != nil {
			return
		}
		_, _ = st.Write(bytes.Repeat([]byte("R"), 2048))
		_, _ = st.Write(bytes.Repeat([]byte("T"), 2048))
	})
	defer reg.Close()

	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

	firstDial := true
	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		if firstDial {
			firstDial = false
			return c1, "direct", nil
		}
		a, b := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(b, "direct") }()
		return a, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}

	baseG, baseH, baseO, basePB := cfSettle()
	t.Logf("[BASELINE ZombieStream] G=%d HeapInuse=%.2fMiB Obj=%d PooledBuf=%d", baseG, float64(baseH)/(1024*1024), baseO, basePB)

	// Open & close 500 streams where client reads only the first 2KB and closes early
	// while server's second 2KB cmdDATA + cmdFIN are STILL in flight!
	const cycles = 500
	req := bytes.Repeat([]byte("Q"), 64)
	resp := make([]byte, 2048)
	for i := 0; i < cycles; i++ {
		st, oerr := sess.OpenStream()
		if oerr != nil {
			t.Fatalf("OpenStream %d: %v", i, oerr)
		}
		if _, werr := st.Write(req); werr != nil {
			t.Fatalf("Write %d: %v", i, werr)
		}
		if _, rerr := io.ReadFull(st, resp); rerr != nil {
			t.Fatalf("ReadFull %d: %v", i, rerr)
		}
		// Client closes immediately after reading first chunk -> removes st.id from sess.streams!
		// Server's trailing cmdDATA(2048B) + cmdFIN arrive right after!
		_ = st.Close()
	}

	// Let all in-flight frames from server arrive at client!
	time.Sleep(200 * time.Millisecond)

	sess.stMu.Lock()
	clientZombieCount := len(sess.streams)
	var zombieRxBytes int64
	for _, zst := range sess.streams {
		zombieRxBytes += zst.RxBufferedBytes()
	}
	sess.stMu.Unlock()

	reg.mu.Lock()
	var serverZombieCount int
	for _, ss := range reg.sessions {
		ss.stMu.Lock()
		serverZombieCount += len(ss.streams)
		ss.stMu.Unlock()
	}
	reg.mu.Unlock()

	midG, midH, midO, midPB := cfSettle()
	t.Logf("[AFTER %d open/close cycles on 1 live Session] clientZombieStreams=%d (rxBuffered=%dB) serverZombieStreams=%d | PooledBufInUse=%d (base %d) HeapInuse=%.2fMiB(delta %+.2fMiB) Obj=%d(delta %+d)",
		cycles, clientZombieCount, zombieRxBytes, serverZombieCount, midPB, basePB,
		float64(midH)/(1024*1024), float64(int64(midH)-int64(baseH))/(1024*1024), midO, int64(midO)-int64(baseO))

	if clientZombieCount > 0 || serverZombieCount > 0 || midPB > 0 {
		t.Errorf("CONFIRMED MEM-P0 ZOMBIE STREAM + POOLEDBUF LEAK: after %d closed streams, client has %d zombie streams (%dB pinned), server has %d zombie streams, PooledBufInUse=%d!",
			cycles, clientZombieCount, zombieRxBytes, serverZombieCount, midPB)
	}

	// Now prove that closing Session frees them (or doesn't!)
	_ = sess.Close()
	_ = reg.Close()
	time.Sleep(100 * time.Millisecond)
	_, _, _, endPB := cfSettle()
	t.Logf("[POST Session.Close()] PooledBufInUse=%d (G=%d)", endPB, runtime.NumGoroutine())
	_ = midG
}

// TestLeakAudit_Conflux_RegisterLegVsCloseRace proves whether calling registerLeg()
// concurrently with Session.Close() appends a leg to an already-closed Session and
// permanently leaks txLegLoop + rxLegLoop + HandleCarrierLeg + socket!
func TestLeakAudit_Conflux_RegisterLegVsCloseRace(t *testing.T) {
	psk := "regleg-close-race-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	baseG, _, _, _ := cfSettle()
	t.Logf("[BASELINE registerLeg vs Close] G=%d", baseG)

	const trials = 30
	leakedLegsTotal := 0
	for i := 0; i < trials; i++ {
		c1, c2 := net.Pipe()
		srvErrCh := make(chan error, 1)
		var srvHS *helix_crypto.Stream
		go func() {
			var err error
			srvHS, err = helix_crypto.ServerHandshake(c2, psk, nil, helix_crypto.Options{ServerStaticSeed: seed})
			srvErrCh <- err
		}()
		cliHS, err := helix_crypto.ClientHandshake(c1, psk, helix_crypto.Options{ServerStaticPub: spub})
		if err != nil {
			t.Fatalf("cli hs: %v", err)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("srv hs: %v", err)
		}

		var id [16]byte
		id[0] = byte(i + 1)
		s := newSession(id, false, psk, helix_crypto.Options{ServerStaticPub: spub}, SessionConfig{
			TargetLegs:     1,
			EnableMaybenot: false,
		}, nil)

		// Close session FIRST (simulating Close() winning the race right before registerLeg acquires legMu!)
		_ = s.Close()
		// Now registerLeg runs (exactly what happens when attachClientLegMode / HandleCarrierLeg finishes handshake right as Close() runs!)
		_ = s.registerLeg(cliHS, "direct", false, 0, false, 50_000)

		s.legMu.Lock()
		nLegs := len(s.legs)
		s.legMu.Unlock()
		if nLegs > 0 {
			leakedLegsTotal += nLegs
		}
		// Keep srvHS open momentarily to verify rxLegLoop + txLegLoop are stuck forever until peer closes!
		_ = srvHS
	}

	time.Sleep(150 * time.Millisecond)
	afterG, _, _, _ := cfSettle()
	t.Logf("[POST %d registerLeg-after-Close trials] leakedLegsInClosedSessions=%d | G=%d (base=%d, delta=%+d)",
		trials, leakedLegsTotal, afterG, baseG, afterG-baseG)

	if leakedLegsTotal > 0 || afterG > baseG+4 {
		var buf bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)
		dir := filepath.Join("..", "..", "..", "tools", "leak_audit", "profiles")
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "conflux_registerleg_after_close_goroutine.txt"), buf.Bytes(), 0o644)
		t.Logf("=== PPROF GOROUTINES ===\n%s", buf.String())
		t.Errorf("CONFIRMED MEM-P0 RACE LEAK: registerLeg() does NOT check s.IsClosed() under s.legMu -> %d legs appended to closed sessions, permanently leaking %+d goroutines (txLegLoop + rxLegLoop)!",
			leakedLegsTotal, afterG-baseG)
	}
	_ = sync.Mutex{}
}

// TestLeakAudit_Conflux_SetIdleTimeoutsIgnoredByGcLoop proves that ServerRegistry.gcLoop()
// caches its ticker interval once at startup (20s by default), so calling SetIdleTimeouts(1s, 500ms)
// after gcLoop has started fails to speed up eviction!
func TestLeakAudit_Conflux_SetIdleTimeoutsIgnoredByGcLoop(t *testing.T) {
	psk := "gc-ticker-audit-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	cfg := DefaultMultiPathConfig()
	cfg.EnableMaybenot = false
	reg := NewServerRegistryWithConfig(psk, helix_crypto.Options{
		ServerStaticSeed: seed,
		DisableSPQR:      true,
	}, cfg, func(st io.ReadWriteCloser) { _ = st.Close() })
	defer reg.Close()

	// Allow gcLoop() goroutine to enter and create its 20s ticker (exact real-world post-init scenario)
	time.Sleep(30 * time.Millisecond)
	reg.SetIdleTimeouts(1*time.Second, 1*time.Second)

	c1, c2 := net.Pipe()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()
	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		ServerStaticPub: spub,
		DisableSPQR:     true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	_ = sess.Close() // client gone -> server session now has 0 legs!

	// Wait 2.2s (> 2x 1s zeroLegTimeout!). If SetIdleTimeouts updated gcLoop, SessionCount MUST be 0!
	time.Sleep(2200 * time.Millisecond)
	remaining := reg.SessionCount()
	t.Logf("[ServerRegistry SetIdleTimeouts(1s,1s) after gcLoop started] remaining SessionCount after 2.2s = %d", remaining)
	if remaining > 0 {
		t.Errorf("CONFIRMED MEM-P2: ServerRegistry.SetIdleTimeouts() does NOT reset gcLoop()'s already-started 20s ticker -> %d dead zero-leg session(s) remained un-evicted after 2.2s!", remaining)
	}
}
