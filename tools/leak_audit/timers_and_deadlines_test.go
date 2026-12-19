package leak_audit

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
)

// TestTimers_ConfluxDeadlineHammer_10000 hammers conflux.Stream.SetReadDeadline and SetWriteDeadline
// 10,000 times each (both cancelled-before-expiry AND expiring!) and checks time.AfterFunc leaks,
// retained closures, HeapObjects growth, and post-Close timer leaks!
func TestTimers_ConfluxDeadlineHammer_10000(t *testing.T) {
	psk := "deadline-hammer-psk"
	seed, _ := helix_crypto.GenerateServerStaticSeed()
	spub, _ := helix_crypto.DeriveServerStaticPubFromSeed(seed)

	c1, c2 := net.Pipe()
	reg := conflux.NewServerRegistry(psk, helix_crypto.Options{ServerStaticSeed: seed}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer reg.Close()
	go func() { _ = reg.HandleCarrierLeg(c2, "direct") }()

	sess, err := conflux.NewClientSession(psk, helix_crypto.Options{ServerStaticPub: spub}, func() (io.ReadWriteCloser, string, error) {
		return c1, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Warmup
	_ = st.SetReadDeadline(time.Now().Add(time.Hour))
	_ = st.SetReadDeadline(time.Time{})
	_ = st.SetWriteDeadline(time.Now().Add(time.Hour))
	_ = st.SetWriteDeadline(time.Time{})

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE Deadline Hammer] %s", base)

	// 1. 10,000x SetReadDeadline + SetWriteDeadline cancelled before expiry (overwritten + cleared)
	t0 := time.Now()
	const cancelIters = 10000
	for i := 0; i < cancelIters; i++ {
		_ = st.SetReadDeadline(time.Now().Add(10 * time.Minute))
		_ = st.SetWriteDeadline(time.Now().Add(10 * time.Minute))
		if i%2 == 1 {
			_ = st.SetReadDeadline(time.Time{})
			_ = st.SetWriteDeadline(time.Time{})
		}
	}
	_ = st.SetReadDeadline(time.Time{})
	_ = st.SetWriteDeadline(time.Time{})
	cancelDur := time.Since(t0)

	mid1 := settleAndSnapshot()
	t.Logf("[AFTER 10k x2 cancelled deadlines in %v] %s | deltaG=%+d deltaObj=%+d deltaMallocs=%d",
		cancelDur, mid1, mid1.Goroutines-base.Goroutines,
		int64(mid1.HeapObjects)-int64(base.HeapObjects),
		mid1.Mallocs-base.Mallocs)

	// 2. 10,000x expiring deadlines (mix of already-expired and short 1ms timers waking blocked Read/Write!)
	t1 := time.Now()
	buf := make([]byte, 16)
	const expireIters = 10000
	var readTimeouts, writeTimeouts int
	for i := 0; i < expireIters; i++ {
		if i < 200 {
			// Real future 1ms AfterFunc timer firing concurrently with blocked Read!
			_ = st.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
			_, rerr := st.Read(buf)
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				readTimeouts++
			}
		} else {
			// Rapidly expiring past/zero-delta deadlines (tests fast path + timer stop churn)
			_ = st.SetReadDeadline(time.Now().Add(-time.Microsecond))
			_, rerr := st.Read(buf)
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				readTimeouts++
			}
			_ = st.SetWriteDeadline(time.Now().Add(-time.Microsecond))
			_, werr := st.Write([]byte("x"))
			if errors.Is(werr, os.ErrDeadlineExceeded) {
				writeTimeouts++
			}
		}
	}
	_ = st.SetDeadline(time.Time{})
	expireDur := time.Since(t1)
	mid2 := settleAndSnapshot()
	t.Logf("[AFTER 10k expiring deadlines in %v] readTO=%d writeTO=%d | %s | deltaG=%+d deltaObj=%+d deltaHeapInuse=%.2fMiB",
		expireDur, readTimeouts, writeTimeouts, mid2,
		mid2.Goroutines-base.Goroutines,
		int64(mid2.HeapObjects)-int64(base.HeapObjects),
		float64(int64(mid2.HeapInuse)-int64(base.HeapInuse))/(1024*1024))

	// 3. Concurrent deadline mutation race (20 goroutines hammering SetDeadline while another goroutine reads)
	var wg sync.WaitGroup
	stopRead := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		b := make([]byte, 16)
		for {
			select {
			case <-stopRead:
				return
			default:
				_, _ = st.Read(b)
			}
		}
	}()
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				_ = st.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
				_ = st.SetWriteDeadline(time.Now().Add(2 * time.Millisecond))
			}
		}()
	}
	time.Sleep(150 * time.Millisecond)
	close(stopRead)
	_ = st.SetDeadline(time.Now().Add(-time.Second))
	wg.Wait()
	_ = st.Close()

	// 4. CRITICAL CHECK: SetReadDeadline / SetWriteDeadline called AFTER Stream.Close()!
	// Does conflux.Stream schedule dangling 1-hour time.AfterFunc timers that pin Stream & Session in heap?!
	var postCloseRetained int
	const postCloseN = 500
	beforePost := settleAndSnapshot()
	for i := 0; i < postCloseN; i++ {
		s2, oerr := sess.OpenStream()
		if oerr != nil {
			t.Fatalf("OpenStream postClose %d: %v", i, oerr)
		}
		_ = s2.Close()
		// Calling SetDeadline AFTER Close() (or racing with Close()!)
		_ = s2.SetReadDeadline(time.Now().Add(1 * time.Hour))
		_ = s2.SetWriteDeadline(time.Now().Add(1 * time.Hour))
		postCloseRetained++
	}
	afterPost := settleAndSnapshot()
	objGrowth := int64(afterPost.HeapObjects) - int64(beforePost.HeapObjects)
	t.Logf("[POST-CLOSE SetDeadline x%d] beforeObj=%d afterObj=%d deltaObj=%+d deltaHeapAlloc=%.2fMiB",
		postCloseRetained, beforePost.HeapObjects, afterPost.HeapObjects, objGrowth,
		float64(int64(afterPost.HeapAlloc)-int64(beforePost.HeapAlloc))/(1024*1024))
	if objGrowth > int64(postCloseN*2) {
		writeProfileFiles(t, "conflux_post_close_deadline_timer_leak")
		t.Errorf("TIMER/HEAP LEAK DETECTED: SetReadDeadline/SetWriteDeadline after Stream.Close() leaked %+d heap objects for %d closed streams (1-hour time.AfterFunc timers never stopped & pin Stream+Session!)",
			objGrowth, postCloseN)
	}

	afterGroups := captureGoroutineGroups()
	if diffs := diffGoroutineGroups(baseGroups, afterGroups); len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
}
