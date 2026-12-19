//go:build leak_overlay

package h2connect

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func h2Settle() (int, uint64, uint64) {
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

// TestLeakAudit_H2Connect_BufferedPipeDeadlinesAndPostCloseLeak hammers bufferedPipe.SetWriteDeadline
// 10,000 times and tests post-Close() SetWriteDeadline timer retention!
func TestLeakAudit_H2Connect_BufferedPipeDeadlinesAndPostCloseLeak(t *testing.T) {
	p := newBufferedPipe(64 * 1024)
	p.SetWriteDeadline(time.Now().Add(time.Minute))
	p.SetWriteDeadline(time.Time{})

	baseG, baseH, baseO := h2Settle()
	for i := 0; i < 10_000; i++ {
		p.SetWriteDeadline(time.Now().Add(10 * time.Minute))
		if i%2 == 1 {
			p.SetWriteDeadline(time.Time{})
		}
	}
	p.SetWriteDeadline(time.Time{})
	midG, midH, midO := h2Settle()
	t.Logf("[bufferedPipe 10k SetWriteDeadline] G=%d(%+d) HeapInuse=%.2fMiB(%+.2fMiB) Obj=%d(%+d)",
		midG, midG-baseG, float64(midH)/(1024*1024), float64(int64(midH)-int64(baseH))/(1024*1024), midO, int64(midO)-int64(baseO))
	_ = p.Close()

	// Post-Close SetWriteDeadline leak test: 500 closed bufferedPipes (each 64KB!) with 1h SetWriteDeadline
	beforeG, beforeH, beforeO := h2Settle()
	for i := 0; i < 500; i++ {
		bp := newBufferedPipe(64 * 1024)
		_ = bp.Close()
		bp.SetWriteDeadline(time.Now().Add(1 * time.Hour))
	}
	afterG, afterH, afterO := h2Settle()
	deltaMiB := float64(int64(afterH)-int64(beforeH)) / (1024 * 1024)
	t.Logf("[bufferedPipe 500x post-Close SetWriteDeadline(1h)] G=%d(%+d) HeapInuse=%.2fMiB(%+.2fMiB) Obj=%d(%+d)",
		afterG, afterG-beforeG, float64(afterH)/(1024*1024), deltaMiB, afterO, int64(afterO)-int64(beforeO))
	if deltaMiB > 10.0 {
		t.Errorf("CONFIRMED TIMER/HEAP LEAK: bufferedPipe.SetWriteDeadline after Close() pinned %+.2f MiB (500 x 64KB buffers pinned in 1h time.AfterFunc timers!)", deltaMiB)
	}
}
