package conflux

import (
	"testing"
	"time"
)

// TestUniProxyCrossFlowIsolation verifies ACM CoNEXT 2026 Best Paper ("UniProxy"):
//   1. When Leg 1 (lowest RTT) is loaded with bulk queue / inflight nearing its cap,
//      interactive/short flows stay isolated on the low-queue leg while bulk frames spill
//      onto Leg 2 with free BDP headroom — eliminating cross-flow bufferbloat!
func TestUniProxyCrossFlowIsolation(t *testing.T) {
	now := time.Now()
	// Leg 1: fast primary (20ms base RTT), currently loaded with 350 KiB bulk queue + standing queue
	leg1 := newActiveLeg(1, nil, "helix", false, now, now.Add(time.Hour), 20_000, false)
	leg1.ewmaRTTUs.Store(65_000) // 45ms standing queue above 20ms minRTT
	leg1.txQueueBytes.Store(350 * 1024)
	leg1.txQueueLen.Store(24)
	leg1.inflightBytes.Store(leg1.bbr.BulkInflightCapBytes() * 85 / 100)

	// Leg 2: clean secondary (30ms base RTT), completely unqueued with 100% free BDP headroom
	leg2 := newActiveLeg(2, nil, "helix", false, now, now.Add(time.Hour), 30_000, false)
	leg2.ewmaRTTUs.Store(30_000)
	leg2.txQueueBytes.Store(0)
	leg2.txQueueLen.Store(0)
	leg2.inflightBytes.Store(0)

	s := &Session{
		legs: []*activeLeg{leg1, leg2},
		cfg:  SessionConfig{FrontSplitFrames: -1},
	}

	// Interactive short-flow frame (e.g. DNS/TLS ClientHello) must pick unqueued Leg 2 (30ms)
	// over bloated Leg 1 (65ms + 350KB queue)!
	interFrame := muxFrame{cmd: cmdDATA, streamID: 10, streamSeq: 2, payload: make([]byte, 512)}
	pickedInter := s.pickLegBLEST(interFrame)
	if pickedInter == nil || pickedInter.id != 2 {
		t.Fatalf("UniProxy failed to route interactive frame off bulk-bloated leg1: got leg=%v", pickedInter)
	}

	// Bulk frame must ALSO spill to Leg 2 because Leg 1 has exhausted its non-reserved bulk headroom!
	bulkFrame := muxFrame{cmd: cmdDATA, streamID: 20, streamSeq: 50, payload: make([]byte, 14000)}
	pickedBulk := s.pickLegBLEST(bulkFrame)
	if pickedBulk == nil || pickedBulk.id != 2 {
		t.Fatalf("UniProxy failed to spill bulk frame to leg2 with free BDP headroom: got leg=%v", pickedBulk)
	}

	// Now drain Leg 1 completely (20ms clean vs Leg 2 30ms clean) -> interactive snaps back to Leg 1!
	leg1.ewmaRTTUs.Store(20_000)
	leg1.txQueueBytes.Store(0)
	leg1.txQueueLen.Store(0)
	leg1.inflightBytes.Store(0)

	pickedClean := s.pickLegBLEST(interFrame)
	if pickedClean == nil || pickedClean.id != 1 {
		t.Fatalf("UniProxy failed to prefer clean lowest-RTT leg1 for interactive frame: got leg=%v", pickedClean)
	}
	if s.UniProxyInteractiveRouted.Load() < 2 || s.UniProxyBulkStriped.Load() < 1 {
		t.Fatalf("unexpected UniProxy counters: inter=%d bulk=%d",
			s.UniProxyInteractiveRouted.Load(), s.UniProxyBulkStriped.Load())
	}
}
