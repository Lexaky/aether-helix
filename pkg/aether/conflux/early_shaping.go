package conflux

// =============================================================================
// Item 3: Balanced Anti-ML TLS-in-TLS Early-Stream Adaptive Shaping
//
// Active on every newly opened Conflux stream (both client and server sides)
// in StealthBalanced and StealthDAITAMax whenever DisableCellQuantize is false:
//   1. Tracks a per-stream opening budget: first ~4096 B OR first 5 data writes.
//   2. During the opening window ONLY (where inner TLS ClientHello ~517-1800 B
//      and ServerHello+Cert ~2-4 KB occur):
//        - Splits writes >= 200 B across >=2 randomized Conflux cells using a
//          randomized 30%-70% split ratio (capped to earlyClientMaxCell /
//          earlyServerMaxCell so large handshakes never emit a single mirrored
//          record).
//        - Tags opening cells with earlyFlush so txLegLoop flushes each cell as
//          a distinct outer TLS 1.3 record instead of re-coalescing them back
//          into a single length-correlated record.
//        - Occasionally appends a small <120 B outer TLS encrypted decoy cell
//          (via existing helix_crypto flagCover, strictly gated by the <=15% BWO
//          budget) to lift steady-state <120 B record density toward real HTTPS
//          without breaking wire compatibility or outer HLC8-Compact bursts.
//   3. Immediately after the ~4 KiB / 5-write opening window, transitions back
//      to full-MTU (maxMuxPayload) zero-overhead Balanced framing so bulk
//      transfers pay <= 3-5% wire overhead and retain full WAN throughput.
// =============================================================================

const (
	earlyStreamMaxBytes  = 4096 // Per-stream opening byte budget (~4 KiB)
	earlyStreamMaxWrites = 5    // Per-stream opening data-write budget (first 5 Write calls)
	earlyStreamMinSplit  = 200  // Split opening writes >= 200 B across >=2 randomized cells

	earlySplitMinPct = 30 // Minimum randomized split ratio (%)
	earlySplitMaxPct = 70 // Maximum randomized split ratio (%)
	earlyMinFragment = 60 // Floor per fragment so splits never produce tiny micro-stubs

	earlyClientMaxCell = 760  // Max client opening cell payload (breaks 1.8 KB PQ ClientHello into 3-4 cells)
	earlyServerMaxCell = 1520 // Max server opening cell payload (breaks 2-4 KB ServerHello+Cert into 2-4 cells)

	// Occasional small <120 B outer TLS decoy cell:
	// helix_crypto overhead = 53 B + outer TLS 1.3 overhead = 17 B => 70 B base.
	// targetSize in [56..98] B yields outer TLS 1.3 records strictly in [73..115] B (< 120 B!).
	earlySmallDecoyMin      = 56
	earlySmallDecoyMax      = 98
	earlyMaxDecoysPerStream = 2
)

// earlyShapingEnabled reports whether per-stream early-stream adaptive shaping is active
// for this session (enabled on both StealthBalanced and StealthDAITAMax unless cell
// quantization/morphing is explicitly disabled).
func (s *Session) earlyShapingEnabled() bool {
	return s != nil && !s.opts.DisableCellQuantize
}

// chooseEarlyStreamChunk computes the next payload chunk size inside a stream's opening
// shaping window (~4096 B or first 5 data writes).
//
// Parameters:
//   - isServer: distinguishes client-side (ClientHello) vs server-side (ServerHello+Cert) caps.
//   - remLen: remaining bytes in the current Write(p) buffer.
//   - earlyBytes: application bytes already emitted on this stream before this chunk.
//   - chunkIdx: 0-based chunk index within the current Write(p) call.
//   - maxCap: hard upper bound (e.g. maxFirst for cmdSYNData, or maxMuxPayload).
//
// Returns (chunkLen, isEarly). When isEarly is false, the stream has exited its opening
// window and caller MUST immediately switch to full-MTU Balanced bulk framing.
func chooseEarlyStreamChunk(isServer bool, remLen int, earlyBytes uint64, chunkIdx int, maxCap int) (chunkLen int, isEarly bool) {
	if remLen <= 0 || maxCap <= 0 {
		return 0, false
	}
	if earlyBytes >= earlyStreamMaxBytes {
		return 0, false
	}

	maxCell := earlyClientMaxCell
	if isServer {
		maxCell = earlyServerMaxCell
	}
	if maxCell > maxCap {
		maxCell = maxCap
	}

	// Small opening write (< 200 B): keep intact as 1 early-flushed cell (do not micro-fragment).
	if chunkIdx == 0 && remLen < earlyStreamMinSplit {
		n := remLen
		if n > maxCap {
			n = maxCap
		}
		return n, true
	}

	// Subsequent chunk of an already-split opening write: if the remainder already fits
	// inside one early cell, emit it directly as the final early-flushed cell.
	if chunkIdx > 0 && remLen <= maxCell {
		return remLen, true
	}

	// Compute randomized 30%-70% split across the opening span so writes >= 200 B
	// always break across >= 2 randomized Conflux cells with no 1:1 length mirror.
	span := remLen
	if span > earlyStreamMaxBytes {
		span = earlyStreamMaxBytes
	}
	pct := randIntRange(earlySplitMinPct, earlySplitMaxPct)
	part := (span * pct) / 100

	// Cap large opening writes (e.g., 1800 B PQ ClientHello, 3200-4200 B ServerFlight)
	// into randomized cells inside [40%..100%] of maxCell so no single cell mirrors the flight.
	if part > maxCell {
		lo := (maxCell * 40) / 100
		if lo < earlyMinFragment {
			lo = earlyMinFragment
		}
		part = randIntRange(lo, maxCell)
	}

	// Guard both halves against degenerate micro-stubs while guaranteeing >= 2 cells when remLen >= 200.
	if part < earlyMinFragment {
		part = earlyMinFragment
	}
	if remLen >= earlyStreamMinSplit && remLen-part < earlyMinFragment {
		part = remLen - earlyMinFragment
	}
	if part > maxCap {
		part = maxCap
	}
	if part < 1 {
		part = 1
	}
	if part > remLen {
		part = remLen
	}
	return part, true
}

// maybeClaimEarlyDecoy atomically claims at most earlyMaxDecoysPerStream small (<120 B TLS)
// decoy cells during a stream's opening window. Returns target Helix cell size in [56..98] B
// (or 0 if no decoy should be emitted for this cell).
func (st *Stream) maybeClaimEarlyDecoy(isSplitWrite bool, chunkIdx int) uint16 {
	if chunkIdx != 0 || st.sess == nil || !st.sess.earlyShapingEnabled() {
		return 0
	}
	// Emit occasionally: ~65% on opening split writes (>=200 B), ~40% on small opening writes (<200 B).
	prob := 40
	if isSplitWrite {
		prob = 65
	}
	if randIntRange(0, 99) >= prob {
		return 0
	}
	for {
		cur := st.earlyDecoysSent.Load()
		if cur >= earlyMaxDecoysPerStream {
			return 0
		}
		if st.earlyDecoysSent.CompareAndSwap(cur, cur+1) {
			return uint16(randIntRange(earlySmallDecoyMin, earlySmallDecoyMax))
		}
	}
}
