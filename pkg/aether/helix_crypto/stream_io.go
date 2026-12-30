package helix_crypto

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"io"
	"lukechampine.com/blake3"
	"math"
	"proto-lab/pkg/aether/morph"
	"sync"
	"time"
)

// =============================================================================
// H14 ZERO-LEAKAGE FRAMING + O(1) 256-BIT PER-FRAME CTX + SPQR PIGGYBACK
// =============================================================================

var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxCellSize+128)
		return &b
	},
}

func (s *Stream) writeFrameLocked(flags byte, payload []byte, padLen int) error {
	return s.writeFrameLockedMode(flags, payload, padLen, true)
}

func (s *Stream) writeFrameLockedMode(flags byte, payload []byte, padLen int, flushNow bool) error {
	// CODE-P1-01 FIX: Reserve sequence slot (maxSeqPerEpoch - 1) strictly for flagRatchet
	// so hitting the per-epoch sequence cap triggers a clean ratchet instead of permanently
	// bricking the stream with ErrEpochExhausted!
	baseFlag := flags &^ flagSPQRMask
	if baseFlag == flagRatchet {
		if s.txSeq >= maxSeqPerEpoch {
			return ErrEpochExhausted
		}
	} else {
		if s.txSeq >= maxSeqPerEpoch-1 {
			return ErrEpochExhausted
		}
	}
	maxPay := s.activeMaxPayload()
	if len(payload) > maxPay {
		return fmt.Errorf("helix frame payload %d exceeds max %d", len(payload), maxPay)
	}
	// AUD-11: Defensively clamp padLen so plainLen + overhead NEVER exceeds maxCellSize or panics!
	if padLen < 0 {
		padLen = 0
	}
	if maxPad := maxPay - len(payload); padLen > maxPad {
		padLen = maxPad
	}

	wirePtr := frameBufPool.Get().(*[]byte)
	writtenLen := 0
	defer func() {
		if writtenLen > 0 {
			clear((*wirePtr)[:writtenLen])
		}
		frameBufPool.Put(wirePtr)
	}()

	// Track 3A SPQR-Helix: whenever padding slack >= 70B, piggyback a 70B ML-KEM-768 erasure shard at 0B wire burst!
	var spqrShard []byte
	if s.spqr != nil && padLen >= spqrWireSize && (flags == flagData || flags == flagCover) {
		if sh, ok := s.spqr.NextOutboundShard(); ok {
			spqrShard = sh
			flags |= flagSPQRMask
		}
	}

	// Zero-Alloc In-Place AEAD: write plaintext directly at wire[2:] and Seal in-place!
	plainLen := plainMetaSize + len(payload) + padLen
	wire := (*wirePtr)[:wireLenSize+plainLen]
	writtenLen = wireLenSize + plainLen + chacha20poly1305.Overhead + ctxTagSize
	plain := wire[wireLenSize : wireLenSize+plainLen]
	plain[0] = flags
	binary.BigEndian.PutUint16(plain[1:3], uint16(padLen))
	copy(plain[3:3+len(payload)], payload)
	if padLen > 0 {
		padStart := 3 + len(payload)
		if len(spqrShard) > 0 {
			zeroPrefix := padLen - len(spqrShard)
			if zeroPrefix > 0 {
				clear(plain[padStart : padStart+zeroPrefix])
			}
			copy(plain[padStart+zeroPrefix:plainLen], spqrShard)
		} else {
			clear(plain[padStart:plainLen])
		}
	}

	aeadCipherLen := plainLen + chacha20poly1305.Overhead
	cipherLen := aeadCipherLen + ctxTagSize // 32B O(1) 256-bit Bellare-Hoang CTX tag

	nonce := fillFrameNonce(&s.txNonce, s.cipherID, s.txEpoch, s.txSeq)
	copy(s.txAAD[0:12], nonce[:12])
	binary.BigEndian.PutUint16(s.txAAD[12:14], uint16(cipherLen))

	lenMask := computeLenMaskAESInto(s.txHPBlock, &s.txHPIn, &s.txHPOut, s.txEpoch, s.txSeq)
	binary.BigEndian.PutUint16(wire[0:2], uint16(cipherLen)^lenMask)

	// Exact-overlap in-place Seal: dst ends at &wire[2], plaintext starts at &wire[2].
	wire = s.txAEAD.Seal(wire[:wireLenSize], nonce, plain, s.txAAD[:])

	// O(1) 256-bit per-frame Bellare-Hoang CTX commitment over (K_ctx, AAD, nonce_tail, AEAD_Tag).
	aeadTag := wire[wireLenSize+plainLen : wireLenSize+aeadCipherLen]
	s.txCTXHasher.Reset()
	_, _ = s.txCTXHasher.Write(s.txAAD[:])
	if len(nonce) > 12 {
		_, _ = s.txCTXHasher.Write(nonce[12:])
	}
	_, _ = s.txCTXHasher.Write(aeadTag)
	wire = s.txCTXHasher.Sum(wire)

	s.txSeq++

	// DPI-P0-2 + M-11: Allow natural full-size TLS 1.3 records (16384B plaintext / 16401B wire)
	// mixed organically with HTTP/2 CDN chunks via morpher.NextRecordCoalesceCap().
	// When BeginBatch() is active (s.batchDepth > 0 && !flushNow), coalesce full 16384B TLS-aligned
	// cells up to 64 KiB (4 records) and steady-state non-splitFlush frames in s.bw to cut WSASend/write
	// syscalls WITHOUT distorting outer TLS 1.3 record boundaries!
	if flushNow && s.bw.Buffered() == 0 {
		_, err := s.raw.Write(wire)
		return err
	}
	if !s.opts.DisableCellQuantize {
		capLim := s.recordCoalesceCap
		if capLim <= 0 {
			capLim = maxCellSize
		}
		if s.batchDepth > 0 && !flushNow {
			if len(wire) == maxCellSize {
				// Full 16384B TLS record: never merge onto a non-multiple partial record!
				if s.bw.Buffered() > 0 && (s.bw.Buffered()%maxCellSize != 0 || s.bw.Available() < len(wire)) {
					if err := s.bw.Flush(); err != nil {
						return err
					}
					if s.morpher != nil {
						s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
					}
				}
				if _, err := s.bw.Write(wire); err != nil {
					return err
				}
				return nil
			}
			// Non-full steady-state frame inside batch: preserve tail <= capLim and buffer bounds.
			if s.bw.Buffered() > 0 {
				tail := s.bw.Buffered() % maxCellSize
				if s.bw.Available() < len(wire) || (tail > 0 && tail+len(wire) > capLim) {
					if err := s.bw.Flush(); err != nil {
						return err
					}
					if s.morpher != nil {
						s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
					}
				}
			}
			if _, err := s.bw.Write(wire); err != nil {
				return err
			}
			return nil
		}
		if s.bw.Buffered() > 0 && s.bw.Buffered()+len(wire) > capLim {
			if err := s.bw.Flush(); err != nil {
				return err
			}
			if s.morpher != nil {
				s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
			}
		}
		if s.bw.Buffered() == 0 && (flushNow || len(wire) >= capLim) {
			_, err := s.raw.Write(wire)
			if err == nil && s.morpher != nil && len(wire) >= capLim {
				s.recordCoalesceCap = s.morpher.NextRecordCoalesceCap()
			}
			return err
		}
	}
	if _, err := s.bw.Write(wire); err != nil {
		return err
	}
	if flushNow {
		return s.bw.Flush()
	}
	return nil
}

func (s *Stream) maybeRatchetLocked() error {
	// Fast path check BEFORE allocating any ratchet state (0 allocs/frame on hot path!).
	hasPendingSPQR := false
	if s.spqr != nil {
		s.spqrMu.Lock()
		hasPendingSPQR = len(s.pendingPQTx) > 0
		s.spqrMu.Unlock()
	}
	// CODE-P1-01 + AUD-12: Trigger forced ratchet at maxSeqPerEpoch-1 so the flagRatchet
	// frame itself cleanly occupies seq=(maxSeqPerEpoch-1) before rolling over to seq=0!
	dueBytesOrTime := s.txEpochBytes >= s.opts.RatchetBytes ||
		s.txSeq >= maxSeqPerEpoch-1 ||
		time.Since(s.txEpochAt) >= s.opts.RatchetInterval
	if !hasPendingSPQR && !dueBytesOrTime {
		return nil
	}
	return s.executeRatchetLocked()
}

func (s *Stream) executeRatchetLocked() error {
	var spqrEpoch uint32
	var pqMix []byte
	var epochMAC [32]byte
	var hasEpochMAC bool
	if s.spqr != nil {
		// CODE-P2-01 FIX: Select the deterministic minimum pending SPQR epoch rather than
		// Go's randomized map iteration order!
		s.spqrMu.Lock()
		var minEp uint32
		found := false
		for ep := range s.pendingPQTx {
			if !found || ep < minEp {
				minEp = ep
				found = true
			}
		}
		if found {
			spqrEpoch = minEp
			pqMix = s.pendingPQTx[minEp]
			delete(s.pendingPQTx, minEp)
			if mac, ok := s.pendingPQTxMAC[minEp]; ok {
				epochMAC = mac
				hasEpochMAC = true
				wipe(mac[:])
				delete(s.pendingPQTxMAC, minEp)
			}
			if minEp > s.lastAppliedSPQRTx {
				s.lastAppliedSPQRTx = minEp
			}
		}
		s.spqrMu.Unlock()
	}

	dueBytesOrTime := s.txEpochBytes >= s.opts.RatchetBytes ||
		s.txSeq >= maxSeqPerEpoch-1 ||
		time.Since(s.txEpochAt) >= s.opts.RatchetInterval
	if len(pqMix) == 0 && !dueBytesOrTime {
		return nil
	}

	// AUD-12: Prevent uint32 txEpoch wrap-around!
	if s.txEpoch == math.MaxUint32 {
		wipe(pqMix)
		wipe(epochMAC[:])
		return ErrEpochExhausted
	}

	var pay []byte
	if len(pqMix) > 0 {
		if hasEpochMAC {
			pay = make([]byte, 4+32)
			binary.BigEndian.PutUint32(pay[0:4], spqrEpoch)
			copy(pay[4:36], epochMAC[:])
		} else {
			pay = make([]byte, 4)
			binary.BigEndian.PutUint32(pay, spqrEpoch)
		}
	}
	pad := 0
	if !s.opts.DisableCellQuantize {
		pad = randRange(48, 360)
	}
	if err := s.writeFrameLocked(flagRatchet, pay, pad); err != nil {
		wipe(pqMix)
		wipe(epochMAC[:])
		return err
	}

	// M-20 (OC-03 / OC-06): Mix completed SPQR epoch secret into BOTH SessionMaster and
	// ResumptionSecret on client TX ratchet (synchronized 1:1 with server RX ratchet).
	if s.isClient && spqrEpoch > 0 && len(pqMix) > 0 {
		s.mixSPQRIntoSessionSecrets(spqrEpoch, pqMix)
	}

	nextEpoch := s.txEpoch + 1
	var nextKey [32]byte
	if hasEpochMAC {
		nextKey = ratchetKeyWithMAC(s.txKey, nextEpoch, pqMix, epochMAC[:])
	} else {
		nextKey = ratchetKey(s.txKey, nextEpoch, pqMix)
	}
	wipe(pqMix)
	wipe(epochMAC[:])
	nextAEAD, err := newDataAEAD(s.cipherID, nextKey)
	if err != nil {
		wipe(nextKey[:])
		return err
	}
	nextHP := deriveHPKey(nextKey)
	nextHPBlk, err := aes.NewCipher(nextHP[:])
	if err != nil {
		wipe(nextKey[:])
		wipe(nextHP[:])
		return err
	}
	nextCTXKey := deriveCTXKey(nextKey)
	nextCTXHasher := blake3.New(ctxTagSize, nextCTXKey[:])

	wipe(s.txKey[:])
	wipe(s.txHPKey[:])
	wipe(s.txCTXKey[:])
	s.txKey = nextKey
	s.txHPKey = nextHP
	s.txHPBlock = nextHPBlk
	s.txCTXKey = nextCTXKey
	s.txCTXHasher = nextCTXHasher
	s.txAEAD = nextAEAD
	s.txEpoch = nextEpoch
	s.txSeq = 0
	s.txEpochBytes = 0
	s.txEpochAt = time.Now()
	s.TxEpochCur.Store(nextEpoch)
	if spqrEpoch > 0 {
		s.SPQREpochs.Add(1)
	}
	return nil
}

// SendCoverCell emits a fully encrypted dummy cover cell (indistinguishable from data).
// Automatically carries 70B SPQR-Helix PQ-PCS shards inside its padding slack at 0B extra overhead.
// CODE-P2-05: Honors caller's targetSize (with subtle zero-mean jitter to avoid exact spikes)
// instead of inflating <=384B cover cells 3.2x, and accounts emitted bytes in StreamMorpher.
func (s *Stream) SendCoverCell(targetSize int) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if err := s.maybeRatchetLocked(); err != nil {
		return err
	}
	ov := s.activeOverhead()
	if targetSize <= 0 {
		targetSize = 220 + randRange(0, 260)
	} else {
		j := targetSize / 12
		if j > 24 {
			j = 24
		}
		if j >= 2 {
			targetSize += randRange(0, 2*j) - j
		}
	}
	if targetSize < ov {
		targetSize = ov
	}
	if targetSize > maxCellSize {
		targetSize = maxCellSize
	}
	padLen := targetSize - ov
	if err := s.writeFrameLocked(flagCover, nil, padLen); err != nil {
		return err
	}
	if s.morpher != nil {
		s.morpher.RecordCoverCell(ov + padLen)
	}
	s.txFrames++
	s.CoverCellsSent.Add(1)
	return nil
}

// MorphedBulkPayloadLimit returns a randomized bulk payload cap matching real HTTPS bulk records.
func (s *Stream) MorphedBulkPayloadLimit() int {
	if s.morpher != nil {
		return s.morpher.NextBulkChunkCap()
	}
	return maxCellSize - frameOverhead
}

// isInnerTLSRecord detects a raw TLS Handshake record header (0x16 0x03 0x00..0x04 <len>)
// so direct Stream.Write callers (e.g. tools/dpi_adversary) automatically activate early
// TLS-in-TLS shaping even beyond the first 4 frames (M-03 / Perf-F1).
func isInnerTLSRecord(p []byte) bool {
	if len(p) < 5 {
		return false
	}
	if p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04 {
		return false
	}
	recLen := int(p[3])<<8 | int(p[4])
	return recLen > 0 && recLen <= maxCellSize
}

// BeginBatch starts an outer-TLS batch corking scope (paired with FlushBatch) so multi-frame
// txLegLoop batches coalesce writes to s.raw into fewer WSASend/write syscalls without
// changing outer TLS 1.3 record boundaries (M-11 / Perf-F5).
func (s *Stream) BeginBatch() {
	s.wMu.Lock()
	s.batchDepth++
	if s.batchDepth == 1 && s.rawCorker != nil {
		s.rawCorker.BeginBatch()
	}
	s.wMu.Unlock()
}

// FlushBatch ends a BeginBatch scope and flushes any buffered frames when the outermost batch closes.
func (s *Stream) FlushBatch() error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.batchDepth > 0 {
		s.batchDepth--
	}
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if s.batchDepth > 0 {
		return nil
	}
	var err error
	if s.bw.Buffered() > 0 {
		err = s.bw.Flush()
	}
	if s.rawCorker != nil {
		if cerr := s.rawCorker.FlushBatch(); err == nil {
			err = cerr
		}
	}
	return err
}

// WriteBuffered writes p into the stream's TX buffer without forcing immediate flush
// (steady-state shapeEarly=false).
func (s *Stream) WriteBuffered(p []byte) (int, error) {
	return s.WriteBufferedEarly(p, false)
}

// WriteBufferedEarly writes p into the stream's TX buffer using the caller's exact shapeEarly
// flag (true ONLY for stream-opening TLS handshake shaping; false for steady-state bulk and
// cmdDATAGRAM so steady-state frames never trigger 40x fragmentation, M-03 / Perf-F1).
func (s *Stream) WriteBufferedEarly(p []byte, shapeEarly bool) (int, error) {
	return s.writeViaPacerOrDirect(p, false, shapeEarly)
}

func (s *Stream) writeViaPacerOrDirect(p []byte, flushAtEnd bool, shapeEarly bool) (int, error) {
	if s.pacer != nil {
		if s.pacer.IsActive() {
			n, err := s.pacer.Enqueue(p)
			if err == nil {
				return n, nil
			}
			if !errors.Is(err, errPacerBypass) {
				return n, err
			}
			p = p[n:]
			// CR-04: Wait for drainBypass completion BEFORE acquiring s.wMu (no reordering, no AB/BA deadlock)!
			<-s.pacer.bypassDone
			if perr := s.pacer.Err(); perr != nil {
				return n, perr
			}
			if len(p) == 0 {
				return n, nil
			}
			s.wMu.Lock()
			m, werr := s.writeModeLocked(p, flushAtEnd, shapeEarly)
			s.wMu.Unlock()
			return n + m, werr
		}
		// CR-04: Pacer already exited to bypass; wait for drainBypass completion BEFORE acquiring s.wMu!
		<-s.pacer.bypassDone
		if perr := s.pacer.Err(); perr != nil {
			return 0, perr
		}
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	return s.writeModeLocked(p, flushAtEnd, shapeEarly)
}

// Flush flushes any buffered outbound Helix frames to the underlying carrier.
func (s *Stream) Flush() error {
	if s.pacer != nil {
		if s.pacer.IsActive() {
			if err := s.pacer.Flush(); err != nil {
				return err
			}
		}
		if !s.pacer.IsActive() {
			<-s.pacer.bypassDone
			if perr := s.pacer.Err(); perr != nil {
				return perr
			}
		}
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if s.bw.Buffered() == 0 {
		return nil
	}
	return s.bw.Flush()
}

func (s *Stream) Write(p []byte) (int, error) {
	if s.pacer != nil {
		if s.pacer.IsActive() {
			return s.writeViaPacerOrDirect(p, true, false)
		}
		// CR-04: Wait for drainBypass completion BEFORE acquiring s.wMu!
		<-s.pacer.bypassDone
		if perr := s.pacer.Err(); perr != nil {
			return 0, perr
		}
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()
	// M-03: Auto-detect inner TLS handshake records or first 4 stream frames for direct callers.
	shapeEarly := isInnerTLSRecord(p) || s.txFrames < 4
	return s.writeModeLocked(p, true, shapeEarly)
}

func (s *Stream) maybeEmitSPQRPCSCoverLocked(ov int, flushNow bool) error {
	if s.spqr == nil || s.closed.Load() {
		return nil
	}
	now := time.Now()
	// M-20 (OC-06): If an SPQR epoch has been open past the 20s PCS deadline while traffic is
	// flowing (e.g., 0-pad bulk or small-ACK download), proactively emit up to 2 compact cover
	// cells carrying SPQR shards so the epoch completes within bounded time!
	for emitted := 0; emitted < 2; emitted++ {
		if !s.spqr.NeedsPCSPush(s.opts.SPQRPCSDeadline, now) {
			return nil
		}
		if err := s.maybeRatchetLocked(); err != nil {
			return err
		}
		covPad := spqrWireSize + randRange(8, 56)
		if maxPad := maxCellSize - ov; covPad > maxPad {
			covPad = maxPad
		}
		if err := s.writeFrameLockedMode(flagCover, nil, covPad, flushNow && s.batchDepth == 0); err != nil {
			return err
		}
		if s.morpher != nil {
			s.morpher.RecordCoverCell(ov + covPad)
		}
		s.txFrames++
		s.CoverCellsSent.Add(1)
		s.SPQRPCSCoverSent.Add(1)
	}
	return nil
}

func (s *Stream) writeModeLocked(p []byte, flushAtEnd bool, shapeEarly bool) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}

	ov := s.activeOverhead()
	maxPay := maxCellSize - ov

	total := 0
	delaysInWrite := 0
	sacCoverSent := false
	for len(p) > 0 {
		if s.closed.Load() {
			return total, io.ErrClosedPipe
		}
		if err := s.maybeRatchetLocked(); err != nil {
			return total, err
		}
		var n, padLen, delayMs, coverTargetLen int
		var splitFlush bool
		if !s.opts.DisableCellQuantize && s.morpher != nil {
			n, padLen, delayMs, coverTargetLen, splitFlush = s.morpher.NextFramePlanWithEarly(len(p), ov, maxPay, shapeEarly)
		} else {
			n = len(p)
			if n > maxPay {
				n = maxPay
			}
			if !s.opts.DisableCellQuantize {
				padLen = chooseCellPadV5(n)
			} else if s.opts.InitialPadMax > 0 && s.txFrames < 6 {
				padLen = randRange(0, s.opts.InitialPadMax)
				// AUD-11 FIX: Bound padLen <= maxPay - n to eliminate slice panic & invalid cipherLen!
				if avail := maxPay - n; padLen > avail {
					padLen = avail
				}
			}
		}
		isLast := n >= len(p)

		// CODE-P1-08 + DPI-P1-01: Wire SAC DelayMs end-to-end (strictly 0ms in Balanced,
		// bounded [0..18]ms cancellable jitter in DAITA-Max). On multi-fragment TLS-in-TLS
		// splits, pace between fragments (total > 0) so outer bursts break the 15ms window!
		if delayMs > 0 && delaysInWrite < 3 && (total > 0 || isLast) {
			delaysInWrite++
			if err := s.sleepCancellable(time.Duration(delayMs) * time.Millisecond); err != nil {
				return total, err
			}
			s.SACDelaysApplied.Add(1)
		}

		// When morpher deliberately splits a frame (HTTP/2 CDN chunk or inner TLS-in-TLS
		// burst shaping), flush any prior buffered bytes first and flush this fragment so
		// outer TLS 1.3 emits distinct records instead of coalescing them back together!
		if splitFlush && s.bw.Buffered() > 0 {
			if err := s.bw.Flush(); err != nil {
				return total, err
			}
		}
		// CODE-P1-08 + v8.1.1: Emit SAC / Anti-Local-Order cover cell BEFORE the final flagData frame
		// (never after an already-flushed tail frame!) as its own distinct record so request-response
		// peers and synchronous pipes always consume it cleanly without trailing deadlock AND without
		// coalescing onto early-stream flagData! Skip cover injection on buffered steady-state Balanced
		// frames (!flushAtEnd && !shapeEarly, i.e. M-11 bulk corking & M-03 cmdDATAGRAM) to preserve
		// 1-record UDP datagrams and 340+ MB/s corked bulk throughput.
		skipBufferedCover := !flushAtEnd && !shapeEarly && s.morpher != nil && s.morpher.Profile() == morph.ProfileBalanced
		if coverTargetLen > 0 && !sacCoverSent && s.morpher != nil && isLast && !skipBufferedCover {
			sacCoverSent = true
			if s.bw.Buffered() > 0 {
				if err := s.bw.Flush(); err != nil {
					return total, err
				}
			}
			covSize := coverTargetLen
			if covSize < ov {
				covSize = ov
			}
			if covSize > maxCellSize {
				covSize = maxCellSize
			}
			covPad := covSize - ov
			if err := s.writeFrameLockedMode(flagCover, nil, covPad, true); err != nil {
				return total, err
			}
			s.morpher.RecordCoverCell(ov + covPad)
			s.txFrames++
			s.CoverCellsSent.Add(1)
			s.SACCoverCellsSent.Add(1)
			if err := s.maybeRatchetLocked(); err != nil {
				return total, err
			}
		}

		flushFrame := (flushAtEnd && isLast) || splitFlush
		if err := s.writeFrameLockedMode(flagData, p[:n], padLen, flushFrame); err != nil {
			return total, err
		}
		s.txFrames++
		s.txEpochBytes += int64(n)
		s.TotalTxBytes.Add(int64(n))
		p = p[n:]
		total += n
	}
	if total > 0 && s.spqr != nil {
		if err := s.maybeEmitSPQRPCSCoverLocked(ov, flushAtEnd); err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Stream) failRxLocked(err error) error {
	if !s.rxBroken.Load() {
		s.rxErr = err
		s.rxBroken.Store(true)
		wipe(s.rxKey[:])
		wipe(s.rxHPKey[:])
		wipe(s.rxCTXKey[:])
	}
	return s.rxErr
}

func (s *Stream) Read(p []byte) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	// M-25 (OC-15): Sticky fail-closed latch — once AEAD/CTX/framing fails, never read again!
	if s.rxBroken.Load() {
		if s.rxErr != nil {
			return 0, s.rxErr
		}
		return 0, ErrStreamCorrupted
	}

	if s.rxOff < len(s.rxBuf) {
		n := copy(p, s.rxBuf[s.rxOff:])
		s.rxOff += n
		if s.rxOff == len(s.rxBuf) {
			s.rxBuf = s.rxBuf[:0]
			s.rxOff = 0
		}
		return n, nil
	}

	bodyPtr := frameBufPool.Get().(*[]byte)
	maxBodyUsed := 0
	defer func() {
		// CR-16: Zeroize pooled RX buffer before returning it to frameBufPool.
		if maxBodyUsed > 0 {
			clear((*bodyPtr)[:maxBodyUsed])
		}
		frameBufPool.Put(bodyPtr)
	}()

	minCipherLen := plainMetaSize + chacha20poly1305.Overhead + ctxTagSize
	maxCipherLen := maxCellSize - wireLenSize
	const maxConsecutiveCoverCells = 64
	const maxConsecutiveControlFrames = 128
	consecutiveCover := 0
	consecutiveControl := 0

	for {
		// CR-16: Enforce symmetric rxSeq cap matching TX maxSeqPerEpoch!
		if s.rxSeq >= maxSeqPerEpoch {
			return 0, s.failRxLocked(ErrEpochExhausted)
		}
		if _, err := io.ReadFull(s.br, s.rxLenBuf[:]); err != nil {
			return 0, err
		}
		maskedLen := binary.BigEndian.Uint16(s.rxLenBuf[:])
		lenMask := computeLenMaskAESInto(s.rxHPBlock, &s.rxHPIn, &s.rxHPOut, s.rxEpoch, s.rxSeq)
		cipherLen := int(maskedLen ^ lenMask)
		if cipherLen < minCipherLen || cipherLen > maxCipherLen {
			return 0, s.failRxLocked(fmt.Errorf("helix invalid cipherLen %d (seq=%d)", cipherLen, s.rxSeq))
		}
		if cipherLen > maxBodyUsed {
			maxBodyUsed = cipherLen
		}

		body := (*bodyPtr)[:cipherLen]
		if _, err := io.ReadFull(s.br, body); err != nil {
			// CR-16: Latch fail-closed once frame header was consumed and body read failed mid-frame.
			return 0, s.failRxLocked(err)
		}

		if s.morpher != nil {
			var obsNow int64
			if s.morpher.Profile() == morph.ProfileAdaptive {
				obsNow = time.Now().UnixNano()
			}
			s.morpher.ObserveInbound(wireLenSize+cipherLen, obsNow)
		}

		frameSeq := s.rxSeq
		nonce := fillFrameNonce(&s.rxNonce, s.cipherID, s.rxEpoch, frameSeq)
		copy(s.rxAAD[0:12], nonce[:12])
		binary.BigEndian.PutUint16(s.rxAAD[12:14], uint16(cipherLen))

		// Verify O(1) 256-bit Bellare-Hoang CTX tag BEFORE AEAD decryption (0 allocs).
		aeadEnd := cipherLen - ctxTagSize
		aeadTag := body[aeadEnd-chacha20poly1305.Overhead : aeadEnd]
		gotCTX := body[aeadEnd:cipherLen]
		s.rxCTXHasher.Reset()
		_, _ = s.rxCTXHasher.Write(s.rxAAD[:])
		if len(nonce) > 12 {
			_, _ = s.rxCTXHasher.Write(nonce[12:])
		}
		_, _ = s.rxCTXHasher.Write(aeadTag)
		wantCTX := s.rxCTXHasher.Sum(s.rxCTXBuf[:0])
		if subtle.ConstantTimeCompare(gotCTX, wantCTX) != 1 {
			return 0, s.failRxLocked(errors.New("helix per-frame CMT-4/CTX commitment mismatch"))
		}
		plain, err := s.rxAEAD.Open(body[:0], nonce, body[:aeadEnd], s.rxAAD[:])
		if err != nil {
			return 0, s.failRxLocked(fmt.Errorf("helix v5 aead/ctx verify failed: %w", err))
		}
		s.rxSeq++

		if len(plain) < plainMetaSize {
			return 0, s.failRxLocked(errors.New("helix v5 truncated plaintext"))
		}
		rawFlags := plain[0]
		hasSPQR := (rawFlags & flagSPQRMask) != 0
		flags := rawFlags &^ flagSPQRMask
		// CR-16: Sequence slot maxSeqPerEpoch-1 is reserved strictly for flagRatchet.
		if flags != flagRatchet && frameSeq >= maxSeqPerEpoch-1 {
			return 0, s.failRxLocked(ErrEpochExhausted)
		}
		padLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if plainMetaSize+padLen > len(plain) {
			return 0, s.failRxLocked(errors.New("helix v5 invalid padLen"))
		}

		// Extract SPQR v2 70B shard if embedded in padding slack!
		// MEM-P2-2 + M-20: Strictly bound pendingPQTx/pendingPQRx (+ epoch-MAC maps) to
		// maxPendingPQEpochs (8) and ignore stale epochs <= lastAppliedSPQRRx!
		if hasSPQR && s.spqr != nil && padLen >= spqrWireSize {
			shBytes := plain[len(plain)-spqrWireSize:]
			if ss, ep, epochMAC, done := s.spqr.OnInboundShardWithMAC(shBytes); done {
				s.spqrMu.Lock()
				if !s.closed.Load() && ep > s.lastAppliedSPQRRx {
					if s.isClient {
						if ep > s.lastAppliedSPQRTx {
							storeBoundedPQEpochLocked(s.pendingPQTx, s.pendingPQTxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
						}
						storeBoundedPQEpochLocked(s.pendingPQRx, s.pendingPQRxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
					} else {
						storeBoundedPQEpochLocked(s.pendingPQRx, s.pendingPQRxMAC, ep, append([]byte(nil), ss...), epochMAC, true, maxPendingPQEpochs)
					}
				}
				s.spqrMu.Unlock()
				wipe(ss)
				wipe(epochMAC[:])
			}
		}

		data := plain[plainMetaSize : len(plain)-padLen]

		if flags == flagCover {
			consecutiveCover++
			consecutiveControl++
			if consecutiveCover > maxConsecutiveCoverCells || consecutiveControl > maxConsecutiveControlFrames {
				return 0, s.failRxLocked(ErrTooManyCoverCells)
			}
			continue
		}
		if flags == flagPrekeyReplenish {
			consecutiveCover = 0
			consecutiveControl++
			if consecutiveControl > maxConsecutiveControlFrames {
				return 0, s.failRxLocked(ErrTooManyCoverCells)
			}
			if e, perr := ParsePrekeyEntry(data); perr == nil && s.opts.PrekeyPool != nil {
				s.opts.PrekeyPool.Add(e)
				s.PrekeysRecv.Add(1)
			}
			continue
		}
		if flags == flagRatchet {
			consecutiveCover = 0
			consecutiveControl++
			if consecutiveControl > maxConsecutiveControlFrames {
				return 0, s.failRxLocked(ErrTooManyCoverCells)
			}
			if err := s.handleRxRatchetLocked(data); err != nil {
				return 0, err
			}
			continue
		}
		// CR-16: Strictly reject unknown/unrecognized frame flags fail-closed!
		if flags != flagData {
			return 0, s.failRxLocked(fmt.Errorf("helix v5 unknown frame flags 0x%02x", flags))
		}
		if len(data) == 0 {
			consecutiveControl++
			if consecutiveControl > maxConsecutiveControlFrames {
				return 0, s.failRxLocked(ErrTooManyCoverCells)
			}
			continue
		}
		s.TotalRxBytes.Add(int64(len(data)))
		n := copy(p, data)
		if n < len(data) {
			s.rxBuf = append(s.rxBuf[:0], data[n:]...)
			s.rxOff = 0
		}
		return n, nil
	}
}

func (s *Stream) handleRxRatchetLocked(data []byte) error {
	// AUD-12: Guard rxEpoch wrap-around!
	if s.rxEpoch == math.MaxUint32 {
		return s.failRxLocked(ErrEpochExhausted)
	}
	var pqMix []byte
	var spqrEp uint32
	var wantMAC [32]byte
	var hasMAC bool
	if len(data) == 4 || len(data) == 36 {
		spqrEp = binary.BigEndian.Uint32(data[0:4])
		var gotMAC []byte
		if len(data) == 36 {
			gotMAC = data[4:36]
		}
		s.spqrMu.Lock()
		sec, ok := s.pendingPQRx[spqrEp]
		macVal, macOK := s.pendingPQRxMAC[spqrEp]
		if ok {
			// M-20: Verify chained SPQR epoch-MAC BEFORE consuming/advancing state!
			if macOK {
				if len(gotMAC) != 32 || subtle.ConstantTimeCompare(gotMAC, macVal[:]) != 1 {
					s.spqrMu.Unlock()
					return s.failRxLocked(fmt.Errorf("%w (epoch=%d)", ErrSPQREpochMACMismatch, spqrEp))
				}
				wantMAC = macVal
				hasMAC = true
				delete(s.pendingPQRxMAC, spqrEp)
			} else if len(gotMAC) == 32 {
				s.spqrMu.Unlock()
				return s.failRxLocked(fmt.Errorf("%w (unexpected mac epoch=%d)", ErrSPQREpochMACMismatch, spqrEp))
			}
			pqMix = sec
			delete(s.pendingPQRx, spqrEp)
			if spqrEp > s.lastAppliedSPQRRx {
				s.lastAppliedSPQRRx = spqrEp
			}
			if !s.isClient && spqrEp > s.lastAppliedSPQRTx {
				storeBoundedPQEpochLocked(s.pendingPQTx, s.pendingPQTxMAC, spqrEp, append([]byte(nil), sec...), wantMAC, hasMAC, maxPendingPQEpochs)
			}
		}
		s.spqrMu.Unlock()
		// AUD-12 FIX: Fail explicitly on missing SPQR epoch secret instead of silent key desync!
		if len(pqMix) == 0 {
			return s.failRxLocked(fmt.Errorf("%w (epoch=%d)", ErrSPQREpochMissing, spqrEp))
		}
	} else if len(data) != 0 {
		return s.failRxLocked(fmt.Errorf("helix v5 invalid ratchet payload len %d", len(data)))
	}

	// M-20 (OC-03 / OC-06): Mix completed SPQR epoch secret into BOTH SessionMaster and
	// ResumptionSecret on server RX ratchet (synchronized 1:1 with client TX ratchet).
	if !s.isClient && spqrEp > 0 && len(pqMix) > 0 {
		s.mixSPQRIntoSessionSecrets(spqrEp, pqMix)
	}

	nextEpoch := s.rxEpoch + 1
	var nextKey [32]byte
	if hasMAC {
		nextKey = ratchetKeyWithMAC(s.rxKey, nextEpoch, pqMix, wantMAC[:])
	} else {
		nextKey = ratchetKey(s.rxKey, nextEpoch, pqMix)
	}
	wipe(pqMix)
	wipe(wantMAC[:])
	nextAEAD, err := newDataAEAD(s.cipherID, nextKey)
	if err != nil {
		wipe(nextKey[:])
		return s.failRxLocked(err)
	}
	nextHP := deriveHPKey(nextKey)
	nextHPBlk, err := aes.NewCipher(nextHP[:])
	if err != nil {
		wipe(nextKey[:])
		wipe(nextHP[:])
		return s.failRxLocked(err)
	}
	nextCTXKey := deriveCTXKey(nextKey)
	nextCTXHasher := blake3.New(ctxTagSize, nextCTXKey[:])

	wipe(s.rxKey[:])
	wipe(s.rxHPKey[:])
	wipe(s.rxCTXKey[:])
	s.rxKey = nextKey
	s.rxHPKey = nextHP
	s.rxHPBlock = nextHPBlk
	s.rxCTXKey = nextCTXKey
	s.rxCTXHasher = nextCTXHasher
	s.rxAEAD = nextAEAD
	s.rxEpoch = nextEpoch
	s.rxSeq = 0
	s.RxEpochCur.Store(nextEpoch)
	if spqrEp > 0 {
		s.SPQREpochs.Add(1)
	}
	return nil
}

func (s *Stream) Close() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		if s.closeCh != nil {
			close(s.closeCh)
		}
	})
	err := s.raw.Close()
	if s.pacer != nil {
		s.pacer.Close()
	}

	s.wMu.Lock()
	wipe(s.txKey[:])
	wipe(s.txHPKey[:])
	wipe(s.txCTXKey[:])
	wipe(s.peerHSPayload)
	s.peerHSPayload = nil
	s.wMu.Unlock()

	s.rMu.Lock()
	wipe(s.rxKey[:])
	wipe(s.rxHPKey[:])
	wipe(s.rxCTXKey[:])
	wipe(s.rxBuf)
	s.rxBuf = nil
	s.rxOff = 0
	s.rMu.Unlock()

	s.resMu.Lock()
	wipe(s.SessionMaster[:])
	wipe(s.ResumptionSecret[:])
	wipe(s.channelBinding)
	s.channelBinding = nil
	s.resMu.Unlock()

	s.spqrMu.Lock()
	for k, v := range s.pendingPQTx {
		wipe(v)
		delete(s.pendingPQTx, k)
	}
	for k, v := range s.pendingPQRx {
		wipe(v)
		delete(s.pendingPQRx, k)
	}
	for k, v := range s.pendingPQTxMAC {
		wipe(v[:])
		delete(s.pendingPQTxMAC, k)
	}
	for k, v := range s.pendingPQRxMAC {
		wipe(v[:])
		delete(s.pendingPQRxMAC, k)
	}
	s.spqrMu.Unlock()
	if s.spqr != nil {
		s.spqr.Wipe()
	}
	return err
}
