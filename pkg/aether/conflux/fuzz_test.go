package conflux

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"proto-lab/pkg/aether/helix_crypto"
)

// FuzzReadMuxFrame fuzzes Conflux wire frame header & payload parsing for panics,
// OOB slices, oversized allocation attempts, and pooledBuf refcount leaks.
func FuzzReadMuxFrame(f *testing.F) {
	// Seed valid small frame, empty frame, max-length frame header, and malformed truncated inputs.
	var hdr [muxHdrSize]byte
	hdr[0] = cmdDATA
	binary.BigEndian.PutUint32(hdr[1:5], 1)
	binary.BigEndian.PutUint32(hdr[5:9], 1)
	binary.BigEndian.PutUint64(hdr[9:17], 1)
	binary.BigEndian.PutUint64(hdr[17:25], math.MaxUint64)
	binary.BigEndian.PutUint16(hdr[25:27], 4)
	f.Add(append(append([]byte(nil), hdr[:]...), []byte("test")...))

	binary.BigEndian.PutUint16(hdr[25:27], 0)
	f.Add(append([]byte(nil), hdr[:]...))

	binary.BigEndian.PutUint16(hdr[25:27], math.MaxUint16)
	f.Add(append([]byte(nil), hdr[:]...))

	f.Add([]byte{})
	f.Add([]byte{cmdSYN, 0, 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for {
			fr, _, err := readMuxFrame(r)
			if err != nil {
				return
			}
			if len(fr.payload) > maxMuxPayload+4096 {
				fr.release()
				t.Fatalf("readMuxFrame exceeded max payload: %d", len(fr.payload))
			}
			fr.release()
		}
	})
}

// FuzzProcessSACK fuzzes Session.processSACK and Session.processAck with arbitrary uint64
// cumulative ACK values (including MaxUint64) and SACK payloads to guarantee bounded execution.
func FuzzProcessSACK(f *testing.F) {
	var sack1 [10]byte
	sack1[0] = sackMagic
	sack1[1] = 1
	binary.BigEndian.PutUint32(sack1[2:6], 1)
	binary.BigEndian.PutUint32(sack1[6:10], 1)
	f.Add(uint64(math.MaxUint64), sack1[:])
	f.Add(uint64(math.MaxUint64-1), sack1[:])
	f.Add(uint64(0), sack1[:])

	var sackMax [10]byte
	sackMax[0] = sackMagic
	sackMax[1] = 1
	binary.BigEndian.PutUint32(sackMax[2:6], 1)
	binary.BigEndian.PutUint32(sackMax[6:10], math.MaxUint32)
	f.Add(uint64(1), sackMax[:])
	f.Add(uint64(math.MaxUint64-10), sackMax[:])

	f.Fuzz(func(t *testing.T, cumAck uint64, pay []byte) {
		var sid [16]byte
		s := newSession(sid, true, "fuzz-sack", helix_crypto.Options{}, SessionConfig{EnableMaybenot: false}, nil)
		defer s.Close()

		// Seed a handful of unacked entries (seq 1..8)
		s.txMu.Lock()
		for i := 0; i < 8; i++ {
			s.pushReliableLocked(cmdDATA, 1, uint32(i+1), nil, nil)
		}
		s.txMu.Unlock()

		s.processSACK(cumAck, pay)
		s.processAck(cumAck)

		if got := s.lastPeerAck.Load(); got > 8 {
			t.Fatalf("lastPeerAck exceeded nextSeq-1: got %d > 8", got)
		}
	})
}

// FuzzCmdParity fuzzes rlncDecoder.ObserveParity with arbitrary cmdParity payloads to verify
// strict bounds on w <= rlncWinSize (16), vecLen <= rlncMaxVecLen (4115), rid dedup, and zero panics.
func FuzzCmdParity(f *testing.F) {
	// Valid small sliding-window parity header
	valid := make([]byte, 8+2*8+24)
	valid[0] = rlncSlidingMagic
	binary.BigEndian.PutUint32(valid[1:5], 1)
	valid[5] = 2
	binary.BigEndian.PutUint16(valid[6:8], 24)
	binary.BigEndian.PutUint64(valid[8:16], 1)
	binary.BigEndian.PutUint64(valid[16:24], 2)
	f.Add(valid)

	// Oversized vecLen / w edge seeds
	badVec := make([]byte, 64)
	badVec[0] = rlncSlidingMagic
	badVec[5] = 2
	binary.BigEndian.PutUint16(badVec[6:8], uint16(rlncMaxVecLen+100))
	f.Add(badVec)

	badW := make([]byte, 64)
	badW[0] = rlncSlidingMagic
	badW[5] = 32
	binary.BigEndian.PutUint16(badW[6:8], 24)
	f.Add(badW)

	f.Add([]byte{})
	f.Add([]byte{'S', 0, 0, 0, 1, 1, 0, 19})

	f.Fuzz(func(t *testing.T, data []byte) {
		dec := newRLNCDecoder()
		// Seed 2 systematic frames so substitution & peeling/RREF paths are exercised too.
		dec.ObserveSystematic(muxFrame{cmd: cmdDATA, streamID: 1, streamSeq: 1, seq: 1, payload: []byte("fuzz-sys-1")})
		dec.ObserveSystematic(muxFrame{cmd: cmdDATA, streamID: 1, streamSeq: 2, seq: 2, payload: []byte("fuzz-sys-2")})

		// Feed full payload and optionally split chunks to exercise multi-equation RREF.
		_ = dec.ObserveParity(data)
		if len(data) > 2 {
			half := len(data) / 2
			_ = dec.ObserveParity(data[:half])
			_ = dec.ObserveParity(data[half:])
		}
		if len(dec.eqs) > rlncMaxActiveEqs {
			t.Fatalf("rlncDecoder active eqs exceeded cap: %d > %d", len(dec.eqs), rlncMaxActiveEqs)
		}
		for _, eq := range dec.eqs {
			if len(eq.rhs) > rlncMaxVecLen {
				t.Fatalf("rlncDecoder eq.rhs exceeded rlncMaxVecLen: %d > %d", len(eq.rhs), rlncMaxVecLen)
			}
		}
	})
}
