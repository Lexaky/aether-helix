package conflux

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

func TestConfluxZeroDropMidTransferHandover(t *testing.T) {
	const psk = "conflux-handover-test-key-2026"
	opts := helix_crypto.Options{RatchetBytes: 64 * 1024, RatchetInterval: time.Minute}

	// Echo server behind Helix-Conflux ServerRegistry
	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var dialCount atomic.Int32
	var activeCliPipe atomic.Pointer[net.Conn]

	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		n := dialCount.Add(1)
		carrier := "anytls"
		if n > 1 {
			carrier = "obscura-fec"
		}
		activeCliPipe.Store(&c)
		go func() { _ = reg.HandleCarrierLeg(s, carrier) }()
		return c, carrier, nil
	}

	sess, err := NewClientSession(psk, opts, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Prepare 256 KB random payload
	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)

	// Start writing 256 KB in chunks, and HARD-KILL the underlying physical carrier mid-stream!
	writeErr := make(chan error, 1)
	go func() {
		chunk := 16 * 1024
		for off := 0; off < len(payload); off += chunk {
			end := off + chunk
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := st.Write(payload[off:end]); err != nil {
				writeErr <- err
				return
			}
			if off == 96*1024 {
				// Simulate sudden Wi-Fi->LTE / TSPU TCP RST killing physical leg #1!
				if p := activeCliPipe.Load(); p != nil {
					_ = (*p).Close()
				}
				time.Sleep(40 * time.Millisecond)
			}
		}
		writeErr <- nil
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull failed across carrier handover: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write failed across carrier handover: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("256KB payload corrupted across mid-stream carrier handover!")
	}
	if sess.Handovers.Load() < 1 || sess.ActiveCarrier() != "obscura-fec" {
		t.Fatalf("expected seamless handover to obscura-fec, got handovers=%d carrier=%s", sess.Handovers.Load(), sess.ActiveCarrier())
	}
	t.Logf("PASS: 256KB stream survived mid-transfer hard carrier kill (anytls -> %s, handovers=%d, replayed=%d frames, PQ epochs=%d) with ZERO dropped bytes!",
		sess.ActiveCarrier(), sess.Handovers.Load(), sess.FramesReplayed.Load(), sess.PQEpochs.Load())
}

func TestConfluxMultiPathStripingAndZeroRTTRotation(t *testing.T) {
	const psk = "conflux-v3-multipath-0rtt-rotation-2026"
	opts := helix_crypto.Options{RatchetBytes: 128 * 1024, RatchetInterval: time.Minute}

	var gotZeroTarget atomic.Value
	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		if zt, ok := st.(interface{ ZeroRTTTarget() string }); ok && zt.ZeroRTTTarget() != "" {
			gotZeroTarget.Store(zt.ZeroRTTTarget())
		}
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var dialCount atomic.Int32
	var leg1Pipe atomic.Pointer[net.Conn]
	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		n := dialCount.Add(1)
		if n == 1 {
			leg1Pipe.Store(&c)
		}
		carrier := "anytls"
		if n%2 == 0 {
			carrier = "anytls-leg2"
		}
		go func() { _ = reg.HandleCarrierLeg(s, carrier) }()
		return c, carrier, nil
	}

	// TargetLegs=2 (simultaneous MultiPath striping!) + RotateBytes=160KB (triggers Ephem-Legs 0-RTT rotation mid-transfer!)
	cfg := SessionConfig{
		TargetLegs:     2,
		RotateInterval: 200 * time.Millisecond,
		RotateBytes:    160 * 1024,
		EnableMaybenot: true,
		PQRefreshEvery: 5,
	}
	sess, err := NewClientSessionWithConfig(psk, opts, cfg, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()

	// Wait briefly for secondary 0-RTT MultiPath leg to attach
	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if sess.ActiveLegCount() < 2 {
		t.Fatalf("expected 2 simultaneous MultiPath legs, got %d", sess.ActiveLegCount())
	}

	// Open stream via 0-RTT cmdSYN_CONNECT!
	st, err := sess.OpenStreamWithTarget("www.instagram.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)

	writeErr := make(chan error, 1)
	go func() {
		chunk := 16 * 1024
		for off := 0; off < len(payload); off += chunk {
			end := off + chunk
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := st.Write(payload[off:end]); err != nil {
				writeErr <- err
				return
			}
			if off == 128*1024 {
				// Hard-kill Leg #1 mid-transfer while Leg #2 is striping!
				if p := leg1Pipe.Load(); p != nil {
					_ = (*p).Close()
				}
			}
		}
		writeErr <- nil
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("MultiPath ReadFull failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("MultiPath Write failed: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("512KB payload corrupted across MultiPath striping + leg kill + Ephem-Legs rotation!")
	}
	if zt, _ := gotZeroTarget.Load().(string); zt != "www.instagram.com:443" {
		t.Fatalf("0-RTT SYN_CONNECT target mismatch: got %q", zt)
	}
	if sess.ZeroRTTResumes.Load() < 1 {
		t.Fatalf("expected >=1 0-RTT PQ Resumption, got %d", sess.ZeroRTTResumes.Load())
	}
	// Wait briefly to prove Ephem-Legs proactive Make-Before-Break rotation fires & preserves active stream!
	for i := 0; i < 20 && sess.Rotations.Load() < 1; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if sess.Rotations.Load() < 1 {
		t.Fatalf("expected >=1 Ephem-Legs proactive rotation, got 0")
	}
	// Send another ping-pong on the SAME stream AFTER proactive leg rotation!
	postMsg := []byte("SURVIVED-EPHEM-LEG-ROTATION-0RTT")
	if _, err := st.Write(postMsg); err != nil {
		t.Fatalf("post-rotation Write failed: %v", err)
	}
	postGot := make([]byte, len(postMsg))
	if _, err := io.ReadFull(st, postGot); err != nil || !bytes.Equal(postMsg, postGot) {
		t.Fatalf("post-rotation Read failed: got %q err=%v", string(postGot), err)
	}
	t.Logf("PASS v3.0 MultiPath: 512KB striped across %d active legs (dials=%d, 0-RTT resumes=%d, rotations=%d, replayed=%d, cover=%d, target=%s) with ZERO dropped bytes!",
		sess.ActiveLegCount(), dialCount.Load(), sess.ZeroRTTResumes.Load(), sess.Rotations.Load(), sess.FramesReplayed.Load(), sess.CoverCellsSent.Load(), "www.instagram.com:443")
}

type slowWriteConn struct {
	io.ReadWriteCloser
	delay time.Duration
	armed atomic.Bool
}

func (s *slowWriteConn) Write(p []byte) (int, error) {
	if s.armed.Load() && s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.ReadWriteCloser.Write(p)
}

func TestConfluxV4PerStreamZeroHoLAndSYNCoalescing(t *testing.T) {
	const psk = "conflux-v4-perstream-blest-splitpath-2026"
	opts := helix_crypto.Options{}

	reg := NewServerRegistry(psk, opts, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer reg.Close()

	var nDial atomic.Int32
	var leg1Slow *slowWriteConn
	dialLeg := func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		n := nDial.Add(1)
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		if n == 1 {
			leg1Slow = &slowWriteConn{ReadWriteCloser: c, delay: 220 * time.Millisecond}
			return leg1Slow, "direct", nil
		}
		return c, "direct", nil
	}

	cfg := SessionConfig{
		TargetLegs:        2,
		MaxLegs:           3,
		EnableMaybenot:    false,
		EnableSplitPath:   true,
		EnableSYNCoalesce: true,
		PQRefreshEvery:    5,
	}
	sess, err := NewClientSessionWithConfig(psk, opts, cfg, dialLeg)
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer sess.Close()
	for i := 0; i < 40 && sess.ActiveLegCount() < 2; i++ {
		time.Sleep(15 * time.Millisecond)
	}

	// 1. Verify 3ms cmdSYNData single-cell coalescing!
	st1, err := sess.OpenStreamWithTarget("www.instagram.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget st1: %v", err)
	}
	defer st1.Close()
	ch1 := []byte("TLS-CLIENT-HELLO-COALESCED-STREAM-1")
	if _, err := st1.Write(ch1); err != nil {
		t.Fatalf("st1 write: %v", err)
	}
	got1 := make([]byte, len(ch1))
	if _, err := io.ReadFull(st1, got1); err != nil || !bytes.Equal(ch1, got1) {
		t.Fatalf("st1 echo mismatch: %q err=%v", string(got1), err)
	}
	if sess.SYNCoalesced.Load() < 1 {
		t.Fatalf("expected SYNCoalesced >= 1, got 0")
	}

	// 2. Verify Per-Stream Zero-HoL: arm 220ms stall on Leg #1 while Stream #2 runs fast on Leg #2!
	// Force Leg #1 EWMA RTT high so BLEST routes Stream #2 onto fast Leg #2
	sess.legMu.Lock()
	if len(sess.legs) >= 2 {
		sess.legs[0].ewmaRTTUs.Store(250_000)
		sess.legs[1].ewmaRTTUs.Store(5_000)
	}
	sess.legMu.Unlock()
	leg1Slow.armed.Store(true)

	// Start a slow write on Stream #1 AND immediately measure Stream #2 round-trip!
	go func() { _, _ = st1.Write(bytes.Repeat([]byte("A"), 4096)) }()
	time.Sleep(10 * time.Millisecond)

	tFast := time.Now()
	st2, err := sess.OpenStreamWithTarget("example.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget st2: %v", err)
	}
	defer st2.Close()
	msg2 := bytes.Repeat([]byte("FAST-STREAM-2-ZERO-HOL!"), 100) // 2.3 KB (triggers BLEST bulk path -> fast Leg #2!)
	if _, err := st2.Write(msg2); err != nil {
		t.Fatalf("st2 write: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st2, got2); err != nil || !bytes.Equal(msg2, got2) {
		t.Fatalf("st2 echo mismatch err=%v", err)
	}
	fastMs := time.Since(tFast).Milliseconds()
	if fastMs > 180 {
		t.Fatalf("CROSS-STREAM HoL DETECTED: Stream #2 took %dms while Leg #1 was stalled 220ms!", fastMs)
	}
	t.Logf("PASS v4.0 Per-Stream Zero-HoL + BLEST + SYN-Coalescing: Stream #2 completed in %dms while Leg #1 stalled 220ms (coalesced=%d)!",
		fastMs, sess.SYNCoalesced.Load())
}

func TestH20SlidingWindowRLCBurstRecovery(t *testing.T) {
	enc := newRLNCEncoder()
	dec := newRLNCDecoder()

	// Send 16 systematic frames (variable lengths 64..700B); sliding window W=16 emits 1 repair at seq=8 and 1 at seq=16 (12.5% OH!)
	frames := make([]muxFrame, 16)
	var repairs [][]byte
	for i := 0; i < 16; i++ {
		pay := make([]byte, 96+i*31)
		for j := range pay {
			pay[j] = byte((i*37 + j) & 0xFF)
		}
		frames[i] = muxFrame{
			cmd:       cmdDATA,
			streamID:  1,
			streamSeq: uint32(i),
			seq:       uint64(i + 1),
			payload:   pay,
		}
		if ps := enc.Observe(frames[i], 1); len(ps) > 0 {
			repairs = append(repairs, ps...)
		}
	}
	if len(repairs) != 2 {
		t.Fatalf("expected 2 sliding repairs for 16 frames (12.5%% OH), got %d", len(repairs))
	}

	// Simulate a 2-packet CONSECUTIVE Gilbert-Elliott burst dropping seq=5 and seq=6!
	// Neither block G=8 R=1 nor single repair alone could solve a 2-packet burst,
	// but overlapping RFC 8681 sliding repairs (#1 covering [1..8] and #2 covering [1..16]) solve BOTH!
	var recovered []muxFrame
	for i, f := range frames {
		if f.seq == 5 || f.seq == 6 {
			continue // BURST LOST!
		}
		recovered = append(recovered, dec.ObserveSystematic(f)...)
		if i == 7 {
			recovered = append(recovered, dec.ObserveParity(repairs[0])...)
		}
		if i == 15 {
			recovered = append(recovered, dec.ObserveParity(repairs[1])...)
		}
	}

	got := make(map[uint64]muxFrame)
	for _, rf := range recovered {
		got[rf.seq] = rf
	}
	for _, wantSeq := range []uint64{5, 6} {
		rf, ok := got[wantSeq]
		if !ok {
			t.Fatalf("H20 FAILURE: sliding-window RLC failed to recover burst-dropped seq=%d (got %d frames)", wantSeq, len(recovered))
		}
		if !bytes.Equal(rf.payload, frames[wantSeq-1].payload) {
			t.Fatalf("H20 FAILURE: recovered payload mismatch for seq=%d", wantSeq)
		}
	}
	t.Logf("PASS H20 RFC 8681 Sliding-Window RLC-FEC (W=16, 12.5%% OH): algebraically recovered 2-packet consecutive burst (seq 5 & 6) across overlapping sliding windows!")
}
