package h2connect

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type recordedH2Frame struct {
	typ      http2.FrameType
	flags    http2.Flags
	streamID uint32
	winInc   uint32
	pingData [8]byte
	dataLen  int
	at       time.Time
}

// startRawH2TestServer spins up a controllable raw-TCP HTTP/2 peer for deterministic
// prefacePing and 5 s WINDOW_UPDATE unit tests.
func startRawH2TestServer(t *testing.T, handler func(conn net.Conn, fr *http2.Framer, bw *bufio.Writer)) (net.Conn, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvConn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer srvConn.Close()
		br := bufio.NewReaderSize(srvConn, 64*1024)
		bw := bufio.NewWriterSize(srvConn, 64*1024)
		preface := make([]byte, len(http2.ClientPreface))
		if _, rerr := io.ReadFull(br, preface); rerr != nil {
			return
		}
		fr := http2.NewFramer(bw, br)
		fr.SetMaxReadFrameSize(65536)
		fr.ReadMetaHeaders = hpack.NewDecoder(ChromeHeaderTableSize, nil)
		handler(srvConn, fr, bw)
	}()

	cliConn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	return cliConn, func() {
		_ = cliConn.Close()
		_ = ln.Close()
		<-done
	}
}

func sendRawH2Response200(fr *http2.Framer, bw *bufio.Writer) error {
	if err := fr.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1024 * 1024},
	); err != nil {
		return err
	}
	if err := fr.WriteWindowUpdate(0, 1024*1024); err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/octet-stream"})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      chromeStreamID,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		return err
	}
	return bw.Flush()
}

// TestChromeH2PrefacePingZeroIdlePiggybackAndHungClose proves P1-1a prefacePing semantics:
//  1. Zero idle packets over prolonged silence (DPI-P0-1 preserved: zero periodic idle timers).
//  2. First Write() after >= atRiskOfLoss silence piggybacks an 8-byte PING right before DATA.
//  3. Peer PING ACK clears ping state and keeps the stream alive; subsequent immediate writes send no PING.
//  4. If the peer stays completely silent after prefacePing for hungInterval, the stream closes automatically.
func TestChromeH2PrefacePingZeroIdlePiggybackAndHungClose(t *testing.T) {
	origRisk := chromeAtRiskOfLoss
	origHung := chromeHungInterval
	origWU := chromeMaxWindowUpdateDelay
	chromeAtRiskOfLoss = 70 * time.Millisecond
	chromeHungInterval = 90 * time.Millisecond
	chromeMaxWindowUpdateDelay = 5 * time.Second
	t.Cleanup(func() {
		chromeAtRiskOfLoss = origRisk
		chromeHungInterval = origHung
		chromeMaxWindowUpdateDelay = origWU
	})

	t.Run("ZeroIdlePacketsAndPiggybackedPingAlivePeer", func(t *testing.T) {
		var (
			mu     sync.Mutex
			frames []recordedH2Frame
		)
		replyPingCh := make(chan struct{}, 1)

		cliConn, cleanup := startRawH2TestServer(t, func(conn net.Conn, fr *http2.Framer, bw *bufio.Writer) {
			// Consume initial SETTINGS, WINDOW_UPDATE, HEADERS
			for i := 0; i < 3; i++ {
				if _, err := fr.ReadFrame(); err != nil {
					return
				}
			}
			if err := sendRawH2Response200(fr, bw); err != nil {
				return
			}
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					return
				}
				rec := recordedH2Frame{
					typ:      f.Header().Type,
					flags:    f.Header().Flags,
					streamID: f.Header().StreamID,
					at:       time.Now(),
				}
				switch v := f.(type) {
				case *http2.SettingsFrame:
					if v.IsAck() {
						continue // ignore initial SETTINGS ACK
					}
				case *http2.PingFrame:
					rec.pingData = v.Data
					mu.Lock()
					frames = append(frames, rec)
					mu.Unlock()
					if !v.IsAck() {
						_ = fr.WritePing(true, v.Data)
						_ = bw.Flush()
						select {
						case replyPingCh <- struct{}{}:
						default:
						}
					}
					continue
				case *http2.DataFrame:
					rec.dataLen = len(v.Data())
				case *http2.WindowUpdateFrame:
					rec.winInc = v.Increment
				}
				mu.Lock()
				frames = append(frames, rec)
				mu.Unlock()
			}
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hdrs := buildClientRequestHeaders("preface-ping-psk", DefaultDialOptions())
		opts := DefaultDialOptions()
		opts.EnableDataPadding = false
		st, err := openChromeH2Stream(ctx, cliConn, "localhost", EndpointPath, hdrs, opts)
		if err != nil {
			t.Fatalf("openChromeH2Stream: %v", err)
		}
		defer st.Close()

		// 1. Stay completely silent for 220ms (> 3x atRiskOfLoss, > 2x hungInterval):
		//    DPI-P0-1 requires ZERO idle frames on the wire!
		time.Sleep(220 * time.Millisecond)
		mu.Lock()
		idleFrames := len(frames)
		mu.Unlock()
		if idleFrames != 0 {
			t.Fatalf("DPI-P0-1 VIOLATION: client sent %d idle frames during silence (want 0)", idleFrames)
		}

		// 2. Now Write() after silence -> MUST emit PING right before DATA!
		if _, err := st.Write([]byte("wake-after-silence")); err != nil {
			t.Fatalf("Write after silence: %v", err)
		}
		select {
		case <-replyPingCh:
		case <-time.After(1 * time.Second):
			t.Fatal("expected piggybacked prefacePing on Write() after silence")
		}

		// Wait past hungInterval to prove PING ACK cancelled hung timeout and kept stream alive!
		time.Sleep(130 * time.Millisecond)
		if _, err := st.Write([]byte("still-alive")); err != nil {
			t.Fatalf("stream unexpectedly closed after peer replied PING ACK: %v", err)
		}
		// Immediate second write within < atRiskOfLoss should NOT emit another PING
		time.Sleep(15 * time.Millisecond)
		if _, err := st.Write([]byte("immediate-followup")); err != nil {
			t.Fatalf("immediate followup Write failed: %v", err)
		}
		time.Sleep(30 * time.Millisecond)

		mu.Lock()
		snap := append([]recordedH2Frame(nil), frames...)
		mu.Unlock()
		if len(snap) < 2 {
			t.Fatalf("expected at least PING + DATA frames, got %+v", snap)
		}
		if snap[0].typ != http2.FramePing || snap[0].flags.Has(http2.FlagPingAck) {
			t.Fatalf("expected first post-silence frame to be non-ACK PING, got %+v", snap[0])
		}
		if snap[1].typ != http2.FrameData {
			t.Fatalf("expected DATA frame immediately following prefacePing, got %+v", snap[1])
		}
	})

	t.Run("HungPeerClosesStreamAfterHungInterval", func(t *testing.T) {
		runtime.GC()
		baseG := runtime.NumGoroutine()
		sawPing := make(chan [8]byte, 1)

		cliConn, cleanup := startRawH2TestServer(t, func(conn net.Conn, fr *http2.Framer, bw *bufio.Writer) {
			for i := 0; i < 3; i++ {
				if _, err := fr.ReadFrame(); err != nil {
					return
				}
			}
			if err := sendRawH2Response200(fr, bw); err != nil {
				return
			}
			// Read frames and NEVER reply (simulating blackholed/hung network path).
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					return
				}
				if pf, ok := f.(*http2.PingFrame); ok && !pf.IsAck() {
					select {
					case sawPing <- pf.Data:
					default:
					}
				}
			}
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hdrs := buildClientRequestHeaders("hung-ping-psk", DefaultDialOptions())
		st, err := openChromeH2Stream(ctx, cliConn, "localhost", EndpointPath, hdrs, DefaultDialOptions())
		if err != nil {
			t.Fatalf("openChromeH2Stream: %v", err)
		}
		defer st.Close()

		// Wait > atRiskOfLoss, then Write() to trigger prefacePing.
		time.Sleep(90 * time.Millisecond)
		if _, err := st.Write([]byte("trigger-hung-ping")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		select {
		case <-sawPing:
		case <-time.After(1 * time.Second):
			t.Fatal("server never observed prefacePing")
		}

		// Peer never replies -> hungInterval (90ms) MUST automatically close stream and unblock Read!
		readDone := make(chan error, 1)
		go func() {
			buf := make([]byte, 16)
			_, rerr := st.Read(buf)
			readDone <- rerr
		}()
		select {
		case rerr := <-readDone:
			if rerr == nil {
				t.Fatal("expected Read to return error/EOF when hung stream closes")
			}
		case <-time.After(1 * time.Second):
			t.Fatal("P1-1a FAILURE: hung stream did not close after hungInterval!")
		}

		// Verify subsequent Write fails cleanly.
		if _, werr := st.Write([]byte("after-hung")); werr == nil {
			t.Fatal("expected Write on hung-closed stream to fail")
		}
		_ = st.Close()
		cleanup()
		time.Sleep(50 * time.Millisecond)
		runtime.GC()
		if delta := runtime.NumGoroutine() - baseG; delta > 4 {
			t.Fatalf("goroutine leak after hung prefacePing teardown: delta=%+d", delta)
		}
	})
}

// TestChromeH2SmallWindowUpdate5sHoldbackAndBulkImmediate verifies Chrome's 5 s small
// WINDOW_UPDATE buffering alongside immediate >= 256 KiB bulk refill (zero idle timers!).
func TestChromeH2SmallWindowUpdate5sHoldbackAndBulkImmediate(t *testing.T) {
	origRisk := chromeAtRiskOfLoss
	origHung := chromeHungInterval
	origWU := chromeMaxWindowUpdateDelay
	chromeAtRiskOfLoss = 10 * time.Second
	chromeHungInterval = 10 * time.Second
	chromeMaxWindowUpdateDelay = 120 * time.Millisecond
	t.Cleanup(func() {
		chromeAtRiskOfLoss = origRisk
		chromeHungInterval = origHung
		chromeMaxWindowUpdateDelay = origWU
	})

	var (
		mu       sync.Mutex
		wuFrames []recordedH2Frame
	)
	sendSmallCh := make(chan int, 1)
	sendBulkCh := make(chan int, 1)

	cliConn, cleanup := startRawH2TestServer(t, func(conn net.Conn, fr *http2.Framer, bw *bufio.Writer) {
		for i := 0; i < 3; i++ {
			if _, err := fr.ReadFrame(); err != nil {
				return
			}
		}
		if err := sendRawH2Response200(fr, bw); err != nil {
			return
		}

		srvStop := make(chan struct{})
		var srvWG sync.WaitGroup
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			for {
				select {
				case <-srvStop:
					return
				case n := <-sendSmallCh:
					_ = fr.WriteData(chromeStreamID, false, bytes.Repeat([]byte("S"), n))
					_ = bw.Flush()
				case n := <-sendBulkCh:
					rem := n
					for rem > 0 {
						chunk := 16384
						if chunk > rem {
							chunk = rem
						}
						_ = fr.WriteData(chromeStreamID, false, bytes.Repeat([]byte("B"), chunk))
						rem -= chunk
					}
					_ = bw.Flush()
				}
			}
		}()
		defer func() {
			close(srvStop)
			srvWG.Wait()
		}()

		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if wu, ok := f.(*http2.WindowUpdateFrame); ok {
				mu.Lock()
				wuFrames = append(wuFrames, recordedH2Frame{
					typ:      http2.FrameWindowUpdate,
					streamID: wu.StreamID,
					winInc:   wu.Increment,
					at:       time.Now(),
				})
				mu.Unlock()
			}
		}
	})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hdrs := buildClientRequestHeaders("wu-delay-psk", DefaultDialOptions())
	opts := DefaultDialOptions()
	opts.EnableDataPadding = false
	st, err := openChromeH2Stream(ctx, cliConn, "localhost", EndpointPath, hdrs, opts)
	if err != nil {
		t.Fatalf("openChromeH2Stream: %v", err)
	}
	defer st.Close()

	// 1. Server sends 8 KiB (< 256 KiB batch). Client reads it.
	const smallBytes = 8192
	sendSmallCh <- smallBytes
	buf := make([]byte, smallBytes)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull small: %v", err)
	}

	// Early Write() at 25ms (< 120ms delay) MUST NOT emit small WINDOW_UPDATE yet!
	time.Sleep(25 * time.Millisecond)
	if _, err := st.Write([]byte("early-write")); err != nil {
		t.Fatalf("early Write: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	earlyWUs := len(wuFrames)
	mu.Unlock()
	if earlyWUs != 0 {
		t.Fatalf("P1-1a VIOLATION: small WINDOW_UPDATE emitted too early (%d frames before delay elapsed)", earlyWUs)
	}

	// 2. Sleep past 120ms WITHOUT calling Read/Write -> MUST still emit ZERO idle WINDOW_UPDATEs!
	time.Sleep(110 * time.Millisecond)
	mu.Lock()
	idleWUs := len(wuFrames)
	mu.Unlock()
	if idleWUs != 0 {
		t.Fatalf("DPI-P0-1 VIOLATION: idle background WINDOW_UPDATE emitted without Read/Write (%d frames)", idleWUs)
	}

	// 3. Now call Write() after >= maxWindowUpdateDelay -> MUST piggyback WINDOW_UPDATE(0, 8192) & (1, 8192)!
	if _, err := st.Write([]byte("after-delay-flush")); err != nil {
		t.Fatalf("post-delay Write: %v", err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(wuFrames)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	afterDelay := append([]recordedH2Frame(nil), wuFrames...)
	wuFrames = nil
	mu.Unlock()
	if len(afterDelay) < 2 {
		t.Fatalf("expected 2 delayed WINDOW_UPDATE frames (stream 0 and 1), got %+v", afterDelay)
	}
	var gotConn, gotStrm uint32
	for _, f := range afterDelay {
		if f.streamID == 0 {
			gotConn += f.winInc
		} else if f.streamID == chromeStreamID {
			gotStrm += f.winInc
		}
	}
	if gotConn != smallBytes || gotStrm != smallBytes {
		t.Fatalf("delayed WINDOW_UPDATE mismatch: conn=%d strm=%d want=%d", gotConn, gotStrm, smallBytes)
	}

	// 4. Bulk download (>= 256 KiB): MUST trigger IMMEDIATE WINDOW_UPDATE without waiting for delay!
	const bulkBytes = 280 * 1024
	startBulk := time.Now()
	sendBulkCh <- bulkBytes
	bulkBuf := make([]byte, bulkBytes)
	if _, err := io.ReadFull(st, bulkBuf); err != nil {
		t.Fatalf("ReadFull bulk: %v", err)
	}
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(wuFrames)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	elapsed := time.Since(startBulk)
	mu.Lock()
	bulkWUs := append([]recordedH2Frame(nil), wuFrames...)
	mu.Unlock()
	if len(bulkWUs) < 2 {
		t.Fatalf("expected immediate bulk WINDOW_UPDATEs, got %+v", bulkWUs)
	}
	if elapsed >= chromeMaxWindowUpdateDelay {
		t.Fatalf("bulk WINDOW_UPDATE stalled until delay (%v >= %v)", elapsed, chromeMaxWindowUpdateDelay)
	}
}
