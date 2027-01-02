package xhttp_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/h2connect"
)

type wireAuditConn struct {
	net.Conn
	closing      atomic.Bool
	mu           sync.Mutex
	writes       [][]byte
	preCloseRaw  []byte
	postCloseRaw []byte
	postCloseCnt int
}

func (c *wireAuditConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	if c.closing.Load() {
		c.postCloseRaw = append(c.postCloseRaw, cp...)
		c.postCloseCnt++
	} else {
		c.writes = append(c.writes, cp)
		c.preCloseRaw = append(c.preCloseRaw, cp...)
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *wireAuditConn) snapshot() (writes [][]byte, preClose, postClose []byte, postCnt int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	writes = make([][]byte, len(c.writes))
	copy(writes, c.writes)
	return writes, append([]byte(nil), c.preCloseRaw...), append([]byte(nil), c.postCloseRaw...), c.postCloseCnt
}

func parseTLSRecordLengths(raw []byte) (appDataLens []int, alertCount int) {
	for len(raw) >= 5 {
		recType := raw[0]
		recLen := int(raw[3])<<8 | int(raw[4])
		if 5+recLen > len(raw) {
			break
		}
		if recType == 0x17 {
			appDataLens = append(appDataLens, recLen)
		} else if recType == 0x15 {
			alertCount++
		}
		raw = raw[5+recLen:]
	}
	return appDataLens, alertCount
}

// TestXHTTPDynamicRecordSizingDisabledAndZeroCloseNotify verifies P0-2a and P0-2b on Helix-XHTTP:
//  1. DynamicRecordSizingDisabled: true emits full-sized TLS 1.3 records (> 4000 B) inside the
//     first 128 KiB (eliminating Go's 1186*k+17 stair-step record-sizing fingerprint!).
//  2. WrapNoCloseNotify emits ZERO bytes / ZERO TLS alert records (0x15 or encrypted 0x17) on Close().
func TestXHTTPDynamicRecordSizingDisabledAndZeroCloseNotify(t *testing.T) {
	const psk = "p0-2-xhttp-record-sizing-closenotify-psk"
	xsrv := NewServer(psk, ServerOptions{BasePath: DefaultBasePath}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer xsrv.Close()

	ts := httptest.NewUnstartedServer(xsrv)
	ts.EnableHTTP2 = true
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	defer ts.Close()

	var (
		mu       sync.Mutex
		recConns []*wireAuditConn
	)
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	st, err := Dial(ctx, DialOptions{
		BasePath:           DefaultBasePath,
		UploadHost:         strings.TrimPrefix(ts.URL, "https://"),
		SNI:                "edge.record-test.example",
		PSK:                psk,
		InsecureSkipVerify: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			raw, derr := dialer.DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			rc := &wireAuditConn{Conn: raw}
			mu.Lock()
			recConns = append(recConns, rc)
			mu.Unlock()
			return rc, nil
		},
	})
	if err != nil {
		t.Fatalf("xhttp.Dial: %v", err)
	}

	// Send 32 KiB (< 128 KiB Go dynamic-sizing boost threshold!).
	// With DynamicRecordSizingDisabled: true, uTLS emits records >> 1203B (up to 16401B).
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	wErr := make(chan error, 1)
	go func() {
		_, err := st.Write(payload)
		wErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		_ = st.Close()
		t.Fatalf("ReadFull: %v", err)
	}
	if err := <-wErr; err != nil {
		_ = st.Close()
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		_ = st.Close()
		t.Fatal("payload mismatch")
	}

	// Arm post-close recording on ALL dialed TCP sockets before closing clientStream!
	mu.Lock()
	connsSnap := append([]*wireAuditConn(nil), recConns...)
	mu.Unlock()
	if len(connsSnap) < 2 {
		t.Fatalf("expected >= 2 dialed TCP conns (down + up), got %d", len(connsSnap))
	}
	for _, rc := range connsSnap {
		rc.closing.Store(true)
	}
	_ = st.Close()
	time.Sleep(40 * time.Millisecond)

	maxAppRecord := 0
	for i, rc := range connsSnap {
		_, preRaw, postRaw, postCnt := rc.snapshot()
		appLens, preAlerts := parseTLSRecordLengths(preRaw)
		for _, l := range appLens {
			if l > maxAppRecord {
				maxAppRecord = l
			}
		}
		if preAlerts != 0 {
			t.Fatalf("conn[%d] emitted unexpected plaintext 0x15 TLS alerts before close: %d", i, preAlerts)
		}
		// Note: HTTP/2 RST_STREAM on downConn may happen BEFORE conn.Close() during resp.Body.Close();
		// verify zero raw 0x15 alerts, and test isolated Close() directly below for strict 0-byte check.
		_, postAlerts := parseTLSRecordLengths(postRaw)
		if postAlerts != 0 {
			t.Fatalf("P0-2b VIOLATION: conn[%d] emitted %d raw 0x15 TLS alert records on Close() (%d writes)", i, postAlerts, postCnt)
		}
	}
	if maxAppRecord <= 4000 {
		t.Fatalf("P0-2a REGRESSION: max TLS 1.3 app record length was %d B (<= 4000 B); DynamicRecordSizingDisabled appears disabled!", maxAppRecord)
	}

	// Strict isolated Close() wire-bytes check directly on makeChromeUTLSHTTPClient's tracked WrapNoCloseNotify conn:
	var isolatedRec *wireAuditConn
	cli, closeCli := makeChromeUTLSHTTPClient(DialOptions{
		InsecureSkipVerify: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			raw, derr := dialer.DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			isolatedRec = &wireAuditConn{Conn: raw}
			return isolatedRec, nil
		},
	}, "edge.record-test.example")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/", nil)
	resp, err := cli.Do(req)
	if err != nil {
		closeCli()
		t.Fatalf("isolated GET: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// All streams are now finished; closing transport tears down the idle uTLS conn directly.
	// With WrapNoCloseNotify, ZERO bytes (0 alertCloseNotify records) may be written to TCP!
	isolatedRec.closing.Store(true)
	closeCli()
	_, _, isoPost, isoPostCnt := isolatedRec.snapshot()
	if len(isoPost) != 0 || isoPostCnt != 0 {
		t.Fatalf("P0-2b VIOLATION: xhttp idle uTLS Close() wrote %d bytes (%d writes, %x) — CloseNotify leaked!",
			len(isoPost), isoPostCnt, isoPost)
	}
}

// TestXHTTPChromeH2WireFingerprintAndMultiplexing proves P1-1b raw-wire Chrome 133 parity & multiplexing:
//  1. Write #0 is exact 70 B plaintext (87 B TLS 1.3 record): Preface + SETTINGS + WINDOW_UPDATE(15663105).
//  2. SETTINGS matches Chrome 133 exactly: 1:65536; 2:0; 4:6291456; 6:262144.
//  3. Stream 0 WINDOW_UPDATE is exactly 15663105.
//  4. Pseudo-header order is m,a,s,p (:method, :authority, :scheme, :path) on both GET and POST.
//  5. Concurrent long-lived streaming GET + 5 parallel POSTs multiplex over ONE pooled H2 connection.
func TestXHTTPChromeH2WireFingerprintAndMultiplexing(t *testing.T) {
	streamGate := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/s/stream", func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("CHUNK-1:"))
		fl.Flush()
		<-streamGate
		_, _ = w.Write([]byte("CHUNK-2"))
		fl.Flush()
	})
	mux.HandleFunc("/u/post", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"len":%d,"echo":%q}`, len(body), string(body))
	})

	ts := httptest.NewUnstartedServer(mux)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	var (
		dialCount atomic.Int32
		tapMu     sync.Mutex
		tap       *wireAuditConn
	)
	rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		dialCount.Add(1)
		c, err := (&tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		}}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, "", err
		}
		w := &wireAuditConn{Conn: c}
		tapMu.Lock()
		tap = w
		tapMu.Unlock()
		return w, c.(*tls.Conn).ConnectionState().NegotiatedProtocol, nil
	})
	defer rt.CloseAll()

	cli := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	// 1. Open long-lived streaming GET first (populates pooled H2 connection).
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/s/stream?p=abcdef", nil)
	getReq.Host = "cdn.chrome-parity.example"
	getReq.Header.Set("User-Agent", "Chrome/133.0.0.0")
	getReq.Header.Set("Accept", "*/*")
	getResp, err := cli.Do(getReq)
	if err != nil {
		t.Fatalf("GET /s/stream: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.Proto != "HTTP/2.0" || getResp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected GET response: proto=%s status=%d", getResp.Proto, getResp.StatusCode)
	}
	chunk1 := make([]byte, len("CHUNK-1:"))
	if _, err := io.ReadFull(getResp.Body, chunk1); err != nil || string(chunk1) != "CHUNK-1:" {
		t.Fatalf("streaming chunk1 failed: err=%v got=%q", err, chunk1)
	}

	// 2. While GET is STILL open & streaming, fire 5 concurrent POSTs on the SAME pooled H2 conn!
	var wg sync.WaitGroup
	errCh := make(chan error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			msg := fmt.Sprintf("post-payload-%d", idx)
			pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/u/post?seq="+fmt.Sprint(idx), strings.NewReader(msg))
			pReq.Host = "cdn.chrome-parity.example"
			pReq.Header.Set("Content-Type", "application/octet-stream")
			pReq.Header.Set("Authorization", "Bearer tok")
			pResp, perr := cli.Do(pReq)
			if perr != nil {
				errCh <- perr
				return
			}
			b, _ := io.ReadAll(pResp.Body)
			_ = pResp.Body.Close()
			if pResp.StatusCode != http.StatusOK || !strings.Contains(string(b), msg) {
				errCh <- fmt.Errorf("post %d mismatch: status=%d body=%q", idx, pResp.StatusCode, string(b))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent multiplexed POST failed: %v", e)
	}

	// Finish long-lived GET stream cleanly.
	close(streamGate)
	chunk2, err := io.ReadAll(getResp.Body)
	if err != nil || string(chunk2) != "CHUNK-2" {
		t.Fatalf("streaming chunk2 mismatch: err=%v got=%q", err, chunk2)
	}
	_ = getResp.Body.Close()

	if gotDials := dialCount.Load(); gotDials != 1 {
		t.Fatalf("expected true HTTP/2 multiplexing over 1 pooled connection, got %d dials", gotDials)
	}

	// 3. Parse exact plaintext HTTP/2 frames on the wire!
	tapMu.Lock()
	writes, rawWire, _, _ := tap.snapshot()
	tapMu.Unlock()

	if len(writes) < 2 {
		t.Fatalf("expected separate preface and HEADERS writes, got %d writes", len(writes))
	}
	// Preface (24B) + SETTINGS (9+24=33B) + WINDOW_UPDATE (13B) = exact 70B plaintext (87B TLS 1.3 record)!
	if len(writes[0]) != 70 {
		t.Fatalf("DPI-P0-8 REGRESSION: xhttp H2 first write = %d B (want exact 70 B -> 87 B TLS 1.3 record)", len(writes[0]))
	}
	if !bytes.HasPrefix(rawWire, []byte(http2.ClientPreface)) {
		t.Fatal("missing HTTP/2 client preface")
	}

	fr := http2.NewFramer(io.Discard, bytes.NewReader(rawWire[len(http2.ClientPreface):]))
	fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)

	var (
		gotSettings   []http2.Setting
		gotConnWinUpd uint32
		pseudoOrders  [][]string
	)
	for {
		f, rerr := fr.ReadFrame()
		if rerr != nil {
			break
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() && len(gotSettings) == 0 {
				_ = v.ForeachSetting(func(s http2.Setting) error {
					gotSettings = append(gotSettings, s)
					return nil
				})
			}
		case *http2.WindowUpdateFrame:
			if v.StreamID == 0 && gotConnWinUpd == 0 {
				gotConnWinUpd = v.Increment
			}
		case *http2.MetaHeadersFrame:
			var pOrd []string
			for _, hf := range v.Fields {
				if strings.HasPrefix(hf.Name, ":") {
					pOrd = append(pOrd, hf.Name)
				}
			}
			pseudoOrders = append(pseudoOrders, pOrd)
		}
	}

	wantSettings := []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: 65536},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingInitialWindowSize, Val: 6291456},
		{ID: http2.SettingMaxHeaderListSize, Val: 262144},
	}
	if len(gotSettings) != len(wantSettings) {
		t.Fatalf("SETTINGS mismatch: got=%+v want=%+v", gotSettings, wantSettings)
	}
	for i := range wantSettings {
		if gotSettings[i] != wantSettings[i] {
			t.Fatalf("SETTINGS[%d] mismatch: got=%+v want=%+v", i, gotSettings[i], wantSettings[i])
		}
	}
	if gotConnWinUpd != 15663105 {
		t.Fatalf("WINDOW_UPDATE(0) = %d, want Chrome desktop 15663105", gotConnWinUpd)
	}
	if len(pseudoOrders) != 6 {
		t.Fatalf("expected 6 HEADERS frames (1 GET + 5 POST), got %d", len(pseudoOrders))
	}
	wantPseudo := ":method,:authority,:scheme,:path"
	for i, ord := range pseudoOrders {
		if strings.Join(ord, ",") != wantPseudo {
			t.Fatalf("stream[%d] pseudo-header order = %v, want %s", i, ord, wantPseudo)
		}
	}
}

// TestXHTTPChromeH2PrefacePingGoAwayDoNotReuseAndH1Fallback verifies:
//  1. prefacePing: 0 idle frames during silence, piggybacked PING on next HEADERS after silence,
//     and hung-connection auto-teardown if peer stays silent after PING.
//  2. GOAWAY + setDoNotReuse(): in-flight stream finishes while next request opens a fresh H2 conn.
//  3. Explicit ALPN "http/1.1" fallback works seamlessly on the already-dialed conn.
func TestXHTTPChromeH2PrefacePingGoAwayDoNotReuseAndH1Fallback(t *testing.T) {
	origRisk := xhttpChromeAtRiskOfLoss
	origHung := xhttpChromeHungInterval
	origWU := xhttpChromeMaxWindowUpdateDelay
	xhttpChromeAtRiskOfLoss = 70 * time.Millisecond
	xhttpChromeHungInterval = 90 * time.Millisecond
	xhttpChromeMaxWindowUpdateDelay = 120 * time.Millisecond
	t.Cleanup(func() {
		xhttpChromeAtRiskOfLoss = origRisk
		xhttpChromeHungInterval = origHung
		xhttpChromeMaxWindowUpdateDelay = origWU
	})

	t.Run("PrefacePingZeroIdlePiggybackAndHungTeardown", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var (
			mu          sync.Mutex
			pingCount   int
			idleSawAny  atomic.Bool
			checkIdle   atomic.Bool
			dropReplies atomic.Bool
		)
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					bw := bufio.NewWriter(conn)
					preface := make([]byte, len(http2.ClientPreface))
					if _, rerr := io.ReadFull(br, preface); rerr != nil {
						return
					}
					fr := http2.NewFramer(bw, br)
					fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
					_ = fr.WriteSettings()
					_ = bw.Flush()

					for {
						f, rerr := fr.ReadFrame()
						if rerr != nil {
							return
						}
						if sf, ok := f.(*http2.SettingsFrame); ok && sf.IsAck() {
							continue
						}
						if checkIdle.Load() {
							idleSawAny.Store(true)
						}
						switch v := f.(type) {
						case *http2.PingFrame:
							if !v.IsAck() {
								mu.Lock()
								pingCount++
								mu.Unlock()
								if !dropReplies.Load() {
									_ = fr.WritePing(true, v.Data)
									_ = bw.Flush()
								}
							}
						case *http2.MetaHeadersFrame:
							if dropReplies.Load() {
								continue // hung peer: stay silent so hungInterval closes conn!
							}
							var hbuf bytes.Buffer
							enc := hpack.NewEncoder(&hbuf)
							_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
							_ = fr.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      v.StreamID,
								BlockFragment: hbuf.Bytes(),
								EndHeaders:    true,
								EndStream:     true,
							})
							_ = bw.Flush()
						}
					}
				}(c)
			}
		}()

		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer rt.CloseAll()
		cli := &http.Client{Transport: rt, Timeout: 3 * time.Second}

		// Request #1 establishes pooled H2 conn.
		resp1, err := cli.Get("https://" + ln.Addr().String() + "/one")
		if err != nil {
			t.Fatalf("req1: %v", err)
		}
		_ = resp1.Body.Close()

		// Sit idle for 200ms (> 2x atRiskOfLoss + hungInterval): ZERO idle packets!
		checkIdle.Store(true)
		time.Sleep(200 * time.Millisecond)
		checkIdle.Store(false)
		if idleSawAny.Load() {
			t.Fatal("DPI-P0-1 VIOLATION: xhttp H2 client sent frame during idle silence")
		}

		// Request #2 after silence -> MUST piggyback PING on HEADERS!
		resp2, err := cli.Get("https://" + ln.Addr().String() + "/two")
		if err != nil {
			t.Fatalf("req2: %v", err)
		}
		_ = resp2.Body.Close()
		mu.Lock()
		p1 := pingCount
		mu.Unlock()
		if p1 != 1 {
			t.Fatalf("expected exactly 1 piggybacked prefacePing on req2, got %d", p1)
		}

		// Wait > atRiskOfLoss, make peer blackhole all replies, send Request #3 -> MUST fail via hungInterval!
		dropReplies.Store(true)
		time.Sleep(90 * time.Millisecond)
		start := time.Now()
		resp3, err := cli.Get("https://" + ln.Addr().String() + "/three-hung")
		if err == nil {
			_ = resp3.Body.Close()
			t.Fatal("expected hung request to fail after prefacePing hungInterval")
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("hung connection took too long to abort: %v", elapsed)
		}
	})

	t.Run("GoAwaySetDoNotReuseRotatesToFreshConn", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var srvConnNum atomic.Int32
		stream1Finish := make(chan struct{})
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				connID := srvConnNum.Add(1)
				go func(conn net.Conn, cid int32) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					bw := bufio.NewWriter(conn)
					preface := make([]byte, len(http2.ClientPreface))
					if _, rerr := io.ReadFull(br, preface); rerr != nil {
						return
					}
					fr := http2.NewFramer(bw, br)
					fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
					_ = fr.WriteSettings()
					_ = bw.Flush()

					for {
						f, rerr := fr.ReadFrame()
						if rerr != nil {
							return
						}
						mh, ok := f.(*http2.MetaHeadersFrame)
						if !ok {
							continue
						}
						var hbuf bytes.Buffer
						enc := hpack.NewEncoder(&hbuf)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
						_ = enc.WriteField(hpack.HeaderField{Name: "x-conn-id", Value: fmt.Sprint(cid)})
						if cid == 1 && mh.StreamID == 1 {
							// Send 200 OK headers (no END_STREAM yet) + GOAWAY(LastStreamID=1)!
							_ = fr.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      1,
								BlockFragment: hbuf.Bytes(),
								EndHeaders:    true,
								EndStream:     false,
							})
							_ = fr.WriteGoAway(1, http2.ErrCodeNo, nil)
							_ = bw.Flush()
							<-stream1Finish
							_ = fr.WriteData(1, true, []byte("from-conn-1"))
							_ = bw.Flush()
						} else {
							_ = fr.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      mh.StreamID,
								BlockFragment: hbuf.Bytes(),
								EndHeaders:    true,
								EndStream:     false,
							})
							_ = fr.WriteData(mh.StreamID, true, []byte(fmt.Sprintf("from-conn-%d", cid)))
							_ = bw.Flush()
						}
					}
				}(c, connID)
			}
		}()

		var dials atomic.Int32
		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			dials.Add(1)
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer rt.CloseAll()
		cli := &http.Client{Transport: rt, Timeout: 3 * time.Second}

		resp1, err := cli.Get("https://" + ln.Addr().String() + "/s1")
		if err != nil {
			t.Fatalf("req1: %v", err)
		}
		if resp1.Header.Get("X-Conn-Id") != "1" {
			t.Fatalf("req1 expected conn 1, got %q", resp1.Header.Get("X-Conn-Id"))
		}
		// Give readLoop a moment to process GOAWAY(LastStreamID=1) -> setDoNotReuse().
		time.Sleep(40 * time.Millisecond)

		// Request #2 MUST bypass dying conn 1 and open fresh conn 2 immediately!
		resp2, err := cli.Get("https://" + ln.Addr().String() + "/s2")
		if err != nil {
			_ = resp1.Body.Close()
			t.Fatalf("req2 after GOAWAY: %v", err)
		}
		b2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.Header.Get("X-Conn-Id") != "2" || string(b2) != "from-conn-2" {
			_ = resp1.Body.Close()
			t.Fatalf("expected req2 on fresh conn 2, got hdr=%q body=%q", resp2.Header.Get("X-Conn-Id"), string(b2))
		}

		// Meanwhile in-flight stream 1 on conn 1 MUST STILL finish cleanly!
		close(stream1Finish)
		b1, err := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if err != nil || string(b1) != "from-conn-1" {
			t.Fatalf("in-flight stream 1 broken by GOAWAY: err=%v body=%q", err, string(b1))
		}
		if dials.Load() != 2 {
			t.Fatalf("expected exactly 2 dials, got %d", dials.Load())
		}
	})

	t.Run("SmallWindowUpdate5sHoldbackAndBulkImmediate", func(t *testing.T) {
		prevRisk := xhttpChromeAtRiskOfLoss
		prevDelay := xhttpChromeMaxWindowUpdateDelay
		xhttpChromeAtRiskOfLoss = 10 * time.Second
		xhttpChromeMaxWindowUpdateDelay = 120 * time.Millisecond
		defer func() {
			xhttpChromeAtRiskOfLoss = prevRisk
			xhttpChromeMaxWindowUpdateDelay = prevDelay
		}()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var (
			wuMu     sync.Mutex
			wuFrames []struct {
				sid uint32
				inc uint32
			}
		)
		sendBulkCh := make(chan struct{}, 1)
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReaderSize(c, 64*1024)
			bw := bufio.NewWriterSize(c, 64*1024)
			preface := make([]byte, len(http2.ClientPreface))
			if _, rerr := io.ReadFull(br, preface); rerr != nil {
				return
			}
			fr := http2.NewFramer(bw, br)
			fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
			var wMu sync.Mutex
			wMu.Lock()
			_ = fr.WriteSettings()
			_ = bw.Flush()
			wMu.Unlock()

			// Skip initial SETTINGS + initial 15663105 WINDOW_UPDATE
			sawInitialWU := false
			stopSender := make(chan struct{})
			var senderWG sync.WaitGroup
			defer func() {
				close(stopSender)
				senderWG.Wait()
			}()

			for {
				f, rerr := fr.ReadFrame()
				if rerr != nil {
					return
				}
				switch v := f.(type) {
				case *http2.WindowUpdateFrame:
					if !sawInitialWU && v.StreamID == 0 && v.Increment == h2connect.ChromeConnWindowUpdate {
						sawInitialWU = true
						continue
					}
					wuMu.Lock()
					wuFrames = append(wuFrames, struct {
						sid uint32
						inc uint32
					}{sid: v.StreamID, inc: v.Increment})
					wuMu.Unlock()
				case *http2.MetaHeadersFrame:
					var hbuf bytes.Buffer
					enc := hpack.NewEncoder(&hbuf)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
					if v.StreamID == 1 {
						wMu.Lock()
						_ = fr.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      1,
							BlockFragment: hbuf.Bytes(),
							EndHeaders:    true,
							EndStream:     false,
						})
						_ = fr.WriteData(1, false, bytes.Repeat([]byte("A"), 8192))
						_ = bw.Flush()
						wMu.Unlock()

						senderWG.Add(1)
						go func() {
							defer senderWG.Done()
							select {
							case <-stopSender:
								return
							case <-sendBulkCh:
								wMu.Lock()
								rem := 280 * 1024
								for rem > 0 {
									sz := 16384
									if sz > rem {
										sz = rem
									}
									_ = fr.WriteData(1, false, bytes.Repeat([]byte("B"), sz))
									rem -= sz
								}
								_ = bw.Flush()
								wMu.Unlock()
							}
						}()
					} else {
						wMu.Lock()
						_ = fr.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      v.StreamID,
							BlockFragment: hbuf.Bytes(),
							EndHeaders:    true,
							EndStream:     true,
						})
						_ = bw.Flush()
						wMu.Unlock()
					}
				}
			}
		}()

		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer func() {
			rt.CloseAll()
			<-srvDone
		}()
		cli := &http.Client{Transport: rt, Timeout: 5 * time.Second}

		resp1, err := cli.Get("https://" + ln.Addr().String() + "/s/wu")
		if err != nil {
			t.Fatalf("GET /s/wu: %v", err)
		}
		defer resp1.Body.Close()

		// Read 8 KiB (< 256 KiB): MUST be buffered without emitting immediate WINDOW_UPDATE!
		small := make([]byte, 8192)
		if _, err := io.ReadFull(resp1.Body, small); err != nil {
			t.Fatalf("ReadFull 8KiB: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
		wuMu.Lock()
		early := len(wuFrames)
		wuMu.Unlock()
		if early != 0 {
			t.Fatalf("P1-1b VIOLATION: small WINDOW_UPDATE emitted before 5s delay (%d frames)", early)
		}

		// Sleep past delay with zero Read/Write -> still ZERO idle background WINDOW_UPDATE!
		time.Sleep(110 * time.Millisecond)
		wuMu.Lock()
		idle := len(wuFrames)
		wuMu.Unlock()
		if idle != 0 {
			t.Fatalf("DPI-P0-1 VIOLATION: idle background WINDOW_UPDATE emitted (%d frames)", idle)
		}

		// Trigger another request on the SAME pooled H2 conn -> piggybacks aged WINDOW_UPDATEs!
		resp2, err := cli.Get("https://" + ln.Addr().String() + "/u/trigger")
		if err != nil {
			t.Fatalf("GET /u/trigger: %v", err)
		}
		_ = resp2.Body.Close()

		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			wuMu.Lock()
			n := len(wuFrames)
			wuMu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		wuMu.Lock()
		gotDelayed := append([]struct {
			sid uint32
			inc uint32
		}(nil), wuFrames...)
		wuFrames = nil
		wuMu.Unlock()
		var cSum, sSum uint32
		for _, f := range gotDelayed {
			if f.sid == 0 {
				cSum += f.inc
			} else if f.sid == 1 {
				sSum += f.inc
			}
		}
		if cSum != 8192 || sSum != 8192 {
			t.Fatalf("expected delayed WINDOW_UPDATE(0, 8192) and (1, 8192), got conn=%d strm=%d frames=%+v", cSum, sSum, gotDelayed)
		}

		// Bulk >= 256 KiB download MUST refill immediately (< delay)!
		startBulk := time.Now()
		sendBulkCh <- struct{}{}
		bulk := make([]byte, 280*1024)
		if _, err := io.ReadFull(resp1.Body, bulk); err != nil {
			t.Fatalf("ReadFull bulk: %v", err)
		}
		deadline = time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			wuMu.Lock()
			n := len(wuFrames)
			wuMu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if elapsed := time.Since(startBulk); elapsed >= xhttpChromeMaxWindowUpdateDelay {
			t.Fatalf("bulk WINDOW_UPDATE stalled until delay (%v >= %v)", elapsed, xhttpChromeMaxWindowUpdateDelay)
		}
	})

	t.Run("ExplicitHTTP11ALPNFallback", func(t *testing.T) {
		// Server explicitly disables HTTP/2 -> negotiates ALPN "http/1.1"
		tsH1 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Proto", r.Proto)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "h1-fallback-ok")
		}))
		tsH1.EnableHTTP2 = false
		tsH1.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
		tsH1.StartTLS()
		defer tsH1.Close()

		cli, closeCli := makeChromeUTLSHTTPClient(DialOptions{InsecureSkipVerify: true}, "localhost")
		defer closeCli()

		resp, err := cli.Get(tsH1.URL + "/fallback")
		if err != nil {
			t.Fatalf("HTTP/1.1 ALPN fallback failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "h1-fallback-ok" || resp.Header.Get("X-Proto") != "HTTP/1.1" {
			t.Fatalf("unexpected H1 fallback result: status=%d proto=%q body=%q", resp.StatusCode, resp.Header.Get("X-Proto"), string(body))
		}
	})
}

// TestXHTTPChromeH2ZeroGoroutineLeaksOnCloseAndXMUXRotation ensures zero goroutine or timer
// leaks after multiple full XHTTP sessions, xmux rotation, and abrupt teardown.
func TestXHTTPChromeH2ZeroGoroutineLeaksOnCloseAndXMUXRotation(t *testing.T) {
	runtime.GC()
	baseG := runtime.NumGoroutine()

	const psk = "p1-1b-leak-check-psk-0123456789"
	xsrv := NewServer(psk, ServerOptions{
		BasePath:    DefaultBasePath,
		SessionIdle: 2 * time.Second,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})

	ts := httptest.NewUnstartedServer(xsrv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	host := strings.TrimPrefix(ts.URL, "https://")

	for round := 0; round < 3; round++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, err := Dial(ctx, DialOptions{
			BasePath:           DefaultBasePath,
			UploadHost:         host,
			SNI:                "edge.leak.example",
			PSK:                psk,
			InsecureSkipVerify: true,
		})
		cancel()
		if err != nil {
			t.Fatalf("round %d Dial: %v", round, err)
		}

		// Force xmux upload client rotation mid-session!
		cs := st.(*clientStream)
		cs.xmuxMu.Lock()
		cs.xmuxReqs = defaultXMUXMaxReqs - 1
		cs.xmuxMu.Unlock()

		msg := bytes.Repeat([]byte("L"), 8192)
		wErr := make(chan error, 1)
		go func() {
			_, err := st.Write(msg)
			wErr <- err
		}()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil {
			_ = st.Close()
			t.Fatalf("round %d ReadFull: %v", round, err)
		}
		if err := <-wErr; err != nil {
			_ = st.Close()
			t.Fatalf("round %d Write: %v", round, err)
		}
		_ = st.Close()
	}

	_ = xsrv.Close()
	ts.Close()

	deadline := time.Now().Add(2 * time.Second)
	var afterG int
	for time.Now().Before(deadline) {
		runtime.GC()
		afterG = runtime.NumGoroutine()
		if afterG-baseG <= 4 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if delta := afterG - baseG; delta > 4 {
		t.Fatalf("goroutine leak detected after Chrome H2 XHTTP sessions + xmux rotation: base=%d after=%d (delta=%+d)",
			baseG, afterG, delta)
	}
}

func TestXHTTPChromeH2AuditHardeningMF4ToMF7(t *testing.T) {
	t.Run("MF4_ConcurrentRequestsStrictlyAscendingStreamIDs", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var outOfOrder atomic.Bool
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			bw := bufio.NewWriter(c)
			preface := make([]byte, len(http2.ClientPreface))
			if _, rerr := io.ReadFull(br, preface); rerr != nil {
				return
			}
			fr := http2.NewFramer(bw, br)
			fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
			_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100})
			_ = bw.Flush()

			var lastSID uint32
			for {
				f, rerr := fr.ReadFrame()
				if rerr != nil {
					return
				}
				mh, ok := f.(*http2.MetaHeadersFrame)
				if !ok {
					continue
				}
				if mh.StreamID <= lastSID {
					outOfOrder.Store(true)
				}
				lastSID = mh.StreamID
				var hbuf bytes.Buffer
				enc := hpack.NewEncoder(&hbuf)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      mh.StreamID,
					BlockFragment: hbuf.Bytes(),
					EndHeaders:    true,
					EndStream:     true,
				})
				_ = bw.Flush()
			}
		}()

		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer rt.CloseAll()
		cli := &http.Client{Transport: rt, Timeout: 5 * time.Second}

		// Warm single connection first so all 24 goroutines multiplex on the SAME conn.
		warm, err := cli.Get("https://" + ln.Addr().String() + "/warm")
		if err != nil {
			t.Fatalf("warm GET: %v", err)
		}
		_ = warm.Body.Close()

		var wg sync.WaitGroup
		errCh := make(chan error, 24)
		for i := 0; i < 24; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				resp, rerr := cli.Get(fmt.Sprintf("https://%s/p/%d", ln.Addr().String(), idx))
				if rerr != nil {
					errCh <- rerr
					return
				}
				_ = resp.Body.Close()
			}(i)
		}
		wg.Wait()
		close(errCh)
		for rerr := range errCh {
			t.Fatalf("concurrent GET failed: %v", rerr)
		}
		if outOfOrder.Load() {
			t.Fatal("MF-4 regression: observed out-of-order HTTP/2 StreamID HEADERS on the wire")
		}
		rt.CloseAll()
		<-srvDone
	})

	t.Run("MF5_NonFinalRepeatedHeadersRejectedWithProtocolError", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		gotProtoRST := make(chan http2.ErrCode, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			bw := bufio.NewWriter(c)
			preface := make([]byte, len(http2.ClientPreface))
			if _, rerr := io.ReadFull(br, preface); rerr != nil {
				return
			}
			fr := http2.NewFramer(bw, br)
			fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
			_ = fr.WriteSettings()
			_ = bw.Flush()

			for {
				f, rerr := fr.ReadFrame()
				if rerr != nil {
					return
				}
				switch frIn := f.(type) {
				case *http2.MetaHeadersFrame:
					var hbuf bytes.Buffer
					enc := hpack.NewEncoder(&hbuf)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
					_ = fr.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      frIn.StreamID,
						BlockFragment: hbuf.Bytes(),
						EndHeaders:    true,
						EndStream:     false,
					})
					// Hostile second HEADERS frame WITHOUT END_STREAM!
					var hbuf2 bytes.Buffer
					enc2 := hpack.NewEncoder(&hbuf2)
					_ = enc2.WriteField(hpack.HeaderField{Name: "x-flood", Value: "boom"})
					_ = fr.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      frIn.StreamID,
						BlockFragment: hbuf2.Bytes(),
						EndHeaders:    true,
						EndStream:     false,
					})
					_ = bw.Flush()
				case *http2.RSTStreamFrame:
					select {
					case gotProtoRST <- frIn.ErrCode:
					default:
					}
					return
				}
			}
		}()

		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer rt.CloseAll()
		cli := &http.Client{Transport: rt, Timeout: 3 * time.Second}
		resp, err := cli.Get("https://" + ln.Addr().String() + "/dos")
		if err != nil {
			t.Fatalf("GET initial headers: %v", err)
		}
		_, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr == nil {
			t.Fatal("MF-5 regression: expected body read error after non-final repeated HEADERS")
		}
		select {
		case code := <-gotProtoRST:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("MF-5: got RST code %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("MF-5: server did not receive RST_STREAM(PROTOCOL_ERROR)")
		}
	})

	t.Run("MF7_BlockingPipeBodyCancelsCleanlyAndZeroMaxStreamsCloses", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvClosed := make(chan struct{})
		go func() {
			defer close(srvClosed)
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			bw := bufio.NewWriter(c)
			preface := make([]byte, len(http2.ClientPreface))
			if _, rerr := io.ReadFull(br, preface); rerr != nil {
				return
			}
			fr := http2.NewFramer(bw, br)
			fr.ReadMetaHeaders = hpack.NewDecoder(h2connect.ChromeHeaderTableSize, nil)
			_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 0})
			_ = bw.Flush()
			for {
				if _, rerr := fr.ReadFrame(); rerr != nil {
					return
				}
			}
		}()

		rt := newChromeH2RoundTripper(func(ctx context.Context, network, addr string) (net.Conn, string, error) {
			c, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
			return c, "h2", derr
		})
		defer rt.CloseAll()

		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/pipe", pr)
		start := time.Now()
		_, rerr := rt.RoundTrip(req)
		if rerr == nil {
			t.Fatal("expected canceled POST to fail")
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("MF-7 regression: RoundTrip hung on blocked io.Pipe body (%v)", elapsed)
		}
		select {
		case <-srvClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("MF-7 regression: idle conn after SETTINGS(MAX_CONCURRENT_STREAMS=0) did not close")
		}
	})
}
