package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/h2connect"
)

func buildTestDNSQuery(txid uint16, qname string, qtype uint16) []byte {
	var b []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	hdr[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	b = append(b, hdr...)
	for _, lbl := range strings.Split(qname, ".") {
		if lbl == "" {
			continue
		}
		b = append(b, byte(len(lbl)))
		b = append(b, []byte(lbl)...)
	}
	b = append(b, 0x00)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qtype)
	binary.BigEndian.PutUint16(qt[2:4], 1) // IN
	b = append(b, qt[:]...)
	return b
}

func buildTestDNSResponse(query []byte, rcode byte, tc bool, ttls []uint32) []byte {
	resp := append([]byte(nil), query...)
	resp[2] = 0x81 // QR=1, RD=1
	if tc {
		resp[2] |= 0x02 // TC=1
	}
	resp[3] = 0x80 | (rcode & 0x0F)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(ttls)))
	for _, ttl := range ttls {
		// Pointer to QNAME at offset 12 (0xC00C)
		var rr [16]byte
		rr[0] = 0xC0
		rr[1] = 0x0C
		binary.BigEndian.PutUint16(rr[2:4], 1) // A
		binary.BigEndian.PutUint16(rr[4:6], 1) // IN
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4) // RDLENGTH=4
		rr[12], rr[13], rr[14], rr[15] = 93, 184, 216, 34
		resp = append(resp, rr[:]...)
	}
	return resp
}

func TestDNSCacheLowercaseTTLAndTC1(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cache := newDNSCache()
	cache.nowFn = func() time.Time { return now }

	// 1. Mixed-case QNAME normalization (DNS 0x20 randomization) + TXID rewrite.
	qMixed := buildTestDNSQuery(0x1111, "ExAmPlE.CoM", 1)
	rMixed := buildTestDNSResponse(qMixed, 0, false, []uint32{60})
	cache.put(qMixed, rMixed)

	qLower := buildTestDNSQuery(0x2222, "example.com", 1)
	got, hit := cache.get(qLower)
	if !hit {
		t.Fatalf("expected cache hit for lowercase QNAME matching mixed-case entry")
	}
	if binary.BigEndian.Uint16(got[:2]) != 0x2222 {
		t.Fatalf("expected rewritten TXID 0x2222, got 0x%04x", binary.BigEndian.Uint16(got[:2]))
	}
	// Real TTL = 60s
	now = now.Add(59 * time.Second)
	if _, hit := cache.get(qLower); !hit {
		t.Fatalf("expected cache hit at +59s for 60s TTL")
	}
	now = now.Add(2 * time.Second)
	if _, hit := cache.get(qLower); hit {
		t.Fatalf("expected cache miss after 60s TTL expired")
	}

	// 2. Min-TTL across multiple answers + clamping [15s..300s].
	qLow := buildTestDNSQuery(0x3333, "short-ttl.test", 1)
	cache.put(qLow, buildTestDNSResponse(qLow, 0, false, []uint32{5, 120}))
	now = now.Add(14 * time.Second)
	if _, hit := cache.get(qLow); !hit {
		t.Fatalf("expected 5s TTL to clamp up to 15s")
	}
	now = now.Add(2 * time.Second)
	if _, hit := cache.get(qLow); hit {
		t.Fatalf("expected clamped 15s TTL to expire at +16s")
	}

	qHigh := buildTestDNSQuery(0x4444, "long-ttl.test", 1)
	cache.put(qHigh, buildTestDNSResponse(qHigh, 0, false, []uint32{3600}))
	now = now.Add(299 * time.Second)
	if _, hit := cache.get(qHigh); !hit {
		t.Fatalf("expected 3600s TTL to clamp down to 300s (hit at +299s)")
	}
	now = now.Add(2 * time.Second)
	if _, hit := cache.get(qHigh); hit {
		t.Fatalf("expected clamped 300s TTL to expire at +301s")
	}

	// 3. Explicit TTL=0 must NOT be cached.
	qZero := buildTestDNSQuery(0x5555, "zero-ttl.test", 1)
	cache.put(qZero, buildTestDNSResponse(qZero, 0, false, []uint32{0}))
	if _, hit := cache.get(qZero); hit {
		t.Fatalf("TTL=0 response must not be cached")
	}

	// 4. TC=1 truncated responses must NEVER be cached (AUD-31).
	qTC := buildTestDNSQuery(0x6666, "truncated.test", 1)
	cache.put(qTC, buildTestDNSResponse(qTC, 0, true, []uint32{120}))
	if _, hit := cache.get(qTC); hit {
		t.Fatalf("TC=1 truncated DNS response must never be cached")
	}

	// 5. Non-NOERROR responses must NOT be cached.
	qErr := buildTestDNSQuery(0x7777, "servfail.test", 1)
	cache.put(qErr, buildTestDNSResponse(qErr, 2, false, []uint32{120}))
	if _, hit := cache.get(qErr); hit {
		t.Fatalf("SERVFAIL response must not be cached")
	}

	// 6. M-24: dnsCache.Clear() flushes all entries cleanly.
	qClr := buildTestDNSQuery(0x8888, "clearme.test", 1)
	cache.put(qClr, buildTestDNSResponse(qClr, 0, false, []uint32{120}))
	if _, hit := cache.get(qClr); !hit {
		t.Fatalf("expected cache hit before Clear()")
	}
	cache.Clear()
	if _, hit := cache.get(qClr); hit {
		t.Fatalf("expected cache miss after Clear()")
	}

	// 7. F-19: dnsCacheKey must reject malformed QNAME > 255 bytes.
	var hugeQ []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	hugeQ = append(hugeQ, hdr...)
	for i := 0; i < 6; i++ {
		hugeQ = append(hugeQ, 50)
		hugeQ = append(hugeQ, bytes.Repeat([]byte{'a'}, 50)...)
	}
	hugeQ = append(hugeQ, 0x00, 0x00, 0x01, 0x00, 0x01)
	if k := dnsCacheKey(hugeQ); k != "" {
		t.Fatalf("F-19 regression: dnsCacheKey accepted %d-byte QNAME", len(k))
	}
}

type hangingStream struct {
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	readDL   time.Time
	dlCh     chan struct{}
}

func newHangingStream() *hangingStream {
	return &hangingStream{
		closedCh: make(chan struct{}),
		dlCh:     make(chan struct{}, 1),
	}
}

func (h *hangingStream) Read(_ []byte) (int, error) {
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		dl := h.readDL
		h.mu.Unlock()

		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-h.closedCh:
				timer.Stop()
				return 0, io.ErrClosedPipe
			case <-h.dlCh:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		}
		select {
		case <-h.closedCh:
			return 0, io.ErrClosedPipe
		case <-h.dlCh:
		}
	}
}

func (h *hangingStream) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (h *hangingStream) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.closedCh)
	}
	h.mu.Unlock()
	return nil
}

func (h *hangingStream) SetDeadline(t time.Time) error {
	return h.SetReadDeadline(t)
}

func (h *hangingStream) SetReadDeadline(t time.Time) error {
	h.mu.Lock()
	h.readDL = t
	h.mu.Unlock()
	select {
	case h.dlCh <- struct{}{}:
	default:
	}
	return nil
}

func (h *hangingStream) SetWriteDeadline(_ time.Time) error { return nil }

func TestDNSMultiplexerTimeoutNoDeadlockAndFastReset(t *testing.T) {
	// Case A: Hung upstream read must time out strictly under 3s (tested at 450ms for speed + default check).
	if defaultDNSTimeout != 3*time.Second {
		t.Fatalf("expected defaultDNSTimeout=3s, got %v", defaultDNSTimeout)
	}
	tunnel := newPersistentDNSTunnel(func(_ string) (io.ReadWriteCloser, error) {
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53"}, 450*time.Millisecond)

	q := buildTestDNSQuery(0xABCD, "hang.example.com", 1)
	t0 := time.Now()
	_, err := tunnel.Query(q)
	elapsed := time.Since(t0)
	if err == nil {
		t.Fatalf("expected timeout error on hanging upstream")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("DNS query took too long (%v), expected < 2s", elapsed)
	}

	// Case B: Reset() while multiple concurrent queries are hanging MUST NOT deadlock and must return < 50ms!
	tunnel2 := newPersistentDNSTunnel(func(_ string) (io.ReadWriteCloser, error) {
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53"}, 3*time.Second)

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			_, qerr := tunnel2.Query(buildTestDNSQuery(0x1000+id, "stuck.test", 1))
			errs <- qerr
		}(uint16(i))
	}
	time.Sleep(80 * time.Millisecond)

	resetStart := time.Now()
	tunnel2.Reset()
	resetDur := time.Since(resetStart)
	if resetDur > 50*time.Millisecond {
		t.Fatalf("Reset() took %v while queries were hung (deadlock regression!)", resetDur)
	}

	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()
	select {
	case <-doneWait:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("in-flight DNS queries did not unwind promptly after Reset()")
	}
	close(errs)
	for qerr := range errs {
		if qerr == nil {
			t.Fatalf("expected error after Reset(), got nil")
		}
	}

	// Case C: Hanging DialTarget must also not deadlock Query or Reset!
	dialUnblock := make(chan struct{})
	defer close(dialUnblock)
	tunnel3 := newPersistentDNSTunnel(func(_ string) (io.ReadWriteCloser, error) {
		<-dialUnblock
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53"}, 300*time.Millisecond)

	tDial := time.Now()
	_, err = tunnel3.Query(q)
	if err == nil {
		t.Fatalf("expected error on hanging dial")
	}
	if time.Since(tDial) > 1500*time.Millisecond {
		t.Fatalf("hanging dial exceeded deadline: %v", time.Since(tDial))
	}
}

func TestDNSMultiplexerConcurrentOutOfOrderAndFallback(t *testing.T) {
	// Out-of-order RFC 7766 TCP multiplexing + duplicate caller TXIDs + jumbo >2048B EDNS0 payload!
	var dialCount atomic.Int32
	tunnel := newPersistentDNSTunnel(func(target string) (io.ReadWriteCloser, error) {
		if target == "1.1.1.1:53" {
			return newHangingStream(), nil // Primary hangs -> must fall back!
		}
		if target == "8.8.8.8:53" {
			return nil, errors.New("8.8.8.8 unreachable") // Secondary fails -> must fall back to 9.9.9.9!
		}
		dialCount.Add(1)
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var queued [][]byte
			var lenBuf [2]byte
			// Read batch and reply in reverse order to prove TXID demultiplexing works.
			for {
				if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				resp := buildTestDNSResponse(req, 0, false, []uint32{60})
				// Pad oversized response for jumbo query test (> 2048 B).
				if n > 2500 {
					resp = append(resp, bytes.Repeat([]byte{0x42}, 512)...)
				}
				queued = append(queued, resp)
				if len(queued) == 1 && n > 2500 {
					// Immediately send jumbo response
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
					copy(out[2:], resp)
					_, _ = c2.Write(out)
					queued = queued[:0]
					continue
				}
				if len(queued) == 4 {
					for i := len(queued) - 1; i >= 0; i-- {
						r := queued[i]
						out := make([]byte, 2+len(r))
						binary.BigEndian.PutUint16(out[:2], uint16(len(r)))
						copy(out[2:], r)
						_, _ = c2.Write(out)
					}
					queued = queued[:0]
				}
			}
		}()
		return c1, nil
	}, []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}, 2500*time.Millisecond)
	defer tunnel.Reset()

	// Test 1: Fallback 1.1.1.1 (hang) -> 8.8.8.8 (err) -> 9.9.9.9 (ok) with jumbo > 2048B query!
	jumboQuery := buildTestDNSQuery(0xBEEF, "jumbo-edns0.example.com", 16)
	jumboQuery = append(jumboQuery, bytes.Repeat([]byte{0x00}, 2600)...) // > 2048 B!
	t0 := time.Now()
	resp, err := tunnel.Query(jumboQuery)
	if err != nil {
		t.Fatalf("fallback jumbo DNS query failed: %v", err)
	}
	if time.Since(t0) >= 3*time.Second {
		t.Fatalf("fallback query took >= 3s: %v", time.Since(t0))
	}
	if len(resp) <= 2600 {
		t.Fatalf("expected jumbo DNS response > 2600B, got %dB", len(resp))
	}
	if binary.BigEndian.Uint16(resp[:2]) != 0xBEEF {
		t.Fatalf("TXID mismatch: got 0x%04x want 0xBEEF", binary.BigEndian.Uint16(resp[:2]))
	}

	// Test 2: 4 concurrent queries with IDENTICAL caller TXID 0x1234 answered out-of-order on single TCP conn!
	direct := newPersistentDNSTunnelContext(tunnel.dialFn, []string{"9.9.9.9:53"}, 2*time.Second)
	defer direct.Reset()

	var wg sync.WaitGroup
	domains := []string{"a.example.org", "b.example.org", "c.example.org", "d.example.org"}
	for _, dom := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			q := buildTestDNSQuery(0x1234, d, 1)
			r, qerr := direct.Query(q)
			if qerr != nil {
				t.Errorf("concurrent query %s failed: %v", d, qerr)
				return
			}
			if binary.BigEndian.Uint16(r[:2]) != 0x1234 {
				t.Errorf("query %s TXID mismatch: 0x%04x", d, binary.BigEndian.Uint16(r[:2]))
			}
			if !bytes.Contains(r, []byte(strings.Split(d, ".")[0])) {
				t.Errorf("query %s got cross-wired response!", d)
			}
		}(dom)
	}
	wg.Wait()
}

func makeShortTempSock(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ac")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestControlAPIUnixSocketPeerCredAndTokenAuth(t *testing.T) {
	sockPath := makeShortTempSock(t, "ctrl.sock")
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	ctrlLn, err := newControlUnixListener(sockPath, uint32(os.Getuid()))
	if err != nil {
		t.Fatalf("newControlUnixListener: %v", err)
	}
	defer ctrlLn.Close()

	var denyPeer atomic.Bool
	origVerify := ctrlLn.verifyPeer
	ctrlLn.verifyPeer = func(uc *net.UnixConn, uid uint32) error {
		if denyPeer.Load() {
			return errors.New("SO_PEERCRED uid mismatch (simulated foreign app uid=10299)")
		}
		return origVerify(uc, uid)
	}

	engine := core.NewClientEngine()
	tunMgr := newTunManager(engine)
	mux := newControlMux(engine, tunMgr, nil)
	srv := &http.Server{Handler: requireAPIToken(token, mux)}
	go func() { _ = srv.Serve(ctrlLn) }()
	defer srv.Close()

	unixClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// 1. Missing token -> 401 Unauthorized.
	resp, err := unixClient.Get("http://localhost/api/status")
	if err != nil {
		t.Fatalf("GET /api/status (no token): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2. Wrong token -> 401 Unauthorized.
	reqWrong, _ := http.NewRequest(http.MethodGet, "http://localhost/api/status", nil)
	reqWrong.Header.Set(apiTokenHeader, "wrong-token-value-0000")
	resp, err = unixClient.Do(reqWrong)
	if err != nil {
		t.Fatalf("GET /api/status (wrong token): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// 3. Valid X-Aether-Token -> 200 OK + sing-tun stack metadata.
	reqOK, _ := http.NewRequest(http.MethodGet, "http://localhost/api/status", nil)
	reqOK.Header.Set(apiTokenHeader, token)
	resp, err = unixClient.Do(reqOK)
	if err != nil {
		t.Fatalf("GET /api/status (valid token): %v", err)
	}
	var stBody struct {
		TunStack string `json:"tun_stack"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&stBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || stBody.TunStack != "sing-tun" {
		t.Fatalf("expected 200 OK with tun_stack=sing-tun, got code=%d stack=%q", resp.StatusCode, stBody.TunStack)
	}

	// 4. Valid Authorization: Bearer <token> + POST method enforcement.
	reqGetStop, _ := http.NewRequest(http.MethodGet, "http://localhost/api/stop", nil)
	reqGetStop.Header.Set("Authorization", "Bearer "+token)
	resp, err = unixClient.Do(reqGetStop)
	if err != nil {
		t.Fatalf("GET /api/stop: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /api/stop, got %d", resp.StatusCode)
	}

	// 5. SO_PEERCRED UID mismatch -> connection rejected at accept layer before HTTP!
	denyPeer.Store(true)
	reqPeer, _ := http.NewRequest(http.MethodGet, "http://localhost/api/status", nil)
	reqPeer.Header.Set(apiTokenHeader, token)
	if resp, err := unixClient.Do(reqPeer); err == nil {
		resp.Body.Close()
		t.Fatalf("expected connection failure when SO_PEERCRED rejects foreign UID, got HTTP %d", resp.StatusCode)
	}
	if ctrlLn.rejected.Load() < 1 {
		t.Fatalf("expected peerCredListener.rejected >= 1, got %d", ctrlLn.rejected.Load())
	}
}

func TestCronetBridgeHandshakeAndHTTPStatusCheck(t *testing.T) {
	sockPath := makeShortTempSock(t, "cronet.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	token := "fedcba9876543210fedcba9876543210"
	psk := "test-psk-cronet-bridge-v72"
	var failMode atomic.Bool

	go func() {
		for {
			uc, aerr := ln.AcceptUnix()
			if aerr != nil {
				return
			}
			go func(c *net.UnixConn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, rerr := br.ReadBytes('\n')
				if rerr != nil {
					return
				}
				var req cronetOpenReq
				if err := json.Unmarshal(line, &req); err != nil {
					_, _ = c.Write([]byte("0bad json\n"))
					return
				}
				if req.Token != token || req.Protocol != h2connect.ProtocolWebTrans || len(req.Nonce) != 32 {
					_, _ = c.Write([]byte("0missing auth or nonce\n"))
					return
				}
				if req.SNI != "cdn.example.org" || req.Host != "cdn.example.org" || req.URL != "https://cdn.example.org/wt/v6" {
					_, _ = c.Write([]byte("0bad cronet sni/url\n"))
					return
				}
				wantAuth := h2connect.ComputeAuthTokenWithNonce(psk, req.TS, req.Nonce)
				if req.Auth != wantAuth {
					_, _ = c.Write([]byte("0auth mismatch\n"))
					return
				}
				if failMode.Load() {
					_, _ = c.Write([]byte("0HTTP 403 Forbidden\n"))
					return
				}
				_, _ = c.Write([]byte{1})
				_, _ = io.Copy(c, br)
			}(uc)
		}
	}()

	bridge := newCronetBridge(sockPath, token)
	eng := core.NewClientEngine()
	if !bridge.AttachToEngine(eng) {
		t.Fatalf("expected bridge.AttachToEngine(eng) to register cronet external leg dialer")
	}

	// 0. CODE-P0-06: Raw-IP Reality server and self-signed cert_pin MUST be rejected immediately!
	rawIPCfg := core.DefaultConfig("203.0.113.10", psk)
	rawIPCfg.TCPPort = 443
	if badConn, err := bridge.DialLeg(context.Background(), rawIPCfg); err == nil {
		_ = badConn.Close()
		t.Fatalf("CODE-P0-06: expected Cronet DialLeg to reject raw IP 203.0.113.10")
	}
	pinnedCfg := core.DefaultConfig("cdn.example.org", psk)
	pinnedCfg.ServerCertPin = core.EncodeKey32(bytes.Repeat([]byte{0x11}, 32))
	if badConn, err := bridge.DialLeg(context.Background(), pinnedCfg); err == nil {
		_ = badConn.Close()
		t.Fatalf("CODE-P0-06: expected Cronet DialLeg to reject self-signed Reality cert_pin in auto mode")
	}

	// 1. Happy path on valid WebPKI domain (HTTP 200 ack -> full-duplex raw byte stream).
	cfg := core.DefaultConfig("cdn.example.org", psk)
	cfg.TCPPort = 443
	conn, err := bridge.DialLeg(context.Background(), cfg)
	if err != nil {
		t.Fatalf("DialLeg expected success for WebPKI domain, got: %v", err)
	}
	msg := []byte("HLX8-CRONET-ECHO")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(echo, msg) {
		t.Fatalf("echo mismatch: got %q want %q", echo, msg)
	}

	// 2. Non-200 rejection path.
	failMode.Store(true)
	if badConn, err := bridge.DialLeg(context.Background(), cfg); err == nil {
		_ = badConn.Close()
		t.Fatalf("expected DialLeg to reject non-200 HTTP status")
	} else if !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error message, got: %v", err)
	}
}

// Regression test for MEM-P1-5: persistentDNSTunnel Reset()/Close() MUST cancel in-flight
// dial contexts immediately so zero background dial goroutines leak across mobile handovers!
func TestDNSMultiplexerResetCancelsInFlightDialZeroGoroutineLeak(t *testing.T) {
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	var activeDials atomic.Int32
	var canceledDials atomic.Int32
	tunnel := newPersistentDNSTunnelContext(func(ctx context.Context, _ string) (io.ReadWriteCloser, error) {
		activeDials.Add(1)
		defer activeDials.Add(-1)
		<-ctx.Done()
		canceledDials.Add(1)
		return nil, ctx.Err()
	}, []string{"1.1.1.1:53"}, 200*time.Millisecond)

	for round := 0; round < 30; round++ {
		var wg sync.WaitGroup
		for q := 0; q < 4; q++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				_, _ = tunnel.Query(buildTestDNSQuery(uint16(id+1), "dialhang.example.test", 1))
			}(q)
		}
		time.Sleep(10 * time.Millisecond)
		tunnel.Reset()
		wg.Wait()
	}
	tunnel.Close()

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if activeDials.Load() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active := activeDials.Load(); active != 0 {
		t.Fatalf("MEM-P1-5 leak: %d background dialFn goroutines still stuck after Reset()/Close()", active)
	}
	if canceledDials.Load() == 0 {
		t.Fatal("expected at least one in-flight dialFn to observe ctx cancellation")
	}
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseG+4 {
		t.Fatalf("MEM-P1-5 goroutine leak: baseG=%d afterG=%d", baseG, afterG)
	}
}

// Regression test for CODE-P2-08: a single slow-domain timeout must NOT close the shared
// dnsMuxConn and break concurrent healthy queries; closing happens only after 3 consecutive timeouts.
func TestDNSMuxConnSingleTimeoutDoesNotBreakConcurrentQueries(t *testing.T) {
	var dialCount atomic.Int32
	tunnel := newPersistentDNSTunnelContext(func(ctx context.Context, _ string) (io.ReadWriteCloser, error) {
		dialCount.Add(1)
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var lenBuf [2]byte
			for {
				if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c2, req); err != nil {
					return
				}
				// Drop queries for "slowdrop" to simulate a single unresponsive authoritative NS,
				// while answering healthy domains immediately!
				if bytes.Contains(req, []byte("slowdrop")) {
					continue
				}
				resp := buildTestDNSResponse(req, 0, false, []uint32{60})
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c2.Write(out)
			}
		}()
		return c1, nil
	}, []string{"1.1.1.1:53"}, 250*time.Millisecond)
	defer tunnel.Close()

	// Warm up shared mux conn with a healthy query.
	if _, err := tunnel.Query(buildTestDNSQuery(0x0001, "healthy.example.org", 1)); err != nil {
		t.Fatalf("initial healthy query failed: %v", err)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dialCount.Load())
	}

	// Single slow query times out while concurrent healthy queries continue uninterrupted on the SAME conn!
	slowDone := make(chan error, 1)
	go func() {
		_, err := tunnel.Query(buildTestDNSQuery(0x0002, "slowdrop.example.org", 1))
		slowDone <- err
	}()
	if err := <-slowDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded for slowdrop query, got %v", err)
	}
	if _, err := tunnel.Query(buildTestDNSQuery(0x0003, "still-healthy.example.org", 1)); err != nil {
		t.Fatalf("healthy query after 1 timeout failed: %v", err)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("CODE-P2-08 regression: single timeout tore down shared dnsMuxConn (dialCount=%d, want 1)", got)
	}

	// Three consecutive timeouts without a reply MUST close the unhealthy mux conn and trigger a redial!
	for i := 0; i < dnsMaxConsecutiveTimeouts; i++ {
		_, err := tunnel.Query(buildTestDNSQuery(uint16(0x0010+i), "slowdrop.example.org", 1))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("consecutive timeout %d: expected DeadlineExceeded, got %v", i, err)
		}
	}
	if _, err := tunnel.Query(buildTestDNSQuery(0x0020, "after-redial.example.org", 1)); err != nil {
		t.Fatalf("query after redial failed: %v", err)
	}
	if got := dialCount.Load(); got < 2 {
		t.Fatalf("expected redial after %d consecutive timeouts, got dialCount=%d", dnsMaxConsecutiveTimeouts, got)
	}
}

type writeCountingConn struct {
	io.ReadWriteCloser
	writes atomic.Int32
}

func (w *writeCountingConn) Write(p []byte) (int, error) {
	w.writes.Add(1)
	return w.ReadWriteCloser.Write(p)
}

func TestDNSMuxConnBatchesConcurrentQueries(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Gate reads on the server side briefly so multiple frames queue in mc.txCh.
	releaseServer := make(chan struct{})
	go func() {
		defer c2.Close()
		<-releaseServer
		var lenBuf [2]byte
		for {
			if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			req := make([]byte, n)
			if _, err := io.ReadFull(c2, req); err != nil {
				return
			}
			resp := buildTestDNSResponse(req, 0, false, []uint32{60})
			out := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
			copy(out[2:], resp)
			_, _ = c2.Write(out)
		}
	}()

	wc := &writeCountingConn{ReadWriteCloser: c1}
	mc := newDNSMuxConn("1.1.1.1:53", wc, nil, defaultDNSTimeout)
	defer mc.close()

	const total = 8
	resetCh := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			q := buildTestDNSQuery(uint16(0x4000+id), "batch.example.org", 1)
			resp, err := mc.roundTrip(ctx, resetCh, q)
			if err != nil {
				errs <- err
				return
			}
			if binary.BigEndian.Uint16(resp[:2]) != uint16(0x4000+id) {
				errs <- errors.New("txid mismatch in batched dns response")
			}
		}(i)
	}
	// Let frames queue behind the first blocked Write, then release server reader.
	time.Sleep(40 * time.Millisecond)
	close(releaseServer)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("batched dns query failed: %v", err)
	}
	if w := wc.writes.Load(); w >= total {
		t.Fatalf("M-11: expected batched writes < %d for %d queued queries, got %d writes", total, total, w)
	}
}

func TestControlAPITelemetryAndNetType(t *testing.T) {
	dir := t.TempDir()
	engine := core.NewClientEngine()
	engine.SetLowMemoryMode(true)
	if err := engine.SetTelemetryDir(dir, "android", true, true); err != nil {
		t.Fatalf("SetTelemetryDir: %v", err)
	}
	defer engine.CloseTelemetry()

	tunMgr := newTunManager(engine)
	mux := newControlMux(engine, tunMgr, nil)

	// 1. POST /api/network-change with net_type="cellular" updates collector net_type.
	req := httptest.NewRequest(http.MethodPost, "/api/network-change", strings.NewReader(`{"net_type":"cellular","reason":"wifi_to_lte"}`))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("network-change status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 2. GET /api/telemetry/stats reflects enabled=true, host_role="android", net_type="cellular".
	req2 := httptest.NewRequest(http.MethodGet, "/api/telemetry/stats", nil)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("telemetry/stats status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rr2.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if enabled, _ := st["enabled"].(bool); !enabled {
		t.Fatalf("expected enabled=true, got %+v", st)
	}
	if nt, _ := st["net_type"].(string); nt != "cellular" {
		t.Fatalf("expected net_type=cellular, got %+v", st)
	}
	if hr, _ := st["host_role"].(string); hr != "android" {
		t.Fatalf("expected host_role=android, got %+v", st)
	}
}

type fakeMailTunController struct {
	mailMode     atomic.Bool
	ipv6Disabled atomic.Bool
	stopCalls    atomic.Int32
}

func (f *fakeMailTunController) Active() bool              { return false }
func (f *fakeMailTunController) ResetDNSConn()             {}
func (f *fakeMailTunController) SetMailMode(en bool)       { f.mailMode.Store(en) }
func (f *fakeMailTunController) SetIPv6Disabled(dis bool)  { f.ipv6Disabled.Store(dis) }
func (f *fakeMailTunController) ResetNetwork()             {}
func (f *fakeMailTunController) StopTun()                  { f.stopCalls.Add(1) }

func TestAndroidMailCarrierDNSTimeoutOuterDialerAndProbe(t *testing.T) {
	// 1. Verify persistentDNSTunnel.SetTimeout dynamically switches to 18s mail budget.
	tunnel := newPersistentDNSTunnelContext(func(_ context.Context, _ string) (io.ReadWriteCloser, error) {
		return newHangingStream(), nil
	}, []string{"1.1.1.1:53"}, defaultDNSTimeout)
	defer tunnel.Close()
	if got := tunnel.currentTimeout(); got != defaultDNSTimeout {
		t.Fatalf("expected default timeout %v, got %v", defaultDNSTimeout, got)
	}
	tunnel.SetTimeout(mailCarrierDNSTimeout)
	if got := tunnel.currentTimeout(); got != mailCarrierDNSTimeout {
		t.Fatalf("expected mail timeout %v, got %v", mailCarrierDNSTimeout, got)
	}

	// 2. Verify androidOuterDialer resolves hostnames through injected Android LinkProperties DNS
	// without touching /etc/resolv.conf, and filters loopback/duplicates safely.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}
	defer udpPC.Close()
	var dnsHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rerr := udpPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			dnsHits.Add(1)
			resp := buildTestDNSResponse(buf[:n], 0, false, []uint32{60})
			_, _ = udpPC.WriteTo(resp, raddr)
		}
	}()

	outer := newAndroidOuterDialer()
	// SetSystemDNS ignores loopback for real Android configs, so verify filtering first:
	outer.SetSystemDNS([]string{"127.0.0.1", "8.8.8.8", "8.8.8.8:53", "::1", "2a02:6b8::feed:0ff"})
	gotSys := outer.getSystemDNS()
	if len(gotSys) != 2 || gotSys[0] != "8.8.8.8:53" || gotSys[1] != "[2a02:6b8::feed:ff]:53" {
		t.Fatalf("unexpected normalized systemDNS: %v", gotSys)
	}
	// Inject mock local UDP DNS directly to verify resolution + 60s caching end-to-end.
	outer.mu.Lock()
	outer.systemDNS = []string{udpPC.LocalAddr().String()}
	clear(outer.cache)
	outer.mu.Unlock()
	ips, err := outer.resolveHost(context.Background(), "imap.yandex.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("resolveHost failed: ips=%v err=%v", ips, err)
	}
	// Second lookup must hit cache (0 additional UDP queries).
	ips2, err := outer.resolveHost(context.Background(), "imap.yandex.test")
	if err != nil || len(ips2) != 1 || dnsHits.Load() != 1 {
		t.Fatalf("expected cached resolve with 1 UDP hit, got ips=%v hits=%d err=%v", ips2, dnsHits.Load(), err)
	}
	outer.ClearCache()

	// 3. Spin up in-memory IMAP server and verify POST /api/mail-probe + /api/start mail mode hook.
	memSrv := imapmemserver.New()
	u := imapmemserver.NewUser("android@yandex.ru", "app-pass-android-123")
	if err := u.Create("INBOX", nil); err != nil {
		t.Fatalf("create INBOX: %v", err)
	}
	if err := u.Create("Drafts", &imap.CreateOptions{SpecialUse: []imap.MailboxAttr{imap.MailboxAttrDrafts}}); err != nil {
		t.Fatalf("create Drafts: %v", err)
	}
	memSrv.AddUser(u)
	imapSrv := imapserver.New(&imapserver.Options{
		NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memSrv.NewSession(), nil, nil
		},
		Caps: imap.CapSet{
			imap.CapIMAP4rev1:   {},
			imap.CapIdle:        {},
			imap.CapLiteralPlus: {},
			imap.CapUIDPlus:     {},
		},
		InsecureAuth: true,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen imap: %v", err)
	}
	defer func() {
		_ = imapSrv.Close()
		_ = ln.Close()
	}()
	go func() { _ = imapSrv.Serve(ln) }()

	engine := core.NewClientEngine()
	engine.SetOuterDialer(outer.DialContext)
	fakeTun := &fakeMailTunController{}
	mux := newControlMuxWithDialer(engine, fakeTun, nil, outer)

	probeBody, _ := json.Marshal(map[string]any{
		"carrier":         "mail",
		"psk":             "android-mail-test-psk-0123456789abcdef",
		"mail_provider":   "custom",
		"mail_imap_addr":  ln.Addr().String(),
		"mail_user":       "android@yandex.ru",
		"mail_pass":       "app-pass-android-123",
		"mail_folder":     "auto",
		"mail_channel":    "mob",
		"mail_workers":    3,
		"mail_plain_test": true,
		"system_dns":      []string{"77.88.8.8"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/mail-probe", bytes.NewReader(probeBody))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/mail-probe status=%d body=%s", rr.Code, rr.Body.String())
	}
	var pResp struct {
		OK           bool   `json:"ok"`
		TxFolder     string `json:"tx_folder"`
		RxFolder     string `json:"rx_folder"`
		Capabilities string `json:"capabilities"`
		Error        string `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &pResp); err != nil {
		t.Fatalf("unmarshal mail-probe: %v", err)
	}
	if !pResp.OK || pResp.TxFolder != "Aether-mob-C2S" || pResp.RxFolder != "Aether-mob-S2C" {
		t.Fatalf("unexpected mail-probe result: %+v", pResp)
	}
	if got := outer.getSystemDNS(); len(got) != 1 || got[0] != "77.88.8.8:53" {
		t.Fatalf("expected /api/mail-probe to register system_dns, got %v", got)
	}
}

func TestAndroidNetIdentityBindingOnNetworkChange(t *testing.T) {
	engine := core.NewClientEngine()
	fakeTun := &fakeMailTunController{}
	mux := newControlMuxWithDialer(engine, fakeTun, nil, newAndroidOuterDialer())

	body1, _ := json.Marshal(map[string]any{
		"net_type":   "cellular",
		"reason":     "available",
		"system_dns": []string{"188.162.1.1"},
	})
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, httptest.NewRequest(http.MethodPost, "/api/network-change", bytes.NewReader(body1)))
	if rr1.Code != http.StatusOK {
		t.Fatalf("network-change cellular status=%d", rr1.Code)
	}
	cellKey := engine.DialPolicy().CurrentNetKey()
	if cellKey == "" {
		t.Fatal("expected non-empty salted network key after cellular /api/network-change")
	}

	body2, _ := json.Marshal(map[string]any{
		"net_type":   "wifi",
		"reason":     "available",
		"system_dns": []string{"192.168.1.1"},
	})
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, httptest.NewRequest(http.MethodPost, "/api/network-change", bytes.NewReader(body2)))
	wifiKey := engine.DialPolicy().CurrentNetKey()
	if wifiKey == "" || wifiKey == cellKey {
		t.Fatalf("expected distinct wifi network key, got wifi=%q cell=%q", wifiKey, cellKey)
	}
}
