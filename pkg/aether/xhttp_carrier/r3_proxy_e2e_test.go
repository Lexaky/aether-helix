package xhttp_carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/fep"
)

// TestR3ReverseProxyHTTP2AndR4BearerE2E verifies Roadmap §6 / R3 end-to-end:
//  1. Real TLS 1.3 HTTP/2 reverse proxy (Cloudflare/Nginx WAF simulation):
//     - enforces <= 4 KiB single-header & <= 16 KiB total-header WAF budget,
//     - strips hop-by-hop headers and injects CF-Ray / X-Forwarded-For / Via,
//     - verifies zero raw UserID exposure across multiple users and AnonPQKeyRing epoch rotations.
//  2. Full E2E HLXA (1-RTT Post-Quantum Anonymous AKEM) handshake + 256 KiB bidirectional transfer
//     over Helix-XHTTP (packet-up + stream-down + H2WF shaping + R4 Bearer r4.<b64>).
func TestR3ReverseProxyHTTP2AndR4BearerE2E(t *testing.T) {
	seed, err := helix_crypto.GenerateServerStaticSeed()
	if err != nil {
		t.Fatalf("GenerateServerStaticSeed: %v", err)
	}
	srvPub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatalf("DeriveServerStaticPubFromSeed: %v", err)
	}
	srvPriv, err := helix_crypto.DeriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("DeriveServerStaticKeyFromSeed: %v", err)
	}

	ring, err := helix_crypto.NewAnonPQKeyRing(2)
	if err != nil {
		t.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()

	var aliceUID, bobUID [8]byte
	_, _ = rand.Read(aliceUID[:])
	_, _ = rand.Read(bobUID[:])
	aliceSecret := "alice-r3-secret-0123456789abcdef0123456789abcdef"
	bobSecret := "bob-r3-secret-fedcba9876543210fedcba9876543210"
	users := map[[8]byte]string{
		aliceUID: aliceSecret,
		bobUID:   bobSecret,
	}
	lookupUser := func(uid [8]byte) (string, bool) {
		sec, ok := users[uid]
		return sec, ok
	}

	rc := fep.NewReplayCache()
	helixRC := fep.NewReplayCache()

	var srvStreamErr atomic.Value
	xsrv := NewServer("", ServerOptions{
		BasePath:         DefaultBasePath,
		ServerStaticPub:  srvPub,
		ServerStaticPriv: srvPriv,
		AnonPQRing:       ring,
		UserLookup:       lookupUser,
		ReplayCache:      rc,
	}, func(raw io.ReadWriteCloser) {
		defer raw.Close()
		// Run real HLXA 1-RTT Post-Quantum Anonymous AKEM handshake INSIDE Helix-XHTTP!
		st, herr := helix_crypto.ServerHandshake(raw, "", helixRC, helix_crypto.Options{
			ServerStaticSeed: seed,
			AnonPQRing:       ring,
			AnonUserLookup:   lookupUser,
		})
		if herr != nil {
			srvStreamErr.Store(herr)
			return
		}
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	defer xsrv.Close()

	origin := httptest.NewServer(xsrv)
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)

	// Strict TLS 1.3 HTTP/2 Reverse Proxy simulating Cloudflare/Nginx WAF limits
	var mu sync.Mutex
	var maxAuthHdrBytes int
	var maxTotalHdrBytes int
	var observedPostChunks []int
	var observedEdgePads []int
	var observedProto string
	var wafViolations []string
	aliceHex := hex.EncodeToString(aliceUID[:])
	bobHex := hex.EncodeToString(bobUID[:])

	rp := httputil.NewSingleHostReverseProxy(originURL)
	rp.FlushInterval = -1
	rp.ModifyResponse = func(resp *http.Response) error {
		if pad := resp.Header.Get("X-Edge-Pad"); pad != "" {
			mu.Lock()
			observedEdgePads = append(observedEdgePads, len(pad))
			mu.Unlock()
		}
		resp.Header.Set("CF-Ray", "8f3c1a2b3c4d5e6f-FRA")
		resp.Header.Set("Server", "cloudflare")
		return nil
	}
	wafProxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Enforce WAF single-header <= 4096 B and total headers <= 16384 B
		totalHdr := 0
		for k, vals := range r.Header {
			for _, v := range vals {
				sz := len(k) + len(v) + 4
				totalHdr += sz
				if len(v) > 4096 {
					mu.Lock()
					wafViolations = append(wafViolations, fmt.Sprintf("header %s len %d > 4096", k, len(v)))
					mu.Unlock()
					http.Error(w, "431 Request Header Fields Too Large", http.StatusRequestHeaderFieldsTooLarge)
					return
				}
			}
		}
		if totalHdr > 16384 {
			mu.Lock()
			wafViolations = append(wafViolations, fmt.Sprintf("total headers %d > 16384", totalHdr))
			mu.Unlock()
			http.Error(w, "431 Request Header Fields Too Large", http.StatusRequestHeaderFieldsTooLarge)
			return
		}

		authVal := r.Header.Get("Authorization")
		lowerAuth := strings.ToLower(authVal)
		lowerURL := strings.ToLower(r.URL.String())
		if strings.Contains(lowerAuth, aliceHex) || strings.Contains(lowerAuth, bobHex) ||
			strings.Contains(lowerURL, aliceHex) || strings.Contains(lowerURL, bobHex) {
			mu.Lock()
			wafViolations = append(wafViolations, "raw UserID leaked in CDN-visible request!")
			mu.Unlock()
		}
		// Strip hop-by-hop headers like Nginx/Cloudflare and inject proxy forwarding headers
		r.Header.Del("Connection")
		r.Header.Del("Keep-Alive")
		r.Header.Set("X-Forwarded-For", "198.51.100.42")
		r.Header.Set("Via", "2.0 edge-fra-01")

		mu.Lock()
		observedProto = r.Proto
		if len(authVal) > maxAuthHdrBytes {
			maxAuthHdrBytes = len(authVal)
		}
		if totalHdr > maxTotalHdrBytes {
			maxTotalHdrBytes = totalHdr
		}
		mu.Unlock()

		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			observedPostChunks = append(observedPostChunks, len(body))
			mu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		rp.ServeHTTP(w, r)
	}))
	wafProxy.EnableHTTP2 = true
	wafProxy.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	wafProxy.StartTLS()
	defer wafProxy.Close()

	proxyHost := strings.TrimPrefix(wafProxy.URL, "https://")

	runUserSession := func(name string, uid [8]byte, secret string, epoch uint64, ek []byte, payloadBytes int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		raw, err := Dial(ctx, DialOptions{
			BasePath:           DefaultBasePath,
			UploadHost:         proxyHost,
			SNI:                "edge.cdn.example",
			PSK:                secret,
			UserID:             uid,
			MultiUserAuth:      true,
			ServerStaticPub:    srvPub,
			AnonPQEpoch:        epoch,
			AnonPQEK:           ek,
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("%s xhttp Dial: %v", name, err)
		}
		defer raw.Close()

		// Full E2E HLXA 1-RTT PQ handshake over XHTTP!
		st, err := helix_crypto.ClientHandshake(raw, secret, helix_crypto.Options{
			ServerStaticPub:          srvPub,
			RequireExplicitServerKey: true,
			AnonPQUserID:             uid,
			AnonPQEpoch:              epoch,
			AnonPQEK:                 ek,
		})
		if err != nil {
			t.Fatalf("%s HLXA ClientHandshake over XHTTP: %v", name, err)
		}
		defer st.Close()

		payload := make([]byte, payloadBytes)
		_, _ = rand.Read(payload)
		wErrCh := make(chan error, 1)
		go func() {
			_, werr := st.Write(payload)
			wErrCh <- werr
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatalf("%s ReadFull %dB: %v", name, payloadBytes, err)
		}
		if werr := <-wErrCh; werr != nil {
			t.Fatalf("%s Write %dB: %v", name, payloadBytes, werr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("%s payload mismatch", name)
		}
	}

	// 1. Alice on Epoch 1 (256 KiB transfer -> exercises early H2WF shaping + steady 48 KiB POSTs)
	ep1, ek1, ok := ring.Active()
	if !ok {
		t.Fatalf("ring.Active failed")
	}
	runUserSession("alice-ep1", aliceUID, aliceSecret, ep1, ek1, 256*1024)

	// 2. Rotate AnonPQKeyRing -> Epoch 2; verify BOTH grace-window Epoch 1 AND fresh Epoch 2 work!
	ep2, ek2, err := ring.Rotate()
	if err != nil {
		t.Fatalf("AnonPQKeyRing.Rotate: %v", err)
	}
	runUserSession("alice-grace-ep1", aliceUID, aliceSecret, ep1, ek1, 32*1024)
	runUserSession("bob-fresh-ep2", bobUID, bobSecret, ep2, ek2, 64*1024)

	if v := srvStreamErr.Load(); v != nil {
		t.Fatalf("server HLXA error: %v", v)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(wafViolations) > 0 {
		t.Fatalf("WAF/privacy violations: %v", wafViolations)
	}
	if observedProto != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0 at reverse proxy, got %q", observedProto)
	}
	if xsrv.R4AuthTotal.Load() < 10 {
		t.Fatalf("expected >=10 R4 PQ Bearer authentications, got %d", xsrv.R4AuthTotal.Load())
	}
	if maxAuthHdrBytes > 2048 {
		t.Fatalf("R4 Bearer Authorization header exceeded 2 KiB WAF margin: %d B", maxAuthHdrBytes)
	}
	t.Logf("[R3 Proxy E2E PASS] proto=%s r4Auths=%d posts=%d maxAuthHdr=%dB maxTotalHdr=%dB postChunks=%d edgePads=%d",
		observedProto, xsrv.R4AuthTotal.Load(), xsrv.PostsHandled.Load(),
		maxAuthHdrBytes, maxTotalHdrBytes, len(observedPostChunks), len(observedEdgePads))
}

// TestR3XHTTPDoSBoundsAndNoLeaks audits every DoS ceiling & memory bound on xhttp_carrier.Server:
//   - Oversized POST body (> defaultMaxPostBytes) -> HTTP 413
//   - Out-of-order reorder buffer memory amplification (32 * 256 KiB) -> strictly capped <= defaultMaxPipeBytes (2 MiB)
//   - Far-future sequence injection -> rejected
//   - MaxSessions exhaustion -> CoverHandler fallback, bounded map size
//   - SessionIdle eviction -> abandoned sessions closed promptly by gcLoop
//   - AUD-04 ReplayCache ordering -> invalid-auth flood leaves ReplayCache untouched, valid replay rejected
//   - Zero goroutine leaks after teardown
func TestR3XHTTPDoSBoundsAndNoLeaks(t *testing.T) {
	runtime.GC()
	baseG := runtime.NumGoroutine()

	psk := "r3-dos-audit-psk-0123456789abcdef"
	rc := fep.NewReplayCache()
	xsrv := NewServer(psk, ServerOptions{
		BasePath:    DefaultBasePath,
		ReplayCache: rc,
		MaxSessions: 4,
		SessionIdle: 250 * time.Millisecond,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer xsrv.Close()

	ts := httptest.NewUnstartedServer(xsrv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	cli := &http.Client{
		Transport: &http2.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	defer cli.CloseIdleConnections()

	// 1. AUD-04: 200 invalid-auth probes MUST NOT pollute ReplayCache or create sessions!
	for i := 0; i < 200; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+DefaultBasePath+"/u/00112233445566778899aabbccddeeff/0", bytes.NewReader([]byte("junk")))
		req.Header.Set("Authorization", "Bearer deadbeefdeadbeef.00000000000000000000000000000000")
		req.Header.Set("X-Request-Id", fmt.Sprintf("00000000-0000-0000-0000-%012x", i))
		req.Header.Set("Cookie", fmt.Sprintf("__Host-xts=%d", time.Now().Unix()))
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("invalid probe %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if rc.Len() != 0 {
		t.Fatalf("AUD-04 VIOLATION: invalid-auth flood polluted ReplayCache with %d entries", rc.Len())
	}
	if xsrv.SessionsTotal.Load() != 0 {
		t.Fatalf("invalid-auth flood created %d sessions", xsrv.SessionsTotal.Load())
	}

	// 2. Oversized POST (> defaultMaxPostBytes = 256 KiB) -> HTTP 413
	sidOversize := "11111111222222223333333344444444"
	bigBody := make([]byte, defaultMaxPostBytes+1)
	reqBig, _ := http.NewRequest(http.MethodPost, ts.URL+DefaultBasePath+"/u/"+sidOversize+"/0", bytes.NewReader(bigBody))
	buildAuthHeaders(reqBig.Header, sidOversize, psk, [8]byte{}, false, nil, 0, nil)
	respBig, err := cli.Do(reqBig)
	if err != nil {
		t.Fatalf("oversize POST: %v", err)
	}
	_, _ = io.Copy(io.Discard, respBig.Body)
	_ = respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 on %dB POST, got HTTP %d", len(bigBody), respBig.StatusCode)
	}

	// 3. Valid Replay Detection: capture auth headers and replay exact request -> CoverHandler (no PostsHandled increment!)
	sidReplay := "22222222333333334444444455555555"
	savedHdr := http.Header{}
	buildAuthHeaders(savedHdr, sidReplay, psk, [8]byte{}, false, nil, 0, nil)
	postsBefore := xsrv.PostsHandled.Load()
	for attempt := 0; attempt < 2; attempt++ {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+DefaultBasePath+"/u/"+sidReplay+"/0", bytes.NewReader([]byte("hello")))
		r.Header = savedHdr.Clone()
		resp, err := cli.Do(r)
		if err != nil {
			t.Fatalf("replay attempt %d: %v", attempt, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if xsrv.PostsHandled.Load() != postsBefore+1 {
		t.Fatalf("replay protection failed: PostsHandled delta=%d (want 1)", xsrv.PostsHandled.Load()-postsBefore)
	}

	// 4. Out-of-order reorder buffer DoS cap (<= defaultMaxPipeBytes = 2 MiB) & far-future seq rejection
	ss := newServerSession("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", [8]byte{}, "", false)
	defer ss.Close()
	if err := ss.pushUpload(1<<40, []byte("far-future")); err == nil {
		t.Fatalf("expected far-future seq to be rejected")
	}
	chunk256 := make([]byte, defaultMaxPostBytes)
	acceptedBytes := 0
	for seq := uint64(1); seq <= 20; seq++ {
		if err := ss.pushUpload(seq, chunk256); err == nil {
			acceptedBytes += len(chunk256)
		}
	}
	if acceptedBytes > defaultMaxPipeBytes {
		t.Fatalf("OOO reorder buffer exceeded defaultMaxPipeBytes: accepted=%d > %d", acceptedBytes, defaultMaxPipeBytes)
	}
	if ss.upOOOBytes > defaultMaxPipeBytes {
		t.Fatalf("tracked upOOOBytes=%d > defaultMaxPipeBytes=%d", ss.upOOOBytes, defaultMaxPipeBytes)
	}

	// 5. MaxSessions cap (MaxSessions=4) + SessionIdle eviction
	for i := 0; i < 6; i++ {
		sid := fmt.Sprintf("deadbeef0000000000000000000000%02x", i)
		r, _ := http.NewRequest(http.MethodPost, ts.URL+DefaultBasePath+"/u/"+sid+"/0", bytes.NewReader([]byte("ping")))
		buildAuthHeaders(r.Header, sid, psk, [8]byte{}, false, nil, 0, nil)
		resp, err := cli.Do(r)
		if err != nil {
			t.Fatalf("session %d POST: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	xsrv.mu.Lock()
	activeCount := len(xsrv.sessions)
	xsrv.mu.Unlock()
	if activeCount > 4 {
		t.Fatalf("MaxSessions=4 exceeded: active=%d", activeCount)
	}

	// Wait for idle GC eviction (SessionIdle=250ms, gcLoop interval=125ms)
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		xsrv.mu.Lock()
		activeCount = len(xsrv.sessions)
		xsrv.mu.Unlock()
		if activeCount == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if activeCount != 0 {
		t.Fatalf("SessionIdle eviction failed: %d sessions still alive after 2.5s", activeCount)
	}

	// Teardown & goroutine leak check
	_ = xsrv.Close()
	cli.CloseIdleConnections()
	ts.Close()
	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG-baseG > 8 {
		t.Fatalf("goroutine leak detected after XHTTP DoS suite: base=%d after=%d (delta=%+d)", baseG, afterG, afterG-baseG)
	}
	t.Logf("[R3 DoS Audit PASS] OOOcap=%d/%dB maxSessCap=4 idleEvicted=true replayBlocked=true goroutines=%d->%d",
		acceptedBytes, defaultMaxPipeBytes, baseG, afterG)
}
