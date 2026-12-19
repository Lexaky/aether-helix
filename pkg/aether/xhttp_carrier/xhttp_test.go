package xhttp_carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func startMockCloudflareEdge(t *testing.T, originURL *url.URL, inspect func(r *http.Request, body []byte)) *httptest.Server {
	t.Helper()
	rp := httputil.NewSingleHostReverseProxy(originURL)
	rp.FlushInterval = -1 // Streaming downlink flush (matches Cloudflare/Nginx X-Accel-Buffering: no)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inspect != nil && r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			inspect(r, b)
			r.Body = io.NopCloser(bytes.NewReader(b))
		} else if inspect != nil {
			inspect(r, nil)
		}
		rp.ServeHTTP(w, r)
	})
	ts := httptest.NewUnstartedServer(handler)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func TestXHTTPPacketUpStreamDownSplitPathAndO1PerUserAuth(t *testing.T) {
	var spub [32]byte
	_, _ = rand.Read(spub[:])
	var aliceUID [8]byte
	_, _ = rand.Read(aliceUID[:])
	aliceUIDHex := hex.EncodeToString(aliceUID[:])
	aliceSecret := "alice-xhttp-secret-0123456789abcdef0123456789abcdef"

	var srvMu sync.Mutex
	var sawAuthUID [8]byte
	var sawAuthOK bool

	xsrv := NewServer("", ServerOptions{
		BasePath:        DefaultBasePath,
		ServerStaticPub: spub[:],
		UserLookup: func(uid [8]byte) (string, bool) {
			if uid == aliceUID {
				return aliceSecret, true
			}
			return "", false
		},
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		if au, ok := st.(interface{ AuthenticatedUser() ([8]byte, string, bool) }); ok {
			uid, _, valid := au.AuthenticatedUser()
			srvMu.Lock()
			sawAuthUID = uid
			sawAuthOK = valid
			srvMu.Unlock()
		}
		_, _ = io.Copy(st, st)
	})
	defer xsrv.Close()

	origin := httptest.NewServer(xsrv)
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)

	// Two separate Mock Cloudflare Edges to test Split-Path (Edge #1 = POST packet-up, Edge #2 = GET stream-down)!
	var leakMu sync.Mutex
	cdnSawRawUID := false
	edgeUp := startMockCloudflareEdge(t, originURL, func(r *http.Request, _ []byte) {
		if strings.Contains(strings.ToLower(r.Header.Get("Authorization")), aliceUIDHex) ||
			strings.Contains(strings.ToLower(r.URL.String()), aliceUIDHex) {
			leakMu.Lock()
			cdnSawRawUID = true
			leakMu.Unlock()
		}
	})
	edgeDown := startMockCloudflareEdge(t, originURL, nil)

	// Unauthenticated probe to CDN edge receives CoverHandler 200 OK HTML (no proxy leak!).
	probeCli := &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := probeCli.Get(edgeUp.URL + DefaultBasePath + "/s/00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("unauth probe failed: %v", err)
	}
	probeBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(probeBody), "Edge Service Ready") {
		t.Fatalf("expected cover HTML on unauth probe, got HTTP %d body=%q", resp.StatusCode, string(probeBody))
	}

	// Authenticated Split-Path client (Edge #1 upload, Edge #2 download!)
	upHost := strings.TrimPrefix(edgeUp.URL, "https://")
	downHost := strings.TrimPrefix(edgeDown.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := Dial(ctx, DialOptions{
		BasePath:           DefaultBasePath,
		UploadHost:         upHost,
		DownloadHost:       downHost,
		SNI:                "up.cdn.example",
		DownSNI:            "down.cdn.example",
		PSK:                aliceSecret,
		UserID:             aliceUID,
		MultiUserAuth:      true,
		ServerStaticPub:    spub[:],
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("xhttp Dial split-path: %v", err)
	}
	defer st.Close()

	// Transfer 160 KB (>3 packet-up POST chunks) bidirectionally across split CDN edges!
	payload := make([]byte, 160*1024)
	_, _ = rand.Read(payload)
	errCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		errCh <- werr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull via Split-Path XHTTP: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write via Split-Path XHTTP: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("Split-Path XHTTP payload mismatch")
	}

	srvMu.Lock()
	okAuth, gotUID := sawAuthOK, sawAuthUID
	srvMu.Unlock()
	if !okAuth || gotUID != aliceUID {
		t.Fatalf("expected O(1) authenticated aliceUID=%x, got ok=%v uid=%x", aliceUID, okAuth, gotUID)
	}
	leakMu.Lock()
	leaked := cdnSawRawUID
	leakMu.Unlock()
	if leaked {
		t.Fatalf("CDN observed raw Alice UserID in HTTP headers/URL!")
	}
	if xsrv.PostsHandled.Load() < 4 {
		t.Fatalf("expected >=4 packet-up POSTs for 160KB, got %d", xsrv.PostsHandled.Load())
	}
}

func TestXHTTPOutOfOrderPostReassembly(t *testing.T) {
	ss := newServerSession("00112233445566778899aabbccddeeff", [8]byte{}, "", false)
	defer ss.Close()

	// Deliver seq 2, then seq 1, then seq 0 (simulating out-of-order pipelined POSTs across Cloudflare)
	if err := ss.pushUpload(2, []byte("-THIRD")); err != nil {
		t.Fatal(err)
	}
	if err := ss.pushUpload(1, []byte("-SECOND")); err != nil {
		t.Fatal(err)
	}
	if err := ss.pushUpload(0, []byte("FIRST")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("FIRST-SECOND-THIRD"))
	if _, err := io.ReadFull(ss, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "FIRST-SECOND-THIRD" {
		t.Fatalf("expected ordered reassembly FIRST-SECOND-THIRD, got %q", string(got))
	}
}
