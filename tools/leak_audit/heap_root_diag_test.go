package leak_audit

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/diag"
)

// TestDiag_HTTP2IdleTimerDeferReArmRetention proves the exact root cause of the
// +20.8 MiB heap growth in H2Connect / AnyTLS / NetGuise-Huma E2E churn:
//
// In golang.org/x/net@v0.65.0/http2/server.go (and Go stdlib net/http h2_bundle):
//   line 773: defer sc.closeAllStreamsOnConnClose()  (runs SECOND — LIFO!)
//   line 818: defer sc.idleTimer.Stop()              (runs FIRST!)
// When sc.serve() exits while a stream is open, closeAllStreamsOnConnClose() -> closeStream()
// hits line 1605: sc.idleTimer.Reset(sc.srv.IdleTimeout), RE-ARMING the dead timer for
// core/server.go:287's 30s IdleTimeout AFTER sc.serve() exited!
// That pins the entire http2.serverConn + http.Server + mux + huma blobs + diag + PrekeyStore
// in Go's timer heap for 30 full seconds per abruptly-closed H2 connection!
func TestDiag_HTTP2IdleTimerDeferReArmRetention(t *testing.T) {
	_, donorCert, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	runCase := func(label string, idleTimeout time.Duration) (finAt0, finAt1500 int64) {
		const N = 15
		var hsFin, recFin atomic.Int64
		for i := 0; i < N; i++ {
			rec := diag.NewRecorder("h2-idle-rearm", "")
			runtime.AddCleanup(rec, func(int) { recFin.Add(1) }, 1)
			mux := http.NewServeMux()
			mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
				rec.Record(diag.Event{Kind: "s"})
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				buf := make([]byte, 64)
				for {
					n, err := r.Body.Read(buf)
					if n > 0 {
						_, _ = w.Write(buf[:n])
						w.(http.Flusher).Flush()
					}
					if err != nil {
						return
					}
				}
			})
			hs := &http.Server{Handler: mux, IdleTimeout: idleTimeout}
			runtime.AddCleanup(hs, func(int) { hsFin.Add(1) }, 1)
			_ = http2.ConfigureServer(hs, &http2.Server{})
			rawLn, _ := net.Listen("tcp", "127.0.0.1:0")
			tlsLn := tls.NewListener(rawLn, &tls.Config{
				Certificates: []tls.Certificate{donorCert},
				NextProtos:   []string{"h2"},
			})
			go func() { _ = hs.Serve(tlsLn) }()

			tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
			pr, pw := io.Pipe()
			req, _ := http.NewRequest(http.MethodPost, "https://"+rawLn.Addr().String()+"/stream", pr)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("%s roundtrip: %v", label, err)
			}
			_, _ = pw.Write([]byte("hello"))
			buf := make([]byte, 5)
			_, _ = io.ReadFull(resp.Body, buf)
			_ = hs.Close()
			_ = pw.Close()
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			rec.Close()
		}
		snap0 := settleAndSnapshot()
		finAt0 = hsFin.Load()
		t.Logf("[%s T+0s] %s | finalized: hs=%d/%d rec=%d/%d", label, snap0, finAt0, N, recFin.Load(), N)
		if finAt0 < N {
			time.Sleep(1300 * time.Millisecond)
			snap1 := settleAndSnapshot()
			finAt1500 = hsFin.Load()
			t.Logf("[%s T+1.3s] %s | finalized: hs=%d/%d rec=%d/%d", label, snap1, finAt1500, N, recFin.Load(), N)
		} else {
			finAt1500 = finAt0
		}
		return finAt0, finAt1500
	}

	f0Zero, _ := runCase("IdleTimeout=0", 0)
	f0One, f1One := runCase("IdleTimeout=1s", 1*time.Second)
	if f0Zero != 15 {
		t.Errorf("expected IdleTimeout=0 to finalize immediately (got %d/15)", f0Zero)
	}
	if f0One < 15 && f1One == 15 {
		t.Logf("[PROVEN] IdleTimeout=1s pinned %d/15 closed http2.serverConn+http.Server graphs until IdleTimeout fired (exact LIFO defer re-arm bug in x/net/http2/server.go:773 vs :818 vs :1605; with core/server.go:287 IdleTimeout=30s this pins every abruptly-dropped H2 conn for 30s!)", 15-f0One)
	}
}
