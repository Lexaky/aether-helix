package leak_audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

// TestE2E_LifecycleChurn_HelixDirect exercises 50 rapid core.StartServer + core.ClientEngine.Start()
// -> data transfer -> abrupt Stop()/Close() cycles across both Balanced and DAITA-Max stealth profiles!
func TestE2E_LifecycleChurn_HelixDirect(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	profiles := []string{core.StealthBalanced, core.StealthDAITAMax}
	const cyclesPerProfile = 25 // 50 total E2E cycles

	// Warmup once so stdlib one-time init doesn't skew baseline.
	runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierHelix, core.StealthBalanced, 32*1024)
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE] %s", base)

	var maxStopDur, maxSrvCloseDur time.Duration
	var samples []runtimeSnap

	for _, prof := range profiles {
		for i := 0; i < cyclesPerProfile; i++ {
			stopDur, closeDur := runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierHelix, prof, 64*1024)
			if stopDur > maxStopDur {
				maxStopDur = stopDur
			}
			if closeDur > maxSrvCloseDur {
				maxSrvCloseDur = closeDur
			}
			if stopDur > 2*time.Second || closeDur > 2*time.Second {
				t.Errorf("SLOW TEARDOWN cycle %d (%s): client.Stop=%v server.Close=%v", i, prof, stopDur, closeDur)
			}
			if (i+1)%5 == 0 {
				snap := settleAndSnapshot()
				samples = append(samples, snap)
				t.Logf("[%s cycle %02d] %s (maxStop=%v maxSrvClose=%v)", prof, i+1, snap, maxStopDur, maxSrvCloseDur)
			}
		}
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	afterGroups := captureGoroutineGroups()
	diffs := diffGoroutineGroups(baseGroups, afterGroups)
	t.Logf("[FINAL after %v] %s | deltaG=%+d deltaHeapInuse=%.2fMiB deltaObj=%+d PooledBuf=%d",
		settleDur, after, after.Goroutines-base.Goroutines,
		float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024),
		int64(after.HeapObjects)-int64(base.HeapObjects),
		after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 || after.PooledBufs != 0 {
		writeProfileFiles(t, "e2e_helix_direct")
		dumpGoroutineSummary(t, "e2e_helix_direct")
		t.Errorf("LEAK DETECTED in Helix Direct churn: baseG=%d afterG=%d pooledBuf=%d", base.Goroutines, after.Goroutines, after.PooledBufs)
	}
}

func runSingleCoreCycle(t *testing.T, echoAddr, donorAddr string, carrier core.CarrierMode, profile string, payloadBytes int) (stopDur, closeDur time.Duration) {
	t.Helper()
	port := pickFreePort(t)
	socksPort := pickFreePort(t)
	httpPort := pickFreePort(t)
	psk := fmt.Sprintf("leak-audit-psk-%d-%s", port, profile)

	srv, err := core.StartServer(core.ServerConfig{
		TCPPort:             port,
		PSK:                 psk,
		SNI:                 "donor.local",
		RealityDonor:        donorAddr,
		StealthProfile:      profile,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	eng := core.NewClientEngine()
	cfg := core.Config{
		ServerHost:      "127.0.0.1",
		TCPPort:         port,
		PSK:             psk,
		ServerStaticPub: srv.ServerStaticPubB64(),
		ServerCertPin:   srv.CertPinHex(),
		SNI:             "donor.local",
		StealthProfile:  profile,
		Carrier:         carrier,
		SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
		HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
	}
	if err := eng.Start(cfg); err != nil {
		_ = srv.Close()
		t.Fatalf("ClientEngine.Start(%s): %v", carrier, err)
	}

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		eng.Stop()
		_ = srv.Close()
		t.Fatalf("DialTarget(%s/%s): %v", carrier, profile, err)
	}

	payload := make([]byte, payloadBytes)
	_, _ = rand.Read(payload)
	errCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		errCh <- werr
	}()
	got := make([]byte, payloadBytes)
	if _, rerr := io.ReadFull(st, got); rerr != nil {
		_ = st.Close()
		eng.Stop()
		_ = srv.Close()
		t.Fatalf("ReadFull(%s/%s): %v", carrier, profile, rerr)
	}
	if werr := <-errCh; werr != nil {
		_ = st.Close()
		eng.Stop()
		_ = srv.Close()
		t.Fatalf("Write(%s/%s): %v", carrier, profile, werr)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo payload mismatch")
	}

	// Abruptly close engine & server without waiting for graceful stream drain!
	_ = st.Close()
	t0 := time.Now()
	eng.Stop()
	stopDur = time.Since(t0)

	t1 := time.Now()
	_ = srv.Close()
	closeDur = time.Since(t1)
	return stopDur, closeDur
}

// TestE2E_LifecycleChurn_RapidStartCloseRace tests rapid core.StartServer -> immediate Close()
// (proving whether httpSrv.Serve(ln) vs httpSrv.Close() leaks reality.Listener + 3 goroutines + TCP socket!).
func TestE2E_LifecycleChurn_RapidStartCloseRace(t *testing.T) {
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	// Warmup
	{
		p := pickFreePort(t)
		s, err := core.StartServer(core.ServerConfig{
			TCPPort: p, PSK: "warmup", SNI: "donor.local", RealityDonor: donorAddr, AllowPrivateForTest: true,
		})
		if err == nil {
			time.Sleep(30 * time.Millisecond)
			_ = s.Close()
		}
	}

	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE rapid StartServer->Close] %s", base)

	const N = 60
	for i := 0; i < N; i++ {
		p := pickFreePort(t)
		s, err := core.StartServer(core.ServerConfig{
			TCPPort:             p,
			PSK:                 fmt.Sprintf("rapid-%d", i),
			SNI:                 "donor.local",
			RealityDonor:        donorAddr,
			AllowPrivateForTest: true,
		})
		if err != nil {
			t.Fatalf("StartServer(%d): %v", i, err)
		}
		// Immediately close WITHOUT sleeping! Races with `go func() { _ = httpSrv.Serve(ln) }()`
		_ = s.Close()
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 2, 2*time.Second)
	afterGroups := captureGoroutineGroups()
	diffs := diffGoroutineGroups(baseGroups, afterGroups)
	t.Logf("[FINAL rapid StartServer->Close after %v] %s | deltaG=%+d", settleDur, after, after.Goroutines-base.Goroutines)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+4 {
		writeProfileFiles(t, "rapid_start_server_close_race")
		dumpGoroutineSummary(t, "rapid_start_server_close_race")
		t.Errorf("LEAK DETECTED in rapid StartServer->Close(): leaked %d goroutines (likely reality.Listener not closed when httpSrv.Close() beats httpSrv.Serve(ln)!)",
			after.Goroutines-base.Goroutines)
	}
}

// TestE2E_LifecycleChurn_CarrierAuto_SelfProbeLeak tests CarrierAuto rapid Start -> Stop
// proving whether `go e.RunSelfProbe(cfg)` outlives ClientEngine.Stop() because it uses context.Background()!
func TestE2E_LifecycleChurn_CarrierAuto_SelfProbeLeak(t *testing.T) {
	// Start a slow TLS-accepting blackhole that accepts TCP and stalls for 4s (mimicking packet drop/TSPU stall).
	bhLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blackhole listen: %v", err)
	}
	var bhMu sync.Mutex
	var bhConns []net.Conn
	defer func() {
		_ = bhLn.Close()
		bhMu.Lock()
		for _, c := range bhConns {
			_ = c.Close()
		}
		bhMu.Unlock()
	}()
	go func() {
		for {
			c, err := bhLn.Accept()
			if err != nil {
				return
			}
			bhMu.Lock()
			bhConns = append(bhConns, c)
			bhMu.Unlock()
		}
	}()
	bhPort := bhLn.Addr().(*net.TCPAddr).Port

	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	// Real server for fast Start(), plus measure RunSelfProbe when server closes immediately after Start()!
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE CarrierAuto SelfProbe] %s", base)

	const N = 15
	for i := 0; i < N; i++ {
		p := pickFreePort(t)
		srv, serr := core.StartServer(core.ServerConfig{
			TCPPort: p, PSK: fmt.Sprintf("auto-%d", i), SNI: "donor.local", RealityDonor: donorAddr, AllowPrivateForTest: true,
		})
		if serr != nil {
			t.Fatalf("StartServer: %v", serr)
		}
		eng := core.NewClientEngine()
		cfg := core.Config{
			ServerHost:      "127.0.0.1",
			TCPPort:         p,
			PSK:             fmt.Sprintf("auto-%d", i),
			ServerStaticPub: srv.ServerStaticPubB64(),
			ServerCertPin:   srv.CertPinHex(),
			SNI:             "donor.local",
			Carrier:         core.CarrierAuto,
			SocksAddr:       fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
			HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", pickFreePort(t)),
		}
		if err := eng.Start(cfg); err != nil {
			_ = srv.Close()
			t.Fatalf("Start: %v", err)
		}
		eng.Stop()
		_ = srv.Close()
	}

	// Also prove RunSelfProbe directly against a blackhole port ignores Stop() for full 6s!
	engBH := core.NewClientEngine()
	bhCfg := core.Config{
		ServerHost: "127.0.0.1",
		TCPPort:    bhPort,
		PSK:        "bh-probe",
		SNI:        "donor.local",
		Carrier:    core.CarrierAuto,
	}
	probeDone := make(chan struct{})
	go func() {
		_ = engBH.RunSelfProbe(bhCfg)
		close(probeDone)
	}()
	time.Sleep(100 * time.Millisecond)
	engBH.Stop()
	// Check if RunSelfProbe stopped after engBH.Stop()!
	select {
	case <-probeDone:
		t.Logf("[SelfProbe blackhole] exited promptly after Stop()")
	case <-time.After(500 * time.Millisecond):
		t.Logf("[FINDING] RunSelfProbe STILL RUNNING 500ms after ClientEngine.Stop() (uncancellable 6s http.Client timeout!)")
		writeProfileFiles(t, "selfprobe_detached_after_stop")
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 2*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL CarrierAuto after %v] %s | deltaG=%+d", settleDur, after, after.Goroutines-base.Goroutines)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	// Close blackhole sockets so RunSelfProbe unblocks cleanly before test exit
	bhMu.Lock()
	for _, c := range bhConns {
		_ = c.Close()
	}
	bhMu.Unlock()
	<-probeDone
}

// TestE2E_LifecycleChurn_H2Connect tests 40 cycles of H2Connect carrier over Reality + Helix Conflux.
func TestE2E_LifecycleChurn_H2Connect(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	runH2Cycle := func(profile string) (time.Duration, time.Duration) {
		port := pickFreePort(t)
		psk := fmt.Sprintf("h2-churn-%d", port)
		srv, err := core.StartServer(core.ServerConfig{
			TCPPort:             port,
			PSK:                 psk,
			SNI:                 "donor.local",
			RealityDonor:        donorAddr,
			StealthProfile:      profile,
			AllowPrivateForTest: true,
		})
		if err != nil {
			t.Fatalf("StartServer: %v", err)
		}
		spub := srv.ServerStaticPub()
		certPin := srv.CertPinHex()
		addr := fmt.Sprintf("127.0.0.1:%d", port)

		mpCfg := conflux.DefaultMultiPathConfig()
		mpCfg.StealthProfile = profile
		sess, err := conflux.NewClientSessionWithConfig(psk, helix_crypto.Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			StealthProfile:           profile,
		}, mpCfg, func() (io.ReadWriteCloser, string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, derr := h2connect.DialRealityWithOptions(ctx, addr, "donor.local", psk, h2connect.DialOptions{
				RealityOpts: reality.DialOptions{
					ServerCertPin:   certPin,
					ServerStaticPub: spub,
				},
				DisguiseHeaders:   true,
				EnableDataPadding: true,
				HandshakeTimeout:  5 * time.Second,
			})
			return c, "h2connect", derr
		})
		if err != nil {
			_ = srv.Close()
			t.Fatalf("NewClientSession H2Connect: %v", err)
		}

		st, err := sess.OpenStreamWithTarget(echoAddr)
		if err != nil {
			_ = sess.Close()
			_ = srv.Close()
			t.Fatalf("OpenStreamWithTarget: %v", err)
		}
		payload := make([]byte, 32*1024)
		_, _ = rand.Read(payload)
		go func() { _, _ = st.Write(payload) }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(st, got); err != nil {
			_ = st.Close()
			_ = sess.Close()
			_ = srv.Close()
			t.Fatalf("H2Connect ReadFull: %v", err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("H2Connect echo mismatch")
		}
		_ = st.Close()
		t0 := time.Now()
		_ = sess.Close()
		cDur := time.Since(t0)
		t1 := time.Now()
		_ = srv.Close()
		sDur := time.Since(t1)
		return cDur, sDur
	}

	runH2Cycle(core.StealthBalanced)
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE H2Connect] %s", base)

	const cycles = 40
	var maxCDur, maxSDur time.Duration
	for i := 0; i < cycles; i++ {
		prof := core.StealthBalanced
		if i%2 == 1 {
			prof = core.StealthDAITAMax
		}
		cd, sd := runH2Cycle(prof)
		if cd > maxCDur {
			maxCDur = cd
		}
		if sd > maxSDur {
			maxSDur = sd
		}
		if cd > 2*time.Second || sd > 2*time.Second {
			t.Errorf("H2Connect slow close cycle %d: sess.Close=%v srv.Close=%v", i, cd, sd)
		}
		if (i+1)%10 == 0 {
			t.Logf("[H2Connect cycle %02d] %s (maxSessClose=%v maxSrvClose=%v)", i+1, settleAndSnapshot(), maxCDur, maxSDur)
		}
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL H2Connect after %v] %s | deltaG=%+d deltaHeapInuse=%.2fMiB PooledBuf=%d",
		settleDur, after, after.Goroutines-base.Goroutines,
		float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024), after.PooledBufs)
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 || after.PooledBufs != 0 {
		writeProfileFiles(t, "e2e_h2connect")
		dumpGoroutineSummary(t, "e2e_h2connect")
		t.Errorf("LEAK DETECTED in H2Connect churn: baseG=%d afterG=%d pooledBuf=%d", base.Goroutines, after.Goroutines, after.PooledBufs)
	}
	if int64(after.HeapInuse)-int64(base.HeapInuse) > 3*1024*1024 {
		writeProfileFiles(t, "e2e_h2connect_heap_leak")
		t.Errorf("HEAP LEAK DETECTED in H2Connect churn: HeapInuse climbed %+.2f MiB (HeapObj %+d) across %d cycles!",
			float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024),
			int64(after.HeapObjects)-int64(base.HeapObjects), cycles)
	}
}

// TestE2E_LifecycleChurn_AnyTLS tests 40 cycles of AnyTLS v2 carrier lifecycle churn.
func TestE2E_LifecycleChurn_AnyTLS(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierAnyTLS, core.StealthBalanced, 16*1024)
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE AnyTLS] %s", base)

	const cycles = 40
	var maxStop, maxSrv time.Duration
	for i := 0; i < cycles; i++ {
		prof := core.StealthBalanced
		if i%2 == 1 {
			prof = core.StealthDAITAMax
		}
		sd, cd := runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierAnyTLS, prof, 16*1024)
		if sd > maxStop {
			maxStop = sd
		}
		if cd > maxSrv {
			maxSrv = cd
		}
		if sd > 2*time.Second || cd > 2*time.Second {
			t.Errorf("AnyTLS slow teardown cycle %d: stop=%v srvClose=%v", i, sd, cd)
		}
		if (i+1)%10 == 0 {
			t.Logf("[AnyTLS cycle %02d] %s (maxStop=%v maxSrv=%v)", i+1, settleAndSnapshot(), maxStop, maxSrv)
		}
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL AnyTLS after %v] %s | deltaG=%+d deltaHeapInuse=%.2fMiB",
		settleDur, after, after.Goroutines-base.Goroutines,
		float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024))
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 {
		writeProfileFiles(t, "e2e_anytls")
		dumpGoroutineSummary(t, "e2e_anytls")
		t.Errorf("LEAK DETECTED in AnyTLS churn: baseG=%d afterG=%d", base.Goroutines, after.Goroutines)
	}
	if int64(after.HeapInuse)-int64(base.HeapInuse) > 3*1024*1024 {
		writeProfileFiles(t, "e2e_anytls_heap_leak")
		t.Errorf("HEAP LEAK DETECTED in AnyTLS churn: HeapInuse climbed %+.2f MiB (HeapObj %+d) across %d cycles!",
			float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024),
			int64(after.HeapObjects)-int64(base.HeapObjects), cycles)
	}
}

// TestE2E_LifecycleChurn_NetGuiseHuma tests 40 cycles of NetGuise-Huma v2 carrier lifecycle churn.
func TestE2E_LifecycleChurn_NetGuiseHuma(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()
	donorAddr, _, stopDonor := startLocalTLSDonor(t, false)
	defer stopDonor()

	runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierHuma, core.StealthBalanced, 2048)
	baseGroups := captureGoroutineGroups()
	base := settleAndSnapshot()
	t.Logf("[BASELINE Huma] %s", base)

	const cycles = 40
	var maxStop, maxSrv time.Duration
	for i := 0; i < cycles; i++ {
		sd, cd := runSingleCoreCycle(t, echoAddr, donorAddr, core.CarrierHuma, core.StealthBalanced, 2048)
		if sd > maxStop {
			maxStop = sd
		}
		if cd > maxSrv {
			maxSrv = cd
		}
		if sd > 2*time.Second || cd > 2*time.Second {
			t.Errorf("Huma slow teardown cycle %d: stop=%v srvClose=%v", i, sd, cd)
		}
		if (i+1)%10 == 0 {
			t.Logf("[Huma cycle %02d] %s (maxStop=%v maxSrv=%v)", i+1, settleAndSnapshot(), maxStop, maxSrv)
		}
	}

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 4, 3*time.Second)
	diffs := diffGoroutineGroups(baseGroups, captureGoroutineGroups())
	t.Logf("[FINAL Huma after %v] %s | deltaG=%+d deltaHeapInuse=%.2fMiB",
		settleDur, after, after.Goroutines-base.Goroutines,
		float64(int64(after.HeapInuse)-int64(base.HeapInuse))/(1024*1024))
	if len(diffs) > 0 {
		t.Logf("[GOROUTINE DIFFS]:\n%s", joinLines(diffs))
	}
	if after.Goroutines > base.Goroutines+6 {
		writeProfileFiles(t, "e2e_huma")
		dumpGoroutineSummary(t, "e2e_huma")
		t.Errorf("LEAK DETECTED in NetGuise-Huma churn: baseG=%d afterG=%d", base.Goroutines, after.Goroutines)
	}
}

func joinLines(s []string) string {
	var b bytes.Buffer
	for _, l := range s {
		b.WriteString("  ")
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}
