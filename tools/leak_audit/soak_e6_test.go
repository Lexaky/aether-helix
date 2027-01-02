package leak_audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/udpsidecar"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/xhttp_carrier"
	"proto-lab/pkg/fep"
)

var (
	e6SoakDuration  = flag.Duration("e6-soak", 8*time.Second, "duration for E6 multi-subsystem stress & leak soak test (e.g. -e6-soak=24h)")
	e6SoakPace      = flag.Duration("e6-pace", 0, "optional inter-iteration sleep per worker for low-CPU 24h VPS soak (e.g. 150ms)")
	e6ReportEvery   = flag.Duration("e6-report-interval", 0, "optional periodic telemetry & pprof snapshot interval (e.g. 30m)")
	e6ProfileDir    = flag.String("e6-profile-dir", "", "optional directory to save periodic start/mid/end pprof heap & goroutine profiles")
)

func sleepOrStop(d time.Duration, stopCh <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func saveSoakProfile(dir, tag string) {
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	if p := pprof.Lookup("goroutine"); p != nil {
		var buf bytes.Buffer
		_ = p.WriteTo(&buf, 1)
		_ = os.WriteFile(filepath.Join(dir, tag+"_goroutine.txt"), buf.Bytes(), 0o644)
	}
	runtime.GC()
	if f, err := os.Create(filepath.Join(dir, tag+"_heap.pprof")); err == nil {
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
}

type e6SoakStats struct {
	midSnap     runtimeSnap
	tcpIters    int64
	udpIters    int64
	xhttpIters  int64
	rotIters    int64
	revokeIters int64
	kickedTotal int64
	policyIters int64
	errCount    int64
}

func runE6MultiSubsystemSoak(t *testing.T, dur time.Duration) e6SoakStats {
	t.Helper()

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

	userFile := filepath.Join(t.TempDir(), "e6_users.json")
	store, err := users.NewStore(userFile)
	if err != nil {
		t.Fatalf("users.NewStore: %v", err)
	}
	uBase, err := store.AddUser("soak-primary", 0, 0)
	if err != nil {
		t.Fatalf("AddUser primary: %v", err)
	}
	uBaseID, err := users.ParseUserID(uBase.ID)
	if err != nil {
		t.Fatalf("ParseUserID primary: %v", err)
	}

	xhttpRC := fep.NewReplayCache()
	srvOpts := helix_crypto.Options{
		ServerStaticSeed:         seed,
		RequireExplicitServerKey: true,
		RatchetBytes:             32 * 1024,
		AnonPQRing:               ring,
		AnonUserLookup:           store.LookupSecret,
	}
	srvReg := conflux.NewServerRegistryWithConfig("", srvOpts, conflux.DefaultMultiPathConfig(), func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	srvReg.SetIdleTimeouts(2*time.Second, 200*time.Millisecond)
	// Unpaced single-user loopback soak creates >32 zero-leg sessions/sec (before 1s zero-leg GC);
	// disable CF-15's default 32/user cap here to match uBase's maxConns=0 soak profile.
	srvReg.SetMaxSessionsPerUser(0)
	srvReg.SetUserCallbacks(store.TryAcquireSession, store.ReleaseSession)
	var kickedTotal atomic.Int64
	store.OnRevoke(func(uid [8]byte) {
		kickedTotal.Add(int64(srvReg.KickUser(uid)))
	})

	xsrv := xhttp_carrier.NewServer("", xhttp_carrier.ServerOptions{
		BasePath:         xhttp_carrier.DefaultBasePath,
		ServerStaticPub:  srvPub,
		ServerStaticPriv: srvPriv,
		AnonPQRing:       ring,
		UserLookup:       store.LookupSecret,
		ReplayCache:      xhttpRC,
		SessionIdle:      2 * time.Second,
	}, func(raw io.ReadWriteCloser) {
		defer raw.Close()
		_, _ = io.Copy(raw, raw)
	})
	xts := httptest.NewUnstartedServer(xsrv)
	xts.EnableHTTP2 = true
	xts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	xts.StartTLS()
	xHost := strings.TrimPrefix(xts.URL, "https://")

	stopCh := make(chan struct{})
	var (
		tcpIters    atomic.Int64
		udpIters    atomic.Int64
		xhttpIters  atomic.Int64
		rotIters    atomic.Int64
		revokeIters atomic.Int64
		policyIters atomic.Int64
		errCount    atomic.Int64
		errSamplesM sync.Mutex
		errSamples  []string
	)
	recordErr := func(worker string, err error) {
		errCount.Add(1)
		errSamplesM.Lock()
		if len(errSamples) < 10 {
			errSamples = append(errSamples, fmt.Sprintf("%s: %v", worker, err))
		}
		errSamplesM.Unlock()
	}

	pace := *e6SoakPace
	reportEvery := *e6ReportEvery
	profDir := strings.TrimSpace(*e6ProfileDir)

	var wg sync.WaitGroup

	// Worker 1: HLXA + Conflux multiplexed TCP session cycles with frequent ratchets
	wg.Add(1)
	go func() {
		defer wg.Done()
		payload := make([]byte, 48*1024)
		_, _ = rand.Read(payload)
		buf := make([]byte, len(payload))
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			ep, ek, ok := ring.Active()
			if !ok {
				continue
			}
			var legWG sync.WaitGroup
			cliOpts := helix_crypto.Options{
				ServerStaticPub:          srvPub,
				RequireExplicitServerKey: true,
				RatchetBytes:             32 * 1024,
				AnonPQUserID:             uBaseID,
				AnonPQEpoch:              ep,
				AnonPQEK:                 ek,
			}
			sessCfg := conflux.DefaultMultiPathConfig()
			sessCfg.TargetLegs = 1
			sess, err := conflux.NewClientSessionWithConfig(uBase.Secret, cliOpts, sessCfg, func() (io.ReadWriteCloser, string, error) {
				c1, c2 := net.Pipe()
				legWG.Add(1)
				go func() {
					defer legWG.Done()
					_ = srvReg.HandleCarrierLeg(c2, "direct")
					_ = c2.Close()
				}()
				return c1, "direct", nil
			})
			if err != nil {
				recordErr("tcp-dial", err)
				legWG.Wait()
				if !sleepOrStop(pace, stopCh) {
					return
				}
				continue
			}
			st, err := sess.OpenStream()
			if err == nil {
				var rw sync.WaitGroup
				rw.Add(1)
				go func() {
					defer rw.Done()
					_, _ = st.Write(payload)
				}()
				_, rerr := io.ReadFull(st, buf)
				rw.Wait()
				if rerr == nil && bytes.Equal(buf, payload) {
					tcpIters.Add(1)
				} else {
					recordErr("tcp-io", rerr)
				}
				_ = st.Close()
			} else {
				recordErr("tcp-open", err)
			}
			_ = sess.Close()
			legWG.Wait()
			if !sleepOrStop(pace, stopCh) {
				return
			}
		}
	}()

	// Worker 2: UDP-Sidecar BulkStream (Direction D BBRv3+SW-RLNC) under 5% packet loss
	wg.Add(1)
	go func() {
		defer wg.Done()
		payload := make([]byte, 32*1024)
		_, _ = rand.Read(payload)
		buf := make([]byte, len(payload))
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			var cliPtr, srvPtr atomic.Pointer[udpsidecar.BulkStream]
			var seqDrop atomic.Uint64
			cli := udpsidecar.NewBulkStream(1, udpsidecar.BulkConfig{TargetMbps: 80, EnableFEC: true}, func(pt byte, f, sq uint32, p []byte) error {
				if seqDrop.Add(1)%20 == 7 {
					return nil
				}
				cp := append([]byte(nil), p...)
				if s := srvPtr.Load(); s != nil {
					s.HandlePacket(udpsidecar.Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
				}
				return nil
			})
			srv := udpsidecar.NewBulkStream(1, udpsidecar.BulkConfig{TargetMbps: 80, EnableFEC: true}, func(pt byte, f, sq uint32, p []byte) error {
				cp := append([]byte(nil), p...)
				if c := cliPtr.Load(); c != nil {
					c.HandlePacket(udpsidecar.Packet{Type: pt, FlowID: f, SubSeq: sq, Payload: cp})
				}
				return nil
			})
			cliPtr.Store(cli)
			srvPtr.Store(srv)

			var rw sync.WaitGroup
			rw.Add(1)
			go func() {
				defer rw.Done()
				_, _ = cli.Write(payload)
			}()
			_, rerr := io.ReadFull(srv, buf)
			rw.Wait()
			if rerr == nil && bytes.Equal(buf, payload) {
				udpIters.Add(1)
			} else {
				recordErr("udp-io", rerr)
			}
			cliPtr.Store(nil)
			srvPtr.Store(nil)
			_ = cli.Close()
			_ = srv.Close()
			if !sleepOrStop(pace, stopCh) {
				return
			}
		}
	}()

	// Worker 3: Helix-XHTTP TLS 1.3 HTTP/2 + R4 Bearer r4.<b64> across live epoch rotations
	wg.Add(1)
	go func() {
		defer wg.Done()
		payload := make([]byte, 24*1024)
		_, _ = rand.Read(payload)
		buf := make([]byte, len(payload))
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			ep, ek, ok := ring.Active()
			if !ok {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, err := xhttp_carrier.Dial(ctx, xhttp_carrier.DialOptions{
				BasePath:           xhttp_carrier.DefaultBasePath,
				UploadHost:         xHost,
				SNI:                "soak.cdn.example",
				PSK:                uBase.Secret,
				UserID:             uBaseID,
				MultiUserAuth:      true,
				ServerStaticPub:    srvPub,
				AnonPQEpoch:        ep,
				AnonPQEK:           ek,
				InsecureSkipVerify: true,
			})
			cancel()
			if err != nil {
				recordErr("xhttp-dial", err)
				continue
			}
			var rw sync.WaitGroup
			rw.Add(1)
			var werr error
			go func() {
				defer rw.Done()
				_, werr = st.Write(payload)
			}()
			_, rerr := io.ReadFull(st, buf)
			rw.Wait()
			if rerr == nil && bytes.Equal(buf, payload) {
				xhttpIters.Add(1)
			} else {
				recordErr("xhttp-io", fmt.Errorf("read=%v write=%v", rerr, werr))
			}
			_ = st.Close()
			if !sleepOrStop(pace, stopCh) {
				return
			}
		}
	}()

	// Worker 4: Periodic AnonPQKeyRing epoch rotations + ephemeral user add/revoke/delete cycles
	wg.Add(1)
	go func() {
		defer wg.Done()
		rotEvery := 900 * time.Millisecond
		if pace > 0 && dur >= time.Minute {
			rotEvery = 30 * time.Second
		}
		tick := time.NewTicker(rotEvery)
		defer tick.Stop()
		n := 0
		for {
			select {
			case <-stopCh:
				return
			case <-tick.C:
				n++
				if _, _, err := ring.Rotate(); err == nil {
					rotIters.Add(1)
				}
				rec, err := store.AddUser(fmt.Sprintf("ephemeral-%d", n), 0, 4)
				if err == nil {
					_, _ = store.SetEnabled(rec.ID, false)
					_, _ = store.DeleteUser(rec.ID)
					revokeIters.Add(1)
				}
			}
		}
	}()

	// Worker 5: DialPolicy network handovers (wifi <-> lte) + OOB escalation + freeze revert stress
	wg.Add(1)
	go func() {
		defer wg.Done()
		dp := core.NewDialPolicy(nil)
		cands := []string{"a.example", "b.example", "c.example", "d.example"}
		nets := []string{"wifi:home-1", "lte:yota-1", "lte:mts-2"}
		i := 0
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			dp.Observe(core.DialEvent{
				Kind:            core.DialEventNetworkChanged,
				NetworkIdentity: nets[i%len(nets)],
				Candidates:      cands,
			})
			dp.Observe(core.DialEvent{
				Kind:       core.DialEventDialTimeout,
				Phase:      reality.DialPhaseClientHelloSent,
				SNI:        cands[i%len(cands)],
				DesyncMode: reality.DesyncNone,
				Candidates: cands,
			})
			dp.Observe(core.DialEvent{
				Kind:       core.DialEventDialSuccess,
				SNI:        cands[(i+1)%len(cands)],
				DesyncMode: reality.DesyncTCPOOB,
				Carrier:    "direct",
				Candidates: cands,
			})
			dp.Observe(core.DialEvent{
				Kind:       core.DialEventEarlyCurtain,
				SNI:        cands[(i+1)%len(cands)],
				DesyncMode: reality.DesyncTCPOOB,
				Curtain:    true,
				RxBytes:    19_000,
				Candidates: cands,
			})
			policyIters.Add(1)
			i++
			if pace > 0 {
				if !sleepOrStop(pace, stopCh) {
					return
				}
			} else if i%50 == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	// Periodic telemetry & midpoint snapshot loop
	startAt := time.Now()
	endAt := startAt.Add(dur)
	midAt := startAt.Add(dur / 2)
	var mid runtimeSnap
	midTaken := false
	tickIdx := 0
	var repTicker *time.Ticker
	var repC <-chan time.Time
	if reportEvery > 0 {
		repTicker = time.NewTicker(reportEvery)
		repC = repTicker.C
		defer repTicker.Stop()
	}
	saveSoakProfile(profDir, "start")
	endTimer := time.NewTimer(dur)
	defer endTimer.Stop()
	midTimer := time.NewTimer(dur / 2)
	defer midTimer.Stop()

	for done := false; !done; {
		select {
		case <-endTimer.C:
			done = true
		case <-midTimer.C:
			if !midTaken {
				mid = settleAndSnapshot()
				midTaken = true
				saveSoakProfile(profDir, "midpoint")
				t.Logf("[E6 MIDPOINT %s] %s | tcp=%d udp=%d xhttp=%d rot=%d revoke=%d policy=%d errs=%d",
					time.Since(startAt).Round(time.Second), mid, tcpIters.Load(), udpIters.Load(), xhttpIters.Load(),
					rotIters.Load(), revokeIters.Load(), policyIters.Load(), errCount.Load())
			}
		case <-repC:
			tickIdx++
			snap := settleAndSnapshot()
			saveSoakProfile(profDir, fmt.Sprintf("tick_%03d", tickIdx))
			t.Logf("[E6 TICK #%d elapsed=%s rem=%s] %s | tcp=%d udp=%d xhttp=%d rot=%d revoke=%d policy=%d errs=%d",
				tickIdx, time.Since(startAt).Round(time.Second), time.Until(endAt).Round(time.Second),
				snap, tcpIters.Load(), udpIters.Load(), xhttpIters.Load(),
				rotIters.Load(), revokeIters.Load(), policyIters.Load(), errCount.Load())
		}
	}
	_ = midAt
	close(stopCh)
	wg.Wait()

	// Tear down all servers & crypto rings cleanly before returning so GC can reclaim all heap!
	_ = xsrv.Close()
	xts.Close()
	_ = srvReg.Close()
	_ = store.Close()
	ring.Close()

	if len(errSamples) > 0 {
		t.Logf("[E6 ERR SAMPLES] %s", strings.Join(errSamples, " | "))
	}
	return e6SoakStats{
		midSnap:     mid,
		tcpIters:    tcpIters.Load(),
		udpIters:    udpIters.Load(),
		xhttpIters:  xhttpIters.Load(),
		rotIters:    rotIters.Load(),
		revokeIters: revokeIters.Load(),
		kickedTotal: kickedTotal.Load(),
		policyIters: policyIters.Load(),
		errCount:    errCount.Load(),
	}
}

// TestE6MultiSubsystemSoakAudit executes V2 E6 / Stage 8.5 mixed-load stress & memory/goroutine soak.
func TestE6MultiSubsystemSoakAudit(t *testing.T) {
	dur := *e6SoakDuration
	if dur < 2*time.Second {
		dur = 2 * time.Second
	}

	base := settleAndSnapshot()
	t.Logf("[E6 BASELINE] %s (soak=%v)", base, dur)

	st := runE6MultiSubsystemSoak(t, dur)

	after, settleDur := waitForGoroutineSettle(base.Goroutines, 8, 4*time.Second)
	deltaG := after.Goroutines - base.Goroutines
	deltaHeapMiB := float64(int64(after.HeapAlloc)-int64(base.HeapAlloc)) / (1024 * 1024)

	// Verify pprof heap profile can be materialized cleanly without retained soak structures.
	var hp bytes.Buffer
	runtime.GC()
	_ = pprof.WriteHeapProfile(&hp)

	t.Logf("[E6 FINAL] %s (settle=%v, deltaG=%+d, deltaHeap=%+.2fMiB, heapProf=%dB) | tcp=%d udp=%d xhttp=%d rot=%d revoke=%d kicked=%d policy=%d errs=%d",
		after, settleDur, deltaG, deltaHeapMiB, hp.Len(),
		st.tcpIters, st.udpIters, st.xhttpIters,
		st.rotIters, st.revokeIters, st.kickedTotal, st.policyIters, st.errCount)
	saveSoakProfile(strings.TrimSpace(*e6ProfileDir), "final")

	if st.tcpIters < 5 || st.udpIters < 5 || st.xhttpIters < 5 || st.rotIters < 2 || st.revokeIters < 2 {
		t.Fatalf("soak workloads made insufficient progress: tcp=%d udp=%d xhttp=%d rot=%d revoke=%d",
			st.tcpIters, st.udpIters, st.xhttpIters, st.rotIters, st.revokeIters)
	}
	if st.errCount > 0 {
		t.Fatalf("unexpected transient errors during soak: %d", st.errCount)
	}
	if after.PooledBufs != 0 {
		t.Fatalf("Conflux pooled buffer leak: %d buffers still in use", after.PooledBufs)
	}
	if deltaG > 8 {
		dumpGoroutineSummary(t, "E6_LEAK")
		t.Fatalf("goroutine leak after E6 multi-subsystem soak: base=%d after=%d (delta=%+d)", base.Goroutines, after.Goroutines, deltaG)
	}
	if deltaHeapMiB > 20.0 {
		t.Fatalf("excessive settled HeapAlloc growth after E6 soak: %+.2f MiB (limit 20.0 MiB)", deltaHeapMiB)
	}
}
