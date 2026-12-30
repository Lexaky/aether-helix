package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/version"
)

func main() {
	// CL-15: Restrict default file/socket creation mask before starting any goroutine or listener.
	applyPrivateUmask()

	// Android Optimization: bound Go heap to 48 MiB to prevent Android LMK kills and smooth GC pauses!
	debug.SetMemoryLimit(48 << 20)
	debug.SetGCPercent(100)

	apiSock := flag.String("api-sock", "", "Required private Unix domain socket path for JSON control API (chmod 0600, SO_PEERCRED)")
	tunSock := flag.String("tun-sock", "", "Optional private Unix domain socket path to receive Android VpnService TUN fd via SCM_RIGHTS")
	cronetSock := flag.String("cronet-sock", "", "Optional private Unix domain socket path for :vpn CronetCarrier bidirectional stream bridge")
	telemetryDir := flag.String("telemetry-dir", "", "Optional Stage-3 R0 rotating JSONL field telemetry directory")
	netProfilesPath := flag.String("net-profiles", "", "Optional private 0600 JSON store for C2 local salted per-network dial profiles")
	dialLogPath := flag.String("dial-log", "", "Optional opt-in C1 local JSONL dial decision log (off by default)")
	dialBanditMode := flag.String("dial-bandit", "off", "Optional C4 contextual dial bandit mode: off (default) | shadow | active")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// AUD-06: Fail closed unless both private Unix control socket and session AETHER_API_TOKEN are provided.
	if strings.TrimSpace(*apiSock) == "" {
		log.Fatal("[SEC] -api-sock is required (TCP loopback control API is permanently disabled)")
	}
	apiToken := strings.TrimSpace(os.Getenv("AETHER_API_TOKEN"))
	// CL-15: Immediately scrub session token from process environment after reading.
	_ = os.Unsetenv("AETHER_API_TOKEN")
	if len(apiToken) < 16 {
		log.Fatal("[SEC] AETHER_API_TOKEN env var (>=16 chars) is required")
	}

	engine := core.NewClientEngine()
	engine.SetLowMemoryMode(true)
	if np := strings.TrimSpace(*netProfilesPath); np != "" {
		_ = engine.AttachNetworkProfileStore(np)
	}
	if dlp := strings.TrimSpace(*dialLogPath); dlp != "" {
		if err := engine.SetDialLogPath(dlp); err != nil {
			log.Printf("[WARN] dial-log init failed (%s): %v", dlp, err)
		}
	}
	engine.SetDialBanditMode(core.NormalizeDialBanditMode(*dialBanditMode))
	outerDialer := newAndroidOuterDialer()
	engine.SetOuterDialer(outerDialer.DialContext)
	if td := strings.TrimSpace(*telemetryDir); td != "" {
		if terr := engine.SetTelemetryDir(td, "android", true, true); terr != nil {
			log.Printf("[WARN] R0 telemetry init failed (%s): %v", td, terr)
		} else {
			engine.Logf("R0 полевой сборщик активен -> %s", td)
		}
	}
	tunMgr := newTunManager(engine)
	tunMgr.SetAPIToken(apiToken)
	if strings.TrimSpace(*tunSock) != "" {
		if err := tunMgr.StartListener(*tunSock); err != nil {
			log.Printf("[WARN] tun-sock listener failed (%s): %v", *tunSock, err)
		}
	}

	var cronet *cronetBridge
	if strings.TrimSpace(*cronetSock) != "" {
		cronet = newCronetBridge(*cronetSock, apiToken)
		if cronet.AttachToEngine(engine) {
			engine.Logf("CronetCarrier Unix bridge wired at %s", *cronetSock)
		}
	}

	ctrlLn, err := newControlUnixListener(*apiSock, uint32(os.Getuid()))
	if err != nil {
		log.Fatalf("[SEC] control unix socket init failed: %v", err)
	}

	mux := newControlMuxWithDialer(engine, tunMgr, cronet, outerDialer)
	srv := &http.Server{
		Handler:           requireAPIToken(apiToken, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("[Aether Android Core v%s] Control API listening on unix://%s (0600, SO_PEERCRED uid=%d + AETHER_API_TOKEN)", version.Version, *apiSock, os.Getuid())
		if err := srv.Serve(ctrlLn); err != nil && err != http.ErrServerClosed {
			log.Fatalf("control api serve: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	tunMgr.Close()
	engine.Stop()
	engine.CloseDialLog()
	engine.CloseTelemetry()
	_ = srv.Close()
	_ = ctrlLn.Close()
}
