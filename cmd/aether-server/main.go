package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/users"
	"proto-lab/pkg/aether/ztb"
)

func parseDonorPoolFlag(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseShortIDsFlag(raw string) ([][8]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out [][8]byte
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		sid, err := core.ParseShortID(p)
		if err != nil {
			return nil, err
		}
		out = append(out, sid)
	}
	return out, nil
}

func defaultIdentityKeyPath() string {
	if runtime.GOOS == "windows" {
		return "aether-server-identity.key"
	}
	return "/var/lib/aether/server_identity.key"
}

func defaultUsersFilePath() string {
	if runtime.GOOS == "windows" {
		return "aether-users.json"
	}
	return "/etc/aether/users.json"
}

func runUserCLI(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aether-server user <add|revoke|enable|delete|list|uri> [flags]")
		os.Exit(1)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("user "+sub, flag.ExitOnError)
	usersFile := fs.String("users-file", defaultUsersFilePath(), "Path to users.json")
	name := fs.String("name", "", "User label (or 16-hex ID for revoke/enable/delete/uri)")
	publicIP := fs.String("public-ip", "", "Public IP/host for generated aether:// URI")
	tcpPort := fs.Int("tcp-port", core.DefaultTCPPort, "Server TCP port")
	sni := fs.String("sni", "", "Primary Reality SNI (defaults to github.com)")
	identityKey := fs.String("identity-key", defaultIdentityKeyPath(), "Server identity key path for spub/certpin derivation")
	serverSeed := fs.String("server-seed", "", "Optional explicit 32-byte server seed")
	expiresHours := fs.Int("expires-hours", 0, "Optional expiry in hours from now (0 = never)")
	maxConns := fs.Int("max-conns", 0, "Optional concurrent Conflux session limit per user (0 = unlimited)")
	_ = fs.Parse(args[1:])

	store, err := users.NewStore(*usersFile)
	if err != nil {
		log.Fatalf("open users store %s: %v", *usersFile, err)
	}
	defer store.Close()

	printURI := func(rec users.Record) {
		if *publicIP == "" {
			return
		}
		var seed []byte
		if *serverSeed != "" {
			seed, err = core.DecodeKey32(*serverSeed)
			if err != nil {
				log.Fatalf("invalid -server-seed: %v", err)
			}
		}
		effSNI := strings.TrimSpace(*sni)
		if effSNI == "" {
			effSNI = "github.com"
		}
		spub, pin, perr := core.LoadServerIdentityPins(*identityKey, seed, effSNI)
		if perr != nil {
			log.Fatalf("load server pins: %v", perr)
		}
		cliCfg := core.DefaultConfig(*publicIP, rec.Secret)
		cliCfg.Name = "Aether (" + rec.Label + ")"
		cliCfg.TCPPort = *tcpPort
		cliCfg.ShortID = rec.ID
		cliCfg.MultiUserAuth = true
		cliCfg.SNI = effSNI
		cliCfg.QUICSNI = effSNI
		for _, d := range reality.DefaultDonors {
			h := strings.Split(d, ":")[0]
			if !strings.EqualFold(h, effSNI) {
				cliCfg.AltSNIs = append(cliCfg.AltSNIs, h)
			}
		}
		cliCfg.ServerStaticPub = spub
		cliCfg.ServerCertPin = pin
		fmt.Println("URI:", cliCfg.ToURI())
	}

	switch sub {
	case "add":
		var exp int64
		if *expiresHours > 0 {
			exp = time.Now().Add(time.Duration(*expiresHours) * time.Hour).Unix()
		}
		rec, err := store.AddUser(*name, exp, *maxConns)
		if err != nil {
			log.Fatalf("user add: %v", err)
		}
		fmt.Printf("Added user %q id=%s enabled=%v file=%s\n", rec.Label, rec.ID, rec.Enabled, *usersFile)
		printURI(rec)
	case "revoke":
		rec, err := store.SetEnabled(*name, false)
		if err != nil {
			log.Fatalf("user revoke: %v", err)
		}
		fmt.Printf("Revoked user %q id=%s (running server auto-kicks via fsnotify or SIGHUP)\n", rec.Label, rec.ID)
	case "enable":
		rec, err := store.SetEnabled(*name, true)
		if err != nil {
			log.Fatalf("user enable: %v", err)
		}
		fmt.Printf("Enabled user %q id=%s\n", rec.Label, rec.ID)
	case "delete", "rm":
		rec, err := store.DeleteUser(*name)
		if err != nil {
			log.Fatalf("user delete: %v", err)
		}
		fmt.Printf("Deleted user %q id=%s\n", rec.Label, rec.ID)
	case "uri":
		rec, ok, err := store.FindRecord(*name)
		if err != nil || !ok {
			log.Fatalf("user %q not found (err=%v)", *name, err)
		}
		if *publicIP == "" {
			log.Fatal("user uri requires -public-ip <HOST>")
		}
		printURI(rec)
	case "list", "ls":
		stats := store.ListStats()
		if len(stats) == 0 {
			fmt.Printf("No users configured in %s\n", *usersFile)
			return
		}
		fmt.Printf("%-18s %-18s %-8s %-10s %s\n", "LABEL", "ID", "ENABLED", "MAX_CONNS", "EXPIRES")
		for _, st := range stats {
			expStr := "never"
			if st.ExpiresAt > 0 {
				expStr = time.Unix(st.ExpiresAt, 0).UTC().Format(time.RFC3339)
			}
			fmt.Printf("%-18s %-18s %-8v %-10d %s\n", st.Label, st.ID, st.Enabled && !st.Expired, st.MaxConns, expStr)
		}
	default:
		log.Fatalf("unknown user subcommand %q (expected add|revoke|enable|delete|list|uri)", sub)
	}
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "user" {
		runUserCLI(os.Args[2:])
		return
	}
	mode := flag.String("mode", "server", "Run mode: 'server' (full exit server) or 'bridge' (Zero-Trust Domestic Bridge / Helix-ZTB)")
	publicIP := flag.String("public-ip", "", "Public IPv4 of this server (required for WebRTC ICE & QUICstep migration)")
	tcpPort := flag.Int("tcp-port", core.DefaultTCPPort, "Unified HTTPS/Huma/Bootstrap/Signaling TCP port (default 443; explicit overrides e.g. 8443 supported)")
	udpSidecarPort := flag.Int("udp-sidecar-port", 0, "Phase C: Stateless UDP-Sidecar port (0 = same as -tcp-port; -1 = disabled)")
	xhttpPath := flag.String("xhttp-path", "/api/v2/xhttp", "Phase D: CDN Split-HTTP route prefix")
	xhttpOrigin := flag.String("xhttp-origin", "", "Phase D: Optional local HTTP origin listener (e.g. 127.0.0.1:8080) for Cloudflare Tunnel / Caddy / Nginx")
	quicPort := flag.Int("quic-port", core.DefaultTCPPort, "MASQUE QUIC UDP port (default 443)")
	rtcPort := flag.Int("rtc-port", 8444, "Obscura-RTP WebRTC UDP port")
	watmPort := flag.Int("watm-port", 0, "Optional WATER WASM TCP port (0 = disabled)")
	watmPath := flag.String("watm-path", "", "Optional path to .wasm WATM module")
	psk := flag.String("psk", "", "Pre-shared key (auto-generated if empty)")
	usersFile := flag.String("users-file", "", "Optional path to users.json for v8.0 O(1) per-user accounts + hot-reload")
	disableLegacyPSK := flag.Bool("disable-legacy-psk", false, "Reject legacy single-PSK connections when -users-file has users")
	identityKey := flag.String("identity-key", defaultIdentityKeyPath(), "Path to persistent 32-byte server static X25519 seed (mode 0600)")
	serverSeed := flag.String("server-seed", "", "Optional explicit 32-byte hex/base64url server static X25519 seed (overrides -identity-key)")
	allowedShortIDsFlag := flag.String("allowed-short-ids", "", "Optional comma-separated 16-hex-char allowed Reality ShortIDs (empty allows default all-zero)")
	sni := flag.String("sni", "", "Cover TLS SNI (defaults to active Reality donor host)")
	realityDonor := flag.String("reality-donor", "", "Real TLS 1.3 donor host:port for unauthenticated probers (empty = rotating 0x1301 ParityCompatible pool)")
	donorPool := flag.String("donor-pool", "", "Comma-separated rotating 0x1301 ParityCompatible donor host:port candidates (empty = curated default pool)")
	donorAuto := flag.Bool("donor-auto", false, "Auto-select nearby TLS 1.3+H2 Reality donor")
	stealthProfile := flag.String("stealth-profile", core.StealthBalanced, "Anti-ML shaping profile: 'balanced' (<=15% BWO, 0ms) or 'daita-max' (<=2.4x BWO)")
	anytlsPadding := flag.String("anytls-padding", "", "Optional AnyTLS v2 server-pushed PaddingScheme override")
	upstream := flag.String("upstream", "", "Bridge mode only: foreign Exit server host:port (e.g. 2.26.137.58:443)")
	upstreamSNI := flag.String("upstream-sni", "github.com", "Bridge mode only: Hop-2 outer SNI to foreign Exit server")
	upstreamPSK := flag.String("upstream-psk", "", "Bridge mode only: Hop-2 outer transport PSK (defaults to -psk)")
	upstreamSpub := flag.String("upstream-spub", "", "Bridge mode only (ZTB v2): foreign Exit server 32B static pubkey (base64url/hex)")
	upstreamCertPin := flag.String("upstream-certpin", "", "Bridge mode only (ZTB v2): foreign Exit server SHA-256 certpin")
	bridgeJitterMs := flag.Int("bridge-jitter-ms", 8, "Bridge mode only: max MUFFLER cross-hop decorrelation jitter in ms (-1 to disable)")
	videoPPF := flag.Int("video-ppf", 5, "Obscura-FEC packets per 33ms video frame (5 = ~135 KB/s)")
	diagLog := flag.String("diag-log", "/var/log/aether/server_diag.jsonl", "Rotating JSONL diagnostics log path (empty to disable)")
	analyzeFile := flag.String("analyze", "", "Offline analyzer mode: parse a server/client JSONL log file and print diagnostic summary")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if *analyzeFile != "" {
		snap, err := diag.AnalyzeJSONLFile(*analyzeFile)
		if err != nil {
			log.Fatalf("analyze %s: %v", *analyzeFile, err)
		}
		fmt.Printf("=== Aether Log Analyzer (%s, side=%s) ===\n", *analyzeFile, snap.Side)
		fmt.Printf("Total events: %d | Total errors: %d\n\n", snap.TotalEvents, snap.TotalErrors)
		fmt.Println("Per-carrier metrics:")
		for _, k := range []string{"helix", "anytls", "obscura", "huma", "masque", "proxy"} {
			if m, ok := snap.Carriers[k]; ok {
				fmt.Printf("  %-8s sessions=%d(fail=%d) streams_ok=%d fail=%d rate=%.1f%% p50=%.0fms p95=%.0fms ttfb50=%.0fms tx=%dB rx=%dB errs=%v\n",
					k, m.SessionsStarted, m.SessionsFailed, m.StreamsOK, m.StreamsFailed, m.SuccessRatePct, m.ConnectP50Ms, m.ConnectP95Ms, m.TTFBP50Ms, m.TxBytes, m.RxBytes, m.ErrorBreakdown)
			}
		}
		fmt.Println("\nAuto-diagnosed findings:")
		for _, f := range snap.Findings {
			fmt.Printf("  [%s] (%s/%s) %s\n      Hint: %s\n", f.Severity, f.Carrier, f.Code, f.Summary, f.Hint)
		}
		if len(snap.RecentErrors) > 0 {
			fmt.Println("\nLast 10 errors:")
			start := len(snap.RecentErrors) - 10
			if start < 0 {
				start = 0
			}
			for _, ev := range snap.RecentErrors[start:] {
				b, _ := json.Marshal(ev)
				fmt.Println(" ", string(b))
			}
		}
		return
	}
	if *mode == "bridge" {
		if *upstream == "" || *psk == "" {
			log.Fatal("Bridge mode requires -upstream <EXIT_HOST:PORT> and -psk <BRIDGE_TRANSPORT_PSK>")
		}
		var bSeed []byte
		if *serverSeed != "" {
			var err error
			bSeed, err = core.DecodeKey32(*serverSeed)
			if err != nil {
				log.Fatalf("invalid -server-seed: %v", err)
			}
		} else {
			bSeed = make([]byte, 32)
			_, _ = rand.Read(bSeed)
		}
		var upSpub []byte
		if *upstreamSpub != "" {
			var err error
			upSpub, err = core.DecodeKey32(*upstreamSpub)
			if err != nil {
				log.Fatalf("invalid -upstream-spub: %v", err)
			}
		}
		var bridgeUserLookup func([8]byte) (string, bool)
		var bridgeUsers *users.Store
		if *usersFile != "" {
			var uerr error
			bridgeUsers, uerr = users.NewStore(*usersFile)
			if uerr != nil {
				log.Fatalf("bridge users store %s: %v", *usersFile, uerr)
			}
			defer bridgeUsers.Close()
			_ = bridgeUsers.StartWatch(nil)
			bridgeUserLookup = bridgeUsers.LookupSecret
		}
		br, err := ztb.Start(ztb.Config{
			ListenAddr:        fmt.Sprintf(":%d", *tcpPort),
			BridgeSNI:         *sni,
			BridgeDonor:       *realityDonor,
			BridgePSK:         *psk,
			BridgeStaticSeed:  bSeed,
			BridgeUserLookup:  bridgeUserLookup,
			UpstreamAddr:      *upstream,
			UpstreamSNI:       *upstreamSNI,
			UpstreamPSK:       *upstreamPSK,
			UpstreamStaticPub: upSpub,
			UpstreamCertPin:   *upstreamCertPin,
			MaxJitterMs:       *bridgeJitterMs,
		})
		if err != nil {
			log.Fatalf("start helix-ztb v2 bridge: %v", err)
		}
		defer br.Close()
		if pub := br.BridgeStaticPub(); len(pub) == 32 {
			log.Printf("[Helix-ZTB v2] Bridge spub=%s certpin=%s", core.EncodeKey32(pub), br.CertPinHex())
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Println("Helix-ZTB v2 bridge stopping cleanly.")
		return
	}
	if *publicIP == "" {
		log.Fatal("Please pass -public-ip <YOUR_SERVER_PUBLIC_IP>")
	}
	if *psk == "" {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		*psk = hex.EncodeToString(b)
		log.Printf("[Aether] Auto-generated PSK: %s", *psk)
	}

	var explicitSeed []byte
	if *serverSeed != "" {
		var err error
		explicitSeed, err = core.DecodeKey32(*serverSeed)
		if err != nil {
			log.Fatalf("invalid -server-seed: %v", err)
		}
	}
	allowedShortIDs, err := parseShortIDsFlag(*allowedShortIDsFlag)
	if err != nil {
		log.Fatalf("invalid -allowed-short-ids: %v", err)
	}

	srv, err := core.StartServer(core.ServerConfig{
		PublicIP:            *publicIP,
		TCPPort:             *tcpPort,
		UDPSidecarPort:      *udpSidecarPort,
		XHTTPPath:           *xhttpPath,
		XHTTPOriginAddr:     *xhttpOrigin,
		QUICPort:            *quicPort,
		RTCPort:             *rtcPort,
		WATMPort:            *watmPort,
		WATMPath:            *watmPath,
		PSK:                      *psk,
		UsersFile:                *usersFile,
		DisableLegacyPSK:         *disableLegacyPSK,
		ServerStaticSeed:         explicitSeed,
		RequireExplicitServerKey: true,
		AllowedShortIDs:          allowedShortIDs,
		IdentityKeyPath:     *identityKey,
		SNI:                 *sni,
		RealityDonor:        *realityDonor,
		DonorAuto:           *donorAuto,
		DonorCandidates:     parseDonorPoolFlag(*donorPool),
		StealthProfile:      core.NormalizeStealthProfile(*stealthProfile),
		AnyTLSPaddingScheme: *anytlsPadding,
		VideoFPSPkt:         *videoPPF,
		DiagLogPath:         *diagLog,
	})
	if err != nil {
		log.Fatalf("start aether-server: %v", err)
	}
	defer srv.Close()

	// Print ready-to-paste client URI for Windows & Android with spub & certpin!
	cliCfg := core.DefaultConfig(*publicIP, *psk)
	cliCfg.TCPPort = *tcpPort
	cliCfg.QUICPort = *quicPort
	cliCfg.RTCPort = *rtcPort
	cliCfg.SNI = srv.EffectiveSNI()
	cliCfg.QUICSNI = srv.EffectiveSNI()
	cliCfg.AltSNIs = srv.AllowedAltSNIs()
	cliCfg.ServerStaticPub = srv.ServerStaticPubB64()
	cliCfg.ServerCertPin = srv.CertPinB64()
	cliCfg.StealthProfile = core.NormalizeStealthProfile(*stealthProfile)
	cliCfg.DonorAuto = *donorAuto
	cliCfg.VideoFPSPkt = *videoPPF

	fmt.Println("==================================================================")
	fmt.Println("AETHER-HELIX v8.0 CLIENT CONFIG URI (paste into Windows PC or Android App):")
	fmt.Println(cliCfg.ToURI())
	fmt.Println("==================================================================")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	hup := notifyReloadSignal()
	for {
		select {
		case <-hup:
			if err := srv.ReloadUsers(); err != nil {
				log.Printf("[Aether] SIGHUP users reload failed: %v", err)
			} else if srv.UserStore() != nil {
				log.Printf("[Aether] SIGHUP reloaded users store (%d users)", srv.UserStore().Count())
			}
		case <-sig:
			log.Println("Aether server stopping cleanly.")
			return
		}
	}
}
