package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/netutil"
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
	return "/var/lib/aether/identity.key"
}

func defaultTelemetryDir() string {
	return ""
}

func defaultUsersFilePath() string {
	if runtime.GOOS == "windows" {
		return "aether-users.json"
	}
	return "/var/lib/aether/users.json"
}

// buildCLIUserURI builds a per-user R7 Block-A-Mole `aether://` URI using the shared
// core.BuildUserURI helper so CLI and server emit identical keyed k-anonymous SNI subsets (§4.1 / RL-02).
func buildCLIUserURI(rec users.Record, publicIP string, tcpPort int, primarySNI, donorPoolRaw string, epoch uint64, identityKey, serverSeed string) (string, error) {
	var seed []byte
	if serverSeed != "" {
		var err error
		seed, err = core.DecodeKey32(serverSeed)
		if err != nil {
			return "", fmt.Errorf("invalid -server-seed: %w", err)
		}
	} else if strings.TrimSpace(identityKey) != "" {
		var err error
		seed, err = core.LoadOrCreateServerSeed(identityKey)
		if err != nil {
			return "", fmt.Errorf("load server identity seed: %w", err)
		}
	}
	pool := parseDonorPoolFlag(donorPoolRaw)
	if len(pool) == 0 {
		pool = reality.DefaultDonors
	}
	pinSNI := strings.TrimSpace(primarySNI)
	if pinSNI == "" {
		pinSNI = "github.com"
	}
	spub, pin, err := core.LoadServerIdentityPins(identityKey, seed, pinSNI)
	if err != nil {
		return "", fmt.Errorf("load server pins: %w", err)
	}
	return core.BuildUserURI(rec, core.UserURIOptions{
		PublicHost:       publicIP,
		TCPPort:          tcpPort,
		PrimarySNI:       primarySNI,
		DonorPool:        pool,
		Epoch:            epoch,
		ServerStaticSeed: seed,
		ServerStaticPub:  spub,
		ServerCertPin:    pin,
	}), nil
}

// shouldPrintStartupLegacyURI reports whether the server should print a legacy single-PSK URI
// to stdout at startup (§4.4: disabled by default, requires -print-uri, never with -disable-legacy-psk).
func shouldPrintStartupLegacyURI(printURI, disableLegacyPSK bool) bool {
	return printURI && !disableLegacyPSK
}

func runUserCLI(args []string) {
	if err := execUserCLI(args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func execUserCLI(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(out, "Usage: aether-server user <add|revoke|enable|delete|list|uri> [flags]")
		return fmt.Errorf("missing user subcommand")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	usersFile := fs.String("users-file", defaultUsersFilePath(), "Path to users.json")
	name := fs.String("name", "", "User label (or 16-hex ID for revoke/enable/delete/uri)")
	publicIP := fs.String("public-ip", "", "Public IP/host for generated aether:// URI")
	tcpPort := fs.Int("tcp-port", core.DefaultTCPPort, "Server TCP port")
	sni := fs.String("sni", "", "Optional explicit primary Reality SNI (for small/single-donor pools)")
	donorPool := fs.String("donor-pool", "", "Optional comma-separated private Reality donor SNI pool (defaults to built-in 28-donor pool; emits only user's k=8 R7 subset)")
	epoch := fs.Uint64("epoch", 0, "Optional R7 Block-A-Mole SNI subset rotation epoch")
	identityKey := fs.String("identity-key", defaultIdentityKeyPath(), "Server identity key path for spub/certpin derivation")
	serverSeed := fs.String("server-seed", os.Getenv("AETHER_SERVER_SEED"), "Optional explicit 32-byte server seed (or AETHER_SERVER_SEED env)")
	expiresHours := fs.Int("expires-hours", 0, "Optional expiry in hours from now (0 = never)")
	maxConns := fs.Int("max-conns", 0, "Optional concurrent Conflux session limit per user (0 = unlimited)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	store, err := users.NewStore(*usersFile)
	if err != nil {
		return fmt.Errorf("open users store %s: %w", *usersFile, err)
	}
	defer store.Close()

	printURI := func(rec users.Record) error {
		if *publicIP == "" {
			return nil
		}
		uri, uerr := buildCLIUserURI(rec, *publicIP, *tcpPort, *sni, *donorPool, *epoch, *identityKey, *serverSeed)
		if uerr != nil {
			return fmt.Errorf("build user URI: %w", uerr)
		}
		fmt.Fprintln(out, "URI:", uri)
		return nil
	}

	switch sub {
	case "add":
		var exp int64
		if *expiresHours > 0 {
			exp = time.Now().Add(time.Duration(*expiresHours) * time.Hour).Unix()
		}
		rec, err := store.AddUser(*name, exp, *maxConns)
		if err != nil {
			return fmt.Errorf("user add: %w", err)
		}
		fmt.Fprintf(out, "Added user %q id=%s enabled=%v file=%s\n", rec.Label, rec.ID, rec.Enabled, *usersFile)
		return printURI(rec)
	case "revoke":
		rec, err := store.SetEnabled(*name, false)
		if err != nil {
			return fmt.Errorf("user revoke: %w", err)
		}
		fmt.Fprintf(out, "Revoked user %q id=%s (running server auto-kicks via fsnotify or SIGHUP)\n", rec.Label, rec.ID)
		return nil
	case "enable":
		rec, err := store.SetEnabled(*name, true)
		if err != nil {
			return fmt.Errorf("user enable: %w", err)
		}
		fmt.Fprintf(out, "Enabled user %q id=%s\n", rec.Label, rec.ID)
		return nil
	case "delete", "rm":
		rec, err := store.DeleteUser(*name)
		if err != nil {
			return fmt.Errorf("user delete: %w", err)
		}
		fmt.Fprintf(out, "Deleted user %q id=%s\n", rec.Label, rec.ID)
		return nil
	case "uri":
		rec, ok, err := store.FindRecord(*name)
		if err != nil || !ok {
			return fmt.Errorf("user %q not found (err=%v)", *name, err)
		}
		if *publicIP == "" {
			return fmt.Errorf("user uri requires -public-ip <HOST>")
		}
		return printURI(rec)
	case "list", "ls":
		stats := store.ListStats()
		if len(stats) == 0 {
			fmt.Fprintf(out, "No users configured in %s\n", *usersFile)
			return nil
		}
		fmt.Fprintf(out, "%-18s %-18s %-8s %-10s %s\n", "LABEL", "ID", "ENABLED", "MAX_CONNS", "EXPIRES")
		for _, st := range stats {
			expStr := "never"
			if st.ExpiresAt > 0 {
				expStr = time.Unix(st.ExpiresAt, 0).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(out, "%-18s %-18s %-8v %-10d %s\n", st.Label, st.ID, st.Enabled && !st.Expired, st.MaxConns, expStr)
		}
		return nil
	default:
		return fmt.Errorf("unknown user subcommand %q (expected add|revoke|enable|delete|list|uri)", sub)
	}
}

func runAnalyzeCLI(path string, out io.Writer) error {
	snap, err := diag.AnalyzeJSONLFile(path)
	if err != nil {
		return fmt.Errorf("analyze %s: %w", path, err)
	}
	fmt.Fprintf(out, "=== Aether Log Analyzer (%s, side=%s) ===\n", path, snap.Side)
	fmt.Fprintf(out, "Total events: %d | Total errors: %d\n\n", snap.TotalEvents, snap.TotalErrors)
	fmt.Fprintln(out, "Per-carrier metrics:")
	for _, k := range []string{"helix", "anytls", "obscura", "huma", "masque", "proxy"} {
		if m, ok := snap.Carriers[k]; ok {
			fmt.Fprintf(out, "  %-8s sessions=%d(fail=%d) streams_ok=%d fail=%d rate=%.1f%% p50=%.0fms p95=%.0fms ttfb50=%.0fms tx=%dB rx=%dB errs=%v\n",
				k, m.SessionsStarted, m.SessionsFailed, m.StreamsOK, m.StreamsFailed, m.SuccessRatePct, m.ConnectP50Ms, m.ConnectP95Ms, m.TTFBP50Ms, m.TxBytes, m.RxBytes, m.ErrorBreakdown)
		}
	}
	fmt.Fprintln(out, "\nAuto-diagnosed findings:")
	for _, f := range snap.Findings {
		fmt.Fprintf(out, "  [%s] (%s/%s) %s\n      Hint: %s\n", f.Severity, f.Carrier, f.Code, f.Summary, f.Hint)
	}
	if len(snap.RecentErrors) > 0 {
		fmt.Fprintln(out, "\nLast 10 errors:")
		start := len(snap.RecentErrors) - 10
		if start < 0 {
			start = 0
		}
		for _, ev := range snap.RecentErrors[start:] {
			b, _ := json.Marshal(ev)
			fmt.Fprintln(out, " ", string(b))
		}
	}
	return nil
}

func handleReloadSignal(srv *core.Server) (int, error) {
	if err := srv.ReloadUsers(); err != nil {
		return 0, err
	}
	if srv.UserStore() != nil {
		return srv.UserStore().Count(), nil
	}
	return 0, nil
}

func formatStartupLegacyURI(srv *core.Server, publicIP, psk string, tcpPort int, stealthProfile string, donorAuto bool, videoPPF int) string {
	cliCfg := core.DefaultConfig(publicIP, psk)
	cliCfg.TCPPort = tcpPort
	cliCfg.SNI = srv.EffectiveSNI()
	cliCfg.QUICSNI = srv.EffectiveSNI()
	cliCfg.AltSNIs = srv.AllowedAltSNIs()
	cliCfg.ServerStaticPub = srv.ServerStaticPubB64()
	cliCfg.ServerCertPin = srv.CertPinDualB64()
	cliCfg.StealthProfile = core.NormalizeStealthProfile(stealthProfile)
	cliCfg.DonorAuto = donorAuto
	cliCfg.VideoFPSPkt = videoPPF
	return cliCfg.ToURI()
}

type mailAccountEntry struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Provider string `json:"provider,omitempty"`
	IMAPAddr string `json:"imap_addr,omitempty"`
	User     string `json:"user"`
	Pass     string `json:"pass"`
	Folder   string `json:"folder,omitempty"`
	Channel  string `json:"channel,omitempty"`
	Proxy    string `json:"proxy,omitempty"`
	Workers  int    `json:"workers,omitempty"`
	PSK      string `json:"psk,omitempty"`
}

func loadMailAccountsFile(path string) ([]mail_carrier.Config, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mail accounts file %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	var entries []mailAccountEntry
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("parse mail accounts array %s: %w", path, err)
		}
	} else {
		var wrap struct {
			Accounts []mailAccountEntry `json:"accounts"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			return nil, fmt.Errorf("parse mail accounts object %s: %w", path, err)
		}
		entries = wrap.Accounts
	}
	out := make([]mail_carrier.Config, 0, len(entries))
	for _, e := range entries {
		if e.Enabled != nil && !*e.Enabled {
			continue
		}
		if strings.TrimSpace(e.User) == "" && strings.TrimSpace(e.Pass) == "" {
			continue
		}
		out = append(out, mail_carrier.Config{
			Provider:   e.Provider,
			ServerAddr: e.IMAPAddr,
			Username:   e.User,
			Password:   e.Pass,
			Mailbox:    e.Folder,
			Channel:    e.Channel,
			ProxyURL:   e.Proxy,
			TxWorkers:  e.Workers,
			PSK:        e.PSK,
		})
	}
	return out, nil
}

func runMailCheckCLI(args []string) {
	fs := flag.NewFlagSet("mail-check", flag.ExitOnError)
	provider := fs.String("mail-provider", mail_carrier.ProviderYandex, "Mail provider preset: yandex | rambler | mailru | custom")
	imapAddr := fs.String("mail-imap", "", "Optional IMAP host:port override (auto-filled from -mail-provider)")
	user := fs.String("mail-user", os.Getenv("AETHER_MAIL_USER"), "Mailbox login email (or AETHER_MAIL_USER env)")
	pass := fs.String("mail-pass", os.Getenv("AETHER_MAIL_PASS"), "Mailbox App Password (or AETHER_MAIL_PASS env)")
	folder := fs.String("mail-folder", "auto", "Folder mode: 'auto' (dedicated C2S/S2C) or explicit folder (e.g. Drafts)")
	channel := fs.String("mail-channel", "default", "Channel namespace")
	proxyURL := fs.String("mail-proxy", os.Getenv("AETHER_MAIL_PROXY"), "Optional outbound proxy (socks5://... or http://...)")
	psk := fs.String("psk", os.Getenv("AETHER_PSK"), "PSK for signed probe draft (defaults to temporary probe key)")
	_ = fs.Parse(args)

	effPSK := strings.TrimSpace(*psk)
	if effPSK == "" {
		effPSK = "probe-only-psk-0123456789abcdef0123456789abcdef"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	res, err := mail_carrier.Probe(ctx, mail_carrier.Config{
		Provider:   *provider,
		ServerAddr: *imapAddr,
		Username:   *user,
		Password:   *pass,
		Mailbox:    *folder,
		Channel:    *channel,
		ProxyURL:   *proxyURL,
		PSK:        effPSK,
	}, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Mail-Drafts check (%s / %s): %v\n", res.ServerAddr, res.Username, err)
		os.Exit(1)
	}
	fmt.Printf("[OK] Mail-Drafts READY!\n")
	fmt.Printf("  Provider:     %s (%s)\n", res.Provider, res.ServerAddr)
	fmt.Printf("  Account:      %s\n", res.Username)
	fmt.Printf("  Connect+Auth: %.0f ms\n", res.ConnectMs)
	fmt.Printf("  Draft RTT:    %.0f ms (write -> read -> delete verified)\n", res.DraftRTTMs)
	fmt.Printf("  Folders:      TX=%q  RX=%q  (single=%v)\n", res.TxFolder, res.RxFolder, res.SingleFolder)
	fmt.Printf("  Capabilities: %s (IDLE=%v, LITERAL+=%v, UIDPLUS=%v)\n",
		res.Capabilities, res.HasIdle, res.HasLiteralP, res.HasUIDPlus)
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "user" {
		runUserCLI(os.Args[2:])
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "mail-check" {
		runMailCheckCLI(os.Args[2:])
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	hup := notifyReloadSignal()
	if err := runServerMain(os.Args[1:], os.Stdout, sig, hup); err != nil {
		log.Fatal(err)
	}
}

// makeBridgeRecordTraffic wires users.Store per-user TX/RX traffic accounting and immediate
// over-quota eviction into ztb.Config.RecordTraffic (R2-CR-05).
func makeBridgeRecordTraffic(store *users.Store, stopped *atomic.Bool) func([8]byte, int64, int64) bool {
	if store == nil {
		return nil
	}
	var reapInFlight atomic.Bool
	return func(uid [8]byte, txDelta, rxDelta int64) bool {
		store.RecordTraffic(uid, txDelta, rxDelta)
		if !store.IsUserActive(uid) {
			if (stopped == nil || !stopped.Load()) && reapInFlight.CompareAndSwap(false, true) {
				go func() {
					defer reapInFlight.Store(false)
					store.ReapExpired()
				}()
			}
			return false
		}
		return true
	}
}

func runServerMain(args []string, stdout io.Writer, sigCh, hupCh <-chan os.Signal) error {
	fs := flag.NewFlagSet("aether-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "server", "Run mode: 'server' (full exit server) or 'bridge' (Zero-Trust Domestic Bridge / Helix-ZTB)")
	publicIP := fs.String("public-ip", "", "Public IPv4 of this server (required for WebRTC ICE & QUICstep migration)")
	tcpPort := fs.Int("tcp-port", core.DefaultTCPPort, "Unified HTTPS/Huma/Bootstrap/Signaling TCP port (default 443; explicit overrides e.g. 8443 supported)")
	udpSidecarPort := fs.Int("udp-sidecar-port", 0, "Phase C: Stateless UDP-Sidecar port (0 = same as -tcp-port; -1 = disabled)")
	xhttpPath := fs.String("xhttp-path", "/api/v2/xhttp", "Phase D: CDN Split-HTTP route prefix")
	xhttpOrigin := fs.String("xhttp-origin", "", "Phase D: Optional local HTTP origin listener (e.g. 127.0.0.1:8080) for Cloudflare Tunnel / Caddy / Nginx")
	mailProvider := fs.String("mail-provider", os.Getenv("AETHER_MAIL_PROVIDER"), "Whitelist Mail Drafts provider: yandex | rambler | mailru | custom")
	mailIMAP := fs.String("mail-imap", os.Getenv("AETHER_MAIL_IMAP"), "Whitelist Mail Drafts IMAP host:port override (auto-filled from -mail-provider)")
	mailUser := fs.String("mail-user", os.Getenv("AETHER_MAIL_USER"), "Whitelist Mail Drafts mailbox login (enables IMAP Drafts listener; or AETHER_MAIL_USER env)")
	mailPass := fs.String("mail-pass", os.Getenv("AETHER_MAIL_PASS"), "Whitelist Mail Drafts app password (prefer AETHER_MAIL_PASS env so it stays out of ps)")
	mailFolder := fs.String("mail-folder", os.Getenv("AETHER_MAIL_FOLDER"), "Whitelist Mail Drafts folder: 'auto' (dedicated C2S/S2C) or explicit folder (e.g. Drafts)")
	mailChannel := fs.String("mail-channel", os.Getenv("AETHER_MAIL_CHANNEL"), "Whitelist Mail Drafts channel namespace (default 'default')")
	mailProxy := fs.String("mail-proxy", os.Getenv("AETHER_MAIL_PROXY"), "Optional outbound proxy for IMAP (e.g. socks5://... or http://...)")
	mailWorkersDef := 0
	if envW := strings.TrimSpace(os.Getenv("AETHER_MAIL_WORKERS")); envW != "" {
		if n, err := strconv.Atoi(envW); err == nil && n > 0 {
			mailWorkersDef = n
		}
	}
	mailWorkers := fs.Int("mail-workers", mailWorkersDef, "Parallel IMAP TX APPEND lanes for Mail Drafts (0 = auto 4 lanes, range 1..6; or AETHER_MAIL_WORKERS)")
	mailAccountsFile := fs.String("mail-accounts-file", os.Getenv("AETHER_MAIL_ACCOUNTS_FILE"), "Optional JSON file listing multiple simultaneous Mail Drafts mailboxes (e.g. /etc/aether/mail_accounts.json)")
	psk := fs.String("psk", os.Getenv("AETHER_PSK"), "Pre-shared key (prefer AETHER_PSK env; auto-generated if empty)")
	adminPSK := fs.String("admin-psk", os.Getenv("AETHER_ADMIN_PSK"), "Dedicated admin PSK for /api/v1/diag, /api/v1/telemetry/stats, and /api/v1/probe (or AETHER_ADMIN_PSK env)")
	bridgeRelayPSK := fs.String("bridge-relay-psk", os.Getenv("AETHER_BRIDGE_RELAY_PSK"), "Dedicated bridge relay PSK authorizing ZTB v2 FlagBridgeRelay (or AETHER_BRIDGE_RELAY_PSK env)")
	printURI := fs.Bool("print-uri", false, "Explicitly print legacy single-PSK client aether:// URI to stdout at startup (disabled by default; ignored when -disable-legacy-psk is set)")
	usersFile := fs.String("users-file", "", "Optional path to users.json for v8.0 O(1) per-user accounts + hot-reload")
	disableLegacyPSK := fs.Bool("disable-legacy-psk", false, "Reject legacy single-PSK connections unconditionally (requires -users-file)")
	identityKey := fs.String("identity-key", defaultIdentityKeyPath(), "Path to persistent 32-byte server static X25519 seed (mode 0600)")
	serverSeed := fs.String("server-seed", os.Getenv("AETHER_SERVER_SEED"), "Optional explicit 32-byte hex/base64url server static X25519 seed (overrides -identity-key; or AETHER_SERVER_SEED env)")
	prevServerSeed := fs.String("prev-server-seed", os.Getenv("AETHER_PREV_SERVER_SEED"), "Optional previous 32-byte server static seed accepted during §7.6 zero-reissue key rotation (or AETHER_PREV_SERVER_SEED env)")
	latestVersion := fs.String("latest-version", "", "Optional signed latest client semver advertised via §6.4 notice-only manifest")
	releaseURL := fs.String("release-url", "", "Optional signed https:// release URL paired with -latest-version")
	allowedShortIDsFlag := fs.String("allowed-short-ids", "", "Optional comma-separated 16-hex-char allowed Reality ShortIDs (empty allows default all-zero)")
	sni := fs.String("sni", "", "Cover TLS SNI (defaults to active Reality donor host)")
	realityDonor := fs.String("reality-donor", "", "Real TLS 1.3 donor host:port for unauthenticated probers (empty = rotating 0x1301 ParityCompatible pool)")
	donorPool := fs.String("donor-pool", "", "Comma-separated rotating 0x1301 ParityCompatible donor host:port candidates (empty = curated default pool)")
	donorAuto := fs.Bool("donor-auto", false, "Auto-select nearby TLS 1.3+H2 Reality donor")
	stealthProfile := fs.String("stealth-profile", core.StealthBalanced, "Anti-ML shaping profile: 'balanced' (<=15% BWO, 0ms) or 'daita-max' (experimental/deprecated)")
	anytlsPadding := fs.String("anytls-padding", "", "Optional AnyTLS v2 server-pushed PaddingScheme override")
	upstream := fs.String("upstream", "", "Bridge mode only: foreign Exit server host:port (e.g. 203.0.113.10:443)")
	upstreamSNI := fs.String("upstream-sni", "github.com", "Bridge mode only: Hop-2 outer SNI to foreign Exit server")
	upstreamPSK := fs.String("upstream-psk", os.Getenv("AETHER_UPSTREAM_PSK"), "Bridge mode only: Hop-2 outer transport PSK (required; or AETHER_UPSTREAM_PSK env — must differ from -psk)")
	upstreamSpub := fs.String("upstream-spub", "", "Bridge mode only (ZTB v2): foreign Exit server 32B static pubkey (base64url/hex)")
	upstreamCertPin := fs.String("upstream-certpin", "", "Bridge mode only (ZTB v2): foreign Exit server SHA-256 certpin")
	bridgeJitterMs := fs.Int("bridge-jitter-ms", 8, "Bridge mode only: max MUFFLER cross-hop decorrelation jitter in ms (-1 to disable)")
	videoPPF := fs.Int("video-ppf", 5, "Obscura-FEC packets per 33ms video frame (5 = ~135 KB/s)")
	diagLog := fs.String("diag-log", "", "Optional rotating JSONL diagnostics log path (empty = disabled by default)")
	telemetryDir := fs.String("telemetry-dir", defaultTelemetryDir(), "Optional Stage-3 R0 rotating JSONL field telemetry directory (empty = disabled by default)")
	ssrfAllowEndpoints := fs.String("ssrf-allow-endpoints", os.Getenv("AETHER_SSRF_ALLOW_ENDPOINTS"), "Optional comma-separated exact ip:port endpoints exempted from SSRF filter (e.g. 203.0.113.10:9443)")
	analyzeFile := fs.String("analyze", "", "Offline analyzer mode: parse a server/client JSONL log file and print diagnostic summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := netutil.SetAllowedEndpoints(*ssrfAllowEndpoints); err != nil {
		return err
	}

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if *analyzeFile != "" {
		return runAnalyzeCLI(*analyzeFile, stdout)
	}
	if *mode == "bridge" {
		// CO-11 / XV-CO-04 / R2-NC-03: Bridge mode honors -identity-key, -disable-legacy-psk, live user revocation/reload,
		// and NEVER silently copies -psk (BridgePSK) into -upstream-psk (UpstreamPSK), enforcing CF-03 Hop-1/Hop-2 separation.
		if *disableLegacyPSK {
			if strings.TrimSpace(*usersFile) == "" {
				return fmt.Errorf("Bridge mode with -disable-legacy-psk requires -users-file")
			}
			if *upstream == "" || strings.TrimSpace(*upstreamPSK) == "" {
				return fmt.Errorf("Bridge mode with -disable-legacy-psk requires -upstream <EXIT_HOST:PORT> and -upstream-psk (or AETHER_UPSTREAM_PSK)")
			}
		} else {
			if *upstream == "" || strings.TrimSpace(*psk) == "" {
				return fmt.Errorf("Bridge mode requires -upstream <EXIT_HOST:PORT> and -psk <BRIDGE_TRANSPORT_PSK>")
			}
			if strings.TrimSpace(*upstreamPSK) == "" {
				return fmt.Errorf("Bridge mode requires explicit -upstream-psk (or AETHER_UPSTREAM_PSK) separate from -psk (CF-03 / R2-NC-03)")
			}
			if strings.TrimSpace(*upstreamPSK) == strings.TrimSpace(*psk) {
				return fmt.Errorf("Bridge mode refuses reusing -psk as -upstream-psk: Hop-1 bridge and Hop-2 exit credentials must be distinct (CF-03 / R2-NC-03)")
			}
		}
		var bSeed []byte
		if *serverSeed != "" {
			var err error
			bSeed, err = core.DecodeKey32(*serverSeed)
			if err != nil {
				return fmt.Errorf("invalid -server-seed: %w", err)
			}
		} else if strings.TrimSpace(*identityKey) != "" {
			var err error
			bSeed, err = core.LoadOrCreateServerSeed(*identityKey)
			if err != nil {
				return fmt.Errorf("load bridge -identity-key %s: %w", *identityKey, err)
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
				return fmt.Errorf("invalid -upstream-spub: %w", err)
			}
		}
		var bridgeUserLookup func([8]byte) (string, bool)
		var bridgeRecordTraffic func([8]byte, int64, int64) bool
		var bridgeStopped atomic.Bool
		var bridgeUsers *users.Store
		if *usersFile != "" {
			var uerr error
			bridgeUsers, uerr = users.NewStore(*usersFile)
			if uerr != nil {
				return fmt.Errorf("bridge users store %s: %w", *usersFile, uerr)
			}
			defer bridgeUsers.Close()
			bridgeUserLookup = bridgeUsers.LookupSecret
			bridgeRecordTraffic = makeBridgeRecordTraffic(bridgeUsers, &bridgeStopped)
		}
		effBridgePSK := strings.TrimSpace(*psk)
		effUpstreamPSK := strings.TrimSpace(*upstreamPSK)
		if *disableLegacyPSK {
			effBridgePSK = ""
		}
		if effUpstreamPSK == "" {
			return fmt.Errorf("Bridge mode requires explicit -upstream-psk (or AETHER_UPSTREAM_PSK) (CF-03 / R2-NC-03)")
		}
		if effBridgePSK != "" && effUpstreamPSK == effBridgePSK {
			return fmt.Errorf("Bridge mode refuses reusing -psk as -upstream-psk: Hop-1 bridge and Hop-2 exit credentials must be distinct (CF-03 / R2-NC-03)")
		}
		br, err := ztb.Start(ztb.Config{
			ListenAddr:          fmt.Sprintf(":%d", *tcpPort),
			BridgeSNI:           *sni,
			BridgeDonor:         *realityDonor,
			BridgePSK:           effBridgePSK,
			BridgeStaticSeed:    bSeed,
			BridgeUserLookup:    bridgeUserLookup,
			RecordTraffic:       bridgeRecordTraffic,
			UpstreamAddr:        *upstream,
			UpstreamSNI:         *upstreamSNI,
			UpstreamPSK:         effUpstreamPSK,
			UpstreamStaticPub:   upSpub,
			UpstreamCertPin:     *upstreamCertPin,
			MaxJitterMs:         *bridgeJitterMs,
			DisableLegacyAnyTLS: *disableLegacyPSK,
		})
		if err != nil {
			return fmt.Errorf("start helix-ztb v2 bridge: %w", err)
		}
		defer func() {
			bridgeStopped.Store(true)
			_ = br.Close()
		}()
		if bridgeUsers != nil {
			unsubBridgeRevoke := bridgeUsers.OnRevoke(func(uid [8]byte) {
				kicked := br.KickUser(uid)
				log.Printf("[Helix-ZTB v2] Revoked user %x -> kicked %d active bridge connection(s)", uid[:], kicked)
			})
			defer unsubBridgeRevoke()
			if werr := bridgeUsers.StartWatch(func(err error) {
				log.Printf("[Helix-ZTB v2 Users] hot-reload warning: %v", err)
			}); werr != nil {
				log.Printf("[Helix-ZTB v2 Users] fsnotify watch unavailable (%v); SIGHUP reload still active", werr)
			}
		}
		if pub := br.BridgeStaticPub(); len(pub) == 32 {
			log.Printf("[Helix-ZTB v2] Bridge spub=%s certpin=%s", core.EncodeKey32(pub), br.CertPinHex())
		}
		for {
			select {
			case <-hupCh:
				if bridgeUsers != nil {
					if rerr := bridgeUsers.Reload(); rerr != nil {
						log.Printf("[Helix-ZTB v2] SIGHUP users reload failed: %v", rerr)
					} else {
						log.Printf("[Helix-ZTB v2] SIGHUP reloaded users store (%d users)", bridgeUsers.Count())
					}
				}
			case <-sigCh:
				log.Println("Helix-ZTB v2 bridge stopping cleanly.")
				return nil
			}
		}
	}
	if *publicIP == "" {
		return fmt.Errorf("Please pass -public-ip <YOUR_SERVER_PUBLIC_IP>")
	}
	if *psk == "" {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		*psk = hex.EncodeToString(b)
		log.Printf("[Aether] Auto-generated ephemeral 192-bit PSK (redacted from logs; pass -print-uri to emit legacy URI or use 'aether-server user add')")
	}

	var explicitSeed []byte
	if *serverSeed != "" {
		var err error
		explicitSeed, err = core.DecodeKey32(*serverSeed)
		if err != nil {
			return fmt.Errorf("invalid -server-seed: %w", err)
		}
	}
	var prevSeed []byte
	if *prevServerSeed != "" {
		var err error
		prevSeed, err = core.DecodeKey32(*prevServerSeed)
		if err != nil {
			return fmt.Errorf("invalid -prev-server-seed: %w", err)
		}
	}
	allowedShortIDs, err := parseShortIDsFlag(*allowedShortIDsFlag)
	if err != nil {
		return fmt.Errorf("invalid -allowed-short-ids: %w", err)
	}

	extraMailCarriers, err := loadMailAccountsFile(*mailAccountsFile)
	if err != nil {
		return fmt.Errorf("invalid -mail-accounts-file: %w", err)
	}

	srv, err := core.StartServer(core.ServerConfig{
		PublicIP:       *publicIP,
		TCPPort:        *tcpPort,
		UDPSidecarPort: *udpSidecarPort,
		XHTTPPath:      *xhttpPath,
		XHTTPOriginAddr: *xhttpOrigin,
		MailCarrier: mail_carrier.Config{
			Provider:   *mailProvider,
			ServerAddr: *mailIMAP,
			Username:   *mailUser,
			Password:   *mailPass,
			Mailbox:    *mailFolder,
			Channel:    *mailChannel,
			ProxyURL:   *mailProxy,
			TxWorkers:  *mailWorkers,
		},
		MailCarriers:             extraMailCarriers,
		PSK:                      *psk,
		AdminPSK:                 *adminPSK,
		BridgeRelayPSK:           *bridgeRelayPSK,
		UsersFile:                *usersFile,
		DisableLegacyPSK:         *disableLegacyPSK,
		ServerStaticSeed:         explicitSeed,
		PrevServerStaticSeed:     prevSeed,
		LatestClientVersion:      strings.TrimSpace(*latestVersion),
		ReleaseURL:               strings.TrimSpace(*releaseURL),
		RequireExplicitServerKey: true,
		AllowedShortIDs:          allowedShortIDs,
		IdentityKeyPath:          *identityKey,
		SNI:                      *sni,
		RealityDonor:             *realityDonor,
		DonorAuto:                *donorAuto,
		DonorCandidates:          parseDonorPoolFlag(*donorPool),
		StealthProfile:           core.NormalizeStealthProfile(*stealthProfile),
		AnyTLSPaddingScheme:      *anytlsPadding,
		VideoFPSPkt:              *videoPPF,
		DiagLogPath:              *diagLog,
		TelemetryDir:             *telemetryDir,
	})
	if err != nil {
		return fmt.Errorf("start aether-server: %w", err)
	}
	defer srv.Close()

	// §4.4 Never write client credentials / URIs to stdout or systemd journal unless explicitly opted in
	// via -print-uri AND legacy single-PSK auth is still enabled.
	if shouldPrintStartupLegacyURI(*printURI, *disableLegacyPSK) {
		fmt.Fprintln(stdout, "==================================================================")
		fmt.Fprintln(stdout, "AETHER-HELIX CLIENT CONFIG URI (legacy single-PSK, printed via -print-uri):")
		fmt.Fprintln(stdout, formatStartupLegacyURI(srv, *publicIP, *psk, *tcpPort, *stealthProfile, *donorAuto, *videoPPF))
		fmt.Fprintln(stdout, "==================================================================")
	} else if *printURI && *disableLegacyPSK {
		log.Printf("[Aether] -print-uri ignored because -disable-legacy-psk is enabled; use 'aether-server user uri -name <USER> -public-ip %s' for per-user URIs", *publicIP)
	} else {
		log.Printf("[Aether] Startup credential logging suppressed by default (spub=%s certpin=%s; pass -print-uri or use 'aether-server user uri')", srv.ServerStaticPubB64(), srv.CertPinB64())
	}

	for {
		select {
		case <-hupCh:
			if cnt, err := handleReloadSignal(srv); err != nil {
				log.Printf("[Aether] SIGHUP users reload failed: %v", err)
			} else if srv.UserStore() != nil {
				log.Printf("[Aether] SIGHUP reloaded users store (%d users)", cnt)
			}
		case <-sigCh:
			log.Println("Aether server stopping cleanly.")
			return nil
		}
	}
}
