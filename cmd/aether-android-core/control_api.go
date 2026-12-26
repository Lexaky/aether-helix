package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/telemetry"
)

const (
	apiTokenHeader = "X-Aether-Token"
)

type tunController interface {
	Active() bool
	ResetDNSConn()
	SetMailMode(enabled bool)
	ResetNetwork()
	StopTun()
}

// peerCredListener wraps a Unix Domain Socket listener and verifies SO_PEERCRED (same UID)
// on every accepted connection before handing it to http.Server.
type peerCredListener struct {
	*net.UnixListener
	sockPath    string
	expectedUID uint32
	verifyPeer  func(uc *net.UnixConn, expectedUID uint32) error
	rejected    atomic.Int64
}

func newControlUnixListener(sockPath string, expectedUID uint32) (*peerCredListener, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("control unix socket path is required")
	}
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen control unix socket %s: %w", sockPath, err)
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod 0600 %s: %w", sockPath, err)
	}
	return &peerCredListener{
		UnixListener: ln,
		sockPath:     sockPath,
		expectedUID:  expectedUID,
		verifyPeer:   verifyUnixPeerUID,
	}, nil
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		uc, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if l.verifyPeer != nil {
			if verr := l.verifyPeer(uc, l.expectedUID); verr != nil {
				l.rejected.Add(1)
				log.Printf("[SEC] Rejected control unix socket peer: %v", verr)
				_ = uc.Close()
				continue
			}
		}
		return uc, nil
	}
}

func extractRequestToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get(apiTokenHeader)); tok != "" {
		return tok
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// requireAPIToken enforces constant-time per-session token verification on EVERY control API route.
func requireAPIToken(expectedToken string, next http.Handler) http.Handler {
	expectedBytes := []byte(expectedToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(expectedBytes) == 0 {
			writeJSONError(w, http.StatusUnauthorized, "control api token not configured")
			return
		}
		got := extractRequestToken(r)
		if len(got) != len(expectedBytes) || subtle.ConstantTimeCompare([]byte(got), expectedBytes) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func applyAndroidConfigDefaults(cfg *core.Config) {
	if cfg.SocksAddr == "" {
		cfg.SocksAddr = "127.0.0.1:10808"
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = "127.0.0.1:10809"
	}
	if cfg.TCPPort == 0 {
		cfg.TCPPort = core.DefaultTCPPort
	}
	if cfg.QUICPort == 0 {
		cfg.QUICPort = cfg.TCPPort
	}
	if cfg.RTCPort == 0 {
		if cfg.TCPPort == core.DefaultTCPPort {
			cfg.RTCPort = 8444
		} else {
			cfg.RTCPort = cfg.TCPPort + 1
		}
	}
	if cfg.SNI == "" || strings.EqualFold(cfg.SNI, "cdn.example.net") {
		cfg.SNI = core.DefaultConfig("", "").SNI
	}
	if cfg.QUICSNI == "" || strings.EqualFold(cfg.QUICSNI, "cdn.example.net") {
		cfg.QUICSNI = cfg.SNI
	}
	cfg.StealthProfile = core.NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = core.NormalizeDesyncMode(cfg.DesyncMode)
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}
}

func newControlMux(engine *core.ClientEngine, tunMgr tunController, cronet *cronetBridge) *http.ServeMux {
	return newControlMuxWithDialer(engine, tunMgr, cronet, nil)
}

func newControlMuxWithDialer(engine *core.ClientEngine, tunMgr tunController, cronet *cronetBridge, outer *androidOuterDialer) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		st := engine.Status()
		out := struct {
			core.EngineStatus
			TunActive         bool   `json:"tun_active"`
			TunStack          string `json:"tun_stack"`
			CronetBridgeReady bool   `json:"cronet_bridge_ready"`
		}{
			EngineStatus:      st,
			TunActive:         tunMgr.Active(),
			TunStack:          "sing-tun",
			CronetBridgeReady: cronet != nil && cronet.Available(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg := core.Config{UDPRelay: true}
		if err := json.Unmarshal(rawBody, &cfg); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		var netMeta struct {
			NetType   string   `json:"net_type"`
			SystemDNS []string `json:"system_dns"`
		}
		if json.Unmarshal(rawBody, &netMeta) == nil {
			if strings.TrimSpace(netMeta.NetType) != "" {
				engine.SetNetworkType(netMeta.NetType, "vpn_start")
			}
			if outer != nil && len(netMeta.SystemDNS) > 0 {
				outer.SetSystemDNS(netMeta.SystemDNS)
			}
			if nid := buildAndroidNetIdentity(netMeta.NetType, netMeta.SystemDNS); nid != "" {
				engine.NotifyNetworkIdentity(nid)
			}
		}
		applyAndroidConfigDefaults(&cfg)
		tunMgr.SetMailMode(cfg.Carrier == core.CarrierMail)
		if err := engine.Start(cfg); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.Status())
	})

	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		tunMgr.StopTun()
		engine.Stop()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.Status())
	})

	// Android Wi-Fi <-> LTE roaming hook: updates R0 net_type, resets non-blocking DNS pool,
	// purges sing-tun NAT, and proactively spins up a fresh Helix leg without waiting for TCP timeout.
	mux.HandleFunc("/api/network-change", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		var req struct {
			NetType   string   `json:"net_type"`
			Reason    string   `json:"reason"`
			SystemDNS []string `json:"system_dns"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)
		}
		if strings.TrimSpace(req.NetType) != "" {
			engine.SetNetworkType(req.NetType, req.Reason)
		}
		if outer != nil {
			if len(req.SystemDNS) > 0 {
				outer.SetSystemDNS(req.SystemDNS)
			} else {
				outer.ClearCache()
			}
		}
		tunMgr.ResetDNSConn()
		tunMgr.ResetNetwork()
		if nid := buildAndroidNetIdentity(req.NetType, req.SystemDNS); nid != "" {
			engine.NotifyNetworkIdentity(nid)
		} else {
			engine.NotifyNetworkChange()
		}
		engine.TriggerNetworkHandover()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/telemetry/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		var st telemetry.CollectorStats
		if engine.Telemetry != nil {
			st = engine.Telemetry.Stats()
		} else {
			st = telemetry.CollectorStats{Enabled: false, Version: telemetry.Version}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})

	mux.HandleFunc("/api/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		cfg := core.Config{UDPRelay: true}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		applyAndroidConfigDefaults(&cfg)
		rep := engine.RunSelfProbe(cfg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	})

	mux.HandleFunc("/api/mail-probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg := core.Config{UDPRelay: true, Carrier: core.CarrierMail}
		if err := json.Unmarshal(rawBody, &cfg); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		var netMeta struct {
			SystemDNS []string `json:"system_dns"`
		}
		if json.Unmarshal(rawBody, &netMeta) == nil && outer != nil && len(netMeta.SystemDNS) > 0 {
			outer.SetSystemDNS(netMeta.SystemDNS)
		}
		applyAndroidConfigDefaults(&cfg)
		res, perr := engine.ProbeMailCarrierContext(r.Context(), cfg)
		out := struct {
			OK           bool    `json:"ok"`
			Provider     string  `json:"provider"`
			ServerAddr   string  `json:"server_addr"`
			ConnectMs    float64 `json:"connect_ms"`
			DraftRTTMs   float64 `json:"draft_rtt_ms"`
			TxFolder     string  `json:"tx_folder"`
			RxFolder     string  `json:"rx_folder"`
			SingleFolder bool    `json:"single_folder"`
			Capabilities string  `json:"capabilities"`
			Error        string  `json:"error,omitempty"`
		}{
			Provider:   cfg.MailCarrierConfig().Provider,
			ServerAddr: cfg.EffectiveMailIMAPAddr(),
		}
		if res != nil {
			out.OK = res.OK
			out.Provider = res.Provider
			out.ServerAddr = res.ServerAddr
			out.ConnectMs = res.ConnectMs
			out.DraftRTTMs = res.DraftRTTMs
			out.TxFolder = res.TxFolder
			out.RxFolder = res.RxFolder
			out.SingleFolder = res.SingleFolder
			out.Capabilities = res.Capabilities
		}
		if perr != nil {
			out.OK = false
			out.Error = perr.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})

	mux.HandleFunc("/api/parse-uri", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		var req struct {
			URI string `json:"uri"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg, err := core.ParseURI(req.URI)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cfg)
	})

	mux.HandleFunc("/api/build-uri", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		cfg := core.Config{UDPRelay: true}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		applyAndroidConfigDefaults(&cfg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"uri": cfg.ToURI()})
	})

	return mux
}

func buildAndroidNetIdentity(netType string, sysDNS []string) string {
	nt := strings.ToLower(strings.TrimSpace(netType))
	if nt == "" || nt == "unknown" {
		return ""
	}
	for _, d := range sysDNS {
		if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
			return "android|" + nt + "|" + s
		}
	}
	return "android|" + nt
}
