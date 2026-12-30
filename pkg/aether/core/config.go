package core

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/reality"
)

// CarrierMode selects which Aether transport to use.
type CarrierMode string

const (
	CarrierAuto    CarrierMode = "auto"    // Aether-Helix v8.0 Direct -> H2Connect auto-selection (PQ + Conflux zero-drop handover)
	CarrierHelix   CarrierMode = "helix"   // Aether-Helix v8.0: HLX9 X-Wing + RFC 5705 EKM + Conflux + Ephemeral Maybenot-v2
	CarrierXHTTP   CarrierMode = "xhttp"   // Phase D: CDN-compatible Split-HTTP (packet-up POST + stream-down GET + xmux + E2E HLX9)
	CarrierMail    CarrierMode = "mail"    // Whitelist Mode: IMAP4rev1 Drafts (Yandex/Rambler/Mail.ru + IDLE + LITERAL+ + E2E HLX9)
	CarrierCronet  CarrierMode = "cronet"  // Explicit WebPKI CDN/domain Android Cronet carrier leg (non-IP WebPKI endpoints only)
	CarrierAnyTLS  CarrierMode = "anytls"  // AnyTLS v2 TCP Stealth (Reality Chrome 133+ + Server-Pushed PaddingScheme)
	CarrierObscura CarrierMode = "obscura" // Obscura-FEC In-Band SRTP VP8 + GF(2^8) RLNC (full_carriers)
	CarrierHuma    CarrierMode = "huma"    // NetGuise-Huma v2 GET-only TCP (Anti-ML/Anti-RTT TCP stealth)
	CarrierMasque  CarrierMode = "masque"  // MASQUE QUIC + Two-Channel QUICstep (full_carriers manual UDP mode)
)

// Endpoint failover tiers (strict escalation order: Stage 1 direct -> Stage 2 cdn -> Stage 3 bridge).
const (
	TierDirect = "direct"
	TierCDN    = "cdn"
	TierBridge = "bridge"
)

// NormalizeTier maps arbitrary tier text into a canonical failover tier.
func NormalizeTier(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TierCDN, "xhttp", "cloudflare", "stage2":
		return TierCDN
	case TierBridge, "ztb", "ru-bridge", "wl", "whitelist", "stage3":
		return TierBridge
	default:
		return TierDirect
	}
}

// TierRank returns the failover escalation order (1 = direct, 2 = cdn, 3 = bridge).
func TierRank(t string) int {
	switch NormalizeTier(t) {
	case TierCDN:
		return 2
	case TierBridge:
		return 3
	default:
		return 1
	}
}

// EndpointConfig describes one reachable upstream node (Direct EU VPS, CDN XHTTP edge, or RU ZTB v2 Bridge)
// inside a multi-server Helix v8.0 failover profile.
type EndpointConfig struct {
	Name                    string      `json:"name,omitempty"`
	Tier                    string      `json:"tier,omitempty"`                      // "direct" (Stage 1) | "cdn" (Stage 2) | "bridge" (Stage 3)
	Priority                int         `json:"priority,omitempty"`                  // Tie-breaker within tier (lower = preferred)
	ServerHost              string      `json:"host"`                                // Hostname or IP to dial
	TCPPort                 int         `json:"tcp_port,omitempty"`                  // Outer HTTPS/Reality/XHTTP port (default 443)
	UDPPort                 int         `json:"udp_port,omitempty"`                  // Optional UDP-Sidecar port override (Phase C)
	PSK                     string      `json:"psk,omitempty"`                       // Outer transport / user secret (inherits Config.PSK if empty)
	ShortID                 string      `json:"short_id,omitempty"`                  // Optional 16-hex UserID / ShortID
	MultiUserAuth           bool        `json:"user_auth,omitempty"`                 // Use v8.0 O(1) masked-UserID Reality auth
	ServerStaticPub         string      `json:"server_static_pub,omitempty"`         // Hop-1 Reality static pubkey (for bridge: bridge spub)
	ServerCertPin           string      `json:"cert_pin,omitempty"`                  // Hop-1 Reality SPKI certpin
	ExitStaticPub           string      `json:"exit_static_pub,omitempty"`           // Optional E2E Exit static pubkey for bridge tier (Zero-Trust pinning!)
	ExitPSK                 string      `json:"exit_psk,omitempty"`                  // Optional E2E Exit user secret for bridge tier (distinct from bridge PSK!)
	SNI                     string      `json:"sni,omitempty"`                       // Outer TLS SNI
	AltSNIs                 []string    `json:"alt_snis,omitempty"`                  // Alternate SNIs for TSPU timeout rotation
	Carrier                 CarrierMode `json:"carrier,omitempty"`                   // Optional carrier override (e.g. "xhttp" for CDN tier)
	XHTTPPath               string      `json:"xhttp_path,omitempty"`                // Optional XHTTP base path (default "/api/v2/xhttp")
	XHTTPDownHost           string      `json:"xhttp_down_host,omitempty"`           // Optional separate download host for XHTTP split-path
	XHTTPDialIP             string      `json:"xhttp_dial_ip,omitempty"`             // Optional clean CDN edge IP override for XHTTP
	XHTTPInsecureSkipVerify bool        `json:"xhttp_insecure_test,omitempty"`       // Test-only local self-signed CDN mock flag
}

// StealthProfile selects the Anti-ML traffic shaping budget.
const (
	StealthBalanced = "balanced"  // <=15% BWO, 0 ms added delay (recommended default)
	StealthAdaptive = "adaptive"  // v8.1 (arXiv:2609.25787): Causal resource-aware mobile camouflage (<=12% BWO, 0..6ms)
	StealthDAITAMax = "daita-max" // EXPERIMENTAL/DEPRECATED (§8.3): +188.6% BWO, does not lower post-HS ML AUC
)

// DesyncMode presets select optional outer TLS ClientHello desync / fragmentation.
const (
	DesyncPresetAuto       = ""                        // Auto: clean start, fast torst + silent-DROP OOB + StallBreaker auto-escalation
	DesyncPresetTLSRecSoft = reality.DesyncTLSRecSoft  // "tlsrec_soft": 3-4 non-micro TLS 1.3 record fragments with soft jitter
	DesyncPresetTLSRec     = reality.DesyncTLSRec      // "tlsrec": 2-record TLS split inside SNI
	DesyncPresetTCPOOB     = reality.DesyncTCPOOB      // "tcp_oob": SNI-mid TCP split + 1-byte TCP MSG_OOB urgent pointer
)

// DefaultTCPPort is the default Aether listener port (443 for clean HTTPS/Reality parity).
const DefaultTCPPort = 443

// NormalizeStealthProfile maps user/config input to a canonical stealth profile name.
func NormalizeStealthProfile(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case StealthDAITAMax, "daita", "max", "paranoid":
		return StealthDAITAMax
	case StealthAdaptive, "mobile", "battery", "causal":
		return StealthAdaptive
	default:
		return StealthBalanced
	}
}

// NormalizeDesyncMode maps user/config desync mode input to canonical values:
// "" (auto), "tlsrec_soft", "tlsrec", or "tcp_oob".
func NormalizeDesyncMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case DesyncPresetTLSRecSoft, "soft", "soft_frag", "frag":
		return DesyncPresetTLSRecSoft
	case DesyncPresetTLSRec:
		return DesyncPresetTLSRec
	case DesyncPresetTCPOOB, "oob", "tcpoob":
		return DesyncPresetTCPOOB
	default:
		return DesyncPresetAuto
	}
}

func defaultSNIFromDonor() string {
	donor := strings.TrimSpace(reality.DefaultDonor)
	if donor == "" {
		return "github.com"
	}
	if host, _, err := net.SplitHostPort(donor); err == nil && host != "" {
		return host
	}
	return donor
}

// Config holds complete connection parameters shareable via JSON or `aether://` URI.
type Config struct {
	Name            string      `json:"name"`
	ServerHost      string      `json:"host"`
	TCPPort         int         `json:"tcp_port"`                    // Unified HTTPS/Huma/Bootstrap/Signaling TCP port (default 443; explicit overrides e.g. 8443 honored)
	QUICPort        int         `json:"quic_port"`                   // MASQUE QUIC UDP port (default 443)
	RTCPort         int         `json:"rtc_port"`                    // Obscura-RTP WebRTC UDP port (default 8444)
	PSK             string      `json:"psk"`                         // Pre-shared key (>=128-bit entropy required)
	ServerStaticPub string      `json:"server_static_pub,omitempty"` // Base64url 32-byte server X25519 static public key (AUD-08, URI query spub=...)
	ServerCertPin   string      `json:"cert_pin,omitempty"`          // SHA-256 hex/base64url pin of outer Reality TLS cert (AUD-01, URI query certpin=...)
	ShortID         string      `json:"short_id,omitempty"`          // Optional 16-hex-char (8-byte) per-user Reality ShortID / UserID (M-01 / Phase A, URI query shortid=...)
	MultiUserAuth   bool        `json:"user_auth,omitempty"`         // Use v8.0 O(1) masked-UserID per-user authentication (URI query uauth=1)
	SNI             string      `json:"sni"`                         // Outer TLS SNI (Chrome 133+ ALPS 17613)
	QUICSNI         string      `json:"quic_sni"`                    // Inner QUIC SNI
	AltSNIs         []string    `json:"alt_snis,omitempty"`          // Alternate SNIs for StallBreaker escalation
	DonorAuto       bool        `json:"donor_auto,omitempty"`        // Enable automatic nearby TLS 1.3+H2 donor selection
	StealthProfile  string      `json:"stealth_profile,omitempty"`   // "balanced" (default) | "daita-max"
	DesyncMode      string      `json:"desync_mode,omitempty"`       // ""/"auto" (default) | "tlsrec_soft" | "tlsrec"
	OuterPQ         bool        `json:"outer_pq,omitempty"`          // Optional outer X25519MLKEM768 ClientHello (~1750B, 2 TCP segments; default false in v8.2.7 because RU ISP TSPU drops 2-segment ClientHellos — inner HLX9/HLXA + SPQR v2 already provide full ML-KEM-768 PQ confidentiality in a 1-segment ClientHello)
	Carrier         CarrierMode `json:"carrier"`                     // auto | helix | anytls | obscura | huma | masque
	SocksAddr       string      `json:"socks_addr"`                  // Local SOCKS5 listen address (default 127.0.0.1:10808)
	HTTPAddr        string      `json:"http_addr"`                   // Local HTTP CONNECT proxy address (default 127.0.0.1:10809)
	UDPRelay                bool             `json:"udp_relay"`                           // Enable UDP-over-Helix relay (CmdRelayUDP 0x06, default true)
	UDPFastPath             bool             `json:"udp_fast_path,omitempty"`             // Phase C: Enable lightweight stateless UDP-Sidecar fast-path (LWO/CPS + GF256 FEC)
	UDPSidecarPort          int              `json:"udp_sidecar_port,omitempty"`          // Phase C: Server UDP-Sidecar port (defaults to TCPPort when 0)
	UDPBulkPacingMbps       int              `json:"udp_bulk_mbps,omitempty"`             // Phase C: Optional Brutal-like UDP bulk pacing target Mbps (0 = datagram-only fast-path)
	XHTTPPath               string           `json:"xhttp_path,omitempty"`                // Phase D: CDN XHTTP base path (default "/api/v2/xhttp")
	XHTTPDownHost           string           `json:"xhttp_down_host,omitempty"`           // Phase D: Optional separate CDN download host (split-path)
	XHTTPDialIP             string           `json:"xhttp_dial_ip,omitempty"`             // Phase D: Optional clean CDN edge IP override
	XHTTPInsecureSkipVerify bool             `json:"xhttp_insecure_test,omitempty"`       // Phase D: Test-only local self-signed CDN mock flag
	MailProvider            string           `json:"mail_provider,omitempty"`             // Whitelist Mail: yandex | rambler | mailru | custom
	MailIMAPAddr            string           `json:"mail_imap_addr,omitempty"`            // Whitelist Mail: IMAP host:port (auto-filled from provider if empty)
	MailUser                string           `json:"mail_user,omitempty"`                 // Whitelist Mail: mailbox email address
	MailPass                string           `json:"mail_pass,omitempty"`                 // Whitelist Mail: app password (masked in UI/diag)
	MailFolder              string           `json:"mail_folder,omitempty"`               // Whitelist Mail: "auto" (dedicated C2S/S2C) or explicit folder (e.g. "Drafts")
	MailChannel             string           `json:"mail_channel,omitempty"`              // Whitelist Mail: channel namespace (default "default")
	MailWorkers             int              `json:"mail_workers,omitempty"`              // Whitelist Mail: parallel TX IMAP APPEND lanes (0 = auto: 3 client / 4 server; range 1..6)
	MailInsecurePlainTCP    bool             `json:"mail_plain_test,omitempty"`           // Test-only local loopback IMAP mock flag
	Endpoints               []EndpointConfig `json:"endpoints,omitempty"`                 // Phase B: Multi-server failover pool (Direct -> CDN -> RU-Bridge)
	ExitStaticPub           string           `json:"exit_static_pub,omitempty"`           // Phase B: E2E Exit static pubkey when dialing via a Zero-Trust RU-Bridge
	ExitPSK                 string           `json:"exit_psk,omitempty"`                  // Phase B: E2E Exit PSK when dialing via a Zero-Trust RU-Bridge
	SplitTunnel             bool             `json:"split_tunnel,omitempty"`              // Lightweight Split Tunneling: RU domains & LAN bypass VPN directly
	StrictMode              bool             `json:"strict_mode,omitempty"`               // §7.2/§E2: Windows Kill Switch & Strict DNS mode (fail closed if WFP StrictRoute fails)
	DirectDomains                  []string `json:"direct_domains,omitempty"`               // Optional custom direct domains/IPs/CIDRs
	ProxyDomains                   []string `json:"proxy_domains,omitempty"`                // Optional custom force-proxy domains/IPs/CIDRs (override direct)
	WATMPath                       string   `json:"watm_path,omitempty"`                    // Optional WATER .wasm transport plugin path
	VideoFPSPkt                    int      `json:"video_ppf,omitempty"`                    // Obscura-RTP packets per 33ms frame (default 5)
	AllowDirectUDPMigration        bool     `json:"allow_direct_udp_migration,omitempty"`   // CO-05: Opt-in Stork direct-UDP migration from Stage 2/3 (default false)
	AllowNonLoopbackProxyForTest   bool     `json:"-"`                                      // CO-01: Test-only bypass for loopback proxy listen check (never deserializable)
	AllowDirectUDPMigrationForTest bool     `json:"-"`                                      // CO-05: Test-only loopback opt-in for Stork UDP migration (never deserializable)
	endpointTier                   string   // Internal normalized tier set by ConfigForEndpoint (CO-03)
}

func (c Config) effectiveTier() string {
	if c.endpointTier != "" {
		return NormalizeTier(c.endpointTier)
	}
	if c.Carrier == CarrierXHTTP {
		return TierCDN
	}
	if strings.TrimSpace(c.ExitStaticPub) != "" || strings.TrimSpace(c.ExitPSK) != "" {
		return TierBridge
	}
	return TierDirect
}

// IsLoopbackListenAddr reports whether addr is a strict literal loopback TCP listen address
// (127.0.0.0/8 or ::1 with port 0..65535), rejecting wildcard (0.0.0.0, ::), LAN IPs, and hostnames (CO-01).
func IsLoopbackListenAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func DefaultConfig(host, psk string) Config {
	sni := defaultSNIFromDonor()
	return Config{
		Name:           "Aether Server",
		ServerHost:     host,
		TCPPort:        DefaultTCPPort,
		QUICPort:       DefaultTCPPort,
		RTCPort:        8444,
		PSK:            psk,
		SNI:            sni,
		QUICSNI:        sni,
		StealthProfile: StealthBalanced,
		OuterPQ:        false,
		Carrier:        CarrierAuto,
		SocksAddr:      "127.0.0.1:10808",
		HTTPAddr:       "127.0.0.1:10809",
		UDPRelay:       true,
		VideoFPSPkt:    5,
	}
}

// ErrTestOnlyConfigRejected is returned by ParseURI when an imported URI or JSON contains
// test-only transport-weakening switches (xhttp_insecure_test or mail_plain_test).
var ErrTestOnlyConfigRejected = errors.New("test-only insecure config flag rejected in URI/JSON import")

// URIEncodeOptions controls optional sensitive fields when encoding a Config to an aether:// URI.
type URIEncodeOptions struct {
	// IncludeMailPass opts in to embedding MailPass inside the encoded URI payload.
	// Disabled by default so shared links never leak mailbox app passwords (§4.3).
	IncludeMailPass bool
}

// ShareableEndpointConfig is the explicit allowlist of EndpointConfig fields permitted in shared URIs.
// Test-only switches (XHTTPInsecureSkipVerify) are intentionally omitted (§4.3).
type ShareableEndpointConfig struct {
	Name            string      `json:"name,omitempty"`
	Tier            string      `json:"tier,omitempty"`
	Priority        int         `json:"priority,omitempty"`
	ServerHost      string      `json:"host"`
	TCPPort         int         `json:"tcp_port,omitempty"`
	UDPPort         int         `json:"udp_port,omitempty"`
	PSK             string      `json:"psk,omitempty"`
	ShortID         string      `json:"short_id,omitempty"`
	MultiUserAuth   bool        `json:"user_auth,omitempty"`
	ServerStaticPub string      `json:"server_static_pub,omitempty"`
	ServerCertPin   string      `json:"cert_pin,omitempty"`
	ExitStaticPub   string      `json:"exit_static_pub,omitempty"`
	ExitPSK         string      `json:"exit_psk,omitempty"`
	SNI             string      `json:"sni,omitempty"`
	AltSNIs         []string    `json:"alt_snis,omitempty"`
	Carrier         CarrierMode `json:"carrier,omitempty"`
	XHTTPPath       string      `json:"xhttp_path,omitempty"`
	XHTTPDownHost   string      `json:"xhttp_down_host,omitempty"`
	XHTTPDialIP     string      `json:"xhttp_dial_ip,omitempty"`
}

// ShareableConfig is the explicit allowlist of Config fields serialized by ToURI / ToURIWithOptions (§4.3).
// Test-only switches (XHTTPInsecureSkipVerify, MailInsecurePlainTCP) are NEVER serialized, and MailPass
// is excluded by default unless explicitly confirmed via URIEncodeOptions{IncludeMailPass: true}.
type ShareableConfig struct {
	Name              string                    `json:"name"`
	ServerHost        string                    `json:"host"`
	TCPPort           int                       `json:"tcp_port"`
	QUICPort          int                       `json:"quic_port"`
	RTCPort           int                       `json:"rtc_port"`
	PSK               string                    `json:"psk"`
	ServerStaticPub   string                    `json:"server_static_pub,omitempty"`
	ServerCertPin     string                    `json:"cert_pin,omitempty"`
	ShortID           string                    `json:"short_id,omitempty"`
	MultiUserAuth     bool                      `json:"user_auth,omitempty"`
	SNI               string                    `json:"sni"`
	QUICSNI           string                    `json:"quic_sni"`
	AltSNIs           []string                  `json:"alt_snis,omitempty"`
	DonorAuto         bool                      `json:"donor_auto,omitempty"`
	StealthProfile    string                    `json:"stealth_profile,omitempty"`
	DesyncMode        string                    `json:"desync_mode,omitempty"`
	OuterPQ           bool                      `json:"outer_pq,omitempty"`
	Carrier           CarrierMode               `json:"carrier"`
	SocksAddr         string                    `json:"socks_addr"`
	HTTPAddr          string                    `json:"http_addr"`
	UDPRelay          bool                      `json:"udp_relay"`
	UDPFastPath       bool                      `json:"udp_fast_path,omitempty"`
	UDPSidecarPort    int                       `json:"udp_sidecar_port,omitempty"`
	UDPBulkPacingMbps int                       `json:"udp_bulk_mbps,omitempty"`
	XHTTPPath         string                    `json:"xhttp_path,omitempty"`
	XHTTPDownHost     string                    `json:"xhttp_down_host,omitempty"`
	XHTTPDialIP       string                    `json:"xhttp_dial_ip,omitempty"`
	MailProvider      string                    `json:"mail_provider,omitempty"`
	MailIMAPAddr      string                    `json:"mail_imap_addr,omitempty"`
	MailUser          string                    `json:"mail_user,omitempty"`
	MailPass          string                    `json:"mail_pass,omitempty"`
	MailFolder        string                    `json:"mail_folder,omitempty"`
	MailChannel       string                    `json:"mail_channel,omitempty"`
	MailWorkers       int                       `json:"mail_workers,omitempty"`
	Endpoints         []ShareableEndpointConfig `json:"endpoints,omitempty"`
	ExitStaticPub     string                    `json:"exit_static_pub,omitempty"`
	ExitPSK           string                    `json:"exit_psk,omitempty"`
	SplitTunnel       bool                      `json:"split_tunnel,omitempty"`
	StrictMode        bool                      `json:"strict_mode,omitempty"`
	DirectDomains     []string                  `json:"direct_domains,omitempty"`
	ProxyDomains      []string                  `json:"proxy_domains,omitempty"`
	WATMPath          string                    `json:"watm_path,omitempty"`
	VideoFPSPkt       int                       `json:"video_ppf,omitempty"`
}

func (c Config) toShareable(opts URIEncodeOptions) ShareableConfig {
	sc := ShareableConfig{
		Name:              c.Name,
		ServerHost:        c.ServerHost,
		TCPPort:           c.TCPPort,
		QUICPort:          c.QUICPort,
		RTCPort:           c.RTCPort,
		PSK:               c.PSK,
		ServerStaticPub:   c.ServerStaticPub,
		ServerCertPin:     c.ServerCertPin,
		ShortID:           c.ShortID,
		MultiUserAuth:     c.MultiUserAuth,
		SNI:               c.SNI,
		QUICSNI:           c.QUICSNI,
		AltSNIs:           c.AltSNIs,
		DonorAuto:         c.DonorAuto,
		StealthProfile:    NormalizeStealthProfile(c.StealthProfile),
		DesyncMode:        NormalizeDesyncMode(c.DesyncMode),
		OuterPQ:           c.OuterPQ,
		Carrier:           c.Carrier,
		SocksAddr:         c.SocksAddr,
		HTTPAddr:          c.HTTPAddr,
		UDPRelay:          c.UDPRelay,
		UDPFastPath:       c.UDPFastPath,
		UDPSidecarPort:    c.UDPSidecarPort,
		UDPBulkPacingMbps: c.UDPBulkPacingMbps,
		XHTTPPath:         c.XHTTPPath,
		XHTTPDownHost:     c.XHTTPDownHost,
		XHTTPDialIP:       c.XHTTPDialIP,
		MailProvider:      c.MailProvider,
		MailIMAPAddr:      c.MailIMAPAddr,
		MailUser:          c.MailUser,
		MailFolder:        c.MailFolder,
		MailChannel:       c.MailChannel,
		MailWorkers:       c.MailWorkers,
		ExitStaticPub:     c.ExitStaticPub,
		ExitPSK:           c.ExitPSK,
		SplitTunnel:       c.SplitTunnel,
		StrictMode:        c.StrictMode,
		DirectDomains:     c.DirectDomains,
		ProxyDomains:      c.ProxyDomains,
		WATMPath:          c.WATMPath,
		VideoFPSPkt:       c.VideoFPSPkt,
	}
	if opts.IncludeMailPass {
		sc.MailPass = c.MailPass
	}
	if len(c.Endpoints) > 0 {
		sc.Endpoints = make([]ShareableEndpointConfig, 0, len(c.Endpoints))
		for _, ep := range c.Endpoints {
			sc.Endpoints = append(sc.Endpoints, ShareableEndpointConfig{
				Name:            ep.Name,
				Tier:            ep.Tier,
				Priority:        ep.Priority,
				ServerHost:      ep.ServerHost,
				TCPPort:         ep.TCPPort,
				UDPPort:         ep.UDPPort,
				PSK:             ep.PSK,
				ShortID:         ep.ShortID,
				MultiUserAuth:   ep.MultiUserAuth,
				ServerStaticPub: ep.ServerStaticPub,
				ServerCertPin:   ep.ServerCertPin,
				ExitStaticPub:   ep.ExitStaticPub,
				ExitPSK:         ep.ExitPSK,
				SNI:             ep.SNI,
				AltSNIs:         ep.AltSNIs,
				Carrier:         ep.Carrier,
				XHTTPPath:       ep.XHTTPPath,
				XHTTPDownHost:   ep.XHTTPDownHost,
				XHTTPDialIP:     ep.XHTTPDialIP,
			})
		}
	}
	return sc
}

// ToURI encodes Config into a portable `aether://<base64url>[?spub=...&certpin=...&stealth=...]` shareable link.
// Strips MailPass and test-only transport flags via ShareableConfig allowlist (§4.3).
func (c Config) ToURI() string {
	return c.ToURIWithOptions(URIEncodeOptions{})
}

// ToURIWithOptions encodes Config using ShareableConfig, optionally embedding MailPass when explicitly confirmed.
func (c Config) ToURIWithOptions(opts URIEncodeOptions) string {
	c.StealthProfile = NormalizeStealthProfile(c.StealthProfile)
	c.DesyncMode = NormalizeDesyncMode(c.DesyncMode)
	b, _ := json.Marshal(c.toShareable(opts))
	out := "aether://" + base64.RawURLEncoding.EncodeToString(b)
	q := url.Values{}
	if strings.TrimSpace(c.ServerStaticPub) != "" {
		q.Set("spub", strings.TrimSpace(c.ServerStaticPub))
	}
	if strings.TrimSpace(c.ServerCertPin) != "" {
		q.Set("certpin", strings.TrimSpace(c.ServerCertPin))
	}
	if strings.TrimSpace(c.ShortID) != "" {
		q.Set("shortid", strings.TrimSpace(c.ShortID))
	}
	if c.MultiUserAuth {
		q.Set("uauth", "1")
	}
	if c.StealthProfile != "" {
		q.Set("stealth", c.StealthProfile)
	}
	if c.DesyncMode != "" {
		q.Set("desync", c.DesyncMode)
	}
	if c.OuterPQ {
		q.Set("outer_pq", "1")
	} else {
		q.Set("outer_pq", "0")
	}
	if c.DonorAuto {
		q.Set("donor_auto", "1")
	}
	if c.SplitTunnel {
		q.Set("split", "1")
	}
	if c.UDPRelay {
		q.Set("udp", "1")
	} else {
		q.Set("udp", "0")
	}
	if c.UDPFastPath {
		q.Set("udp_fast", "1")
	}
	if c.UDPBulkPacingMbps > 0 {
		q.Set("udp_bulk", strconv.Itoa(c.UDPBulkPacingMbps))
	}
	if c.XHTTPPath != "" {
		q.Set("xhttp_path", c.XHTTPPath)
	}
	if c.Carrier == CarrierMail {
		q.Set("carrier", string(CarrierMail))
	}
	if p := strings.TrimSpace(c.MailProvider); p != "" {
		q.Set("mail_provider", mail_carrier.NormalizeProvider(p))
	}
	if addr := strings.TrimSpace(c.MailIMAPAddr); addr != "" {
		q.Set("mail_imap", addr)
	}
	if f := strings.TrimSpace(c.MailFolder); f != "" {
		q.Set("mail_folder", f)
	}
	if ch := strings.TrimSpace(c.MailChannel); ch != "" {
		q.Set("mail_channel", ch)
	}
	if c.MailWorkers > 0 {
		q.Set("mail_workers", strconv.Itoa(c.MailWorkers))
	}
	if len(q) > 0 {
		out += "?" + q.Encode()
	}
	return out
}

// EffectiveMailIMAPAddr returns the normalized IMAP host:port for whitelist mail drafts mode.
func (c Config) EffectiveMailIMAPAddr() string {
	return mail_carrier.Config{
		Provider:   c.MailProvider,
		ServerAddr: c.MailIMAPAddr,
	}.Normalized().ServerAddr
}

// EffectiveMailIMAPHost returns the hostname (without port) of the active IMAP mail server.
func (c Config) EffectiveMailIMAPHost() string {
	addr := c.EffectiveMailIMAPAddr()
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		return h
	}
	return addr
}

// MailCarrierConfig constructs a normalized mail_carrier.Config from client Config.
func (c Config) MailCarrierConfig() mail_carrier.Config {
	return mail_carrier.Config{
		Provider:    c.MailProvider,
		ServerAddr:  c.MailIMAPAddr,
		Username:    c.MailUser,
		Password:    c.MailPass,
		Mailbox:     c.MailFolder,
		Channel:     c.MailChannel,
		TxWorkers:   c.MailWorkers,
		PSK:         c.PSK,
		UsePlainTCP: c.MailInsecurePlainTCP,
	}.Normalized()
}

// EffectiveExitStaticPub returns the E2E Exit server static public key (ExitStaticPub for bridges, else ServerStaticPub).
// CO-03: For TierBridge, NEVER fall back to Bridge's Hop-1 ServerStaticPub!
func (ep EndpointConfig) EffectiveExitStaticPub(base Config) string {
	isBridge := NormalizeTier(ep.Tier) == TierBridge ||
		(ep.Tier == "" && (strings.TrimSpace(ep.ExitStaticPub) != "" || strings.TrimSpace(ep.ExitPSK) != ""))
	if isBridge {
		if s := strings.TrimSpace(ep.ExitStaticPub); s != "" {
			return s
		}
		return strings.TrimSpace(base.ExitStaticPub)
	}
	if s := strings.TrimSpace(ep.ExitStaticPub); s != "" {
		return s
	}
	if s := strings.TrimSpace(ep.ServerStaticPub); s != "" {
		return s
	}
	if s := strings.TrimSpace(base.ExitStaticPub); s != "" {
		return s
	}
	return strings.TrimSpace(base.ServerStaticPub)
}

// EffectiveExitPSK returns the E2E Exit user secret / PSK (ExitPSK for bridges, else PSK).
// CO-03: For TierBridge, NEVER fall back to Bridge's Hop-1 PSK!
func (ep EndpointConfig) EffectiveExitPSK(base Config) string {
	isBridge := NormalizeTier(ep.Tier) == TierBridge ||
		(ep.Tier == "" && (strings.TrimSpace(ep.ExitStaticPub) != "" || strings.TrimSpace(ep.ExitPSK) != ""))
	if isBridge {
		if s := strings.TrimSpace(ep.ExitPSK); s != "" {
			return s
		}
		return strings.TrimSpace(base.ExitPSK)
	}
	if s := strings.TrimSpace(ep.ExitPSK); s != "" {
		return s
	}
	if s := strings.TrimSpace(ep.PSK); s != "" {
		return s
	}
	if s := strings.TrimSpace(base.ExitPSK); s != "" {
		return s
	}
	return strings.TrimSpace(base.PSK)
}

// NormalizedEndpoints returns a tier-sorted slice of EndpointConfig (Stage 1 direct -> Stage 2 cdn -> Stage 3 bridge).
// Always contains at least one endpoint (synthesized from top-level Config fields when Endpoints is empty).
func (c Config) NormalizedEndpoints() []EndpointConfig {
	if len(c.Endpoints) == 0 {
		tier := TierDirect
		if c.Carrier == CarrierXHTTP {
			tier = TierCDN
		} else if strings.TrimSpace(c.ExitStaticPub) != "" || strings.TrimSpace(c.ExitPSK) != "" {
			tier = TierBridge
		}
		name := c.Name
		if name == "" {
			name = c.ServerHost
		}
		return []EndpointConfig{{
			Name:                    name,
			Tier:                    tier,
			Priority:                0,
			ServerHost:              c.ServerHost,
			TCPPort:                 c.TCPPort,
			UDPPort:                 c.UDPSidecarPort,
			PSK:                     c.PSK,
			ShortID:                 c.ShortID,
			MultiUserAuth:           c.MultiUserAuth,
			ServerStaticPub:         c.ServerStaticPub,
			ServerCertPin:           c.ServerCertPin,
			ExitStaticPub:           c.ExitStaticPub,
			ExitPSK:                 c.ExitPSK,
			SNI:                     c.SNI,
			AltSNIs:                 append([]string(nil), c.AltSNIs...),
			Carrier:                 c.Carrier,
			XHTTPPath:               c.XHTTPPath,
			XHTTPDownHost:           c.XHTTPDownHost,
			XHTTPDialIP:             c.XHTTPDialIP,
			XHTTPInsecureSkipVerify: c.XHTTPInsecureSkipVerify,
		}}
	}

	out := make([]EndpointConfig, 0, len(c.Endpoints))
	for i, ep := range c.Endpoints {
		if strings.TrimSpace(ep.ServerHost) == "" {
			continue
		}
		if ep.TCPPort == 0 {
			ep.TCPPort = c.TCPPort
			if ep.TCPPort == 0 {
				ep.TCPPort = DefaultTCPPort
			}
		}
		if ep.UDPPort == 0 {
			ep.UDPPort = c.UDPSidecarPort
		}
		if ep.PSK == "" {
			ep.PSK = c.PSK
		}
		if ep.ShortID == "" && ep.PSK == c.PSK {
			ep.ShortID = c.ShortID
			if !ep.MultiUserAuth {
				ep.MultiUserAuth = c.MultiUserAuth
			}
		}
		if ep.SNI == "" {
			ep.SNI = c.SNI
			if ep.SNI == "" {
				ep.SNI = defaultSNIFromDonor()
			}
		}
		if len(ep.AltSNIs) == 0 && len(c.AltSNIs) > 0 {
			ep.AltSNIs = append([]string(nil), c.AltSNIs...)
		}
		if ep.Tier == "" {
			if ep.Carrier == CarrierXHTTP {
				ep.Tier = TierCDN
			} else if strings.TrimSpace(ep.ExitStaticPub) != "" || strings.TrimSpace(ep.ExitPSK) != "" {
				ep.Tier = TierBridge
			} else {
				ep.Tier = TierDirect
			}
		} else {
			ep.Tier = NormalizeTier(ep.Tier)
		}
		if ep.Name == "" {
			ep.Name = fmt.Sprintf("%s-%d(%s)", ep.Tier, i+1, ep.ServerHost)
		}
		if ep.Carrier == "" {
			if ep.Tier == TierCDN {
				ep.Carrier = CarrierXHTTP
			} else {
				ep.Carrier = c.Carrier
			}
		}
		if ep.XHTTPPath == "" {
			ep.XHTTPPath = c.XHTTPPath
		}
		if ep.XHTTPDownHost == "" {
			ep.XHTTPDownHost = c.XHTTPDownHost
		}
		if ep.XHTTPDialIP == "" {
			ep.XHTTPDialIP = c.XHTTPDialIP
		}
		if !ep.XHTTPInsecureSkipVerify {
			ep.XHTTPInsecureSkipVerify = c.XHTTPInsecureSkipVerify
		}
		out = append(out, ep)
	}
	if len(out) == 0 {
		base := c
		base.Endpoints = nil
		return base.NormalizedEndpoints()
	}
	// Stable insertion sort by (TierRank, Priority)
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 {
			rJ, rC := TierRank(out[j].Tier), TierRank(cur.Tier)
			if rJ > rC || (rJ == rC && out[j].Priority > cur.Priority) {
				out[j+1] = out[j]
				j--
			} else {
				break
			}
		}
		out[j+1] = cur
	}
	return out
}

// ConfigForEndpoint returns a copy of Config materialized for dialing one specific EndpointConfig.
// CO-03: Preserves ServerStaticPub / ServerCertPin / ShortID / MultiUserAuth across failover
// instead of silently wiping pins when ep omits optional fields.
func (c Config) ConfigForEndpoint(ep EndpointConfig) Config {
	out := c
	tier := ep.Tier
	if tier == "" {
		if ep.Carrier == CarrierXHTTP {
			tier = TierCDN
		} else if strings.TrimSpace(ep.ExitStaticPub) != "" || strings.TrimSpace(ep.ExitPSK) != "" {
			tier = TierBridge
		} else {
			tier = TierDirect
		}
	} else {
		tier = NormalizeTier(tier)
	}
	out.endpointTier = tier

	out.ServerHost = ep.ServerHost
	if ep.TCPPort > 0 {
		out.TCPPort = ep.TCPPort
	}
	if ep.UDPPort > 0 {
		out.UDPSidecarPort = ep.UDPPort
	}
	if ep.PSK != "" {
		out.PSK = ep.PSK
	}
	if ep.ShortID != "" {
		out.ShortID = ep.ShortID
	} else if ep.PSK != "" && ep.PSK != c.PSK {
		out.ShortID = ""
	}
	if ep.MultiUserAuth {
		out.MultiUserAuth = true
	} else if ep.PSK != "" && ep.PSK != c.PSK {
		out.MultiUserAuth = false
	}

	if tier == TierBridge {
		// Hop-1 to a Bridge uses the Bridge's own static pub/certpin (distinct from Exit).
		out.ServerStaticPub = ep.ServerStaticPub
		out.ServerCertPin = ep.ServerCertPin
		out.ExitStaticPub = ep.EffectiveExitStaticPub(c)
		out.ExitPSK = ep.EffectiveExitPSK(c)
	} else {
		// Direct / CDN failover MUST NOT silently wipe configured Exit ServerStaticPub or Direct ServerCertPin.
		if ep.ServerStaticPub != "" {
			out.ServerStaticPub = ep.ServerStaticPub
		}
		if tier == TierDirect {
			if ep.ServerCertPin != "" {
				out.ServerCertPin = ep.ServerCertPin
			}
		} else {
			// Stage 2 CDN terminates WebPKI TLS unless explicitly pinned on ep.
			out.ServerCertPin = ep.ServerCertPin
		}
		out.ExitStaticPub = ep.ExitStaticPub
		out.ExitPSK = ep.ExitPSK
	}
	if ep.SNI != "" {
		out.SNI = ep.SNI
		out.QUICSNI = ep.SNI
	}
	if len(ep.AltSNIs) > 0 {
		out.AltSNIs = append([]string(nil), ep.AltSNIs...)
	}
	if ep.Carrier != "" {
		out.Carrier = ep.Carrier
	}
	if ep.XHTTPPath != "" {
		out.XHTTPPath = ep.XHTTPPath
	}
	if ep.XHTTPDownHost != "" {
		out.XHTTPDownHost = ep.XHTTPDownHost
	}
	if ep.XHTTPDialIP != "" {
		out.XHTTPDialIP = ep.XHTTPDialIP
	}
	out.XHTTPInsecureSkipVerify = ep.XHTTPInsecureSkipVerify
	return out
}

// ParseURI decodes an `aether://...` or `aether-pool://...` string (or newline-separated list of URIs,
// or URL-style `aether://psk@host:port?...`, or raw JSON object) into Config.
func ParseURI(raw string) (Config, error) {
	raw = strings.TrimSpace(raw)
	// Multi-line URI pool convenience: paste 2+ aether:// URIs separated by newlines -> Endpoints[]!
	if strings.Contains(raw, "\n") && !strings.HasPrefix(raw, "{") {
		var parsed []Config
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			c, err := ParseURI(line)
			if err != nil {
				return Config{}, fmt.Errorf("multi-uri line %d: %w", len(parsed)+1, err)
			}
			parsed = append(parsed, c)
		}
		if len(parsed) == 0 {
			return Config{}, errors.New("empty multi-uri input")
		}
		if len(parsed) == 1 {
			return parsed[0], nil
		}
		base := parsed[0]
		base.Endpoints = nil
		for i, c := range parsed {
			eps := c.NormalizedEndpoints()
			for _, ep := range eps {
				if ep.Priority == 0 {
					ep.Priority = i
				}
				base.Endpoints = append(base.Endpoints, ep)
			}
		}
		return base, nil
	}

	var (
		// Default UDPRelay to true and OuterPQ to false when omitted from legacy JSON or URL-style URIs
		// (1-segment ~550B outer Chrome 133 ClientHello avoids TSPU multi-segment ClientHello drops while
		// inner HLX9/HLXA + SPQR v2 retain full ML-KEM-768 PQ security); explicit outer_pq=1/true enables it.
		cfg   = Config{UDPRelay: true}
		query url.Values
		isURI bool
	)

	lowerRaw := strings.ToLower(raw)
	if strings.HasPrefix(lowerRaw, "aether://") || strings.HasPrefix(lowerRaw, "aether-pool://") {
		isURI = true
		var rest string
		if strings.HasPrefix(lowerRaw, "aether-pool://") {
			rest = raw[len("aether-pool://"):]
		} else {
			rest = raw[len("aether://"):]
		}
		// Strip optional #fragment
		if fragIdx := strings.IndexByte(rest, '#'); fragIdx >= 0 {
			rest = rest[:fragIdx]
		}
		if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
			var qerr error
			query, qerr = url.ParseQuery(rest[qIdx+1:])
			if qerr != nil {
				return Config{}, fmt.Errorf("invalid aether:// query: %w", qerr)
			}
			rest = rest[:qIdx]
		}
		rest = strings.TrimSuffix(rest, "/")

		if strings.Contains(rest, "@") {
			// URL-style: aether://<psk>@<host>[:<port>]?sni=...&spub=...&certpin=...
			u, err := url.Parse("aether://" + rest)
			if err != nil {
				return Config{}, fmt.Errorf("invalid aether:// url: %w", err)
			}
			cfg.ServerHost = u.Hostname()
			if u.User != nil {
				cfg.PSK = u.User.Username()
			}
			if p := u.Port(); p != "" {
				port, perr := strconv.Atoi(p)
				if perr != nil || port < 1 || port > 65535 {
					return Config{}, fmt.Errorf("invalid aether:// port %q", p)
				}
				cfg.TCPPort = port
			}
		} else {
			data, err := base64.RawURLEncoding.DecodeString(rest)
			if err != nil {
				data, err = base64.URLEncoding.DecodeString(rest)
				if err != nil {
					return Config{}, fmt.Errorf("invalid aether:// base64: %w", err)
				}
			}
			if err := json.Unmarshal(data, &cfg); err != nil {
				return Config{}, fmt.Errorf("invalid config json: %w", err)
			}
		}
	} else {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return Config{}, fmt.Errorf("invalid config json: %w", err)
		}
	}

	// CO-01 / CL-03 / XV-CO-01 / R2-NC-31: Never import attacker-supplied proxy bind addresses,
	// Stork direct-UDP migration opt-in, or local plugin paths from shareable URIs.
	// For plain local JSON, enforce strict loopback addresses when non-empty.
	if isURI {
		cfg.SocksAddr = "127.0.0.1:10808"
		cfg.HTTPAddr = "127.0.0.1:10809"
		cfg.AllowDirectUDPMigration = false
		cfg.WATMPath = ""
	} else {
		if s := strings.TrimSpace(cfg.SocksAddr); s != "" && !IsLoopbackListenAddr(s) {
			return Config{}, fmt.Errorf("invalid socks_addr %q: must be a loopback address (127.0.0.1 or ::1)", cfg.SocksAddr)
		}
		if h := strings.TrimSpace(cfg.HTTPAddr); h != "" && !IsLoopbackListenAddr(h) {
			return Config{}, fmt.Errorf("invalid http_addr %q: must be a loopback address (127.0.0.1 or ::1)", cfg.HTTPAddr)
		}
	}

	// CO-01: Reject catch-all or overbroad direct_domains rules in URI/JSON imports.
	for _, rule := range cfg.DirectDomains {
		if err := ValidateDirectDomainRule(rule); err != nil {
			return Config{}, err
		}
	}
	if err := validateConfigPorts(cfg); err != nil {
		return Config{}, err
	}

	// §4.3 Fail-closed rejection of test-only transport-weakening switches in URI/JSON imports.
	if cfg.XHTTPInsecureSkipVerify {
		return Config{}, fmt.Errorf("%w: xhttp_insecure_test is forbidden in imported configs", ErrTestOnlyConfigRejected)
	}
	if cfg.MailInsecurePlainTCP {
		return Config{}, fmt.Errorf("%w: mail_plain_test is forbidden in imported configs", ErrTestOnlyConfigRejected)
	}
	for i, ep := range cfg.Endpoints {
		if ep.XHTTPInsecureSkipVerify {
			return Config{}, fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test is forbidden in imported configs", ErrTestOnlyConfigRejected, i)
		}
	}
	if len(query) > 0 {
		for _, badParam := range []string{"xhttp_insecure_test", "mail_plain_test"} {
			if v := strings.TrimSpace(query.Get(badParam)); v != "" && v != "0" && !strings.EqualFold(v, "false") {
				return Config{}, fmt.Errorf("%w: query parameter %s is forbidden", ErrTestOnlyConfigRejected, badParam)
			}
		}
	}

	// Merge optional URI query parameters (spub, certpin, stealth, sni, donor_auto, carrier, alt_snis)
	if len(query) > 0 {
		if v := strings.TrimSpace(query.Get("spub")); v != "" {
			cfg.ServerStaticPub = v
		}
		if v := strings.TrimSpace(query.Get("certpin")); v != "" {
			cfg.ServerCertPin = v
		}
		if v := strings.TrimSpace(query.Get("shortid")); v != "" {
			cfg.ShortID = v
		} else if v := strings.TrimSpace(query.Get("short_id")); v != "" {
			cfg.ShortID = v
		}
		if v := strings.TrimSpace(query.Get("uauth")); v != "" {
			cfg.MultiUserAuth = v == "1" || strings.EqualFold(v, "true")
		} else if v := strings.TrimSpace(query.Get("user_auth")); v != "" {
			cfg.MultiUserAuth = v == "1" || strings.EqualFold(v, "true")
		}
		if v := strings.TrimSpace(query.Get("stealth")); v != "" {
			cfg.StealthProfile = NormalizeStealthProfile(v)
		} else if v := strings.TrimSpace(query.Get("profile")); v != "" {
			cfg.StealthProfile = NormalizeStealthProfile(v)
		}
		if v := strings.TrimSpace(query.Get("sni")); v != "" {
			cfg.SNI = v
		}
		if v := strings.TrimSpace(query.Get("carrier")); v != "" {
			cfg.Carrier = CarrierMode(strings.ToLower(v))
		}
		if v := strings.TrimSpace(query.Get("donor_auto")); v == "1" || strings.EqualFold(v, "true") {
			cfg.DonorAuto = true
		}
		if v := strings.TrimSpace(query.Get("split")); v != "" {
			cfg.SplitTunnel = v == "1" || strings.EqualFold(v, "true")
		} else if v := strings.TrimSpace(query.Get("split_tunnel")); v != "" {
			cfg.SplitTunnel = v == "1" || strings.EqualFold(v, "true")
		}
		if v := strings.TrimSpace(query.Get("udp")); v != "" {
			cfg.UDPRelay = v == "1" || strings.EqualFold(v, "true")
		} else if v := strings.TrimSpace(query.Get("udp_relay")); v != "" {
			cfg.UDPRelay = v == "1" || strings.EqualFold(v, "true")
		}
		if v := strings.TrimSpace(query.Get("udp_fast")); v != "" {
			cfg.UDPFastPath = v == "1" || strings.EqualFold(v, "true")
		}
		if v := strings.TrimSpace(query.Get("udp_bulk")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.UDPBulkPacingMbps = n
			}
		}
		if v := strings.TrimSpace(query.Get("xhttp_path")); v != "" {
			cfg.XHTTPPath = v
		}
		if v := strings.TrimSpace(query.Get("mail_provider")); v != "" {
			cfg.MailProvider = mail_carrier.NormalizeProvider(v)
		}
		if v := strings.TrimSpace(query.Get("mail_imap")); v != "" {
			cfg.MailIMAPAddr = v
		}
		if v := strings.TrimSpace(query.Get("mail_user")); v != "" {
			cfg.MailUser = v
		}
		if v := strings.TrimSpace(query.Get("mail_folder")); v != "" {
			cfg.MailFolder = v
		}
		if v := strings.TrimSpace(query.Get("mail_channel")); v != "" {
			cfg.MailChannel = v
		}
		if v := strings.TrimSpace(query.Get("mail_workers")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 6 {
				cfg.MailWorkers = n
			}
		}
		if v := strings.TrimSpace(query.Get("desync")); v != "" {
			cfg.DesyncMode = NormalizeDesyncMode(v)
		} else if v := strings.TrimSpace(query.Get("desync_mode")); v != "" {
			cfg.DesyncMode = NormalizeDesyncMode(v)
		}
		if v := strings.TrimSpace(query.Get("outer_pq")); v != "" {
			cfg.OuterPQ = v == "1" || strings.EqualFold(v, "true")
		}
		if v := strings.TrimSpace(query.Get("alt_snis")); v != "" {
			parts := strings.Split(v, ",")
			cfg.AltSNIs = cfg.AltSNIs[:0]
			for _, part := range parts {
				if p := strings.TrimSpace(part); p != "" {
					cfg.AltSNIs = append(cfg.AltSNIs, p)
				}
			}
		}
	}

	// R2-NC-31: Enforce StrictMode -> SplitTunnel=false AFTER query parameter parsing
	// so ?split=1 / ?split_tunnel=true can never override StrictMode.
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}

	if cfg.ServerHost == "" && len(cfg.Endpoints) > 0 {
		first := cfg.NormalizedEndpoints()[0]
		cfg.ServerHost = first.ServerHost
		if cfg.TCPPort == 0 {
			cfg.TCPPort = first.TCPPort
		}
		if cfg.PSK == "" {
			cfg.PSK = first.PSK
		}
		if cfg.SNI == "" {
			cfg.SNI = first.SNI
		}
		if cfg.ServerStaticPub == "" {
			cfg.ServerStaticPub = first.ServerStaticPub
		}
		if cfg.ServerCertPin == "" {
			cfg.ServerCertPin = first.ServerCertPin
		}
	}
	if cfg.ServerHost == "" && cfg.Carrier == CarrierMail {
		cfg.ServerHost = cfg.EffectiveMailIMAPHost()
	}
	if cfg.ServerHost == "" {
		return Config{}, fmt.Errorf("missing server host")
	}
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	if cfg.QUICPort == 0 {
		cfg.QUICPort = cfg.TCPPort
	}
	if cfg.RTCPort == 0 {
		if cfg.TCPPort == DefaultTCPPort || cfg.TCPPort >= 65535 {
			cfg.RTCPort = 8444
		} else {
			cfg.RTCPort = cfg.TCPPort + 1
		}
	}
	if cfg.SNI == "" {
		cfg.SNI = defaultSNIFromDonor()
	}
	if cfg.QUICSNI == "" {
		cfg.QUICSNI = cfg.SNI
	}
	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = NormalizeDesyncMode(cfg.DesyncMode)
	if cfg.Carrier == "" {
		cfg.Carrier = CarrierAuto
	}
	if cfg.SocksAddr == "" {
		cfg.SocksAddr = "127.0.0.1:10808"
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = "127.0.0.1:10809"
	}
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}
	return cfg, nil
}

// LoadLocalConfigJSON parses a local JSON config file, enforcing strict loopback bind checks
// on non-empty SocksAddr/HTTPAddr (while preserving explicit empty "" to disable listening, CL-06),
// rejecting test-only transport-weakening switches and catch-all DirectDomains rules (CO-01).
func LoadLocalConfigJSON(raw []byte) (Config, error) {
	cfg := Config{
		UDPRelay:  true,
		SocksAddr: "127.0.0.1:10808",
		HTTPAddr:  "127.0.0.1:10809",
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("invalid local config json: %w", err)
	}
	if cfg.XHTTPInsecureSkipVerify {
		return Config{}, fmt.Errorf("%w: xhttp_insecure_test is forbidden in local config json", ErrTestOnlyConfigRejected)
	}
	if cfg.MailInsecurePlainTCP {
		return Config{}, fmt.Errorf("%w: mail_plain_test is forbidden in local config json", ErrTestOnlyConfigRejected)
	}
	for i, ep := range cfg.Endpoints {
		if ep.XHTTPInsecureSkipVerify {
			return Config{}, fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test is forbidden in local config json", ErrTestOnlyConfigRejected, i)
		}
	}
	if s := strings.TrimSpace(cfg.SocksAddr); s != "" && !IsLoopbackListenAddr(s) {
		return Config{}, fmt.Errorf("invalid socks_addr %q: must be a loopback address (127.0.0.1 or ::1)", cfg.SocksAddr)
	}
	if h := strings.TrimSpace(cfg.HTTPAddr); h != "" && !IsLoopbackListenAddr(h) {
		return Config{}, fmt.Errorf("invalid http_addr %q: must be a loopback address (127.0.0.1 or ::1)", cfg.HTTPAddr)
	}
	for _, rule := range cfg.DirectDomains {
		if err := ValidateDirectDomainRule(rule); err != nil {
			return Config{}, err
		}
	}
	if err := validateConfigPorts(cfg); err != nil {
		return Config{}, err
	}
	if cfg.StrictMode {
		cfg.SplitTunnel = false
	}
	if cfg.ServerHost == "" && len(cfg.Endpoints) > 0 {
		first := cfg.NormalizedEndpoints()[0]
		cfg.ServerHost = first.ServerHost
		if cfg.TCPPort == 0 {
			cfg.TCPPort = first.TCPPort
		}
		if cfg.PSK == "" {
			cfg.PSK = first.PSK
		}
		if cfg.SNI == "" {
			cfg.SNI = first.SNI
		}
		if cfg.ServerStaticPub == "" {
			cfg.ServerStaticPub = first.ServerStaticPub
		}
		if cfg.ServerCertPin == "" {
			cfg.ServerCertPin = first.ServerCertPin
		}
	}
	if cfg.ServerHost == "" && cfg.Carrier == CarrierMail {
		cfg.ServerHost = cfg.EffectiveMailIMAPHost()
	}
	if cfg.ServerHost == "" {
		return Config{}, fmt.Errorf("missing server host")
	}
	if cfg.TCPPort == 0 {
		cfg.TCPPort = DefaultTCPPort
	}
	if cfg.QUICPort == 0 {
		cfg.QUICPort = cfg.TCPPort
	}
	if cfg.RTCPort == 0 {
		if cfg.TCPPort == DefaultTCPPort || cfg.TCPPort >= 65535 {
			cfg.RTCPort = 8444
		} else {
			cfg.RTCPort = cfg.TCPPort + 1
		}
	}
	if cfg.SNI == "" {
		cfg.SNI = defaultSNIFromDonor()
	}
	if cfg.QUICSNI == "" {
		cfg.QUICSNI = cfg.SNI
	}
	cfg.StealthProfile = NormalizeStealthProfile(cfg.StealthProfile)
	cfg.DesyncMode = NormalizeDesyncMode(cfg.DesyncMode)
	if cfg.Carrier == "" {
		cfg.Carrier = CarrierAuto
	}
	if cfg.VideoFPSPkt <= 0 {
		cfg.VideoFPSPkt = 5
	}
	return cfg, nil
}

// DecodeKey32 decodes a 32-byte key/seed/pin from base64url (raw or standard) or 64-char hex
// (tolerating an optional "sha256:" prefix and colon separators).
func DecodeKey32(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "SHA256:")
	cleanHex := strings.ReplaceAll(s, ":", "")
	if len(cleanHex) == 64 {
		if b, err := hex.DecodeString(cleanHex); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("expected 32-byte hex or base64url key/pin")
}

// IsCronetEligible returns true ONLY when cfg targets a WebPKI domain/CDN endpoint
// suitable for Android's system-CA Cronet (HttpEngine) carrier.
// Raw IP literals (e.g. 203.0.113.10) and self-signed Reality servers (with cert_pin set in
// non-explicit modes) are strictly rejected so Cronet never leaks raw-IP SNI, triggers CA
// errors, or wastes Happy Eyeballs slot 1 (CODE-P0-06).
func IsCronetEligible(cfg Config) bool {
	host := strings.TrimSpace(cfg.ServerHost)
	if host == "" {
		return false
	}
	cleanHost := strings.Trim(host, "[]")
	if net.ParseIP(cleanHost) != nil {
		return false
	}
	lower := strings.ToLower(cleanHost)
	if lower == "localhost" || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return false
	}
	if !strings.Contains(cleanHost, ".") {
		return false
	}
	// CL-09: Fail closed whenever ServerCertPin is configured (even in explicit CarrierCronet),
	// because Android Cronet uses system WebPKI CAs and does not enforce Reality SPKI pins.
	if strings.TrimSpace(cfg.ServerCertPin) != "" {
		return false
	}
	if strings.EqualFold(string(cfg.Carrier), string(CarrierCronet)) {
		return true
	}
	return true
}

// EncodeKey32 encodes a 32-byte key/seed/pin as compact unpadded base64url.
func EncodeKey32(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ParseShortID parses an optional 16-hex-char (8-byte) Reality ShortID.
// Empty input returns the default all-zero [8]byte{} with nil error.
func ParseShortID(raw string) ([8]byte, error) {
	var out [8]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, nil
	}
	if len(s) != 16 {
		return out, fmt.Errorf("invalid short_id: expected 16 hex chars (8 bytes), got %d chars", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return out, fmt.Errorf("invalid short_id: must be 16 hexadecimal characters")
	}
	copy(out[:], b)
	return out, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func isPeriodicString(s string) bool {
	n := len(s)
	for p := 1; p <= n/2; p++ {
		if n%p != 0 && p > 8 {
			continue
		}
		match := true
		for i := p; i < n; i++ {
			if s[i] != s[i%p] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isMostlySequential(s string) bool {
	if len(s) < 2 {
		return false
	}
	seq := 0
	for i := 1; i < len(s); i++ {
		d := int(s[i]) - int(s[i-1])
		if d >= -1 && d <= 1 {
			seq++
		}
	}
	return seq*4 >= (len(s)-1)*3
}

// ValidatePSK enforces a minimum 128-bit entropy floor on Pre-Shared Keys (M-01 / OC-02),
// rejecting empty, short (<16 raw bytes or <32 hex chars), repetitive, or low-entropy strings.
func ValidatePSK(psk string) error {
	s := strings.TrimSpace(psk)
	if s == "" {
		return errors.New("psk is required")
	}
	if len(s) < 16 {
		return fmt.Errorf("psk too short (%d bytes): minimum 16 bytes (128-bit entropy) required", len(s))
	}
	if isAllDigits(s) {
		if len(s) < 39 {
			return fmt.Errorf("numeric psk has <128 bits entropy (%d digits; need >= 39)", len(s))
		}
	} else if isAllHex(s) {
		if len(s) < 32 {
			return fmt.Errorf("hex psk too short (%d hex chars = %d bits; need >= 32 hex chars / 128 bits)", len(s), len(s)*4)
		}
	}
	var freq [256]int
	unique := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		if freq[b] == 0 {
			unique++
		}
		freq[b]++
	}
	if unique < 8 {
		return fmt.Errorf("psk entropy too low (%d distinct characters; need >= 8)", unique)
	}
	if isPeriodicString(s) {
		return errors.New("psk entropy too low (repetitive pattern)")
	}
	if isMostlySequential(s) {
		return errors.New("psk entropy too low (sequential pattern)")
	}
	n := float64(len(s))
	var shannon float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		shannon -= p * math.Log2(p)
	}
	if shannon < 2.5 || shannon*n < 48.0 {
		return fmt.Errorf("psk Shannon entropy too low (%.2f bits/byte, %.1f total)", shannon, shannon*n)
	}
	return nil
}

func isLoopbackTestHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isLoopbackTargetAddr(addr string) bool {
	a := strings.TrimSpace(addr)
	if a == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		a = h
	}
	return isLoopbackTestHost(a)
}

// validateTestOnlyInsecureFlags enforces TR-11: XHTTPInsecureSkipVerify and MailInsecurePlainTCP
// are rejected unless the target host is loopback.
func validateTestOnlyInsecureFlags(cfg Config) error {
	if cfg.XHTTPInsecureSkipVerify {
		if strings.TrimSpace(cfg.ServerHost) != "" && !isLoopbackTestHost(cfg.ServerHost) {
			return fmt.Errorf("%w: xhttp_insecure_test is only permitted for loopback targets (got %q)", ErrTestOnlyConfigRejected, cfg.ServerHost)
		}
		if strings.TrimSpace(cfg.XHTTPDialIP) != "" && !isLoopbackTestHost(cfg.XHTTPDialIP) {
			return fmt.Errorf("%w: xhttp_insecure_test is only permitted for loopback dial IP (got %q)", ErrTestOnlyConfigRejected, cfg.XHTTPDialIP)
		}
		if strings.TrimSpace(cfg.XHTTPDownHost) != "" && !isLoopbackTargetAddr(cfg.XHTTPDownHost) {
			return fmt.Errorf("%w: xhttp_insecure_test is only permitted for loopback down host (got %q)", ErrTestOnlyConfigRejected, cfg.XHTTPDownHost)
		}
	}
	if cfg.MailInsecurePlainTCP {
		if !isLoopbackTestHost(cfg.EffectiveMailIMAPHost()) {
			return fmt.Errorf("%w: mail_plain_test is only permitted for loopback IMAP targets (got %q)", ErrTestOnlyConfigRejected, cfg.EffectiveMailIMAPHost())
		}
	}
	for i, ep := range cfg.Endpoints {
		if ep.XHTTPInsecureSkipVerify {
			if !isLoopbackTestHost(ep.ServerHost) {
				return fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test is only permitted for loopback targets (got %q)", ErrTestOnlyConfigRejected, i, ep.ServerHost)
			}
			if strings.TrimSpace(ep.XHTTPDialIP) != "" && !isLoopbackTestHost(ep.XHTTPDialIP) {
				return fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test is only permitted for loopback dial IP (got %q)", ErrTestOnlyConfigRejected, i, ep.XHTTPDialIP)
			}
			if strings.TrimSpace(ep.XHTTPDownHost) != "" && !isLoopbackTargetAddr(ep.XHTTPDownHost) {
				return fmt.Errorf("%w: endpoints[%d].xhttp_insecure_test is only permitted for loopback down host (got %q)", ErrTestOnlyConfigRejected, i, ep.XHTTPDownHost)
			}
		}
	}
	return nil
}

// validateConfigPorts enforces valid 1..65535 port bounds (0 = default/unset) across top-level
// Config fields and every EndpointConfig entry (R2-NC-31).
func validateConfigPorts(cfg Config) error {
	if cfg.TCPPort != 0 && (cfg.TCPPort < 1 || cfg.TCPPort > 65535) {
		return fmt.Errorf("invalid tcp_port %d: must be in 1..65535", cfg.TCPPort)
	}
	if cfg.QUICPort != 0 && (cfg.QUICPort < 1 || cfg.QUICPort > 65535) {
		return fmt.Errorf("invalid quic_port %d: must be in 1..65535", cfg.QUICPort)
	}
	if cfg.RTCPort != 0 && (cfg.RTCPort < 1 || cfg.RTCPort > 65535) {
		return fmt.Errorf("invalid rtc_port %d: must be in 1..65535", cfg.RTCPort)
	}
	if cfg.UDPSidecarPort != 0 && (cfg.UDPSidecarPort < 1 || cfg.UDPSidecarPort > 65535) {
		return fmt.Errorf("invalid udp_sidecar_port %d: must be in 1..65535", cfg.UDPSidecarPort)
	}
	for i, ep := range cfg.Endpoints {
		if ep.TCPPort != 0 && (ep.TCPPort < 1 || ep.TCPPort > 65535) {
			return fmt.Errorf("endpoints[%d]: invalid tcp_port %d: must be in 1..65535", i, ep.TCPPort)
		}
		if ep.UDPPort != 0 && (ep.UDPPort < 1 || ep.UDPPort > 65535) {
			return fmt.Errorf("endpoints[%d]: invalid udp_port %d: must be in 1..65535", i, ep.UDPPort)
		}
	}
	return nil
}

// validateAllEndpoints validates pins, ShortID, Bridge exit credentials, and PSK entropy
// across all Endpoints[0..N] (CO-03). When requireProdPSK is false, loopback endpoints skip PSK entropy checks.
func validateAllEndpoints(cfg Config, requireProdPSK bool) error {
	eps := cfg.NormalizedEndpoints()
	// CO-03: Detect primary pinning from top-level fields OR Endpoints[0], covering BOTH
	// ServerStaticPub and ServerCertPin-only profiles so secondary endpoints cannot downgrade.
	primaryPubPinned := strings.TrimSpace(cfg.ServerStaticPub) != "" ||
		(len(eps) > 0 && strings.TrimSpace(eps[0].ServerStaticPub) != "")
	primaryCertPinned := strings.TrimSpace(cfg.ServerCertPin) != "" ||
		(len(eps) > 0 && strings.TrimSpace(eps[0].ServerCertPin) != "")
	for i, ep := range eps {
		epCfg := cfg.ConfigForEndpoint(ep)
		if _, _, err := validateServerPins(epCfg); err != nil {
			return fmt.Errorf("endpoint[%d] (%s): %w", i, ep.Name, err)
		}
		if _, err := ParseShortID(epCfg.ShortID); err != nil {
			return fmt.Errorf("endpoint[%d] (%s): %w", i, ep.Name, err)
		}
		if rawExitPub := strings.TrimSpace(ep.ExitStaticPub); rawExitPub != "" {
			if b, err := DecodeKey32(rawExitPub); err != nil || len(b) != 32 {
				return fmt.Errorf("endpoint[%d] (%s): invalid exit_static_pub", i, ep.Name)
			}
		}
		tier := NormalizeTier(ep.Tier)
		isLoop := isLoopbackTestHost(epCfg.ServerHost) || (epCfg.Carrier == CarrierMail && isLoopbackTestHost(epCfg.EffectiveMailIMAPHost()))
		if requireProdPSK || !isLoop {
			if err := ValidatePSK(epCfg.PSK); err != nil {
				return fmt.Errorf("endpoint[%d] (%s): %w", i, ep.Name, err)
			}
		}
		if tier == TierBridge {
			exitPub := ep.EffectiveExitStaticPub(cfg)
			exitPSK := ep.EffectiveExitPSK(cfg)
			if exitPub == "" {
				return fmt.Errorf("endpoint[%d] (%s): bridge tier requires explicit exit_static_pub (no fallback to bridge key)", i, ep.Name)
			}
			if b, err := DecodeKey32(exitPub); err != nil || len(b) != 32 {
				return fmt.Errorf("endpoint[%d] (%s): invalid effective exit_static_pub", i, ep.Name)
			}
			if exitPSK == "" {
				return fmt.Errorf("endpoint[%d] (%s): bridge tier requires explicit exit_psk (no fallback to bridge psk)", i, ep.Name)
			}
			if requireProdPSK || !isLoop {
				if err := ValidatePSK(exitPSK); err != nil {
					return fmt.Errorf("endpoint[%d] (%s) exit_psk: %w", i, ep.Name, err)
				}
			}
		} else {
			if primaryPubPinned && strings.TrimSpace(epCfg.ServerStaticPub) == "" {
				return fmt.Errorf("endpoint[%d] (%s): cannot downgrade pinned profile to unpinned endpoint", i, ep.Name)
			}
			if primaryCertPinned {
				if tier == TierDirect && strings.TrimSpace(epCfg.ServerCertPin) == "" {
					return fmt.Errorf("endpoint[%d] (%s): cannot downgrade cert-pinned profile to unpinned direct endpoint", i, ep.Name)
				}
				if tier != TierDirect && strings.TrimSpace(epCfg.ServerCertPin) == "" && strings.TrimSpace(epCfg.ServerStaticPub) == "" {
					return fmt.Errorf("endpoint[%d] (%s): cannot downgrade cert-pinned profile to unpinned endpoint", i, ep.Name)
				}
			}
		}
	}
	return nil
}

// ValidateConfig strictly validates connection parameters, PSK entropy (M-01),
// ServerStaticPub/ServerCertPin formatting (M-18), ShortID syntax, TR-11 test flags,
// CO-01 split-tunnel rules, R2-NC-31 port bounds, and CO-03 multi-endpoint invariants.
func ValidateConfig(cfg Config) error {
	if err := validateTestOnlyInsecureFlags(cfg); err != nil {
		return err
	}
	for _, rule := range cfg.DirectDomains {
		if err := ValidateDirectDomainRule(rule); err != nil {
			return err
		}
	}
	if err := validateConfigPorts(cfg); err != nil {
		return err
	}
	if cfg.Carrier == CarrierMail {
		if err := cfg.MailCarrierConfig().Validate(); err != nil {
			return err
		}
	} else if strings.TrimSpace(cfg.ServerHost) == "" {
		return errors.New("missing server host")
	}
	if err := ValidatePSK(cfg.PSK); err != nil {
		return err
	}
	if _, err := ParseShortID(cfg.ShortID); err != nil {
		return err
	}
	if _, _, err := validateServerPins(cfg); err != nil {
		return err
	}
	if err := validateAllEndpoints(cfg, true); err != nil {
		return err
	}
	return nil
}
