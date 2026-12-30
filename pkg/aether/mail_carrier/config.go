package mail_carrier

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"lukechampine.com/blake3"
)

// Provider presets for Russian whitelisted and general IMAP4rev1 mail services.
const (
	ProviderYandex  = "yandex"
	ProviderRambler = "rambler"
	ProviderMailRu  = "mailru"
	ProviderCustom  = "custom"
)

const (
	DefaultYandexIMAP  = "imap.yandex.ru:993"
	DefaultRamblerIMAP = "imap.rambler.ru:993"
	DefaultMailRuIMAP  = "imap.mail.ru:993"

	defaultMaxChunkBytes      = 384 * 1024
	minChunkBytes             = 4 * 1024
	maxChunkBytes             = 1024 * 1024
	bulkLaneThreshold         = 32 * 1024 // Auxiliary TX lanes activate at >= 32 KiB queued; small chatty traffic coalesces in-order on lane 0
	defaultCoalesceWindow     = 45 * time.Millisecond
	defaultBulkCoalesceWindow = 140 * time.Millisecond
	defaultActivePollInterval = 50 * time.Millisecond
	defaultPollInterval       = 350 * time.Millisecond
	defaultIdleRefresh        = 15 * time.Minute
	defaultSafetyRescan       = 5 * time.Second
	defaultDialTimeout        = 12 * time.Second
	defaultStaleDraftAge      = 5 * time.Minute
	defaultSessionIdle        = 5 * time.Minute
	defaultMaxServerConns     = 128
	defaultMaxTxBufBytes      = 4 << 20 // 4 MiB bounded TX buffer per connection
	defaultMaxRxBufBytes      = 8 << 20 // 8 MiB bounded RX queue per connection
	defaultClientTxWorkers    = 3       // 3 TX + 1 RX = 4 conns on client
	defaultServerTxWorkers    = 4       // 4 TX + 1 RX = 5 conns on server (total 9 << Yandex 16-conn cap)
	maxTxWorkers              = 6
)

// NormalizeProvider maps user input into a canonical provider identifier.
func NormalizeProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ProviderYandex, "ya", "yandex.ru", "imap.yandex.ru":
		return ProviderYandex
	case ProviderRambler, "rambler.ru", "imap.rambler.ru":
		return ProviderRambler
	case ProviderMailRu, "mail.ru", "mail", "imap.mail.ru", "vk":
		return ProviderMailRu
	default:
		return ProviderCustom
	}
}

// DefaultServerAddr returns the canonical IMAP TLS host:port for a provider preset.
func DefaultServerAddr(provider string) string {
	switch NormalizeProvider(provider) {
	case ProviderYandex:
		return DefaultYandexIMAP
	case ProviderRambler:
		return DefaultRamblerIMAP
	case ProviderMailRu:
		return DefaultMailRuIMAP
	default:
		return ""
	}
}

// Config configures a client or server IMAP4rev1 drafts carrier.
type Config struct {
	Provider           string                                                            // yandex | rambler | mailru | custom
	ServerAddr         string                                                            // IMAP host:port (auto-filled from Provider if empty)
	Username           string                                                            // Full email address (e.g. box@yandex.ru)
	Password           string                                                            // App password (Пароль приложения)
	Mailbox            string                                                            // "auto" (dedicated C2S/S2C folders w/ Drafts fallback) or explicit folder e.g. "Drafts"
	Channel            string                                                            // Optional namespace tag (default "default")
	PSK                string                                                            // Shared secret for BLAKE3-MAC envelope & Subject scoping
	ProxyURL           string                                                            // Optional outbound proxy (socks5://... or http://...) for server/client
	TxWorkers          int                                                               // Parallel IMAP APPEND worker connections (0 = auto: 3 client / 4 server; range 1..6)
	MaxChunkBytes      int                                                               // Max raw payload bytes per APPEND draft (default 384 KiB)
	CoalesceWindow     time.Duration                                                     // Interactive TX coalescing window before flush (default 10ms)
	ActivePollInterval time.Duration                                                     // Fast NOOP polling cadence during active bursts (default 50ms)
	PollInterval       time.Duration                                                     // Fallback polling interval when IDLE is unavailable (default 350ms)
	IdleRefresh        time.Duration                                                     // Max duration of one IDLE session before refresh (default 15m)
	SafetyRescan       time.Duration                                                     // Periodic IDLE break to guard against missed EXISTS (default 5s)
	DialTimeout        time.Duration                                                     // TCP/TLS dial + login timeout (default 12s)
	StaleDraftAge      time.Duration                                                     // Age threshold for cleaning stale drafts on startup (default 5m)
	SessionIdleTimeout time.Duration                                                     // Server-side idle timeout per virtual connID (default 5m)
	MaxServerConns     int                                                               // Server-side DoS cap on concurrent connIDs (default 128)
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error) // Optional custom TCP dialer (Windows TUN bypass)
	UsePlainTCP        bool                                                              // Test-only loopback plaintext IMAP flag
	StealthFolders     bool                                                              // Derive neutral PSK-keyed IMAP folder names instead of static Aether-C2S/S2C (TR-17)
	TLSConfig          *tls.Config                                                       // Optional TLS config override (tests)
	Logf               func(format string, args ...any)
}

// Normalized returns a copy of Config with safe production defaults applied.
func (c Config) Normalized() Config {
	out := c
	if strings.TrimSpace(out.Provider) == "" && strings.TrimSpace(out.ServerAddr) != "" {
		low := strings.ToLower(strings.TrimSpace(out.ServerAddr))
		switch {
		case strings.Contains(low, "yandex"):
			out.Provider = ProviderYandex
		case strings.Contains(low, "rambler"):
			out.Provider = ProviderRambler
		case strings.Contains(low, "mail.ru"):
			out.Provider = ProviderMailRu
		default:
			out.Provider = ProviderCustom
		}
	} else {
		out.Provider = NormalizeProvider(out.Provider)
	}
	out.ServerAddr = stripControlChars(strings.TrimSpace(out.ServerAddr))
	if out.ServerAddr == "" {
		out.ServerAddr = DefaultServerAddr(out.Provider)
	}
	if out.ServerAddr != "" && !strings.Contains(out.ServerAddr, ":") {
		out.ServerAddr += ":993"
	}
	out.Username = stripControlChars(strings.TrimSpace(out.Username))
	out.Password = stripControlChars(strings.TrimSpace(out.Password))
	out.Mailbox = stripControlChars(strings.TrimSpace(out.Mailbox))
	if out.Mailbox == "" {
		out.Mailbox = "auto"
	}
	out.Channel = sanitizeChannel(out.Channel)
	out.ProxyURL = stripControlChars(strings.TrimSpace(out.ProxyURL))

	if out.TxWorkers < 0 {
		out.TxWorkers = 0
	} else if out.TxWorkers > maxTxWorkers {
		out.TxWorkers = maxTxWorkers
	}
	if out.MaxChunkBytes <= 0 {
		out.MaxChunkBytes = defaultMaxChunkBytes
	} else if out.MaxChunkBytes < minChunkBytes {
		out.MaxChunkBytes = minChunkBytes
	} else if out.MaxChunkBytes > maxChunkBytes {
		out.MaxChunkBytes = maxChunkBytes
	}
	if out.CoalesceWindow <= 0 {
		out.CoalesceWindow = defaultCoalesceWindow
	}
	if out.ActivePollInterval <= 0 {
		out.ActivePollInterval = defaultActivePollInterval
	}
	if out.PollInterval <= 0 {
		out.PollInterval = defaultPollInterval
	}
	if out.IdleRefresh <= 0 {
		out.IdleRefresh = defaultIdleRefresh
	}
	if out.SafetyRescan <= 0 {
		out.SafetyRescan = defaultSafetyRescan
	}
	if out.DialTimeout <= 0 {
		out.DialTimeout = defaultDialTimeout
	}
	if out.StaleDraftAge <= 0 {
		out.StaleDraftAge = defaultStaleDraftAge
	}
	if out.SessionIdleTimeout <= 0 {
		out.SessionIdleTimeout = defaultSessionIdle
	}
	if out.MaxServerConns <= 0 {
		out.MaxServerConns = defaultMaxServerConns
	}
	return out
}

// Validate ensures required mail carrier parameters are present.
func (c Config) Validate() error {
	n := c.Normalized()
	if n.ServerAddr == "" {
		return errors.New("mail_carrier: не указан IMAP-сервер (mail_imap_addr)")
	}
	host, port, err := net.SplitHostPort(n.ServerAddr)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return fmt.Errorf("mail_carrier: некорректный адрес IMAP %q (ожидается host:port)", n.ServerAddr)
	}
	if n.Username == "" {
		return errors.New("mail_carrier: не указан логин почты (mail_user)")
	}
	if n.Password == "" {
		return errors.New("mail_carrier: не указан пароль приложения почты (mail_pass)")
	}
	if strings.TrimSpace(n.PSK) == "" {
		return errors.New("mail_carrier: не указан PSK для аутентификации черновиков")
	}
	if n.UsePlainTCP && !isLoopbackHost(n.ServerAddr) {
		return fmt.Errorf("mail_carrier: UsePlainTCP запрещён для не-loopback хоста %q", n.ServerAddr)
	}
	return nil
}

func isLoopbackHost(addr string) bool {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c Config) effectiveTxWorkers(isServer bool) int {
	if c.TxWorkers > 0 {
		if c.TxWorkers > maxTxWorkers {
			return maxTxWorkers
		}
		return c.TxWorkers
	}
	if isServer {
		return defaultServerTxWorkers
	}
	return defaultClientTxWorkers
}

func (c Config) bulkCoalesceWindow() time.Duration {
	if c.CoalesceWindow > defaultBulkCoalesceWindow {
		return c.CoalesceWindow
	}
	return defaultBulkCoalesceWindow
}

func (c Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func stripControlChars(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\uFEFF' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeChannel(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 24; i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func dedicatedFolderNames(channel string) (c2s, s2c string) {
	ch := sanitizeChannel(channel)
	if ch == "default" {
		return "Aether-C2S", "Aether-S2C"
	}
	return "Aether-" + ch + "-C2S", "Aether-" + ch + "-S2C"
}

func dedicatedFolderNamesForConfig(cfg Config) (c2s, s2c string) {
	if !cfg.StealthFolders {
		return dedicatedFolderNames(cfg.Channel)
	}
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("mail-folder-stealth-v1:"))
	writeLenPrefixed(h, []byte(cfg.PSK))
	writeLenPrefixed(h, []byte(sanitizeChannel(cfg.Channel)))
	sum := h.Sum(nil)
	return "Notes-" + hex.EncodeToString(sum[0:4]), "Archive-" + hex.EncodeToString(sum[4:8])
}
