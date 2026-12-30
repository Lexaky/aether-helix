package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/version"
)

const maxModalPasteRunes = 4096

var (
	readClipboardFn  = readClipboardText
	writeClipboardFn = writeClipboardText
)

type tuiTab int

const (
	tabOverview tuiTab = iota
	tabSettings
	tabDiag
)

type modalKind int

const (
	modalNone modalKind = iota
	modalImportURI
	modalEditField
)

type tuiTickMsg time.Time

type actionDoneMsg struct {
	notice string
	isErr  bool
}

type probeDoneMsg struct {
	report core.ProbeReport
}

type mailProbeDoneMsg struct {
	res *mail_carrier.ProbeResult
	err error
}

type selfTestDoneMsg struct {
	results []core.CarrierTestResult
}

type bundleDoneMsg struct {
	savedPath string
	bundle    diag.Bundle
	saveErr   error
}

type settingFieldKind int

const (
	fieldText settingFieldKind = iota
	fieldSecret
	fieldInt
	fieldBool
	fieldEnum
)

type settingItem struct {
	key     string
	label   string
	kind    settingFieldKind
	options []string
	hint    string
}

var settingsCatalog = []settingItem{
	{key: "host", label: "Сервер (IP / хост)", kind: fieldText, hint: "IPv4, IPv6 или домен вашего VPS"},
	{key: "tcp_port", label: "TCP порт", kind: fieldInt, hint: "По умолчанию 443"},
	{key: "carrier", label: "Носитель (Carrier)", kind: fieldEnum, options: []string{"auto", "helix", "xhttp", "mail"}, hint: "auto — Direct Helix + H2Connect | xhttp — CDN | mail — БЕЛЫЕ СПИСКИ (IMAP)"},
	{key: "stealth", label: "Профиль анти-ML", kind: fieldEnum, options: []string{core.StealthBalanced, core.StealthAdaptive, core.StealthDAITAMax}, hint: "balanced (рек.) | adaptive | daita-max (эксперимент/устар., +188% трафика)"},
	{key: "strict_mode", label: "Строгий Kill Switch (WFP)", kind: fieldBool, hint: "запретить подключение при сбое WFP StrictRoute (защита от утечки DNS)"},
	{key: "desync", label: "Desync ClientHello", kind: fieldEnum, options: []string{core.DesyncPresetAuto, core.DesyncPresetTLSRecSoft, core.DesyncPresetTLSRec, core.DesyncPresetTCPOOB}, hint: "auto (авто-OOB на DROP и torst на RST) | tlsrec_soft | tlsrec | tcp_oob (1B TCP URG)"},
	{key: "sni", label: "Outer TLS SNI", kind: fieldText, hint: "Домен-донор (напр. en.wikipedia.org)"},
	{key: "alt_snis", label: "Alternate SNIs", kind: fieldText, hint: "Через запятую, для ротации при StallBreaker/torst"},
	{key: "split_tunnel", label: "Split Tunneling (РФ/LAN)", kind: fieldBool, hint: "РФ (.ru/.рф, банки, VK, Ozon, WB) и LAN напрямую"},
	{key: "direct_domains", label: "Доп. прямые домены/IP", kind: fieldText, hint: "Через запятую (напр. mybank.com, 192.168.50.0/24)"},
	{key: "proxy_domains", label: "Принудительно через VPN", kind: fieldText, hint: "Через запятую (перекрывает Direct, напр. site.ru)"},
	{key: "udp_relay", label: "UDP-over-Helix", kind: fieldBool, hint: "Проброс UDP (SOCKS5 + Windows TUN: игры, голос, WebRTC)"},
	{key: "donor_auto", label: "Автоподбор донора", kind: fieldBool, hint: "Автопоиск ближайшего TLS 1.3 + H2 донора"},
	{key: "spub", label: "Server Static PubKey", kind: fieldText, hint: "base64url 32B pubkey (из aether://)"},
	{key: "cert_pin", label: "Reality Cert Pin", kind: fieldText, hint: "SHA-256 SPKI pin (из aether://)"},
	{key: "psk", label: "Pre-Shared Key (PSK)", kind: fieldSecret, hint: "Секретный ключ сервера (скрыт в списке)"},
	{key: "socks_addr", label: "Локальный SOCKS5", kind: fieldText, hint: "По умолчанию 127.0.0.1:10808"},
	{key: "http_addr", label: "Локальный HTTP Proxy", kind: fieldText, hint: "По умолчанию 127.0.0.1:10809"},
	{key: "mail_provider", label: "БС-Почта: провайдер", kind: fieldEnum, options: []string{mail_carrier.ProviderYandex, mail_carrier.ProviderRambler, mail_carrier.ProviderMailRu, mail_carrier.ProviderCustom}, hint: "yandex (прямо с VPS 58ms, бесплатно) | rambler | mailru (Mail Space) | custom"},
	{key: "mail_imap", label: "БС-Почта: IMAP сервер", kind: fieldText, hint: "Пусто = авто по провайдеру (imap.yandex.ru:993 / imap.rambler.ru:993)"},
	{key: "mail_user", label: "БС-Почта: логин (email)", kind: fieldText, hint: "Полный адрес почтового ящика (одинаковый на ПК и на сервере)"},
	{key: "mail_pass", label: "БС-Почта: пароль прил.", kind: fieldSecret, hint: "Пароль приложения IMAP (скрыт в UI/логах; не основной пароль!)"},
	{key: "mail_folder", label: "БС-Почта: папка чернов.", kind: fieldText, hint: "auto (2 папки Aether-C2S/S2C, без эха IDLE) или Drafts"},
	{key: "mail_channel", label: "БС-Почта: канал (тег)", kind: fieldText, hint: "Неймспейс канала в ящике (по умолчанию default, одинаковый с сервером)"},
	{key: "mail_workers", label: "БС-Почта: паралл. потоки", kind: fieldEnum, options: []string{"0", "1", "2", "3", "4", "5", "6"}, hint: "Число параллельных IMAP-соединений для отправки (авто = 3 на ПК + 4 на сервере)"},
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// TUI color palette (Aether Midnight Cyber).
var (
	colBg       = lipgloss.Color("#0B1120")
	colSurface  = lipgloss.Color("#111827")
	colBorder   = lipgloss.Color("#334155")
	colAccent   = lipgloss.Color("#38BDF8")
	colIndigo   = lipgloss.Color("#818CF8")
	colText     = lipgloss.Color("#F1F5F9")
	colMuted    = lipgloss.Color("#94A3B8")
	colDim      = lipgloss.Color("#64748B")
	colOK       = lipgloss.Color("#22C55E")
	colOKBg     = lipgloss.Color("#052E16")
	colWarn     = lipgloss.Color("#F59E0B")
	colWarnBg   = lipgloss.Color("#451A03")
	colErr      = lipgloss.Color("#EF4444")
	colErrBg    = lipgloss.Color("#450A0A")
	colSelectBg = lipgloss.Color("#1E293B")
)

type tuiModel struct {
	app    *AppState
	width  int
	height int

	tab       tuiTab
	tickCount int

	// Live telemetry snapshot
	status      core.EngineStatus
	diagSnap    diag.Snapshot
	cfg         core.Config
	tunActive   bool
	tunWarning  string
	sysProxyOn  bool
	prevRxBytes int64
	prevTxBytes int64
	prevTickAt  time.Time
	rxBps       float64
	txBps       float64

	// Scroll & navigation
	logScroll      int // lines scrolled up from bottom (0 = follow tail)
	settingIdx     int
	settingScroll  int
	diagScroll     int
	selfTestResult []core.CarrierTestResult
	lastMailProbe  *mail_carrier.ProbeResult
	lastBundlePath string

	// Async busy & notice banner
	busyLabel string
	notice    string
	noticeErr bool
	noticeAt  time.Time

	// Modal text input (Import URI or Edit Setting)
	modal         modalKind
	modalTitle    string
	modalHint     string
	modalFieldKey string
	modalSecret   bool
	inputRunes    []rune
	inputCursor   int
}

func newTUIModel(app *AppState, startupNotice string, startupErr bool) tuiModel {
	m := tuiModel{
		app:        app,
		width:      110,
		height:     34,
		tab:        tabOverview,
		prevTickAt: time.Now(),
	}
	if startupNotice != "" {
		m.notice = startupNotice
		m.noticeErr = startupErr
		m.noticeAt = time.Now()
	}
	m.refreshSnapshot()
	return m
}

func (m *tuiModel) refreshSnapshot() {
	now := time.Now()
	st := m.app.engine.Status()
	dt := now.Sub(m.prevTickAt).Seconds()
	if dt >= 0.15 {
		drx := st.RxBytes - m.prevRxBytes
		dtx := st.TxBytes - m.prevTxBytes
		if drx < 0 {
			drx = 0
		}
		if dtx < 0 {
			dtx = 0
		}
		m.rxBps = float64(drx) / dt
		m.txBps = float64(dtx) / dt
		m.prevRxBytes = st.RxBytes
		m.prevTxBytes = st.TxBytes
		m.prevTickAt = now
	}
	m.status = st
	m.cfg = m.app.Config()
	m.tunActive = m.app.tun().Active()
	m.tunWarning = m.app.tun().Warning()
	m.sysProxyOn = m.app.SysProxyEnabled()
	if m.app.engine != nil && m.app.engine.Diag != nil {
		m.diagSnap = m.app.engine.Diag.Snapshot()
	}
}

func tuiTickCmd() tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(t time.Time) tea.Msg {
		return tuiTickMsg(t)
	})
}

func (m tuiModel) Init() tea.Cmd {
	return tuiTickCmd()
}

// normalizeHotkey maps both EN and RU Windows keyboard layouts to canonical hotkey letters
// so users never have to switch keyboard layout to operate the TUI.
func normalizeHotkey(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "с":
		return "c"
	case "е":
		return "t"
	case "з":
		return "p"
	case "ы":
		return "s"
	case "г":
		return "u"
	case "ш":
		return "i"
	case "у":
		return "e"
	case "й":
		return "q"
	case "к":
		return "r"
	case "ч":
		return "x"
	case "и":
		return "b"
	case "в":
		return "d"
	case "ф":
		return "a"
	case "о":
		return "j"
	case "л":
		return "k"
	case "м":
		return "v"
	case "ц":
		return "w"
	case "ь":
		return "m"
	default:
		return s
	}
}

func (m *tuiModel) setNotice(msg string, isErr bool) {
	m.notice = msg
	m.noticeErr = isErr
	m.noticeAt = time.Now()
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		return m, nil

	case tuiTickMsg:
		m.tickCount++
		m.refreshSnapshot()
		if m.notice != "" && !m.noticeErr && time.Since(m.noticeAt) > 8*time.Second {
			m.notice = ""
		}
		return m, tuiTickCmd()

	case actionDoneMsg:
		m.busyLabel = ""
		m.refreshSnapshot()
		if msg.notice != "" {
			m.setNotice(msg.notice, msg.isErr)
		}
		return m, nil

	case probeDoneMsg:
		m.busyLabel = ""
		m.refreshSnapshot()
		p := msg.report
		tcpTxt := "FAIL"
		if p.TCPProbeOK {
			tcpTxt = fmt.Sprintf("OK (%.0f ms)", p.TCPRTTMs)
		}
		m.setNotice(fmt.Sprintf("Self-Probe: TCP/Reality %s → %s", tcpTxt, strings.ToUpper(p.Recommended)), !p.TCPProbeOK)
		return m, nil

	case mailProbeDoneMsg:
		m.busyLabel = ""
		m.lastMailProbe = msg.res
		m.refreshSnapshot()
		if msg.err != nil {
			m.setNotice("Тест почты FAIL: "+msg.err.Error(), true)
			return m, nil
		}
		r := msg.res
		m.setNotice(fmt.Sprintf("Почта OK (%s): вход %.0fms, черновик RTT %.0fms, IDLE=%v, LITERAL+=%v",
			r.ServerAddr, r.ConnectMs, r.DraftRTTMs, r.HasIdle, r.HasLiteralP), false)
		return m, nil

	case selfTestDoneMsg:
		m.busyLabel = ""
		m.selfTestResult = msg.results
		m.refreshSnapshot()
		m.setNotice(fmt.Sprintf("Стресс-тест завершён (%d носителей проверено)", len(msg.results)), false)
		return m, nil

	case bundleDoneMsg:
		m.busyLabel = ""
		m.refreshSnapshot()
		if msg.saveErr != nil {
			m.setNotice("Ошибка сохранения бандла: "+msg.saveErr.Error(), true)
			return m, nil
		}
		m.lastBundlePath = msg.savedPath
		if msg.bundle.Server != nil {
			m.setNotice(fmt.Sprintf("Бандл сохранён: %s (Сервер OK: %d событий)", msg.savedPath, msg.bundle.Server.TotalEvents), false)
		} else {
			m.setNotice(fmt.Sprintf("Бандл ПК сохранён: %s (сервер: %s)", msg.savedPath, msg.bundle.ServerFetchErr), msg.savedPath == "")
		}
		return m, nil

	case tea.MouseMsg:
		return m.handleMouse(msg)

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			m.app.CancelBackground()
			return m, tea.Quit
		}
		if m.modal != modalNone {
			return m.handleModalKey(msg)
		}
		return m.handleMainKey(msg)
	}
	return m, nil
}

func (m tuiModel) handleMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if m.modal != modalNone {
		return m, nil
	}
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		switch m.tab {
		case tabOverview:
			m.logScroll += 3
		case tabSettings:
			if m.settingIdx > 0 {
				m.settingIdx--
			}
		case tabDiag:
			if m.diagScroll > 0 {
				m.diagScroll--
			}
		}
	case tea.MouseButtonWheelDown:
		switch m.tab {
		case tabOverview:
			m.logScroll -= 3
			if m.logScroll < 0 {
				m.logScroll = 0
			}
		case tabSettings:
			if m.settingIdx < len(settingsCatalog)-1 {
				m.settingIdx++
			}
		case tabDiag:
			m.diagScroll++
		}
	case tea.MouseButtonLeft:
		if msg.Action == tea.MouseActionPress && msg.Y >= 1 && msg.Y <= 3 {
			// Tab bar click regions on header line 2
			switch {
			case msg.X >= 2 && msg.X <= 16:
				m.tab = tabOverview
			case msg.X >= 17 && msg.X <= 34:
				m.tab = tabSettings
			case msg.X >= 35 && msg.X <= 54:
				m.tab = tabDiag
			}
		}
	}
	return m, nil
}

func zeroRunes(rs []rune) {
	for i := range rs {
		rs[i] = 0
	}
}

func (m tuiModel) handleModalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.modal = modalNone
		m.modalSecret = false
		zeroRunes(m.inputRunes)
		m.inputRunes = nil
		m.inputCursor = 0
		return m, nil

	case tea.KeyEnter:
		val := strings.TrimSpace(string(m.inputRunes))
		kind := m.modal
		fieldKey := m.modalFieldKey
		m.modal = modalNone
		m.modalSecret = false
		zeroRunes(m.inputRunes)
		m.inputRunes = nil
		m.inputCursor = 0

		if kind == modalImportURI {
			if val == "" {
				// Convenience: Enter on empty import field reads clipboard directly (capped to 4096 runes).
				if clip, err := readClipboardFn(); err == nil {
					if rs, _ := sanitizeAndCapPaste(clip, maxModalPasteRunes); len(rs) > 0 {
						val = strings.TrimSpace(string(rs))
					}
				}
			}
			cfg, err := m.app.ImportURI(val)
			if err != nil {
				m.setNotice("Ошибка импорта URI: "+err.Error(), true)
				return m, nil
			}
			m.refreshSnapshot()
			m.setNotice(fmt.Sprintf("Импортировано: %s:%d (SNI=%s, Split=%v, UDP=%v)", cfg.ServerHost, cfg.TCPPort, cfg.SNI, cfg.SplitTunnel, cfg.UDPRelay), false)
			return m, nil
		}
		if kind == modalEditField {
			if err := m.applyTextField(fieldKey, val); err != nil {
				m.setNotice("Ошибка значения: "+err.Error(), true)
				return m, nil
			}
			m.refreshSnapshot()
			if m.status.Running {
				m.setNotice("Настройка сохранена (нажмите [a] чтобы применить и переподключиться)", false)
			} else {
				m.setNotice("Настройка сохранена в aether-config.json", false)
			}
			return m, nil
		}
		return m, nil

	case tea.KeyBackspace:
		if m.inputCursor > 0 && len(m.inputRunes) > 0 {
			m.inputRunes = append(m.inputRunes[:m.inputCursor-1], m.inputRunes[m.inputCursor:]...)
			m.inputCursor--
		}
		return m, nil

	case tea.KeyDelete:
		if m.inputCursor < len(m.inputRunes) {
			m.inputRunes = append(m.inputRunes[:m.inputCursor], m.inputRunes[m.inputCursor+1:]...)
		}
		return m, nil

	case tea.KeyLeft:
		if m.inputCursor > 0 {
			m.inputCursor--
		}
		return m, nil

	case tea.KeyRight:
		if m.inputCursor < len(m.inputRunes) {
			m.inputCursor++
		}
		return m, nil

	case tea.KeyHome, tea.KeyCtrlA:
		m.inputCursor = 0
		return m, nil

	case tea.KeyEnd, tea.KeyCtrlE:
		m.inputCursor = len(m.inputRunes)
		return m, nil

	case tea.KeyCtrlU:
		zeroRunes(m.inputRunes)
		m.inputRunes = nil
		m.inputCursor = 0
		return m, nil

	case tea.KeyCtrlV:
		clip, err := readClipboardFn()
		if err != nil {
			m.setNotice("Вставка: "+err.Error(), true)
			return m, nil
		}
		rs, capped := sanitizeAndCapPaste(clip, maxModalPasteRunes)
		if m.insertRunes(rs) || capped {
			m.setNotice(fmt.Sprintf("Вставка ограничена до %d символов", maxModalPasteRunes), false)
		}
		return m, nil

	case tea.KeySpace:
		m.insertRunes([]rune{' '})
		return m, nil

	case tea.KeyRunes:
		if len(msg.Runes) > 0 {
			clean := make([]rune, 0, minInt(len(msg.Runes), maxModalPasteRunes))
			for _, r := range msg.Runes {
				if isAllowedModalRune(r) {
					clean = append(clean, r)
					if len(clean) >= maxModalPasteRunes {
						break
					}
				}
			}
			m.insertRunes(clean)
		}
		return m, nil
	}
	return m, nil
}

// isAllowedModalRune rejects ASCII control characters (including Windows console NUL \x00,
// CR, LF, DEL) and Unicode BOM \uFEFF so pasted credentials/URIs never carry invisible junk.
func isAllowedModalRune(r rune) bool {
	if r < 0x20 || r == 0x7f || r == '\uFEFF' {
		return false
	}
	return true
}

// sanitizeAndCapPaste strips CR/LF/NUL/control chars/BOM and caps pasted clipboard text to maxRunes (4096)
// so multi-MB clipboard contents cannot freeze Bubble Tea rendering (M-14 / Code-F-07).
func sanitizeAndCapPaste(raw string, maxRunes int) ([]rune, bool) {
	if maxRunes <= 0 || raw == "" {
		return nil, false
	}
	out := make([]rune, 0, minInt(len(raw), maxRunes))
	for _, r := range raw {
		if !isAllowedModalRune(r) {
			continue
		}
		if len(out) >= maxRunes {
			return out, true
		}
		out = append(out, r)
	}
	return out, false
}

func (m *tuiModel) insertRunes(rs []rune) bool {
	if len(rs) == 0 {
		return false
	}
	avail := maxModalPasteRunes - len(m.inputRunes)
	if avail <= 0 {
		return true
	}
	truncated := false
	if len(rs) > avail {
		rs = rs[:avail]
		truncated = true
	}
	out := make([]rune, 0, len(m.inputRunes)+len(rs))
	out = append(out, m.inputRunes[:m.inputCursor]...)
	out = append(out, rs...)
	out = append(out, m.inputRunes[m.inputCursor:]...)
	m.inputRunes = out
	m.inputCursor += len(rs)
	return truncated
}

func (m tuiModel) handleMainKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	keyStr := msg.String()
	hk := normalizeHotkey(keyStr)

	// Global navigation & modal triggers
	switch keyStr {
	case "1":
		m.tab = tabOverview
		return m, nil
	case "2":
		m.tab = tabSettings
		return m, nil
	case "3":
		m.tab = tabDiag
		return m, nil
	case "tab":
		m.tab = (m.tab + 1) % 3
		return m, nil
	case "shift+tab":
		m.tab = (m.tab + 2) % 3
		return m, nil
	}

	switch hk {
	case "q":
		m.app.CancelBackground()
		return m, tea.Quit
	case "i":
		m.modal = modalImportURI
		m.modalSecret = false
		m.modalTitle = "Импорт конфигурации aether://"
		m.modalHint = "Ctrl+V вставить из буфера Windows • Enter импортировать (или пустой Enter = из буфера) • Esc отмена"
		zeroRunes(m.inputRunes)
		m.inputRunes = nil
		m.inputCursor = 0
		return m, nil
	case "e":
		uri, err := m.app.ExportURI()
		if err != nil {
			m.setNotice("Экспорт: "+err.Error(), true)
			return m, nil
		}
		if err := writeClipboardFn(uri); err != nil {
			m.setNotice("URI готов, но буфер недоступен: "+err.Error(), true)
			return m, nil
		}
		m.setNotice("Ссылка aether:// скопирована в буфер обмена (для Android / ПК)", false)
		return m, nil
	}

	// Global connection & mode toggles (available from Overview and Diag; on Settings use explicit apply [a])
	if m.tab != tabSettings {
		switch hk {
		case "c":
			return m.triggerToggleConnect()
		case "t":
			return m.triggerToggleTUN()
		case "p":
			return m.triggerToggleSysProxy()
		case "s":
			return m.triggerToggleSplit()
		case "u":
			return m.triggerToggleUDP()
		case "w":
			return m.triggerToggleWhitelistMail()
		case "m":
			return m.triggerMailProbe()
		}
	}

	// Per-tab key handling
	switch m.tab {
	case tabOverview:
		switch keyStr {
		case "enter", " ":
			return m.triggerToggleConnect()
		case "up", "k":
			m.logScroll++
		case "down", "j":
			if m.logScroll > 0 {
				m.logScroll--
			}
		case "pgup":
			m.logScroll += 8
		case "pgdown":
			m.logScroll -= 8
			if m.logScroll < 0 {
				m.logScroll = 0
			}
		case "end":
			m.logScroll = 0
		}
		switch hk {
		case "r":
			return m.triggerSelfProbe()
		}

	case tabSettings:
		switch keyStr {
		case "up":
			if m.settingIdx > 0 {
				m.settingIdx--
			}
		case "down":
			if m.settingIdx < len(settingsCatalog)-1 {
				m.settingIdx++
			}
		case "left":
			m.cycleCurrentSetting(-1)
		case "right":
			m.cycleCurrentSetting(1)
		case "enter", " ":
			item := settingsCatalog[m.settingIdx]
			if item.kind == fieldBool || item.kind == fieldEnum {
				m.cycleCurrentSetting(1)
			} else if keyStr == "enter" {
				m.modal = modalEditField
				m.modalFieldKey = item.key
				m.modalTitle = "Изменить: " + item.label
				if item.kind == fieldSecret {
					// CL-07: Never pre-populate or echo plaintext PSK/MailPass inside TUI edit modal!
					m.modalSecret = true
					m.modalHint = "Введите новое значение (оставьте пустым чтобы не менять) • Ctrl+V вставка • Enter сохранить • Esc отмена"
					m.inputRunes = nil
					m.inputCursor = 0
				} else {
					curVal := m.rawSettingValue(item.key)
					m.modalSecret = false
					m.modalHint = item.hint + " • Ctrl+V вставка • Ctrl+U очистить • Enter сохранить • Esc отмена"
					m.inputRunes = []rune(curVal)
					m.inputCursor = len(m.inputRunes)
				}
			}
		default:
			switch hk {
			case "k":
				if m.settingIdx > 0 {
					m.settingIdx--
				}
			case "j":
				if m.settingIdx < len(settingsCatalog)-1 {
					m.settingIdx++
				}
			case "a":
				return m.triggerReconnectApply()
			case "m":
				return m.triggerMailProbe()
			}
		}

	case tabDiag:
		switch keyStr {
		case "up":
			if m.diagScroll > 0 {
				m.diagScroll--
			}
		case "down":
			m.diagScroll++
		default:
			switch hk {
			case "k":
				if m.diagScroll > 0 {
					m.diagScroll--
				}
			case "j":
				m.diagScroll++
			case "r":
				return m.triggerSelfProbe()
			case "x":
				return m.triggerSelfTest()
			case "b":
				return m.triggerBundleExport()
			case "d":
				if m.app.engine != nil && m.app.engine.Diag != nil {
					m.app.engine.Diag.Reset()
				}
				if m.app.engine != nil {
					m.app.engine.Logf("Счётчики диагностики сброшены.")
				}
				m.refreshSnapshot()
				m.setNotice("Счётчики диагностики сброшены", false)
			}
		}
	}

	return m, nil
}

func (m tuiModel) triggerToggleConnect() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	if m.status.Running {
		m.busyLabel = "Отключение..."
		return m, func() tea.Msg {
			app.Disconnect()
			return actionDoneMsg{notice: "Отключено (TUN и Windows Proxy выключены)"}
		}
	}
	m.busyLabel = "Подключение к Aether-Helix v8.0..."
	return m, func() tea.Msg {
		if err := app.Connect(); err != nil {
			return actionDoneMsg{notice: "Ошибка подключения: " + err.Error(), isErr: true}
		}
		st := app.engine.Status()
		if st.ActiveCarrier == core.CarrierHelix && st.HelixLegs == 0 {
			reason := st.LastConnectReason
			if reason == "" {
				reason = st.LastConnectErr
			}
			if reason == "" {
				reason = "нет активных ног до сервера"
			}
			return actionDoneMsg{notice: fmt.Sprintf("Локальный прокси запущен, но туннель не поднялся: %s", reason), isErr: true}
		}
		return actionDoneMsg{notice: fmt.Sprintf("Подключено [%s] → %s (ног: %d)", strings.ToUpper(string(st.ActiveCarrier)), st.ServerHost, st.HelixLegs)}
	}
}

func (m tuiModel) triggerReconnectApply() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	wasTun := m.tunActive
	m.busyLabel = "Применение настроек..."
	return m, func() tea.Msg {
		// CL-02: Reconnect keeps Aether's StrictMode WFP kill-switch armed across TUN restart!
		if err := app.Reconnect(wasTun); err != nil {
			return actionDoneMsg{notice: "Ошибка переподключения: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{notice: "Настройки применены, туннель перезапущен"}
	}
}

func (m tuiModel) triggerToggleTUN() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	want := !m.tunActive
	if want {
		m.busyLabel = "Запуск Windows TUN (WinTun)..."
	} else {
		m.busyLabel = "Остановка Windows TUN..."
	}
	return m, func() tea.Msg {
		if err := app.ToggleTUN(want); err != nil {
			return actionDoneMsg{notice: err.Error(), isErr: true}
		}
		if want {
			if warn := app.tun().Warning(); warn != "" {
				return actionDoneMsg{notice: "Windows TUN включён с предупреждением: " + warn}
			}
			return actionDoneMsg{notice: "Windows TUN включён (WinTun MTU 9000, системный трафик в Helix)"}
		}
		return actionDoneMsg{notice: "Windows TUN выключен, маршруты восстановлены"}
	}
}

func (m tuiModel) triggerToggleSysProxy() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	want := !m.sysProxyOn
	m.busyLabel = "Переключение Windows Proxy..."
	return m, func() tea.Msg {
		if err := app.ToggleSysProxy(want); err != nil {
			return actionDoneMsg{notice: "Windows Proxy: " + err.Error(), isErr: true}
		}
		if want {
			return actionDoneMsg{notice: "Windows System Proxy включён (" + app.Config().HTTPAddr + ")"}
		}
		return actionDoneMsg{notice: "Windows System Proxy выключен"}
	}
}

func (m tuiModel) triggerToggleSplit() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	c := m.app.Config()
	if c.StrictMode && !c.SplitTunnel {
		m.setNotice("Split Tunneling недоступен при активном StrictMode (WFP Kill Switch)", true)
		return m, nil
	}
	c.SplitTunnel = !c.SplitTunnel
	if err := m.app.saveConfig(c); err != nil {
		m.setNotice("Ошибка сохранения конфига: "+err.Error(), true)
		return m, nil
	}
	m.refreshSnapshot()
	state := "OFF"
	if c.SplitTunnel {
		state = "ON (РФ / банки / LAN напрямую)"
	}
	if m.status.Running {
		return m.triggerReconnectApply()
	}
	m.setNotice("Split Tunneling → "+state, false)
	return m, nil
}

func (m tuiModel) triggerToggleUDP() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	c := m.app.Config()
	c.UDPRelay = !c.UDPRelay
	if err := m.app.saveConfig(c); err != nil {
		m.setNotice("Ошибка сохранения конфига: "+err.Error(), true)
		return m, nil
	}
	m.refreshSnapshot()
	if m.status.Running {
		return m.triggerReconnectApply()
	}
	state := "OFF"
	if c.UDPRelay {
		state = "ON"
	}
	m.setNotice("UDP-over-Helix → "+state, false)
	return m, nil
}

func (m tuiModel) triggerToggleWhitelistMail() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	c := m.app.Config()
	if c.Carrier == core.CarrierMail {
		c.Carrier = core.CarrierAuto
	} else {
		c.Carrier = core.CarrierMail
		if strings.TrimSpace(c.MailProvider) == "" {
			c.MailProvider = mail_carrier.ProviderYandex
		}
	}
	if err := m.app.saveConfig(c); err != nil {
		m.setNotice("Ошибка сохранения конфига: "+err.Error(), true)
		return m, nil
	}
	m.refreshSnapshot()
	if c.Carrier == core.CarrierMail && (strings.TrimSpace(c.MailUser) == "" || strings.TrimSpace(c.MailPass) == "") {
		m.setNotice("Режим БС-Почта (черновики) выбран — задайте email и пароль приложения в [2] Настройки", false)
		return m, nil
	}
	if m.status.Running {
		return m.triggerReconnectApply()
	}
	if c.Carrier == core.CarrierMail {
		m.setNotice(fmt.Sprintf("Режим Белых Списков (Mail Drafts) → ON (%s)", c.EffectiveMailIMAPAddr()), false)
	} else {
		m.setNotice("Режим Белых Списков (Mail Drafts) → OFF (Direct Auto)", false)
	}
	return m, nil
}

func (m tuiModel) triggerMailProbe() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	c := m.app.Config()
	if strings.TrimSpace(c.MailUser) == "" || strings.TrimSpace(c.MailPass) == "" {
		m.setNotice("Задайте «БС-Почта: логин» и «БС-Почта: пароль прил.» в [2] Настройки", true)
		return m, nil
	}
	app := m.app
	appCtx := app.Context()
	m.busyLabel = fmt.Sprintf("Тест почты IMAP + черновик (%s)...", c.EffectiveMailIMAPAddr())
	return m, func() tea.Msg {
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Тест почты отменён"}
		}
		res, err := app.ProbeMail()
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Тест почты отменён"}
		}
		return mailProbeDoneMsg{res: res, err: err}
	}
}

func (m tuiModel) triggerSelfProbe() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	appCtx := app.Context()
	m.busyLabel = "Self-Probe (проверка ТСПУ и RTT)..."
	return m, func() tea.Msg {
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Self-Probe отменён"}
		}
		rep := app.engine.RunSelfProbeContext(appCtx, app.Config())
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Self-Probe отменён"}
		}
		return probeDoneMsg{report: rep}
	}
}

func (m tuiModel) triggerSelfTest() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	appCtx := app.Context()
	m.busyLabel = "Стресс-тест носителей (~20 сек)..."
	return m, func() tea.Msg {
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Стресс-тест отменён"}
		}
		doneCh := make(chan []core.CarrierTestResult, 1)
		go func() {
			doneCh <- app.engine.RunDiagnosticSelfTest(app.Config())
		}()
		select {
		case res := <-doneCh:
			return selfTestDoneMsg{results: res}
		case <-appCtx.Done():
			return actionDoneMsg{notice: "Стресс-тест отменён"}
		}
	}
}

func (m tuiModel) triggerBundleExport() (tea.Model, tea.Cmd) {
	if m.busyLabel != "" {
		return m, nil
	}
	app := m.app
	appCtx := app.Context()
	m.busyLabel = "Сбор бандла ПК + Сервер..."
	return m, func() tea.Msg {
		if appCtx.Err() != nil {
			return actionDoneMsg{notice: "Экспорт бандла отменён"}
		}
		doneCh := make(chan bundleDoneMsg, 1)
		go func() {
			saved, b, err := app.ExportDiagBundle()
			doneCh <- bundleDoneMsg{savedPath: saved, bundle: b, saveErr: err}
		}()
		select {
		case msg := <-doneCh:
			return msg
		case <-appCtx.Done():
			return actionDoneMsg{notice: "Экспорт бандла отменён"}
		}
	}
}

func (m *tuiModel) cycleCurrentSetting(delta int) {
	item := settingsCatalog[m.settingIdx]
	c := m.app.Config()
	switch item.key {
	case "split_tunnel":
		if c.StrictMode && !c.SplitTunnel {
			m.setNotice("Split Tunneling запрещён при активном StrictMode (отключите StrictMode сначала)", true)
			return
		}
		c.SplitTunnel = !c.SplitTunnel
	case "strict_mode":
		c.StrictMode = !c.StrictMode
		if c.StrictMode {
			c.SplitTunnel = false
		}
	case "udp_relay":
		c.UDPRelay = !c.UDPRelay
	case "donor_auto":
		c.DonorAuto = !c.DonorAuto
	case "carrier":
		c.Carrier = core.CarrierMode(cycleOption(item.options, string(c.Carrier), delta))
	case "stealth":
		c.StealthProfile = cycleOption(item.options, core.NormalizeStealthProfile(c.StealthProfile), delta)
	case "desync":
		c.DesyncMode = cycleOption(item.options, core.NormalizeDesyncMode(c.DesyncMode), delta)
	case "mail_provider":
		prevDef := mail_carrier.DefaultServerAddr(c.MailProvider)
		nextProv := cycleOption(item.options, mail_carrier.NormalizeProvider(c.MailProvider), delta)
		c.MailProvider = nextProv
		if strings.TrimSpace(c.MailIMAPAddr) == "" || strings.EqualFold(strings.TrimSpace(c.MailIMAPAddr), prevDef) {
			c.MailIMAPAddr = mail_carrier.DefaultServerAddr(nextProv)
		}
	case "mail_workers":
		nextStr := cycleOption(item.options, strconv.Itoa(c.MailWorkers), delta)
		if n, err := strconv.Atoi(nextStr); err == nil && n >= 0 && n <= 6 {
			c.MailWorkers = n
		}
	default:
		return
	}
	if err := m.app.saveConfig(c); err != nil {
		m.setNotice("Ошибка сохранения конфига: "+err.Error(), true)
		return
	}
	m.refreshSnapshot()
	if m.status.Running {
		m.setNotice("Сохранено (нажмите [a] для применения к активной сессии)", false)
	} else {
		m.setNotice("Сохранено в конфиг", false)
	}
}

func cycleOption(opts []string, cur string, delta int) string {
	if len(opts) == 0 {
		return cur
	}
	idx := 0
	for i, o := range opts {
		if o == cur {
			idx = i
			break
		}
	}
	next := (idx + delta) % len(opts)
	if next < 0 {
		next += len(opts)
	}
	return opts[next]
}

func parseCSVList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (m *tuiModel) applyTextField(key, val string) error {
	c := m.app.Config()
	switch key {
	case "host":
		if val == "" {
			return fmt.Errorf("сервер не может быть пустым")
		}
		c.ServerHost = val
	case "tcp_port":
		p, err := strconv.Atoi(val)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("порт должен быть числом от 1 до 65535")
		}
		c.TCPPort = p
		c.QUICPort = p
	case "sni":
		c.SNI = val
		c.QUICSNI = val
	case "alt_snis":
		c.AltSNIs = parseCSVList(val)
	case "direct_domains":
		parsed := parseCSVList(val)
		for _, entry := range parsed {
			if !isSafeDirectDomainEntry(entry) {
				return fmt.Errorf("недопустимый широкий диапазон или домен в direct_domains: %q", entry)
			}
		}
		c.DirectDomains = parsed
	case "proxy_domains":
		c.ProxyDomains = parseCSVList(val)
	case "spub":
		if val != "" {
			if b, err := core.DecodeKey32(val); err != nil || len(b) != 32 {
				return fmt.Errorf("ожидается 32-байтный base64url/hex ключ spub")
			}
		}
		c.ServerStaticPub = val
	case "cert_pin":
		if val != "" {
			if b, err := core.DecodeKey32(val); err != nil || len(b) != 32 {
				return fmt.Errorf("ожидается 32-байтный SHA-256 certpin")
			}
		}
		c.ServerCertPin = val
	case "psk":
		if val != "" {
			c.PSK = val
		}
	case "socks_addr":
		if val == "" {
			val = "127.0.0.1:10808"
		}
		if !isLoopbackHostPort(val) {
			return fmt.Errorf("локальный SOCKS5 должен быть loopback (127.0.0.1 / [::1] / localhost)")
		}
		c.SocksAddr = val
	case "http_addr":
		if val == "" {
			val = "127.0.0.1:10809"
		}
		if !isLoopbackHostPort(val) {
			return fmt.Errorf("локальный HTTP Proxy должен быть loopback (127.0.0.1 / [::1] / localhost)")
		}
		c.HTTPAddr = val
	case "mail_imap":
		c.MailIMAPAddr = val
	case "mail_user":
		c.MailUser = val
	case "mail_pass":
		if val != "" {
			c.MailPass = val
		}
	case "mail_folder":
		if val == "" {
			val = "auto"
		}
		c.MailFolder = val
	case "mail_channel":
		if val == "" {
			val = "default"
		}
		c.MailChannel = val
	}
	return m.app.saveConfig(c)
}

func (m tuiModel) rawSettingValue(key string) string {
	c := m.cfg
	switch key {
	case "host":
		return c.ServerHost
	case "tcp_port":
		return strconv.Itoa(c.TCPPort)
	case "sni":
		return c.SNI
	case "alt_snis":
		return strings.Join(c.AltSNIs, ", ")
	case "direct_domains":
		return strings.Join(c.DirectDomains, ", ")
	case "proxy_domains":
		return strings.Join(c.ProxyDomains, ", ")
	case "spub":
		return c.ServerStaticPub
	case "cert_pin":
		return c.ServerCertPin
	case "psk":
		return c.PSK
	case "socks_addr":
		return c.SocksAddr
	case "http_addr":
		return c.HTTPAddr
	case "mail_imap":
		return c.MailIMAPAddr
	case "mail_user":
		return c.MailUser
	case "mail_pass":
		return c.MailPass
	case "mail_folder":
		if c.MailFolder == "" {
			return "auto"
		}
		return c.MailFolder
	case "mail_channel":
		if c.MailChannel == "" {
			return "default"
		}
		return c.MailChannel
	default:
		return ""
	}
}

func (m tuiModel) displaySettingValue(item settingItem) string {
	c := m.cfg
	switch item.key {
	case "split_tunnel":
		return boolPill(c.SplitTunnel, "ON (РФ / банки / LAN)", "OFF")
	case "strict_mode":
		return boolPill(c.StrictMode, "ON (fail-closed WFP)", "OFF")
	case "udp_relay":
		return boolPill(c.UDPRelay, "ON", "OFF")
	case "donor_auto":
		return boolPill(c.DonorAuto, "ON", "OFF")
	case "carrier":
		return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(strings.ToUpper(string(c.Carrier)))
	case "stealth":
		return lipgloss.NewStyle().Foreground(colIndigo).Bold(true).Render(core.NormalizeStealthProfile(c.StealthProfile))
	case "desync":
		d := core.NormalizeDesyncMode(c.DesyncMode)
		if d == "" {
			d = "auto (fast torst)"
		}
		return lipgloss.NewStyle().Foreground(colWarn).Bold(true).Render(d)
	case "psk":
		if c.PSK == "" {
			return lipgloss.NewStyle().Foreground(colErr).Render("(не задан)")
		}
		return lipgloss.NewStyle().Foreground(colOK).Render(fmt.Sprintf("•••••••••••• (%d симв., сохранён)", len(c.PSK)))
	case "mail_provider":
		prov := mail_carrier.NormalizeProvider(c.MailProvider)
		return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(fmt.Sprintf("%s (%s)", strings.ToUpper(prov), c.EffectiveMailIMAPAddr()))
	case "mail_pass":
		if c.MailPass == "" {
			return lipgloss.NewStyle().Foreground(colWarn).Render("(не задан — пароль приложения)")
		}
		return lipgloss.NewStyle().Foreground(colOK).Render(fmt.Sprintf("•••••••••••• (%d симв., сохранён)", len(c.MailPass)))
	case "mail_imap":
		v := strings.TrimSpace(c.MailIMAPAddr)
		if v == "" {
			return lipgloss.NewStyle().Foreground(colDim).Render("авто (" + c.EffectiveMailIMAPAddr() + ")")
		}
		return lipgloss.NewStyle().Foreground(colText).Render(v)
	case "mail_workers":
		if c.MailWorkers <= 0 {
			return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("авто (3 потока TX, до 384 KiB)")
		}
		return lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(fmt.Sprintf("%d паралл. потоков TX", c.MailWorkers))
	default:
		v := m.rawSettingValue(item.key)
		if v == "" {
			return lipgloss.NewStyle().Foreground(colDim).Render("(пусто)")
		}
		return lipgloss.NewStyle().Foreground(colText).Render(v)
	}
}

func boolPill(on bool, onLbl, offLbl string) string {
	if on {
		return lipgloss.NewStyle().Foreground(colOK).Bold(true).Render("● " + onLbl)
	}
	return lipgloss.NewStyle().Foreground(colDim).Render("○ " + offLbl)
}

func fmtBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func fmtRate(bps float64) string {
	switch {
	case bps >= 1<<20:
		return fmt.Sprintf("%.2f MB/s", bps/(1<<20))
	case bps >= 1<<10:
		return fmt.Sprintf("%.1f KB/s", bps/(1<<10))
	default:
		return fmt.Sprintf("%.0f B/s", bps)
	}
}

func fmtUptime(sec int64) string {
	if sec <= 0 {
		return "00:00"
	}
	h := sec / 3600
	min := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, min, s)
	}
	return fmt.Sprintf("%02d:%02d", min, s)
}

func truncRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	rs := []rune(s)
	if max <= 1 {
		return string(rs[:max])
	}
	return string(rs[:max-1]) + "…"
}

func (m tuiModel) View() string {
	w := m.width
	if w < 64 {
		w = 64
	}
	h := m.height
	if h < 18 {
		h = 18
	}
	innerW := w - 2

	header := m.renderHeader(innerW)
	banner := m.renderBanner(innerW)
	footer := m.renderFooter(innerW)

	usedH := lipgloss.Height(header) + lipgloss.Height(footer)
	if banner != "" {
		usedH += lipgloss.Height(banner)
	}
	bodyH := h - usedH
	if bodyH < 8 {
		bodyH = 8
	}

	var body string
	if m.modal != modalNone {
		body = m.renderModal(innerW, bodyH)
	} else {
		switch m.tab {
		case tabOverview:
			body = m.renderOverview(innerW, bodyH)
		case tabSettings:
			body = m.renderSettings(innerW, bodyH)
		case tabDiag:
			body = m.renderDiag(innerW, bodyH)
		}
	}

	parts := []string{header}
	if banner != "" {
		parts = append(parts, banner)
	}
	parts = append(parts, body, footer)
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m tuiModel) renderHeader(w int) string {
	dot := lipgloss.NewStyle().Foreground(colErr).Bold(true).Render("●")
	stateBadge := lipgloss.NewStyle().Foreground(colErr).Background(colErrBg).Bold(true).Padding(0, 1).Render("OFFLINE")
	if m.status.Running {
		degraded := m.status.ActiveCarrier == core.CarrierHelix && m.status.HelixLegs == 0
		if degraded {
			dot = lipgloss.NewStyle().Foreground(colWarn).Bold(true).Render("●")
			lbl := "HELIX · НЕТ НОГ (0)"
			stateBadge = lipgloss.NewStyle().Foreground(colWarn).Background(colWarnBg).Bold(true).Padding(0, 1).Render(lbl)
		} else {
			dot = lipgloss.NewStyle().Foreground(colOK).Bold(true).Render("●")
			lbl := strings.ToUpper(string(m.status.ActiveCarrier))
			if m.status.HelixCarrier != "" {
				lbl += " · " + strings.ToUpper(m.status.HelixCarrier)
			}
			if m.status.StealthProfile != "" {
				lbl += " · " + m.status.StealthProfile
			}
			if m.status.SplitTunnel {
				lbl += " · Split"
			}
			if m.status.UDPRelay {
				lbl += " · UDP"
			}
			stateBadge = lipgloss.NewStyle().Foreground(colOK).Background(colOKBg).Bold(true).Padding(0, 1).Render(lbl)
		}
	}
	title := lipgloss.NewStyle().Foreground(colText).Bold(true).Render("AETHER-HELIX v" + version.Version)
	leftTop := fmt.Sprintf("%s %s  %s", dot, title, stateBadge)

	rightTop := ""
	if m.status.Running {
		rightTop = lipgloss.NewStyle().Foreground(colMuted).Render("Up " + fmtUptime(m.status.UptimeSec))
	} else if m.cfg.Carrier == core.CarrierMail {
		rightTop = lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("БС-ПОЧТА · " + m.cfg.EffectiveMailIMAPAddr())
	} else if m.cfg.ServerHost != "" {
		rightTop = lipgloss.NewStyle().Foreground(colDim).Render(fmt.Sprintf("%s:%d", m.cfg.ServerHost, m.cfg.TCPPort))
	}
	gap1 := w - 4 - lipgloss.Width(leftTop) - lipgloss.Width(rightTop)
	if gap1 < 1 {
		gap1 = 1
	}
	line1 := leftTop + strings.Repeat(" ", gap1) + rightTop

	tabStyle := func(active bool, txt string) string {
		if active {
			return lipgloss.NewStyle().Foreground(colBg).Background(colAccent).Bold(true).Padding(0, 1).Render(txt)
		}
		return lipgloss.NewStyle().Foreground(colMuted).Padding(0, 1).Render(txt)
	}
	tabs := strings.Join([]string{
		tabStyle(m.tab == tabOverview, "[1] Обзор"),
		tabStyle(m.tab == tabSettings, "[2] Настройки"),
		tabStyle(m.tab == tabDiag, "[3] Диагностика"),
	}, " ")

	tunBadge := lipgloss.NewStyle().Foreground(colDim).Render("TUN:OFF")
	if m.tunActive {
		if m.tunWarning != "" {
			tunBadge = lipgloss.NewStyle().Foreground(colWarn).Bold(true).Render("TUN:ON(!)")
		} else {
			tunBadge = lipgloss.NewStyle().Foreground(colOK).Bold(true).Render("TUN:ON")
		}
	}
	pxBadge := lipgloss.NewStyle().Foreground(colDim).Render("Proxy:OFF")
	if m.sysProxyOn {
		pxBadge = lipgloss.NewStyle().Foreground(colOK).Bold(true).Render("Proxy:ON")
	}
	rightBot := tunBadge + lipgloss.NewStyle().Foreground(colBorder).Render(" │ ") + pxBadge
	gap2 := w - 4 - lipgloss.Width(tabs) - lipgloss.Width(rightBot)
	if gap2 < 1 {
		gap2 = 1
	}
	line2 := tabs + strings.Repeat(" ", gap2) + rightBot

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colAccent).
		Width(w).
		Padding(0, 1)
	return box.Render(line1 + "\n" + line2)
}

func (m tuiModel) renderBanner(w int) string {
	if m.busyLabel != "" {
		sp := spinnerFrames[m.tickCount%len(spinnerFrames)]
		st := lipgloss.NewStyle().
			Foreground(colAccent).
			Background(colSurface).
			Bold(true).
			Width(w).
			Padding(0, 2)
		return st.Render(fmt.Sprintf("%s %s", sp, m.busyLabel))
	}
	if m.notice != "" {
		fg, bg, prefix := colOK, colOKBg, "✓ "
		if m.noticeErr {
			fg, bg, prefix = colErr, colErrBg, "✗ "
		}
		st := lipgloss.NewStyle().
			Foreground(fg).
			Background(bg).
			Bold(true).
			Width(w).
			Padding(0, 2)
		return st.Render(truncRunes(prefix+m.notice, w-4))
	}
	return ""
}

func (m tuiModel) renderOverview(w, h int) string {
	kStyle := lipgloss.NewStyle().Foreground(colMuted)
	vStyle := lipgloss.NewStyle().Foreground(colText).Bold(true)
	accStyle := lipgloss.NewStyle().Foreground(colAccent).Bold(true)

	desyncLbl := m.status.DesyncMode
	if desyncLbl == "" {
		desyncLbl = "auto (clean)"
	}
	if m.status.StallEscalations > 0 {
		desyncLbl += fmt.Sprintf(" [эск:%d]", m.status.StallEscalations)
	}

	serverDisp := "(не задан — [i] Импорт aether://)"
	if m.cfg.Carrier == core.CarrierMail {
		acct := m.cfg.MailUser
		if strings.TrimSpace(acct) == "" {
			acct = "задайте email в [2] Настройки"
		}
		serverDisp = fmt.Sprintf("IMAP %s (%s)", m.cfg.EffectiveMailIMAPAddr(), acct)
	} else if strings.TrimSpace(m.cfg.ServerHost) != "" {
		serverDisp = fmt.Sprintf("%s:%d", m.cfg.ServerHost, m.cfg.TCPPort)
	}

	sniLabel := "SNI:     "
	sniVal := m.cfg.SNI
	if m.cfg.Carrier == core.CarrierMail {
		sniLabel = "Почта:   "
		folder := m.cfg.MailFolder
		if strings.TrimSpace(folder) == "" {
			folder = "auto (C2S/S2C)"
		}
		sniVal = fmt.Sprintf("%s · папка=%s · канал=%s",
			strings.ToUpper(mail_carrier.NormalizeProvider(m.cfg.MailProvider)),
			folder,
			m.cfg.MailCarrierConfig().Channel)
	}

	leftLines := []string{
		lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("ПОДКЛЮЧЕНИЕ И ТРАФИК"),
		fmt.Sprintf("%s %s", kStyle.Render("Сервер:  "), vStyle.Render(serverDisp)),
		fmt.Sprintf("%s %s", kStyle.Render(sniLabel), vStyle.Render(sniVal)),
		fmt.Sprintf("%s %s", kStyle.Render("Helix:   "), accStyle.Render(fmt.Sprintf("Legs:%d  0-RTT:%d  Rot:%d  HO:%d  SPQR:%d",
			m.status.HelixLegs, m.status.HelixZeroRTT, m.status.HelixRotations, m.status.HelixHandovers, m.status.HelixSPQREpochs))),
		fmt.Sprintf("%s %s  %s", kStyle.Render("RX (↓):  "),
			lipgloss.NewStyle().Foreground(colOK).Bold(true).Render(fmtBytes(m.status.RxBytes)),
			lipgloss.NewStyle().Foreground(colMuted).Render("("+fmtRate(m.rxBps)+")")),
		fmt.Sprintf("%s %s  %s", kStyle.Render("TX (↑):  "),
			lipgloss.NewStyle().Foreground(colIndigo).Bold(true).Render(fmtBytes(m.status.TxBytes)),
			lipgloss.NewStyle().Foreground(colMuted).Render("("+fmtRate(m.txBps)+")")),
		fmt.Sprintf("%s %s", kStyle.Render("Потоки:  "),
			vStyle.Render(fmt.Sprintf("Акт:%d  Всего:%d  Direct:%d  UDP:%d  FO:%d",
				m.status.ActiveConns, m.status.TotalConns, m.status.DirectConns, m.status.UDPActiveSessions, m.status.Failovers))),
	}
	if ts := m.status.Telemetry; ts != nil && ts.Enabled {
		leftLines = append(leftLines, fmt.Sprintf("%s %s",
			kStyle.Render("R0 Сбор: "),
			lipgloss.NewStyle().Foreground(colOK).Render(fmt.Sprintf("ON (%s)  Helix:%d  Фон:%d  Соб:%d  %s",
				ts.NetType, ts.HelixFlows, ts.BenignProbeFlows+ts.BenignDirectFlows, ts.EventsWritten, fmtBytes(ts.DiskBytes)))))
	}

	tunTxt := boolPill(m.tunActive, "ON (WinTun MTU 9000)", "OFF [t]")
	pxTxt := boolPill(m.sysProxyOn, "ON (WinINET)", "OFF [p]")
	spTxt := boolPill(m.cfg.SplitTunnel, "ON (РФ / банки / LAN)", "OFF [s]")
	udpTxt := boolPill(m.cfg.UDPRelay, "ON (SOCKS5 + TUN)", "OFF [u]")
	mailTxt := boolPill(m.cfg.Carrier == core.CarrierMail, "ON ("+strings.ToUpper(mail_carrier.NormalizeProvider(m.cfg.MailProvider))+") [w]", "OFF [w]")

	rightLines := []string{
		lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("РЕЖИМЫ И ЛОКАЛЬНЫЕ ПОРТЫ"),
		fmt.Sprintf("%s %s", kStyle.Render("SOCKS5:  "), vStyle.Render(m.cfg.SocksAddr+" (TCP+UDP)")),
		fmt.Sprintf("%s %s", kStyle.Render("HTTP:    "), vStyle.Render(m.cfg.HTTPAddr)),
		fmt.Sprintf("%s %s", kStyle.Render("БС-Почта:"), mailTxt),
		fmt.Sprintf("%s %s  %s %s", kStyle.Render("Win TUN: "), tunTxt, kStyle.Render("Proxy:"), pxTxt),
		fmt.Sprintf("%s %s", kStyle.Render("Split:   "), spTxt),
		fmt.Sprintf("%s %s  %s %s", kStyle.Render("UDP:     "), udpTxt, kStyle.Render("Desync:"), lipgloss.NewStyle().Foreground(colWarn).Render(desyncLbl)),
	}

	var topSection string
	if w >= 94 {
		leftW := (w - 1) / 2
		rightW := w - leftW - 1
		cLeft := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colBorder).Width(leftW-2).Padding(0, 1).Render(strings.Join(leftLines, "\n"))
		cRight := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colBorder).Width(rightW-2).Padding(0, 1).Render(strings.Join(rightLines, "\n"))
		topSection = lipgloss.JoinHorizontal(lipgloss.Top, cLeft, " ", cRight)
	} else {
		cLeft := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colBorder).Width(w-2).Padding(0, 1).Render(strings.Join(leftLines, "\n"))
		cRight := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colBorder).Width(w-2).Padding(0, 1).Render(strings.Join(rightLines, "\n"))
		topSection = lipgloss.JoinVertical(lipgloss.Left, cLeft, cRight)
	}

	var warnBanner string
	bannerText := ""
	if m.tunWarning != "" {
		bannerText = "⚠ " + m.tunWarning
	} else if m.status.UpdateNotice != "" {
		bannerText = "↑ " + m.status.UpdateNotice
	}
	if bannerText != "" {
		warnBanner = lipgloss.NewStyle().
			Foreground(colWarn).
			Background(colWarnBg).
			Bold(true).
			Width(w).
			Padding(0, 2).
			Render(truncRunes(bannerText, w-4))
	}

	// Logs box fills remaining height cleanly.
	logBoxH := h - lipgloss.Height(topSection)
	if warnBanner != "" {
		logBoxH -= lipgloss.Height(warnBanner)
	}
	if logBoxH < 5 {
		logBoxH = 5
	}
	maxLogLines := logBoxH - 3
	if maxLogLines < 2 {
		maxLogLines = 2
	}

	logs := m.status.Logs
	total := len(logs)
	scroll := m.logScroll
	maxScroll := total - maxLogLines
	if maxScroll < 0 {
		maxScroll = 0
	}
	if scroll > maxScroll {
		scroll = maxScroll
	}
	end := total - scroll
	start := end - maxLogLines
	if start < 0 {
		start = 0
	}

	logHdr := lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("ЖУРНАЛ СОБЫТИЙ")
	if scroll > 0 {
		logHdr += lipgloss.NewStyle().Foreground(colWarn).Render(fmt.Sprintf("  (прокрутка -%d, [End] в конец)", scroll))
	} else {
		logHdr += lipgloss.NewStyle().Foreground(colDim).Render(fmt.Sprintf("  (%d строк, ↑/↓ прокрутка)", total))
	}

	renderedLogs := make([]string, 0, maxLogLines+1)
	renderedLogs = append(renderedLogs, logHdr)
	if total == 0 {
		renderedLogs = append(renderedLogs, lipgloss.NewStyle().Foreground(colDim).Render("Ожидание подключения... Нажмите [Enter] или [c] для запуска Aether-Helix v8.0."))
	} else {
		lineMaxW := w - 6
		for _, line := range logs[start:end] {
			line = truncRunes(line, lineMaxW)
			renderedLogs = append(renderedLogs, styleLogLine(line))
		}
	}
	for len(renderedLogs) < maxLogLines+1 {
		renderedLogs = append(renderedLogs, "")
	}

	logBox := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Width(w-2).
		Padding(0, 1).
		Render(strings.Join(renderedLogs, "\n"))

	if warnBanner != "" {
		return lipgloss.JoinVertical(lipgloss.Left, topSection, warnBanner, logBox)
	}
	return lipgloss.JoinVertical(lipgloss.Left, topSection, logBox)
}

func styleLogLine(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "ошибка"):
		return lipgloss.NewStyle().Foreground(colErr).Render(line)
	case strings.Contains(low, "stallbreaker") || strings.Contains(low, "torst") || strings.Contains(low, "warn") || strings.Contains(low, "failover"):
		return lipgloss.NewStyle().Foreground(colWarn).Render(line)
	case strings.Contains(low, "ready") || strings.Contains(low, "connected") || strings.Contains(low, "active") || strings.Contains(low, "импортирован"):
		return lipgloss.NewStyle().Foreground(colOK).Render(line)
	default:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#CBD5E1")).Render(line)
	}
}

func (m tuiModel) renderSettings(w, h int) string {
	maxRows := h - 6
	if maxRows < 5 {
		maxRows = 5
	}
	scroll := m.settingScroll
	if m.settingIdx < scroll {
		scroll = m.settingIdx
	}
	if m.settingIdx >= scroll+maxRows {
		scroll = m.settingIdx - maxRows + 1
	}
	if scroll < 0 {
		scroll = 0
	}
	end := scroll + maxRows
	if end > len(settingsCatalog) {
		end = len(settingsCatalog)
	}

	lines := []string{
		lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("НАСТРОЙКИ ПОДКЛЮЧЕНИЯ") +
			lipgloss.NewStyle().Foreground(colDim).Render("  (↑/↓ выбор • Enter редактировать/переключить • ←/→ варианты • [a] применить)"),
		"",
	}

	labelW := 28
	if w < 80 {
		labelW = 22
	}
	for i := scroll; i < end; i++ {
		item := settingsCatalog[i]
		selected := i == m.settingIdx
		cursor := "  "
		if selected {
			cursor = lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("▸ ")
		}
		lbl := fmt.Sprintf("%-*s", labelW, truncRunes(item.label, labelW))
		val := m.displaySettingValue(item)
		row := cursor + lipgloss.NewStyle().Foreground(colMuted).Render(lbl) + " " + val
		if selected {
			row = lipgloss.NewStyle().Background(colSelectBg).Width(w - 6).Render(cursor + lipgloss.NewStyle().Foreground(colText).Bold(true).Render(lbl) + " " + val)
		}
		lines = append(lines, row)
	}
	for len(lines) < maxRows+2 {
		lines = append(lines, "")
	}
	cur := settingsCatalog[m.settingIdx]
	lines = append(lines, lipgloss.NewStyle().Foreground(colDim).Render("Подсказка: "+truncRunes(cur.hint, w-16)))

	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Width(w-2).
		Padding(0, 1).
		Render(strings.Join(lines, "\n"))
}

func (m tuiModel) renderDiag(w, h int) string {
	var lines []string
	lines = append(lines,
		lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("АНАЛИЗАТОР И ДИАГНОСТИКА (ПК + СЕРВЕР)")+
			lipgloss.NewStyle().Foreground(colDim).Render("  ([r] Self-Probe • [x] Стресс-тест • [b] Бандл • [d] Сброс)"),
	)

	if p := m.status.LastProbe; p != nil {
		tcp := "FAIL"
		if p.TCPProbeOK {
			tcp = fmt.Sprintf("OK (%.0f ms)", p.TCPRTTMs)
		}
		lines = append(lines, lipgloss.NewStyle().Foreground(colText).Render(
			fmt.Sprintf("Self-Probe: TCP/Reality=%s | Рекомендован=%s | %s", tcp, strings.ToUpper(p.Recommended), p.CheckedAt)))
	}
	if mp := m.lastMailProbe; mp != nil {
		if mp.OK {
			lines = append(lines, lipgloss.NewStyle().Foreground(colOK).Render(
				fmt.Sprintf("БС-Почта Probe: OK (%s) | Вход=%.0fms | Черновик RTT=%.0fms | TX=%s RX=%s | %s",
					mp.ServerAddr, mp.ConnectMs, mp.DraftRTTMs, mp.TxFolder, mp.RxFolder, mp.Capabilities)))
		} else {
			lines = append(lines, lipgloss.NewStyle().Foreground(colErr).Render(
				fmt.Sprintf("БС-Почта Probe: FAIL (%s) | %s", mp.ServerAddr, truncRunes(mp.Error, w-36))))
		}
	}
	if m.lastBundlePath != "" {
		lines = append(lines, lipgloss.NewStyle().Foreground(colOK).Render("Последний бандл: "+truncRunes(m.lastBundlePath, w-24)))
	}

	if len(m.selfTestResult) > 0 {
		lines = append(lines, "", lipgloss.NewStyle().Foreground(colIndigo).Bold(true).Render("СТРЕСС-ТЕСТ НОСИТЕЛЕЙ"))
		lines = append(lines, lipgloss.NewStyle().Foreground(colMuted).Render(fmt.Sprintf("%-9s %-13s %-13s %-14s %-9s %-7s %s",
			"CARRIER", "CONNECT", "EXAMPLE", "INSTAGRAM", "PARALLEL", "IDLE", "ОШИБКА")))
		for _, r := range m.selfTestResult {
			okMs := func(ok bool, ms float64) string {
				if ok {
					return fmt.Sprintf("OK(%.0fms)", ms)
				}
				return "FAIL"
			}
			idle := "FAIL"
			if r.KeepaliveOK {
				idle = "OK"
			}
			errTxt := r.Error
			if errTxt == "" {
				errTxt = "—"
			}
			row := fmt.Sprintf("%-9s %-13s %-13s %-14s %-9s %-7s %s",
				strings.ToUpper(r.Carrier),
				okMs(r.ConnectOK, r.ConnectMs),
				okMs(r.ExampleOK, r.ExampleMs),
				okMs(r.InstagramOK, r.InstagramMs),
				fmt.Sprintf("%d/%d", r.ParallelOK, r.ParallelTot),
				idle,
				truncRunes(errTxt, maxInt(10, w-76)))
			lines = append(lines, row)
		}
	}

	// Per-carrier table
	if ts := m.status.Telemetry; ts != nil && ts.Enabled {
		lines = append(lines,
			"",
			lipgloss.NewStyle().Foreground(colOK).Bold(true).Render("R0 ПОЛЕВОЙ СБОРЩИК ДАННЫХ (ЭТАП 3)"),
			fmt.Sprintf("Папка: %s  |  Сеть: %s  |  День UTC: %s  |  Диск: %s (%d ф.)",
				ts.Dir, ts.NetType, ts.DayUTC, fmtBytes(ts.DiskBytes), ts.FileCount),
			fmt.Sprintf("Трассы: всего=%d (Helix=%d, OpenWorld=%d, DirectTLS=%d)  |  DPI-события=%d  |  Сбросы=%d",
				ts.TracesWritten, ts.HelixFlows, ts.BenignProbeFlows, ts.BenignDirectFlows, ts.EventsWritten, ts.Dropped),
		)
	}
	lines = append(lines, "", lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render("ТЕЛЕМЕТРИЯ ПО НОСИТЕЛЯМ"))
	lines = append(lines, lipgloss.NewStyle().Foreground(colMuted).Render(
		fmt.Sprintf("%-8s %-10s %-11s %-7s %-11s %-8s %-17s %s",
			"CARRIER", "SESS ok/f", "STRM ok/f", "RATE", "p50/p95ms", "TTFB", "TX / RX", "ПОСЛ. ОШИБКА")))
	order := []string{"helix", "mail", "direct", "anytls", "huma", "obscura", "masque", "proxy"}
	anyRow := false
	for _, k := range order {
		cm, ok := m.diagSnap.Carriers[k]
		if !ok {
			continue
		}
		anyRow = true
		lastErr := cm.LastError
		if lastErr == "" {
			lastErr = "—"
		}
		row := fmt.Sprintf("%-8s %-10s %-11s %-7s %-11s %-8s %-17s %s",
			strings.ToUpper(k),
			fmt.Sprintf("%d/%d", cm.SessionsStarted, cm.SessionsFailed),
			fmt.Sprintf("%d/%d", cm.StreamsOK, cm.StreamsFailed),
			fmt.Sprintf("%.0f%%", cm.SuccessRatePct),
			fmt.Sprintf("%.0f/%.0f", cm.ConnectP50Ms, cm.ConnectP95Ms),
			fmt.Sprintf("%.0fms", cm.TTFBP50Ms),
			fmtBytes(cm.TxBytes)+"/"+fmtBytes(cm.RxBytes),
			truncRunes(lastErr, maxInt(10, w-82)))
		lines = append(lines, row)
	}
	if !anyRow {
		lines = append(lines, lipgloss.NewStyle().Foreground(colDim).Render("Нет данных — подключитесь или запустите [r] Self-Probe / [x] Стресс-тест."))
	}

	if len(m.diagSnap.Findings) > 0 {
		lines = append(lines, "", lipgloss.NewStyle().Foreground(colWarn).Bold(true).Render("ДИАГНОСТИЧЕСКИЕ НАХОДКИ"))
		for _, f := range m.diagSnap.Findings {
			sev := strings.ToUpper(f.Severity)
			badge := lipgloss.NewStyle().Foreground(colOK).Render("[" + sev + "]")
			if strings.EqualFold(f.Severity, "critical") {
				badge = lipgloss.NewStyle().Foreground(colErr).Bold(true).Render("[" + sev + "]")
			} else if strings.EqualFold(f.Severity, "warn") {
				badge = lipgloss.NewStyle().Foreground(colWarn).Bold(true).Render("[" + sev + "]")
			}
			lines = append(lines, fmt.Sprintf("%s [%s] %s", badge, f.Carrier, truncRunes(f.Summary, w-24)))
			if f.Hint != "" {
				lines = append(lines, lipgloss.NewStyle().Foreground(colDim).Render("  → "+truncRunes(f.Hint, w-10)))
			}
		}
	}

	maxLines := h - 2
	if maxLines < 5 {
		maxLines = 5
	}
	start := m.diagScroll
	if start > len(lines)-maxLines {
		start = len(lines) - maxLines
	}
	if start < 0 {
		start = 0
	}
	end := start + maxLines
	if end > len(lines) {
		end = len(lines)
	}
	view := append([]string(nil), lines[start:end]...)
	for len(view) < maxLines {
		view = append(view, "")
	}

	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Width(w-2).
		Padding(0, 1).
		Render(strings.Join(view, "\n"))
}

func (m tuiModel) renderModal(w, h int) string {
	boxW := w - 8
	if boxW > 88 {
		boxW = 88
	}
	if boxW < 44 {
		boxW = 44
	}
	inW := boxW - 6

	// Build horizontal scrolling window around inputCursor (masked with '*' for secret fields, CL-07).
	rs := m.inputRunes
	if m.modalSecret && len(rs) > 0 {
		masked := make([]rune, len(rs))
		for i := range masked {
			masked[i] = '*'
		}
		rs = masked
	}
	cur := m.inputCursor
	if cur < 0 {
		cur = 0
	}
	if cur > len(rs) {
		cur = len(rs)
	}
	winStart := 0
	if cur > inW-2 {
		winStart = cur - (inW - 2)
	}
	winEnd := winStart + inW - 1
	if winEnd > len(rs) {
		winEnd = len(rs)
	}
	before := string(rs[winStart:cur])
	after := ""
	cursorChar := " "
	if cur < winEnd {
		cursorChar = string(rs[cur])
		after = string(rs[cur+1 : winEnd])
	}
	renderedInput := lipgloss.NewStyle().Foreground(colText).Render(before) +
		lipgloss.NewStyle().Foreground(colBg).Background(colAccent).Bold(true).Render(cursorChar) +
		lipgloss.NewStyle().Foreground(colText).Render(after)

	inputBox := lipgloss.NewStyle().
		Border(lipgloss.NormalBorder()).
		BorderForeground(colAccent).
		Width(inW).
		Padding(0, 1).
		Render(renderedInput)

	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Foreground(colAccent).Bold(true).Render(m.modalTitle),
		"",
		inputBox,
		"",
		lipgloss.NewStyle().Foreground(colMuted).Render(truncRunes(m.modalHint, boxW-4)),
	)

	card := lipgloss.NewStyle().
		Border(lipgloss.DoubleBorder()).
		BorderForeground(colAccent).
		Width(boxW).
		Padding(1, 2).
		Render(content)

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, card)
}

func (m tuiModel) renderFooter(w int) string {
	var keys string
	switch {
	case m.modal != modalNone:
		keys = "[Enter] Принять  [Ctrl+V] Вставить из буфера  [Ctrl+U] Очистить  [Esc] Отмена"
	case m.tab == tabSettings:
		keys = "[↑/↓] Поле  [Enter/Space] Изменить  [a] Применить  [m] Тест почты  [i] Импорт  [e] Копир. URI  [1-3] Вкладки  [q] Выход"
	case m.tab == tabDiag:
		keys = "[r] Self-Probe  [m] Тест почты  [x] Стресс-тест  [b] Бандл  [d] Сброс  [w] БС-Почта  [c] Подкл  [q] Выход"
	default:
		connLbl := "[Enter/c] Подключить"
		if m.status.Running {
			connLbl = "[Enter/c] Отключить"
		}
		keys = connLbl + "  [w] БС-Почта  [m] Тест почты  [t] TUN  [p] Proxy  [s] Split  [u] UDP  [i] Импорт  [q] Выход"
	}
	return lipgloss.NewStyle().
		Foreground(colMuted).
		Background(colSurface).
		Width(w).
		Padding(0, 1).
		Render(truncRunes(keys, w-2))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
