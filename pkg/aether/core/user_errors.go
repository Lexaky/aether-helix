package core

import (
	"strings"

	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// IMPROVEMENT_PLAN §7.1: Plain-Language Dial Failure Explanations
//
// Translates low-level Reality dial phases, TLS/crypto errors, and clock/auth
// rejections into concise, actionable plain-language reasons surfaced in PC TUI
// and Android UI without leaking secrets or raw internal stack traces.
// =============================================================================

// ExplainConnectError returns a short plain-language diagnostic reason for a dial error.
func ExplainConnectError(err error) string {
	if err == nil {
		return ""
	}
	phase, hasPhase := reality.ErrorDialPhase(err)
	s := strings.ToLower(err.Error())

	switch {
	case strings.Contains(s, "cert pin") || strings.Contains(s, "spki") || strings.Contains(s, "server static"):
		return "Ключ сервера не совпадает (возможен перехват или устаревшая ссылка)"
	case strings.Contains(s, "clock") || strings.Contains(s, "timestamp") || strings.Contains(s, "replay"):
		return "Неверное время на устройстве (проверьте автосинхронизацию часов)"
	case strings.Contains(s, "revoked") || strings.Contains(s, "disabled") || strings.Contains(s, "unauthorized") || strings.Contains(s, "auth"):
		return "Доступ отозван или неверный ключ пользователя"
	case strings.Contains(s, "strict mode") || strings.Contains(s, "kill switch"):
		return "Строгий режим Kill Switch заблокировал подключение без WFP StrictRoute"
	case hasPhase && phase == reality.DialPhaseTCPConnect:
		return "Сервер недоступен (TCP-соединение не установлено)"
	case hasPhase && phase == reality.DialPhaseClientHelloSent:
		return "Эта сеть блокирует доменное имя (SNI) или рвёт ClientHello"
	case hasPhase && phase == reality.DialPhaseServerHelloReceived:
		return "Сервер ответил, но рукопожатие прервано (проверьте ключ или сеть)"
	case strings.Contains(s, "connection refused") || strings.Contains(s, "no route") || strings.Contains(s, "network is unreachable"):
		return "Сервер недоступен или нет выхода в сеть"
	case strings.Contains(s, "connection reset") || strings.Contains(s, "forcibly closed") || strings.Contains(s, "eof"):
		return "Соединение сброшено сетью (DPI/TSPU) — выполняется смена SNI/стратегии"
	case strings.Contains(s, "deadline exceeded") || strings.Contains(s, "i/o timeout") || strings.Contains(s, "timeout"):
		return "Таймаут подключения: сеть не пропускает текущий SNI или сервер не отвечает"
	default:
		return "Ошибка подключения (подробности в журнале)"
	}
}
