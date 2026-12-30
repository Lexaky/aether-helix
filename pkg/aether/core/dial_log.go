package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"proto-lab/pkg/aether/diag"
)

// =============================================================================
// C1: Opt-In Local Dial Decision Log (IMPROVEMENT_PLAN_V2 §6.C1)
//
// Records exactly one structured JSONL entry per physical dial attempt —
// INCLUDING failed attempts and TCP connect timeouts — with context, allowed
// arms, chosen arm, selection probability (required for unbiased offline IPS/DR
// bandit evaluation), end phase, TTFB, and optional 60s early-drop follow-up.
//
// Privacy & safety invariants:
//   - Disabled by default (opt-in via SetDialLogPath / -dial-log).
//   - Stored strictly locally with 0600 permissions; NEVER auto-exported.
//   - Contains ONLY salted net_key (never raw SSID, BSSID, gateway, or IP).
//   - Contains ZERO secrets (no PSK, user ID, auth token, or URI).
// =============================================================================

// DialArm represents one selectable dial parameter tuple chosen from user-allowed options.
type DialArm struct {
	SNI        string `json:"sni"`
	Carrier    string `json:"carrier"`
	DesyncMode string `json:"desync_mode"`
	OuterPQ    bool   `json:"outer_pq"`
}

// Key returns a stable canonical identifier for deduplication and bandit posterior lookup.
func (a DialArm) Key() string {
	pq := "0"
	if a.OuterPQ {
		pq = "1"
	}
	return a.SNI + "|" + a.Carrier + "|" + a.DesyncMode + "|pq=" + pq
}

// DialDecisionRecord captures one complete dial attempt for offline contextual bandit evaluation.
type DialDecisionRecord struct {
	TsUnixMs     int64     `json:"ts_unix_ms"`
	AttemptID    uint64    `json:"attempt_id"`
	NetType      string    `json:"net_type"`
	NetKey       string    `json:"net_key,omitempty"`
	HourUTC      int       `json:"hour_utc"`
	LastErrPhase string    `json:"last_err_phase,omitempty"`
	AllowedArms  []DialArm `json:"allowed_arms"`
	ChosenArm    DialArm   `json:"chosen_arm"`
	ChoiceProb   float64   `json:"choice_prob"`
	SelectorMode string    `json:"selector_mode"`
	ShadowArm    *DialArm  `json:"shadow_arm,omitempty"`
	ShadowProb   float64   `json:"shadow_prob,omitempty"`
	EndPhase     string    `json:"end_phase"`
	Success      bool      `json:"success"`
	TTFBMs       int64     `json:"ttfb_ms"`
	ErrClass     string    `json:"err_class,omitempty"`
	EarlyDrop60s bool      `json:"early_drop_60s,omitempty"`
	Kind         string    `json:"kind,omitempty"` // "attempt" (default) | "early_drop_followup"
}

const maxDialLogBytes int64 = 16 << 20 // 16 MiB local rotation cap

// DialDecisionLogger writes opt-in local JSONL dial decision logs (0600) and optionally
// mirrors records to an in-memory slice/hook for deterministic verification tests.
type DialDecisionLogger struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	written int64
	count   int64
	hook    func(DialDecisionRecord)
}

// NewDialDecisionLogger opens a local opt-in decision log file with 0600 permissions.
// If path is empty, records are only delivered to hook (useful in tests).
func NewDialDecisionLogger(path string) (*DialDecisionLogger, error) {
	l := &DialDecisionLogger{path: path}
	if path != "" {
		if err := l.openLocked(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *DialDecisionLogger) openLocked() error {
	if l.path == "" {
		return nil
	}
	dir := filepath.Dir(l.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// CO-13: Reject symlinks/non-regular targets and apply permissions on the open handle.
	if fi, lerr := os.Lstat(l.path); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("dial log: refusing non-regular/symlink path %s", l.path)
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}
	if fi, err := f.Stat(); err == nil {
		l.written = fi.Size()
	}
	l.file = f
	return nil
}

// SetHook registers an optional synchronous observer called for every logged record.
func (l *DialDecisionLogger) SetHook(fn func(DialDecisionRecord)) {
	l.mu.Lock()
	l.hook = fn
	l.mu.Unlock()
}

// Count returns the total number of records logged since creation.
func (l *DialDecisionLogger) Count() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// Log appends one DialDecisionRecord to disk (if configured) and notifies any registered hook.
func (l *DialDecisionLogger) Log(rec DialDecisionRecord) {
	if l == nil {
		return
	}
	if rec.TsUnixMs == 0 {
		rec.TsUnixMs = time.Now().UTC().UnixMilli()
	}
	if rec.ChoiceProb <= 0 {
		rec.ChoiceProb = 1.0
	}
	if rec.Kind == "" {
		rec.Kind = "attempt"
	}
	if rec.SelectorMode == "" {
		rec.SelectorMode = "policy"
	}
	if rec.ErrClass != "" {
		rec.ErrClass = diag.RedactSecrets(rec.ErrClass)
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	raw = append(raw, '\n')

	l.mu.Lock()
	l.count++
	if l.file != nil {
		if l.written+int64(len(raw)) > maxDialLogBytes {
			_ = l.file.Close()
			l.file = nil
			rotPath := l.path + ".1"
			if fi, lerr := os.Lstat(rotPath); lerr != nil || (fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()) {
				_ = os.Rename(l.path, rotPath)
			}
			if err := l.openLocked(); err == nil && l.file != nil {
				l.written = 0
			}
		}
		if l.file != nil {
			if n, werr := l.file.Write(raw); werr == nil {
				l.written += int64(n)
			}
		}
	}
	hook := l.hook
	l.mu.Unlock()

	if hook != nil {
		hook(rec)
	}
}

// Close flushes and closes the underlying log file cleanly.
func (l *DialDecisionLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

func formatEndPhase(success bool, phase string, err error) string {
	if success {
		return "connected"
	}
	if phase != "" {
		return phase
	}
	if err != nil {
		return fmt.Sprintf("error:%s", diag.ClassifyError(err))
	}
	return "error"
}
