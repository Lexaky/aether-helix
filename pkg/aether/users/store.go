package users

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Record represents a single persisted per-user account in users.json.
type Record struct {
	ID         string `json:"id"`                    // 16 lowercase hex chars (random 64-bit UserID / ShortID)
	Secret     string `json:"secret"`                // >= 64 hex chars (256-bit independent per-user secret/PSK)
	Label      string `json:"label"`                 // Human-readable name ("phone-main", "friend-alex")
	Enabled    bool   `json:"enabled"`               // false = revoked immediately
	CreatedAt  int64  `json:"created_at"`            // Unix seconds
	ExpiresAt  int64  `json:"expires_at,omitempty"`  // Optional Unix seconds expiry (0 = never)
	MaxConns   int    `json:"max_conns,omitempty"`   // Optional per-user concurrent Conflux session cap (0 = unlimited)
	Notes      string `json:"notes,omitempty"`       // Optional operator notes
}

// ActiveUser holds the lock-free runtime state and live accounting for one registered user.
type ActiveUser struct {
	ID        [8]byte
	IDHex     string
	Secret    string
	Label     string
	Enabled   bool
	CreatedAt int64
	ExpiresAt int64
	MaxConns  int

	TxBytes        atomic.Int64
	RxBytes        atomic.Int64
	ActiveSessions atomic.Int64
	LastSeenUnix   atomic.Int64
}

// IsActive reports whether the user is currently enabled and unexpired at nowUnix.
func (u *ActiveUser) IsActive(nowUnix int64) bool {
	if u == nil || !u.Enabled || u.Secret == "" {
		return false
	}
	if u.ExpiresAt > 0 && nowUnix >= u.ExpiresAt {
		return false
	}
	return true
}

// UserStats is an immutable snapshot of one user's status and live counters.
type UserStats struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Enabled        bool   `json:"enabled"`
	Expired        bool   `json:"expired"`
	CreatedAt      int64  `json:"created_at"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	MaxConns       int    `json:"max_conns,omitempty"`
	ActiveSessions int64  `json:"active_sessions"`
	TxBytes        int64  `json:"tx_bytes"`
	RxBytes        int64  `json:"rx_bytes"`
	LastSeenUnix   int64  `json:"last_seen_unix,omitempty"`
}

type fileSchema struct {
	Version int      `json:"version"`
	Users   []Record `json:"users"`
}

type userSnapshot struct {
	byID    map[[8]byte]*ActiveUser
	byLabel map[string]*ActiveUser
	all     []*ActiveUser
}

// Store manages per-user credentials with lock-free O(1) lookup, atomic JSON persistence,
// fsnotify/SIGHUP hot-reload, and instant revocation callbacks.
type Store struct {
	path string

	snap atomic.Pointer[userSnapshot]

	mu          sync.Mutex // serializes reloads, mutations, and callback updates
	onRevoke    []func([8]byte)
	watcher     *fsnotify.Watcher
	stopWatchCh chan struct{}
	closeOnce   sync.Once
}

// ParseUserID parses a 16-hex-char UserID into an 8-byte array.
func ParseUserID(raw string) ([8]byte, error) {
	var out [8]byte
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 16 {
		return out, fmt.Errorf("users: user id must be 16 hex chars, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return out, fmt.Errorf("users: invalid hex user id %q", raw)
	}
	copy(out[:], b)
	if out == ([8]byte{}) {
		return out, errors.New("users: all-zero user id is reserved for legacy single-PSK")
	}
	return out, nil
}

// GenerateUserID returns a cryptographically random non-zero 8-byte UserID.
func GenerateUserID() ([8]byte, error) {
	var id [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(id[:]); err != nil {
			return id, err
		}
		if id != ([8]byte{}) {
			return id, nil
		}
	}
	return id, errors.New("users: failed to generate non-zero user id")
}

// GenerateUserSecret returns a cryptographically random 256-bit (64-hex-char) per-user secret.
func GenerateUserSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NewStore creates an in-memory or file-backed Store. If path is non-empty and exists, it is loaded immediately.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:        strings.TrimSpace(path),
		stopWatchCh: make(chan struct{}),
	}
	s.snap.Store(&userSnapshot{
		byID:    make(map[[8]byte]*ActiveUser),
		byLabel: make(map[string]*ActiveUser),
	})
	if s.path != "" {
		if _, err := os.Stat(s.path); err == nil {
			if err := s.Reload(); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("users: stat %s: %w", s.path, err)
		}
	}
	return s, nil
}

// NewMemoryStore creates an in-memory Store pre-populated with records (for tests and embedded servers).
func NewMemoryStore(records []Record) (*Store, error) {
	s, err := NewStore("")
	if err != nil {
		return nil, err
	}
	if err := s.ReplaceRecords(records); err != nil {
		return nil, err
	}
	return s, nil
}

// OnRevoke registers a callback invoked immediately whenever a previously active user is
// disabled, deleted, or expired during a Reload/Revoke/ReplaceRecords operation.
func (s *Store) OnRevoke(fn func([8]byte)) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	s.onRevoke = append(s.onRevoke, fn)
	s.mu.Unlock()
}

// Lookup performs a lock-free O(1) lookup of an active (enabled and unexpired) user by 8-byte UserID.
func (s *Store) Lookup(id [8]byte) (*ActiveUser, bool) {
	if s == nil || id == ([8]byte{}) {
		return nil, false
	}
	sn := s.snap.Load()
	if sn == nil || len(sn.byID) == 0 {
		return nil, false
	}
	u, ok := sn.byID[id]
	if !ok || !u.IsActive(time.Now().Unix()) {
		return nil, false
	}
	return u, true
}

// LookupSecret is a convenient O(1) adapter matching reality/conflux UserResolver callbacks.
func (s *Store) LookupSecret(id [8]byte) (string, bool) {
	u, ok := s.Lookup(id)
	if !ok {
		return "", false
	}
	u.LastSeenUnix.Store(time.Now().Unix())
	return u.Secret, true
}

// HasUsers reports whether at least one user record is configured in the store.
func (s *Store) HasUsers() bool {
	if s == nil {
		return false
	}
	sn := s.snap.Load()
	return sn != nil && len(sn.all) > 0
}

// Count returns the total number of configured user records (enabled and disabled).
func (s *Store) Count() int {
	if s == nil {
		return 0
	}
	sn := s.snap.Load()
	if sn == nil {
		return 0
	}
	return len(sn.all)
}

// ListStats returns sorted snapshots of all users and their live counters.
func (s *Store) ListStats() []UserStats {
	if s == nil {
		return nil
	}
	sn := s.snap.Load()
	if sn == nil {
		return nil
	}
	now := time.Now().Unix()
	out := make([]UserStats, 0, len(sn.all))
	for _, u := range sn.all {
		out = append(out, UserStats{
			ID:             u.IDHex,
			Label:          u.Label,
			Enabled:        u.Enabled,
			Expired:        u.ExpiresAt > 0 && now >= u.ExpiresAt,
			CreatedAt:      u.CreatedAt,
			ExpiresAt:      u.ExpiresAt,
			MaxConns:       u.MaxConns,
			ActiveSessions: u.ActiveSessions.Load(),
			TxBytes:        u.TxBytes.Load(),
			RxBytes:        u.RxBytes.Load(),
			LastSeenUnix:   u.LastSeenUnix.Load(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RecordTraffic updates per-user atomic TX/RX byte counters in O(1).
func (s *Store) RecordTraffic(id [8]byte, txDelta, rxDelta int64) {
	if s == nil || id == ([8]byte{}) {
		return
	}
	sn := s.snap.Load()
	if sn == nil {
		return
	}
	if u, ok := sn.byID[id]; ok {
		if txDelta > 0 {
			u.TxBytes.Add(txDelta)
		}
		if rxDelta > 0 {
			u.RxBytes.Add(rxDelta)
		}
		u.LastSeenUnix.Store(time.Now().Unix())
	}
}

// AddSession increments or decrements a user's active session count and checks MaxConns when delta > 0.
func (s *Store) TryAcquireSession(id [8]byte) bool {
	if s == nil || id == ([8]byte{}) {
		return true
	}
	u, ok := s.Lookup(id)
	if !ok {
		return false
	}
	if u.MaxConns <= 0 {
		u.ActiveSessions.Add(1)
		u.LastSeenUnix.Store(time.Now().Unix())
		return true
	}
	for {
		cur := u.ActiveSessions.Load()
		if cur >= int64(u.MaxConns) {
			return false
		}
		if u.ActiveSessions.CompareAndSwap(cur, cur+1) {
			u.LastSeenUnix.Store(time.Now().Unix())
			return true
		}
	}
}

// ReleaseSession decrements a user's active session count safely (clamped >= 0).
func (s *Store) ReleaseSession(id [8]byte) {
	if s == nil || id == ([8]byte{}) {
		return
	}
	sn := s.snap.Load()
	if sn == nil {
		return
	}
	u, ok := sn.byID[id]
	if !ok {
		return
	}
	for {
		cur := u.ActiveSessions.Load()
		if cur <= 0 {
			return
		}
		if u.ActiveSessions.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// ReplaceRecords atomically swaps the in-memory user snapshot and triggers OnRevoke for any
// user that transitioned from active to inactive/deleted.
func (s *Store) ReplaceRecords(records []Record) error {
	s.mu.Lock()
	revoked, err := s.applyRecordsLocked(records)
	cbs := append([]func([8]byte){}, s.onRevoke...)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, uid := range revoked {
		for _, fn := range cbs {
			fn(uid)
		}
	}
	return nil
}

func (s *Store) applyRecordsLocked(records []Record) ([][8]byte, error) {
	prev := s.snap.Load()
	now := time.Now().Unix()
	next := &userSnapshot{
		byID:    make(map[[8]byte]*ActiveUser, len(records)),
		byLabel: make(map[string]*ActiveUser, len(records)),
		all:     make([]*ActiveUser, 0, len(records)),
	}
	for i, rec := range records {
		id, err := ParseUserID(rec.ID)
		if err != nil {
			return nil, fmt.Errorf("record[%d]: %w", i, err)
		}
		secret := strings.TrimSpace(rec.Secret)
		if len(secret) < 16 {
			return nil, fmt.Errorf("record[%d] (%s): secret must be >= 16 chars", i, rec.Label)
		}
		if _, dup := next.byID[id]; dup {
			return nil, fmt.Errorf("record[%d]: duplicate user id %s", i, rec.ID)
		}
		au := &ActiveUser{
			ID:        id,
			IDHex:     hex.EncodeToString(id[:]),
			Secret:    secret,
			Label:     strings.TrimSpace(rec.Label),
			Enabled:   rec.Enabled,
			CreatedAt: rec.CreatedAt,
			ExpiresAt: rec.ExpiresAt,
			MaxConns:  rec.MaxConns,
		}
		// Preserve live counters across hot-reloads for unchanged IDs.
		if prev != nil {
			if old, ok := prev.byID[id]; ok {
				au.TxBytes.Store(old.TxBytes.Load())
				au.RxBytes.Store(old.RxBytes.Load())
				au.ActiveSessions.Store(old.ActiveSessions.Load())
				au.LastSeenUnix.Store(old.LastSeenUnix.Load())
			}
		}
		next.byID[id] = au
		if au.Label != "" {
			next.byLabel[strings.ToLower(au.Label)] = au
		}
		next.all = append(next.all, au)
	}

	var revoked [][8]byte
	if prev != nil {
		for uid, old := range prev.byID {
			if !old.IsActive(now) {
				continue
			}
			cur, exists := next.byID[uid]
			if !exists || !cur.IsActive(now) || cur.Secret != old.Secret {
				revoked = append(revoked, uid)
			}
		}
	}
	s.snap.Store(next)
	return revoked, nil
}

// Reload reads users.json from disk and atomically applies updates, firing OnRevoke on revoked users.
func (s *Store) Reload() error {
	if s == nil || s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("users: read %s: %w", s.path, err)
	}
	var schema fileSchema
	if err := json.Unmarshal(raw, &schema); err != nil {
		// Also accept a raw JSON array of Record for operator convenience.
		var arr []Record
		if err2 := json.Unmarshal(raw, &arr); err2 != nil {
			return fmt.Errorf("users: parse %s: %w", s.path, err)
		}
		schema.Users = arr
	}
	return s.ReplaceRecords(schema.Users)
}

func (s *Store) readRecordsLocked() ([]Record, error) {
	if s.path != "" {
		raw, err := os.ReadFile(s.path)
		if err == nil {
			var schema fileSchema
			if err := json.Unmarshal(raw, &schema); err == nil && (schema.Version > 0 || schema.Users != nil) {
				return schema.Users, nil
			}
			var arr []Record
			if err := json.Unmarshal(raw, &arr); err == nil {
				return arr, nil
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	sn := s.snap.Load()
	if sn == nil {
		return nil, nil
	}
	out := make([]Record, 0, len(sn.all))
	for _, u := range sn.all {
		out = append(out, Record{
			ID:        u.IDHex,
			Secret:    u.Secret,
			Label:     u.Label,
			Enabled:   u.Enabled,
			CreatedAt: u.CreatedAt,
			ExpiresAt: u.ExpiresAt,
			MaxConns:  u.MaxConns,
		})
	}
	return out, nil
}

func (s *Store) writeRecordsLocked(records []Record) error {
	if s.path == "" {
		return nil
	}
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("users: mkdir %s: %w", dir, err)
		}
	}
	payload, err := json.MarshalIndent(fileSchema{Version: 1, Users: records}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return fmt.Errorf("users: write temp %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		// Windows fallback if destination exists and is temporarily locked/readonly.
		_ = os.Remove(s.path)
		if err2 := os.Rename(tmp, s.path); err2 != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("users: rename %s -> %s: %w", tmp, s.path, err2)
		}
	}
	return nil
}

// AddUser creates a new user with a random 64-bit ID and 256-bit Secret, persists it, and activates it.
func (s *Store) AddUser(label string, expiresAt int64, maxConns int) (Record, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return Record{}, errors.New("users: label is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	records, err := s.readRecordsLocked()
	if err != nil {
		return Record{}, err
	}
	for _, r := range records {
		if strings.EqualFold(strings.TrimSpace(r.Label), label) {
			return Record{}, fmt.Errorf("users: label %q already exists (id=%s)", label, r.ID)
		}
	}
	id, err := GenerateUserID()
	if err != nil {
		return Record{}, err
	}
	secret, err := GenerateUserSecret()
	if err != nil {
		return Record{}, err
	}
	rec := Record{
		ID:        hex.EncodeToString(id[:]),
		Secret:    secret,
		Label:     label,
		Enabled:   true,
		CreatedAt: time.Now().Unix(),
		ExpiresAt: expiresAt,
		MaxConns:  maxConns,
	}
	records = append(records, rec)
	if err := s.writeRecordsLocked(records); err != nil {
		return Record{}, err
	}
	if _, err := s.applyRecordsLocked(records); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// SetEnabled enables or revokes a user matching either label or 16-hex ID, firing OnRevoke immediately on revoke.
func (s *Store) SetEnabled(idOrLabel string, enabled bool) (Record, error) {
	key := strings.TrimSpace(idOrLabel)
	if key == "" {
		return Record{}, errors.New("users: id or label is required")
	}
	s.mu.Lock()
	records, err := s.readRecordsLocked()
	if err != nil {
		s.mu.Unlock()
		return Record{}, err
	}
	found := -1
	for i, r := range records {
		if strings.EqualFold(r.ID, key) || strings.EqualFold(strings.TrimSpace(r.Label), key) {
			found = i
			break
		}
	}
	if found < 0 {
		s.mu.Unlock()
		return Record{}, fmt.Errorf("users: user %q not found", key)
	}
	records[found].Enabled = enabled
	updated := records[found]
	if err := s.writeRecordsLocked(records); err != nil {
		s.mu.Unlock()
		return Record{}, err
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := append([]func([8]byte){}, s.onRevoke...)
	s.mu.Unlock()
	if err != nil {
		return Record{}, err
	}
	for _, uid := range revoked {
		for _, fn := range cbs {
			fn(uid)
		}
	}
	return updated, nil
}

// DeleteUser removes a user by label or 16-hex ID and immediately kicks their active sessions.
func (s *Store) DeleteUser(idOrLabel string) (Record, error) {
	key := strings.TrimSpace(idOrLabel)
	if key == "" {
		return Record{}, errors.New("users: id or label is required")
	}
	s.mu.Lock()
	records, err := s.readRecordsLocked()
	if err != nil {
		s.mu.Unlock()
		return Record{}, err
	}
	found := -1
	for i, r := range records {
		if strings.EqualFold(r.ID, key) || strings.EqualFold(strings.TrimSpace(r.Label), key) {
			found = i
			break
		}
	}
	if found < 0 {
		s.mu.Unlock()
		return Record{}, fmt.Errorf("users: user %q not found", key)
	}
	deleted := records[found]
	records = append(records[:found], records[found+1:]...)
	if err := s.writeRecordsLocked(records); err != nil {
		s.mu.Unlock()
		return Record{}, err
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := append([]func([8]byte){}, s.onRevoke...)
	s.mu.Unlock()
	if err != nil {
		return Record{}, err
	}
	for _, uid := range revoked {
		for _, fn := range cbs {
			fn(uid)
		}
	}
	return deleted, nil
}

// FindRecord returns the persisted Record matching either label or 16-hex ID (for CLI URI generation).
func (s *Store) FindRecord(idOrLabel string) (Record, bool, error) {
	key := strings.TrimSpace(idOrLabel)
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.readRecordsLocked()
	if err != nil {
		return Record{}, false, err
	}
	for _, r := range records {
		if strings.EqualFold(r.ID, key) || strings.EqualFold(strings.TrimSpace(r.Label), key) {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

// StartWatch watches the parent directory of users.json with fsnotify and hot-reloads on write/rename/create.
func (s *Store) StartWatch(onErr func(error)) error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if s.watcher != nil {
		s.mu.Unlock()
		return nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	dir := filepath.Dir(s.path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		_ = w.Close()
		s.mu.Unlock()
		return err
	}
	if err := w.Add(dir); err != nil {
		_ = w.Close()
		s.mu.Unlock()
		return err
	}
	s.watcher = w
	targetBase := filepath.Base(s.path)
	s.mu.Unlock()

	go func() {
		var debounce *time.Timer
		var debounceC <-chan time.Time
		defer func() {
			if debounce != nil {
				debounce.Stop()
			}
		}()
		for {
			select {
			case <-s.stopWatchCh:
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Base(ev.Name) != targetBase {
					continue
				}
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
					if debounce == nil {
						debounce = time.NewTimer(80 * time.Millisecond)
					} else {
						debounce.Reset(80 * time.Millisecond)
					}
					debounceC = debounce.C
				}
			case <-debounceC:
				debounceC = nil
				if err := s.Reload(); err != nil && onErr != nil {
					onErr(err)
				}
			case err, ok := <-w.Errors:
				if !ok {
					return
				}
				if err != nil && onErr != nil {
					onErr(err)
				}
			}
		}
	}()
	return nil
}

// Close stops the fsnotify watcher cleanly.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		close(s.stopWatchCh)
		s.mu.Lock()
		w := s.watcher
		s.watcher = nil
		s.mu.Unlock()
		if w != nil {
			err = w.Close()
		}
	})
	return err
}
