package users

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
)

const (
	// CR-16: Strict ceiling on users.json file size to prevent memory exhaustion on malformed files.
	maxUsersFileBytes = 16 * 1024 * 1024 // 16 MiB
	// CR-03 / CO-06: Default periodic expiry/quota reaper sweep interval.
	defaultExpiryReaperInterval = 15 * time.Second
)

// Record represents a single persisted per-user account in users.json.
type Record struct {
	ID           string `json:"id"`                      // 16 lowercase hex chars (random 64-bit UserID / ShortID)
	Secret       string `json:"secret"`                  // >= 64 hex chars (256-bit independent per-user secret/PSK)
	Label        string `json:"label"`                   // Human-readable name ("phone-main", "friend-alex")
	Enabled      bool   `json:"enabled"`                 // false = revoked immediately
	CreatedAt    int64  `json:"created_at"`              // Unix seconds
	ExpiresAt    int64  `json:"expires_at,omitempty"`    // Optional Unix seconds expiry (0 = never)
	MaxConns     int    `json:"max_conns,omitempty"`     // Optional per-user concurrent Conflux session cap (0 = unlimited)
	TrafficLimit int64  `json:"traffic_limit,omitempty"` // Optional total (tx+rx) byte quota (0 = unlimited)
	Notes        string `json:"notes,omitempty"`         // Optional operator notes
}

// userCounters holds heap-allocated live atomic counters shared by pointer across snapshot
// swaps so concurrent TryAcquireSession/ReleaseSession/RecordTraffic updates are never lost
// during hot-reloads (CR-06).
type userCounters struct {
	TxBytes         atomic.Int64
	RxBytes         atomic.Int64
	ActiveSessions  atomic.Int64
	LastSeenUnix    atomic.Int64
	revokedNotified atomic.Bool
}

// ActiveUser holds the lock-free runtime state and live accounting for one registered user.
type ActiveUser struct {
	ID           [8]byte
	IDHex        string
	Secret       string
	Label        string
	Enabled      bool
	CreatedAt    int64
	ExpiresAt    int64
	MaxConns     int
	TrafficLimit int64

	*userCounters // CR-06: shared counter pointer preserved across snapshot swaps
}

// IsActive reports whether the user is currently enabled, unexpired, and within traffic quota at nowUnix.
func (u *ActiveUser) IsActive(nowUnix int64) bool {
	if u == nil || !u.Enabled || u.Secret == "" {
		return false
	}
	if u.ExpiresAt > 0 && nowUnix >= u.ExpiresAt {
		return false
	}
	if u.TrafficLimit > 0 && u.userCounters != nil {
		if u.TxBytes.Load()+u.RxBytes.Load() >= u.TrafficLimit {
			return false
		}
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
	TrafficLimit   int64  `json:"traffic_limit,omitempty"`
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
	byID        map[[8]byte]*ActiveUser
	byLabel     map[string]*ActiveUser
	all         []*ActiveUser
	evaluatedAt int64
}

type revokeCallback struct {
	id uint64
	fn func([8]byte)
}

// Store manages per-user credentials with lock-free O(1) lookup, atomic JSON persistence,
// fsnotify/SIGHUP hot-reload, periodic expiry/quota reaping, and instant revocation callbacks.
type Store struct {
	path string

	snap atomic.Pointer[userSnapshot]

	// Lock hierarchy (R2-CR-10): watchMu MUST always be acquired BEFORE mu, and background
	// watcher/reaper goroutines NEVER acquire watchMu so StopWatch/Close can hold watchMu
	// across wg.Wait() with zero WaitGroup race and zero deadlock.
	watchMu        sync.Mutex
	mu             sync.Mutex // serializes reloads, mutations, callback updates, and watcher/reaper state
	nextRevokeID   uint64
	onRevoke       []revokeCallback
	watcher        *fsnotify.Watcher
	stopWatchCh    chan struct{}
	reaperResetCh  chan time.Duration
	reaperInterval time.Duration
	reaperRunning  bool
	reaperExplicit bool
	closed         bool
	wg             sync.WaitGroup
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
		path:           strings.TrimSpace(path),
		reaperInterval: defaultExpiryReaperInterval,
		reaperResetCh:  make(chan time.Duration, 1),
	}
	s.snap.Store(&userSnapshot{
		byID:        make(map[[8]byte]*ActiveUser),
		byLabel:     make(map[string]*ActiveUser),
		evaluatedAt: time.Now().Unix(),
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

func (s *Store) copyRevokeCallbacksLocked() []func([8]byte) {
	if len(s.onRevoke) == 0 {
		return nil
	}
	cbs := make([]func([8]byte), len(s.onRevoke))
	for i, e := range s.onRevoke {
		cbs[i] = e.fn
	}
	return cbs
}

// OnRevoke registers a callback invoked immediately whenever a previously active or connected
// user is disabled, deleted, secret-rotated, or expires / exhausts traffic quota (CR-03 / CO-06).
// Automatically ensures the periodic expiry/quota reaper goroutine is active until StopWatch/Close.
// Returns an idempotent unsubscribe function that removes the callback and stops an auto-started
// reaper when no callbacks or watcher remain, preventing goroutine/closure leaks on non-owned stores (R2-CR-10).
func (s *Store) OnRevoke(fn func([8]byte)) func() {
	if s == nil || fn == nil {
		return func() {}
	}
	s.watchMu.Lock()
	s.mu.Lock()
	s.nextRevokeID++
	id := s.nextRevokeID
	s.onRevoke = append(s.onRevoke, revokeCallback{id: id, fn: fn})
	s.ensureReaperLocked()
	s.mu.Unlock()
	s.watchMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.watchMu.Lock()
			defer s.watchMu.Unlock()
			s.mu.Lock()
			for i := range s.onRevoke {
				if s.onRevoke[i].id == id {
					copy(s.onRevoke[i:], s.onRevoke[i+1:])
					// R2-CR-10: Zero the vacated backing-array slot so the unsubscribed callback
					// closure (and any captured Server/listener graph) is immediately GC-eligible.
					s.onRevoke[len(s.onRevoke)-1] = revokeCallback{}
					s.onRevoke = s.onRevoke[:len(s.onRevoke)-1]
					if len(s.onRevoke) == 0 {
						s.onRevoke = nil
					}
					break
				}
			}
			var stopCh chan struct{}
			if len(s.onRevoke) == 0 && s.watcher == nil && !s.reaperExplicit && s.reaperRunning {
				stopCh = s.stopWatchCh
				s.stopWatchCh = nil
				s.reaperRunning = false
			}
			s.mu.Unlock()
			if stopCh != nil {
				close(stopCh)
				s.wg.Wait()
			}
		})
	}
}

// StartExpiryReaper configures the periodic expiry/quota reaper interval and ensures the
// reaper goroutine is running (stopped cleanly on StopWatch() / Close()).
func (s *Store) StartExpiryReaper(interval time.Duration) {
	if s == nil {
		return
	}
	if interval <= 0 {
		interval = defaultExpiryReaperInterval
	}
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	s.mu.Lock()
	s.reaperInterval = interval
	if !s.closed {
		s.reaperExplicit = true
		s.ensureReaperLocked()
		select {
		case s.reaperResetCh <- interval:
		default:
			select {
			case <-s.reaperResetCh:
			default:
			}
			select {
			case s.reaperResetCh <- interval:
			default:
			}
		}
	}
	s.mu.Unlock()
}

// ReapExpired performs one sweep over all registered users and fires OnRevoke outside s.mu
// for any user who is now inactive (expired / over traffic quota / disabled) while still holding
// active sessions or not yet notified of expiry (CR-03 / CO-06).
func (s *Store) ReapExpired() [][8]byte {
	if s == nil {
		return nil
	}
	sn := s.snap.Load()
	if sn == nil || len(sn.all) == 0 {
		return nil
	}
	now := time.Now().Unix()
	var revoked [][8]byte
	for _, u := range sn.all {
		if u == nil || u.userCounters == nil {
			continue
		}
		if u.IsActive(now) {
			continue
		}
		if u.ActiveSessions.Load() > 0 || u.revokedNotified.CompareAndSwap(false, true) {
			u.revokedNotified.Store(true)
			revoked = append(revoked, u.ID)
		}
	}
	if len(revoked) == 0 {
		return nil
	}
	s.mu.Lock()
	cbs := s.copyRevokeCallbacksLocked()
	s.mu.Unlock()
	dispatchRevokeCallbacks(revoked, cbs)
	return revoked
}

func (s *Store) ensureReaperLocked() {
	if s.closed || s.reaperRunning {
		return
	}
	if s.stopWatchCh == nil {
		s.stopWatchCh = make(chan struct{})
	}
	interval := s.reaperInterval
	if interval <= 0 {
		interval = defaultExpiryReaperInterval
	}
	stopCh := s.stopWatchCh
	resetCh := s.reaperResetCh
	s.reaperRunning = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case newInterval := <-resetCh:
				if newInterval > 0 {
					ticker.Reset(newInterval)
				}
			case <-ticker.C:
				s.ReapExpired()
			}
		}
	}()
}

func dispatchRevokeCallbacks(revoked [][8]byte, cbs []func([8]byte)) {
	for _, uid := range revoked {
		for _, fn := range cbs {
			fn(uid)
		}
	}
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
// CR-07: Strictly read-only (does NOT mutate LastSeenUnix pre-auth!). Callers MUST invoke
// TouchLastSeen(id) strictly AFTER cryptographic authentication succeeds.
func (s *Store) LookupSecret(id [8]byte) (string, bool) {
	u, ok := s.Lookup(id)
	if !ok {
		return "", false
	}
	return u.Secret, true
}

// TouchLastSeen records a post-authentication activity timestamp for id (CR-07).
// Must be invoked strictly AFTER cryptographic authentication succeeds.
func (s *Store) TouchLastSeen(id [8]byte) {
	if s == nil || id == ([8]byte{}) {
		return
	}
	sn := s.snap.Load()
	if sn == nil {
		return
	}
	if u, ok := sn.byID[id]; ok && u.userCounters != nil {
		u.LastSeenUnix.Store(time.Now().Unix())
	}
}

// IsUserActive reports whether id is currently enabled, unexpired, and within traffic quota.
func (s *Store) IsUserActive(id [8]byte) bool {
	_, ok := s.Lookup(id)
	return ok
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
			TrafficLimit:   u.TrafficLimit,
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
	cbs := s.copyRevokeCallbacksLocked()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	dispatchRevokeCallbacks(revoked, cbs)
	return nil
}

func (s *Store) applyRecordsLocked(records []Record) ([][8]byte, error) {
	prev := s.snap.Load()
	now := time.Now().Unix()
	next := &userSnapshot{
		byID:        make(map[[8]byte]*ActiveUser, len(records)),
		byLabel:     make(map[string]*ActiveUser, len(records)),
		all:         make([]*ActiveUser, 0, len(records)),
		evaluatedAt: now,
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
		// CR-06: Preserve heap-allocated *userCounters by reference across snapshot swaps so
		// concurrent TryAcquireSession/ReleaseSession/RecordTraffic updates are never lost!
		var counters *userCounters
		if prev != nil {
			if old, ok := prev.byID[id]; ok && old.userCounters != nil {
				counters = old.userCounters
			}
		}
		if counters == nil {
			counters = &userCounters{}
		}
		au := &ActiveUser{
			ID:           id,
			IDHex:        hex.EncodeToString(id[:]),
			Secret:       secret,
			Label:        strings.TrimSpace(rec.Label),
			Enabled:      rec.Enabled,
			CreatedAt:    rec.CreatedAt,
			ExpiresAt:    rec.ExpiresAt,
			MaxConns:     rec.MaxConns,
			TrafficLimit: rec.TrafficLimit,
			userCounters: counters,
		}
		if au.IsActive(now) {
			counters.revokedNotified.Store(false)
		} else if prev == nil || prev.byID[id] == nil {
			// Newly loaded already-inactive user with no sessions doesn't need spurious expiry kick.
			counters.revokedNotified.Store(true)
		}
		next.byID[id] = au
		if au.Label != "" {
			next.byLabel[strings.ToLower(au.Label)] = au
		}
		next.all = append(next.all, au)
	}

	// CR-03 / CO-06: Fire OnRevoke whenever old had active sessions OR was active at now/prev.evaluatedAt
	// and is now deleted, disabled, expired, over quota, or had their secret changed!
	var revoked [][8]byte
	if prev != nil {
		for uid, old := range prev.byID {
			hadSessions := old.userCounters != nil && old.ActiveSessions.Load() > 0
			wasActive := old.IsActive(now) || (prev.evaluatedAt > 0 && old.IsActive(prev.evaluatedAt))
			if !hadSessions && !wasActive {
				continue
			}
			cur, exists := next.byID[uid]
			if !exists || !cur.IsActive(now) || cur.Secret != old.Secret {
				revoked = append(revoked, uid)
				// R2-CR-07: Only mark revokedNotified=true when the user actually transitioned
				// to deleted or inactive — NEVER when a still-active user rotated their secret,
				// or future expiry/quota ReapExpired() kicks would be permanently suppressed!
				if (!exists || !cur.IsActive(now)) && old.userCounters != nil {
					old.userCounters.revokedNotified.Store(true)
				}
			}
		}
	}
	s.snap.Store(next)
	return revoked, nil
}

// readUsersFileLimited opens path with symlink rejection and a strict maxUsersFileBytes ceiling (CR-16).
func readUsersFileLimited(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("users: refusing symlink %s", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("users: %s is not a regular file", path)
	}
	if fi.Size() > maxUsersFileBytes {
		return nil, fmt.Errorf("users: %s size %d exceeds limit %d", path, fi.Size(), maxUsersFileBytes)
	}
	f, err := openUsersFileForRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxUsersFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxUsersFileBytes {
		return nil, fmt.Errorf("users: %s exceeds max file size %d bytes", path, maxUsersFileBytes)
	}
	return raw, nil
}

func parseUsersJSON(path string, raw []byte) ([]Record, error) {
	var schema fileSchema
	if err := json.Unmarshal(raw, &schema); err == nil && (schema.Version > 0 || schema.Users != nil) {
		return schema.Users, nil
	}
	var arr []Record
	if err2 := json.Unmarshal(raw, &arr); err2 == nil {
		return arr, nil
	}
	var schemaErr error
	if err := json.Unmarshal(raw, &schema); err != nil {
		schemaErr = err
	} else {
		schemaErr = errors.New("unrecognized users JSON structure")
	}
	return nil, fmt.Errorf("users: parse %s: %w", path, schemaErr)
}

// Reload reads users.json from disk under s.mu + shared OS advisory file lock and atomically
// applies updates, firing OnRevoke strictly outside locks. Serializing Reload() prevents
// stale-snapshot revocation resurrection races and Windows MoveFileEx sharing violations (R2-CR-08).
func (s *Store) Reload() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if _, err := os.Lstat(s.path); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("users: read %s: %w", s.path, err)
	}
	unlockFile, lerr := acquireSharedFileLock(s.path)
	if lerr != nil {
		s.mu.Unlock()
		return lerr
	}
	raw, err := readUsersFileLimited(s.path)
	if err != nil {
		unlockFile()
		s.mu.Unlock()
		return fmt.Errorf("users: read %s: %w", s.path, err)
	}
	records, err := parseUsersJSON(s.path, raw)
	if err != nil {
		unlockFile()
		s.mu.Unlock()
		return err
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := s.copyRevokeCallbacksLocked()
	unlockFile()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	dispatchRevokeCallbacks(revoked, cbs)
	return nil
}

func (s *Store) readRecordsLocked() ([]Record, error) {
	if s.path != "" {
		raw, err := readUsersFileLimited(s.path)
		if err == nil {
			// CR-16: Surface malformed JSON parse errors instead of silently overwriting operator file!
			return parseUsersJSON(s.path, raw)
		}
		if !os.IsNotExist(err) {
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
			ID:           u.IDHex,
			Secret:       u.Secret,
			Label:        u.Label,
			Enabled:      u.Enabled,
			CreatedAt:    u.CreatedAt,
			ExpiresAt:    u.ExpiresAt,
			MaxConns:     u.MaxConns,
			TrafficLimit: u.TrafficLimit,
		})
	}
	return out, nil
}

func (s *Store) writeRecordsLocked(records []Record) error {
	if s.path == "" {
		return nil
	}
	if fi, err := os.Lstat(s.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("users: refusing to overwrite symlink %s", s.path)
	}
	dir := filepath.Dir(s.path)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("users: mkdir %s: %w", dir, err)
		}
	}
	payload, err := json.MarshalIndent(fileSchema{Version: 1, Users: records}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxUsersFileBytes {
		return fmt.Errorf("users: serialized users payload %d exceeds limit %d", len(payload), maxUsersFileBytes)
	}

	// CR-16 + XV-CO-04: Atomic unique temp file with explicit 0600 mode, fsync, uid:gid preservation,
	// and atomic replace (zero missing-file window on Windows & Unix).
	tmpFile, err := os.CreateTemp(dir, ".users-*.tmp")
	if err != nil {
		return fmt.Errorf("users: create temp in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("users: chmod temp %s: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("users: write temp %s: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("users: sync temp %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("users: close temp %s: %w", tmpPath, err)
	}
	preserveFileOwner(s.path, tmpPath)
	if err := atomicReplaceFile(tmpPath, s.path); err != nil {
		return fmt.Errorf("users: atomic replace %s -> %s: %w", tmpPath, s.path, err)
	}
	cleanupTmp = false
	return nil
}

// AddUser creates a new user with a random 64-bit ID and 256-bit Secret, persists it, and activates it.
// CR-03: Dispatches any OnRevoke events (e.g., from concurrent external edits) strictly outside s.mu!
func (s *Store) AddUser(label string, expiresAt int64, maxConns int) (Record, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return Record{}, errors.New("users: label is required")
	}
	s.mu.Lock()
	var unlockFile func()
	if s.path != "" {
		var lerr error
		unlockFile, lerr = acquireFileLock(s.path)
		if lerr != nil {
			s.mu.Unlock()
			return Record{}, lerr
		}
	}

	records, err := s.readRecordsLocked()
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, err
	}
	for _, r := range records {
		if strings.EqualFold(strings.TrimSpace(r.Label), label) {
			if unlockFile != nil {
				unlockFile()
			}
			s.mu.Unlock()
			return Record{}, fmt.Errorf("users: label %q already exists (id=%s)", label, r.ID)
		}
	}
	id, err := GenerateUserID()
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, err
	}
	secret, err := GenerateUserSecret()
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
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
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, err
	}
	if unlockFile != nil {
		unlockFile()
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := s.copyRevokeCallbacksLocked()
	s.mu.Unlock()
	if err != nil {
		return Record{}, err
	}
	dispatchRevokeCallbacks(revoked, cbs)
	return rec, nil
}

// SetEnabled enables or revokes a user matching either label or 16-hex ID, firing OnRevoke immediately on revoke.
func (s *Store) SetEnabled(idOrLabel string, enabled bool) (Record, error) {
	key := strings.TrimSpace(idOrLabel)
	if key == "" {
		return Record{}, errors.New("users: id or label is required")
	}
	s.mu.Lock()
	var unlockFile func()
	if s.path != "" {
		var lerr error
		unlockFile, lerr = acquireFileLock(s.path)
		if lerr != nil {
			s.mu.Unlock()
			return Record{}, lerr
		}
	}
	records, err := s.readRecordsLocked()
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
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
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, fmt.Errorf("users: user %q not found", key)
	}
	records[found].Enabled = enabled
	updated := records[found]
	if err := s.writeRecordsLocked(records); err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, err
	}
	if unlockFile != nil {
		unlockFile()
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := s.copyRevokeCallbacksLocked()
	s.mu.Unlock()
	if err != nil {
		return Record{}, err
	}
	dispatchRevokeCallbacks(revoked, cbs)
	return updated, nil
}

// DeleteUser removes a user by label or 16-hex ID and immediately kicks their active sessions.
func (s *Store) DeleteUser(idOrLabel string) (Record, error) {
	key := strings.TrimSpace(idOrLabel)
	if key == "" {
		return Record{}, errors.New("users: id or label is required")
	}
	s.mu.Lock()
	var unlockFile func()
	if s.path != "" {
		var lerr error
		unlockFile, lerr = acquireFileLock(s.path)
		if lerr != nil {
			s.mu.Unlock()
			return Record{}, lerr
		}
	}
	records, err := s.readRecordsLocked()
	if err != nil {
		if unlockFile != nil {
			unlockFile()
		}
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
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, fmt.Errorf("users: user %q not found", key)
	}
	deleted := records[found]
	records = append(records[:found], records[found+1:]...)
	if err := s.writeRecordsLocked(records); err != nil {
		if unlockFile != nil {
			unlockFile()
		}
		s.mu.Unlock()
		return Record{}, err
	}
	if unlockFile != nil {
		unlockFile()
	}
	revoked, err := s.applyRecordsLocked(records)
	cbs := s.copyRevokeCallbacksLocked()
	s.mu.Unlock()
	if err != nil {
		return Record{}, err
	}
	dispatchRevokeCallbacks(revoked, cbs)
	return deleted, nil
}

// FindRecord returns the persisted Record matching either label or 16-hex ID (for CLI URI generation).
func (s *Store) FindRecord(idOrLabel string) (Record, bool, error) {
	key := strings.TrimSpace(idOrLabel)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		if _, statErr := os.Lstat(s.path); statErr == nil {
			unlockFile, lerr := acquireSharedFileLock(s.path)
			if lerr != nil {
				return Record{}, false, lerr
			}
			defer unlockFile()
		}
	}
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

// StartWatch watches the parent directory of users.json with fsnotify, hot-reloads on
// write/rename/create, and starts the periodic 15s expiry/quota reaper goroutine (CR-03).
func (s *Store) StartWatch(onErr func(error)) error {
	if s == nil {
		return nil
	}
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("users: store is closed")
	}
	if s.stopWatchCh == nil {
		s.stopWatchCh = make(chan struct{})
	}
	s.reaperExplicit = true
	s.ensureReaperLocked()
	if s.path == "" || s.watcher != nil {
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
	stopCh := s.stopWatchCh
	targetBase := filepath.Base(s.path)
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		var debounce *time.Timer
		var debounceC <-chan time.Time
		defer func() {
			if debounce != nil {
				debounce.Stop()
			}
		}()
		for {
			select {
			case <-stopCh:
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

func (s *Store) stopWatchLocked() error {
	s.mu.Lock()
	stopCh := s.stopWatchCh
	s.stopWatchCh = nil
	s.reaperRunning = false
	s.reaperExplicit = false
	w := s.watcher
	s.watcher = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	var err error
	if w != nil {
		err = w.Close()
	}
	s.wg.Wait()
	return err
}

// StopWatch cleanly stops both the fsnotify watcher and the periodic expiry/quota reaper
// goroutine and waits for them to exit under watchMu (eliminating WaitGroup races, R2-CR-10).
func (s *Store) StopWatch() error {
	if s == nil {
		return nil
	}
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	return s.stopWatchLocked()
}

// Close marks the store closed and cleanly stops the fsnotify watcher and expiry reaper.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.stopWatchLocked()
}
