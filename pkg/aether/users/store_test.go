package users

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUserStoreLifecyclePersistenceAndHotReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()

	var revokedCount atomic.Int32
	var lastRevoked [8]byte
	var mu sync.Mutex
	st.OnRevoke(func(uid [8]byte) {
		mu.Lock()
		lastRevoked = uid
		mu.Unlock()
		revokedCount.Add(1)
	})

	alice, err := st.AddUser("alice", 0, 2)
	if err != nil {
		t.Fatalf("AddUser alice: %v", err)
	}
	bob, err := st.AddUser("bob", 0, 1)
	if err != nil {
		t.Fatalf("AddUser bob: %v", err)
	}
	if alice.ID == bob.ID || alice.Secret == bob.Secret {
		t.Fatalf("expected distinct IDs and secrets")
	}
	if _, err := st.AddUser("ALICE", 0, 0); err == nil {
		t.Fatalf("expected duplicate label rejection")
	}

	aliceID, err := ParseUserID(alice.ID)
	if err != nil {
		t.Fatalf("ParseUserID alice: %v", err)
	}
	bobID, err := ParseUserID(bob.ID)
	if err != nil {
		t.Fatalf("ParseUserID bob: %v", err)
	}

	sec, ok := st.LookupSecret(aliceID)
	if !ok || sec != alice.Secret {
		t.Fatalf("LookupSecret alice failed: ok=%v", ok)
	}

	// Quota check (MaxConns=1 for bob)
	if !st.TryAcquireSession(bobID) {
		t.Fatalf("expected first session acquire for bob")
	}
	if st.TryAcquireSession(bobID) {
		t.Fatalf("expected second session acquire for bob to hit MaxConns=1")
	}
	st.ReleaseSession(bobID)
	if !st.TryAcquireSession(bobID) {
		t.Fatalf("expected acquire after release for bob")
	}

	// Open second Store instance watching the same file to test fsnotify hot-reload + revocation callback.
	watcherStore, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore watcher: %v", err)
	}
	defer watcherStore.Close()
	var watchRevoked atomic.Int32
	watcherStore.OnRevoke(func(uid [8]byte) {
		if uid == bobID {
			watchRevoked.Add(1)
		}
	})
	if err := watcherStore.StartWatch(func(err error) { t.Errorf("watch err: %v", err) }); err != nil {
		t.Fatalf("StartWatch: %v", err)
	}

	// Revoke bob on primary store -> triggers OnRevoke locally AND fsnotify on watcherStore.
	if _, err := st.SetEnabled("bob", false); err != nil {
		t.Fatalf("SetEnabled bob false: %v", err)
	}
	if _, ok := st.LookupSecret(bobID); ok {
		t.Fatalf("revoked bob should fail LookupSecret")
	}
	if revokedCount.Load() != 1 {
		t.Fatalf("expected 1 revoke callback, got %d", revokedCount.Load())
	}
	mu.Lock()
	gotRev := lastRevoked
	mu.Unlock()
	if gotRev != bobID {
		t.Fatalf("expected revoked uid %x, got %x", bobID, gotRev)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if watchRevoked.Load() > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if watchRevoked.Load() == 0 {
		t.Fatalf("watcherStore did not hot-reload bob revocation via fsnotify")
	}
	if _, ok := watcherStore.LookupSecret(bobID); ok {
		t.Fatalf("watcherStore still allowed revoked bob")
	}
	if _, ok := watcherStore.LookupSecret(aliceID); !ok {
		t.Fatalf("watcherStore unexpectedly broke alice")
	}

	// Expiry enforcement
	expired, err := st.AddUser("temp", time.Now().Add(-10*time.Second).Unix(), 0)
	if err != nil {
		t.Fatalf("AddUser temp: %v", err)
	}
	tempID, _ := ParseUserID(expired.ID)
	if _, ok := st.LookupSecret(tempID); ok {
		t.Fatalf("expired user should fail LookupSecret")
	}

	// Delete user
	if _, err := st.DeleteUser("temp"); err != nil {
		t.Fatalf("DeleteUser temp: %v", err)
	}
	if st.Count() != 2 {
		t.Fatalf("expected 2 remaining users, got %d", st.Count())
	}
}

func TestUserStoreO1ScaleConcurrent(t *testing.T) {
	const total = 2000
	recs := make([]Record, 0, total)
	ids := make([][8]byte, 0, total)
	for i := 0; i < total; i++ {
		id, err := GenerateUserID()
		if err != nil {
			t.Fatal(err)
		}
		sec, err := GenerateUserSecret()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		recs = append(recs, Record{
			ID:        formatHex8(id),
			Secret:    sec,
			Label:     formatHex8(id),
			Enabled:   true,
			CreatedAt: time.Now().Unix(),
		})
	}
	st, err := NewMemoryStore(recs)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	defer st.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				uid := ids[(offset*131+i)%total]
				if _, ok := st.LookupSecret(uid); !ok {
					t.Errorf("missing user %x", uid)
					return
				}
				st.RecordTraffic(uid, 1024, 2048)
			}
		}(g)
	}
	wg.Wait()
}

func formatHex8(b [8]byte) string {
	const hexDigits = "0123456789abcdef"
	var out [16]byte
	for i, v := range b {
		out[i*2] = hexDigits[v>>4]
		out[i*2+1] = hexDigits[v&0x0f]
	}
	return string(out[:])
}

// TestCR03ExpiredUserRevokeReloadDeleteAddUserAndReaper verifies:
//   1. Expired users with active sessions fire OnRevoke on disable, delete, reload, and secret change.
//   2. AddUser fires OnRevoke strictly outside s.mu (no deadlock when callback queries store).
//   3. Periodic expiry/quota reaper kicks expired & over-quota users and stops cleanly on StopWatch()/Close().
func TestCR03ExpiredUserRevokeReloadDeleteAddUserAndReaper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()

	// Register user that expires in 1 second
	expAt := time.Now().Add(1 * time.Second).Unix()
	alice, err := st.AddUser("alice-exp", expAt, 2)
	if err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	aliceID, _ := ParseUserID(alice.ID)
	if !st.TryAcquireSession(aliceID) {
		t.Fatal("expected initial session acquire before expiry")
	}

	var mu sync.Mutex
	var revokedIDs [][8]byte
	st.OnRevoke(func(uid [8]byte) {
		// Verify OnRevoke is fired outside s.mu by reading store state inside callback!
		_ = st.Count()
		mu.Lock()
		revokedIDs = append(revokedIDs, uid)
		mu.Unlock()
	})
	st.StartExpiryReaper(25 * time.Millisecond)

	// Wait for expiry + periodic reaper tick to fire OnRevoke!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(revokedIDs)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	gotReaped := len(revokedIDs)
	mu.Unlock()
	if gotReaped == 0 {
		t.Fatal("CR-03 FAILURE: periodic reaper did not fire OnRevoke for expired active user")
	}

	// Even when already expired, explicit SetEnabled(false) MUST still fire OnRevoke while ActiveSessions > 0!
	mu.Lock()
	revokedIDs = nil
	mu.Unlock()
	if _, err := st.SetEnabled("alice-exp", false); err != nil {
		t.Fatalf("SetEnabled(false) on expired user: %v", err)
	}
	mu.Lock()
	gotAfterDisable := len(revokedIDs)
	mu.Unlock()
	if gotAfterDisable == 0 {
		t.Fatal("CR-03 FAILURE: SetEnabled(false) skipped OnRevoke for expired user with active session")
	}

	// Explicit DeleteUser on expired disabled user with active session MUST fire OnRevoke!
	mu.Lock()
	revokedIDs = nil
	mu.Unlock()
	if _, err := st.DeleteUser("alice-exp"); err != nil {
		t.Fatalf("DeleteUser on expired user: %v", err)
	}
	mu.Lock()
	gotAfterDelete := len(revokedIDs)
	mu.Unlock()
	if gotAfterDelete == 0 {
		t.Fatal("CR-03 FAILURE: DeleteUser skipped OnRevoke for expired user with active session")
	}

	// TrafficLimit quota breach triggers OnRevoke via ReapExpired()
	bobID, _ := GenerateUserID()
	bobSec, _ := GenerateUserSecret()
	if err := st.ReplaceRecords([]Record{{
		ID:           formatHex8(bobID),
		Secret:       bobSec,
		Label:        "bob-quota",
		Enabled:      true,
		CreatedAt:    time.Now().Unix(),
		TrafficLimit: 1000,
	}}); err != nil {
		t.Fatal(err)
	}
	if !st.TryAcquireSession(bobID) {
		t.Fatal("bob acquire failed")
	}
	mu.Lock()
	revokedIDs = nil
	mu.Unlock()
	st.RecordTraffic(bobID, 600, 500) // 1100 >= 1000 quota!
	if _, ok := st.LookupSecret(bobID); ok {
		t.Fatal("over-quota bob should fail LookupSecret")
	}
	st.ReapExpired()
	mu.Lock()
	gotQuotaRevoke := len(revokedIDs)
	mu.Unlock()
	if gotQuotaRevoke == 0 {
		t.Fatal("CR-03 FAILURE: over-quota user did not trigger OnRevoke on ReapExpired")
	}

	// StopWatch() cleanly halts reaper & watcher without hanging
	if err := st.StopWatch(); err != nil {
		t.Fatalf("StopWatch: %v", err)
	}
}

// TestCR06SharedCountersSurviveConcurrentSnapshotReloads verifies heap-allocated *userCounters
// never drop TryAcquireSession/ReleaseSession/RecordTraffic deltas across concurrent reloads.
func TestCR06SharedCountersSurviveConcurrentSnapshotReloads(t *testing.T) {
	uid, _ := GenerateUserID()
	sec, _ := GenerateUserSecret()
	rec := Record{
		ID:        formatHex8(uid),
		Secret:    sec,
		Label:     "alice-race",
		Enabled:   true,
		CreatedAt: time.Now().Unix(),
		MaxConns:  1000,
	}
	st, err := NewMemoryStore([]Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const workers = 4
	const iters = 200
	var wg sync.WaitGroup
	// Background hot-reloader continuously swapping snapshots!
	stopReload := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReload:
				return
			default:
				_ = st.ReplaceRecords([]Record{rec})
			}
		}
	}()

	var workerWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for i := 0; i < iters; i++ {
				if !st.TryAcquireSession(uid) {
					t.Errorf("TryAcquireSession unexpectedly failed")
					return
				}
				st.RecordTraffic(uid, 10, 20)
				st.ReleaseSession(uid)
			}
		}()
	}
	workerWG.Wait()
	close(stopReload)
	wg.Wait()

	stats := st.ListStats()
	if len(stats) != 1 {
		t.Fatalf("expected 1 stat entry, got %d", len(stats))
	}
	if stats[0].ActiveSessions != 0 {
		t.Fatalf("CR-06 FAILURE: ActiveSessions drifted to %d across snapshot swaps (want 0)", stats[0].ActiveSessions)
	}
	wantTx := int64(workers * iters * 10)
	wantRx := int64(workers * iters * 20)
	if stats[0].TxBytes != wantTx || stats[0].RxBytes != wantRx {
		t.Fatalf("CR-06 FAILURE: lost traffic deltas across snapshot swaps: got tx=%d rx=%d, want tx=%d rx=%d",
			stats[0].TxBytes, stats[0].RxBytes, wantTx, wantRx)
	}
}

// TestCR07LookupSecretDoesNotMutateLastSeenUntilTouchLastSeen verifies pre-auth LookupSecret
// never mutates LastSeenUnix, while post-auth TouchLastSeen updates it cleanly.
func TestCR07LookupSecretDoesNotMutateLastSeenUntilTouchLastSeen(t *testing.T) {
	uid, _ := GenerateUserID()
	sec, _ := GenerateUserSecret()
	st, err := NewMemoryStore([]Record{{
		ID:        formatHex8(uid),
		Secret:    sec,
		Label:     "alice-ct",
		Enabled:   true,
		CreatedAt: time.Now().Unix(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if gotSec, ok := st.LookupSecret(uid); !ok || gotSec != sec {
		t.Fatalf("LookupSecret failed")
	}
	if st.ListStats()[0].LastSeenUnix != 0 {
		t.Fatalf("CR-07 FAILURE: pre-auth LookupSecret mutated LastSeenUnix=%d", st.ListStats()[0].LastSeenUnix)
	}
	st.TouchLastSeen(uid)
	if st.ListStats()[0].LastSeenUnix == 0 {
		t.Fatal("CR-07 FAILURE: post-auth TouchLastSeen did not update LastSeenUnix")
	}
}

// TestCR16MalformedJSONAndAddUserExternalRevoke verifies:
//   1. Corrupted users.json returns a parse error on AddUser instead of silently overwriting operator data.
//   2. AddUser fires OnRevoke strictly outside s.mu when an external edit removed/disabled an existing user.
func TestCR16MalformedJSONAndAddUserExternalRevoke(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	st, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	alice, err := st.AddUser("alice", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	aliceID, _ := ParseUserID(alice.ID)

	var revokedAlice atomic.Bool
	st.OnRevoke(func(uid [8]byte) {
		// Calling Count() / Lookup inside callback proves s.mu is NOT held!
		_ = st.Count()
		if uid == aliceID {
			revokedAlice.Store(true)
		}
	})

	// Externally overwrite users.json removing alice, then call AddUser("bob") -> must fire OnRevoke(alice)!
	if err := os.WriteFile(path, []byte(`{"version":1,"users":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("bob", 0, 0); err != nil {
		t.Fatalf("AddUser bob: %v", err)
	}
	if !revokedAlice.Load() {
		t.Fatal("CR-03 FAILURE: AddUser dropped OnRevoke for externally removed user alice")
	}

	// Now corrupt users.json -> AddUser MUST return parse error and preserve corrupted file untouched!
	corrupt := []byte(`{"version":1, "users": [ BROKEN JSON`)
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("charlie", 0, 0); err == nil {
		t.Fatal("CR-16 FAILURE: AddUser silently overwrote corrupted users.json!")
	}
	afterRaw, err := os.ReadFile(path)
	if err != nil || string(afterRaw) != string(corrupt) {
		t.Fatalf("CR-16 FAILURE: corrupted users.json was modified on parse failure")
	}
}

// TestR2CR07SecretRotationPreservesFutureExpiryReap verifies rotating a still-active user's
// secret does NOT set revokedNotified=true on shared *userCounters, so future expiry/quota
// ReapExpired() sweeps still fire even when ActiveSessions == 0 (e.g. ZTB bridge).
func TestR2CR07SecretRotationPreservesFutureExpiryReap(t *testing.T) {
	uid, _ := GenerateUserID()
	sec1, _ := GenerateUserSecret()
	sec2, _ := GenerateUserSecret()
	exp := time.Now().Unix() + 1

	st, err := NewMemoryStore([]Record{{
		ID:        formatHex8(uid),
		Secret:    sec1,
		Label:     "alice-rot",
		Enabled:   true,
		CreatedAt: time.Now().Unix(),
		ExpiresAt: exp,
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var kicks atomic.Int32
	unsub := st.OnRevoke(func(id [8]byte) {
		if id == uid {
			kicks.Add(1)
		}
	})
	defer unsub()

	// Rotate alice's secret while still active (ActiveSessions == 0!).
	if err := st.ReplaceRecords([]Record{{
		ID:        formatHex8(uid),
		Secret:    sec2,
		Label:     "alice-rot",
		Enabled:   true,
		CreatedAt: time.Now().Unix(),
		ExpiresAt: exp,
	}}); err != nil {
		t.Fatal(err)
	}
	if kicks.Load() != 1 {
		t.Fatalf("expected 1 revoke kick on secret rotation, got %d", kicks.Load())
	}

	// Wait for alice's ExpiresAt to pass, then ReapExpired() MUST fire a 2nd kick!
	time.Sleep(1200 * time.Millisecond)
	reaped := st.ReapExpired()
	if len(reaped) != 1 || reaped[0] != uid || kicks.Load() != 2 {
		t.Fatalf("R2-CR-07 FAILURE: expiry ReapExpired suppressed after secret rotation! reaped=%v kicks=%d", reaped, kicks.Load())
	}
}

// TestR2CR08ConcurrentReloadAndRevocationNoResurrection verifies Reload() + FindRecord() +
// SetEnabled()/AddUser() serialize cleanly under s.mu + OS advisory file lock (with Windows
// FILE_SHARE_DELETE) so revocations never fail with sharing violations or get resurrected!
func TestR2CR08ConcurrentReloadAndRevocationNoResurrection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	st, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	alice, err := st.AddUser("alice-lock", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	aliceID, _ := ParseUserID(alice.ID)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var errCnt atomic.Int32
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if err := st.Reload(); err != nil {
						errCnt.Add(1)
					}
					if _, _, err := st.FindRecord("alice-lock"); err != nil {
						errCnt.Add(1)
					}
				}
			}
		}()
	}

	for i := 0; i < 15; i++ {
		if _, err := st.SetEnabled("alice-lock", i%2 == 0); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("R2-CR-08 FAILURE: SetEnabled iter %d failed under concurrent Reload: %v", i, err)
		}
	}
	// Final state: disabled/revoked!
	if _, err := st.SetEnabled("alice-lock", false); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("R2-CR-08 FAILURE: final SetEnabled(false) failed: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	close(stop)
	wg.Wait()

	if errCnt.Load() != 0 {
		t.Fatalf("R2-CR-08 FAILURE: %d Reload/FindRecord errors under concurrency", errCnt.Load())
	}
	if st.IsUserActive(aliceID) {
		t.Fatal("R2-CR-08 FAILURE: revoked user alice was resurrected by stale Reload() snapshot!")
	}
}

// TestR2CR10StopWatchWaitGroupRaceAndOnRevokeUnsubscribe verifies concurrent StopWatch /
// StartWatch / StartExpiryReaper / OnRevoke never race on sync.WaitGroup, and OnRevoke
// unsubscribe cleanly removes the callback and stops an auto-started reaper.
func TestR2CR10StopWatchWaitGroupRaceAndOnRevokeUnsubscribe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	st, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Concurrent lifecycle hammer under -race (previously panicked on wg.Add vs wg.Wait!)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				switch (id + i) % 4 {
				case 0:
					_ = st.StartWatch(nil)
				case 1:
					_ = st.StopWatch()
				case 2:
					st.StartExpiryReaper(25 * time.Millisecond)
				case 3:
					unsub := st.OnRevoke(func([8]byte) {})
					unsub()
				}
			}
		}(g)
	}
	wg.Wait()
	_ = st.StopWatch()

	// 2. Non-owned store OnRevoke unsubscribe removes callback AND stops auto-started reaper!
	st2, err := NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	var called atomic.Int32
	unsub := st2.OnRevoke(func([8]byte) { called.Add(1) })
	st2.mu.Lock()
	runningBefore := st2.reaperRunning
	cbBefore := len(st2.onRevoke)
	st2.mu.Unlock()
	if !runningBefore || cbBefore != 1 {
		t.Fatalf("expected auto-started reaper & 1 cb, got running=%v cbs=%d", runningBefore, cbBefore)
	}
	unsub()
	unsub() // idempotent
	st2.mu.Lock()
	runningAfter := st2.reaperRunning
	cbAfter := len(st2.onRevoke)
	st2.mu.Unlock()
	if runningAfter || cbAfter != 0 {
		t.Fatalf("R2-CR-10 FAILURE: unsubscribe leaked reaper/callback: running=%v cbs=%d", runningAfter, cbAfter)
	}
}
