package users

import (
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
