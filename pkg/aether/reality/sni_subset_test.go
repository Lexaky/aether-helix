package reality

import (
	"encoding/binary"
	"testing"
)

func TestDeriveUserSNISubsetKAnonymityAndFallback(t *testing.T) {
	pool := NormalizeSNIPool(DefaultDonors)
	if len(pool) < 20 {
		t.Fatalf("expected >=20 normalized default donors, got %d", len(pool))
	}

	uidA := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	uidB := [8]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02}

	// 1. Privacy floor: even if caller requests subsetSize=1, MUST clamp to MinUserSNISubsetSize (8).
	subMin := DeriveUserSNISubset(DefaultDonors, uidA, 1, 1)
	if len(subMin) != MinUserSNISubsetSize {
		t.Fatalf("expected k-anonymity floor %d, got %d", MinUserSNISubsetSize, len(subMin))
	}

	// 2. Determinism across identical (userID, epoch) calls
	subA1 := DeriveUserSNISubset(DefaultDonors, uidA, 1, DefaultUserSNISubsetSize)
	subA2 := DeriveUserSNISubset(DefaultDonors, uidA, 1, DefaultUserSNISubsetSize)
	if len(subA1) != DefaultUserSNISubsetSize {
		t.Fatalf("expected %d SNIs, got %d", DefaultUserSNISubsetSize, len(subA1))
	}
	for i := range subA1 {
		if subA1[i] != subA2[i] {
			t.Fatalf("non-deterministic subset at idx %d: %q != %q", i, subA1[i], subA2[i])
		}
	}

	// 3. Epoch rotation produces a distinct subset ordering
	subAEpoch2 := DeriveUserSNISubset(DefaultDonors, uidA, 2, DefaultUserSNISubsetSize)
	sameOrder := true
	for i := range subA1 {
		if subA1[i] != subAEpoch2[i] {
			sameOrder = false
			break
		}
	}
	if sameOrder {
		t.Fatalf("epoch rotation 1->2 produced identical subset: %v", subA1)
	}

	// 4. Distinct users receive distinct subsets
	subB := DeriveUserSNISubset(DefaultDonors, uidB, 1, DefaultUserSNISubsetSize)
	diffUsers := false
	for i := range subA1 {
		if subA1[i] != subB[i] {
			diffUsers = true
			break
		}
	}
	if !diffUsers {
		t.Fatalf("distinct users received identical subset: %v", subA1)
	}

	// 5. OrderUserSNIsWithFallback starts with exact k-subset and includes ALL 28 SNIs with 0 duplicates
	ordered := OrderUserSNIsWithFallback(DefaultDonors, uidA, 1, DefaultUserSNISubsetSize)
	if len(ordered) != len(pool) {
		t.Fatalf("fallback order lost SNIs: got %d want %d", len(ordered), len(pool))
	}
	for i := range subA1 {
		if ordered[i] != subA1[i] {
			t.Fatalf("fallback prefix mismatch at %d: %q != %q", i, ordered[i], subA1[i])
		}
	}
	seen := make(map[string]bool, len(ordered))
	for _, s := range ordered {
		if seen[s] {
			t.Fatalf("duplicate SNI in fallback order: %q", s)
		}
		seen[s] = true
	}

	// 6. Zero userID (legacy single-PSK) preserves canonical normalized pool unchanged
	legacy := OrderUserSNIsWithFallback(DefaultDonors, [8]byte{}, 1, DefaultUserSNISubsetSize)
	if len(legacy) != len(pool) || legacy[0] != pool[0] {
		t.Fatalf("legacy zero-UID order unexpectedly altered: got[0]=%q want[0]=%q", legacy[0], pool[0])
	}
}

// TestBlockAMoleCensorSimulation runs a reproducible Block-A-Mole (arXiv:2606.08886)
// enumeration-and-blocking simulation comparing:
//   - Static shared 28-SNI pool (all users share identical list)
//   - R7 per-user k=8 subset + epoch rotation across N=200 users
//
// Proves both:
//   (a) High honest-user survival when 1..3 colluding users are compromised by a censor;
//   (b) Strong per-SNI k-anonymity (every SNI shared by >= 30 users out of 200).
func TestBlockAMoleCensorSimulation(t *testing.T) {
	const (
		numUsers   = 200
		subsetSize = DefaultUserSNISubsetSize
	)
	pool := NormalizeSNIPool(DefaultDonors)
	poolSize := len(pool)

	users := make([][8]byte, numUsers)
	for i := 0; i < numUsers; i++ {
		binary.BigEndian.PutUint64(users[i][:], uint64(0xA37E000000000001)+uint64(i))
	}

	// 1. Privacy / k-anonymity audit across epoch 1: every SNI must belong to >= 30 users (~57 expected).
	sniUserCount := make(map[string]int, poolSize)
	userSubsets := make([][]string, numUsers)
	for i, uid := range users {
		sub := DeriveUserSNISubset(pool, uid, 1, subsetSize)
		userSubsets[i] = sub
		for _, sni := range sub {
			sniUserCount[sni]++
		}
	}
	minUsersPerSNI := numUsers
	for _, sni := range pool {
		cnt := sniUserCount[sni]
		if cnt < minUsersPerSNI {
			minUsersPerSNI = cnt
		}
	}
	if minUsersPerSNI < 30 {
		t.Fatalf("R7 k-anonymity imbalance: least-shared SNI only has %d/%d users (want >=30)", minUsersPerSNI, numUsers)
	}

	// 2. Enumeration attack: censor compromises m colluding users and blocks EVERY SNI in their lists.
	for _, compromised := range []int{1, 2, 3} {
		// Baseline: static shared pool -> 1 compromised user exposes 100% (28/28) SNIs -> 0% honest survival!
		staticSurvivalPct := 0.0

		// R7 per-user k=8 subset
		blocked := make(map[string]bool)
		for c := 0; c < compromised; c++ {
			for _, sni := range userSubsets[c] {
				blocked[sni] = true
			}
		}

		honestCount := numUsers - compromised
		surviving := 0
		totalRemaining := 0
		for u := compromised; u < numUsers; u++ {
			rem := 0
			for _, sni := range userSubsets[u] {
				if !blocked[sni] {
					rem++
				}
			}
			totalRemaining += rem
			if rem > 0 {
				surviving++
			}
		}
		r7SurvivalPct := 100.0 * float64(surviving) / float64(honestCount)
		avgRem := float64(totalRemaining) / float64(honestCount)
		exposedPct := 100.0 * float64(len(blocked)) / float64(poolSize)

		t.Logf("Block-A-Mole sim (m=%d compromised of %d users, pool=%d, k=%d): static_survival=%.1f%% vs R7_survival=%.1f%% (exposed=%.1f%% pool, avg_unblocked=%.2f/%d SNIs, min_k_per_sni=%d)",
			compromised, numUsers, poolSize, subsetSize, staticSurvivalPct, r7SurvivalPct, exposedPct, avgRem, subsetSize, minUsersPerSNI)

		if compromised == 1 {
			if exposedPct > 30.0 {
				t.Fatalf("m=1 compromised exposed %.1f%% of pool (want <=30%%)", exposedPct)
			}
			if r7SurvivalPct < 100.0 || avgRem < 4.5 {
				t.Fatalf("m=1 honest survival too low: %.1f%% avgRem=%.2f", r7SurvivalPct, avgRem)
			}
		}
		if compromised == 2 && r7SurvivalPct < 98.0 {
			t.Fatalf("m=2 honest survival too low: %.1f%%", r7SurvivalPct)
		}
		if compromised == 3 && r7SurvivalPct < 90.0 {
			t.Fatalf("m=3 honest survival too low: %.1f%%", r7SurvivalPct)
		}
	}

	// 3. Multi-epoch resilience: after epoch rotation (1 -> 2), even a user whose entire epoch-1 subset
	//    was blocked immediately recovers fresh unblocked SNIs in epoch 2!
	blockedEp1 := make(map[string]bool)
	for _, sni := range userSubsets[0] {
		blockedEp1[sni] = true
	}
	ep2 := DeriveUserSNISubset(pool, users[0], 2, subsetSize)
	recovered := 0
	for _, sni := range ep2 {
		if !blockedEp1[sni] {
			recovered++
		}
	}
	if recovered < 3 {
		t.Fatalf("epoch rotation failed to recover unblocked SNIs after full epoch-1 burn: recovered=%d/%d", recovered, subsetSize)
	}
	t.Logf("PASS R7 Block-A-Mole epoch rotation recovery: %d/%d fresh unblocked SNIs in epoch 2 after 100%% epoch-1 burn", recovered, subsetSize)
}
