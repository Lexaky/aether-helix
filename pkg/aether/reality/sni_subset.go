package reality

import (
	"encoding/binary"
	"net"
	"strings"

	"lukechampine.com/blake3"
)

// =============================================================================
// Stage 5 (R7 — Block-A-Mole, arXiv:2606.08886):
// Per-User / Per-Epoch k-Anonymous SNI Subset Rotation
//
// Replaces a single globally identical 28-SNI order (where compromising 1 user
// reveals 100% of the SNI pool immediately) with deterministic per-user,
// per-epoch k-anonymous subsets (k >= MinUserSNISubsetSize = 8) keyed via
// BLAKE3(domain, userID, epoch):
//   - Privacy (k-anonymity): subsetSize is floored at MinUserSNISubsetSize (8)
//     whenever len(pool) >= 8, so every SNI is shared by a large anonymity set
//     of users (~N * k / |pool|) and no single SNI fingerprints an individual user.
//   - Enumeration resilience: a censor compromising 1 user learns only 8/28
//     (28.6%) of the active pool in that epoch; honest users retain >= 5-6
//     unblocked SNIs in their own subset and automatically fall back to the
//     remaining pool if their primary subset ever exhausts.
//   - Epoch rotation: advancing SignedServerStatement.Epoch rotates every
//     user's k-subset deterministically across the pool without extra signaling.
// =============================================================================

const (
	// MinUserSNISubsetSize enforces k-anonymity floor (k >= 8 SNIs per user/epoch).
	MinUserSNISubsetSize = 8
	// DefaultUserSNISubsetSize is the default per-user/per-epoch SNI subset size (8 of 28).
	DefaultUserSNISubsetSize = 8
)

// NormalizeSNIPool strips optional :port suffixes, trims whitespace, drops IPs/empty entries,
// and deduplicates case-insensitively while preserving the original input order.
func NormalizeSNIPool(rawPool []string) []string {
	out := make([]string, 0, len(rawPool))
	seen := make(map[string]struct{}, len(rawPool))
	for _, raw := range rawPool {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			s = h
		}
		low := strings.ToLower(s)
		if low == "" || net.ParseIP(low) != nil {
			continue
		}
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, s)
	}
	return out
}

// permutedSNIPool returns a deterministic BLAKE3-keyed Fisher-Yates permutation of `norm`
// bound to (userID, epoch). Callers MUST pass an already normalized, deduplicated slice.
func permutedSNIPool(norm []string, userID [8]byte, epoch uint64) []string {
	n := len(norm)
	out := append([]string(nil), norm...)
	if n <= 1 || userID == ([8]byte{}) {
		return out
	}

	// Derive a deterministic 32-byte permutation key for (userID, epoch).
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("helix-r7-sni-subset-v826"))
	_, _ = h.Write(userID[:])
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	_, _ = h.Write(epBuf[:])
	var permKey [32]byte
	copy(permKey[:], h.Sum(nil))

	// Deterministic unbiased Fisher-Yates shuffle using keyed BLAKE3 counter stream.
	var ctrBuf [4]byte
	for i := n - 1; i > 0; i-- {
		binary.BigEndian.PutUint32(ctrBuf[:], uint32(i))
		kh := blake3.New(32, permKey[:])
		_, _ = kh.Write(ctrBuf[:])
		digest := kh.Sum(nil)
		// Rejection-free 64-bit modulo over tiny n (<= 256) has bias < 2^-56.
		r := binary.BigEndian.Uint64(digest[:8])
		j := int(r % uint64(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// DeriveUserSNISubset returns a deterministic k-anonymous subset of SNI hostnames from `pool`
// for `(userID, epoch)`. Enforces `subsetSize >= MinUserSNISubsetSize` (8) when `len(pool) >= 8`
// so no individual user can be fingerprinted by a uniquely narrow SNI list.
// For zero userID (legacy single-PSK mode), returns the full normalized pool unchanged.
func DeriveUserSNISubset(pool []string, userID [8]byte, epoch uint64, subsetSize int) []string {
	norm := NormalizeSNIPool(pool)
	if len(norm) == 0 || userID == ([8]byte{}) {
		return norm
	}
	if subsetSize < MinUserSNISubsetSize {
		subsetSize = MinUserSNISubsetSize
	}
	if subsetSize >= len(norm) {
		return permutedSNIPool(norm, userID, epoch)
	}
	perm := permutedSNIPool(norm, userID, epoch)
	return perm[:subsetSize]
}

// OrderUserSNIsWithFallback returns the full normalized pool ordered with the user's
// `(userID, epoch)` k-anonymous subset FIRST, followed by the remaining SNIs in deterministic
// fallback order. Guarantees both Block-A-Mole containment during normal operation AND
// uninterrupted fallback if the primary subset is ever exhausted.
func OrderUserSNIsWithFallback(pool []string, userID [8]byte, epoch uint64, subsetSize int) []string {
	norm := NormalizeSNIPool(pool)
	if len(norm) <= 1 || userID == ([8]byte{}) {
		return norm
	}
	if subsetSize < MinUserSNISubsetSize {
		subsetSize = MinUserSNISubsetSize
	}
	// permutedSNIPool already places the exact k-subset at [:subsetSize] and the
	// deterministic user-shuffled fallback tail at [subsetSize:] with zero duplicates!
	return permutedSNIPool(norm, userID, epoch)
}

func deriveR7SubsetKey(serverSeed []byte) [32]byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("helix-r7-sni-key-v1"))
	_, _ = h.Write(serverSeed)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

// permutedSNIPoolKeyed returns a server-secret-keyed BLAKE3 Fisher-Yates permutation of `norm`
// bound to (serverSeed, userID, epoch), preventing offline multi-epoch prediction by compromised
// clients (RL-02). When serverSeed is empty, falls back to unkeyed permutedSNIPool.
func permutedSNIPoolKeyed(serverSeed []byte, norm []string, userID [8]byte, epoch uint64) []string {
	n := len(norm)
	out := append([]string(nil), norm...)
	if n <= 1 || userID == ([8]byte{}) {
		return out
	}
	if len(serverSeed) == 0 {
		return permutedSNIPool(norm, userID, epoch)
	}

	subsetKey := deriveR7SubsetKey(serverSeed)
	defer clear(subsetKey[:])

	h := blake3.New(32, subsetKey[:])
	_, _ = h.Write([]byte("helix-r7-sni-subset-keyed-v1"))
	_, _ = h.Write(userID[:])
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	_, _ = h.Write(epBuf[:])
	var permKey [32]byte
	copy(permKey[:], h.Sum(nil))
	defer clear(permKey[:])

	var ctrBuf [4]byte
	for i := n - 1; i > 0; i-- {
		binary.BigEndian.PutUint32(ctrBuf[:], uint32(i))
		kh := blake3.New(32, permKey[:])
		_, _ = kh.Write(ctrBuf[:])
		digest := kh.Sum(nil)
		r := binary.BigEndian.Uint64(digest[:8])
		j := int(r % uint64(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// DeriveUserSNISubsetKeyed returns a server-secret-keyed k-anonymous subset of SNI hostnames
// from `pool` for `(serverSeed, userID, epoch)` (RL-02). Enforces the `k >= MinUserSNISubsetSize`
// (8) floor whenever `len(pool) >= 8`, and prevents compromised clients from predicting subsets
// for other users or future epochs.
func DeriveUserSNISubsetKeyed(serverSeed []byte, userID [8]byte, epoch uint64, pool []string, k int) []string {
	norm := NormalizeSNIPool(pool)
	if len(norm) == 0 || userID == ([8]byte{}) {
		return norm
	}
	if k < MinUserSNISubsetSize {
		k = MinUserSNISubsetSize
	}
	perm := permutedSNIPoolKeyed(serverSeed, norm, userID, epoch)
	if k >= len(perm) {
		return perm
	}
	return perm[:k]
}

// OrderUserSNIsWithFallbackKeyed returns the full normalized pool ordered with the keyed
// `(serverSeed, userID, epoch)` k-anonymous subset first, followed by deterministic fallback tail.
func OrderUserSNIsWithFallbackKeyed(serverSeed []byte, userID [8]byte, epoch uint64, pool []string, k int) []string {
	norm := NormalizeSNIPool(pool)
	if len(norm) <= 1 || userID == ([8]byte{}) {
		return norm
	}
	if k < MinUserSNISubsetSize {
		k = MinUserSNISubsetSize
	}
	return permutedSNIPoolKeyed(serverSeed, norm, userID, epoch)
}

// IsSNIAllowedForUserKeyed checks whether `sni` is in `userID`'s keyed k-subset for `epoch`
// (and optionally `epoch-1` when `gracePrevEpoch` is true and `epoch > 0`).
func IsSNIAllowedForUserKeyed(serverSeed []byte, userID [8]byte, epoch uint64, gracePrevEpoch bool, pool []string, k int, sni string) bool {
	target := strings.ToLower(strings.TrimSpace(sni))
	if target == "" {
		return false
	}
	if userID == ([8]byte{}) {
		for _, cand := range NormalizeSNIPool(pool) {
			if strings.ToLower(cand) == target {
				return true
			}
		}
		return false
	}
	for _, cand := range DeriveUserSNISubsetKeyed(serverSeed, userID, epoch, pool, k) {
		if strings.ToLower(cand) == target {
			return true
		}
	}
	if gracePrevEpoch && epoch > 0 {
		for _, cand := range DeriveUserSNISubsetKeyed(serverSeed, userID, epoch-1, pool, k) {
			if strings.ToLower(cand) == target {
				return true
			}
		}
	}
	return false
}

// NewKeyedUserSNIValidator constructs a ListenerOptions.UserSNIValidator enforcing keyed R7
// per-user SNI subset membership (optionally accepting epoch-1 during rotation grace, RL-02).
func NewKeyedUserSNIValidator(serverSeed []byte, pool []string, k int, epochFn func() uint64, gracePrevEpoch bool) func(userID [8]byte, sni string) bool {
	seedCopy := append([]byte(nil), serverSeed...)
	normPool := NormalizeSNIPool(pool)
	if k < MinUserSNISubsetSize {
		k = MinUserSNISubsetSize
	}
	return func(userID [8]byte, sni string) bool {
		var ep uint64 = 1
		if epochFn != nil {
			ep = epochFn()
		}
		return IsSNIAllowedForUserKeyed(seedCopy, userID, ep, gracePrevEpoch, normPool, k, sni)
	}
}
