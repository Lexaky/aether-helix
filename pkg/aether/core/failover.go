package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/observatory"
)

// =============================================================================
// Phase B: Event-Driven Lazy Observatory & Tiered Multi-Server Failover Manager
//
// Design advantages over Xray burstObservatory:
//   - ZERO periodic 20-second background beacons while the active node is healthy
//     (eliminates periodic DPI probe beacons and saves Android battery).
//   - Passive CUSUM + Beta-Binomial BOCPD change-point detection on live dials/stalls.
//   - Strict tier escalation on degradation/network change:
//       Stage 1 (direct EU pool) -> Stage 2 (CDN / XHTTP) -> Stage 3 (RU ZTB v2 Bridge)
//     racing candidates within a tier with randomized micro-jitter and picking lowest RTT.
//   - Hysteresis primary recovery: exponential backoff (2m -> 5m -> 15m) before testing Stage 1
//     again when running on Stage 2/3, preventing route flapping.
// =============================================================================

const (
	defaultBurstProbeTimeout = 3 * time.Second
	defaultBaseCooldown      = 5 * time.Second
	defaultMaxCooldown       = 2 * time.Minute
	defaultRecoveryBase      = 2 * time.Minute
	defaultRecoveryMax       = 15 * time.Minute
)

type endpointState struct {
	ep               EndpointConfig
	ewmaRTTMs        float64
	consecutiveFails int
	cooldownUntil    time.Time
	lastOKAt         time.Time
	cusum            *observatory.CUSUMDetector
	bocpd            *observatory.BOCPDDetector
}

// FailoverManager coordinates tiered multi-server selection, passive CUSUM/BOCPD health tracking,
// event-driven burst probing, and hysteresis recovery back to Stage 1.
type FailoverManager struct {
	manifestApplyMu   sync.Mutex // CO-03: serializes ApplySignedManifest verify+commit to eliminate TOCTOU races
	mu                sync.Mutex
	baseCfg           Config
	nodes             []*endpointState
	activeIdx         int
	probeTimeout      time.Duration
	recoveryInterval  time.Duration
	lastRecoveryTry   time.Time
	switchCount       int64
	manifestSignerPub    ed25519.PublicKey
	manifestEpoch        uint64
	manifestLastHash     [32]byte
	manifestHasHash      bool
	manifestChainStrict  bool
	manifestWitnessPubs  []ed25519.PublicKey
	manifestMinWitnesses int
	manifestAltSNIs       []string
	manifestAnonPQEpoch   uint64
	manifestAnonPQEK      []byte
	manifestAnonPQWire    bool
	manifestNextStaticPub []byte
	manifestNextKeyGrace  int64
	manifestLatestVersion string
	manifestReleaseURL    string
	manifestDirectUDPHost string
}

// NewFailoverManager creates a tiered FailoverManager from cfg.NormalizedEndpoints().
func NewFailoverManager(cfg Config) *FailoverManager {
	eps := cfg.NormalizedEndpoints()
	nodes := make([]*endpointState, 0, len(eps))
	for _, ep := range eps {
		cu, _ := observatory.NewCUSUMDetector(observatory.DefaultCUSUMConfig())
		bo, _ := observatory.NewBOCPDDetector(observatory.DefaultBOCPDConfig())
		nodes = append(nodes, &endpointState{
			ep:    ep,
			cusum: cu,
			bocpd: bo,
		})
	}
	return &FailoverManager{
		baseCfg:          cfg,
		nodes:            nodes,
		activeIdx:        0,
		probeTimeout:     defaultBurstProbeTimeout,
		recoveryInterval: defaultRecoveryBase,
	}
}

// Count returns the total number of configured endpoints.
func (fm *FailoverManager) Count() int {
	if fm == nil {
		return 0
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return len(fm.nodes)
}

// SwitchCount returns how many endpoint failovers have occurred.
func (fm *FailoverManager) SwitchCount() int64 {
	if fm == nil {
		return 0
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return fm.switchCount
}

// Active returns the currently selected endpoint index and config.
func (fm *FailoverManager) Active() (int, EndpointConfig) {
	if fm == nil {
		return 0, EndpointConfig{}
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if len(fm.nodes) == 0 {
		return 0, EndpointConfig{}
	}
	return fm.activeIdx, fm.nodes[fm.activeIdx].ep
}

// EndpointAt returns the EndpointConfig at idx if in range.
func (fm *FailoverManager) EndpointAt(idx int) (EndpointConfig, bool) {
	if fm == nil {
		return EndpointConfig{}, false
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if idx < 0 || idx >= len(fm.nodes) {
		return EndpointConfig{}, false
	}
	return fm.nodes[idx].ep, true
}

// SetActive switches the active endpoint index (tracking failover count and resetting recovery hysteresis).
func (fm *FailoverManager) SetActive(idx int) (changed bool, sameExit bool) {
	if fm == nil {
		return false, false
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if idx < 0 || idx >= len(fm.nodes) || idx == fm.activeIdx {
		return false, true
	}
	prevExit := fm.nodes[fm.activeIdx].ep.EffectiveExitStaticPub(fm.baseCfg)
	nextExit := fm.nodes[idx].ep.EffectiveExitStaticPub(fm.baseCfg)
	sameExit = prevExit != "" && prevExit == nextExit
	fm.activeIdx = idx
	fm.switchCount++
	if TierRank(fm.nodes[idx].ep.Tier) == 1 {
		fm.recoveryInterval = defaultRecoveryBase
	} else {
		fm.lastRecoveryTry = time.Now()
	}
	return true, sameExit
}

// ResetCooldowns clears all endpoint cooldowns (e.g., on physical network change Wi-Fi <-> LTE).
func (fm *FailoverManager) ResetCooldowns() {
	if fm == nil {
		return
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	for _, n := range fm.nodes {
		n.cooldownUntil = time.Time{}
		n.consecutiveFails = 0
	}
	fm.recoveryInterval = defaultRecoveryBase
}

// RecordOutcome passively feeds a live dial or stream health observation into CUSUM + BOCPD
// (zero extra probe packets!) and returns true if failover should be triggered.
func (fm *FailoverManager) RecordOutcome(idx int, ok bool, rttMs float64) bool {
	if fm == nil {
		return false
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if idx < 0 || idx >= len(fm.nodes) {
		return false
	}
	n := fm.nodes[idx]
	now := time.Now()
	if ok {
		n.consecutiveFails = 0
		n.cooldownUntil = time.Time{}
		n.lastOKAt = now
		if rttMs > 0 {
			if n.ewmaRTTMs == 0 {
				n.ewmaRTTMs = rttMs
			} else {
				n.ewmaRTTMs = 0.75*n.ewmaRTTMs + 0.25*rttMs
			}
		}
		if n.cusum != nil {
			_ = n.cusum.Update(true)
		}
		if n.bocpd != nil {
			_ = n.bocpd.Update(true)
		}
		return false
	}

	n.consecutiveFails++
	cd := defaultBaseCooldown << min(n.consecutiveFails-1, 5)
	if cd > defaultMaxCooldown {
		cd = defaultMaxCooldown
	}
	n.cooldownUntil = now.Add(cd)

	alarm := n.consecutiveFails >= 2
	if n.cusum != nil {
		if cu := n.cusum.Update(false); cu.DownwardAlarm {
			alarm = true
		}
	}
	if n.bocpd != nil {
		if bu := n.bocpd.Update(false); bu.DownwardAlarm {
			alarm = true
		}
	}
	return alarm && len(fm.nodes) > 1
}

// ShouldTryPrimaryRecovery reports whether enough hysteresis backoff has elapsed while running
// on Stage 2 (CDN) or Stage 3 (RU-Bridge) to lazily test Stage 1 recovery.
func (fm *FailoverManager) ShouldTryPrimaryRecovery(now time.Time) bool {
	if fm == nil {
		return false
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if len(fm.nodes) <= 1 || TierRank(fm.nodes[fm.activeIdx].ep.Tier) == 1 {
		return false
	}
	if fm.lastRecoveryTry.IsZero() {
		fm.lastRecoveryTry = now
		return false
	}
	if now.Sub(fm.lastRecoveryTry) < fm.recoveryInterval {
		return false
	}
	fm.lastRecoveryTry = now
	next := fm.recoveryInterval * 2
	if next > defaultRecoveryMax {
		next = defaultRecoveryMax
	}
	fm.recoveryInterval = next
	return true
}

// SameExitAlternate returns the best non-cooled alternate endpoint that terminates at the exact
// same ExitStaticPub as the currently active endpoint (e.g., Direct EU -> RU-Bridge to same EU Exit),
// enabling zero-drop Conflux leg attachment!
func (fm *FailoverManager) SameExitAlternate() (int, EndpointConfig, bool) {
	if fm == nil {
		return -1, EndpointConfig{}, false
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if len(fm.nodes) <= 1 {
		return -1, EndpointConfig{}, false
	}
	curExit := fm.nodes[fm.activeIdx].ep.EffectiveExitStaticPub(fm.baseCfg)
	if curExit == "" {
		return -1, EndpointConfig{}, false
	}
	now := time.Now()
	for i, n := range fm.nodes {
		if i == fm.activeIdx {
			continue
		}
		if now.Before(n.cooldownUntil) {
			continue
		}
		if n.ep.EffectiveExitStaticPub(fm.baseCfg) == curExit {
			return i, n.ep, true
		}
	}
	return -1, EndpointConfig{}, false
}

// SelectBestEndpoint performs an event-driven tiered burst probe across Stage 1 -> Stage 2 -> Stage 3,
// racing candidates within each tier with small random jitter and returning the lowest-RTT healthy node.
func (fm *FailoverManager) SelectBestEndpoint(
	ctx context.Context,
	excludeIdx int,
	probeFn func(ctx context.Context, idx int, ep EndpointConfig) (time.Duration, error),
) (int, EndpointConfig, time.Duration, error) {
	if fm == nil || probeFn == nil {
		return -1, EndpointConfig{}, 0, errors.New("failover: nil manager or probe")
	}
	fm.mu.Lock()
	nTotal := len(fm.nodes)
	if nTotal == 0 {
		fm.mu.Unlock()
		return -1, EndpointConfig{}, 0, errors.New("failover: no endpoints configured")
	}
	probeTimeout := fm.probeTimeout
	type cand struct {
		idx      int
		ep       EndpointConfig
		tierRank int
		cooled   bool
	}
	now := time.Now()
	var cands []cand
	for i, n := range fm.nodes {
		if i == excludeIdx && nTotal > 1 {
			continue
		}
		cands = append(cands, cand{
			idx:      i,
			ep:       n.ep,
			tierRank: TierRank(n.ep.Tier),
			cooled:   now.Before(n.cooldownUntil),
		})
	}
	fm.mu.Unlock()

	if len(cands) == 0 {
		idx, ep := fm.Active()
		return idx, ep, 0, nil
	}

	var lastErr error
	// Try non-cooled candidates tier-by-tier first (Stage 1 -> Stage 2 -> Stage 3),
	// then cooled candidates as a last resort so we never strand the client when all nodes had brief blips.
	for pass := 0; pass < 2; pass++ {
		wantCooled := pass == 1
		for tier := 1; tier <= 3; tier++ {
			var batch []cand
			for _, c := range cands {
				if c.tierRank == tier && c.cooled == wantCooled {
					batch = append(batch, c)
				}
			}
			if len(batch) == 0 {
				continue
			}

			type probeRes struct {
				idx int
				ep  EndpointConfig
				rtt time.Duration
				err error
			}
			tCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			resCh := make(chan probeRes, len(batch))
			for _, c := range batch {
				go func(target cand) {
					// Small random jitter (0..35ms) breaks synchronized multi-node probe bursts.
					var jb [2]byte
					_, _ = rand.Read(jb[:])
					jitter := time.Duration(binary.BigEndian.Uint16(jb[:])%36) * time.Millisecond
					if jitter > 0 {
						select {
						case <-time.After(jitter):
						case <-tCtx.Done():
							resCh <- probeRes{idx: target.idx, ep: target.ep, err: tCtx.Err()}
							return
						}
					}
					rtt, err := probeFn(tCtx, target.idx, target.ep)
					resCh <- probeRes{idx: target.idx, ep: target.ep, rtt: rtt, err: err}
				}(c)
			}

			// Collect results within a short grace window after the first success so we pick lowest RTT
			// without waiting for dead nodes to hit full timeout.
			var best *probeRes
			var graceTimer *time.Timer
			var graceC <-chan time.Time
			received := 0
			for received < len(batch) {
				select {
				case r := <-resCh:
					received++
					if r.err == nil {
						fm.RecordOutcome(r.idx, true, float64(r.rtt.Microseconds())/1000.0)
						if best == nil || r.rtt < best.rtt {
							cp := r
							best = &cp
						}
						if graceTimer == nil && received < len(batch) {
							graceTimer = time.NewTimer(120 * time.Millisecond)
							graceC = graceTimer.C
						}
					} else {
						fm.RecordOutcome(r.idx, false, 0)
						lastErr = r.err
					}
				case <-graceC:
					received = len(batch) // Grace window expired; take fastest healthy node in this tier
				case <-tCtx.Done():
					received = len(batch)
				}
			}
			if graceTimer != nil {
				graceTimer.Stop()
			}
			cancel()

			if best != nil {
				return best.idx, best.ep, best.rtt, nil
			}
		}
	}

	if lastErr == nil {
		lastErr = errors.New("all endpoints unreachable")
	}
	return -1, EndpointConfig{}, 0, fmt.Errorf("failover: all %d endpoints failed: %w", len(cands), lastErr)
}

// SetManifestWitnessPolicy configures optional R5 trusted witness Ed25519 keys and minimum quorum
// required to accept SignedServerStatement updates (Swell ePrint 2026/2924).
func (fm *FailoverManager) SetManifestWitnessPolicy(pubs []ed25519.PublicKey, minQuorum int) {
	if fm == nil {
		return
	}
	fm.mu.Lock()
	fm.manifestWitnessPubs = make([]ed25519.PublicKey, 0, len(pubs))
	for _, p := range pubs {
		if len(p) == ed25519.PublicKeySize {
			fm.manifestWitnessPubs = append(fm.manifestWitnessPubs, append(ed25519.PublicKey(nil), p...))
		}
	}
	if minQuorum < 0 {
		minQuorum = 0
	}
	fm.manifestMinWitnesses = minQuorum
	fm.mu.Unlock()
}

// ManifestLastHash returns the canonical 32B BLAKE3 payload hash of the highest accepted manifest (R5).
func (fm *FailoverManager) ManifestLastHash() ([32]byte, bool) {
	if fm == nil {
		return [32]byte{}, false
	}
	fm.mu.Lock()
	h := fm.manifestLastHash
	ok := fm.manifestHasHash
	fm.mu.Unlock()
	return h, ok
}

// ApplySignedManifest verifies a SignedServerStatement (Swell ePrint 2026/2924) and dynamically
// merges new backup endpoints, AltSNIs, and R4 AnonPQEK into the live FailoverManager.
// Enforces Ed25519 signature verification, TOFU pinning on first authenticated HLX9 session,
// ServerStaticPub binding, strict monotonic anti-rollback Epoch, R5 same-epoch anti-equivocation,
// R5 PrevManifestHash chain continuity, optional R5 witness quorum, and ExpiresAt TTL.
func (fm *FailoverManager) ApplySignedManifest(
	stmt *helix_crypto.SignedServerStatement,
	expectedServerStaticPub []byte,
) (bool, helix_crypto.ServerManifest, error) {
	if fm == nil || stmt == nil {
		return false, helix_crypto.ServerManifest{}, errors.New("failover: nil manager or statement")
	}
	fm.manifestApplyMu.Lock()
	defer fm.manifestApplyMu.Unlock()

	fm.mu.Lock()
	pinned := append(ed25519.PublicKey(nil), fm.manifestSignerPub...)
	lastEp := fm.manifestEpoch
	lastHash := fm.manifestLastHash
	hasHash := fm.manifestHasHash
	strictChain := fm.manifestChainStrict
	wPubs := append([]ed25519.PublicKey(nil), fm.manifestWitnessPubs...)
	minW := fm.manifestMinWitnesses
	fm.mu.Unlock()

	// R2-NC-28 / CR-05: Server attaches a rolling window of signed ManifestChainLinks (e.g. last 32 epochs).
	// Slice to the exact suffix starting after lastEp so VerifySignedManifestChain bridges any offline gap cleanly!
	stmtForVerify := stmt
	if lastEp > 0 && len(stmt.ChainLinks) > 0 {
		trimmed := make([]helix_crypto.ManifestChainLink, 0, len(stmt.ChainLinks))
		for _, lk := range stmt.ChainLinks {
			if lk.Epoch > lastEp {
				trimmed = append(trimmed, lk)
			}
		}
		cp := *stmt
		cp.ChainLinks = trimmed
		stmtForVerify = &cp
	}

	m, payHash, err := helix_crypto.VerifySignedManifestChain(stmtForVerify, helix_crypto.ManifestVerifyOptions{
		ExpectedSignerPub:       pinned,
		ExpectedServerStaticPub: expectedServerStaticPub,
		LastEpoch:               lastEp,
		LastPayloadHash:         lastHash,
		HasLastHash:             hasHash,
		RequireHashChain:        strictChain,
		WitnessPubs:             wPubs,
		MinWitnessQuorum:        minW,
		NowUnix:                 time.Now().Unix(),
	})
	if err != nil {
		// Exact idempotent duplicate for the current epoch returns (false, m, nil);
		// equivocation, chain break, witness quorum failure, or older rollback return the explicit error!
		if errors.Is(err, helix_crypto.ErrManifestRollback) && m.Epoch == lastEp && lastEp > 0 {
			return false, m, nil
		}
		return false, helix_crypto.ServerManifest{}, err
	}

	fm.mu.Lock()
	defer fm.mu.Unlock()
	// CO-03 / R2-NC-28: Re-verify signer pin and that state did not mutate between snapshot and commit
	// (already serialized by manifestApplyMu) WITHOUT overriding VerifySignedManifestChain's bridged
	// ChainLinks / witness-quorum verification for multi-epoch jumps (m.Epoch > lastEp + 1)!
	if len(fm.manifestSignerPub) > 0 && !bytes.Equal(fm.manifestSignerPub, stmt.SignerPub) {
		return false, helix_crypto.ServerManifest{}, errors.New("failover: manifest signer public key mismatch")
	}
	if m.Epoch == fm.manifestEpoch {
		if fm.manifestHasHash && payHash != fm.manifestLastHash {
			return false, helix_crypto.ServerManifest{}, helix_crypto.ErrManifestEquivocation
		}
		return false, m, nil
	}
	if m.Epoch < fm.manifestEpoch {
		return false, helix_crypto.ServerManifest{}, helix_crypto.ErrManifestRollback
	}
	if fm.manifestEpoch != lastEp || fm.manifestHasHash != hasHash || (hasHash && fm.manifestLastHash != lastHash) {
		return false, helix_crypto.ServerManifest{}, helix_crypto.ErrManifestChainBroken
	}
	if len(fm.manifestSignerPub) == 0 {
		fm.manifestSignerPub = append(ed25519.PublicKey(nil), stmt.SignerPub...)
	}
	fm.manifestEpoch = m.Epoch
	fm.manifestLastHash = payHash
	fm.manifestHasHash = true
	if len(m.PrevManifestHash) == 32 {
		fm.manifestChainStrict = true
	} else {
		for _, capStr := range m.Capabilities {
			if capStr == "manifest-chain" {
				fm.manifestChainStrict = true
				break
			}
		}
	}
	if len(m.AltSNIs) > 0 {
		fm.manifestAltSNIs = append([]string(nil), m.AltSNIs...)
	}
	if m.AnonPQEpoch > 0 && len(m.AnonPQEK) > 0 {
		fm.manifestAnonPQEpoch = m.AnonPQEpoch
		fm.manifestAnonPQEK = append([]byte(nil), m.AnonPQEK...)
		hasWireCap := false
		for _, capStr := range m.Capabilities {
			if capStr == "akem-pq-wire" {
				hasWireCap = true
				break
			}
		}
		fm.manifestAnonPQWire = hasWireCap
	}
	if len(m.NextServerStaticPub) == 32 {
		fm.manifestNextStaticPub = append([]byte(nil), m.NextServerStaticPub...)
		fm.manifestNextKeyGrace = m.NextKeyGraceUntil
	}
	if m.LatestVersion != "" {
		fm.manifestLatestVersion = m.LatestVersion
		fm.manifestReleaseURL = m.ReleaseURL
	}
	if h := strings.TrimSpace(m.DirectUDPHost); h != "" {
		fm.manifestDirectUDPHost = h
	}

	// Merge any newly advertised backup/CDN/Bridge endpoints (deduplicated by host:port:tier).
	// CO-03: Preserve ServerStaticPub / ServerCertPin / ShortID / MultiUserAuth / PSK on materialized endpoints!
	manifestSPub := ""
	if len(m.ServerStaticPub) == 32 {
		manifestSPub = EncodeKey32(m.ServerStaticPub)
	} else {
		manifestSPub = strings.TrimSpace(fm.baseCfg.ServerStaticPub)
	}
	baseExitPSK := strings.TrimSpace(fm.baseCfg.ExitPSK)
	if baseExitPSK == "" && fm.baseCfg.effectiveTier() != TierBridge {
		baseExitPSK = strings.TrimSpace(fm.baseCfg.PSK)
	}

	seen := make(map[string]bool, len(fm.nodes))
	for _, n := range fm.nodes {
		k := fmt.Sprintf("%s:%d:%s", n.ep.ServerHost, n.ep.TCPPort, NormalizeTier(n.ep.Tier))
		seen[k] = true
	}
	for _, me := range m.Endpoints {
		if me.Host == "" {
			continue
		}
		port := me.TCPPort
		if port == 0 {
			port = DefaultTCPPort
		}
		tier := NormalizeTier(me.Tier)
		k := fmt.Sprintf("%s:%d:%s", me.Host, port, tier)
		if seen[k] {
			continue
		}
		ep := EndpointConfig{
			Name:          me.Name,
			Tier:          tier,
			ServerHost:    me.Host,
			TCPPort:       port,
			UDPPort:       me.UDPPort,
			PSK:           fm.baseCfg.PSK,
			ShortID:       fm.baseCfg.ShortID,
			MultiUserAuth: fm.baseCfg.MultiUserAuth,
			SNI:           me.SNI,
			AltSNIs:       append([]string(nil), me.AltSNIs...),
			Carrier:       CarrierMode(me.Carrier),
			XHTTPPath:     me.XHTTPPath,
			XHTTPDialIP:   me.XHTTPDialIP,
		}
		if ep.SNI == "" {
			ep.SNI = fm.baseCfg.SNI
		}
		if ep.Carrier == "" && tier == TierCDN {
			ep.Carrier = CarrierXHTTP
		}
		meSpub, meCertPin := manifestEndpointHopPins(me)
		if tier == TierBridge {
			exitPub := strings.TrimSpace(me.ExitStaticPub)
			if exitPub == "" {
				exitPub = manifestSPub
			}
			// Never materialize an unpinned bridge endpoint or one without an explicit ExitPSK.
			if exitPub == "" || baseExitPSK == "" {
				continue
			}
			ep.ServerStaticPub = meSpub
			ep.ServerCertPin = meCertPin
			ep.ExitStaticPub = exitPub
			ep.ExitPSK = baseExitPSK
		} else {
			if meSpub != "" {
				ep.ServerStaticPub = meSpub
			} else {
				ep.ServerStaticPub = manifestSPub
			}
			if meCertPin != "" {
				ep.ServerCertPin = meCertPin
			} else if tier == TierDirect {
				ep.ServerCertPin = strings.TrimSpace(fm.baseCfg.ServerCertPin)
			}
			ep.ExitStaticPub = strings.TrimSpace(me.ExitStaticPub)
		}
		seen[k] = true
		cu, _ := observatory.NewCUSUMDetector(observatory.DefaultCUSUMConfig())
		bo, _ := observatory.NewBOCPDDetector(observatory.DefaultBOCPDConfig())
		fm.nodes = append(fm.nodes, &endpointState{
			ep:    ep,
			cusum: cu,
			bocpd: bo,
		})
	}
	return true, m, nil
}

// ManifestEpoch returns the highest verified Signed Server Statement epoch applied.
func (fm *FailoverManager) ManifestEpoch() uint64 {
	if fm == nil {
		return 0
	}
	fm.mu.Lock()
	e := fm.manifestEpoch
	fm.mu.Unlock()
	return e
}

// ManifestAltSNIs returns a copy of the latest verified AltSNIs pushed via Signed Server Statement.
func (fm *FailoverManager) ManifestAltSNIs() []string {
	if fm == nil {
		return nil
	}
	fm.mu.Lock()
	out := append([]string(nil), fm.manifestAltSNIs...)
	fm.mu.Unlock()
	return out
}

// ManifestAnonPQKey returns the latest verified epoch-rotated ML-KEM-768 anonymity encapsulation key
// advertised by the server via Signed Server Statement (R4).
func (fm *FailoverManager) ManifestAnonPQKey() (uint64, []byte) {
	if fm == nil {
		return 0, nil
	}
	fm.mu.Lock()
	ep := fm.manifestAnonPQEpoch
	ek := append([]byte(nil), fm.manifestAnonPQEK...)
	fm.mu.Unlock()
	return ep, ek
}

// ManifestNextStaticPub returns the next 32B server X25519 static pubkey and grace-end Unix timestamp
// advertised via a verified SignedServerStatement (§7.6 zero-reissue key rotation).
func (fm *FailoverManager) ManifestNextStaticPub() ([]byte, int64) {
	if fm == nil {
		return nil, 0
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if len(fm.manifestNextStaticPub) != 32 {
		return nil, 0
	}
	return append([]byte(nil), fm.manifestNextStaticPub...), fm.manifestNextKeyGrace
}

// ManifestUpdateNotice returns a user-facing notice-only update string when a verified signed manifest
// advertises a strictly newer semver than currentVersion (§6.4; never auto-downloads or installs).
func (fm *FailoverManager) ManifestUpdateNotice(currentVersion string) string {
	if fm == nil {
		return ""
	}
	fm.mu.Lock()
	latest := fm.manifestLatestVersion
	relURL := fm.manifestReleaseURL
	fm.mu.Unlock()
	if latest == "" || helix_crypto.CompareSemver(latest, currentVersion) <= 0 {
		return ""
	}
	if relURL != "" {
		return fmt.Sprintf("Доступно обновление v%s: %s", latest, relURL)
	}
	return fmt.Sprintf("Доступно обновление v%s", latest)
}

// ManifestAnonPQWire returns (epoch, ek, true) only when the server has explicitly advertised BOTH
// a valid ML-KEM-768 anonymity key AND the "akem-pq-wire" capability (safe rolling upgrade).
func (fm *FailoverManager) ManifestAnonPQWire() (uint64, []byte, bool) {
	if fm == nil {
		return 0, nil, false
	}
	fm.mu.Lock()
	ep := fm.manifestAnonPQEpoch
	ek := append([]byte(nil), fm.manifestAnonPQEK...)
	ok := fm.manifestAnonPQWire && ep > 0 && len(ek) > 0
	fm.mu.Unlock()
	if !ok {
		return 0, nil, false
	}
	return ep, ek, true
}

// ManifestDirectUDPHost returns the DirectUDPHost advertised in the latest verified Signed Server Statement.
func (fm *FailoverManager) ManifestDirectUDPHost() string {
	if fm == nil {
		return ""
	}
	fm.mu.Lock()
	h := fm.manifestDirectUDPHost
	fm.mu.Unlock()
	return h
}

// ClearManifestAnonPQKey clears a cached R4 anonymity key (e.g. if an offline client encounters an expired epoch).
func (fm *FailoverManager) ClearManifestAnonPQKey() {
	if fm == nil {
		return
	}
	fm.mu.Lock()
	fm.manifestAnonPQEpoch = 0
	fm.manifestAnonPQEK = nil
	fm.manifestAnonPQWire = false
	fm.mu.Unlock()
}

// manifestEndpointHopPins extracts optional Hop-1 ServerStaticPub and ServerCertPin fields
// from ManifestEndpoint (CO-03) without breaking compilation across independent branches.
func manifestEndpointHopPins(me helix_crypto.ManifestEndpoint) (spub, certPin string) {
	rv := reflect.ValueOf(me)
	if f := rv.FieldByName("ServerStaticPub"); f.IsValid() && f.Kind() == reflect.String {
		spub = strings.TrimSpace(f.String())
	}
	if f := rv.FieldByName("ServerCertPin"); f.IsValid() && f.Kind() == reflect.String {
		certPin = strings.TrimSpace(f.String())
	}
	return spub, certPin
}
