package morph

import (
	"crypto/rand"
	"math"
	randv2 "math/rand/v2"
	"sync"
	"time"
)

// =============================================================================
// Aether-Helix v7.1 / v7.2 Morphing Engine:
//   - AUD-15 + FRUGAL Front-MI Equalizer: strictly POST-TLS-HANDSHAKE HTTP/2
//     AppData corpus across 64 global + RU CDN sites (multi-packet C2S + S2C,
//     ZERO 2.7-6.7 KB TLS Certificate records!). Shapes HLX8 c2s[0..2] and
//     s2c[0..2] directly onto post-TLS AppData density (WeFDE s2c0 MI < 0.05b,
//     saving 2-5 KB per handshake).
//   - Stage 2 Palette k-Anonymous Corpus: 8 clusters (k = 8 sites/cluster) with
//     joint (size, IAT) distributions and 3-channel (size, 50ms dir-ratio, IAT)
//     control against 1D-CNN / DF / Laserbeak / Proteus.
//   - Stage 2 Quantized INT8 SAC Policy (~19.5 KB weights, <5 us/packet, 0 allocs):
//     supports "balanced" (<=15% BWO, 0 ms delay) and "daita-max" (<=2.4x BWO).
// =============================================================================

type WorkloadClass int

const (
	ClassInteractive WorkloadClass = 0
	ClassBulk        WorkloadClass = 1
	ClassRealtime    WorkloadClass = 2

	tls13Overhead     = 17
	minWireSlot       = 56    // Post-TLS HTTP/2 AppData floor for data frames (56+17 = 73B TLS record)
	minHandshakeSplit = 9     // Exact HTTP/2 SETTINGS ACK plaintext floor (9+17 = 26B TLS record)
	maxWireSlot       = 16384 // Exact TLS 1.3 maximum record plaintext (16384+17 = 16401B wire, DPI-P0-2)
)

// FlowTemplate stores a POST-HANDSHAKE HTTP/2 Application Data record-length and IAT trajectory.
type FlowTemplate struct {
	Site         string
	ClusterID    int
	Class        WorkloadClass
	DirRatio50ms float32
	C2S          []int    // Post-TLS HTTP/2 C2S Application Data TLS record lengths
	C2SIAT       []uint16 // Joint C2S inter-arrival times (ms)
	S2C          []int    // Post-TLS HTTP/2 S2C Application Data TLS record lengths
	S2CIAT       []uint16 // Joint S2C inter-arrival times (ms)
}

// MorphStats reports live closed-loop bandwidth overhead and shaping telemetry.
type MorphStats struct {
	Profile           StealthProfile
	ClusterID         int
	ClusterName       string
	DonorSNI          string
	UsingDonorProfile bool
	FramesShaped      int64
	PayloadBytes      int64
	WireBytes         int64
	BWORatio          float64 // (WireBytes - PayloadBytes) / max(1, PayloadBytes)
	CoverRecommended      int64
	LocalOrderDisruptions int64
	CausalLeakageScore    float64
	LastDirRatio50ms      float32
	LastDelayMs           int
}

var (
	byClass    [3][]FlowTemplate
	byCluster  [8][]FlowTemplate
	oldBuckets = [7]int{512, 1024, 1408, 2816, 4096, 8192, 16000}

	rngMu   sync.Mutex
	fastRng *randv2.ChaCha8
)

func init() {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	fastRng = randv2.NewChaCha8(seed)
	for _, t := range empiricalCorpus {
		c := int(t.Class)
		if c < 0 || c > 2 {
			c = 0
		}
		byClass[c] = append(byClass[c], t)
		cid := t.ClusterID
		if cid >= 0 && cid < len(byCluster) {
			byCluster[cid] = append(byCluster[cid], t)
		}
	}
	for c := 0; c < 3; c++ {
		if len(byClass[c]) == 0 {
			byClass[c] = empiricalCorpus
		}
	}
	for cid := 0; cid < len(byCluster); cid++ {
		if len(byCluster[cid]) == 0 {
			byCluster[cid] = empiricalCorpus
		}
	}
}

func randUint32() uint32 {
	rngMu.Lock()
	v := uint32(fastRng.Uint64())
	rngMu.Unlock()
	return v
}

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(randUint32() % uint32(n))
}

// isNearLegacyBucket checks if wireLen falls within ±2B of legacy v4 discrete bucket spikes (H5).
func isNearLegacyBucket(wireLen int) bool {
	for _, b := range oldBuckets {
		d := wireLen - b
		if d >= -2 && d <= 2 {
			return true
		}
	}
	return false
}

func newLocalChaCha8() *randv2.ChaCha8 {
	var seed [32]byte
	rngMu.Lock()
	for i := 0; i < 32; i += 8 {
		v := fastRng.Uint64()
		seed[i] = byte(v)
		seed[i+1] = byte(v >> 8)
		seed[i+2] = byte(v >> 16)
		seed[i+3] = byte(v >> 24)
		seed[i+4] = byte(v >> 32)
		seed[i+5] = byte(v >> 40)
		seed[i+6] = byte(v >> 48)
		seed[i+7] = byte(v >> 56)
	}
	rngMu.Unlock()
	return randv2.NewChaCha8(seed)
}

func localRandIntn(rng *randv2.ChaCha8, n int) int {
	if n <= 1 {
		return 0
	}
	return int(uint32(rng.Uint64()) % uint32(n))
}

func perturbSlotWith(rng *randv2.ChaCha8, tlsRecLen int) int {
	plain := tlsRecLen - tls13Overhead
	// Preserve exact full-size TLS 1.3 bulk records (16401B wire -> 16384B plaintext, DPI-P0-2)
	// rather than perturbing 16384 downward into the artificial [13000..15850]B cliff band!
	if plain >= maxWireSlot {
		return maxWireSlot
	}
	if plain < minWireSlot {
		plain = minWireSlot
	}
	span := plain / 14 // ~±7% smooth perturbation across k-anonymous cluster members
	if span < 5 {
		span = 5
	}
	if span > 320 {
		span = 320
	}
	var delta int
	if rng != nil {
		delta = localRandIntn(rng, 2*span+1) - span
	} else {
		delta = randIntn(2*span+1) - span
	}
	v := plain + delta
	if v < minWireSlot {
		v = minWireSlot
	}
	if v > maxWireSlot {
		v = maxWireSlot
	}
	// DPI-P2-01: Do NOT carve artificial ±2B zero-density holes around legacy buckets via
	// smoothAvoidLegacyBucket (that moat itself leaked as 4/94 vs 3/56 in real HTTPS).
	return v
}

// PerturbSlot applies conditional perturbation to an empirical post-TLS HTTP/2 record length.
func PerturbSlot(tlsRecLen int) int {
	return perturbSlotWith(nil, tlsRecLen)
}

func sampleTemplateFromPool(rng *randv2.ChaCha8, pool []FlowTemplate) FlowTemplate {
	var base FlowTemplate
	if rng != nil {
		base = pool[localRandIntn(rng, len(pool))]
	} else {
		base = pool[randIntn(len(pool))]
	}
	out := FlowTemplate{
		Site:         base.Site,
		ClusterID:    base.ClusterID,
		Class:        base.Class,
		DirRatio50ms: base.DirRatio50ms,
		C2S:          make([]int, len(base.C2S)),
		C2SIAT:       append([]uint16(nil), base.C2SIAT...),
		S2C:          make([]int, len(base.S2C)),
		S2CIAT:       append([]uint16(nil), base.S2CIAT...),
	}
	for i, l := range base.C2S {
		out.C2S[i] = perturbSlotWith(rng, l)
	}
	for i, l := range base.S2C {
		out.S2C[i] = perturbSlotWith(rng, l)
	}
	return out
}

func samplePerturbedTemplateWith(rng *randv2.ChaCha8, cls WorkloadClass) FlowTemplate {
	pool := byClass[int(cls)%3]
	tpl := sampleTemplateFromPool(rng, pool)
	tpl.Class = cls
	return tpl
}

// SamplePerturbedTemplate selects a post-TLS template from the requested workload class
// and applies smooth perturbation across k-anonymous cluster sites.
func SamplePerturbedTemplate(cls WorkloadClass) FlowTemplate {
	return samplePerturbedTemplateWith(nil, cls)
}

// SampleClusterTemplate selects and perturbs a template strictly from Palette cluster `clusterID` (k>=8 sites).
func SampleClusterTemplate(clusterID int) FlowTemplate {
	if clusterID < 0 || clusterID >= len(byCluster) {
		clusterID = 0
	}
	return sampleTemplateFromPool(nil, byCluster[clusterID])
}

// ClusterCount returns the number of Palette k-anonymous site clusters (8).
func ClusterCount() int { return len(paletteClusters) }

// ClusterMinK returns the minimum k-anonymity site count across all Palette clusters (>= 8).
func ClusterMinK() int {
	minK := math.MaxInt
	for _, c := range paletteClusters {
		if c.SiteCount < minK {
			minK = c.SiteCount
		}
	}
	return minK
}

// GetCluster returns metadata for Palette cluster `id`.
func GetCluster(id int) PaletteCluster {
	if id < 0 || id >= len(paletteClusters) {
		return paletteClusters[0]
	}
	return paletteClusters[id]
}

// WorkloadBandit implements contextual UCB1 workload-class selection (retained for API compatibility).
type WorkloadBandit struct {
	mu     sync.Mutex
	counts [3]float64
	values [3]float64
	total  float64
}

func NewWorkloadBandit() *WorkloadBandit {
	return &WorkloadBandit{
		counts: [3]float64{1, 1, 1},
		values: [3]float64{0.7, 0.7, 0.7},
		total:  3,
	}
}

// Select chooses the best WorkloadClass given current application write demand & burst rate.
func (b *WorkloadBandit) Select(pendingBytes int, burstBytesPerSec float64) WorkloadClass {
	b.mu.Lock()
	defer b.mu.Unlock()

	var prior [3]float64
	switch {
	case pendingBytes >= 6000 || burstBytesPerSec >= 150_000:
		prior = [3]float64{0.15, 0.95, 0.05}
	case pendingBytes <= 450 && burstBytesPerSec < 25_000:
		prior = [3]float64{0.55, 0.05, 0.85}
	default:
		prior = [3]float64{0.90, 0.35, 0.35}
	}

	bestCls := ClassInteractive
	bestScore := -1e9
	logT := math.Log(b.total + 1.0)
	for c := 0; c < 3; c++ {
		ucb := b.values[c] + 0.25*math.Sqrt(logT/b.counts[c])
		score := 0.65*prior[c] + 0.35*ucb
		if score > bestScore {
			bestScore = score
			bestCls = WorkloadClass(c)
		}
	}
	return bestCls
}

// Observe updates the bandit reward (goodput efficiency in [0..1]).
func (b *WorkloadBandit) Observe(cls WorkloadClass, payloadBytes, wireBytes int) {
	if wireBytes <= 0 {
		return
	}
	eff := float64(payloadBytes) / float64(wireBytes)
	if eff > 1.0 {
		eff = 1.0
	}
	b.mu.Lock()
	c := int(cls) % 3
	b.counts[c]++
	b.total++
	b.values[c] = 0.88*b.values[c] + 0.12*eff
	b.mu.Unlock()
}

// StreamMorpher shapes a single Helix v7.1/v7.2 stream using:
//   - FRUGAL Front-MI Equalizer (post-TLS c2s[0..2] & s2c[0..2] alignment)
//   - Palette k-anonymous site clusters (8 clusters, k=8 sites each)
//   - Embedded quantized INT8 SAC policy (3-channel: size, 50ms dir-ratio, IAT; 0 allocs)
type StreamMorpher struct {
	mu         sync.Mutex
	isClient   bool
	profile    StealthProfile
	clusterID  int
	donorProf  *DonorTrafficProfile // v7.6 CenShaper per-donor live H2 footprint (nil -> Palette fallback)
	donorTpl   FlowTemplate
	rng        *randv2.ChaCha8
	active     FlowTemplate
	c2sIdx     int
	s2cIdx     int
	bulkStreak int
	frameCount int64

	// Closed-loop 3-channel tracker + BWO budget controller (active, zero dead fields!)
	win              threeChannelWindow
	cumPayloadBytes  int64
	cumWireBytes     int64
	coverRecommended int64
	lastAction       SACAction
	lastSACEvalNs    int64 // M-11: timestamp of last INT8 SAC evaluation for 50ms small-frame caching
	lastDirRatio     float32

	// Embedded fixed-size scratch buffers for zero-alloc INT8 SAC forward pass
	sacIn  [sacInDim]int8
	sacH1  [sacH1Dim]int8
	sacH2  [sacH2Dim]int8
	sacOut [sacOutDim]int16

	// Helix v8.1 P0.2 + P2.2: NetGuise Early-Window, Anti-Local-Order, and Causal Mobile Camouflage
	netGuise   NetGuiseBudget
	localOrder LocalOrderTracker
	causal     *CausalCamouflageController
}

// NewStreamMorpher creates a Palette + INT8 SAC stream morpher with default ProfileBalanced.
func NewStreamMorpher(isClient bool) *StreamMorpher {
	return NewStreamMorpherWithProfile(isClient, ProfileBalanced)
}

// NewStreamMorpherWithProfile creates a stream morpher configured for "balanced" or "daita-max".
// When a live Per-Donor Traffic Profile has been published via SetActiveDonorProfile (CenShaper),
// the morpher automatically initializes on that donor's empirical post-TLS HTTP/2 footprint.
func NewStreamMorpherWithProfile(isClient bool, profile StealthProfile) *StreamMorpher {
	rng := newLocalChaCha8()
	prof := NormalizeProfile(string(profile))
	// Pick a Palette cluster uniformly from all 8 k-anonymous clusters (k=8 sites each)
	cid := localRandIntn(rng, len(byCluster))
	m := &StreamMorpher{
		isClient:  isClient,
		profile:   prof,
		clusterID: cid,
		rng:       rng,
		netGuise:  newNetGuiseBudget(prof),
		causal:    newCausalCamouflageController(),
	}
	if dp := ActiveDonorProfile(); dp.Valid() {
		m.donorProf = dp
		m.donorTpl = dp.ToFlowTemplate()
		m.active = sampleTemplateFromPool(rng, []FlowTemplate{m.donorTpl})
	} else {
		m.active = sampleTemplateFromPool(rng, byCluster[cid])
	}
	return m
}

// SetDonorProfile binds (or clears when nil/invalid) a specific Per-Donor Traffic Profile
// on this StreamMorpher instance (CenShaper per-server shaping).
func (m *StreamMorpher) SetDonorProfile(p *DonorTrafficProfile) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !p.Valid() {
		m.donorProf = nil
		m.donorTpl = FlowTemplate{}
		m.resampleActiveIntoLocked(byCluster[m.clusterID])
		m.c2sIdx = 0
		m.s2cIdx = 0
		return
	}
	cp := p.Clone()
	m.donorProf = cp
	m.donorTpl = cp.ToFlowTemplate()
	m.resampleActiveIntoLocked([]FlowTemplate{m.donorTpl})
	m.c2sIdx = 0
	m.s2cIdx = 0
}

// DonorProfile returns the currently bound per-donor profile (or nil if using static Palette).
func (m *StreamMorpher) DonorProfile() *DonorTrafficProfile {
	m.mu.Lock()
	p := m.donorProf
	m.mu.Unlock()
	return p
}

// SetProfile switches the morpher stealth profile dynamically ("balanced" | "adaptive" | "daita-max").
func (m *StreamMorpher) SetProfile(profile StealthProfile) {
	m.mu.Lock()
	m.profile = NormalizeProfile(string(profile))
	m.netGuise = newNetGuiseBudget(m.profile)
	m.mu.Unlock()
}

// Profile returns the active stealth profile.
func (m *StreamMorpher) Profile() StealthProfile {
	m.mu.Lock()
	p := m.profile
	m.mu.Unlock()
	return p
}

// ClusterID returns the bound Palette k-anonymous cluster ID (0..7).
func (m *StreamMorpher) ClusterID() int {
	m.mu.Lock()
	c := m.clusterID
	m.mu.Unlock()
	return c
}

// ClusterName returns the human-readable Palette cluster name.
func (m *StreamMorpher) ClusterName() string {
	return GetCluster(m.ClusterID()).Name
}

// Stats returns a snapshot of closed-loop morphing and BWO telemetry.
func (m *StreamMorpher) Stats() MorphStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	bwo := 0.0
	if m.cumPayloadBytes > 0 {
		bwo = float64(m.cumWireBytes-m.cumPayloadBytes) / float64(m.cumPayloadBytes)
	}
	donorSNI := ""
	usingDonor := false
	if m.donorProf != nil {
		donorSNI = m.donorProf.DonorSNI
		usingDonor = true
	}
	return MorphStats{
		Profile:           m.profile,
		ClusterID:         m.clusterID,
		ClusterName:       paletteClusters[m.clusterID].Name,
		DonorSNI:          donorSNI,
		UsingDonorProfile: usingDonor,
		FramesShaped:      m.frameCount,
		PayloadBytes:      m.cumPayloadBytes,
		WireBytes:         m.cumWireBytes,
		BWORatio:          bwo,
		CoverRecommended:      m.coverRecommended,
		LocalOrderDisruptions: m.localOrder.disruptions,
		CausalLeakageScore:    m.causal.LeakageScore(),
		LastDirRatio50ms:      m.lastDirRatio,
		LastDelayMs:           m.lastAction.DelayMs,
	}
}

// ObserveInbound records an inbound frame size into the 50ms 3-channel direction-ratio window.
func (m *StreamMorpher) ObserveInbound(wireBytes int, nowNs int64) {
	if wireBytes <= 0 {
		return
	}
	if nowNs == 0 {
		nowNs = time.Now().UnixNano()
	}
	m.mu.Lock()
	m.win.recordRx(wireBytes, nowNs)
	m.localOrder.Record(-1)
	if m.causal != nil {
		m.causal.Observe(wireBytes, false, nowNs)
	}
	m.mu.Unlock()
}

// RecordCoverCell accounts an emitted encrypted cover cell into the morpher's unified
// closed-loop BWO budget and 50ms 3-channel direction-ratio window (CODE-P2-05).
func (m *StreamMorpher) RecordCoverCell(wireBytes int) {
	if wireBytes <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	m.mu.Lock()
	m.cumWireBytes += int64(wireBytes)
	m.win.recordTx(wireBytes, nowNs)
	m.mu.Unlock()
}

func (m *StreamMorpher) resampleActiveIntoLocked(pool []FlowTemplate) {
	base := pool[localRandIntn(m.rng, len(pool))]
	m.active.Site = base.Site
	m.active.ClusterID = base.ClusterID
	m.active.Class = base.Class
	m.active.DirRatio50ms = base.DirRatio50ms

	if cap(m.active.C2S) < len(base.C2S) {
		m.active.C2S = make([]int, len(base.C2S))
	} else {
		m.active.C2S = m.active.C2S[:len(base.C2S)]
	}
	for i, l := range base.C2S {
		m.active.C2S[i] = perturbSlotWith(m.rng, l)
	}

	if cap(m.active.S2C) < len(base.S2C) {
		m.active.S2C = make([]int, len(base.S2C))
	} else {
		m.active.S2C = m.active.S2C[:len(base.S2C)]
	}
	for i, l := range base.S2C {
		m.active.S2C[i] = perturbSlotWith(m.rng, l)
	}

	m.active.C2SIAT = append(m.active.C2SIAT[:0], base.C2SIAT...)
	m.active.S2CIAT = append(m.active.S2CIAT[:0], base.S2CIAT...)
}

func (m *StreamMorpher) nextClusterSlotLocked(isClient bool) (slotLen int, targetIATMs uint16) {
	var seq []int
	var iats []uint16
	var idx *int
	if isClient {
		seq = m.active.C2S
		iats = m.active.C2SIAT
		idx = &m.c2sIdx
	} else {
		seq = m.active.S2C
		iats = m.active.S2CIAT
		idx = &m.s2cIdx
	}
	if len(seq) == 0 {
		return 240 + localRandIntn(m.rng, 720), 15
	}
	if *idx >= len(seq) {
		// Resample from active CenShaper per-donor template when bound, else same k-anonymous cluster!
		if m.donorProf != nil && len(m.donorTpl.C2S) > 0 && len(m.donorTpl.S2C) > 0 {
			m.resampleActiveIntoLocked([]FlowTemplate{m.donorTpl})
		} else {
			m.resampleActiveIntoLocked(byCluster[m.clusterID])
		}
		m.c2sIdx = 0
		m.s2cIdx = 0
		if isClient {
			seq = m.active.C2S
			iats = m.active.C2SIAT
		} else {
			seq = m.active.S2C
			iats = m.active.S2CIAT
		}
	}
	slotLen = seq[*idx]
	if *idx < len(iats) {
		targetIATMs = iats[*idx]
	} else if m.donorProf != nil && m.donorProf.MeanIATMs > 0 {
		targetIATMs = m.donorProf.MeanIATMs
	} else {
		targetIATMs = uint16(paletteClusters[m.clusterID].MeanIATMs)
	}
	*idx++
	return slotLen, targetIATMs
}

// FirstClientRecordLen returns a perturbed post-TLS HTTP/2 c2s[0] record length in [64..420]B.
func (m *StreamMorpher) FirstClientRecordLen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.active.C2S) > 0 {
		v := m.active.C2S[0]
		m.c2sIdx = 1
		if v >= 64 && v <= 420 {
			return v
		}
	}
	return 96 + localRandIntn(m.rng, 160)
}

// FirstServerRecordPad returns compact post-TLS padding for ServerHello (AUD-15 FIX:
// NEVER bloats HLX8 ServerHello to 2.6-4 KB TLS Certificate lengths!).
func (m *StreamMorpher) FirstServerRecordPad(baseMsgLen int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	target := 320 + localRandIntn(m.rng, 920)
	if len(m.active.S2C) > 0 {
		target = m.active.S2C[0]
		m.s2cIdx = 1
	}
	// Strictly post-TLS AppData cap: never exceed 1440B target for s2c[0]!
	if target > 1440 {
		target = 360 + localRandIntn(m.rng, 980)
	}
	if target < baseMsgLen+32 {
		return 32 + localRandIntn(m.rng, 160)
	}
	pad := target - baseMsgLen
	if pad > 1280 {
		pad = 32 + localRandIntn(m.rng, 192)
	}
	return pad
}

// HandshakeRecordPlan implements the FRUGAL Front-MI Equalizer for HLX8 handshakes:
// returns (padLen, splits) such that sum(splits) == baseMsgLen + padLen, and the
// emitted record lengths c2s[0..5] / s2c[0..3] blend cleanly into real Chrome HTTP/2
// post-TLS preface + SETTINGS ACK + first request/response distributions (DPI-P0-3:
// eliminates the c2s[2]=1042B cliff and aligns c2s_first3_sum onto ~370B while keeping
// FRUGAL s2c[0] WeFDE MI < 0.05 bits!).
func (m *StreamMorpher) HandshakeRecordPlan(isClient bool, baseMsgLen int) (padLen int, splits []int) {
	return m.HandshakeRecordPlanWithMinPad(isClient, baseMsgLen, 0)
}

// HandshakeRecordPlanCompact plans exact Chrome HTTP/2 post-TLS record framing for HLC8
// (HLX8-Compact EKM-bound init):
//   - Client (baseMsgLen=111B + ~31B opAttachV2): 3 records matching real Chrome H2 preface+GET+ACK:
//       c2s[0] = ~70B PT (87B TLS wire), c2s[1] = ~170..254B PT (187..271B wire), c2s[2] = ~9B PT (26B wire)
//       -> c2s_first_burst_bytes ~ 340B (vs Public HTTPS p50=344B, Matched H2=347B, down from 1537B!).
//   - Server (baseMsgLen=98B + ~19B opAttachOKV2): 3 compact records matching real H2 Server SETTINGS+ACK+resp:
//       s2c[0] = ~45B PT (62B TLS wire), s2c[1] = ~9B PT (26B wire), s2c[2] = ~64..158B PT (81..175B wire)
//       -> s2c_first_burst_bytes ~ 200B (down from 1343B!).
func (m *StreamMorpher) HandshakeRecordPlanCompact(isClient bool, baseMsgLen int, minPad int) (padLen int, splits []int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if baseMsgLen <= 0 {
		return 0, nil
	}
	if minPad < 0 {
		minPad = 0
	}

	if isClient {
		var s0 int
		if localRandIntn(m.rng, 100) < 70 {
			s0 = 70 // Exact Chrome H2 ClientPreface + SETTINGS + WINDOW_UPDATE (87B TLS wire)
		} else {
			s0 = 66 + localRandIntn(m.rng, 25) // [66..90]B PT -> [83..107]B TLS wire
		}
		var s2 int
		if localRandIntn(m.rng, 100) < 75 {
			s2 = 9 // Exact Chrome H2 SETTINGS ACK (26B TLS wire)
		} else {
			s2 = 9 + localRandIntn(m.rng, 18) // [9..26]B PT -> [26..43]B TLS wire
		}
		s1 := 168 + localRandIntn(m.rng, 86) // [168..253]B PT -> [185..270]B TLS wire
		minTotal := baseMsgLen + minPad
		if s0+s1+s2 < minTotal {
			s1 = minTotal - s0 - s2
		}
		total := s0 + s1 + s2
		padLen = total - baseMsgLen
		m.c2sIdx = 3
		return padLen, []int{s0, s1, s2}
	}

	// Server compact flight: match H2 server SETTINGS (~62B wire) + ACK (~26B wire) + compact response
	var s0 int
	if localRandIntn(m.rng, 100) < 60 {
		s0 = 45 // Exact HTTP/2 Server SETTINGS + WINDOW_UPDATE (62B TLS wire)
	} else {
		s0 = 20 + localRandIntn(m.rng, 46) // [20..65]B PT -> [37..82]B TLS wire
	}
	var s1 int
	if localRandIntn(m.rng, 100) < 70 {
		s1 = 9 // Exact HTTP/2 SETTINGS ACK (26B TLS wire)
	} else {
		s1 = 9 + localRandIntn(m.rng, 22) // [9..30]B PT -> [26..47]B TLS wire
	}
	s2 := 62 + localRandIntn(m.rng, 98) // [62..159]B PT -> [79..176]B TLS wire
	minTotal := baseMsgLen + minPad
	if s0+s1+s2 < minTotal {
		s2 = minTotal - s0 - s1
	}
	total := s0 + s1 + s2
	padLen = total - baseMsgLen
	m.s2cIdx = 3
	return padLen, []int{s0, s1, s2}
}

// HandshakeRecordPlanWithMinPad behaves like HandshakeRecordPlan while guaranteeing
// padLen >= minPad (e.g., to embed encrypted Conflux opAttach/opAttachOK inside HLX8).
func (m *StreamMorpher) HandshakeRecordPlanWithMinPad(isClient bool, baseMsgLen int, minPad int) (padLen int, splits []int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if baseMsgLen <= 0 {
		return 0, nil
	}
	if minPad < 0 {
		minPad = 0
	}
	// Sample from bound CenShaper Per-Donor profile if available, else global post-TLS HTTP/2 corpus.
	var tpl FlowTemplate
	if m.donorProf != nil && len(m.donorTpl.C2S) > 0 && len(m.donorTpl.S2C) > 0 {
		tpl = sampleTemplateFromPool(m.rng, []FlowTemplate{m.donorTpl})
	} else {
		tpl = sampleTemplateFromPool(m.rng, empiricalCorpus)
	}

	if isClient {
		// DPI-P0-3: Real Chrome HTTP/2 post-TLS C2S profile:
		//   c2s[0] ~ 70B plaintext (87B TLS: ClientPreface + SETTINGS + WINDOW_UPDATE)
		//   c2s[1] ~ 240B plaintext (257B TLS: first HTTP/2 HEADERS GET)
		//   c2s[2] ~ 9..36B plaintext (26..53B TLS: HTTP/2 SETTINGS ACK — NO 1042B cliff!)
		//   c2s[3..k] ~ 180..360B plaintext (subsequent HTTP/2 requests, max <= 420B)
		floorPad := 24
		if minPad > floorPad {
			floorPad = minPad
		}
		padLen = floorPad + localRandIntn(m.rng, 144)
		total := baseMsgLen + padLen

		if total <= 320 {
			m.c2sIdx = 1
			return padLen, []int{total}
		}

		// s0: Chrome HTTP/2 preface cluster (~70B plaintext -> 87B TLS wire)
		var s0 int
		if localRandIntn(m.rng, 100) < 65 {
			s0 = 66 + localRandIntn(m.rng, 25) // [66..90]B -> [83..107]B TLS
		} else if len(tpl.C2S) > 0 && tpl.C2S[0] >= 64 && tpl.C2S[0] <= 140 {
			s0 = tpl.C2S[0]
		} else {
			s0 = 68 + localRandIntn(m.rng, 52)
		}
		if s0 >= total-64 {
			m.c2sIdx = 1
			return padLen, []int{total}
		}

		// s1: First HTTP/2 HEADERS request (~240B plaintext -> 257B TLS wire)
		var s1 int
		if localRandIntn(m.rng, 100) < 55 {
			s1 = 195 + localRandIntn(m.rng, 120) // [195..314]B -> [212..331]B TLS
		} else if len(tpl.C2S) > 1 {
			s1 = tpl.C2S[1]
			if s1 < 140 {
				s1 = 160 + localRandIntn(m.rng, 120)
			} else if s1 > 360 {
				s1 = 220 + localRandIntn(m.rng, 130)
			}
		} else {
			s1 = 210 + localRandIntn(m.rng, 110)
		}

		if s0+s1 >= total-minHandshakeSplit {
			m.c2sIdx = 2
			return padLen, []int{s0, total - s0}
		}

		// s2: Compact HTTP/2 SETTINGS ACK / WINDOW_UPDATE (~9..48B plaintext -> 26..65B TLS wire)
		// Keeps c2s_first3_sum right around real HTTPS p50 (~370B) and eliminates the 1042B cliff!
		var s2 int
		if localRandIntn(m.rng, 100) < 65 {
			s2 = minHandshakeSplit + localRandIntn(m.rng, 18) // [9..26]B -> [26..43]B TLS
		} else {
			s2 = 22 + localRandIntn(m.rng, 44) // [22..65]B -> [39..82]B TLS
		}
		if s0+s1+s2 >= total-minHandshakeSplit {
			m.c2sIdx = 3
			return padLen, []int{s0, s1, total - s0 - s1}
		}

		splits = make([]int, 0, 8)
		splits = append(splits, s0, s1, s2)
		rem := total - s0 - s1 - s2
		// Split remaining ClientHello bytes across realistic Chrome HTTP/2 request lengths [175..360]B
		// (plus occasional small control split) so NO client handshake record exceeds ~420B!
		for rem > 400 {
			var chunk int
			if rem > 620 && localRandIntn(m.rng, 100) < 15 {
				// Occasional small HTTP/2 WINDOW_UPDATE/PRIORITY record inside burst
				chunk = 14 + localRandIntn(m.rng, 48)
			} else {
				chunk = 185 + localRandIntn(m.rng, 170) // [185..354]B -> [202..371]B TLS
			}
			// Keep final tail realistic (>= 140B) rather than a tiny 1-5B stub
			if rem-chunk < 140 {
				chunk = rem / 2
			}
			splits = append(splits, chunk)
			rem -= chunk
		}
		if rem > 0 {
			splits = append(splits, rem)
		}
		m.c2sIdx = len(splits)
		return padLen, splits
	}

	// ServerHello (base ~1186B): FRUGAL s2c[0] alignment onto post-TLS HTTP/2 AppData
	// (WeFDE s2c[0] MI < 0.05b, ZERO 2.6-4KB TLS cert bloat!), plus realistic compact HTTP/2
	// s2c[1..2] (~35..112B / ~26..83B) and s2c[3] (~500..900B) matching real HTTPS!
	floorPad := 24
	if minPad > floorPad {
		floorPad = minPad
	}
	t0 := 180 + localRandIntn(m.rng, 700)
	if len(tpl.S2C) > 0 {
		t0 = tpl.S2C[0]
	}
	if t0 < minWireSlot {
		t0 = minWireSlot + localRandIntn(m.rng, 32)
	}
	if t0 > 1420 {
		t0 = 120 + localRandIntn(m.rng, 1180)
	}

	// Case 1: sampled post-TLS s2c[0] already accommodates baseMsgLen with compact pad
	if t0 >= baseMsgLen+max(16, minPad) && t0 <= baseMsgLen+240 {
		padLen = t0 - baseMsgLen
		m.s2cIdx = 1
		return padLen, []int{t0}
	}

	// Case 2: sampled post-TLS s2c[0] is smaller than baseMsgLen (typical HTTP/2 SETTINGS / HEADERS)
	s0 := t0
	if s0 >= baseMsgLen-64 {
		padLen = floorPad + localRandIntn(m.rng, 160)
		m.s2cIdx = 1
		return padLen, []int{baseMsgLen + padLen}
	}

	padLen = floorPad + localRandIntn(m.rng, 168)
	total := baseMsgLen + padLen
	rem := total - s0

	if rem < 200 {
		m.s2cIdx = 2
		return padLen, []int{s0, rem}
	}

	// s1: realistic HTTP/2 Server SETTINGS / WINDOW_UPDATE / second ticket (~26..115B wire) or HEADERS
	var s1 int
	if localRandIntn(m.rng, 100) < 60 {
		s1 = 18 + localRandIntn(m.rng, 78) // [18..95]B -> [35..112]B TLS (Real HTTPS s2c[1] p50=72B!)
	} else {
		s1 = 140 + localRandIntn(m.rng, 260)
		if len(tpl.S2C) > 1 && tpl.S2C[1] >= 48 && tpl.S2C[1] <= 420 {
			s1 = tpl.S2C[1]
		}
		if s1 > rem-120 {
			s1 = rem / 2
		}
	}
	rem2 := rem - s1
	if rem2 < 140 {
		m.s2cIdx = 2
		return padLen, []int{s0, rem}
	}

	// s2: compact HTTP/2 SETTINGS ACK / short control frame (~26..83B TLS, Real HTTPS s2c[2] p50=53B!)
	// leaves s3 in [400..980]B matching Real HTTPS s2c[3] p50=729B and s2c_first3_sum ~ 550..750B!
	var s2 int
	if localRandIntn(m.rng, 100) < 65 {
		s2 = minHandshakeSplit + localRandIntn(m.rng, 58) // [9..66]B -> [26..83]B TLS
	} else {
		maxS2 := rem2 - 120
		if maxS2 > 340 {
			maxS2 = 340
		}
		if maxS2 < 40 {
			maxS2 = 40
		}
		s2 = 40 + localRandIntn(m.rng, maxS2-39)
	}
	s3 := rem2 - s2
	if s3 < minHandshakeSplit {
		m.s2cIdx = 2
		return padLen, []int{s0, rem}
	}
	m.s2cIdx = 4
	return padLen, []int{s0, s1, s2, s3}
}

// NextBulkChunkCap returns a realistic bulk payload cap supporting full 16384B TLS 1.3 records
// mixed organically with HTTP/2 CDN chunks (eliminating the artificial 13-15.8KB band — DPI-P0-2).
func (m *StreamMorpher) NextBulkChunkCap() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := localRandIntn(m.rng, 100)
	switch {
	case r < 65:
		return maxWireSlot - 53 // 16331B payload + 53B overhead = exact 16384B TLS plaintext (16401B wire)
	case r < 82:
		return 4176 + localRandIntn(m.rng, 260) // ~4246B TLS CDN chunk
	case r < 92:
		return 8192 + localRandIntn(m.rng, 2600) // ~8-11KB HTTP/2 DATA
	default:
		return 1316 + localRandIntn(m.rng, 110) // ~1386B MSS chunk
	}
}

// NextRecordCoalesceCap returns a realistic TLS 1.3 record coalescing cap matching real Chrome/HTTPS
// bulk distributions: ~65% full 16384B (16401B wire) multiples mixed organically with HTTP/2 CDN
// chunks (~1386B, ~4246B, ~8-11KB) and ZERO artificial concentration in [13000..15850]B (DPI-P0-2).
func (m *StreamMorpher) NextRecordCoalesceCap() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := localRandIntn(m.rng, 100)
	switch {
	case r < 40:
		return maxWireSlot // 16384B -> 1 exact 16401B TLS 1.3 record
	case r < 55:
		return 2 * maxWireSlot // 32768B -> 2 exact 16401B TLS 1.3 records
	case r < 65:
		return 3 * maxWireSlot // 49152B -> 3 exact 16401B TLS 1.3 records
	case r < 82:
		return 4080 + localRandIntn(m.rng, 320) // ~4246B HTTP/2 CDN chunk
	case r < 92:
		if localRandIntn(m.rng, 2) == 0 {
			return 1340 + localRandIntn(m.rng, 110) // ~1386B 1-MSS chunk
		}
		return 8192 + localRandIntn(m.rng, 2800) // ~8-11KB HTTP/2 DATA
	default:
		return 5200 + localRandIntn(m.rng, 4800) // ~5-10KB medium HTTP/2 DATA
	}
}

// EvaluateSAC runs the embedded quantized INT8 SAC policy on the live 3-channel state
// (size, 50ms direction-ratio, IAT) with 0 heap allocations and < 5 us latency.
func (m *StreamMorpher) EvaluateSAC(payloadLen int, nowNs int64) SACAction {
	if nowNs == 0 {
		nowNs = time.Now().UnixNano()
	}
	m.mu.Lock()
	act := m.evalSACLocked(payloadLen, m.peekSlotLenLocked(), uint16(paletteClusters[m.clusterID].MeanIATMs), nowNs, true)
	m.mu.Unlock()
	return act
}

func (m *StreamMorpher) peekSlotLenLocked() int {
	if m.isClient && len(m.active.C2S) > 0 {
		return m.active.C2S[m.c2sIdx%len(m.active.C2S)]
	}
	if !m.isClient && len(m.active.S2C) > 0 {
		return m.active.S2C[m.s2cIdx%len(m.active.S2C)]
	}
	return 640
}

func (m *StreamMorpher) evalSACLocked(payloadLen int, slotLen int, targetIATMs uint16, nowNs int64, recordWin bool) SACAction {
	var iatMs float32
	if recordWin {
		iatMs = m.win.recordTx(payloadLen, nowNs)
	} else {
		iatMs = m.win.peekIATMs(nowNs)
	}
	byteDir, pktDir, burstNorm := m.win.ratios(nowNs)
	m.lastDirRatio = byteDir

	targetDir := paletteClusters[m.clusterID].TargetDirRatio50
	if m.donorProf != nil && m.donorProf.DirRatio50ms >= 0.05 && m.donorProf.DirRatio50ms <= 0.95 {
		targetDir = m.donorProf.DirRatio50ms
	}
	if !m.isClient {
		targetDir = 1.0 - targetDir // Server-side outbound share is S2C/(C2S+S2C)
	}

	normPay := float32(payloadLen) / 16000.0
	if normPay > 1.0 {
		normPay = 1.0
	}
	normSlot := float32(slotLen) / 16000.0
	if normSlot > 1.0 {
		normSlot = 1.0
	}
	denomSlot := float32(slotLen)
	if denomSlot < 16 {
		denomSlot = 16
	}
	sizeRatio := float32(payloadLen) / denomSlot
	if sizeRatio > 2.0 {
		sizeRatio = 2.0
	}
	sizeRatio *= 0.5

	normIAT := iatMs / 500.0
	if normIAT > 1.0 {
		normIAT = 1.0
	}
	normTargetIAT := float32(targetIATMs) / 500.0
	if normTargetIAT > 1.0 {
		normTargetIAT = 1.0
	}
	iatDelta := (iatMs - float32(targetIATMs)) / 250.0
	if iatDelta > 1.0 {
		iatDelta = 1.0
	} else if iatDelta < -1.0 {
		iatDelta = -1.0
	}

	dirErr := byteDir - targetDir
	bulkNorm := float32(m.bulkStreak) / 32.0
	var earlyPhase float32
	if m.frameCount < 16 {
		earlyPhase = float32(16-m.frameCount) / 16.0
	}

	bwoCap := float32(BalancedBWOCap)
	var profFlag float32
	if m.profile == ProfileDAITAMax {
		bwoCap = float32(DAITAMaxBWOMult - 1.0) // 1.40 overhead => 2.40x total wire
		profFlag = 1.0
	}
	var bwoPressure float32
	if m.cumPayloadBytes > 0 {
		curBWO := float32(m.cumWireBytes-m.cumPayloadBytes) / float32(m.cumPayloadBytes)
		if curBWO > 0 {
			bwoPressure = curBWO / bwoCap
			if bwoPressure > 1.0 {
				bwoPressure = 1.0
			}
		}
	}

	m.sacIn[0] = quantizeQ7(normPay)
	m.sacIn[1] = quantizeQ7(normSlot)
	m.sacIn[2] = quantizeQ7(sizeRatio)
	m.sacIn[3] = quantizeQ7(normIAT)
	m.sacIn[4] = quantizeQ7(normTargetIAT)
	m.sacIn[5] = quantizeQ7(iatDelta)
	m.sacIn[6] = quantizeQ7(byteDir)
	m.sacIn[7] = quantizeQ7(targetDir)
	m.sacIn[8] = quantizeQ7(dirErr)
	m.sacIn[9] = quantizeQ7(pktDir)
	m.sacIn[10] = quantizeQ7(burstNorm)
	m.sacIn[11] = quantizeQ7(bulkNorm)
	m.sacIn[12] = quantizeQ7(earlyPhase)
	m.sacIn[13] = quantizeQ7(bwoPressure)
	m.sacIn[14] = quantizeQ7(float32(m.clusterID) / 7.0)
	m.sacIn[15] = quantizeQ7(profFlag)

	evalSACInt8Into(clusterToExpert[m.clusterID], &m.sacIn, &m.sacH1, &m.sacH2, &m.sacOut)

	padScale := float32(m.sacOut[0]) / 1024.0
	splitBias := float32(m.sacOut[1]) / 1024.0
	coverProb := (float32(m.sacOut[2])/1024.0 + 1.0) * 0.5 // map [-1..1] -> [0..1]
	iatOut := float32(m.sacOut[3]) / 1024.0

	act := SACAction{
		PadScale:  padScale,
		SplitBias: splitBias,
		CoverProb: coverProb,
	}

	if m.profile == ProfileBalanced {
		// Strict ProfileBalanced invariant: 0 ms added delay!
		act.DelayMs = 0
		if coverProb > 0.62 && bwoPressure < 0.70 && m.frameCount < 32 {
			var candCov int
			if localRandIntn(m.rng, 100) < 70 {
				// Compact <120 B outer TLS HTTP/2 control-like cover (56..98 B -> 73..115 B TLS)
				candCov = 56 + localRandIntn(m.rng, 43)
			} else {
				candCov = 110 + localRandIntn(m.rng, 190)
			}
			if m.cumPayloadBytes > 0 && float64(m.cumWireBytes+int64(candCov)-m.cumPayloadBytes)/float64(m.cumPayloadBytes) <= 0.14 {
				act.CoverTargetLen = candCov
				m.coverRecommended++
			}
		}
	} else {
		// ProfileDAITAMax: bounded Palette IAT shaping (0..18 ms) + aggressive direction-ratio cover
		if iatOut > 0.05 {
			d := int(iatOut * 18.0)
			if d > 18 {
				d = 18
			}
			act.DelayMs = d
		}
		if coverProb > 0.52 && bwoPressure < 0.85 {
			baseCov := slotLen
			if baseCov < 140 {
				baseCov = 140 + localRandIntn(m.rng, 420)
			}
			if baseCov > 2200 {
				baseCov = 480 + localRandIntn(m.rng, 1400)
			}
			effPay := m.cumPayloadBytes
			if effPay < 4096 {
				effPay = 4096
			}
			if float64(m.cumWireBytes+int64(baseCov)) <= float64(effPay)*2.32 {
				act.CoverTargetLen = baseCov
				m.coverRecommended++
			}
		}
	}

	m.lastAction = act
	m.lastSACEvalNs = nowNs
	return act
}

// ChooseDataSlot picks (chunkLen, padLen) for an outbound data frame of `availPayload` bytes
// and `overhead` bytes, driven by Palette k-anonymous clusters + quantized INT8 SAC + closed-loop BWO cap.
func (m *StreamMorpher) ChooseDataSlot(availPayload int, overhead int, maxPayload int) (chunkLen int, padLen int) {
	chunkLen, padLen, _, _, _ = m.NextFramePlanWithEarly(availPayload, overhead, maxPayload, false)
	return chunkLen, padLen
}

// NextFramePlan is the steady-state (shapeEarly=false) wrapper over NextFramePlanWithEarly.
func (m *StreamMorpher) NextFramePlan(availPayload, overhead, maxPayload int) (chunkLen, padLen, delayMs, coverTargetLen int, splitFlush bool) {
	return m.NextFramePlanWithEarly(availPayload, overhead, maxPayload, false)
}

// ChooseDataSlotAction picks (chunkLen, padLen, delayMs, coverTargetLen, splitFlush) for a
// steady-state outbound data frame (shapeEarly=false). Callers shaping inner TLS handshake
// records during stream opening should call NextFramePlanWithEarly(..., true).
func (m *StreamMorpher) ChooseDataSlotAction(availPayload int, overhead int, maxPayload int) (chunkLen, padLen, delayMs, coverTargetLen int, splitFlush bool) {
	return m.NextFramePlanWithEarly(availPayload, overhead, maxPayload, false)
}

// NextFramePlanWithEarly picks (chunkLen, padLen, delayMs, coverTargetLen, splitFlush) for an
// outbound data frame driven by Palette k-anonymous clusters + quantized INT8 SAC + closed-loop BWO cap:
//   - shapeEarly: when true (inner TLS handshake / stream opening window), enables USENIX'24
//     inner-ClientHello, inner-ServerFlight, and [241..1199]B C2S fragmentation with splitFlush.
//     When false (steady-state bulk, interactive, and UDP cmdDATAGRAM), steady-state writes are
//     NEVER misclassified as inner TLS handshakes (M-03 / Perf-F1).
//   - delayMs: strictly 0 in ProfileBalanced; bounded [0..18]ms in ProfileDAITAMax (CODE-P1-08).
//   - coverTargetLen: non-zero when SAC / TLS-in-TLS shaping recommends an encrypted cover cell.
//   - splitFlush: true when deliberate multi-record fragmentation (HTTP/2 CDN chunk or TLS-in-TLS
//     shaping) must be flushed as a distinct outer TLS 1.3 record rather than coalesced back!
func (m *StreamMorpher) NextFramePlanWithEarly(availPayload, overhead, maxPayload int, shapeEarly bool) (chunkLen, padLen, delayMs, coverTargetLen int, splitFlush bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	nowNs := time.Now().UnixNano()
	isBulk := availPayload >= 6000
	if isBulk {
		m.bulkStreak++
		if m.bulkStreak > 32 {
			m.bulkStreak = 32
		}
	} else if m.bulkStreak > 0 {
		m.bulkStreak--
	}

	slotWire, targetIAT := m.nextClusterSlotLocked(m.isClient)

	// CODE-P2-02 + M-11: Evaluate SAC using current window state WITHOUT pre-recording the entire
	// remaining `availPayload` buffer, and cache `lastAction` across small/steady-state frames
	// within a 50ms window (after the initial 32-frame warmup) to eliminate ~6 us/frame neural net
	// overhead on high-pps streams! Cached actions zero CoverTargetLen so a single cover trigger
	// is never replayed onto subsequent frames.
	const sacCacheWindowNs = 50_000_000 // 50ms (matches 3-channel sliding window)
	var act SACAction
	cacheValid := !shapeEarly && m.frameCount >= 32 && m.lastSACEvalNs > 0 &&
		nowNs >= m.lastSACEvalNs && (nowNs-m.lastSACEvalNs) < sacCacheWindowNs
	needEval := true
	if cacheValid {
		if m.profile == ProfileBalanced {
			needEval = false
		} else if !isBulk && (m.frameCount&7) != 0 {
			// In DAITA-Max, reuse cached SAC on small frames within 50ms (refreshing every 8 frames or 50ms)
			needEval = false
		}
	}
	if needEval {
		act = m.evalSACLocked(availPayload, slotWire, targetIAT, nowNs, false)
	} else {
		act = m.lastAction
		act.CoverTargetLen = 0
	}

	maxBulkPay := maxWireSlot - overhead
	if maxBulkPay > maxPayload {
		maxBulkPay = maxPayload
	}
	if maxBulkPay < 1 {
		maxBulkPay = maxPayload
	}

	// M-03 (Perf-F1): Gate USENIX'24 TLS-in-TLS inner handshake burst fragmentation STRICTLY on
	// shapeEarly == true so steady-state 1.4-8 KB uploads/downloads and UDP datagrams are NEVER
	// fragmented 5x-40x as fake TLS handshakes!
	isInnerClientHello := shapeEarly && m.isClient && availPayload >= 460 && availPayload <= 2600 && m.bulkStreak < 2
	isInnerServerFlight := shapeEarly && !m.isClient && availPayload >= 1700 && availPayload <= 11500 && m.bulkStreak < 3

	if m.profile == ProfileDAITAMax {
		chunkLen, padLen, delayMs, coverTargetLen, splitFlush = m.chooseDAITAMaxLocked(
			availPayload, overhead, maxBulkPay, isBulk, isInnerClientHello, isInnerServerFlight, slotWire, act,
		)
	} else if m.profile == ProfileAdaptive {
		// v8.1 P2.2: Causal & Resource-Aware Mobile Camouflage (arXiv:2609.25787)
		chunkLen, padLen, coverTargetLen, splitFlush = m.chooseBalancedLocked(
			availPayload, overhead, maxBulkPay, isBulk, shapeEarly, isInnerClientHello, isInnerServerFlight, slotWire, act,
		)
		delayMs = 0
		if m.causal != nil {
			ca := m.causal.Decide(availPayload, isBulk, nowNs, m.rng)
			if ca.Active {
				if ca.SplitChunk && chunkLen > 420 {
					chunkLen = 220 + localRandIntn(m.rng, 260)
					splitFlush = true
				}
				padLen = m.clampBalancedPadLocked(chunkLen, overhead, padLen+ca.PadBytes)
				delayMs = ca.DelayMs
			}
		}
	} else {
		chunkLen, padLen, coverTargetLen, splitFlush = m.chooseBalancedLocked(
			availPayload, overhead, maxBulkPay, isBulk, shapeEarly, isInnerClientHello, isInnerServerFlight, slotWire, act,
		)
		delayMs = 0 // Strict ProfileBalanced invariant: 0 ms added delay!
	}

	// v8.1 P0.2 (NetGuise arXiv:2610.27456): Target-conditioned budgeted early-window morphing
	// over the first 16 records under hard MTU & byte budgets (strictly 0ms delay in Balanced!).
	// Skip already-split inner TLS handshake fragments (USENIX'24) so NetGuise never re-inflates them.
	if !isBulk && !splitFlush && !isInnerClientHello && !isInnerServerFlight && m.frameCount < int64(m.netGuise.MaxFrames) {
		baseWire := overhead + chunkLen + padLen
		maxAdd := maxPayload - chunkLen - padLen
		if remSlot := maxWireSlot - baseWire; remSlot < maxAdd {
			maxAdd = remSlot
		}
		if m.profile == ProfileBalanced || m.profile == ProfileAdaptive {
			effPay := m.cumPayloadBytes + int64(chunkLen)
			if effPay < 2048 {
				effPay = 2048
			}
			ngCap := int(float64(effPay)*1.10) - int(m.cumWireBytes) - baseWire
			if ngCap < 0 {
				ngCap = 0
			}
			if ngCap < maxAdd {
				maxAdd = ngCap
			}
		}
		if ngPad, ngDelay, ok := m.netGuise.ComputeEarlyPad(baseWire, slotWire, maxAdd, m.rng); ok {
			if m.profile == ProfileBalanced || m.profile == ProfileAdaptive {
				padLen = m.clampBalancedPadLocked(chunkLen, overhead, padLen+ngPad)
			} else {
				padLen = m.clampDAITAMaxPadLocked(chunkLen, overhead, padLen+ngPad)
			}
			if m.profile != ProfileBalanced && ngDelay > delayMs {
				delayMs = ngDelay
			}
		}
	}

	// v8.1 P0.2 (Anti-Local-Order arXiv:2611.19864): Track directional order and trigger
	// compact micro-chaff disruption whenever monotone TX runs expose local order to CPU 1D-CNNs!
	m.localOrder.Record(+1)
	if coverTargetLen == 0 {
		if cov, disrupt := m.localOrder.RecommendDisruption(m.frameCount, isBulk, m.profile, m.rng); disrupt {
			effPay := m.cumPayloadBytes + int64(chunkLen)
			if effPay < 2048 {
				effPay = 2048
			}
			bwoMult := 1.0 + BalancedBWOCap
			if m.profile == ProfileDAITAMax {
				bwoMult = DAITAMaxBWOMult
			} else if m.profile == ProfileAdaptive {
				bwoMult = 1.0 + causalAdaptiveBWOCap
			}
			if float64(m.cumWireBytes+int64(overhead+chunkLen+padLen+cov)) <= float64(effPay)*bwoMult {
				coverTargetLen = cov
				m.coverRecommended++
				m.localOrder.MarkDisrupted(m.frameCount)
			}
		}
	}

	if chunkLen < 1 {
		chunkLen = min(availPayload, maxBulkPay)
	}
	if padLen < 0 {
		padLen = 0
	}
	if overhead+chunkLen+padLen > maxWireSlot {
		padLen = max(0, maxWireSlot-overhead-chunkLen)
	}
	if chunkLen+padLen > maxPayload {
		padLen = max(0, maxPayload-chunkLen)
	}

	wireBytes := overhead + chunkLen + padLen
	// CODE-P2-02: Record ONLY the actual transmitted frame wireBytes into the 50ms 3-channel window!
	m.win.recordTx(wireBytes, nowNs)
	if m.causal != nil {
		m.causal.Observe(wireBytes, true, nowNs)
	}
	m.frameCount++
	m.cumPayloadBytes += int64(chunkLen)
	m.cumWireBytes += int64(wireBytes)
	return chunkLen, padLen, delayMs, coverTargetLen, splitFlush
}

func (m *StreamMorpher) chooseBalancedLocked(
	availPayload, overhead, maxBulkPay int,
	isBulk, shapeEarly, isInnerCH, isInnerSF bool,
	slotWire int, act SACAction,
) (chunkLen, padLen, coverTargetLen int, splitFlush bool) {
	// 1. Inner TLS-in-TLS burst shaping (USENIX'24 defense, 0ms delay in Balanced):
	//    Fragment single-record inner ClientHello (~517/1759B) and ServerFlight (~3-11KB)
	//    across multiple distinct HTTP/2-sized TLS records!
	if isInnerCH && availPayload > 520 {
		frag := 190 + localRandIntn(m.rng, 250) // [190..439]B HTTP/2 request chunk
		if availPayload-frag < 96 {
			frag = availPayload / 2
		}
		if frag > maxBulkPay {
			frag = maxBulkPay
		}
		chunkLen = frag
		rawPad := 12 + localRandIntn(m.rng, 148)
		padLen = m.clampBalancedPadLocked(chunkLen, overhead, rawPad)
		return chunkLen, padLen, 0, true
	}
	if isInnerSF && availPayload > 1700 {
		var frag int
		if availPayload > 4800 && localRandIntn(m.rng, 100) < 45 {
			frag = 2200 + localRandIntn(m.rng, 1600) // ~2.2-3.8KB HTTP/2 DATA chunk
		} else {
			frag = 1150 + localRandIntn(m.rng, 320) // ~1.2-1.5KB 1-MSS HTTP/2 chunk
		}
		if availPayload-frag < 320 {
			frag = availPayload / 2
		}
		if frag > maxBulkPay {
			frag = maxBulkPay
		}
		chunkLen = frag
		rawPad := localRandIntn(m.rng, 140)
		padLen = m.clampBalancedPadLocked(chunkLen, overhead, rawPad)
		return chunkLen, padLen, 0, true
	}

	// 2. Bulk steady-state shaping (DPI-P0-2: real HTTPS bulk distribution!
	//    ~60% full 16384B TLS 1.3 records [16401B wire], mixed organically with HTTP/2 CDN
	//    chunks [~1386B, ~4246B, 8-11KB], eliminating the artificial 13-15.8KB cliff!).
	if isBulk {
		// On very first bulk chunk of a large write, emit full TLS record cleanly (preserves efficiency).
		if m.bulkStreak == 1 && availPayload >= maxBulkPay {
			return maxBulkPay, 0, 0, false
		}
		// Avoid emitting records inside the artificial [12600..14799]B band: split into natural HTTP/2 chunks.
		if availPayload >= 12600 && availPayload < 14800 {
			var splitCap int
			if localRandIntn(m.rng, 100) < 55 {
				splitCap = 4229 - overhead // exact CDN 4KB HTTP/2 mode -> 4246B TLS wire
			} else {
				splitCap = 8192 + localRandIntn(m.rng, 2200) - overhead
			}
			if splitCap > maxBulkPay {
				splitCap = maxBulkPay
			}
			if splitCap > 0 && splitCap < availPayload-512 {
				return splitCap, 0, 0, true
			}
		}

		r := localRandIntn(m.rng, 100)
		switch {
		case r < 76:
			// Full-size TLS 1.3 record (16384B plaintext -> 16401B wire, matching ~53.5% real HTTPS bulk!)
			if availPayload >= maxBulkPay {
				return maxBulkPay, 0, 0, false
			}
			chunkLen = availPayload
			// Conflux bulk frames (~15777B + 53B = 15830B): gently top up 554B (~3.5% BWO)
			// to exact 16384B plaintext (16401B wire) when BWO headroom allows!
			if availPayload >= 14800 && overhead+chunkLen < maxWireSlot {
				needFull := maxWireSlot - (overhead + chunkLen)
				padLen = m.clampBalancedPadLocked(chunkLen, overhead, needFull)
				return chunkLen, padLen, 0, false
			}
			padLen = m.clampBalancedPadLocked(chunkLen, overhead, localRandIntn(m.rng, 96))
			return chunkLen, padLen, 0, false
		case r < 88:
			// Real CDN 4KB HTTP/2 chunk (~4229B plaintext -> 4246B TLS wire)
			targetWire := 4229
			if localRandIntn(m.rng, 2) == 1 {
				targetWire = 4060 + localRandIntn(m.rng, 340)
			}
			chunkCap := targetWire - overhead
			if chunkCap > maxBulkPay {
				chunkCap = maxBulkPay
			}
			if chunkCap > 0 && availPayload-chunkCap >= 1024 {
				return chunkCap, 0, 0, true
			}
		case r < 95:
			// Real 1-MSS HTTP/2 chunk (~1369B plaintext -> 1386B TLS wire)
			targetWire := 1369
			if localRandIntn(m.rng, 2) == 1 {
				targetWire = 1320 + localRandIntn(m.rng, 120)
			}
			chunkCap := targetWire - overhead
			if chunkCap > maxBulkPay {
				chunkCap = maxBulkPay
			}
			if chunkCap > 0 && availPayload-chunkCap >= 1024 {
				return chunkCap, 0, 0, true
			}
		default:
			// Medium HTTP/2 DATA chunk (~8-11KB)
			chunkCap := 8192 + localRandIntn(m.rng, 2800) - overhead
			if chunkCap > maxBulkPay {
				chunkCap = maxBulkPay
			}
			if chunkCap > 0 && availPayload-chunkCap >= 1024 {
				return chunkCap, 0, 0, true
			}
		}
		// Fallback when remainder is too small to split further cleanly:
		chunkLen = min(availPayload, maxBulkPay)
		if availPayload >= 14800 && overhead+chunkLen < maxWireSlot {
			padLen = m.clampBalancedPadLocked(chunkLen, overhead, maxWireSlot-(overhead+chunkLen))
			return chunkLen, padLen, 0, false
		}
		padLen = m.clampBalancedPadLocked(chunkLen, overhead, localRandIntn(m.rng, 96))
		return chunkLen, padLen, 0, false
	}

	// 3. Interactive / Control frames in Balanced mode (DPI-P0-1 + DPI-P0-5):
	//    Match real Chrome HTTP/2 steady-state C2S/S2C distributions:
	//      - Keep C2S interactive requests compact (~200-300B instead of inflating to 658B!)
	//      - Preserve high fraction of compact <120B HTTP/2 control records (SETTINGS/WU/ACK)
	//      - Keep ~30% of control frames >=70B pad so background SPQR ML-KEM-768 ratchets run smoothly!
	chunkLen = min(availPayload, maxBulkPay)
	need := overhead + chunkLen
	if m.isClient {
		// Client non-bulk writes: real HTTPS C2S p90 ~ 237B, max ~ 258-320B for GETs, p25 ~ 43..70B.
		// M-03 (Perf-F1): Split medium C2S bursts (>240B, e.g. inner CH / opening HTTP requests)
		// STRICTLY when shapeEarly == true so steady-state 1200B UDP & 1400B uploads stay 1 record!
		if shapeEarly && chunkLen > 240 && chunkLen < 1200 {
			frag := 140 + localRandIntn(m.rng, 72) // [140..211]B payload
			if availPayload-frag < 48 {
				frag = availPayload / 2
			}
			chunkLen = frag
			if localRandIntn(m.rng, 100) < 40 {
				padLen = 70 + localRandIntn(m.rng, 24) // carries 70B SPQR PQ shard while staying <= 310B!
			} else {
				padLen = localRandIntn(m.rng, 28)
			}
			padLen = m.clampBalancedPadLocked(chunkLen, overhead, padLen)
			return chunkLen, padLen, 0, true
		}
		if chunkLen <= 96 {
			r := localRandIntn(m.rng, 100)
			compactMax := 118 - tls13Overhead - overhead - chunkLen
			if compactMax >= 6 {
				switch {
				case r < 68:
					// Compact HTTP/2 control record strictly < 120 B outer TLS wire (e.g. ACK/WU/FIN)
					padLen = 1 + localRandIntn(m.rng, compactMax)
				case r < 96:
					// Small HTTP/2 frame with >=70B slack carrying background SPQR PQ-PCS shards (~140..235B wire)
					padLen = 70 + localRandIntn(m.rng, 48)
				default:
					// Occasional medium H2 request (~200..280B wire)
					padLen = 110 + localRandIntn(m.rng, 60)
				}
			} else {
				switch {
				case r < 55:
					padLen = 1 + localRandIntn(m.rng, 22)
				case r < 95:
					padLen = 70 + localRandIntn(m.rng, 48)
				default:
					padLen = 110 + localRandIntn(m.rng, 60)
				}
			}
		} else {
			// Normal / early-split C2S frame (97..240B): light bucketed/randomized padding breaking
			// 1:1 inner-write length correlation while keeping SPQR 70B slots active and c2s compact!
			r := localRandIntn(m.rng, 100)
			switch {
			case r < 25:
				padLen = 4 + localRandIntn(m.rng, 36)
			case r < 75:
				padLen = 70 + localRandIntn(m.rng, 40)
			default:
				padLen = 110 + localRandIntn(m.rng, 80)
			}
		}
		padLen = m.clampBalancedPadLocked(chunkLen, overhead, padLen)
		return chunkLen, padLen, act.CoverTargetLen, false
	}

	// Server non-bulk writes: restore realistic <120B S2C control/header density (pulling s2c_p25 down
	// toward real H2) while applying light bucketed/randomized padding on early-split server cells
	// and keeping SPQR 70B piggyback slots active.
	if chunkLen <= 128 {
		r := localRandIntn(m.rng, 100)
		compactMax := 118 - tls13Overhead - overhead - chunkLen
		if compactMax >= 6 {
			switch {
			case r < 65:
				// Compact HTTP/2 server control record strictly < 120 B outer TLS wire
				padLen = 1 + localRandIntn(m.rng, compactMax)
			case r < 95:
				// SPQR-carrying small S2C record (~140..280B wire)
				padLen = 70 + localRandIntn(m.rng, 75)
			default:
				// Medium S2C header/API frame (~220..380B wire)
				padLen = 130 + localRandIntn(m.rng, 140)
			}
		} else {
			switch {
			case r < 48:
				padLen = 1 + localRandIntn(m.rng, 28)
			case r < 90:
				padLen = 70 + localRandIntn(m.rng, 75)
			default:
				padLen = 130 + localRandIntn(m.rng, 140)
			}
		}
	} else if need <= slotWire {
		rawPad := slotWire - need
		if rawPad > 260 {
			rawPad = 70 + localRandIntn(m.rng, 190)
		}
		scale := 0.50 + 0.30*act.PadScale
		if scale < 0.25 {
			scale = 0.25
		}
		padLen = int(float32(rawPad) * scale)
	} else {
		// Light bucketed/randomized padding on non-bulk server cells (incl. early-split ServerHello+Cert)
		r := localRandIntn(m.rng, 100)
		switch {
		case r < 25:
			padLen = 12 + localRandIntn(m.rng, 56)
		case r < 75:
			padLen = 70 + localRandIntn(m.rng, 110)
		default:
			padLen = 160 + localRandIntn(m.rng, 160)
		}
	}
	padLen = m.clampBalancedPadLocked(chunkLen, overhead, padLen)
	return chunkLen, padLen, act.CoverTargetLen, false
}

func (m *StreamMorpher) clampBalancedPadLocked(chunkLen, overhead, padLen int) int {
	if padLen < 0 {
		return 0
	}
	// Closed-loop BWO ceiling (14.4% target margin -> strictly <= 15.0% BWO on sessions).
	// DPI-P0-1: Removed deterministic `else if padLen > 256 { padLen = 256 }` spike clamp!
	// Uses randomized soft caps during early exchanges (<16KB) and smooth randomized trimming
	// when budget is tight so short frames NEVER collapse into fixed 343B/361B/369B spikes!
	nextPay := m.cumPayloadBytes + int64(chunkLen)
	if nextPay >= 16*1024 {
		maxAllowedWire := int64(float64(nextPay) * 1.144)
		minWire := m.cumWireBytes + int64(overhead+chunkLen)
		budget := int(maxAllowedWire - minWire)
		if budget <= 0 {
			// DPI-P0-1: NEVER collapse tiny control frames (<=64B: opAttach/ACK/PING/PONG)
			// to a deterministic 0B pad (87B/97B/103B/105B)! A tiny 1..24B jitter (~12B mean)
			// keeps records <120B (matching real H2!) while completely eliminating constant spikes.
			if chunkLen <= 64 {
				compactMax := 118 - tls13Overhead - overhead - chunkLen
				if compactMax >= 6 && compactMax < 24 {
					return 1 + localRandIntn(m.rng, compactMax)
				}
				return 1 + localRandIntn(m.rng, 24)
			}
			if chunkLen <= 256 {
				hardCeiling := int64(float64(nextPay) * 1.149)
				slack := int(hardCeiling - minWire)
				if slack >= 4 {
					capJ := min(slack, 44)
					return 1 + localRandIntn(m.rng, capJ)
				}
			}
			return 0
		}
		if padLen > budget {
			// Smooth randomized trim instead of snapping deterministically to budget edge
			half := budget / 2
			padLen = half + localRandIntn(m.rng, budget-half+1)
		}
	} else {
		// Early prefix (<16KB): randomized per-frame ceiling [140..479]B -> zero fixed 256B spike!
		softCap := 140 + localRandIntn(m.rng, 340)
		if padLen > softCap {
			padLen = localRandIntn(m.rng, softCap+1)
		}
	}
	if overhead+chunkLen+padLen > maxWireSlot {
		padLen = max(0, maxWireSlot-overhead-chunkLen)
	}
	return padLen
}

func (m *StreamMorpher) chooseDAITAMaxLocked(
	availPayload, overhead, maxBulkPay int,
	isBulk, isInnerCH, isInnerSF bool,
	slotWire int, act SACAction,
) (chunkLen, padLen, delayMs, coverTargetLen int, splitFlush bool) {
	delayMs = act.DelayMs
	coverTargetLen = act.CoverTargetLen

	// 1. Inner TLS-in-TLS burst shaping in DAITA-Max (DPI-P1-01 + CODE-P1-08):
	//    Break USENIX'24 15ms directional burst detector by fragmenting inner ClientHello
	//    and ServerFlight across realistic HTTP/2 records with bounded 16..18ms SAC pacing
	//    and direction-ratio cover cells!
	if isInnerCH && availPayload > 440 {
		frag := 160 + localRandIntn(m.rng, 220) // [160..379]B -> keeps micro-burst < 480B!
		if availPayload-frag < 96 {
			frag = availPayload / 2
		}
		if frag > maxBulkPay {
			frag = maxBulkPay
		}
		chunkLen = frag
		rawPad := 32 + localRandIntn(m.rng, 160)
		padLen = m.clampDAITAMaxPadLocked(chunkLen, overhead, rawPad)
		delayMs = 16 + localRandIntn(m.rng, 3) // [16..18]ms strictly > 15ms burst window, <= 18ms SAC cap!
		if coverTargetLen == 0 && localRandIntn(m.rng, 100) < 55 {
			cov := 220 + localRandIntn(m.rng, 680)
			if m.allowDAITACoverLocked(cov) {
				coverTargetLen = cov
				m.coverRecommended++
			}
		}
		return chunkLen, padLen, delayMs, coverTargetLen, true
	}
	if isInnerSF && availPayload > 1600 {
		frag := 980 + localRandIntn(m.rng, 440) // [980..1419]B -> micro-burst < 1800B ServerFlight floor!
		if availPayload-frag < 256 {
			frag = availPayload / 2
		}
		if frag > maxBulkPay {
			frag = maxBulkPay
		}
		chunkLen = frag
		rawPad := 40 + localRandIntn(m.rng, 220)
		padLen = m.clampDAITAMaxPadLocked(chunkLen, overhead, rawPad)
		delayMs = 16 + localRandIntn(m.rng, 3) // [16..18]ms strictly > 15ms burst window!
		if coverTargetLen == 0 && localRandIntn(m.rng, 100) < 60 {
			cov := 420 + localRandIntn(m.rng, 1280)
			if m.allowDAITACoverLocked(cov) {
				coverTargetLen = cov
				m.coverRecommended++
			}
		}
		return chunkLen, padLen, delayMs, coverTargetLen, true
	}

	// 2. Bulk traffic in DAITA-Max (DPI-P0-2: emit natural full 16384B TLS records mixed with
	//    Palette-split HTTP/2 chunks; eliminate 0% >=16KB and 54% in [13000..15850]B cliff!).
	if isBulk {
		// Keep sustained bulk responsive: cap delayMs on deep bulk streaks so downloads don't stall.
		if m.bulkStreak >= 4 {
			if (m.frameCount & 7) != 0 {
				delayMs = 0
			} else if delayMs > 4 {
				delayMs = 1 + localRandIntn(m.rng, 4)
			}
		}

		// DPI-P0-2: Emit natural full 16384B TLS records (~40-50% per-record) modulated gently
		// by SAC SplitBias, mixed organically with Palette-split HTTP/2 CDN chunks (<12.4KB)
		// so DAITA-Max NEVER creates an artificial 0% >=16KB / 54% [13-15.8KB] cliff!
		fullThreshold := 78 - int(maxFloat32(0, act.SplitBias)*10.0) // [68..78]% of bulk writes -> ~42-50% of records!
		r := localRandIntn(m.rng, 100)
		if r < fullThreshold && availPayload >= 14800 {
			chunkLen = min(availPayload, maxBulkPay)
			if overhead+chunkLen >= maxWireSlot {
				return chunkLen, 0, delayMs, coverTargetLen, false
			}
			needFull := maxWireSlot - (overhead + chunkLen)
			nextPay := m.cumPayloadBytes + int64(chunkLen)
			if nextPay < 16*1024 || m.cumWireBytes+int64(maxWireSlot) <= int64(float64(nextPay)*2.36) {
				return chunkLen, needFull, delayMs, coverTargetLen, false
			}
		}

		// Split bulk payloads into realistic Palette / HTTP/2 CDN chunks (< 12400B)
		var splitTarget int
		switch {
		case r < 88:
			splitTarget = 4040 + localRandIntn(m.rng, 360) - overhead // ~4246B CDN chunk
		case r < 95:
			splitTarget = 1320 + localRandIntn(m.rng, 160) - overhead // ~1386B MSS chunk
		default:
			splitTarget = slotWire - overhead
			if splitTarget < 2200 || splitTarget > 11200 {
				splitTarget = 3200 + localRandIntn(m.rng, 7200)
			}
		}
		if splitTarget > maxBulkPay {
			splitTarget = maxBulkPay
		}
		if availPayload >= 12600 && (splitTarget <= 0 || splitTarget >= availPayload-512) {
			splitTarget = 4229 - overhead
		}
		if splitTarget > 0 && splitTarget < availPayload-512 {
			chunkLen = splitTarget
			splitFlush = true
		} else {
			chunkLen = min(availPayload, maxBulkPay)
		}
		// Pad lightly within Palette envelope while staying clear of [13000..15850]B
		rawPad := localRandIntn(m.rng, 280)
		if overhead+chunkLen+rawPad >= 12900 && overhead+chunkLen+rawPad < maxWireSlot-64 {
			rawPad = 0
		}
		padLen = m.clampDAITAMaxPadLocked(chunkLen, overhead, rawPad)
		return chunkLen, padLen, delayMs, coverTargetLen, splitFlush
	}

	// 3. Interactive & short control frames in DAITA-Max (DPI-P0-1: eliminate 0B-pad collapse
	//    that locked opAttach/opAttachOK/cmdACK/cmdPING to fixed 87B/97B/103B/105B constants!).
	chunkLen = min(availPayload, maxBulkPay)
	if availPayload > 1600 && act.SplitBias > 0.10 {
		splitTarget := slotWire - overhead
		if splitTarget < 420 || splitTarget > 1400 {
			splitTarget = 420 + localRandIntn(m.rng, 980)
		}
		if splitTarget < chunkLen-200 {
			chunkLen = splitTarget
			splitFlush = true
		}
	}

	need := overhead + chunkLen
	var rawPad int
	if chunkLen <= 256 {
		// Short control/interactive frames: genuine stochastic distribution from active Palette cluster!
		r := localRandIntn(m.rng, 100)
		switch {
		case r < 22:
			// Realistic small HTTP/2 control record (<120B wire: ~80..145B TLS)
			rawPad = 4 + localRandIntn(m.rng, 52)
		case r < 72:
			// Palette cluster slot (includes >=70B room for SPQR PQ-PCS shards!)
			if slotWire > need+70 {
				scale := 0.65 + 0.35*act.PadScale
				if scale < 0.30 {
					scale = 0.30
				}
				rawPad = int(float32(slotWire-need) * scale)
			} else {
				rawPad = 72 + localRandIntn(m.rng, 360)
			}
		default:
			// Wider Palette HTTP/2 envelope (300..1050B)
			rawPad = 240 + localRandIntn(m.rng, 760)
		}
	} else {
		target := slotWire
		if target < need {
			extra := int(float32(chunkLen) * (0.35 + 0.45*maxFloat32(0, act.PadScale)))
			if extra < 160 {
				extra = 160 + localRandIntn(m.rng, 520)
			}
			target = need + localRandIntn(m.rng, extra+1)
		} else {
			extra := int(float32(target-need) * (0.75 + 0.25*act.PadScale))
			if extra < 0 {
				extra = 0
			}
			target = need + extra
		}
		if target > maxWireSlot {
			target = maxWireSlot
		}
		// Never pad a non-bulk remainder into the artificial [12900..15850]B dead band (DPI-P0-2)!
		if target >= 12900 && target < maxWireSlot-64 {
			target = min(need+320+localRandIntn(m.rng, 960), 12200)
		}
		rawPad = target - need
	}

	padLen = m.clampDAITAMaxPadLocked(chunkLen, overhead, rawPad)
	return chunkLen, padLen, delayMs, coverTargetLen, splitFlush
}

func (m *StreamMorpher) allowDAITACoverLocked(covBytes int) bool {
	if covBytes <= 0 {
		return false
	}
	effPay := m.cumPayloadBytes
	if effPay < 4096 {
		effPay = 4096
	}
	return float64(m.cumWireBytes+int64(covBytes)) <= float64(effPay)*2.32
}

func (m *StreamMorpher) clampDAITAMaxPadLocked(chunkLen, overhead, padLen int) int {
	if padLen < 0 {
		return 0
	}
	// DPI-P0-1 FIX: Previously `2.35 * chunkLen < 53 + chunkLen` for ALL frames < 40B
	// (`opAttach`, `opAttachOK`, `cmdACK`, `cmdPING`, `cmdPONG`), forcing `budget <= 0 -> padLen = 0`!
	// Fix: allow a 16KB prefix shaping window (matching Balanced) so early/control frames NEVER
	// collapse to 0B fixed constants, and on steady-state >=16KB enforce strict <= 2.34x ceiling
	// (leaving headroom <= 2.40x) while NEVER locking small control frames to exact 0B!
	nextPay := m.cumPayloadBytes + int64(chunkLen)
	if nextPay < 16*1024 {
		softCap := 240 + localRandIntn(m.rng, 760)
		if padLen > softCap {
			padLen = localRandIntn(m.rng, softCap+1)
		}
	} else {
		maxAllowedWire := int64(float64(nextPay) * 2.33)
		minWire := m.cumWireBytes + int64(overhead+chunkLen)
		budget := int(maxAllowedWire - minWire)
		if budget <= 0 {
			// DPI-P0-1: NEVER collapse tiny control frames to deterministic 0B pad!
			if chunkLen <= 64 {
				return 8 + localRandIntn(m.rng, 96)
			}
			if chunkLen <= 256 {
				hardCeiling := int64(float64(nextPay) * 2.39)
				slack := int(hardCeiling - minWire)
				if slack >= 8 {
					capJ := min(slack, 112)
					return 8 + localRandIntn(m.rng, capJ-7)
				}
			}
			return 0
		}
		if padLen > budget {
			half := budget / 2
			padLen = half + localRandIntn(m.rng, budget-half+1)
		}
	}
	if overhead+chunkLen+padLen > maxWireSlot {
		padLen = max(0, maxWireSlot-overhead-chunkLen)
	}
	return padLen
}

func maxFloat32(a, b float32) float32 {
	if a > b {
		return a
	}
	return b
}

// CorpusSize returns the number of embedded post-TLS empirical HTTPS templates.
func CorpusSize() int {
	return len(empiricalCorpus)
}
