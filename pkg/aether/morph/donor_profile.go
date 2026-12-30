package morph

import (
	"sync/atomic"
	"time"
)

// =============================================================================
// Per-Donor Empirical HTTP/2 Template Heuristic (inspired by CenShaper, arXiv:2611.31016):
//
// Lightweight template profiler that probes the active Reality donor with 3-5 HTTP/2 GETs
// and derives empirical record-size hints for StreamMorpher (NOT a full generative ML model
// trained on millions of ISP connections; see docs/spec/THREAT_MODEL.md).
// =============================================================================

// DonorTrafficProfile captures the empirical post-TLS HTTP/2 traffic footprint of a
// specific Reality donor server. Instances are treated as immutable after publication.
type DonorTrafficProfile struct {
	DonorSNI     string
	DonorAddr    string
	C2SRecords   []int    // Post-TLS HTTP/2 client AppData TLS record lengths (wire bytes)
	C2SIATMs     []uint16 // Empirical C2S inter-arrival times (ms)
	S2CRecords   []int    // Post-TLS HTTP/2 server AppData TLS record lengths (wire bytes)
	S2CIATMs     []uint16 // Empirical S2C inter-arrival times (ms)
	BurstLengths []int    // Consecutive S2C/C2S burst packet counts
	DirRatio50ms float32  // Empirical C2S / (C2S + S2C) byte share in [0.05..0.95]
	MeanIATMs    uint16   // Mean post-TLS IAT (ms)
	ProbedAt     time.Time
}

// Valid reports whether p holds enough real post-TLS observations to drive shaping.
func (p *DonorTrafficProfile) Valid() bool {
	if p == nil {
		return false
	}
	return len(p.C2SRecords) >= 2 && len(p.S2CRecords) >= 2
}

// Clone returns an immutable deep copy of p.
func (p *DonorTrafficProfile) Clone() *DonorTrafficProfile {
	if p == nil {
		return nil
	}
	return &DonorTrafficProfile{
		DonorSNI:     p.DonorSNI,
		DonorAddr:    p.DonorAddr,
		C2SRecords:   append([]int(nil), p.C2SRecords...),
		C2SIATMs:     append([]uint16(nil), p.C2SIATMs...),
		S2CRecords:   append([]int(nil), p.S2CRecords...),
		S2CIATMs:     append([]uint16(nil), p.S2CIATMs...),
		BurstLengths: append([]int(nil), p.BurstLengths...),
		DirRatio50ms: p.DirRatio50ms,
		MeanIATMs:    p.MeanIATMs,
		ProbedAt:     p.ProbedAt,
	}
}

func sanitizeWireRecordLen(v int) int {
	minWire := minWireSlot + tls13Overhead
	maxWire := maxWireSlot + tls13Overhead
	if v < minWire {
		return minWire
	}
	if v > maxWire {
		return maxWire
	}
	return v
}

// ToFlowTemplate converts an empirical DonorTrafficProfile into a FlowTemplate usable
// directly by StreamMorpher (CenShaper per-server distribution).
func (p *DonorTrafficProfile) ToFlowTemplate() FlowTemplate {
	if !p.Valid() {
		return FlowTemplate{}
	}
	c2s := make([]int, len(p.C2SRecords))
	for i, v := range p.C2SRecords {
		c2s[i] = sanitizeWireRecordLen(v)
	}
	s2c := make([]int, len(p.S2CRecords))
	for i, v := range p.S2CRecords {
		s2c[i] = sanitizeWireRecordLen(v)
	}
	meanIAT := p.MeanIATMs
	if meanIAT == 0 {
		meanIAT = 18
	}
	c2sIAT := make([]uint16, len(c2s))
	for i := range c2sIAT {
		if i < len(p.C2SIATMs) {
			c2sIAT[i] = p.C2SIATMs[i]
		} else {
			c2sIAT[i] = meanIAT
		}
	}
	s2cIAT := make([]uint16, len(s2c))
	for i := range s2cIAT {
		if i < len(p.S2CIATMs) {
			s2cIAT[i] = p.S2CIATMs[i]
		} else {
			s2cIAT[i] = meanIAT
		}
	}
	dir := p.DirRatio50ms
	if dir < 0.05 || dir > 0.95 {
		dir = 0.22
	}
	return FlowTemplate{
		Site:         p.DonorSNI,
		ClusterID:    0,
		Class:        ClassInteractive,
		DirRatio50ms: dir,
		C2S:          c2s,
		C2SIAT:       c2sIAT,
		S2C:          s2c,
		S2CIAT:       s2cIAT,
	}
}

var activeDonorProfile atomic.Pointer[DonorTrafficProfile]

// SetActiveDonorProfile publishes a newly probed per-donor HTTP/2 traffic profile
// (lock-free) so all newly created StreamMorphers immediately inherit the exact
// active Reality donor's empirical footprint (CenShaper). Passing nil clears it.
func SetActiveDonorProfile(p *DonorTrafficProfile) {
	if !p.Valid() {
		activeDonorProfile.Store(nil)
		return
	}
	activeDonorProfile.Store(p.Clone())
}

// SetActiveDonorProfileIfAddr publishes p strictly when p.Valid() and p.DonorAddr matches
// expectedAddr (non-empty), guarding against stale asynchronous probe overwrites (RL-09).
func SetActiveDonorProfileIfAddr(expectedAddr string, p *DonorTrafficProfile) bool {
	if expectedAddr == "" || !p.Valid() || p.DonorAddr != expectedAddr {
		return false
	}
	activeDonorProfile.Store(p.Clone())
	return true
}

// ActiveDonorProfile returns the currently active per-donor traffic profile, or nil.
func ActiveDonorProfile() *DonorTrafficProfile {
	return activeDonorProfile.Load()
}

// ClearActiveDonorProfile resets the global per-donor traffic profile back to static Palette clusters.
func ClearActiveDonorProfile() {
	activeDonorProfile.Store(nil)
}
