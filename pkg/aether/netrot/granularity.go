package netrot

import (
	"fmt"
	"math"
	"net/netip"
	"time"
)

// CensorshipGranularity identifies the IPv6 prefix scope at which blocking occurs.
type CensorshipGranularity uint8

const (
	GranularityNone      CensorshipGranularity = iota // Target reachable; no block detected
	Granularity128                                    // Single /128 host IP blocked; siblings in /64 work
	Granularity64                                     // Entire /64 subnet blocked; sibling /64s in /48 work
	Granularity48                                     // Entire /48 allocation blocked; external /48s work
	GranularityUncertain                              // Insufficient probe evidence to disambiguate
)

// String returns the canonical CIDR scope label.
func (g CensorshipGranularity) String() string {
	switch g {
	case GranularityNone:
		return "none"
	case Granularity128:
		return "/128"
	case Granularity64:
		return "/64"
	case Granularity48:
		return "/48"
	default:
		return "uncertain"
	}
}

// MitigationAction is the countermeasure recommended for a detected block granularity.
type MitigationAction uint8

const (
	ActionNone            MitigationAction = iota
	ActionRotateIID                        // Rotate 64-bit IID within same /64 (instant, zero cost)
	ActionSwitchSubnet64                   // Move to another /64 subnet inside the same /48
	ActionMigratePrefix48                  // Fail over to a spot instance in another /48 / ASN
)

// String returns a human-readable mitigation recommendation.
func (a MitigationAction) String() string {
	switch a {
	case ActionNone:
		return "none"
	case ActionRotateIID:
		return "rotate-iid-in-64"
	case ActionSwitchSubnet64:
		return "switch-subnet-64"
	case ActionMigratePrefix48:
		return "migrate-provider-48"
	default:
		return "unknown"
	}
}

// ProbeObservation records a single reachability probe to an IPv6 endpoint.
type ProbeObservation struct {
	Addr      netip.Addr
	Success   bool
	Timestamp time.Time
}

// GranularityReport summarizes the inferred censorship prefix granularity and evidence.
type GranularityReport struct {
	Granularity        CensorshipGranularity
	Action             MitigationAction
	Confidence         float64
	TargetAddr         netip.Addr
	Prefix64           netip.Prefix
	Prefix48           netip.Prefix
	TargetPassRate     float64
	Sibling128PassRate float64
	Sibling64PassRate  float64
	External48PassRate float64
	TargetSamples      int
	Sibling128Samples  int
	Sibling64Samples   int
	External48Samples  int
	Reason             string
}

// ClassifierConfig tunes thresholds for /128 vs /64 vs /48 block classification.
type ClassifierConfig struct {
	BlockThreshold   float64 // Pass rate <= BlockThreshold is considered blocked (default 0.30)
	HealthyThreshold float64 // Pass rate >= HealthyThreshold is considered reachable (default 0.70)
	MinSamples       int     // Minimum observations per tier for a confident decision (default 3)
}

// DefaultClassifierConfig returns standard censorship granularity thresholds.
func DefaultClassifierConfig() ClassifierConfig {
	return ClassifierConfig{
		BlockThreshold:   0.30,
		HealthyThreshold: 0.70,
		MinSamples:       3,
	}
}

// GranularityClassifier classifies IPv6 censorship scope (/128, /64, /48, or none)
// by comparing target host reachability against sibling /128s, sibling /64s, and external /48s.
type GranularityClassifier struct {
	cfg ClassifierConfig
}

// NewGranularityClassifier constructs a new IPv6 censorship granularity classifier.
func NewGranularityClassifier(cfg ClassifierConfig) *GranularityClassifier {
	if cfg.BlockThreshold <= 0 {
		cfg.BlockThreshold = 0.30
	}
	if cfg.HealthyThreshold <= 0 {
		cfg.HealthyThreshold = 0.70
	}
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = 3
	}
	return &GranularityClassifier{cfg: cfg}
}

type bucketStat struct {
	ok    int
	total int
}

func (b bucketStat) rate() float64 {
	if b.total == 0 {
		return math.NaN()
	}
	return float64(b.ok) / float64(b.total)
}

func prefixOf(addr netip.Addr, bits int) netip.Prefix {
	p, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p.Masked()
}

// Classify infers the censorship scope affecting target given a batch of IPv6 probe results.
func (c *GranularityClassifier) Classify(target netip.Addr, observations []ProbeObservation) GranularityReport {
	rep := GranularityReport{
		Granularity: GranularityUncertain,
		Action:      ActionNone,
		TargetAddr:  target,
	}
	if !target.IsValid() || !target.Is6() || target.Is4In6() {
		rep.Reason = "invalid IPv6 target address"
		return rep
	}

	p64 := prefixOf(target, 64)
	p48 := prefixOf(target, 48)
	rep.Prefix64 = p64
	rep.Prefix48 = p48

	var targetStat, sib128Stat, sib64Stat, ext48Stat bucketStat
	for _, obs := range observations {
		if !obs.Addr.IsValid() || !obs.Addr.Is6() || obs.Addr.Is4In6() {
			continue
		}
		switch {
		case obs.Addr == target:
			targetStat.total++
			if obs.Success {
				targetStat.ok++
			}
		case p64.Contains(obs.Addr):
			sib128Stat.total++
			if obs.Success {
				sib128Stat.ok++
			}
		case p48.Contains(obs.Addr):
			sib64Stat.total++
			if obs.Success {
				sib64Stat.ok++
			}
		default:
			ext48Stat.total++
			if obs.Success {
				ext48Stat.ok++
			}
		}
	}

	rep.TargetSamples = targetStat.total
	rep.Sibling128Samples = sib128Stat.total
	rep.Sibling64Samples = sib64Stat.total
	rep.External48Samples = ext48Stat.total

	if targetStat.total > 0 {
		rep.TargetPassRate = targetStat.rate()
	}
	if sib128Stat.total > 0 {
		rep.Sibling128PassRate = sib128Stat.rate()
	}
	if sib64Stat.total > 0 {
		rep.Sibling64PassRate = sib64Stat.rate()
	}
	if ext48Stat.total > 0 {
		rep.External48PassRate = ext48Stat.rate()
	}

	if targetStat.total < c.cfg.MinSamples {
		rep.Reason = fmt.Sprintf("insufficient target probes (%d < %d)", targetStat.total, c.cfg.MinSamples)
		return rep
	}

	// Step 1: If target itself is healthy, there is no censorship block.
	if rep.TargetPassRate >= c.cfg.HealthyThreshold {
		rep.Granularity = GranularityNone
		rep.Action = ActionNone
		rep.Confidence = confidenceFromCount(targetStat.total, rep.TargetPassRate)
		rep.Reason = fmt.Sprintf("target %s reachable (pass rate %.1f%%)", target, rep.TargetPassRate*100)
		return rep
	}

	if rep.TargetPassRate > c.cfg.BlockThreshold {
		rep.Granularity = GranularityUncertain
		rep.Action = ActionRotateIID
		rep.Confidence = 0.4
		rep.Reason = fmt.Sprintf("target degraded (%.1f%%) between block and healthy thresholds", rep.TargetPassRate*100)
		return rep
	}

	// Step 2: Target /128 is blocked. Compare against sibling /128 addresses inside the SAME /64.
	if sib128Stat.total >= c.cfg.MinSamples {
		if rep.Sibling128PassRate >= c.cfg.HealthyThreshold {
			rep.Granularity = Granularity128
			rep.Action = ActionRotateIID
			rep.Confidence = confidenceFromGap(targetStat.total+sib128Stat.total, rep.Sibling128PassRate-rep.TargetPassRate)
			rep.Reason = fmt.Sprintf("/128 host block: target %.1f%% vs same-/64 siblings %.1f%%",
				rep.TargetPassRate*100, rep.Sibling128PassRate*100)
			return rep
		}
	} else {
		rep.Reason = fmt.Sprintf("target blocked (%.1f%%) but need >= %d sibling-/128 probes in %s",
			rep.TargetPassRate*100, c.cfg.MinSamples, p64)
		return rep
	}

	// Step 3: Both target and sibling /128s inside /64 are blocked.
	// Compare against sibling /64 subnets inside the SAME /48.
	if rep.Sibling128PassRate <= c.cfg.BlockThreshold {
		if sib64Stat.total >= c.cfg.MinSamples {
			if rep.Sibling64PassRate >= c.cfg.HealthyThreshold {
				rep.Granularity = Granularity64
				rep.Action = ActionSwitchSubnet64
				rep.Confidence = confidenceFromGap(sib128Stat.total+sib64Stat.total, rep.Sibling64PassRate-rep.Sibling128PassRate)
				rep.Reason = fmt.Sprintf("/64 subnet block: %s pass rate %.1f%% vs sibling /64s in %s at %.1f%%",
					p64, rep.Sibling128PassRate*100, p48, rep.Sibling64PassRate*100)
				return rep
			}
			if rep.Sibling64PassRate <= c.cfg.BlockThreshold {
				// Step 4: Entire /48 is failing; verify external /48 reachability if present
				// (to rule out total client offline outage) or report /48 block.
				if ext48Stat.total >= c.cfg.MinSamples && rep.External48PassRate < c.cfg.HealthyThreshold {
					rep.Granularity = GranularityUncertain
					rep.Action = ActionNone
					rep.Confidence = 0.25
					rep.Reason = fmt.Sprintf("all tested /48 prefixes failing (external %.1f%%): likely local outage", rep.External48PassRate*100)
					return rep
				}
				rep.Granularity = Granularity48
				rep.Action = ActionMigratePrefix48
				gap := 1.0 - rep.Sibling64PassRate
				if ext48Stat.total >= c.cfg.MinSamples {
					gap = rep.External48PassRate - rep.Sibling64PassRate
				}
				rep.Confidence = confidenceFromGap(targetStat.total+sib128Stat.total+sib64Stat.total+ext48Stat.total, gap)
				rep.Reason = fmt.Sprintf("/48 allocation block: %s subnets failing (%.1f%%), external /48s reachable (%.1f%%)",
					p48, rep.Sibling64PassRate*100, rep.External48PassRate*100)
				return rep
			}
		} else {
			rep.Reason = fmt.Sprintf("/64 %s failing (%.1f%%) but need >= %d sibling-/64 probes in %s",
				p64, rep.Sibling128PassRate*100, c.cfg.MinSamples, p48)
			return rep
		}
	}

	rep.Reason = "ambiguous intermediate pass rates across prefix tiers"
	return rep
}

func confidenceFromCount(samples int, rate float64) float64 {
	c := (1.0 - math.Exp(-float64(samples)/6.0)) * rate
	if c > 0.999 {
		return 0.999
	}
	if c < 0 {
		return 0
	}
	return c
}

func confidenceFromGap(samples int, gap float64) float64 {
	if gap < 0 {
		gap = 0
	}
	if gap > 1 {
		gap = 1
	}
	c := (1.0 - math.Exp(-float64(samples)/8.0)) * gap
	if c > 0.999 {
		return 0.999
	}
	return c
}
