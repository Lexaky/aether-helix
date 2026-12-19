package observatory

import (
	"fmt"
	"sync"
)

// PolicyAction specifies the automated countermeasure recommended by the TSPU Observatory.
type PolicyAction uint8

const (
	PolicyKeepCurrent PolicyAction = iota
	PolicyWaterV2HotSwap
	PolicyCarrierFailover
	PolicyProbeRecovery
)

// String returns a canonical action name.
func (a PolicyAction) String() string {
	switch a {
	case PolicyKeepCurrent:
		return "keep-current"
	case PolicyWaterV2HotSwap:
		return "water-v2-watm-hotswap"
	case PolicyCarrierFailover:
		return "carrier-failover"
	case PolicyProbeRecovery:
		return "probe-recovery"
	default:
		return "unknown"
	}
}

// PolicyRecommendation is emitted by Observatory on every probe observation.
type PolicyRecommendation struct {
	ChannelID          string
	ProbeIndex         int
	Action             PolicyAction
	TriggerSource      string // "", "CUSUM", "BOCPD", "CUSUM+BOCPD"
	CUSUMDownward      float64
	BOCPDChangeProb    float64
	PosteriorPassRate  float64
	ShortRunPassRate   float64
	DropMagnitude      float64
	CurrentCarrier     string
	RecommendedCarrier string
	Reason             string
}

// ObservatoryConfig configures the integrated TSPU change-point observatory.
type ObservatoryConfig struct {
	ChannelID               string
	Carriers                []string // Ordered failover list, e.g. ["masque-quic", "anytls-tcp", "obscura-rtp"]
	CUSUM                   CUSUMConfig
	BOCPD                   BOCPDConfig
	RequireConsensus        bool    // If true, require BOTH CUSUM and BOCPD alarms; default false (either triggers)
	SevereDropPassThreshold float64 // Below this pass rate, prioritize WATER v2 WATM hot-swap first (default 0.50)
}

// DefaultObservatoryConfig returns production TSPU Observatory defaults.
func DefaultObservatoryConfig(channelID string) ObservatoryConfig {
	return ObservatoryConfig{
		ChannelID:               channelID,
		Carriers:                []string{"masque-quic", "anytls-tcp", "reality-tls", "obscura-rtp"},
		CUSUM:                   DefaultCUSUMConfig(),
		BOCPD:                   DefaultBOCPDConfig(),
		RequireConsensus:        false,
		SevereDropPassThreshold: 0.50,
	}
}

// Observatory monitors a TSPU probe stream with parallel CUSUM + Beta-Binomial BOCPD
// detectors and automatically recommends signed WATER v2 WATM hot-swaps or carrier failover.
type Observatory struct {
	mu sync.RWMutex

	cfg        ObservatoryConfig
	cusum      *CUSUMDetector
	bocpd      *BOCPDDetector
	carrierIdx int
	watmSwaps  int
	probeIdx   int
}

// NewObservatory constructs an integrated TSPU Observatory instance.
func NewObservatory(cfg ObservatoryConfig) (*Observatory, error) {
	if len(cfg.Carriers) == 0 {
		cfg.Carriers = []string{"masque-quic", "anytls-tcp", "reality-tls", "obscura-rtp"}
	}
	if cfg.SevereDropPassThreshold <= 0 {
		cfg.SevereDropPassThreshold = 0.50
	}
	cusum, err := NewCUSUMDetector(cfg.CUSUM)
	if err != nil {
		return nil, err
	}
	bocpd, err := NewBOCPDDetector(cfg.BOCPD)
	if err != nil {
		return nil, err
	}
	return &Observatory{
		cfg:   cfg,
		cusum: cusum,
		bocpd: bocpd,
	}, nil
}

// Observe ingests a single Bernoulli reachability probe result and returns an
// immediate policy recommendation if CUSUM or BOCPD detects a censorship regime shift.
func (o *Observatory) Observe(pass bool) PolicyRecommendation {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.probeIdx++
	cu := o.cusum.Update(pass)
	bu := o.bocpd.Update(pass)

	curCarrier := o.cfg.Carriers[o.carrierIdx]
	rec := PolicyRecommendation{
		ChannelID:          o.cfg.ChannelID,
		ProbeIndex:         o.probeIdx,
		Action:             PolicyKeepCurrent,
		CUSUMDownward:      cu.DownwardStat,
		BOCPDChangeProb:    bu.ChangePointProb,
		PosteriorPassRate:  bu.PosteriorPassRate,
		ShortRunPassRate:   bu.ShortRunPassRate,
		DropMagnitude:      bu.LongRunPassRate - bu.ShortRunPassRate,
		CurrentCarrier:     curCarrier,
		RecommendedCarrier: curCarrier,
		Reason:             "channel nominal",
	}

	triggered := false
	switch {
	case cu.DownwardAlarm && bu.DownwardAlarm:
		rec.TriggerSource = "CUSUM+BOCPD"
		triggered = true
	case !o.cfg.RequireConsensus && cu.DownwardAlarm:
		rec.TriggerSource = "CUSUM"
		triggered = true
	case !o.cfg.RequireConsensus && bu.DownwardAlarm:
		rec.TriggerSource = "BOCPD"
		triggered = true
	}

	if triggered {
		nextCarrier := o.cfg.Carriers[(o.carrierIdx+1)%len(o.cfg.Carriers)]
		// On initial severe DPI drop, trigger signed WATER v2 WATM hot-swap first;
		// if a WATM hot-swap has already been attempted on this carrier, escalate to carrier failover.
		if o.watmSwaps == 0 && (bu.ShortRunPassRate <= o.cfg.SevereDropPassThreshold || cu.DownwardStat >= o.cfg.CUSUM.DownwardThreshold) {
			rec.Action = PolicyWaterV2HotSwap
			rec.RecommendedCarrier = curCarrier
			rec.Reason = fmt.Sprintf("%s detected TSPU pass-rate drop (short=%.1f%%, CUSUM=%.2f, BOCPD P_cp=%.3f): trigger signed WATER v2 WATM hot-swap",
				rec.TriggerSource, bu.ShortRunPassRate*100, cu.DownwardStat, bu.ChangePointProb)
		} else {
			rec.Action = PolicyCarrierFailover
			rec.RecommendedCarrier = nextCarrier
			rec.Reason = fmt.Sprintf("%s detected persistent TSPU degradation (short=%.1f%%, CUSUM=%.2f, BOCPD P_cp=%.3f): failover %s -> %s",
				rec.TriggerSource, bu.ShortRunPassRate*100, cu.DownwardStat, bu.ChangePointProb, curCarrier, nextCarrier)
		}
		return rec
	}

	if cu.UpwardAlarm {
		rec.Action = PolicyProbeRecovery
		rec.TriggerSource = "CUSUM"
		rec.Reason = fmt.Sprintf("upward pass-rate shift detected (CUSUM_up=%.2f): probe primary carrier recovery", cu.UpwardStat)
	}
	return rec
}

// ApplyPolicySwitch commits a recommended policy action (WATM hot-swap or carrier
// failover) and resets the change-point detectors for the new transport regime.
func (o *Observatory) ApplyPolicySwitch(action PolicyAction) string {
	o.mu.Lock()
	defer o.mu.Unlock()

	switch action {
	case PolicyWaterV2HotSwap:
		o.watmSwaps++
		o.cusum.Reset()
		o.bocpd.Reset()
	case PolicyCarrierFailover:
		o.carrierIdx = (o.carrierIdx + 1) % len(o.cfg.Carriers)
		o.watmSwaps = 0
		o.cusum.Reset()
		o.bocpd.Reset()
	}
	return o.cfg.Carriers[o.carrierIdx]
}

// CurrentCarrier returns the currently active carrier name.
func (o *Observatory) CurrentCarrier() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.cfg.Carriers[o.carrierIdx]
}
