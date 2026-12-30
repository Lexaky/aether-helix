package morph

import "time"

// =============================================================================
// Helix v7.6 P2-A (obfsgen, arXiv:2611.15019):
//   Schedule-Driven Slot Shaping for DAITA-Max & Balanced Early Window
//
// Unlike purely application-driven obfuscators (whose wire packet timing and
// bursts mirror inner Write() calls), Schedule-Driven Slot Mode draws a
// transmission schedule (target wire record size + inter-slot delay) directly
// from the active CenShaper Per-Donor Traffic Profile (or Palette k-anonymous
// cluster), decoupling wire pacing from application writes and filling short
// idle gaps with cover + SPQR shards within the closed-loop BWO cap.
// =============================================================================

const (
	// DefaultBalancedScheduleWindow limits schedule-driven pacing in ProfileBalanced
	// strictly to the initial connection classification window so steady-state bulk
	// downloads remain at full steady-state wire speed with 0ms added delay.
	DefaultBalancedScheduleWindow = 1500 * time.Millisecond

	// DefaultBalancedScheduleMaxSlots caps the number of early scheduled slots in ProfileBalanced.
	DefaultBalancedScheduleMaxSlots = 12

	// DefaultMaxIdleCoverSlots bounds consecutive cover slots during quiet periods to
	// preserve mobile battery while still obscuring short interactive inter-message pauses.
	DefaultMaxIdleCoverSlots = 6
)

// SlotScheduleEvent describes the next wire transmission slot produced by the schedule-driven engine.
type SlotScheduleEvent struct {
	TargetWireLen int           // Target outer Helix cell size (bytes, excluding 17B TLS overhead)
	Delay         time.Duration // Time to wait before emitting this slot
	EmitCover     bool          // True if an idle slot should emit an encrypted cover/SPQR cell
}

// ScheduleConfig tunes schedule-driven slot generation. Zero values use safe defaults.
type ScheduleConfig struct {
	BalancedEarlyWindow time.Duration
	BalancedMaxSlots    int
	MaxIdleCoverSlots   int
	MinSlotInterval     time.Duration
	MaxSlotInterval     time.Duration
}

func (c ScheduleConfig) withDefaults(prof StealthProfile) ScheduleConfig {
	if c.BalancedEarlyWindow <= 0 {
		c.BalancedEarlyWindow = DefaultBalancedScheduleWindow
	}
	if c.BalancedMaxSlots <= 0 {
		c.BalancedMaxSlots = DefaultBalancedScheduleMaxSlots
	}
	if c.MaxIdleCoverSlots <= 0 {
		c.MaxIdleCoverSlots = DefaultMaxIdleCoverSlots
	}
	if prof == ProfileDAITAMax {
		if c.MinSlotInterval <= 0 {
			c.MinSlotInterval = 4 * time.Millisecond
		}
		if c.MaxSlotInterval <= 0 {
			c.MaxSlotInterval = 32 * time.Millisecond
		}
	} else {
		if c.MinSlotInterval <= 0 {
			c.MinSlotInterval = 1 * time.Millisecond
		}
		if c.MaxSlotInterval <= 0 {
			c.MaxSlotInterval = 12 * time.Millisecond
		}
	}
	if c.MaxSlotInterval < c.MinSlotInterval {
		c.MaxSlotInterval = c.MinSlotInterval
	}
	return c
}

// RecordScheduledDataCell accounts a schedule-driven data frame emitted by an external
// slot pacer into the morpher's closed-loop BWO budget, 50ms 3-channel window, local-order
// tracker, and causal controller so NextScheduledSlot idle cover stays properly budgeted (RL-11).
func (m *StreamMorpher) RecordScheduledDataCell(payloadBytes, wireBytes int) {
	if payloadBytes < 0 {
		payloadBytes = 0
	}
	if wireBytes <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	m.mu.Lock()
	m.frameCount++
	m.cumPayloadBytes += int64(payloadBytes)
	m.cumWireBytes += int64(wireBytes)
	m.win.recordTx(wireBytes, nowNs)
	m.localOrder.Record(+1)
	if m.causal != nil {
		m.causal.Observe(wireBytes, true, nowNs)
	}
	m.mu.Unlock()
}

// NextScheduledSlot computes the next schedule-driven slot from the active Per-Donor
// Traffic Profile (or Palette cluster fallback).
// Returns (ev, true) while schedule-driven mode is active, or (zero, false) once
// ProfileBalanced exits its early classification window (handing back to zero-delay bulk).
func (m *StreamMorpher) NextScheduledSlot(
	pendingBytes int,
	elapsed time.Duration,
	slotsEmitted int,
	idleStreak int,
	cfg ScheduleConfig,
) (SlotScheduleEvent, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if slotsEmitted < 0 {
		slotsEmitted = 0
	}
	if idleStreak < 0 {
		idleStreak = 0
	}
	c := cfg.withDefaults(m.profile)
	if m.profile == ProfileBalanced {
		if elapsed >= c.BalancedEarlyWindow || slotsEmitted >= c.BalancedMaxSlots {
			return SlotScheduleEvent{}, false
		}
	}

	slotWire, targetIATMs := m.nextClusterSlotLocked(m.isClient)
	if slotWire < minWireSlot {
		slotWire = minWireSlot
	}
	if slotWire > maxWireSlot {
		slotWire = maxWireSlot
	}

	// Derive bounded schedule delay from donor empirical IAT (or Palette mean IAT) with ±25% jitter.
	baseMs := int(targetIATMs)
	if baseMs <= 0 {
		baseMs = int(c.MinSlotInterval.Milliseconds())
	}
	jitterSpan := baseMs / 4
	if jitterSpan < 1 {
		jitterSpan = 1
	}
	ms := baseMs + localRandIntn(m.rng, 2*jitterSpan+1) - jitterSpan
	delay := time.Duration(ms) * time.Millisecond
	if delay < c.MinSlotInterval {
		delay = c.MinSlotInterval
	}
	if delay > c.MaxSlotInterval {
		delay = c.MaxSlotInterval
	}

	// If application has backlog >= 16KB in DAITA-Max, smoothly compress inter-slot delay toward MinSlotInterval
	// so interactive/streaming throughput stays responsive while still pacing slots on a donor schedule.
	if pendingBytes >= 16384 && delay > c.MinSlotInterval*2 {
		delay = c.MinSlotInterval * 2
	}

	// Idle cover decision within closed-loop BWO budget (preserving battery after MaxIdleCoverSlots).
	emitCover := false
	if pendingBytes <= 0 && idleStreak < c.MaxIdleCoverSlots {
		effPay := m.cumPayloadBytes
		if effPay < 4096 {
			effPay = 4096
		}
		bwoLimit := 1.15 // Balanced early window cap
		if m.profile == ProfileDAITAMax {
			bwoLimit = DAITAMaxBWOMult // <= 2.40x closed-loop cap
		}
		candSlot := slotWire
		if candSlot > 1200 {
			candSlot = 180 + localRandIntn(m.rng, 720)
		}
		if candSlot < minWireSlot {
			candSlot = minWireSlot
		}
		if float64(m.cumWireBytes+int64(candSlot)) <= float64(effPay)*bwoLimit {
			slotWire = candSlot
			emitCover = true
			m.coverRecommended++
		}
	}

	return SlotScheduleEvent{
		TargetWireLen: slotWire,
		Delay:         delay,
		EmitCover:     emitCover,
	}, true
}
