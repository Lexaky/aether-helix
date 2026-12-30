package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/mail_carrier"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/aether/telemetry"
	"proto-lab/pkg/aether/xhttp_carrier"
	"strings"
	"time"
)

// CurrentDesyncMode returns the active Reality desync mode via DialPolicy:
// level 0 = reality.DesyncNone, level 1 = reality.DesyncTLSRecSoft,
// level 2 = reality.DesyncTLSRec, level >= 3 = reality.DesyncTCPOOB (unless base preset pins TLSRec*).
func (e *ClientEngine) CurrentDesyncMode() string {
	e.mu.Lock()
	base := e.cfg.DesyncMode
	e.mu.Unlock()
	return e.DialPolicy().CurrentDesyncMode(base)
}

func initialDesyncLevel(mode string) int32 {
	switch NormalizeDesyncMode(mode) {
	case DesyncPresetTLSRecSoft:
		return 1
	case DesyncPresetTLSRec:
		return 2
	case DesyncPresetTCPOOB:
		return 3
	default:
		return 0
	}
}

// parseServerCertPins parses 0, 1, or 2 (ECDSA,RSA) comma-separated 32-byte SHA-256 SPKI pins (CO-07 / XV-CO-02).
func parseServerCertPins(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 2 {
		return nil, fmt.Errorf("invalid cert_pin: at most 2 comma-separated pins (ECDSA,RSA) allowed, got %d", len(parts))
	}
	pins := make([]string, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return nil, fmt.Errorf("invalid cert_pin: empty pin entry")
		}
		pinBytes, perr := DecodeKey32(p)
		if perr != nil || len(pinBytes) != 32 {
			if perr == nil {
				perr = fmt.Errorf("expected 32-byte SHA-256 pin, got %d bytes", len(pinBytes))
			}
			return nil, fmt.Errorf("invalid cert_pin: %w", perr)
		}
		pins = append(pins, p)
	}
	return pins, nil
}

// validateServerPins strictly validates configured ServerStaticPub (spub) and ServerCertPin (certpin)
// so malformed or corrupted pinning parameters ALWAYS fail closed instead of silently downgrading to PSK-only (CODE-P1-07).
func validateServerPins(cfg Config) (spub []byte, certPin string, err error) {
	if raw := strings.TrimSpace(cfg.ServerStaticPub); raw != "" {
		spub, err = DecodeKey32(raw)
		if err != nil || len(spub) != 32 {
			if err == nil {
				err = fmt.Errorf("expected 32-byte key, got %d bytes", len(spub))
			}
			return nil, "", fmt.Errorf("invalid server_static_pub (spub): %w", err)
		}
	}
	pins, perr := parseServerCertPins(cfg.ServerCertPin)
	if perr != nil {
		return nil, "", perr
	}
	if len(pins) > 0 {
		certPin = pins[0]
	}
	return spub, certPin, nil
}

func (e *ClientEngine) buildRealityDialOptions(cfg Config) (reality.DialOptions, error) {
	spub, _, err := validateServerPins(cfg)
	if err != nil {
		return reality.DialOptions{}, err
	}
	pins, err := parseServerCertPins(cfg.ServerCertPin)
	if err != nil {
		return reality.DialOptions{}, err
	}
	certPin := ""
	if len(pins) > 0 {
		idx := int(e.certPinIdx.Load())
		if idx < 0 || idx >= len(pins) {
			idx = 0
		}
		certPin = pins[idx]
	}
	shortID, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return reality.DialOptions{}, err
	}
	var wrapWire func(net.Conn, reality.WireDialInfo) net.Conn
	if col := e.getTelemetry(); col != nil {
		stealthProf := NormalizeStealthProfile(cfg.StealthProfile)
		wrapWire = func(raw net.Conn, info reality.WireDialInfo) net.Conn {
			carrier := "h2"
			if info.Direct {
				carrier = "direct"
			}
			return col.WrapConn(raw, telemetry.TapOptions{
				Meta: telemetry.FlowMeta{
					Label:      "helix_client",
					Carrier:    carrier,
					Profile:    stealthProf,
					Workload:   "live_vpn",
					SNI:        info.SNI,
					DesyncMode: info.DesyncMode,
					OuterPQ:    info.OuterPQ,
				},
				ServerSide: false,
				KeepSNI:    true,
			})
		}
	}
	return reality.DialOptions{
		ServerCertPin:   certPin,
		ServerStaticPub: spub,
		ShortID:         shortID,
		MultiUserAuth:   cfg.MultiUserAuth && shortID != ([8]byte{}),
		DialContext:     e.getOuterDialer(),
		WrapWireConn:    wrapWire,
		DesyncMode:      e.CurrentDesyncMode(),
		OSProfile:       reality.OSProfileAuto,
		DisableOuterPQ:  !cfg.OuterPQ || e.DialPolicy().ForceClassicOuterPQ(),
	}, nil
}

// dialSNICandidates returns the ordered SNI list for Reality outer dials.
// Merges cfg.SNI, cfg.AltSNIs, and any live Signed Server Statement AltSNIs (fm.ManifestAltSNIs()).
// When cfg.AltSNIs is empty and cfg.SNI is part of reality.DefaultDonors (e.g. a saved legacy
// URI with en.wikipedia.org), the other DefaultDonors SNIs are automatically appended so a
// silent ISP SNI blackhole recovers cleanly without manual URI edits.
func (e *ClientEngine) dialSNICandidates(cfg Config) []string {
	var manifestSNIs []string
	if fm := e.getFailoverManager(); fm != nil {
		manifestSNIs = fm.ManifestAltSNIs()
	}
	candidates := make([]string, 0, 1+len(cfg.AltSNIs)+len(manifestSNIs)+len(reality.DefaultDonors))
	seen := make(map[string]struct{}, 16)
	addSNI := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		low := strings.ToLower(s)
		if _, dup := seen[low]; dup {
			return
		}
		seen[low] = struct{}{}
		candidates = append(candidates, s)
	}
	addSNI(cfg.SNI)
	for _, alt := range cfg.AltSNIs {
		addSNI(alt)
	}
	for _, malt := range manifestSNIs {
		addSNI(malt)
	}
	if !cfg.MultiUserAuth && len(cfg.AltSNIs) == 0 && len(manifestSNIs) == 0 && cfg.SNI != "" {
		primaryLow := strings.ToLower(strings.TrimSpace(cfg.SNI))
		inDefaultPool := false
		defaultHosts := make([]string, 0, len(reality.DefaultDonors))
		for _, d := range reality.DefaultDonors {
			h := d
			if parsed, _, err := net.SplitHostPort(d); err == nil && parsed != "" {
				h = parsed
			}
			defaultHosts = append(defaultHosts, h)
			if strings.EqualFold(h, primaryLow) {
				inDefaultPool = true
			}
		}
		if inDefaultPool {
			for _, h := range defaultHosts {
				addSNI(h)
			}
		}
	}
	if len(candidates) > 1 && strings.TrimSpace(cfg.ShortID) != "" {
		if uid, err := ParseShortID(cfg.ShortID); err == nil && uid != ([8]byte{}) {
			var epoch uint64
			if fm := e.getFailoverManager(); fm != nil {
				epoch = fm.ManifestEpoch()
			}
			// Stage 5 (R7 Block-A-Mole, RL-02 / XV-NC-02):
			// When the server pushed a per-user signed manifest subset (<= DefaultUserSNISubsetSize),
			// use the server-assigned keyed subset directly instead of merging stale local SNIs and
			// re-deriving an unkeyed subset.
			if cfg.MultiUserAuth {
				if len(manifestSNIs) > 0 {
					ms := make([]string, 0, len(manifestSNIs))
					mseen := make(map[string]struct{}, len(manifestSNIs))
					for _, raw := range manifestSNIs {
						s := strings.TrimSpace(raw)
						if s == "" {
							continue
						}
						low := strings.ToLower(s)
						if _, dup := mseen[low]; dup {
							continue
						}
						mseen[low] = struct{}{}
						ms = append(ms, s)
					}
					if len(ms) > reality.DefaultUserSNISubsetSize {
						ms = reality.DeriveUserSNISubset(ms, uid, epoch, reality.DefaultUserSNISubsetSize)
					}
					if len(ms) > 0 {
						candidates = ms
					}
				} else if len(candidates) > reality.DefaultUserSNISubsetSize {
					candidates = reality.DeriveUserSNISubset(candidates, uid, epoch, reality.DefaultUserSNISubsetSize)
				}
			} else if len(cfg.AltSNIs) > 0 || len(manifestSNIs) > 0 {
				candidates = reality.OrderUserSNIsWithFallback(candidates, uid, epoch, reality.DefaultUserSNISubsetSize)
			} else if len(candidates) > 2 {
				tail := reality.OrderUserSNIsWithFallback(candidates[1:], uid, epoch, reality.DefaultUserSNISubsetSize)
				candidates = append([]string{candidates[0]}, tail...)
			}
		}
	}
	return candidates
}

// currentDialSNI returns the active SNI via DialPolicy, respecting per-network remembered
// working SNI, active rotation index, and failure cooldowns.
func (e *ClientEngine) currentDialSNI(cfg Config) string {
	candidates := e.dialSNICandidates(cfg)
	return e.DialPolicy().CurrentSNI(candidates, cfg.SNI)
}

func (e *ClientEngine) onHealthyRealityDial(cfg Config) {
	p := e.DialPolicy()
	e.onHealthyRealityDialWithMeta(cfg, e.currentDialSNI(cfg), "direct",
		p.CurrentDesyncMode(cfg.DesyncMode), cfg.OuterPQ && !p.ForceClassicOuterPQ())
}

// onHealthyRealityDialWithMeta credits a success to the desync mode and OuterPQ choice this leg
// actually used: a parallel leg may have moved the policy on while this one was still dialing.
func (e *ClientEngine) onHealthyRealityDialWithMeta(cfg Config, sni, carrier, desyncMode string, outerPQ bool) {
	p := e.DialPolicy()
	p.Observe(DialEvent{
		Kind:           DialEventDialSuccess,
		SNI:            sni,
		DesyncMode:     desyncMode,
		BaseDesyncMode: cfg.DesyncMode,
		OuterPQ:        outerPQ,
		ConfigOuterPQ:  cfg.OuterPQ,
		Carrier:        carrier,
		Candidates:     e.dialSNICandidates(cfg),
	})
}

func isDialTimeoutErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

// handleSNITimeoutRotation rotates SNI via DialPolicy when a ClientHello hits a silent ISP/TSPU SNI blackhole.
func (e *ClientEngine) handleSNITimeoutRotation(failedSNI string, dialErr error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	candidates := e.dialSNICandidates(cfg)
	if len(candidates) <= 1 {
		return
	}
	p := e.DialPolicy()
	dec := p.Observe(DialEvent{
		Kind:           DialEventDialTimeout,
		Phase:          reality.DialPhaseClientHelloSent,
		SNI:            failedSNI,
		DesyncMode:     reality.DesyncNone, // rotation-only path; fragmentation/PQ/OOB streaks handled in onRealityDialTimeout
		BaseDesyncMode: cfg.DesyncMode,
		OuterPQ:        false,
		ConfigOuterPQ:  cfg.OuterPQ,
		Candidates:     candidates,
		RotationOnly:   true,
	})
	if !dec.RotatedSNI {
		return
	}
	e.logSNITimeoutRotation(cfg, failedSNI, dec.NextSNI, dec.NextDesyncMode, dec.ForceClassicPQ, dialErr)
}

func (e *ClientEngine) logSNITimeoutRotation(cfg Config, failedSNI, nextSNI, mode string, forceClassic bool, dialErr error) {
	e.Logf("ClientHello timed out on sni=%s (possible TSPU SNI blackhole: %v) -> rotating next dial to sni=%s",
		failedSNI, dialErr, nextSNI)
	if col := e.getTelemetry(); col != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		pq := cfg.OuterPQ && !forceClassic
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "sni_timeout_rotate",
			Carrier:    "helix",
			SNI:        failedSNI,
			DesyncMode: mode,
			OuterPQ:    &pq,
			ErrClass:   diag.ClassifyError(dialErr),
			Error:      errStr,
			Detail: map[string]any{
				"failed_sni": failedSNI,
				"next_sni":   nextSNI,
			},
		})
	}
	if e.Diag != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "sni_timeout_rotate",
			Error:   errStr,
			Detail: map[string]any{
				"failed_sni": failedSNI,
				"next_sni":   nextSNI,
			},
		})
	}
}

// handleFastTorstEscalation immediately escalates outer Reality desync on ClientHello TCP RST / abrupt EOF
// via DialPolicy without waiting for StallBreaker.
func (e *ClientEngine) handleFastTorstEscalation(dialErr error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	candidates := e.dialSNICandidates(cfg)
	prevSNI := e.DialPolicy().CurrentSNI(candidates, cfg.SNI)
	phase, _ := reality.ErrorDialPhase(dialErr)

	dec := e.DialPolicy().Observe(DialEvent{
		Kind:           DialEventClientHelloRST,
		Phase:          phase,
		SNI:            prevSNI,
		BaseDesyncMode: cfg.DesyncMode,
		ConfigOuterPQ:  cfg.OuterPQ,
		Candidates:     candidates,
	})
	if dec.IgnoreForSNI {
		return
	}
	if dec.FragSuppressed {
		e.Logf("Fast torst (fragmentation suppressed): ClientHello RST/EOF -> keeping 1-segment DesyncNone, rotating SNI %s -> %s (err=%v)",
			prevSNI, dec.NextSNI, dialErr)
		return
	}
	e.Logf("Fast torst: ClientHello RST/EOF -> escalating next dial to desync=%s (level=%d, sni=%s, err=%v)",
		dec.NextDesyncMode, dec.NextDesyncLevel, dec.NextSNI, dialErr)
	if col := e.getTelemetry(); col != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		pq := cfg.OuterPQ && !dec.ForceClassicPQ
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "torst_escalate",
			Carrier:    "helix",
			SNI:        prevSNI,
			DesyncMode: dec.NextDesyncMode,
			OuterPQ:    &pq,
			ErrClass:   diag.ClassifyError(dialErr),
			Error:      errStr,
			Detail: map[string]any{
				"desync_level": dec.NextDesyncLevel,
				"next_sni":     dec.NextSNI,
			},
		})
	}
	if e.Diag != nil {
		errStr := ""
		if dialErr != nil {
			errStr = dialErr.Error()
		}
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "torst_escalate",
			Error:   errStr,
			Detail: map[string]any{
				"desync_level": dec.NextDesyncLevel,
				"desync_mode":  dec.NextDesyncMode,
				"next_sni":     dec.NextSNI,
			},
		})
	}
}

// handleStallEscalation escalates next Reality dials ONLY on genuine early TSPU curtains via DialPolicy.
func (e *ClientEngine) handleStallEscalation(legID uint64, carrier string, txBytes, ackedBytes, rxBytes int64, curtain bool) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	candidates := e.dialSNICandidates(cfg)
	prevSNI := e.DialPolicy().CurrentSNI(candidates, cfg.SNI)

	kind := DialEventEarlyCurtain
	if !curtain {
		kind = DialEventCongestionStall
	}
	dec := e.DialPolicy().Observe(DialEvent{
		Kind:           kind,
		SNI:            prevSNI,
		BaseDesyncMode: cfg.DesyncMode,
		ConfigOuterPQ:  cfg.OuterPQ,
		Carrier:        carrier,
		Candidates:     candidates,
		AckedBytes:     ackedBytes,
		RxBytes:        rxBytes,
		Curtain:        curtain,
	})

	// C1 & C4: Report early drops within 60 seconds of connect back to bandit + opt-in decision log.
	if curtain {
		e.lastConnMu.Lock()
		lastArm := e.lastConnArm
		lastAt := e.lastConnAt
		lastAtt := e.lastConnAttempt
		e.lastConnMu.Unlock()
		if !lastAt.IsZero() && time.Since(lastAt) <= 60*time.Second && lastArm.SNI != "" {
			dctx := DialContext{
				NetType:      e.currentNetType(),
				NetKey:       e.DialPolicy().CurrentNetKey(),
				HourUTC:      time.Now().UTC().Hour(),
				LastErrPhase: "early_curtain",
			}
			e.DialBandit().Observe(dctx, lastArm, DialOutcome{
				Success:      true,
				EarlyDrop60s: true,
			})
			e.dialLogMu.Lock()
			dl := e.dialLog
			e.dialLogMu.Unlock()
			if dl != nil {
				dl.Log(DialDecisionRecord{
					AttemptID:    lastAtt,
					NetType:      dctx.NetType,
					NetKey:       dctx.NetKey,
					HourUTC:      dctx.HourUTC,
					LastErrPhase: "early_curtain",
					ChosenArm:    lastArm,
					ChoiceProb:   1.0,
					SelectorMode: string(e.DialBanditMode()),
					EndPhase:     "early_drop_60s",
					Success:      false,
					EarlyDrop60s: true,
					Kind:         "early_drop_followup",
				})
			}
		}
	}

	if dec.Reason == "congestion_stall_no_escalation" {
		e.Logf("Leg congestion stall (leg=%d carrier=%s tx=%dB acked=%dB rx=%dB curtain=%v) -> replacing leg on same SNI=%s without desync escalation",
			legID, carrier, txBytes, ackedBytes, rxBytes, curtain, prevSNI)
		if col := e.getTelemetry(); col != nil {
			pq := cfg.OuterPQ && !dec.ForceClassicPQ
			col.RecordEvent(telemetry.DPIEvent{
				Kind:       "leg_congestion_stall",
				Carrier:    carrier,
				SNI:        prevSNI,
				DesyncMode: dec.NextDesyncMode,
				OuterPQ:    &pq,
				TxBytes:    txBytes,
				RxBytes:    rxBytes,
				ErrClass:   "congestion_stall",
				Detail: map[string]any{
					"leg_id":      legID,
					"curtain":     curtain,
					"acked_bytes": ackedBytes,
					"rx_bytes":    rxBytes,
				},
			})
		}
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Level:   "info",
				Carrier: "helix",
				Kind:    "leg_congestion_stall",
				Detail: map[string]any{
					"leg_id":      legID,
					"leg_carrier": carrier,
					"tx_bytes":    txBytes,
					"acked_bytes": ackedBytes,
					"rx_bytes":    rxBytes,
					"curtain":     curtain,
					"sni":         prevSNI,
				},
			})
		}
		return
	}

	if dec.ThrottledBurn {
		if dec.Reason == "ip_curtain_throttle_30s" {
			e.Logf("IP-curtain/whitelist backoff active (leg=%d burst=%d tx=%dB acked=%dB rx=%dB) -> holding SNI=%s without burning pool",
				legID, dec.BurstCount, txBytes, ackedBytes, rxBytes, prevSNI)
			if col := e.getTelemetry(); col != nil {
				pq := cfg.OuterPQ && !dec.ForceClassicPQ
				col.RecordEvent(telemetry.DPIEvent{
					Kind:       "ip_curtain_backoff",
					Carrier:    carrier,
					SNI:        prevSNI,
					DesyncMode: dec.NextDesyncMode,
					OuterPQ:    &pq,
					TxBytes:    txBytes,
					RxBytes:    rxBytes,
					ErrClass:   "ip_curtain_backoff",
					Detail: map[string]any{
						"leg_id":      legID,
						"burst_count": dec.BurstCount,
						"acked_bytes": ackedBytes,
						"rx_bytes":    rxBytes,
					},
				})
			}
		}
		return
	}

	e.Logf("StallBreaker triggered (leg=%d carrier=%s tx=%dB acked=%dB rx=%dB curtain=%v) -> escalating next dial to desync=%s (level=%d, sni=%s)",
		legID, carrier, txBytes, ackedBytes, rxBytes, curtain, dec.NextDesyncMode, dec.NextDesyncLevel, dec.NextSNI)
	if col := e.getTelemetry(); col != nil {
		pq := cfg.OuterPQ && !dec.ForceClassicPQ
		col.RecordEvent(telemetry.DPIEvent{
			Kind:       "stall_escalate",
			Carrier:    carrier,
			SNI:        prevSNI,
			DesyncMode: dec.NextDesyncMode,
			OuterPQ:    &pq,
			TxBytes:    txBytes,
			RxBytes:    rxBytes,
			ErrClass:   "stall_16kb",
			Detail: map[string]any{
				"leg_id":       legID,
				"curtain":      curtain,
				"acked_bytes":  ackedBytes,
				"rx_bytes":     rxBytes,
				"desync_level": dec.NextDesyncLevel,
				"next_sni":     dec.NextSNI,
			},
		})
	}
	if e.Diag != nil {
		e.Diag.Record(diag.Event{
			Level:   "warn",
			Carrier: "helix",
			Kind:    "stall_escalate",
			Detail: map[string]any{
				"leg_id":       legID,
				"leg_carrier":  carrier,
				"tx_bytes":     txBytes,
				"acked_bytes":  ackedBytes,
				"rx_bytes":     rxBytes,
				"curtain":      curtain,
				"desync_level": dec.NextDesyncLevel,
				"desync_mode":  dec.NextDesyncMode,
				"next_sni":     dec.NextSNI,
			},
		})
	}
}

func (e *ClientEngine) onRealityDialTimeout(ctx context.Context, cfg Config, sni string, rOpts reality.DialOptions, dialErr error) {
	phase, _ := reality.ErrorDialPhase(dialErr)
	dec := e.DialPolicy().Observe(DialEvent{
		Kind:           DialEventDialTimeout,
		AttemptID:      dialAttemptIDFromContext(ctx),
		Phase:          phase,
		SNI:            sni,
		DesyncMode:     rOpts.DesyncMode,
		BaseDesyncMode: cfg.DesyncMode,
		OuterPQ:        !rOpts.DisableOuterPQ,
		ConfigOuterPQ:  cfg.OuterPQ,
		Candidates:     e.dialSNICandidates(cfg),
	})
	if dec.IgnoreForSNI {
		e.Logf("TCP connect timed out before ClientHello (%v) -> leaving SNI/desync/PQ unchanged (endpoint-level failure)", dialErr)
		return
	}
	if dec.RotatedSNI {
		e.logSNITimeoutRotation(cfg, sni, dec.NextSNI, dec.NextDesyncMode, dec.ForceClassicPQ, dialErr)
	}
	if dec.EscalatedDesync {
		e.Logf("Silent ClientHello DROP detected (phase=%s, sni=%s) -> escalating next dial to desync=%s (level=%d, next_sni=%s)",
			phase, sni, dec.NextDesyncMode, dec.NextDesyncLevel, dec.NextSNI)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Level:   "warn",
				Carrier: "helix",
				Kind:    "silent_drop_escalate_desync",
				Error:   dialErr.Error(),
				Detail: map[string]any{
					"next_desync_mode":  dec.NextDesyncMode,
					"next_desync_level": dec.NextDesyncLevel,
					"sni":               sni,
					"next_sni":          dec.NextSNI,
				},
			})
		}
	}
	if dec.RevertedFrag {
		e.Logf("Fragmented ClientHello (%s) timed out (possible TSPU multi-segment drop) -> reverting to 1-segment DesyncNone and suppressing fragmentation on this network",
			rOpts.DesyncMode)
		if e.Diag != nil {
			e.Diag.Record(diag.Event{
				Level:   "warn",
				Carrier: "helix",
				Kind:    "desync_fallback_single_seg",
				Error:   dialErr.Error(),
				Detail: map[string]any{
					"prev_desync_mode": rOpts.DesyncMode,
					"sni":              sni,
				},
			})
		}
	}
	if dec.TriggeredPQFall {
		e.Logf("Outer PQ ClientHello timed out (%v); switching to 1-segment Chrome X25519 + inner HLX9 ML-KEM-768", dialErr)
		if col := e.getTelemetry(); col != nil {
			pq := false
			col.RecordEvent(telemetry.DPIEvent{
				Kind:       "pq_fallback_classical",
				Carrier:    "helix",
				SNI:        sni,
				DesyncMode: rOpts.DesyncMode,
				OuterPQ:    &pq,
				ErrClass:   diag.ClassifyError(dialErr),
				Error:      dialErr.Error(),
			})
		}
	}
}

func (e *ClientEngine) dialRealityConn(ctx context.Context, cfg Config, addr, sni string, direct bool) (net.Conn, error) {
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}
	forcedMode, hedged := dialDesyncFromContext(ctx)
	if hedged {
		rOpts.DesyncMode = forcedMode
	}
	carrier := "h2connect"
	if direct {
		carrier = "direct"
	}
	attID := dialAttemptIDFromContext(ctx)
	if attID == 0 {
		attID = e.DialPolicy().NextAttemptID()
	}
	candidates := e.dialSNICandidates(cfg)
	allowed, working := e.DialPolicy().AllowedArms(candidates, cfg, carrier)
	dctx := DialContext{
		NetType:      e.currentNetType(),
		NetKey:       e.DialPolicy().CurrentNetKey(),
		HourUTC:      time.Now().UTC().Hour(),
		LastErrPhase: e.DialPolicy().LastErrPhase(),
	}
	chosen := DialArm{
		SNI:        sni,
		Carrier:    carrier,
		DesyncMode: rOpts.DesyncMode,
		OuterPQ:    !rOpts.DisableOuterPQ,
	}
	choiceProb := 1.0
	selectorMode := "policy"
	var shadowArm *DialArm
	var shadowProb float64

	switch e.DialBanditMode() {
	case DialBanditShadow:
		selectorMode = "bandit_shadow"
		sa, sp := e.DialBandit().Select(dctx, allowed, working)
		if sa.SNI != "" {
			shadowArm = &sa
			shadowProb = sp
		}
	case DialBanditActive:
		selectorMode = "bandit_active"
		ba, bp := e.DialBandit().Select(dctx, allowed, working)
		if ba.SNI != "" {
			chosen = ba
			choiceProb = bp
			sni = ba.SNI
			if hedged {
				chosen.DesyncMode = forcedMode
			} else {
				rOpts.DesyncMode = ba.DesyncMode
			}
			rOpts.DisableOuterPQ = !ba.OuterPQ
		}
	}

	t0 := time.Now()
	conn, err := reality.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, direct, rOpts)
	// CO-07 / XV-CO-02: Support dual ECDSA+RSA SPKI pins across donor key-type rotation.
	if err != nil && errors.Is(err, reality.ErrPeerVerificationFailed) && strings.Contains(err.Error(), "cert pin mismatch") {
		if pins, perr := parseServerCertPins(cfg.ServerCertPin); perr == nil && len(pins) == 2 {
			altIdx := 1
			if rOpts.ServerCertPin == pins[1] {
				altIdx = 0
			}
			rOptsAlt := rOpts
			rOptsAlt.ServerCertPin = pins[altIdx]
			if conn2, err2 := reality.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, direct, rOptsAlt); err2 == nil {
				e.certPinIdx.Store(int32(altIdx))
				conn, err = conn2, nil
			} else {
				err = err2
			}
		}
	}
	ttfbMs := time.Since(t0).Milliseconds()
	e.recordDialDecision(attID, dctx, allowed, chosen, choiceProb, selectorMode, shadowArm, shadowProb, ttfbMs, err)

	if err == nil {
		e.onHealthyRealityDialWithMeta(cfg, sni, carrier, rOpts.DesyncMode, !rOpts.DisableOuterPQ)
	} else {
		phase, hasPhase := reality.ErrorDialPhase(err)
		if hasPhase && phase == reality.DialPhaseTCPConnect {
			return nil, err
		}
		if ctx.Err() == nil && reality.IsClientHelloRSTOrEOF(err) {
			e.handleFastTorstEscalation(err)
		} else if isDialTimeoutErr(err) {
			e.onRealityDialTimeout(ctx, cfg, sni, rOpts, err)
		}
	}
	return conn, err
}

func (e *ClientEngine) dialSingleHelixCarrier(ctx context.Context, cfg Config, c string) (io.ReadWriteCloser, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	addr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.TCPPort)
	sni := e.currentDialSNI(cfg)
	rOpts, err := e.buildRealityDialOptions(cfg)
	if err != nil {
		return nil, err
	}

	if mode, ok := dialDesyncFromContext(ctx); ok {
		rOpts.DesyncMode = mode
	}

	// CODE-P0-06: Never fire Android Cronet against raw-IP or self-signed Reality servers.
	if c == "cronet" && !IsCronetEligible(cfg) {
		return nil, fmt.Errorf("cronet leg disabled for non-WebPKI endpoint %q", cfg.ServerHost)
	}

	// Check registered platform-external leg dialers first (e.g. Android CronetCarrier)
	e.mu.Lock()
	extFn := e.extDialers[c]
	e.mu.Unlock()
	if extFn != nil {
		return extFn(ctx, cfg)
	}

	if c == "direct" {
		dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		conn, derr := e.dialRealityConn(dctx, cfg, addr, sni, true)
		cancel()
		if derr != nil {
			return nil, derr
		}
		// Phase B (ZTB v2 Bridge) / CO-03: Skip Hop-1 outer EKM wrapping ONLY when relaying through
		// an explicit TierBridge with ExitStaticPub pinned (never on direct tier or ExitPSK-only!).
		if cfg.effectiveTier() == TierBridge && strings.TrimSpace(cfg.ExitStaticPub) != "" {
			return conn, nil
		}
		// Stage 2: Bind outer Reality TLS 1.3 RFC 5705 EKM directly into inner HLX9 handshake.
		return reality.WrapEKMConn(conn), nil
	}
	if c == "h2connect" {
		attID := dialAttemptIDFromContext(ctx)
		if attID == 0 {
			attID = e.DialPolicy().NextAttemptID()
		}
		allowed, _ := e.DialPolicy().AllowedArms(e.dialSNICandidates(cfg), cfg, "h2connect")
		dctx := DialContext{
			NetType:      e.currentNetType(),
			NetKey:       e.DialPolicy().CurrentNetKey(),
			HourUTC:      time.Now().UTC().Hour(),
			LastErrPhase: e.DialPolicy().LastErrPhase(),
		}
		chosen := DialArm{SNI: sni, Carrier: "h2connect", DesyncMode: rOpts.DesyncMode, OuterPQ: !rOpts.DisableOuterPQ}
		t0 := time.Now()
		conn, derr := h2connect.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, h2connect.DialOptions{
			RealityOpts:       rOpts,
			DisguiseHeaders:   true,
			EnableDataPadding: true,
			HandshakeTimeout:  5 * time.Second,
		})
		if derr != nil && errors.Is(derr, reality.ErrPeerVerificationFailed) && strings.Contains(derr.Error(), "cert pin mismatch") {
			if pins, perr := parseServerCertPins(cfg.ServerCertPin); perr == nil && len(pins) == 2 {
				altIdx := 1
				if rOpts.ServerCertPin == pins[1] {
					altIdx = 0
				}
				rOptsAlt := rOpts
				rOptsAlt.ServerCertPin = pins[altIdx]
				if conn2, err2 := h2connect.DialRealityWithOptions(ctx, addr, sni, cfg.PSK, h2connect.DialOptions{
					RealityOpts:       rOptsAlt,
					DisguiseHeaders:   true,
					EnableDataPadding: true,
					HandshakeTimeout:  5 * time.Second,
				}); err2 == nil {
					e.certPinIdx.Store(int32(altIdx))
					conn, derr = conn2, nil
				} else {
					derr = err2
				}
			}
		}
		e.recordDialDecision(attID, dctx, allowed, chosen, 1.0, string(e.DialBanditMode()), nil, 0, time.Since(t0).Milliseconds(), derr)
		if derr != nil {
			phase, hasPhase := reality.ErrorDialPhase(derr)
			if !hasPhase || phase != reality.DialPhaseTCPConnect {
				if ctx.Err() == nil && reality.IsClientHelloRSTOrEOF(derr) {
					e.handleFastTorstEscalation(derr)
				} else if isDialTimeoutErr(derr) {
					e.onRealityDialTimeout(ctx, cfg, sni, rOpts, derr)
				}
			}
		} else {
			e.onHealthyRealityDialWithMeta(cfg, sni, "h2connect", rOpts.DesyncMode, !rOpts.DisableOuterPQ)
		}
		return conn, derr
	}
	if c == "mail" {
		mcfg := cfg.MailCarrierConfig()
		mcfg.DialContext = e.getOuterDialer()
		mcfg.Logf = e.Logf
		return mail_carrier.Dial(ctx, mcfg)
	}
	if c == "xhttp" {
		downHost := strings.TrimSpace(cfg.XHTTPDownHost)
		if downHost != "" && !strings.Contains(downHost, ":") {
			downHost = fmt.Sprintf("%s:%d", downHost, cfg.TCPPort)
		}
		var anonEp uint64
		var anonEK []byte
		var anonProvider func() (uint64, []byte, bool)
		if fm := e.getFailoverManager(); fm != nil {
			anonProvider = fm.ManifestAnonPQWire
			if ep, ek, ok := fm.ManifestAnonPQWire(); ok {
				anonEp = ep
				anonEK = ek
			}
		}
		st, xerr := xhttp_carrier.Dial(ctx, xhttp_carrier.DialOptions{
			BasePath:           cfg.XHTTPPath,
			UploadHost:         addr,
			DownloadHost:       downHost,
			SNI:                sni,
			DialIP:             cfg.XHTTPDialIP,
			PSK:                cfg.PSK,
			UserID:             rOpts.ShortID,
			MultiUserAuth:      rOpts.MultiUserAuth,
			ServerStaticPub:    rOpts.ServerStaticPub,
			AnonPQEpoch:        anonEp,
			AnonPQEK:           anonEK,
			AnonPQProvider:     anonProvider,
			DialContext:        rOpts.DialContext,
			InsecureSkipVerify: cfg.XHTTPInsecureSkipVerify,
			HandshakeTimeout:   8 * time.Second,
		})
		if xerr != nil && isXHTTPAuthOrEpochRejection(xerr) {
			if fm := e.getFailoverManager(); fm != nil {
				if epNow, _, ok := fm.ManifestAnonPQWire(); ok && epNow > 0 {
					// R2-NC-19: Clear cached AnonPQ epoch ONLY on explicit auth/evicted-epoch rejection
					// (e.g. cover HTML / unexpected Content-Type / HTTP 401/403 / ErrAnonPQEpochUnknown),
					// never on transient CDN 5xx or TCP RST/timeout errors.
					fm.ClearManifestAnonPQKey()
				}
			}
		}
		return st, xerr
	}
	raw, err := e.dialOptHelixCarrier(ctx, cfg, addr, sni, rOpts, c)
	if err != nil {
		return nil, err
	}
	// CODE-P2-06: Bind ctx cancellation immediately so losing Happy Eyeballs legs (including Huma) abort promptly.
	stopCtx := context.AfterFunc(ctx, func() { _ = raw.Close() })
	wd := time.AfterFunc(8*time.Second, func() { _ = raw.Close() })
	err = WriteHelixLegHeader(raw)
	if err == nil {
		err = ReadConnectReply(raw)
	}
	wd.Stop()
	stopCtx()
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return raw, nil
}

// isXHTTPAuthOrEpochRejection returns true ONLY when an XHTTP dial error indicates an
// explicit auth / evicted-AnonPQ-epoch rejection (e.g. ErrAnonPQEpochUnknown, ErrAnonPQInvalidEK,
// HTTP 401/403, or cover HTML / unexpected Content-Type served by the origin on auth rejection).
// Transient network / CDN errors (TCP RST, EOF, timeouts, HTTP 500/502/503/504/429) MUST return
// false so an active attacker cannot downgrade R4 PQ-anonymity with a single injected RST or 502 (R2-NC-19).
func isXHTTPAuthOrEpochRejection(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, helix_crypto.ErrAnonPQEpochUnknown) || errors.Is(err, helix_crypto.ErrAnonPQInvalidEK) {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, transient := range []string{
		"http 500", "http 502", "http 503", "http 504", "http 429",
		"connection reset", "connection refused", "broken pipe",
		"i/o timeout", "handshake timeout", "no such host", "network is unreachable",
	} {
		if strings.Contains(low, transient) {
			return false
		}
	}
	for _, authSig := range []string{
		"http 401", "http 403", "unauthorized", "forbidden",
		"text/html", "cover html", "cover page", "unexpected content-type", "unexpected content type",
		"unknown or expired pq anonymity epoch", "invalid ml-kem-768 anonymity encapsulation key",
		"anonpq", "auth rejected",
	} {
		if strings.Contains(low, authSig) {
			return true
		}
	}
	return false
}

// happyEyeballsStagger bounds how long dialHelixLeg waits for the primary carrier before
// starting a staggered fallback race. Set >= 1800ms so Reality's emulated DonorTLSms (~150-350ms)
// + DAITA pacing never triggers a telltale spurious 2nd TCP/TLS socket that aborts mid-handshake
// (DPI-P0-NEW-01), while an early error on leg 1 still triggers immediate failover.
const happyEyeballsStagger = 1800 * time.Millisecond

// dialHelixLeg implements N19 Happy Eyeballs (RFC 8305) staggered carrier race (max 2 concurrent attempts).
func (e *ClientEngine) dialHelixLeg(cfg Config, preferred string) (io.ReadWriteCloser, string, error) {
	baseOrder := defaultHelixOrder(preferred)
	e.mu.Lock()
	var customExt []string
	hasCronet := false
	for name := range e.extDialers {
		if name == "cronet" {
			hasCronet = true
			continue
		}
		customExt = append(customExt, name)
	}
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}

	// Whitelist Mail Mode strict isolation: NEVER race Happy Eyeballs against Cronet, direct TCP,
	// or any custom external dialer (zero non-IMAP packets even when ServerHost is a domain/empty).
	var order []string
	if preferred == "mail" {
		order = []string{"mail"}
	} else {
		// CODE-P0-06: Gate Android Cronet strictly to eligible WebPKI domain/CDN endpoints
		// (never against raw-IP Reality self-signed servers, and never stealing Happy Eyeballs slot 1 from h2connect!).
		cronetAllowed := hasCronet && IsCronetEligible(cfg)
		order = make([]string, 0, len(baseOrder)+len(customExt)+1)
		if preferred == "cronet" && cronetAllowed {
			order = append(order, "cronet")
			order = append(order, baseOrder...)
			order = append(order, customExt...)
		} else if len(baseOrder) >= 2 {
			// Slot 0: primary (direct), Slot 1: h2connect (uTLS Chrome 133 + Reality + EKM)
			order = append(order, baseOrder[0], baseOrder[1])
			order = append(order, customExt...)
			if cronetAllowed {
				order = append(order, "cronet")
			}
			order = append(order, baseOrder[2:]...)
		} else {
			order = append(order, baseOrder...)
			order = append(order, customExt...)
			if cronetAllowed {
				order = append(order, "cronet")
			}
		}
	}

	initialSNI := e.currentDialSNI(cfg)
	initialDesync := e.CurrentDesyncMode()
	type dialRes struct {
		conn    io.ReadWriteCloser
		carrier string
		err     error
	}
	ctx, cancel := context.WithCancel(withDialAttemptID(runCtx, e.DialPolicy().NextAttemptID()))
	resCh := make(chan dialRes, 2)
	launched := 1
	go func(c string) {
		conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
		resCh <- dialRes{conn: conn, carrier: c, err: err}
	}(order[0])

	var lastErr error
	stagger := happyEyeballsStagger
	timer := time.NewTimer(stagger)
	completed := 0
	for completed < launched {
		select {
		case r := <-resCh:
			completed++
			if r.err == nil && r.conn != nil {
				timer.Stop()
				cancel()
				if completed < launched {
					go func() {
						if r2 := <-resCh; r2.conn != nil {
							_ = r2.conn.Close()
						}
					}()
				}
				return r.conn, r.carrier, nil
			}
			lastErr = r.err
			if launched == 1 && len(order) >= 2 {
				timer.Stop()
				launched = 2
				go func(c string) {
					conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
					resCh <- dialRes{conn: conn, carrier: c, err: err}
				}(order[1])
			}
		case <-timer.C:
			if launched == 1 && len(order) >= 2 {
				launched = 2
				second, legCtx := order[1], ctx
				if order[0] == "direct" && e.DialPolicy().HedgeWithOOB(cfg.DesyncMode) {
					// direct and h2connect send the same ClientHello, so a silent drop of the first
					// predicts a drop of the second. Vary the desync mode instead of the carrier.
					second, legCtx = "direct", withDialDesync(ctx, reality.DesyncTCPOOB)
					e.Logf("No ServerHello after %v on a network without a proven plain ClientHello -> hedging with desync=%s", stagger, reality.DesyncTCPOOB)
				}
				go func(ctx context.Context, c string) {
					conn, err := e.dialSingleHelixCarrier(ctx, cfg, c)
					resCh <- dialRes{conn: conn, carrier: c, err: err}
				}(legCtx, second)
			}
		}
	}
	timer.Stop()
	cancel()

	// If a silent TSPU SNI blackhole rotated activeSNIIdx away from initialSNI OR escalated desync
	// (e.g. silent-DROP -> tcp_oob), immediately retry the fastest zero-overhead "direct" leg!
	curSNI := e.currentDialSNI(cfg)
	curDesync := e.CurrentDesyncMode()
	if (curSNI != "" && !strings.EqualFold(curSNI, initialSNI)) || curDesync != initialDesync {
		maxRot := len(e.dialSNICandidates(cfg))
		if maxRot < 2 {
			maxRot = 2
		}
		if maxRot > 4 {
			maxRot = 4
		}
		for i := 0; i < maxRot; i++ {
			if runCtx.Err() != nil {
				return nil, "", runCtx.Err()
			}
			rotCtx := withDialAttemptID(runCtx, e.DialPolicy().NextAttemptID())
			conn, err := e.dialSingleHelixCarrier(rotCtx, cfg, "direct")
			if err == nil {
				return conn, "direct", nil
			}
			lastErr = err
		}
	}

	if len(order) > 2 {
		for _, c := range order[2:] {
			if runCtx.Err() != nil {
				return nil, "", runCtx.Err()
			}
			conn, err := e.dialSingleHelixCarrier(runCtx, cfg, c)
			if err == nil {
				return conn, c, nil
			}
			lastErr = err
		}
	}
	return nil, "", fmt.Errorf("all helix physical carriers failed: %w", lastErr)
}

func (e *ClientEngine) getFailoverManager() *FailoverManager {
	return e.failoverMgr.Load()
}

// NotifyNetworkChange clears failover/SNI cooldowns and resets desync/OuterPQ state
// for an anonymous physical network transition (e.g. Android Wi-Fi <-> LTE).
func (e *ClientEngine) NotifyNetworkChange() {
	e.NotifyNetworkIdentity("")
}

// NotifyNetworkIdentity notifies DialPolicy of the active local network identity (§2.4, §2.5).
// The identity is hashed locally with an ephemeral/local salt and NEVER exported.
// Same-network route flaps preserve learned working state; switching to a different network
// resets transient state and restores that network's remembered working profile if available.
func (e *ClientEngine) NotifyNetworkIdentity(rawIdentity string) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	dec := e.DialPolicy().Observe(DialEvent{
		Kind:            DialEventNetworkChanged,
		BaseDesyncMode:  cfg.DesyncMode,
		ConfigOuterPQ:   cfg.OuterPQ,
		Candidates:      e.dialSNICandidates(cfg),
		NetworkIdentity: rawIdentity,
	})
	if !dec.SameNetworkFlap {
		if fm := e.getFailoverManager(); fm != nil {
			fm.ResetCooldowns()
		}
	}
}
