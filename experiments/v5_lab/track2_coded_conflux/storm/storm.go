package storm

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"sync"
)

// STORM Dual-Plane Scheduler:
//  - P0 Real-Time Plane: 160B VoIP/Discord/DNS packets, unreliable / partial-order
//    (zero HoL), strict priority bypass over UDP, optional proactive redundancy under high loss.
//  - P1 Reliable Bulk Plane: High-throughput bulk stream over Cross-Path Coded Conflux.

const (
	DefaultP0PayloadSize = 160
	P0HeaderSize         = 4 + 8 + 1 + 2 // seq(4) + sentAtNs(8) + flags(1) + len(2) = 15B
	P0FlagRedundant      = 0x01
)

type Plane uint8

const (
	PlaneP0RealTime Plane = 0
	PlaneP1Bulk     Plane = 1
)

type P0Packet struct {
	Seq        uint32
	SentAtNs   int64
	Redundant  bool
	Payload    []byte
}

func MarshalP0(p *P0Packet) []byte {
	buf := make([]byte, P0HeaderSize+len(p.Payload))
	binary.BigEndian.PutUint32(buf[0:4], p.Seq)
	binary.BigEndian.PutUint64(buf[4:12], uint64(p.SentAtNs))
	if p.Redundant {
		buf[12] = P0FlagRedundant
	}
	binary.BigEndian.PutUint16(buf[13:15], uint16(len(p.Payload)))
	copy(buf[15:], p.Payload)
	return buf
}

func UnmarshalP0(b []byte) (*P0Packet, error) {
	if len(b) < P0HeaderSize {
		return nil, fmt.Errorf("short p0 packet: %d", len(b))
	}
	plen := int(binary.BigEndian.Uint16(b[13:15]))
	if P0HeaderSize+plen > len(b) {
		return nil, fmt.Errorf("invalid p0 payload len %d", plen)
	}
	pay := make([]byte, plen)
	copy(pay, b[15:15+plen])
	return &P0Packet{
		Seq:       binary.BigEndian.Uint32(b[0:4]),
		SentAtNs:  int64(binary.BigEndian.Uint64(b[4:12])),
		Redundant: (b[12] & P0FlagRedundant) != 0,
		Payload:   pay,
	}, nil
}

// Config configures STORM dual-plane scheduling and P0 proactive redundancy.
type Config struct {
	Enabled             bool
	RedundancyThreshold float64 // smoothed UDP loss rate above which P0 emits proactive copy (default 0.035)
	LossAlpha           float64 // EWMA smoothing factor (default 0.15)
}

func DefaultConfig() Config {
	return Config{
		Enabled:             true,
		RedundancyThreshold: 0.035,
		LossAlpha:           0.15,
	}
}

// PriorityItem represents a datagram queued onto the shared UDP leg.
type PriorityItem struct {
	Plane   Plane
	Payload []byte
}

// Scheduler enforces strict P0 preemption ahead of P1 bulk/parity traffic and
// decides proactive P0 redundancy copies under elevated loss.
type Scheduler struct {
	mu       sync.Mutex
	cfg      Config
	lossEWMA float64
	nextSeq  uint32

	p0Queue []*PriorityItem
	p1Queue []*PriorityItem

	p0Sent         int64
	p0RedundantTx  int64
	p1Dispatched   int64
}

func NewScheduler(cfg Config) *Scheduler {
	if cfg.LossAlpha <= 0 || cfg.LossAlpha > 1 {
		cfg.LossAlpha = 0.15
	}
	if cfg.RedundancyThreshold <= 0 {
		cfg.RedundancyThreshold = 0.035
	}
	return &Scheduler{cfg: cfg}
}

// UpdateUDPLoss updates smoothed UDP loss rate for proactive P0 redundancy triggering.
func (s *Scheduler) UpdateUDPLoss(lossRate float64) {
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 1 {
		lossRate = 1
	}
	s.mu.Lock()
	s.lossEWMA = (1.0-s.cfg.LossAlpha)*s.lossEWMA + s.cfg.LossAlpha*lossRate
	s.mu.Unlock()
}

// SetLossEWMA seeds the UDP loss estimate directly.
func (s *Scheduler) SetLossEWMA(loss float64) {
	s.mu.Lock()
	s.lossEWMA = loss
	s.mu.Unlock()
}

// ShouldDuplicateP0 reports whether proactive redundancy is active for P0 real-time packets.
func (s *Scheduler) ShouldDuplicateP0() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Enabled && s.lossEWMA >= s.cfg.RedundancyThreshold
}

// NextP0Packet constructs a P0 packet (plus an optional proactive redundant copy under high loss).
func (s *Scheduler) NextP0Packet(sentAtNs int64, payload []byte) []*P0Packet {
	s.mu.Lock()
	seq := s.nextSeq
	s.nextSeq++
	dup := s.cfg.Enabled && s.lossEWMA >= s.cfg.RedundancyThreshold
	s.p0Sent++
	if dup {
		s.p0RedundantTx++
	}
	s.mu.Unlock()

	p1 := &P0Packet{
		Seq:      seq,
		SentAtNs: sentAtNs,
		Payload:  payload,
	}
	if !dup {
		return []*P0Packet{p1}
	}
	p2 := &P0Packet{
		Seq:       seq,
		SentAtNs:  sentAtNs,
		Redundant: true,
		Payload:   payload,
	}
	return []*P0Packet{p1, p2}
}

// Enqueue places a packet into the plane-appropriate queue.
func (s *Scheduler) Enqueue(plane Plane, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := &PriorityItem{Plane: plane, Payload: payload}
	if plane == PlaneP0RealTime && s.cfg.Enabled {
		s.p0Queue = append(s.p0Queue, item)
	} else {
		s.p1Queue = append(s.p1Queue, item)
	}
}

// Dequeue strictly drains P0 before P1 (zero bulk interference when STORM is enabled).
func (s *Scheduler) Dequeue() (*PriorityItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.p0Queue) > 0 {
		it := s.p0Queue[0]
		s.p0Queue = s.p0Queue[1:]
		return it, true
	}
	if len(s.p1Queue) > 0 {
		it := s.p1Queue[0]
		s.p1Queue = s.p1Queue[1:]
		s.p1Dispatched++
		return it, true
	}
	return nil, false
}

// P0Receiver handles unreliable partial-order delivery and duplicate suppression for P0 packets.
type P0Receiver struct {
	mu           sync.Mutex
	seen         map[uint32]struct{}
	highestSeq   uint32
	hasHighest   bool
	delivered    int
	duplicates   int
	outOfOrder   int
	latenciesMs  []float64
	lastLatency  float64
	hasLastLat   bool
	rfcJitterMs  float64
}

func NewP0Receiver() *P0Receiver {
	return &P0Receiver{
		seen: make(map[uint32]struct{}, 512),
	}
}

// Deliver ingests a P0 packet at arrivalMs (latencyMs = arrival - sent).
// Partial-order delivery: never waits for missing earlier seq numbers; silently drops redundant copies.
func (r *P0Receiver) Deliver(seq uint32, latencyMs float64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.seen[seq]; dup {
		r.duplicates++
		return false
	}
	r.seen[seq] = struct{}{}
	r.delivered++
	if r.hasHighest && seq < r.highestSeq {
		r.outOfOrder++
	}
	if !r.hasHighest || seq > r.highestSeq {
		r.highestSeq = seq
		r.hasHighest = true
	}
	r.latenciesMs = append(r.latenciesMs, latencyMs)
	if r.hasLastLat {
		d := math.Abs(latencyMs - r.lastLatency)
		// RFC 3550 smoothed interarrival jitter
		r.rfcJitterMs += (d - r.rfcJitterMs) / 16.0
	}
	r.lastLatency = latencyMs
	r.hasLastLat = true
	return true
}

// P0Metrics summarizes real-time plane delivery quality.
type P0Metrics struct {
	Sent            int     `json:"p0_sent"`
	Delivered       int     `json:"p0_delivered"`
	Lost            int     `json:"p0_lost"`
	LossPct         float64 `json:"p0_loss_pct"`
	DuplicatesDedup int     `json:"p0_duplicates_deduped"`
	OutOfOrder      int     `json:"p0_out_of_order"`
	P50Ms           float64 `json:"p0_p50_ms"`
	P95Ms           float64 `json:"p0_p95_ms"`
	P99Ms           float64 `json:"p0_p99_ms"`
	MaxMs           float64 `json:"p0_max_ms"`
	MeanMs          float64 `json:"p0_mean_ms"`
	JitterMs        float64 `json:"p0_jitter_ms"`
}

func (r *P0Receiver) Summary(totalSent int) P0Metrics {
	r.mu.Lock()
	defer r.mu.Unlock()
	lost := totalSent - r.delivered
	if lost < 0 {
		lost = 0
	}
	lossPct := 0.0
	if totalSent > 0 {
		lossPct = 100.0 * float64(lost) / float64(totalSent)
	}
	m := P0Metrics{
		Sent:            totalSent,
		Delivered:       r.delivered,
		Lost:            lost,
		LossPct:         round2(lossPct),
		DuplicatesDedup: r.duplicates,
		OutOfOrder:      r.outOfOrder,
		JitterMs:        round2(r.rfcJitterMs),
	}
	if len(r.latenciesMs) == 0 {
		return m
	}
	cp := append([]float64(nil), r.latenciesMs...)
	sort.Float64s(cp)
	sum := 0.0
	for _, v := range cp {
		sum += v
	}
	m.MeanMs = round2(sum / float64(len(cp)))
	m.P50Ms = round2(percentile(cp, 0.50))
	m.P95Ms = round2(percentile(cp, 0.95))
	m.P99Ms = round2(percentile(cp, 0.99))
	m.MaxMs = round2(cp[len(cp)-1])
	return m
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
