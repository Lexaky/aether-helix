package censoremu

import (
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// =============================================================================
// Extended Local TCP Censor Emulator (IMPROVEMENT_PLAN §5 & V2 §C3)
//
// Reusable loopback middlebox emulator supporting deterministic regression rules,
// probabilistic blocking, time-of-day blocks, (SNI, IP) pair blocks, 2nd-segment
// ClientHello drops, mid-session rule swaps, and strictly separated training vs
// held-out scenario suites for offline/online dial-bandit evaluation (§C4).
// =============================================================================

// Rules defines middlebox interference behavior applied to incoming TCP flows.
type Rules struct {
	// Original §5 rules:
	DropMultiSegCH   bool   // Rule 1: drop trailing segments of multi-segment / fragmented ClientHello
	BlackholeSNI     string // Rule 2: silently ignore one specific SNI
	BlackholeSNIs    []string
	RSTSingleSegCH   bool  // Rule 3: send TCP RST after unfragmented 1-segment ClientHello
	RefuseTCP        bool  // Rule 4: close/reset TCP immediately before any TLS bytes
	FreezeAfterBytes int64 // Rule 5: silently freeze the 1st passed leg after N bytes forwarded

	// Field rules measured on Yota LTE (docs/research/experiments/LTE-2026-12-26.md):
	DropCHWithoutURG    bool  // Silently drop every ClientHello that carries no TCP urgent byte, whatever its SNI
	FreezeURGAfterBytes int64 // Silently freeze every flow that carried an urgent byte after N bytes

	// Extended §C3 rules:
	DropSecondCHSegment bool            // Forward 1st TCP segment of split CH, silently drop 2nd segment
	DropProb            float64         // Probabilistic blackhole rate in [0, 1] for matching flows
	BlockHoursUTC       []int           // Hours UTC (0..23) during which interference is active (empty = always)
	BlockSNIIP          map[string]bool // Keyed by "<lower-sni>@<target-ip>" -> silently blackhole
	SwapAfterDials      int64           // Optional mid-session rule swap trigger after N dials
	NextRules           *Rules          // Rules activated once dials >= SwapAfterDials
}

// Options configures injectable clock and PRNG for deterministic tests.
type Options struct {
	Clock    func() time.Time
	Seed     int64
	TargetIP string // Logical server IP matched against Rules.BlockSNIIP (defaults to upstream host)
}

// Proxy is a local TCP proxy applying configurable censor rules between client and upstream.
type Proxy struct {
	ln       net.Listener
	upstream string
	targetIP string
	clock    func() time.Time

	mu      sync.Mutex
	rules   Rules
	swapped bool
	rng     *rand.Rand

	dials      atomic.Int64
	passed     atomic.Int64
	interfered atomic.Int64
	frozenLegs atomic.Int64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// Start launches a new local censor proxy on 127.0.0.1:0 forwarding to upstream.
func Start(upstream string, rules Rules, opts Options) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	seed := opts.Seed
	if seed == 0 {
		seed = 2026
	}
	tip := strings.TrimSpace(opts.TargetIP)
	if tip == "" {
		if h, _, err := net.SplitHostPort(upstream); err == nil {
			tip = h
		} else {
			tip = upstream
		}
	}
	p := &Proxy{
		ln:       ln,
		upstream: upstream,
		targetIP: strings.ToLower(tip),
		clock:    clk,
		rules:    rules,
		rng:      rand.New(rand.NewSource(seed)),
		stopCh:   make(chan struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *Proxy) Addr() string      { return p.ln.Addr().String() }
func (p *Proxy) Port() int         { return p.ln.Addr().(*net.TCPAddr).Port }
func (p *Proxy) Dials() int64      { return p.dials.Load() }
func (p *Proxy) Passed() int64     { return p.passed.Load() }
func (p *Proxy) Interfered() int64 { return p.interfered.Load() }
func (p *Proxy) FrozenLegs() int64 { return p.frozenLegs.Load() }

// SetRules atomically replaces active middlebox rules mid-session.
func (p *Proxy) SetRules(r Rules) {
	p.mu.Lock()
	p.rules = r
	p.swapped = false
	p.mu.Unlock()
}

// Close shuts down the listener and waits for active handler goroutines to exit cleanly.
func (p *Proxy) Close() {
	select {
	case <-p.stopCh:
		return
	default:
		close(p.stopCh)
	}
	_ = p.ln.Close()
	p.wg.Wait()
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		connIdx := p.dials.Add(1)
		p.wg.Add(1)
		go func(cli net.Conn, idx int64) {
			defer p.wg.Done()
			p.handleConn(cli, idx)
		}(c, connIdx)
	}
}

func (p *Proxy) snapshotRulesAndSample(connIdx int64) (Rules, float64, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.swapped && p.rules.SwapAfterDials > 0 && p.rules.NextRules != nil && connIdx >= p.rules.SwapAfterDials {
		p.rules = *p.rules.NextRules
		p.swapped = true
	}
	return p.rules, p.rng.Float64(), p.clock().UTC().Hour()
}

func hourMatches(hours []int, hourUTC int) bool {
	if len(hours) == 0 {
		return true
	}
	for _, h := range hours {
		if h == hourUTC {
			return true
		}
	}
	return false
}

func sniBlackholed(rules Rules, sni string) bool {
	if sni == "" {
		return false
	}
	if rules.BlackholeSNI != "" && strings.EqualFold(sni, rules.BlackholeSNI) {
		return true
	}
	for _, b := range rules.BlackholeSNIs {
		if strings.EqualFold(sni, b) {
			return true
		}
	}
	return false
}

func (p *Proxy) handleConn(cli net.Conn, connIdx int64) {
	defer cli.Close()
	rules, sample, hourUTC := p.snapshotRulesAndSample(connIdx)
	inWindow := hourMatches(rules.BlockHoursUTC, hourUTC)

	if inWindow && rules.RefuseTCP {
		p.interfered.Add(1)
		if tc, ok := cli.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}

	buf := make([]byte, 8192)
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := cli.Read(buf)
	_ = cli.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	firstSeg := buf[:n]
	// The urgent byte must be looked for before anything past the first segment is read:
	// reading beyond the urgent mark discards it.
	hasURG := false
	if rules.DropCHWithoutURG || rules.FreezeURGAfterBytes > 0 {
		hasURG = waitUrgent(cli, 50*time.Millisecond)
	}

	// Inspect TLS ClientHello framing in the first TCP read.
	isTLSHandshake := len(firstSeg) >= 5 && firstSeg[0] == 0x16 && firstSeg[1] == 0x03
	isCompleteSingleRecord := false
	isFragmentedOrMultiSeg := false
	if isTLSHandshake {
		recLen := int(binary.BigEndian.Uint16(firstSeg[3:5]))
		if 5+recLen == len(firstSeg) && len(firstSeg) >= 9 && firstSeg[5] == 0x01 {
			hsLen := int(firstSeg[6])<<16 | int(firstSeg[7])<<8 | int(firstSeg[8])
			if 4+hsLen == recLen && len(firstSeg) <= 1440 {
				isCompleteSingleRecord = true
			} else {
				isFragmentedOrMultiSeg = true
			}
		} else {
			isFragmentedOrMultiSeg = true
		}
	}

	// Time-of-day + probabilistic gate for active rules.
	if inWindow {
		// The record type alone decides: tcp_split sends as little as 2 bytes in its first segment.
		if rules.DropCHWithoutURG && firstSeg[0] == 0x16 && !hasURG {
			p.interfered.Add(1)
			p.holdSilently(cli)
			return
		}

		// Probabilistic generic blackhole (when DropProb > 0 and no narrower specific rule matches).
		hasSpecific := rules.DropMultiSegCH || rules.DropSecondCHSegment || rules.RSTSingleSegCH ||
			rules.BlackholeSNI != "" || len(rules.BlackholeSNIs) > 0 || len(rules.BlockSNIIP) > 0
		if !hasSpecific && rules.DropProb > 0 && sample < rules.DropProb {
			p.interfered.Add(1)
			p.holdSilently(cli)
			return
		}

		// Rule 1: Drop multi-segment / fragmented ClientHello.
		if rules.DropMultiSegCH && isFragmentedOrMultiSeg {
			if rules.DropProb == 0 || sample < rules.DropProb {
				p.interfered.Add(1)
				p.holdSilently(cli)
				return
			}
		}

		// Rule 3: Send TCP RST on unfragmented 1-segment ClientHello.
		if rules.RSTSingleSegCH && isCompleteSingleRecord {
			if rules.DropProb == 0 || sample < rules.DropProb {
				p.interfered.Add(1)
				if tc, ok := cli.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				return
			}
		}

		// Rule 2 & C3 (SNI, IP): Silently blackhole matching SNI or (SNI, IP) pair.
		if isTLSHandshake {
			sni := ExtractTLSClientHelloSNI(firstSeg)
			sniHit := sniBlackholed(rules, sni)
			sniIPHit := sni != "" && len(rules.BlockSNIIP) > 0 && rules.BlockSNIIP[strings.ToLower(sni)+"@"+p.targetIP]
			if (sniHit || sniIPHit) && (rules.DropProb == 0 || sample < rules.DropProb) {
				p.interfered.Add(1)
				p.holdSilently(cli)
				return
			}
		}
	}

	// Forward cleanly to upstream server.
	up, err := net.DialTimeout("tcp", p.upstream, 3*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(firstSeg); err != nil {
		return
	}

	// C3: Specifically drop the 2nd ClientHello TCP segment after forwarding the 1st segment!
	if inWindow && rules.DropSecondCHSegment && isFragmentedOrMultiSeg {
		if rules.DropProb == 0 || sample < rules.DropProb {
			p.interfered.Add(1)
			p.holdSilently(cli)
			return
		}
	}

	p.passed.Add(1)

	// Rule 5: Silently freeze the 1st passed connection after ~16 KiB of traffic.
	freezeLimit := rules.FreezeAfterBytes
	freeze := inWindow && freezeLimit > 0 && p.frozenLegs.CompareAndSwap(0, 1)
	if !freeze && inWindow && hasURG && rules.FreezeURGAfterBytes > 0 {
		freezeLimit = rules.FreezeURGAfterBytes
		p.frozenLegs.Add(1)
		freeze = true
	}
	if freeze {
		p.interfered.Add(1)
		var total atomic.Int64
		copyWithLimit := func(dst, src net.Conn) {
			tmp := make([]byte, 4096)
			for {
				nr, rerr := src.Read(tmp)
				if nr > 0 {
					if total.Add(int64(nr)) >= freezeLimit {
						p.holdSilently(src)
						return
					}
					if _, werr := dst.Write(tmp[:nr]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}
		done := make(chan struct{}, 2)
		go func() { copyWithLimit(up, cli); done <- struct{}{} }()
		go func() { copyWithLimit(cli, up); done <- struct{}{} }()
		select {
		case <-done:
		case <-p.stopCh:
		}
		return
	}

	done := make(chan struct{}, 2)
	// The plain io.Reader keeps Go away from splice(2), which stops at a TCP urgent mark on Linux.
	go func() { _, _ = io.Copy(up, struct{ io.Reader }{cli}); done <- struct{}{} }()
	go func() { _, _ = io.Copy(cli, up); done <- struct{}{} }()
	select {
	case <-done:
	case <-p.stopCh:
	}
}

// waitUrgent polls c for a TCP urgent byte for at most wait.
func waitUrgent(c net.Conn, wait time.Duration) bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(2 * time.Millisecond) {
		found := false
		if err := rc.Control(func(fd uintptr) { found = urgentPending(fd) }); err != nil {
			return false
		}
		if found || time.Now().After(deadline) {
			return found
		}
	}
}

func (p *Proxy) holdSilently(c net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, err := c.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					select {
					case <-p.stopCh:
						return
					default:
						continue
					}
				}
				return
			}
		}
	}()
	select {
	case <-done:
	case <-p.stopCh:
	}
}

// ExtractTLSClientHelloSNI parses the SNI hostname from a raw TLS ClientHello record.
func ExtractTLSClientHelloSNI(rec []byte) string {
	if len(rec) < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
		return ""
	}
	pos := 5 + 4 + 2 + 32 // record(5) + hsHdr(4) + version(2) + random(32)
	if pos >= len(rec) {
		return ""
	}
	sidLen := int(rec[pos])
	pos += 1 + sidLen
	if pos+2 > len(rec) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(rec) {
		return ""
	}
	compLen := int(rec[pos])
	pos += 1 + compLen
	if pos+2 > len(rec) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(rec) {
		end = len(rec)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(rec[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			nameType := rec[pos+2]
			nameLen := int(binary.BigEndian.Uint16(rec[pos+3 : pos+5]))
			if nameType == 0 && 5+nameLen <= extLen {
				return string(rec[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

// =============================================================================
// C3: Separated Training vs Held-Out Evaluation Scenario Suites
// =============================================================================

// ArmSpec describes one client dial arm evaluated against a simulated censor environment.
type ArmSpec struct {
	SNI        string
	Carrier    string
	DesyncMode string
	OuterPQ    bool
}

// DialResult models a censor environment's response to one dial attempt.
type DialResult struct {
	Success      bool
	Phase        string // "connected" | "tcp_connect" | "client_hello_sent"
	TTFBMs       int64
	EarlyDrop60s bool
	IsRST        bool
}

// SimScenario defines a deterministic censor environment for bandit benchmarking.
type SimScenario struct {
	Name        string
	NetType     string
	NetIdentity string
	HourUTC     int
	Eval        func(attemptIdx int, arm ArmSpec, rng *rand.Rand) DialResult
}

// TrainingScenarios returns the baseline development scenarios (NEVER used for final C4 grading).
func TrainingScenarios() []SimScenario {
	return []SimScenario{
		{
			Name:        "train_clean_wifi",
			NetType:     "wifi",
			NetIdentity: "wifi-train-0",
			HourUTC:     12,
			Eval: func(_ int, arm ArmSpec, _ *rand.Rand) DialResult {
				lat := int64(55)
				if arm.Carrier == "h2connect" {
					lat += 25
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: lat}
			},
		},
		{
			Name:        "train_sni0_blackhole",
			NetType:     "cellular",
			NetIdentity: "lte-train-1",
			HourUTC:     15,
			Eval: func(_ int, arm ArmSpec, _ *rand.Rand) DialResult {
				if arm.SNI == "sni0.example" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1200}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 90}
			},
		},
	}
}

// HeldOutScenarios returns 6 unseen censor environments strictly held out from bandit tuning (§C3, §C4):
//  1. heldout_sni_cluster_block: first 3 SNIs silently blackholed; only sni3/sni4 pass
//  2. heldout_probabilistic_tspu: sni0/sni1 have 80% drop prob; sni2 has 40%; sni3 clean (5% loss)
//  3. heldout_evening_pq_and_frag_drop: evening hours drop OuterPQ and multi-seg desync; 1-seg classic passes
//  4. heldout_sni_ip_rst_needs_desync: 1-seg CH on sni0..sni2 gets RST unless desync=tlsrec_soft, sni3 passes clean
//  5. heldout_mid_session_rule_swap: first 25 sessions sni0 works; then censor switches to blocking sni0..sni1 -> sni2 works
//  6. heldout_early_curtain_trap: sni0 connects fast but suffers 90% 16KB early-drop within 60s; sni2 is stable
func HeldOutScenarios() []SimScenario {
	return []SimScenario{
		{
			Name:        "heldout_sni_cluster_block",
			NetType:     "cellular",
			NetIdentity: "lte-heldout-1",
			HourUTC:     10,
			Eval: func(_ int, arm ArmSpec, _ *rand.Rand) DialResult {
				if arm.SNI == "sni0.example" || arm.SNI == "sni1.example" || arm.SNI == "sni2.example" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1400}
				}
				if arm.DesyncMode != "" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1400}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 95}
			},
		},
		{
			Name:        "heldout_probabilistic_tspu",
			NetType:     "cellular",
			NetIdentity: "lte-heldout-2",
			HourUTC:     19,
			Eval: func(_ int, arm ArmSpec, rng *rand.Rand) DialResult {
				dropP := 0.05
				lat := int64(85)
				switch arm.SNI {
				case "sni0.example":
					dropP = 0.85
					lat = 320
				case "sni1.example":
					dropP = 0.75
					lat = 280
				case "sni2.example":
					dropP = 0.40
					lat = 180
				case "sni3.example":
					dropP = 0.04
					lat = 80
				}
				if arm.DesyncMode != "" {
					dropP = minFloat(0.95, dropP+0.35)
				}
				if rng.Float64() < dropP {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1500}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: lat}
			},
		},
		{
			Name:        "heldout_evening_pq_and_frag_drop",
			NetType:     "wifi",
			NetIdentity: "wifi-heldout-3",
			HourUTC:     21,
			Eval: func(_ int, arm ArmSpec, _ *rand.Rand) DialResult {
				if arm.OuterPQ || arm.DesyncMode != "" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1500}
				}
				if arm.SNI == "sni0.example" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1500}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 65}
			},
		},
		{
			Name:        "heldout_sni_ip_rst_needs_desync",
			NetType:     "wifi",
			NetIdentity: "wifi-heldout-4",
			HourUTC:     14,
			Eval: func(_ int, arm ArmSpec, _ *rand.Rand) DialResult {
				if arm.SNI == "sni0.example" || arm.SNI == "sni1.example" {
					if arm.DesyncMode == "" {
						return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 70, IsRST: true}
					}
					return DialResult{Success: true, Phase: "connected", TTFBMs: 110}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 75}
			},
		},
		{
			Name:        "heldout_mid_session_rule_swap",
			NetType:     "cellular",
			NetIdentity: "lte-heldout-5",
			HourUTC:     16,
			Eval: func(sessionIdx int, arm ArmSpec, _ *rand.Rand) DialResult {
				if sessionIdx < 25 {
					if arm.SNI == "sni0.example" && arm.DesyncMode == "" {
						return DialResult{Success: true, Phase: "connected", TTFBMs: 70}
					}
					if arm.SNI == "sni3.example" {
						return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1300}
					}
					return DialResult{Success: true, Phase: "connected", TTFBMs: 130}
				}
				// Mid-session censor policy change: sni0 and sni1 suddenly blackholed!
				if arm.SNI == "sni0.example" || arm.SNI == "sni1.example" {
					return DialResult{Success: false, Phase: "client_hello_sent", TTFBMs: 1400}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 85}
			},
		},
		{
			Name:        "heldout_early_curtain_trap",
			NetType:     "cellular",
			NetIdentity: "lte-heldout-6",
			HourUTC:     22,
			Eval: func(_ int, arm ArmSpec, rng *rand.Rand) DialResult {
				if arm.SNI == "sni0.example" || arm.SNI == "sni1.example" {
					// Connects, then suffers TSPU 16KB early curtain drop within 60s!
					if rng.Float64() < 0.85 {
						return DialResult{Success: true, Phase: "connected", TTFBMs: 80, EarlyDrop60s: true}
					}
					return DialResult{Success: true, Phase: "connected", TTFBMs: 80}
				}
				return DialResult{Success: true, Phase: "connected", TTFBMs: 90}
			},
		},
	}
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
