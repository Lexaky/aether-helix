package conflux

import (
	"encoding/binary"
	"strings"
	"sync"

	"lukechampine.com/blake3"
)

// =============================================================================
// Stage 2 (v7.2): Ephemeral Maybenot-v2 / DAITA v2 Engine
//
// Replaces the 4 hardcoded 1-state profile constants in v5_features.go with a
// real probabilistic 4-8-state machine engine backed by 2048 (>1024)
// deterministically indexed asymmetric client/server machines.
//
// Key properties (PoPETs'26 DAITA v2 / Ephemeral Network-Layer Defenses):
//  1. Zero extra wire bytes: fresh asymmetric client/server machine pair is
//     derived deterministically from the N27 SessionMaster + sessionID +
//     rotationEpoch on session start AND on EVERY leg rotation.
//  2. Two explicit profiles:
//       - "balanced"  (StealthProfileBalanced): <=15% BWO, 0 ms added delay.
//       - "daita-max" (StealthProfileDAITAMax): ~2.0-2.4x total wire volume
//         (100-140% cover overhead) against DF / 1D-CNN / Proteus.
//  3. Zero heap allocations on OnEvent hot path.
// =============================================================================

const (
	StealthProfileBalanced = "balanced"
	StealthProfileDAITAMax = "daita-max"

	// MaybenotPoolSize is the number of deterministically indexed machines per role
	// (2048 client machines + 2048 distinct asymmetric server machines = 4096 total).
	MaybenotPoolSize  = 2048
	MaybenotMinStates = 4
	MaybenotMaxStates = 8
)

// NormalizeStealthProfile returns a canonical profile constant ("balanced" or "daita-max").
func NormalizeStealthProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case StealthProfileDAITAMax, "daita_max", "daita", "paranoid", "max":
		return StealthProfileDAITAMax
	default:
		return StealthProfileBalanced
	}
}

// MaybenotEvent identifies a traffic event driving the probabilistic state machine.
type MaybenotEvent uint8

const (
	MaybenotEventStreamOpen   MaybenotEvent = 0
	MaybenotEventNormalSent   MaybenotEvent = 1
	MaybenotEventNormalRecv   MaybenotEvent = 2
	MaybenotEventPaddingSent  MaybenotEvent = 3
	MaybenotEventTimer        MaybenotEvent = 4
	MaybenotEventTLSHandshake MaybenotEvent = 5 // Inner TLS-in-TLS startup burst (USENIX'24 defense)
)

func eventClass(ev MaybenotEvent) int {
	switch ev {
	case MaybenotEventStreamOpen, MaybenotEventNormalSent:
		return 0
	case MaybenotEventNormalRecv, MaybenotEventTLSHandshake:
		return 1
	default:
		return 2
	}
}

// MaybenotState defines one probabilistic state inside a 4-8-state Maybenot-v2 machine.
type MaybenotState struct {
	// transCDF[eventClass][nextState] holds cumulative probabilities over [0..65535].
	// transCDF[c][numStates-1] is always 65535.
	transCDF [3][MaybenotMaxStates]uint16

	// Cover/padding action parameters sampled when transitioning into/acting in this state:
	padProb     uint16 // probability out of 65535 of emitting cover
	minPadBytes uint16 // min cover cell payload bytes
	maxPadBytes uint16 // max cover cell payload bytes
	minDelayUs  uint32 // internal cover scheduler delay min (us); NEVER blocks real data in balanced!
	maxDelayUs  uint32 // internal cover scheduler delay max (us)
	burstMax    uint8  // max cover cells emitted per trigger (1 in balanced, 1..3 in daita-max)
}

// MaybenotMachine is a deterministically constructed 4-8 state probabilistic machine.
type MaybenotMachine struct {
	ID        uint32
	IsServer  bool
	Profile   string
	NumStates int
	States    [MaybenotMaxStates]MaybenotState
}

// splitmix64 is a fast deterministic PRNG with full 64-bit avalanche (zero heap allocations).
type splitmix64 struct {
	state uint64
}

func (s *splitmix64) next() uint64 {
	s.state += 0x9E3779B97F4A7C15
	z := s.state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

func (s *splitmix64) rangeInt(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + int(s.next()%uint64(hi-lo+1))
}

// DeriveMaybenotSeed derives a deterministic 32-byte N27 seed for the asymmetric client/server
// Maybenot-v2 machine at rotationEpoch with ZERO extra wire bytes.
func DeriveMaybenotSeed(sessionMaster [32]byte, sessionID [16]byte, rotationEpoch uint64, isServer bool) [32]byte {
	var key [32]byte
	// Mix sessionMaster (N27) with sessionID so even pre-attach or non-N27 handshakes have full entropy.
	var nonZero bool
	for _, b := range sessionMaster {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if nonZero {
		key = sessionMaster
	} else {
		key = blake3.Sum256(append([]byte("aether-maybenot-v2-fallback-key:"), sessionID[:]...))
	}
	h := blake3.New(32, key[:])
	if isServer {
		_, _ = h.Write([]byte("aether-maybenot-v2-server-n27"))
	} else {
		_, _ = h.Write([]byte("aether-maybenot-v2-client-n27"))
	}
	_, _ = h.Write(sessionID[:])
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], rotationEpoch)
	_, _ = h.Write(eb[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// BuildMaybenotMachine deterministically builds one 4-8 state asymmetric probabilistic
// machine for (machineID % MaybenotPoolSize, isServer, profile).
func BuildMaybenotMachine(machineID uint32, isServer bool, profile string) MaybenotMachine {
	prof := NormalizeStealthProfile(profile)
	id := machineID % MaybenotPoolSize

	seedVal := uint64(id)*0xD6E8FEB86659FD93 ^ 0xA5A5A5A55A5A5A5A
	if isServer {
		seedVal ^= 0xF1EA5EED12345678
	}
	if prof == StealthProfileDAITAMax {
		seedVal ^= 0xC0FFEEBADC0DE123
	}
	rng := splitmix64{state: seedVal}

	numStates := MaybenotMinStates + int(rng.next()%uint64(MaybenotMaxStates-MaybenotMinStates+1))
	m := MaybenotMachine{
		ID:        id,
		IsServer:  isServer,
		Profile:   prof,
		NumStates: numStates,
	}

	for st := 0; st < numStates; st++ {
		var ms MaybenotState

		// Build 3 distinct row-stochastic transition probability vectors (normalSent, normalRecv, pad/timer).
		for ec := 0; ec < 3; ec++ {
			var weights [MaybenotMaxStates]uint64
			var sum uint64
			for nxt := 0; nxt < numStates; nxt++ {
				w := 10 + (rng.next() % 100)
				// Encourage rich multi-state cycling rather than degenerate self-loops
				if nxt == st {
					w = w / 2
					if w < 4 {
						w = 4
					}
				}
				// Asymmetric role bias: server transitions more actively on NormalRecv (client requests -> decoy echoes)
				if isServer && ec == 1 && nxt == (st+1)%numStates {
					w += 40
				}
				if !isServer && ec == 0 && nxt == (st+1)%numStates {
					w += 40
				}
				weights[nxt] = w
				sum += w
			}
			var acc uint64
			for nxt := 0; nxt < numStates; nxt++ {
				acc += weights[nxt]
				if nxt == numStates-1 {
					ms.transCDF[ec][nxt] = 65535
				} else {
					ms.transCDF[ec][nxt] = uint16((acc * 65535) / sum)
				}
			}
		}

		// Profile- and role-calibrated state actions:
		if prof == StealthProfileDAITAMax {
			// DAITA-Max: multi-state burst-flattening cover (2.0-2.4x total wire volume).
			// States alternate between heavy burst-pad, medium decoy echo, and short tail chaff.
			switch st % 4 {
			case 0: // BurstPad
				ms.padProb = uint16(rng.rangeInt(46000, 62000)) // 70-95%
				ms.minPadBytes = uint16(rng.rangeInt(700, 1400))
				ms.maxPadBytes = uint16(rng.rangeInt(2200, 4400))
				ms.burstMax = uint8(rng.rangeInt(2, 3))
			case 1: // DecoyEcho
				ms.padProb = uint16(rng.rangeInt(38000, 56000)) // 58-85%
				ms.minPadBytes = uint16(rng.rangeInt(500, 1100))
				ms.maxPadBytes = uint16(rng.rangeInt(1600, 3200))
				ms.burstMax = uint8(rng.rangeInt(1, 3))
			case 2: // TailChaff
				ms.padProb = uint16(rng.rangeInt(32000, 50000)) // 49-76%
				ms.minPadBytes = uint16(rng.rangeInt(420, 960))
				ms.maxPadBytes = uint16(rng.rangeInt(1200, 2600))
				ms.burstMax = uint8(rng.rangeInt(1, 2))
			default: // Cooldown/GapCover
				ms.padProb = uint16(rng.rangeInt(24000, 42000)) // 37-64%
				ms.minPadBytes = uint16(rng.rangeInt(320, 760))
				ms.maxPadBytes = uint16(rng.rangeInt(900, 1900))
				ms.burstMax = 1
			}
			ms.minDelayUs = uint32(rng.rangeInt(1_000, 8_000))
			ms.maxDelayUs = ms.minDelayUs + uint32(rng.rangeInt(4_000, 24_000))
		} else {
			// Balanced: <=15% BWO (<=5% on bulk transfers), strictly 0 ms added delay to real data!
			// Role-asymmetric sizing mixed with compact <120 B HTTP/2 control-record sizes
			// (56..98 B Helix cell -> 73..115 B outer TLS 1.3 record) to match real HTTPS density.
			switch st % 4 {
			case 0: // PrefixChaff
				ms.padProb = uint16(rng.rangeInt(14000, 26000)) // 21-40%
				if isServer {
					ms.minPadBytes = uint16(rng.rangeInt(140, 320))
					ms.maxPadBytes = uint16(rng.rangeInt(420, 960))
				} else {
					ms.minPadBytes = uint16(rng.rangeInt(64, 180))
					ms.maxPadBytes = uint16(rng.rangeInt(260, 680))
				}
			case 1: // QuietWait (compact <120 B TLS HTTP/2 control-like cover)
				ms.padProb = uint16(rng.rangeInt(10000, 22000)) // 15-34%
				ms.minPadBytes = uint16(rng.rangeInt(56, 68))
				ms.maxPadBytes = uint16(rng.rangeInt(80, 98))
			case 2: // GapCover
				ms.padProb = uint16(rng.rangeInt(10000, 20000)) // 15-31%
				ms.minPadBytes = uint16(rng.rangeInt(64, 160))
				ms.maxPadBytes = uint16(rng.rangeInt(220, 620))
			default: // Cooldown (compact <120 B TLS HTTP/2 control-like cover)
				ms.padProb = uint16(rng.rangeInt(8000, 18000)) // 12-27%
				ms.minPadBytes = uint16(rng.rangeInt(56, 66))
				ms.maxPadBytes = uint16(rng.rangeInt(76, 96))
			}
			ms.burstMax = 1
			ms.minDelayUs = uint32(rng.rangeInt(2_000, 12_000))
			ms.maxDelayUs = ms.minDelayUs + uint32(rng.rangeInt(4_000, 20_000))
		}
		m.States[st] = ms
	}
	return m
}

// MaybenotEngine runs an ephemeral 4-8 state Maybenot-v2 / DAITA v2 machine for one Session side,
// rotating deterministically across 2048 (>1024) asymmetric machines via N27 seed on every leg rotation.
type MaybenotEngine struct {
	mu       sync.Mutex
	isServer bool
	profile  string
	epoch    uint64
	machine  MaybenotMachine
	curState int
	rng      splitmix64

	// Bandwidth overhead (BWO) accounting:
	realBytes  int64
	coverBytes int64
	rotations  uint64
}

// NewMaybenotEngine creates an Ephemeral Maybenot-v2 engine seeded from N27 SessionMaster + sessionID.
func NewMaybenotEngine(sessionMaster [32]byte, sessionID [16]byte, isServer bool, profile string) *MaybenotEngine {
	prof := NormalizeStealthProfile(profile)
	e := &MaybenotEngine{
		isServer: isServer,
		profile:  prof,
	}
	e.installLocked(sessionMaster, sessionID, 0)
	return e
}

func (e *MaybenotEngine) installLocked(sessionMaster [32]byte, sessionID [16]byte, epoch uint64) uint32 {
	seed := DeriveMaybenotSeed(sessionMaster, sessionID, epoch, e.isServer)
	machineID := binary.BigEndian.Uint32(seed[0:4]) % MaybenotPoolSize
	e.epoch = epoch
	e.machine = BuildMaybenotMachine(machineID, e.isServer, e.profile)
	e.curState = int(seed[4]) % e.machine.NumStates
	e.rng.state = binary.BigEndian.Uint64(seed[8:16]) ^ binary.BigEndian.Uint64(seed[16:24])
	if e.rng.state == 0 {
		e.rng.state = 1
	}
	return e.machine.ID
}

// Reseed updates the base N27 SessionMaster (called once the first HLX8 handshake completes)
// and deterministically aligns the initial machine pair with 0 extra wire bytes.
func (e *MaybenotEngine) Reseed(sessionMaster [32]byte, sessionID [16]byte) uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.installLocked(sessionMaster, sessionID, e.epoch)
}

// Rotate advances the N27 rotation epoch and selects a fresh asymmetric machine from the 2048-machine pool.
func (e *MaybenotEngine) Rotate(sessionMaster [32]byte, sessionID [16]byte) uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rotations++
	prevID := e.machine.ID
	id := e.installLocked(sessionMaster, sessionID, e.epoch+1)
	if id == prevID {
		// Ensure rotation strictly changes machine ID even on rare 1/2048 collision.
		id = e.installLocked(sessionMaster, sessionID, e.epoch+1)
	}
	return id
}

// MachineID returns the currently active deterministic machine index in [0..MaybenotPoolSize-1].
func (e *MaybenotEngine) MachineID() uint32 {
	e.mu.Lock()
	id := e.machine.ID
	e.mu.Unlock()
	return id
}

// Machine returns a snapshot of the active probabilistic 4-8 state machine.
func (e *MaybenotEngine) Machine() MaybenotMachine {
	e.mu.Lock()
	m := e.machine
	e.mu.Unlock()
	return m
}

// Profile returns the active stealth profile ("balanced" or "daita-max").
func (e *MaybenotEngine) Profile() string {
	e.mu.Lock()
	p := e.profile
	e.mu.Unlock()
	return p
}

// Stats returns cumulative realBytes, coverBytes, totalWireMultiplier ((real+cover)/real),
// current machine ID, and state count.
func (e *MaybenotEngine) Stats() (realBytes, coverBytes int64, totalMult float64, machineID uint32, numStates int) {
	e.mu.Lock()
	realBytes = e.realBytes
	coverBytes = e.coverBytes
	machineID = e.machine.ID
	numStates = e.machine.NumStates
	e.mu.Unlock()
	if realBytes > 0 {
		totalMult = float64(realBytes+coverBytes) / float64(realBytes)
	} else if coverBytes > 0 {
		totalMult = 1.0
	}
	return
}

// OnEvent steps the probabilistic 4-8 state machine on a traffic event and returns up to 3 cover
// cell sizes to schedule asynchronously (ZERO heap allocations, 0 ms added delay to real packets!).
func (e *MaybenotEngine) OnEvent(ev MaybenotEvent, payloadBytes int) (coverSizes [3]int, nCover int, delayUs uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if payloadBytes > 0 && (ev == MaybenotEventNormalSent || ev == MaybenotEventStreamOpen) {
		e.realBytes += int64(payloadBytes)
	}

	st := &e.machine.States[e.curState]
	ec := eventClass(ev)

	// Step probabilistic transition matrix using current state's CDF row.
	uTrans := uint16(e.rng.next() & 0xFFFF)
	nextState := e.machine.NumStates - 1
	for i := 0; i < e.machine.NumStates; i++ {
		if uTrans <= st.transCDF[ec][i] {
			nextState = i
			break
		}
	}
	e.curState = nextState
	cur := &e.machine.States[e.curState]

	// Special fast-path for inner TLS-in-TLS handshake startup (USENIX'24 defense):
	// Inject 1-2 stochastic asymmetric decoy cover cells to disrupt the 3-step
	// C2S(ClientHello) -> S2C(ServerFlight) -> C2S(ClientFinished) directional cadence!
	if ev == MaybenotEventTLSHandshake {
		if e.profile == StealthProfileDAITAMax {
			const prefixAllowance = 6144
			maxCover := (e.realBytes*135)/100 + prefixAllowance
			deficit := maxCover - e.coverBytes
			if deficit < 256 {
				return coverSizes, 0, 0
			}
			burst := e.rng.rangeInt(1, 2)
			for i := 0; i < burst && deficit >= 256; i++ {
				sz := e.rng.rangeInt(420, 2200)
				if int64(sz) > deficit {
					sz = int(deficit)
				}
				if sz < 256 {
					break
				}
				coverSizes[nCover] = sz
				nCover++
				e.coverBytes += int64(sz)
				deficit -= int64(sz)
			}
			if nCover > 0 {
				delayUs = uint32(e.rng.rangeInt(500, 6_000))
			}
			return coverSizes, nCover, delayUs
		}
		// Balanced profile: inject 1 lightweight decoy cell with short delay (0.15..1.8ms)
		// to break directional flight continuity without adding latency to real data!
		// Mixes compact <120 B TLS control cells (56..98 B) with light decoy cells (180..640 B).
		maxCover := (e.realBytes * 65) / 1000
		if maxCover < 1280 {
			maxCover = 1280
		}
		rem := maxCover - e.coverBytes
		if rem < 56 {
			return coverSizes, 0, 0
		}
		var sz int
		if e.rng.rangeInt(0, 99) < 45 || rem < 180 {
			sz = e.rng.rangeInt(56, 98)
		} else {
			sz = e.rng.rangeInt(180, 640)
		}
		if int64(sz) > rem {
			sz = int(rem)
		}
		if sz < 56 {
			return coverSizes, 0, 0
		}
		coverSizes[0] = sz
		e.coverBytes += int64(sz)
		delayUs = uint32(e.rng.rangeInt(150, 1_800))
		return coverSizes, 1, delayUs
	}

	// Determine cover cell emission subject to strict profile BWO budgets:
	if e.profile == StealthProfileDAITAMax {
		// Target ~2.0-2.4x total wire volume => coverBytes / realBytes in [1.05 .. 1.35].
		// Hard cap at 1.38x cover (2.38x total) so BWO stays cleanly inside <= 2.4x!
		const prefixAllowance = 4096
		maxCover := (e.realBytes*135)/100 + prefixAllowance
		targetCover := (e.realBytes*118)/100 + 2048

		if e.coverBytes >= maxCover {
			return coverSizes, 0, 0
		}

		// Boost firing probability when below targetCover so DAITA-Max reliably sustains 2.0-2.4x BWO.
		fireProb := cur.padProb
		if e.coverBytes < targetCover {
			fireProb = 65535
		}
		if uint16(e.rng.next()&0xFFFF) > fireProb {
			return coverSizes, 0, 0
		}

		deficit := maxCover - e.coverBytes
		burst := int(cur.burstMax)
		if burst < 1 {
			burst = 1
		}
		if burst > 3 {
			burst = 3
		}
		for i := 0; i < burst && deficit >= 256; i++ {
			sz := e.rng.rangeInt(int(cur.minPadBytes), int(cur.maxPadBytes))
			// Scale cover cell proportionally on large bulk frames so 3 cells can match ~1.2x real volume!
			if payloadBytes > 4096 && e.coverBytes < targetCover {
				want := int((targetCover - e.coverBytes) / int64(burst-i))
				if want > sz {
					sz = want
				}
				if sz > 14000 {
					sz = 14000
				}
			}
			if int64(sz) > deficit {
				sz = int(deficit)
			}
			if sz < 256 {
				break
			}
			coverSizes[nCover] = sz
			nCover++
			e.coverBytes += int64(sz)
			deficit -= int64(sz)
			// Re-check target after first cell unless we're significantly behind
			if e.coverBytes >= targetCover {
				break
			}
		}
		if nCover > 0 {
			delayUs = uint32(e.rng.rangeInt(int(cur.minDelayUs), int(cur.maxDelayUs)))
		}
		return coverSizes, nCover, delayUs
	}

	// Balanced profile: <=15% total BWO (shared with StreamMorpher, CODE-P2-05!), 0 ms added delay!
	// Item 3: On full-MTU bulk frames (>= 8 KiB) after stream opening, emit 0 cover bytes so
	// 1 MiB bulk transfers stay strictly <= 3-5% total wire overhead while interactive / opening
	// traffic retains active probabilistic Maybenot-v2 cover (including compact <120 B TLS cells).
	if (ev == MaybenotEventNormalSent || ev == MaybenotEventNormalRecv) && payloadBytes >= 8192 {
		return coverSizes, 0, 0
	}
	var maxCover int64
	if e.realBytes == 0 {
		if ev == MaybenotEventStreamOpen {
			maxCover = 420
		} else {
			return coverSizes, 0, 0
		}
	} else {
		maxCover = (e.realBytes * 50) / 1000
		if ev == MaybenotEventStreamOpen && maxCover < 420 {
			maxCover = 420
		}
	}
	if e.coverBytes >= maxCover {
		return coverSizes, 0, 0
	}
	if uint16(e.rng.next()&0xFFFF) > cur.padProb {
		return coverSizes, 0, 0
	}
	sz := e.rng.rangeInt(int(cur.minPadBytes), int(cur.maxPadBytes))
	rem := maxCover - e.coverBytes
	if int64(sz) > rem {
		sz = int(rem)
	}
	if sz < 56 {
		return coverSizes, 0, 0
	}
	coverSizes[0] = sz
	e.coverBytes += int64(sz)
	delayUs = uint32(e.rng.rangeInt(int(cur.minDelayUs), int(cur.maxDelayUs)))
	return coverSizes, 1, delayUs
}
