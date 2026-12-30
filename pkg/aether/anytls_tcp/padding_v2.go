package anytls_tcp

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand"
	"strconv"
	"strings"
)

// DefaultPaddingSchemeRaw is the default AnyTLS v2 declarative padding scheme
// (compatible with anytls-go v2 syntax: stop=N, min-max ranges, and ",c," check/split directives).
// DPI-P0-8 fix: replaced constant-length 0=30-30 (61B spike) and 3=9-9 (40B spike) rules with
// smooth browser-like randomized ranges so initial frames have zero deterministic KS=1.0 spikes.
const DefaultPaddingSchemeRaw = `stop=8
0=64-240
1=120-420
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=48-192,450-1050
4=320-980
5=280-960
6=350-1020
7=260-940`

const (
	maxPaddingSchemeBytes      = 4096
	maxPaddingStop             = 64
	maxPaddingTokens           = 32
	maxPaddingChunkSize        = 16384
	maxTotalPaddingSchemeBytes = 256 * 1024 // TR-16: cap total worst-case waste padding across all rules
)

type paddingToken struct {
	isCheck bool
	minSize int
	maxSize int
}

// PaddingScheme is an immutable parsed AnyTLS v2 declarative padding scheme.
type PaddingScheme struct {
	raw    string
	md5Hex string
	stop   int
	rules  map[int][]paddingToken
}

type plannedFrame struct {
	cmd     byte
	payload []byte
	padLen  int
}

var defaultParsedScheme *PaddingScheme

func init() {
	s, err := ParsePaddingScheme(DefaultPaddingSchemeRaw)
	if err != nil {
		panic("anytls_tcp: invalid built-in DefaultPaddingSchemeRaw: " + err.Error())
	}
	defaultParsedScheme = s
}

// DefaultPaddingScheme returns the default built-in AnyTLS v2 PaddingScheme.
func DefaultPaddingScheme() *PaddingScheme {
	return defaultParsedScheme
}

// ParsePaddingScheme parses and validates a declarative AnyTLS v2 PaddingScheme string.
// Supported lines:
//   - stop=<N>
//   - <pktIdx>=<min>-<max>[,c,<min>-<max>...]
func ParsePaddingScheme(raw string) (*PaddingScheme, error) {
	if len(raw) > maxPaddingSchemeBytes {
		return nil, fmt.Errorf("anytls_tcp: padding scheme too large (%d > %d)", len(raw), maxPaddingSchemeBytes)
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var normLines []string
	stop := 0
	hasStop := false
	totalMaxBytes := 0
	rules := make(map[int][]paddingToken)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("anytls_tcp: invalid padding line %q", line)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "stop" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > maxPaddingStop {
				return nil, fmt.Errorf("anytls_tcp: invalid stop value %q", v)
			}
			stop = n
			hasStop = true
			normLines = append(normLines, fmt.Sprintf("stop=%d", n))
			continue
		}
		pktIdx, err := strconv.Atoi(k)
		if err != nil || pktIdx < 0 || pktIdx >= maxPaddingStop {
			return nil, fmt.Errorf("anytls_tcp: invalid packet index %q", k)
		}
		parts := strings.Split(v, ",")
		if len(parts) == 0 || len(parts) > maxPaddingTokens {
			return nil, fmt.Errorf("anytls_tcp: invalid token count for packet %d", pktIdx)
		}
		toks := make([]paddingToken, 0, len(parts))
		normParts := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if p == "c" {
				toks = append(toks, paddingToken{isCheck: true})
				normParts = append(normParts, "c")
				continue
			}
			loStr, hiStr, hasDash := strings.Cut(p, "-")
			if !hasDash {
				hiStr = loStr
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > maxPaddingChunkSize {
				return nil, fmt.Errorf("anytls_tcp: invalid size range %q in packet %d", p, pktIdx)
			}
			totalMaxBytes += hi
			if totalMaxBytes > maxTotalPaddingSchemeBytes {
				return nil, fmt.Errorf("anytls_tcp: padding scheme total size %d exceeds cap %d", totalMaxBytes, maxTotalPaddingSchemeBytes)
			}
			toks = append(toks, paddingToken{minSize: lo, maxSize: hi})
			normParts = append(normParts, fmt.Sprintf("%d-%d", lo, hi))
		}
		if len(toks) == 0 {
			return nil, fmt.Errorf("anytls_tcp: empty rule for packet %d", pktIdx)
		}
		rules[pktIdx] = toks
		normLines = append(normLines, fmt.Sprintf("%d=%s", pktIdx, strings.Join(normParts, ",")))
	}

	if !hasStop {
		return nil, errors.New("anytls_tcp: padding scheme missing stop=N")
	}
	normalized := strings.Join(normLines, "\n")
	sum := md5.Sum([]byte(normalized))
	return &PaddingScheme{
		raw:    normalized,
		md5Hex: hex.EncodeToString(sum[:]),
		stop:   stop,
		rules:  rules,
	}, nil
}

// MD5Hex returns the standard AnyTLS v2 `padding-md5` hex digest of the normalized scheme.
func (s *PaddingScheme) MD5Hex() string {
	if s == nil {
		return ""
	}
	return s.md5Hex
}

// Raw returns the normalized declarative scheme string.
func (s *PaddingScheme) Raw() string {
	if s == nil {
		return ""
	}
	return s.raw
}

// Stop returns the number of initial packets per stream shaped by this scheme.
func (s *PaddingScheme) Stop() int {
	if s == nil {
		return 0
	}
	return s.stop
}

// PlanWrite applies the declarative PaddingScheme rule for pktIdx (0-based) to payload,
// honoring size ranges, ",c," check/split directives, and cmdWaste padding frames.
// All bytes of payload are guaranteed to be emitted in order.
func (s *PaddingScheme) PlanWrite(pktIdx int, payload []byte, rng *mrand.Rand) []plannedFrame {
	var intN func(int) int
	if rng != nil {
		intN = rng.Intn
	}
	return s.planWriteIntN(pktIdx, payload, intN)
}

func (s *PaddingScheme) planWriteIntN(pktIdx int, payload []byte, intN func(int) int) []plannedFrame {
	if s == nil || pktIdx >= s.stop {
		return planBulkFrames(payload)
	}
	toks, ok := s.rules[pktIdx]
	if !ok || len(toks) == 0 {
		return planBulkFrames(payload)
	}

	frames := make([]plannedFrame, 0, len(toks))
	rem := payload
	for _, tok := range toks {
		if tok.isCheck {
			// AnyTLS v2 ",c," check directive: stop emitting further split/waste frames once payload is exhausted.
			if len(rem) == 0 {
				break
			}
			continue
		}
		target := tok.minSize
		if tok.maxSize > tok.minSize && intN != nil {
			target += intN(tok.maxSize - tok.minSize + 1)
		}
		if target <= 0 {
			continue
		}
		if len(rem) == 0 {
			// Emit pure AnyTLS v2 cmdWaste frame matching target waste size.
			frames = append(frames, plannedFrame{cmd: cmdWaste, padLen: target})
			continue
		}
		if len(rem) >= target {
			frames = append(frames, plannedFrame{cmd: frameData, payload: rem[:target], padLen: 0})
			rem = rem[target:]
		} else {
			padLen := target - len(rem)
			frames = append(frames, plannedFrame{cmd: frameData, payload: rem, padLen: padLen})
			rem = nil
		}
	}

	if len(rem) > 0 {
		frames = append(frames, planBulkFrames(rem)...)
	}
	return frames
}

func planBulkFrames(payload []byte) []plannedFrame {
	if len(payload) == 0 {
		return nil
	}
	var out []plannedFrame
	for len(payload) > 0 {
		n := len(payload)
		if n > maxPaddingChunkSize {
			n = maxPaddingChunkSize
		}
		out = append(out, plannedFrame{cmd: frameData, payload: payload[:n]})
		payload = payload[n:]
	}
	return out
}
