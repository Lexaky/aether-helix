package reality

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Userspace No-Root Desync Modes (activated strictly on --auto=torst / StallBreaker fallback
// or explicit optional preset).
const (
	DesyncNone        = ""
	DesyncTLSRecSoft  = "tlsrec_soft"  // 3-4 valid TLS 1.3 record fragments (>=24B non-micro, SNI-splitting, 2-6ms jitter)
	DesyncTLSRec      = "tlsrec"       // IEEE S&P'25 TLO / byedpi: split ClientHello across 2 valid 0x16 TLS records inside SNI
	DesyncTCPSplit    = "tcp_split"    // outline-sdk/tlsfrag: split first TCP write into 1..3 B + 1-3 ms delay + remainder
	DesyncTCPOOB      = "tcp_oob"      // split inside SNI / prefix + 1-byte TCP MSG_OOB urgent pointer injection
	DesyncTLSRecSplit = "tlsrec+split" // 2-record TLS split inside SNI with explicit inter-record TCP pacing delay
)

const (
	softMinFragmentBytes = 24 // Avoids 1-5B Xray finalmask micro-split DPI fingerprints
	softFallbackMinBytes = 12 // Floor for very small synthetic ClientHellos (still >> 5B)
	softJitterMin        = 2 * time.Millisecond
	softJitterMax        = 6 * time.Millisecond
)

// IsClientHelloRSTOrEOF classifies immediate TCP RST, broken pipe, or abrupt EOF errors
// observed during TLS ClientHello/handshake (typical of mobile/ISP --auto=torst DPI injection)
// so callers can immediately escalate desyncLevel without waiting for a stall timeout.
// Timeouts, context cancellation, DNS errors, ECONNREFUSED, net.ErrClosed, and
// ErrPeerVerificationFailed always return false.
func IsClientHelloRSTOrEOF(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, ErrPeerVerificationFailed) || errors.Is(err, net.ErrClosed) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// Windows WSAENETRESET (10052), WSAECONNABORTED (10053), WSAECONNRESET (10054).
		if errno == 10054 || errno == 10053 || errno == 10052 {
			return true
		}
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "connection refused") ||
		strings.Contains(s, "actively refused") ||
		strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "i/o timeout") {
		return false
	}
	return strings.Contains(s, "connection reset") ||
		strings.Contains(s, "reset by peer") ||
		strings.Contains(s, "forcibly closed") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "connection aborted") ||
		strings.Contains(s, "connection was aborted") ||
		strings.Contains(s, "unexpected eof") ||
		strings.Contains(s, "tcp rst") ||
		(strings.Contains(s, "wsarecv") && strings.Contains(s, "aborted")) ||
		(strings.Contains(s, "wsasend") && strings.Contains(s, "aborted")) ||
		s == "eof" ||
		strings.HasSuffix(s, ": eof")
}

// NewDesyncConn wraps a raw TCP connection with pure-Go userspace desync applied ONLY
// to the initial TLS ClientHello write. Zero root privileges required (Windows/Linux/Android).
// When mode == DesyncNone, raw is returned unchanged with zero overhead.
func NewDesyncConn(raw net.Conn, mode string, splitBytes int, splitDelay time.Duration) net.Conn {
	switch mode {
	case DesyncTLSRecSoft, DesyncTLSRec, DesyncTCPSplit, DesyncTCPOOB, DesyncTLSRecSplit:
	default:
		return raw
	}
	if splitBytes <= 0 {
		splitBytes = 2
	}
	if splitBytes > 3 {
		splitBytes = 3
	}
	if mode != DesyncTLSRecSoft && splitDelay <= 0 {
		switch mode {
		case DesyncTLSRec:
			splitDelay = 1 * time.Millisecond
		default:
			splitDelay = 2 * time.Millisecond
		}
	}
	if splitDelay > 10*time.Millisecond {
		splitDelay = 10 * time.Millisecond
	}
	return &desyncConn{
		Conn:       raw,
		mode:       mode,
		splitBytes: splitBytes,
		splitDelay: splitDelay,
	}
}

type desyncConn struct {
	net.Conn
	mode       string
	splitBytes int
	splitDelay time.Duration

	done atomic.Bool
	wMu  sync.Mutex
}

func (d *desyncConn) NetConn() net.Conn { return d.Conn }

// Write applies the configured userspace desync to the first outgoing TLS ClientHello write,
// then passes all subsequent writes directly to the underlying net.Conn with zero overhead.
func (d *desyncConn) Write(p []byte) (int, error) {
	if d.done.Load() || len(p) == 0 {
		return d.Conn.Write(p)
	}
	d.wMu.Lock()
	defer d.wMu.Unlock()
	if d.done.Load() {
		return d.Conn.Write(p)
	}
	// LIFO defer order: store done=true strictly AFTER all desync fragments finish writing
	// and BEFORE releasing d.wMu, preventing concurrent Write interleaving (RL-13).
	defer d.done.Store(true)

	switch d.mode {
	case DesyncTLSRecSoft:
		recs, ok := SplitTLSClientHelloSoft(p)
		if !ok {
			return d.Conn.Write(p)
		}
		for i, rec := range recs {
			if err := writeAll(d.Conn, rec); err != nil {
				return 0, err
			}
			if i+1 < len(recs) {
				delay := d.splitDelay
				if delay <= 0 {
					delay = randJitterDuration(softJitterMin, softJitterMax)
				}
				if delay > 0 {
					time.Sleep(delay)
				}
			}
		}
		return len(p), nil

	case DesyncTLSRec, DesyncTLSRecSplit:
		rec1, rec2, _, ok := SplitTLSClientHelloRecord(p)
		if !ok {
			return d.Conn.Write(p)
		}
		if err := writeAll(d.Conn, rec1); err != nil {
			return 0, err
		}
		if d.splitDelay > 0 {
			time.Sleep(d.splitDelay)
		}
		if err := writeAll(d.Conn, rec2); err != nil {
			return 0, err
		}
		return len(p), nil

	case DesyncTCPSplit:
		splitAt := d.splitBytes
		if splitAt >= len(p) {
			return d.Conn.Write(p)
		}
		if err := writeAll(d.Conn, p[:splitAt]); err != nil {
			return 0, err
		}
		if d.splitDelay > 0 {
			time.Sleep(d.splitDelay)
		}
		if err := writeAll(d.Conn, p[splitAt:]); err != nil {
			return splitAt, err
		}
		return len(p), nil

	case DesyncTCPOOB:
		splitAt := d.splitBytes
		if len(p) >= 9 && p[0] == 0x16 && p[5] == 0x01 {
			recLen := int(binary.BigEndian.Uint16(p[3:5]))
			if 5+recLen <= len(p) {
				if off, ok := findClientHelloSNISplitOffset(p[5 : 5+recLen]); ok && 5+off < len(p) {
					splitAt = 5 + off
				}
			}
		}
		if splitAt <= 0 || splitAt >= len(p) {
			return d.Conn.Write(p)
		}
		if err := writeAll(d.Conn, p[:splitAt]); err != nil {
			return 0, err
		}
		// Best-effort userspace 1-byte TCP MSG_OOB injection; falls back cleanly to timed TCP split if unsupported.
		_ = sendTCPOOB(d.Conn, 0x00)
		if d.splitDelay > 0 {
			time.Sleep(d.splitDelay)
		}
		if err := writeAll(d.Conn, p[splitAt:]); err != nil {
			return splitAt, err
		}
		return len(p), nil

	default:
		return d.Conn.Write(p)
	}
}

func writeAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// SplitTLSClientHelloRecord splits a raw TLS 0x16 ClientHello record into two RFC 8446-valid
// 0x16 Handshake records right inside the SNI hostname (or at a safe fallback boundary if no SNI).
// Any trailing bytes beyond the first record are appended to rec2.
func SplitTLSClientHelloRecord(raw []byte) (rec1, rec2 []byte, splitOffset int, ok bool) {
	if len(raw) < 5+4+38 || raw[0] != 0x16 {
		return nil, nil, 0, false
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 42 || 5+recLen > len(raw) {
		return nil, nil, 0, false
	}
	payload := raw[5 : 5+recLen]
	if payload[0] != 0x01 {
		return nil, nil, 0, false
	}
	split, found := findClientHelloSNISplitOffset(payload)
	if !found || split <= 0 || split >= recLen {
		split = recLen / 2
		if split > 48 {
			split = 48
		}
		if split < 1 || split >= recLen {
			return nil, nil, 0, false
		}
	}

	verHi, verLo := raw[1], raw[2]
	part1 := payload[:split]
	part2 := payload[split:]
	tail := raw[5+recLen:]

	rec1 = make([]byte, 5+len(part1))
	rec1[0] = 0x16
	rec1[1] = verHi
	rec1[2] = verLo
	binary.BigEndian.PutUint16(rec1[3:5], uint16(len(part1)))
	copy(rec1[5:], part1)

	rec2 = make([]byte, 5+len(part2)+len(tail))
	rec2[0] = 0x16
	rec2[1] = verHi
	rec2[2] = verLo
	binary.BigEndian.PutUint16(rec2[3:5], uint16(len(part2)))
	copy(rec2[5:5+len(part2)], part2)
	if len(tail) > 0 {
		copy(rec2[5+len(part2):], tail)
	}
	return rec1, rec2, split, true
}

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func randJitterDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	span := maxD - minD
	var b [4]byte
	_, _ = rand.Read(b[:])
	return minD + time.Duration(uint64(binary.BigEndian.Uint32(b[:]))%uint64(span+1))
}

// SplitTLSClientHelloSoft splits a raw TLS 0x16 ClientHello record into 3 or 4 RFC 8446-valid
// 0x16 Handshake record fragments with randomized non-micro lengths (>=24B for standard ClientHellos,
// strictly avoiding 1-5B Xray finalmask micro-split fingerprints) and a split boundary inside the
// SNI hostname so stateful mobile SNI parsers break while staying valid TLS 1.3.
// Any trailing bytes beyond the first record are appended to the final fragment.
func SplitTLSClientHelloSoft(raw []byte) (records [][]byte, ok bool) {
	if len(raw) < 5+4+38 || raw[0] != 0x16 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 42 || 5+recLen > len(raw) {
		return nil, false
	}
	payload := raw[5 : 5+recLen]
	if payload[0] != 0x01 {
		return nil, false
	}

	minFrag := softMinFragmentBytes
	if recLen < 4*minFrag {
		minFrag = softFallbackMinBytes
	}
	if recLen < 3*minFrag {
		return nil, false
	}

	numFrags := 3 + randIntn(2) // 3 or 4 fragments
	if recLen < numFrags*minFrag {
		numFrags = 3
	}

	var cuts []int
	if nameStart, nameEnd, found := findClientHelloSNIRange(payload); found {
		lo := nameStart + 1
		hi := nameEnd - 1
		if nameEnd-nameStart >= 6 {
			lo = nameStart + 2
			hi = nameEnd - 2
		}
		if hi >= lo {
			sniCut := lo + randIntn(hi-lo+1)
			const sniMinEdge = 8 // Strictly > 5B even if SNI sits near end of shuffled extensions
			if sniCut >= minFrag && recLen-sniCut >= minFrag {
				cuts = append(cuts, sniCut)
			} else if sniCut >= sniMinEdge && recLen-sniCut >= sniMinEdge {
				cuts = append(cuts, sniCut)
			} else if nameStart+1 <= recLen-sniMinEdge && nameStart+1 >= sniMinEdge {
				cuts = append(cuts, nameStart+1)
			}
		}
	}

	targetCuts := numFrags - 1
	for len(cuts) < targetCuts {
		sort.Ints(cuts)
		type interval struct{ a, b, weight int }
		var eligible []interval
		totalWeight := 0
		prev := 0
		for i := 0; i <= len(cuts); i++ {
			next := recLen
			if i < len(cuts) {
				next = cuts[i]
			}
			span := next - prev
			if span >= 2*minFrag {
				w := span - 2*minFrag + 1
				eligible = append(eligible, interval{a: prev, b: next, weight: w})
				totalWeight += w
			}
			prev = next
		}
		if len(eligible) == 0 || totalWeight <= 0 {
			break
		}
		pick := randIntn(totalWeight)
		chosen := eligible[len(eligible)-1]
		acc := 0
		for _, iv := range eligible {
			acc += iv.weight
			if pick < acc {
				chosen = iv
				break
			}
		}
		cut := chosen.a + minFrag + randIntn(chosen.weight)
		cuts = append(cuts, cut)
	}
	sort.Ints(cuts)
	if len(cuts) < 2 {
		return nil, false
	}

	verHi, verLo := raw[1], raw[2]
	tail := raw[5+recLen:]
	bounds := make([]int, 0, len(cuts)+2)
	bounds = append(bounds, 0)
	bounds = append(bounds, cuts...)
	bounds = append(bounds, recLen)

	records = make([][]byte, 0, len(bounds)-1)
	for i := 0; i < len(bounds)-1; i++ {
		frag := payload[bounds[i]:bounds[i+1]]
		extra := 0
		if i == len(bounds)-2 {
			extra = len(tail)
		}
		rec := make([]byte, 5+len(frag)+extra)
		rec[0] = 0x16
		rec[1] = verHi
		rec[2] = verLo
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(frag)))
		copy(rec[5:5+len(frag)], frag)
		if extra > 0 {
			copy(rec[5+len(frag):], tail)
		}
		records = append(records, rec)
	}
	return records, true
}

// findClientHelloSNIRange locates the SNI extension (0x0000) inside a ClientHello handshake
// message (starting at 0x01) and returns [nameStart, nameEnd) of the hostname bytes.
func findClientHelloSNIRange(hs []byte) (nameStart, nameEnd int, ok bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return 0, 0, false
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return 0, 0, false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return 0, 0, false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return 0, 0, false
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		extsEnd = len(hs)
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// SNI: [2B listLen][1B nameType=0x00][2B nameLen][hostname...]
			ns := extStart + 5
			nameLen := int(binary.BigEndian.Uint16(hs[extStart+3 : extStart+5]))
			if hs[extStart+2] == 0x00 && nameLen >= 2 && ns+nameLen <= extEnd {
				return ns, ns + nameLen, true
			}
		}
		pos = extEnd
	}
	return 0, 0, false
}

// findClientHelloSNISplitOffset locates the SNI extension (0x0000) inside a ClientHello handshake
// message (starting at 0x01) and returns an offset right in the middle of the SNI hostname string.
func findClientHelloSNISplitOffset(hs []byte) (int, bool) {
	ns, ne, ok := findClientHelloSNIRange(hs)
	if !ok {
		return 0, false
	}
	return ns + (ne-ns)/2, true
}
