package reality

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"proto-lab/pkg/aether/diag"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

func (l *Listener) trackConn(c net.Conn) bool {
	l.activeMu.Lock()
	if l.closing {
		l.activeMu.Unlock()
		_ = c.Close()
		return false
	}
	l.activeConns[c] = struct{}{}
	l.activeMu.Unlock()
	return true
}

func (l *Listener) untrackConn(c net.Conn) {
	l.activeMu.Lock()
	delete(l.activeConns, c)
	l.activeMu.Unlock()
}

func (l *Listener) isClosing() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

// recordServerProbeTCPMs records TCP SYN/ACK RTT strictly from server-initiated
// background donorPoolLoop dials (NEVER from unauthenticated client-paced fallback traffic, RL-01).
func (l *Listener) recordServerProbeTCPMs(ms float64) {
	if ms <= 0 || ms > 1000 {
		return
	}
	for {
		oldBits := l.fallbackRTTBits.Load()
		old := math.Float64frombits(oldBits)
		var next float64
		if old <= 0 {
			next = ms
		} else {
			next = old*0.7 + ms*0.3
		}
		if l.fallbackRTTBits.CompareAndSwap(oldBits, math.Float64bits(next)) {
			return
		}
	}
}

func (l *Listener) loadServerProbeTCPMs() float64 {
	return math.Float64frombits(l.fallbackRTTBits.Load())
}

const (
	// CO-10: Token bucket bounds reality_fallback diag.Recorder events (2/s, burst 10)
	// so unauthenticated active probers cannot wipe the 600-entry diag ring buffer.
	defaultFallbackDiagRate  = 2.0
	defaultFallbackDiagBurst = 10.0
)

func (l *Listener) allowFallbackDiagEvent() bool {
	l.fallbackDiagMu.Lock()
	defer l.fallbackDiagMu.Unlock()
	now := time.Now()
	if !l.fallbackDiagLast.IsZero() {
		elapsed := now.Sub(l.fallbackDiagLast).Seconds()
		if elapsed > 0 {
			l.fallbackDiagTokens += elapsed * defaultFallbackDiagRate
			if l.fallbackDiagTokens > defaultFallbackDiagBurst {
				l.fallbackDiagTokens = defaultFallbackDiagBurst
			}
		}
	}
	l.fallbackDiagLast = now
	if l.fallbackDiagTokens >= 1.0 {
		l.fallbackDiagTokens -= 1.0
		return true
	}
	return false
}

// computeEmulatedHandshakeDelay computes the donor-matched handshake latency to eliminate the
// 62x auth-vs-fallback timing oracle (DPI-P0-2). Strictly uses server-initiated donor probe
// baselines (st.prof.DonorTLSms / DonorTCPms + server-initiated probe TCP EWMA) — never
// unauthenticated client-paced fallback traffic (RL-01) — with natural bell-shaped ±15% jitter
// minus already-elapsed local processing time.
func (l *Listener) computeEmulatedHandshakeDelay(st *listenerState, elapsed time.Duration) time.Duration {
	if st == nil {
		return 0
	}
	return l.computeEmulatedHandshakeDelayForDonor(st.prof, true, elapsed)
}

// computeEmulatedHandshakeDelayForDonor computes donor-matched handshake latency for either the
// warm-pooled ActiveDonor() or a cold-dialed alternate pool donor (R2-CR-02).
func (l *Listener) computeEmulatedHandshakeDelayForDonor(prof *DonorProfile, isActiveDonor bool, elapsed time.Duration) time.Duration {
	var baseMs float64
	if prof != nil {
		if isActiveDonor && len(l.donorPool) > 0 {
			baseMs = prof.DonorTLSms
		} else {
			tcpMs := prof.DonorTCPms
			if isActiveDonor {
				if probeTCP := l.loadServerProbeTCPMs(); probeTCP > 0 {
					tcpMs = probeTCP
				}
			}
			baseMs = tcpMs + prof.DonorTLSms
		}
	}
	if baseMs < 1.5 {
		return 0
	}
	if baseMs > 1500.0 {
		baseMs = 1500.0
	}
	// Bell-shaped ±15% natural jitter using sum of 4 uniform crypto-random bytes.
	var jb [4]byte
	_, _ = rand.Read(jb[:])
	z := (float64(jb[0])+float64(jb[1])+float64(jb[2])+float64(jb[3]))/510.0 - 1.0 // [-1..+1], mean 0
	targetMs := baseMs * (1.0 + 0.15*z)
	if targetMs < baseMs*0.80 {
		targetMs = baseMs * 0.80
	}
	target := time.Duration(targetMs * float64(time.Millisecond))
	rem := target - elapsed
	if rem <= 0 {
		return 0
	}
	return rem
}

// fallbackSubnetKey groups remote IPs by /24 (IPv4) or /56 (IPv6) so a single source
// or local subnet cannot exhaust global fallbackSem (RL-07).
func fallbackSubnetKey(ipStr string) string {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return ""
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ipStr
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 56).Masked().String()
}

func (l *Listener) acquirePerIPFallback(ip string) bool {
	if l.maxFallbacksPerIP <= 0 {
		return true
	}
	key := fallbackSubnetKey(ip)
	if key == "" {
		return true
	}
	l.fallbackIPMu.Lock()
	defer l.fallbackIPMu.Unlock()
	if l.fallbackIPCounts[key] >= l.maxFallbacksPerIP {
		return false
	}
	l.fallbackIPCounts[key]++
	return true
}

func (l *Listener) releasePerIPFallback(ip string) {
	if l.maxFallbacksPerIP <= 0 {
		return
	}
	key := fallbackSubnetKey(ip)
	if key == "" {
		return
	}
	l.fallbackIPMu.Lock()
	if cur := l.fallbackIPCounts[key]; cur <= 1 {
		delete(l.fallbackIPCounts, key)
	} else {
		l.fallbackIPCounts[key] = cur - 1
	}
	l.fallbackIPMu.Unlock()
}

// resolveFallbackDonor maps cliSNI strictly against configured DonorPool / DonorList /
// ActiveDonor entries so active probes using alternate pool SNIs receive that exact donor's
// certificate (RL-03), while arbitrary untrusted SNIs always fall back safely to ActiveDonor().
func (l *Listener) resolveFallbackDonor(st *listenerState, cliSNI string) string {
	target := strings.ToLower(strings.TrimSpace(cliSNI))
	if target != "" && net.ParseIP(target) == nil {
		if l.donors != nil {
			if addr, ok := l.donors.LookupDonorForSNI(target); ok && addr != "" {
				return addr
			}
		}
		if st != nil {
			if addr, ok := st.sniDonorMap[target]; ok && addr != "" {
				return addr
			}
			for _, w := range st.sniDonorWildcards {
				if matchSNIPattern(target, w.pattern) && w.addr != "" {
					return w.addr
				}
			}
		}
	}
	if st != nil && st.donorAddr != "" {
		return st.donorAddr
	}
	return l.ActiveDonor()
}

// hasMultipleSNIDonors reports whether the listener routes different configured pool SNIs to
// distinct upstream donor addresses (used to prevent R2-CR-03 cert-flip on delayed/trickled CH).
func (l *Listener) hasMultipleSNIDonors(st *listenerState) bool {
	if st == nil {
		return false
	}
	if l.donors != nil && l.donors.Len() > 1 {
		return true
	}
	active := strings.ToLower(strings.TrimSpace(st.donorAddr))
	for _, addr := range st.sniDonorMap {
		if a := strings.ToLower(strings.TrimSpace(addr)); a != "" && a != active {
			return true
		}
	}
	for _, w := range st.sniDonorWildcards {
		if a := strings.ToLower(strings.TrimSpace(w.addr)); a != "" && a != active {
			return true
		}
	}
	return false
}

func (l *Listener) firstByteSniffTimeout() time.Duration {
	if l != nil && l.opts.FirstByteSniffTimeout > 0 {
		return l.opts.FirstByteSniffTimeout
	}
	return defaultFirstByteSniffTimeout
}

func remoteIPKey(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	addr := c.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (l *Listener) acquirePerIPSniff(ip string) bool {
	if ip == "" || l.maxSniffsPerIP <= 0 {
		return true
	}
	l.sniffIPMu.Lock()
	defer l.sniffIPMu.Unlock()
	if l.sniffIPCounts[ip] >= l.maxSniffsPerIP {
		return false
	}
	l.sniffIPCounts[ip]++
	return true
}

func (l *Listener) releasePerIPSniff(ip string) {
	if ip == "" || l.maxSniffsPerIP <= 0 {
		return
	}
	l.sniffIPMu.Lock()
	if cur := l.sniffIPCounts[ip]; cur <= 1 {
		delete(l.sniffIPCounts, ip)
	} else {
		l.sniffIPCounts[ip] = cur - 1
	}
	l.sniffIPMu.Unlock()
}

func (l *Listener) dispatchLoop() {
	for {
		c, err := l.rawLn.Accept()
		if err != nil {
			_ = l.Close()
			return
		}
		// M-08 (Code-F-03): Bound concurrent pre-auth ClientHello sniffs + per-IP concurrency
		// BEFORE spawning classifyAndRoute or allocating any sniff buffer!
		select {
		case l.sniffSem <- struct{}{}:
		default:
			l.SniffDroppedCount.Add(1)
			_ = c.Close()
			continue
		}
		ip := remoteIPKey(c)
		if !l.acquirePerIPSniff(ip) {
			<-l.sniffSem
			l.SniffDroppedCount.Add(1)
			_ = c.Close()
			continue
		}
		go l.classifyAndRoute(c, ip)
	}
}

// readClientHelloRecords reads a TLS 0x16 ClientHello across 1..4 RFC 8446 handshake records
// (supporting userspace tlsrec / tlsrec_soft multi-record splits!). It returns:
//   - rawWire: EVERY byte read from c untouched (for parityConn AND Zero-Parse Fallback Splice!)
//   - reassembledHS: concatenated handshake payload across all records (if valid 0x16 ClientHello)
//   - isClientHello: true only when an exact ClientHello handshake message (no trailing bytes) was parsed.
//
// M-08 (Code-F-03 + OC-10): Uses a SINGLE uniform sniff window (1000ms chunk / 2000ms total)
// for ALL connections regardless of SessionID — ZERO PSK-dependent timeout branching (0ms timing oracle!).
// Non-TLS traffic (byte 0 != 0x16) splices at 0ms; trailing bytes inside or after the ClientHello
// record fail strictly to Zero-Parse Fallback Splice so Go tls.Server never emits fast local alerts.
func readClientHelloRecords(c net.Conn) (rawWire []byte, reassembledHS []byte, isClientHello bool) {
	rawWire, reassembledHS, isClientHello, _ = readClientHelloRecordsWithTimeout(c, defaultFirstByteSniffTimeout)
	return rawWire, reassembledHS, isClientHello
}

func readClientHelloRecordsWithTimeout(c net.Conn, firstByteTimeout time.Duration) (rawWire []byte, reassembledHS []byte, isClientHello bool, firstByteTimedOut bool) {
	const (
		maxRecords   = 4
		maxTotalWire = 16384
	)
	if firstByteTimeout <= 0 {
		firstByteTimeout = defaultFirstByteSniffTimeout
	}
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()

	bufPtr := sniffBufPool.Get().(*[]byte)
	tmp := *bufPtr
	defer sniffBufPool.Put(bufPtr)

	hardDeadline := time.Now().Add(defaultMaxTotalSniffTimeout)
	chunkTimeout := defaultChunkSniffTimeout
	parsePos := 0
	recCount := 0
	hsTotalExpected := 0

	for {
		// Parse as many complete TLS 0x16 records as have arrived so far.
		for len(rawWire)-parsePos >= 1 {
			if rawWire[parsePos] != 0x16 {
				return rawWire, nil, false, false
			}
			if len(rawWire)-parsePos >= 2 && rawWire[parsePos+1] != 0x03 {
				return rawWire, nil, false, false
			}
			if len(rawWire)-parsePos >= 3 && rawWire[parsePos+2] > 0x04 {
				return rawWire, nil, false, false
			}
			if len(rawWire)-parsePos < 5 {
				break
			}
			recLen := int(binary.BigEndian.Uint16(rawWire[parsePos+3 : parsePos+5]))
			if recLen <= 0 || parsePos+5+recLen > maxTotalWire {
				return rawWire, nil, false, false
			}
			if len(rawWire)-parsePos < 5+recLen {
				break
			}
			body := rawWire[parsePos+5 : parsePos+5+recLen]
			reassembledHS = append(reassembledHS, body...)
			parsePos += 5 + recLen
			recCount++

			if hsTotalExpected == 0 && len(reassembledHS) >= 4 {
				if reassembledHS[0] != 0x01 { // Not a ClientHello
					return rawWire, nil, false, false
				}
				hsLen := (int(reassembledHS[1]) << 16) | (int(reassembledHS[2]) << 8) | int(reassembledHS[3])
				if hsLen <= 0 || hsLen > maxTotalWire {
					return rawWire, nil, false, false
				}
				hsTotalExpected = 4 + hsLen
			}
			if hsTotalExpected > 0 && len(reassembledHS) >= hsTotalExpected {
				// M-08 / Code-F-03: Strictly require exact length with ZERO trailing bytes inside
				// the ClientHello record or unparsed wire bytes after it!
				if len(reassembledHS) != hsTotalExpected || parsePos != len(rawWire) {
					return rawWire, nil, false, false
				}
				return rawWire, reassembledHS, true, false
			}
			if recCount >= maxRecords {
				return rawWire, nil, false, false
			}
		}

		if len(rawWire) >= maxTotalWire {
			return rawWire, nil, false, false
		}
		now := time.Now()
		var dl time.Time
		waitingFirstByte := len(rawWire) == 0
		if waitingFirstByte {
			dl = now.Add(firstByteTimeout)
		} else {
			dl = now.Add(chunkTimeout)
			if dl.After(hardDeadline) {
				dl = hardDeadline
			}
		}
		if !dl.After(now) {
			return rawWire, nil, false, waitingFirstByte
		}
		_ = c.SetReadDeadline(dl)
		maxRead := maxTotalWire - len(rawWire)
		if maxRead > len(tmp) {
			maxRead = len(tmp)
		}
		n, err := c.Read(tmp[:maxRead])
		if n > 0 {
			rawWire = append(rawWire, tmp[:n]...)
			// Reset hard deadline once first byte arrives so slow-start WAN gets full uniform window.
			if len(rawWire) == n {
				hardDeadline = time.Now().Add(defaultMaxTotalSniffTimeout)
			}
			// Fast-fail immediately on non-TLS first byte (P08 slowloris HTTP 0ms splice!).
			if rawWire[0] != 0x16 || (len(rawWire) >= 2 && rawWire[1] != 0x03) || (len(rawWire) >= 3 && rawWire[2] > 0x04) {
				return rawWire, nil, false, false
			}
		}
		if err != nil {
			var ne net.Error
			isTimeout := errors.As(err, &ne) && ne.Timeout()
			return rawWire, nil, false, len(rawWire) == 0 && isTimeout
		}
	}
}

// LookupConnUser retrieves the O(1) authenticated user metadata attached to an HTTP *tls.Conn
// accepted from this Listener (used inside http.Server.ConnContext).
func (l *Listener) LookupConnUser(c net.Conn) (userID [8]byte, userSecret string, ok bool) {
	if l == nil || c == nil {
		return [8]byte{}, "", false
	}
	if v, hit := l.connUsers.Load(c); hit {
		if m, okM := v.(connUserMeta); okM {
			return m.userID, m.userSecret, true
		}
	}
	return [8]byte{}, "", false
}

// ForgetConnUser releases the connection-scoped user metadata entry (idempotent; also invoked
// automatically from parityConn.Close() via sync.Once so callers without ConnState cannot leak, RL-10).
func (l *Listener) ForgetConnUser(c net.Conn) {
	if l == nil || c == nil {
		return
	}
	if v, loaded := l.connUsers.LoadAndDelete(c); loaded {
		if m, ok := v.(connUserMeta); ok && m.userID != ([8]byte{}) {
			l.UntrackUserConn(m.userID, c)
		}
	}
}

// TrackUserConn registers an active authenticated Reality connection under uid so
// KickUserConns(uid) can immediately sever active HTTP/2 and Direct TLS connections on user revocation (XV-CP-02).
func (l *Listener) TrackUserConn(uid [8]byte, c net.Conn) {
	if l == nil || c == nil || uid == ([8]byte{}) {
		return
	}
	l.userConnsMu.Lock()
	if l.userConns == nil {
		l.userConns = make(map[[8]byte]map[net.Conn]struct{})
	}
	m := l.userConns[uid]
	if m == nil {
		m = make(map[net.Conn]struct{})
		l.userConns[uid] = m
	}
	m[c] = struct{}{}
	l.userConnsMu.Unlock()
}

// UntrackUserConn removes c from uid's active connection set.
func (l *Listener) UntrackUserConn(uid [8]byte, c net.Conn) {
	if l == nil || c == nil || uid == ([8]byte{}) {
		return
	}
	l.userConnsMu.Lock()
	if m := l.userConns[uid]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(l.userConns, uid)
		}
	}
	l.userConnsMu.Unlock()
}

// KickUserConns immediately closes all active authenticated Reality connections belonging to uid
// (both HTTP/2 and Direct) and purges their connUsers entries, returning the count kicked.
func (l *Listener) KickUserConns(uid [8]byte) int {
	if l == nil || uid == ([8]byte{}) {
		return 0
	}
	l.userConnsMu.Lock()
	m := l.userConns[uid]
	if len(m) == 0 {
		l.userConnsMu.Unlock()
		return 0
	}
	conns := make([]net.Conn, 0, len(m))
	for c := range m {
		conns = append(conns, c)
	}
	delete(l.userConns, uid)
	l.userConnsMu.Unlock()

	for _, c := range conns {
		l.connUsers.Delete(c)
		_ = c.Close()
	}
	return len(conns)
}

func (l *Listener) authenticateClientHello(hs, sid []byte) (mode int, matchedX25519Pub []byte, userID [8]byte, userSecret string, hasUser bool, sidFlags byte, matchedStaticPriv *ecdh.PrivateKey, isBridgePSK bool) {
	if l.serverStaticPriv != nil {
		// M-01 (OC-01 / OC-02 / OC-16) + v8.0 Phase A/B + §7.6 key rotation: STRICT ECDH-bound SessionID verification!
		// ZERO fallback to static-PSK SID when ServerStaticSeed is configured!
		clientRandom, okR := extractClientHelloRandomFromHS(hs)
		aad, okA := zeroClientHelloSID(hs)
		if !okR || !okA {
			return AuthNone, nil, [8]byte{}, "", false, 0, nil, false
		}
		nowUnix := time.Now().Unix()
		standalonePub, hybridPub := extractClientHelloX25519KeyShares(hs)
		keys := []*ecdh.PrivateKey{l.serverStaticPriv}
		if l.prevServerStaticPriv != nil {
			keys = append(keys, l.prevServerStaticPriv)
		}
		tryPub := func(rawPub []byte) (int, [8]byte, string, bool, byte, *ecdh.PrivateKey, bool, bool) {
			if len(rawPub) != 32 {
				return AuthNone, [8]byte{}, "", false, 0, nil, false, false
			}
			cpub, err := ecdh.X25519().NewPublicKey(rawPub)
			if err != nil {
				return AuthNone, [8]byte{}, "", false, 0, nil, false, false
			}
			for _, sk := range keys {
				ss, err := sk.ECDH(cpub)
				if err != nil {
					continue
				}
				if l.userLookup != nil {
					if m, uid, sec, fl, ok := verifyO1UserSessionIDWithFlags(sid, ss, clientRandom, aad, l.userLookup, l.rc, nowUnix); ok {
						clear(ss)
						return m, uid, sec, true, fl, sk, false, true
					}
				}
				if l.bridgeRelayPSK != "" {
					if m, _, fl, ok := verifyECDHBoundSessionIDWithFlags(sid, l.bridgeRelayPSK, ss, clientRandom, aad, l.allowedShortIDs, l.rc, nowUnix); ok {
						clear(ss)
						return m, [8]byte{}, l.bridgeRelayPSK, false, fl, sk, true, true
					}
				}
				if l.psk != "" {
					if m, _, fl, ok := verifyECDHBoundSessionIDWithFlags(sid, l.psk, ss, clientRandom, aad, l.allowedShortIDs, l.rc, nowUnix); ok {
						clear(ss)
						return m, [8]byte{}, l.psk, false, fl, sk, false, true
					}
				}
				clear(ss)
			}
			return AuthNone, [8]byte{}, "", false, 0, nil, false, false
		}
		if m, uid, sec, hu, fl, sk, brPSK, ok := tryPub(standalonePub); ok {
			return m, standalonePub, uid, sec, hu, fl, sk, brPSK
		}
		if len(hybridPub) == 32 && !bytes.Equal(hybridPub, standalonePub) {
			if m, uid, sec, hu, fl, sk, brPSK, ok := tryPub(hybridPub); ok {
				return m, hybridPub, uid, sec, hu, fl, sk, brPSK
			}
		}
		return AuthNone, nil, [8]byte{}, "", false, 0, nil, false
	}
	// Legacy isolated-test mode ONLY when ServerStaticSeed is unset.
	if l.psk == "" {
		return AuthNone, nil, [8]byte{}, "", false, 0, nil, false
	}
	m := VerifySessionIDMode(sid, l.psk, l.rc)
	if m == AuthNone {
		return AuthNone, nil, [8]byte{}, "", false, 0, nil, false
	}
	cliPub, _ := extractClientHelloX25519KeyShare(hs)
	return m, cliPub, [8]byte{}, l.psk, false, 0, nil, false
}

func unwrapTCPConn(c net.Conn) *net.TCPConn {
	for depth := 0; depth < 16 && c != nil; depth++ {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc
		}
		if u, ok := c.(interface{ Unwrap() net.Conn }); ok {
			next := u.Unwrap()
			if next == c {
				return nil
			}
			c = next
			continue
		}
		if n, ok := c.(interface{ NetConn() net.Conn }); ok {
			next := n.NetConn()
			if next == c {
				return nil
			}
			c = next
			continue
		}
		return nil
	}
	return nil
}

func (l *Listener) classifyAndRoute(c net.Conn, remoteIP string) {
	sniffReleased := false
	releaseSniff := func() {
		if !sniffReleased {
			sniffReleased = true
			l.releasePerIPSniff(remoteIP)
			<-l.sniffSem
		}
	}
	defer releaseSniff()

	var reportVerdict func(WireConnVerdict)
	if l.opts.WrapWireConn != nil {
		if wrapped, fn := l.opts.WrapWireConn(c, remoteIP); wrapped != nil {
			c = wrapped
			reportVerdict = fn
		}
	}
	emitVerdict := func(v WireConnVerdict) {
		if reportVerdict != nil {
			reportVerdict(v)
		}
	}

	if !l.trackConn(c) {
		return
	}
	untracked := false
	defer func() {
		if !untracked {
			l.untrackConn(c)
		}
	}()

	rawWire, hs, isCH, firstByteTimedOut := readClientHelloRecordsWithTimeout(c, l.firstByteSniffTimeout())
	// Release sniff semaphore + per-IP sniff slot immediately after ClientHello sniffing completes
	// so long-lived authenticated connections or fallback splices don't occupy sniff capacity.
	releaseSniff()

	hsStart := time.Now()
	if l.isClosing() {
		_ = c.Close()
		return
	}
	if len(rawWire) == 0 {
		if !firstByteTimedOut {
			// Peer already closed the TCP connection with 0 bytes sent.
			_ = c.Close()
			return
		}
		// RL-04 + R2-CR-03: Eliminate the deterministic 1.80s local-FIN oracle WITHOUT eagerly
		// dialing ActiveDonor() before seeing SNI when multiple SNI-routed donors are configured.
		l.zeroParseFallbackSplice(c, nil, "", remoteIP, "fallback_delayed_ch", emitVerdict)
		return
	}
	if !isCH {
		// R2-CR-03: Extract SNI from any partial ClientHello bytes already buffered before falling back.
		partialSNI, _, _ := extractPartialClientHelloSNI(rawWire)
		// USENIX'25 Zero-Parse Fallback Splice: non-TLS, truncated, or malformed bytes ->
		// forward transparently to matching donor WITHOUT generating any local TLS alert!
		l.zeroParseFallbackSplice(c, rawWire, partialSNI, remoteIP, "fallback_non_ch", emitVerdict)
		return
	}

	st := l.state.Load()
	if st == nil {
		l.zeroParseFallbackSplice(c, rawWire, "", remoteIP, "fallback_no_state", emitVerdict)
		return
	}

	// P06 fix: Validate ClientHello SNI against configured donor/allowed SNIs BEFORE auth!
	// Mismatched SNI (e.g. active probe with wrong-probe-host.invalid + valid SID) falls back to donor.
	cliSNI, hasSNI := extractClientHelloSNI(hs)
	fbDonor := l.resolveFallbackDonor(st, cliSNI)
	if !hasSNI || !l.isAllowedSNI(st, cliSNI) {
		l.zeroParseFallbackSplice(c, rawWire, cliSNI, remoteIP, "fallback_sni", emitVerdict)
		return
	}

	// P05a/P05b fix: Strictly validate ClientHello structure & X25519/ML-KEM-768 key_share
	// BEFORE authenticating or entering Go crypto/tls so corrupted probes never trigger fast local alerts!
	if !validateClientHelloStructureAndKeyShares(hs) {
		l.zeroParseFallbackSplice(c, rawWire, cliSNI, remoteIP, "fallback_invalid_ch", emitVerdict)
		return
	}

	sid, ok := extractClientHelloSessionIDFromHS(hs)
	mode := AuthNone
	var (
		cliX25519Pub      []byte
		authUID           [8]byte
		authSecret        string
		hasAuthUser       bool
		sidFlags          byte
		matchedStaticPriv *ecdh.PrivateKey
		isBridgePSK       bool
	)
	if ok {
		mode, cliX25519Pub, authUID, authSecret, hasAuthUser, sidFlags, matchedStaticPriv, isBridgePSK = l.authenticateClientHello(hs, sid)
	}
	if mode == AuthNone {
		l.zeroParseFallbackSplice(c, rawWire, cliSNI, remoteIP, "fallback_unauth", emitVerdict)
		return
	}
	// RL-02: Enforce per-user Block-A-Mole (R7) SNI subset membership server-side when configured.
	if hasAuthUser && l.opts.UserSNIValidator != nil && !l.opts.UserSNIValidator(authUID, cliSNI) {
		l.zeroParseFallbackSplice(c, rawWire, cliSNI, remoteIP, "fallback_user_sni", emitVerdict)
		return
	}

	// R2-CR-04: Register conn in TrackUserConn BEFORE emulatedDelay + tconn.Handshake() (eliminating
	// the 11.5s KickUserConns blind spot!) and fail closed if user is revoked or secret rotated in-flight.
	reverifyUser := func() bool {
		if !hasAuthUser || l.userLookup == nil {
			return true
		}
		liveSec, active := l.userLookup(authUID)
		return active && subtle.ConstantTimeCompare([]byte(liveSec), []byte(authSecret)) == 1
	}
	userConnTrackedRaw := false
	if hasAuthUser {
		l.TrackUserConn(authUID, c)
		userConnTrackedRaw = true
		defer func() {
			if userConnTrackedRaw {
				l.UntrackUserConn(authUID, c)
			}
		}()
		if !reverifyUser() {
			_ = c.Close()
			return
		}
	}

	// Authenticated Aether-Reality client: tune NoDelay + Linux TCP_NOTSENT_LOWAT (128 KiB) ONLY
	// (NEVER modify SO_RCVBUF/SO_SNDBUF — preserves JA4T and Linux autotuning!).
	if tc := unwrapTCPConn(c); tc != nil {
		_ = tc.SetNoDelay(true)
		applyServerTCPNotsentLowat(tc)
	}

	// R2-CR-02: Resolve per-donor TLS 1.3 parity bundle matching fbDonor (so authenticated handshakes
	// using alternate pool SNIs match that donor's JA4S/CertLen/Tickets/RTT instead of ActiveDonor()).
	useProf, useMat, useBaseCfg, isActiveDonor := l.resolveParityBundle(st, fbDonor, cliSNI)

	// Mint per-connection Reality-authenticated leaf cert binding ClientHello.Random + SessionID + SPKI!
	// In v8.0 multi-user mode, binds strictly to the authenticated user's independent 256-bit secret!
	// Done BEFORE timing sleep so local minting time is subtracted from emulated donor RTT.
	certPSK := l.psk
	if hasAuthUser && authSecret != "" {
		certPSK = authSecret
	}
	tlsCfg := useBaseCfg.Clone()
	if useMat != nil {
		clientRandom, _ := extractClientHelloRandomFromHS(hs)
		certStaticKey := l.serverStaticPriv
		if matchedStaticPriv != nil {
			certStaticKey = matchedStaticPriv
		}
		if boundCert, err := useMat.mintBoundCert(clientRandom, sid, cliX25519Pub, certPSK, certStaticKey); err == nil {
			tlsCfg.Certificates = []tls.Certificate{boundCert}
		}
	}

	// DPI-P0-2 + R2-CR-02: Emulate matched donor handshake RTT (warm TLS-only for ActiveDonor()
	// when donorPool has sockets; cold TCP+TLS for non-active pool SNIs matching popWarmDonor).
	emulatedDelay := l.computeEmulatedHandshakeDelayForDonor(useProf, isActiveDonor, time.Since(hsStart))
	authLabel := "http"
	if mode == AuthDirect {
		authLabel = "direct"
	}
	emitVerdict(WireConnVerdict{
		AuthMode:        authLabel,
		SNI:             cliSNI,
		Donor:           fbDonor,
		EmulatedDelayMs: float64(emulatedDelay.Microseconds()) / 1000.0,
	})
	if emulatedDelay > 0 {
		timer := time.NewTimer(emulatedDelay)
		select {
		case <-timer.C:
		case <-l.closed:
			timer.Stop()
			_ = c.Close()
			return
		}
	}
	if !reverifyUser() {
		_ = c.Close()
		return
	}

	l.AuthedCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_authed", l.AuthedCount.Load())
	}

	// Pass exact rawWire (even if split across 2-4 TLS records via tlsrec / tlsrec_soft!) into Go's
	// TLS 1.3 server, deferring NewSessionTicket post-ClientFinished whenever the target donor sends
	// tickets post-CF, and emitting a matched 2nd NewSessionTicket when the target donor sends 2 tickets!
	ticketCount, _, ticket2Len := desiredTicketParity(useProf)
	deferTicket := useProf != nil && useProf.DeferTicketsPostCF
	wantSecondTicket := ticketCount >= 2
	var keyLog *tls13KeyLogCapture
	if wantSecondTicket {
		keyLog = &tls13KeyLogCapture{}
		tlsCfg.KeyLogWriter = keyLog
		defer keyLog.Wipe()
	}
	certRecs := 1
	if len(tlsCfg.Certificates) > 0 {
		certRecs = certFlightRecordCount(tlsCfg.Certificates[0])
	}
	pconn := &parityConn{
		Conn:              c,
		buf:               bytes.NewReader(rawWire),
		deferTicket:       deferTicket,
		trackTickets:      deferTicket || wantSecondTicket,
		holdTicketForPair: deferTicket && wantSecondTicket,
		ticketRecIndex:    4 + certRecs,
	}
	tconn := tls.Server(pconn, tlsCfg)

	l.onDirectMu.RLock()
	onDirect := l.onDirect
	l.onDirectMu.RUnlock()

	_ = tconn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tconn.Handshake(); err != nil {
		_ = tconn.Close()
		return
	}
	if wantSecondTicket {
		if err := emitSecondSessionTicket(tconn, pconn, keyLog, ticket2Len); err != nil {
			_ = tconn.Close()
			return
		}
	} else if deferTicket {
		if err := pconn.flushDeferred(); err != nil {
			_ = tconn.Close()
			return
		}
	}
	_ = tconn.SetDeadline(time.Time{})

	// R2-CR-04: Re-verify user active status AND secret equality strictly AFTER tconn.Handshake()
	// completes, failing closed on any revocation or secret rotation during the handshake window!
	if !reverifyUser() {
		_ = tconn.Close()
		return
	}

	if mode == AuthDirect && onDirect != nil {
		if hasAuthUser {
			pconn.setOnClose(func() {
				l.UntrackUserConn(authUID, tconn)
			})
			l.TrackUserConn(authUID, tconn)
			l.UntrackUserConn(authUID, c)
			userConnTrackedRaw = false
			if !reverifyUser() {
				l.UntrackUserConn(authUID, tconn)
				_ = tconn.Close()
				return
			}
		}
		l.activeMu.Lock()
		if l.closing {
			delete(l.activeConns, c)
			l.activeMu.Unlock()
			untracked = true
			if hasAuthUser {
				l.UntrackUserConn(authUID, tconn)
			}
			_ = tconn.Close()
			return
		}
		delete(l.activeConns, c)
		l.activeMu.Unlock()
		untracked = true

		l.DirectCount.Add(1)
		if l.diagRec != nil {
			l.diagRec.SetExtra("system", "reality_direct_legs", l.DirectCount.Load())
		}
		var outConn net.Conn = tconn
		// RL-14 / XV-CP-03: Only honor FlagBridgeRelay=0x01 for explicitly authorized bridge credentials
		// (dedicated BridgeRelayPSK or AllowBridgeRelay predicate). Direct clients cannot strip outer EKM.
		bridgeAllowed := false
		if (sidFlags & FlagBridgeRelay) != 0 {
			if isBridgePSK {
				bridgeAllowed = true
			} else if l.opts.AllowBridgeRelay != nil {
				bridgeAllowed = l.opts.AllowBridgeRelay(authUID, hasAuthUser)
			}
		}
		if bridgeAllowed {
			outConn = &bridgeRelayWrappedConn{Conn: tconn, userID: authUID, userSecret: authSecret, hasUser: hasAuthUser}
		} else if hasAuthUser {
			outConn = WrapEKMConnWithUser(tconn, authUID, authSecret)
		}
		onDirect(outConn)
		return
	}
	if hasAuthUser {
		// RL-10 + XV-CP-02 + R2-CR-04: Bind cleanup directly to parityConn.Close() via sync.Once so callers
		// without http.Server.ConnState (e.g. ZTB) never leak connUsers entries or plaintext userSecrets,
		// transition tracking atomically from raw c to tconn, and re-check live user/secret!
		pconn.setOnClose(func() {
			l.ForgetConnUser(tconn)
			l.UntrackUserConn(authUID, tconn)
		})
		l.connUsers.Store(tconn, connUserMeta{userID: authUID, userSecret: authSecret})
		l.TrackUserConn(authUID, tconn)
		l.UntrackUserConn(authUID, c)
		userConnTrackedRaw = false
		if !reverifyUser() {
			l.ForgetConnUser(tconn)
			l.UntrackUserConn(authUID, tconn)
			_ = tconn.Close()
			return
		}
	}
	// R2-CR-12: Atomically check l.closing and swap c -> tconn in activeConns so Listener.Close()
	// can NEVER race past acceptCh <- tconn and leave an open FD or connUsers entry orphaned!
	l.activeMu.Lock()
	if l.closing {
		delete(l.activeConns, c)
		l.activeMu.Unlock()
		untracked = true
		if hasAuthUser {
			l.ForgetConnUser(tconn)
			l.UntrackUserConn(authUID, tconn)
		}
		_ = tconn.Close()
		return
	}
	delete(l.activeConns, c)
	l.activeConns[tconn] = struct{}{}
	l.activeMu.Unlock()
	untracked = true

	select {
	case l.acceptCh <- tconn:
		if l.isClosing() {
			l.untrackConn(tconn)
			if hasAuthUser {
				l.ForgetConnUser(tconn)
				l.UntrackUserConn(authUID, tconn)
			}
			_ = tconn.Close()
		}
	case <-l.closed:
		l.untrackConn(tconn)
		if hasAuthUser {
			l.ForgetConnUser(tconn)
			l.UntrackUserConn(authUID, tconn)
		}
		_ = tconn.Close()
	}
}

// idleDeadlineConn refreshes a bounded idle deadline on every read/write while clamping
// strictly to an absolute maxLifetime (defeating slowloris and open-proxy DoS).
type idleDeadlineConn struct {
	net.Conn
	idleTimeout  time.Duration
	writeTimeout time.Duration
	hardEnd      time.Time
}

func (c *idleDeadlineConn) nextDeadline(dur time.Duration) time.Time {
	d := time.Now().Add(dur)
	if d.After(c.hardEnd) {
		return c.hardEnd
	}
	return d
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(c.nextDeadline(c.idleTimeout))
	return c.Conn.Read(p)
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	wt := c.writeTimeout
	if wt <= 0 || (c.idleTimeout > 0 && c.idleTimeout < wt) {
		wt = c.idleTimeout
	}
	_ = c.Conn.SetWriteDeadline(c.nextDeadline(wt))
	return c.Conn.Write(p)
}

func isTCPResetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection reset") ||
		strings.Contains(s, "forcibly closed") ||
		strings.Contains(s, "wsarecv") && strings.Contains(s, "aborted") ||
		strings.Contains(s, "rst")
}

// zeroParseFallbackSplice implements USENIX Security'25 Zero-Parse Fallback Splice:
// transparently L4-splices unmodified raw bytes to the matching configured donor (RL-03)
// without ever emitting a local TLS alert, propagating donor TCP RST via SetLinger(0) (P01/P07),
// enforcing per-IP/subnet + global concurrency caps and 5s write deadlines (RL-07), NEVER
// updating DonorPool health or fallbackRTT EWMA from unauthenticated client-paced probes (RL-01),
// and terminating immediately on Listener.Close() (MEM-P1-2).
func (l *Listener) zeroParseFallbackSplice(cli net.Conn, peeked []byte, cliSNI, remoteIP, authMode string, emitVerdict func(WireConnVerdict)) {
	defer cli.Close()
	if l.isClosing() {
		return
	}

	// RL-07: Enforce per-IP / per-/24 (IPv4) / per-/56 (IPv6) concurrent fallback cap alongside
	// the global fallbackSem so a single prober cannot starve all 64 global slots.
	if !l.acquirePerIPFallback(remoteIP) {
		l.FallbackDroppedCount.Add(1)
		return
	}
	defer l.releasePerIPFallback(remoteIP)

	// Concurrency semaphore prevents slowloris / FD / goroutine exhaustion.
	select {
	case l.fallbackSem <- struct{}{}:
		defer func() { <-l.fallbackSem }()
	case <-l.closed:
		return
	default:
		l.FallbackDroppedCount.Add(1)
		return
	}

	hardEnd := time.Now().Add(l.opts.FallbackMaxLifetime)
	st := l.state.Load()

	// R2-CR-03: When multiple SNI-routed donors are configured, do NOT eagerly dial ActiveDonor()
	// on delayed (0-byte) or trickled 0x16 connections before seeing the ClientHello SNI —
	// otherwise a 1.3s-1.9s delay flips the served org certificate for the exact same SNI!
	if cliSNI == "" && l.hasMultipleSNIDonors(st) && (len(peeked) == 0 || looksLikeTLSHandshakePrefix(peeked)) {
		if sni, found, done := extractPartialClientHelloSNI(peeked); found {
			cliSNI = sni
		} else if !done {
			const maxDeferredSNIBytes = 16384
			bufPtr := sniffBufPool.Get().(*[]byte)
			tmp := *bufPtr
			for len(peeked) < maxDeferredSNIBytes && !l.isClosing() {
				dl := time.Now().Add(l.opts.FallbackIdleTimeout)
				if dl.After(hardEnd) {
					dl = hardEnd
				}
				if !dl.After(time.Now()) {
					break
				}
				_ = cli.SetReadDeadline(dl)
				maxRead := maxDeferredSNIBytes - len(peeked)
				if maxRead > len(tmp) {
					maxRead = len(tmp)
				}
				n, rerr := cli.Read(tmp[:maxRead])
				if n > 0 {
					peeked = append(peeked, tmp[:n]...)
					if sni, found, done := extractPartialClientHelloSNI(peeked); found {
						cliSNI = sni
						break
					} else if done {
						break
					}
				}
				if rerr != nil {
					if len(peeked) == 0 {
						sniffBufPool.Put(bufPtr)
						_ = cli.SetReadDeadline(time.Time{})
						return
					}
					break
				}
			}
			sniffBufPool.Put(bufPtr)
			_ = cli.SetReadDeadline(time.Time{})
			if l.isClosing() {
				return
			}
		}
	}

	donorAddr := l.resolveFallbackDonor(st, cliSNI)
	if emitVerdict != nil {
		verdictSNI := ""
		if cliSNI != "" && authMode != "fallback_sni" && authMode != "fallback_no_state" && l.isAllowedSNI(st, cliSNI) {
			verdictSNI = cliSNI
		}
		emitVerdict(WireConnVerdict{AuthMode: authMode, SNI: verdictSNI, Donor: donorAddr})
	}
	l.FallbackCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_fallbacks", l.FallbackCount.Load())
		// CO-10: Token-bucket rate limit (2/s, burst 10) prevents active probers from wiping the
		// 600-entry diag ring buffer or churning the 10 MiB diag JSONL log.
		if l.allowFallbackDiagEvent() {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_fallback",
				Peer:    cli.RemoteAddr().String(),
				Detail:  map[string]any{"donor": donorAddr, "peeked_bytes": len(peeked)},
			})
		} else {
			sup := l.fallbackDiagSuppressed.Add(1)
			l.diagRec.SetExtra("system", "reality_fallbacks_diag_suppressed", sup)
		}
	}

	var (
		donor    net.Conn
		fromWarm bool
		err      error
	)
	if len(peeked) == 0 {
		// RL-04: Delayed 0-byte probes use a fresh cold socket so the donor's full
		// idle-before-ClientHello timeout applies without prior warm-pool aging.
		donor, err = l.coldDialDonor(donorAddr)
	} else {
		donor, fromWarm, err = l.popWarmDonor(donorAddr)
	}
	if err != nil {
		// RL-01: NEVER mutate DonorPool rotation state from unauthenticated fallback splices;
		// donor health is tracked strictly by server-initiated background probes.
		return
	}
	if !l.trackConn(donor) {
		return
	}
	var spliceClosing atomic.Bool
	defer func() {
		spliceClosing.Store(true)
		if donor != nil {
			l.untrackConn(donor)
			_ = donor.Close()
		}
	}()

	_ = cli.SetDeadline(hardEnd)
	_ = donor.SetDeadline(hardEnd)

	writeTimeout := defaultFallbackWriteTimeout
	if l.opts.FallbackIdleTimeout > 0 && l.opts.FallbackIdleTimeout < writeTimeout {
		writeTimeout = l.opts.FallbackIdleTimeout
	}

	if len(peeked) > 0 {
		_ = donor.SetWriteDeadline(time.Now().Add(writeTimeout))
		werr := writeAll(donor, peeked)
		if werr != nil {
			if fromWarm && !l.isClosing() {
				// RL-14 + M-02: Only retry once with a cold dial when writing to the warm
				// socket itself failed (already closed/reset before reaching donor). Live
				// warm sockets were pre-checked via isWarmConnStale() before writeAll, so
				// nearby donor rejections are never double-sent!
				l.untrackConn(donor)
				_ = donor.Close()
				donor = nil

				cold, cerr := l.coldDialDonor(donorAddr)
				if cerr != nil {
					return
				}
				donor = cold
				if !l.trackConn(donor) {
					donor = nil
					return
				}
				_ = donor.SetDeadline(hardEnd)
				_ = donor.SetWriteDeadline(time.Now().Add(writeTimeout))
				werr = writeAll(donor, peeked)
			}
			if werr != nil {
				if isTCPResetErr(werr) {
					if tc := unwrapTCPConn(cli); tc != nil {
						_ = tc.SetLinger(0)
					}
				}
				return
			}
		}
	}

	wCli := &idleDeadlineConn{Conn: cli, idleTimeout: l.opts.FallbackIdleTimeout, writeTimeout: writeTimeout, hardEnd: hardEnd}
	wDonor := &idleDeadlineConn{Conn: donor, idleTimeout: l.opts.FallbackIdleTimeout, writeTimeout: writeTimeout, hardEnd: hardEnd}

	done1 := make(chan struct{})
	done2 := make(chan struct{})
	var donorReset atomic.Bool
	go func() {
		defer close(done1)
		_, err := io.Copy(wDonor, wCli)
		if isTCPResetErr(err) {
			donorReset.Store(true)
			if tc := unwrapTCPConn(cli); tc != nil {
				_ = tc.SetLinger(0)
			}
			_ = cli.Close()
			return
		}
		if tc := unwrapTCPConn(donor); tc != nil {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer close(done2)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := wDonor.Read(buf)
			if n > 0 {
				// RL-01: Do NOT record fallback RTT or donor health from client-paced traffic.
				if werr := writeAll(wCli, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				if !spliceClosing.Load() && isTCPResetErr(rerr) {
					// P01/P07 fix: propagate donor TCP RST to client instead of converting RST -> FIN!
					donorReset.Store(true)
					if tc := unwrapTCPConn(cli); tc != nil {
						_ = tc.SetLinger(0)
					}
					_ = cli.Close()
					return
				}
				break
			}
		}
		if !donorReset.Load() {
			if tc := unwrapTCPConn(cli); tc != nil {
				_ = tc.CloseWrite()
			}
		}
	}()

	// Wait for first direction to finish, then allow a short half-close grace before closing BOTH sides.
	closeBoth := func() {
		spliceClosing.Store(true)
		_ = cli.Close()
		_ = donor.Close()
	}
	select {
	case <-done1:
		if donorReset.Load() {
			closeBoth()
			<-done2
			return
		}
		grace := time.NewTimer(defaultFallbackHalfCloseGrace)
		select {
		case <-done2:
			grace.Stop()
		case <-grace.C:
			closeBoth()
			<-done2
		case <-l.closed:
			grace.Stop()
			closeBoth()
			<-done2
		}
	case <-done2:
		if donorReset.Load() {
			closeBoth()
			<-done1
			return
		}
		grace := time.NewTimer(defaultFallbackHalfCloseGrace)
		select {
		case <-done1:
			grace.Stop()
		case <-grace.C:
			closeBoth()
			<-done1
		case <-l.closed:
			grace.Stop()
			closeBoth()
			<-done1
		}
	case <-l.closed:
		closeBoth()
		<-done1
		<-done2
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.acceptCh:
		l.untrackConn(c)
		if l.isClosing() {
			l.ForgetConnUser(c)
			_ = c.Close()
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.activeMu.Lock()
		l.closing = true
		conns := make([]net.Conn, 0, len(l.activeConns))
		for c := range l.activeConns {
			conns = append(conns, c)
		}
		clear(l.activeConns)
		l.activeMu.Unlock()

		close(l.closed)
		l.cancel()
		for _, c := range conns {
			_ = c.Close()
		}
		for {
			select {
			case ac := <-l.acceptCh:
				l.ForgetConnUser(ac)
				_ = ac.Close()
			default:
				return
			}
		}
	})
	return l.rawLn.Close()
}

func (l *Listener) Addr() net.Addr { return l.rawLn.Addr() }
