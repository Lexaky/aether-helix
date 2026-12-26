package reality

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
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

func (l *Listener) recordFallbackRTT(ms float64) {
	if ms <= 0 || ms > 5000 {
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

func (l *Listener) loadFallbackEWMA() float64 {
	return math.Float64frombits(l.fallbackRTTBits.Load())
}

// computeEmulatedHandshakeDelay computes the donor-matched handshake latency to eliminate the
// 62x auth-vs-fallback timing oracle (DPI-P0-2). Removes the old <=60ms skip bug and always
// emulates the active donor's real RTT (live fallback EWMA or DonorTCPms+DonorTLSms) with
// natural bell-shaped ±15% jitter minus already-elapsed local processing time.
func (l *Listener) computeEmulatedHandshakeDelay(st *listenerState, elapsed time.Duration) time.Duration {
	var baseMs float64
	if ewma := l.loadFallbackEWMA(); ewma > 0 {
		baseMs = ewma
	} else if st != nil && st.prof != nil {
		if len(l.donorPool) > 0 {
			baseMs = st.prof.DonorTLSms
		} else {
			baseMs = st.prof.DonorTCPms + st.prof.DonorTLSms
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
	const (
		maxRecords   = 4
		maxTotalWire = 16384
	)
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
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos >= 2 && rawWire[parsePos+1] != 0x03 {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos >= 3 && rawWire[parsePos+2] > 0x04 {
				return rawWire, nil, false
			}
			if len(rawWire)-parsePos < 5 {
				break
			}
			recLen := int(binary.BigEndian.Uint16(rawWire[parsePos+3 : parsePos+5]))
			if recLen <= 0 || parsePos+5+recLen > maxTotalWire {
				return rawWire, nil, false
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
					return rawWire, nil, false
				}
				hsLen := (int(reassembledHS[1]) << 16) | (int(reassembledHS[2]) << 8) | int(reassembledHS[3])
				if hsLen <= 0 || hsLen > maxTotalWire {
					return rawWire, nil, false
				}
				hsTotalExpected = 4 + hsLen
			}
			if hsTotalExpected > 0 && len(reassembledHS) >= hsTotalExpected {
				// M-08 / Code-F-03: Strictly require exact length with ZERO trailing bytes inside
				// the ClientHello record or unparsed wire bytes after it!
				if len(reassembledHS) != hsTotalExpected || parsePos != len(rawWire) {
					return rawWire, nil, false
				}
				return rawWire, reassembledHS, true
			}
			if recCount >= maxRecords {
				return rawWire, nil, false
			}
		}

		if len(rawWire) >= maxTotalWire {
			return rawWire, nil, false
		}
		now := time.Now()
		var dl time.Time
		if len(rawWire) == 0 {
			dl = now.Add(defaultFirstByteSniffTimeout)
		} else {
			dl = now.Add(chunkTimeout)
			if dl.After(hardDeadline) {
				dl = hardDeadline
			}
		}
		if !dl.After(now) {
			return rawWire, nil, false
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
				return rawWire, nil, false
			}
		}
		if err != nil {
			return rawWire, nil, false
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

// ForgetConnUser releases the connection-scoped user metadata entry (called on http.StateClosed).
func (l *Listener) ForgetConnUser(c net.Conn) {
	if l == nil || c == nil {
		return
	}
	l.connUsers.Delete(c)
}

func (l *Listener) authenticateClientHello(hs, sid []byte) (mode int, matchedX25519Pub []byte, userID [8]byte, userSecret string, hasUser bool, sidFlags byte, matchedStaticPriv *ecdh.PrivateKey) {
	if l.serverStaticPriv != nil {
		// M-01 (OC-01 / OC-02 / OC-16) + v8.0 Phase A/B + §7.6 key rotation: STRICT ECDH-bound SessionID verification!
		// ZERO fallback to static-PSK SID when ServerStaticSeed is configured!
		clientRandom, okR := extractClientHelloRandomFromHS(hs)
		aad, okA := zeroClientHelloSID(hs)
		if !okR || !okA {
			return AuthNone, nil, [8]byte{}, "", false, 0, nil
		}
		nowUnix := time.Now().Unix()
		standalonePub, hybridPub := extractClientHelloX25519KeyShares(hs)
		keys := []*ecdh.PrivateKey{l.serverStaticPriv}
		if l.prevServerStaticPriv != nil {
			keys = append(keys, l.prevServerStaticPriv)
		}
		tryPub := func(rawPub []byte) (int, [8]byte, string, bool, byte, *ecdh.PrivateKey, bool) {
			if len(rawPub) != 32 {
				return AuthNone, [8]byte{}, "", false, 0, nil, false
			}
			cpub, err := ecdh.X25519().NewPublicKey(rawPub)
			if err != nil {
				return AuthNone, [8]byte{}, "", false, 0, nil, false
			}
			for _, sk := range keys {
				ss, err := sk.ECDH(cpub)
				if err != nil {
					continue
				}
				if l.userLookup != nil {
					if m, uid, sec, fl, ok := verifyO1UserSessionIDWithFlags(sid, ss, clientRandom, aad, l.userLookup, l.rc, nowUnix); ok {
						clear(ss)
						return m, uid, sec, true, fl, sk, true
					}
				}
				if l.psk != "" {
					if m, _, fl, ok := verifyECDHBoundSessionIDWithFlags(sid, l.psk, ss, clientRandom, aad, l.allowedShortIDs, l.rc, nowUnix); ok {
						clear(ss)
						return m, [8]byte{}, l.psk, false, fl, sk, true
					}
				}
				clear(ss)
			}
			return AuthNone, [8]byte{}, "", false, 0, nil, false
		}
		if m, uid, sec, hu, fl, sk, ok := tryPub(standalonePub); ok {
			return m, standalonePub, uid, sec, hu, fl, sk
		}
		if len(hybridPub) == 32 && !bytes.Equal(hybridPub, standalonePub) {
			if m, uid, sec, hu, fl, sk, ok := tryPub(hybridPub); ok {
				return m, hybridPub, uid, sec, hu, fl, sk
			}
		}
		return AuthNone, nil, [8]byte{}, "", false, 0, nil
	}
	// Legacy isolated-test mode ONLY when ServerStaticSeed is unset.
	if l.psk == "" {
		return AuthNone, nil, [8]byte{}, "", false, 0, nil
	}
	m := VerifySessionIDMode(sid, l.psk, l.rc)
	if m == AuthNone {
		return AuthNone, nil, [8]byte{}, "", false, 0, nil
	}
	cliPub, _ := extractClientHelloX25519KeyShare(hs)
	return m, cliPub, [8]byte{}, l.psk, false, 0, nil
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

	rawWire, hs, isCH := readClientHelloRecords(c)
	// Release sniff semaphore + per-IP sniff slot immediately after ClientHello sniffing completes
	// so long-lived authenticated connections or fallback splices don't occupy sniff capacity.
	releaseSniff()

	hsStart := time.Now()
	if l.isClosing() {
		_ = c.Close()
		return
	}
	if len(rawWire) == 0 {
		_ = c.Close()
		return
	}
	if !isCH {
		emitVerdict(WireConnVerdict{AuthMode: "fallback_non_ch", Donor: l.ActiveDonor()})
		// USENIX'25 Zero-Parse Fallback Splice: non-TLS, truncated, or malformed bytes ->
		// forward transparently to real donor WITHOUT generating any local TLS alert!
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	st := l.state.Load()
	if st == nil {
		emitVerdict(WireConnVerdict{AuthMode: "fallback_no_state", Donor: l.ActiveDonor()})
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// P06 fix: Validate ClientHello SNI against configured donor/allowed SNIs BEFORE auth!
	// Mismatched SNI (e.g. active probe with wrong-probe-host.invalid + valid SID) falls back to donor.
	cliSNI, hasSNI := extractClientHelloSNI(hs)
	if !hasSNI || !l.isAllowedSNI(st, cliSNI) {
		emitVerdict(WireConnVerdict{AuthMode: "fallback_sni", Donor: st.donorAddr})
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// P05a/P05b fix: Strictly validate ClientHello structure & X25519/ML-KEM-768 key_share
	// BEFORE authenticating or entering Go crypto/tls so corrupted probes never trigger fast local alerts!
	if !validateClientHelloStructureAndKeyShares(hs) {
		emitVerdict(WireConnVerdict{AuthMode: "fallback_invalid_ch", SNI: cliSNI, Donor: st.donorAddr})
		l.zeroParseFallbackSplice(c, rawWire)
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
	)
	if ok {
		mode, cliX25519Pub, authUID, authSecret, hasAuthUser, sidFlags, matchedStaticPriv = l.authenticateClientHello(hs, sid)
	}
	if mode == AuthNone {
		emitVerdict(WireConnVerdict{AuthMode: "fallback_unauth", SNI: cliSNI, Donor: st.donorAddr})
		l.zeroParseFallbackSplice(c, rawWire)
		return
	}

	// Authenticated Aether-Reality client: tune NoDelay + Linux TCP_NOTSENT_LOWAT (128 KiB) ONLY
	// (NEVER modify SO_RCVBUF/SO_SNDBUF — preserves JA4T and Linux autotuning!).
	if tc := unwrapTCPConn(c); tc != nil {
		_ = tc.SetNoDelay(true)
		applyServerTCPNotsentLowat(tc)
	}

	// Mint per-connection Reality-authenticated leaf cert binding ClientHello.Random + SessionID + SPKI!
	// In v8.0 multi-user mode, binds strictly to the authenticated user's independent 256-bit secret!
	// Done BEFORE timing sleep so local minting time is subtracted from emulated donor RTT.
	certPSK := l.psk
	if hasAuthUser && authSecret != "" {
		certPSK = authSecret
	}
	tlsCfg := st.baseTLSCfg.Clone()
	if st.parityMat != nil {
		clientRandom, _ := extractClientHelloRandomFromHS(hs)
		certStaticKey := l.serverStaticPriv
		if matchedStaticPriv != nil {
			certStaticKey = matchedStaticPriv
		}
		if boundCert, err := st.parityMat.mintBoundCert(clientRandom, sid, cliX25519Pub, certPSK, certStaticKey); err == nil {
			tlsCfg.Certificates = []tls.Certificate{boundCert}
		}
	}

	// DPI-P0-2 fix: Always emulate real donor handshake RTT (NO <=60ms skip bug!) with natural jitter,
	// interruptible on Listener.Close() so shutdown is instant.
	emulatedDelay := l.computeEmulatedHandshakeDelay(st, time.Since(hsStart))
	authLabel := "http"
	if mode == AuthDirect {
		authLabel = "direct"
	}
	emitVerdict(WireConnVerdict{
		AuthMode:        authLabel,
		SNI:             cliSNI,
		Donor:           st.donorAddr,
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

	l.AuthedCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_authed", l.AuthedCount.Load())
	}

	// Pass exact rawWire (even if split across 2-4 TLS records via tlsrec / tlsrec_soft!) into Go's
	// TLS 1.3 server, deferring NewSessionTicket post-ClientFinished whenever the active donor sends
	// tickets post-CF, and emitting a matched 2nd NewSessionTicket when the donor sends 2 tickets!
	ticketCount, _, ticket2Len := desiredTicketParity(st.prof)
	deferTicket := st.prof != nil && st.prof.DeferTicketsPostCF
	wantSecondTicket := ticketCount >= 2
	var keyLog *tls13KeyLogCapture
	if wantSecondTicket {
		keyLog = &tls13KeyLogCapture{}
		tlsCfg.KeyLogWriter = keyLog
		defer keyLog.Wipe()
	}
	pconn := &parityConn{
		Conn:              c,
		buf:               bytes.NewReader(rawWire),
		deferTicket:       deferTicket,
		trackTickets:      deferTicket || wantSecondTicket,
		holdTicketForPair: deferTicket && wantSecondTicket,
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

	if mode == AuthDirect && onDirect != nil {
		l.untrackConn(c)
		untracked = true
		l.DirectCount.Add(1)
		if l.diagRec != nil {
			l.diagRec.SetExtra("system", "reality_direct_legs", l.DirectCount.Load())
		}
		var outConn net.Conn = tconn
		if (sidFlags & FlagBridgeRelay) != 0 {
			outConn = &bridgeRelayWrappedConn{Conn: tconn, userID: authUID, userSecret: authSecret, hasUser: hasAuthUser}
		} else if hasAuthUser {
			outConn = WrapEKMConnWithUser(tconn, authUID, authSecret)
		}
		onDirect(outConn)
		return
	}
	if hasAuthUser {
		l.connUsers.Store(tconn, connUserMeta{userID: authUID, userSecret: authSecret})
	}
	l.untrackConn(c)
	untracked = true
	select {
	case l.acceptCh <- tconn:
	case <-l.closed:
		if hasAuthUser {
			l.connUsers.Delete(tconn)
		}
		_ = tconn.Close()
	}
}

// idleDeadlineConn refreshes a bounded idle deadline on every read/write while clamping
// strictly to an absolute maxLifetime (defeating slowloris and open-proxy DoS).
type idleDeadlineConn struct {
	net.Conn
	idleTimeout time.Duration
	hardEnd     time.Time
}

func (c *idleDeadlineConn) nextDeadline() time.Time {
	d := time.Now().Add(c.idleTimeout)
	if d.After(c.hardEnd) {
		return c.hardEnd
	}
	return d
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(c.nextDeadline())
	return c.Conn.Read(p)
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(c.nextDeadline())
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
// transparently L4-splices unmodified raw bytes to the donor without ever emitting a local TLS alert,
// propagating donor TCP RST via SetLinger(0) (P01/P07), updating live fallback RTT EWMA (DPI-P0-2),
// and terminating immediately on Listener.Close() (MEM-P1-2).
func (l *Listener) zeroParseFallbackSplice(cli net.Conn, peeked []byte) {
	defer cli.Close()
	if l.isClosing() {
		return
	}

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

	donorAddr := l.ActiveDonor()
	l.FallbackCount.Add(1)
	if l.diagRec != nil {
		l.diagRec.SetExtra("system", "reality_fallbacks", l.FallbackCount.Load())
		l.diagRec.Record(diag.Event{
			Level:   "info",
			Carrier: "system",
			Kind:    "reality_fallback",
			Peer:    cli.RemoteAddr().String(),
			Detail:  map[string]any{"donor": donorAddr, "peeked_bytes": len(peeked)},
		})
	}

	tStart := time.Now()
	donor, fromWarm, err := l.popWarmDonor(donorAddr)
	if err != nil {
		// Real cold-dial DialContext failure (popWarmDonor only returns err on cold dial or l.closed).
		if !l.isClosing() {
			l.reportDonorFailure(donorAddr, err)
		}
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

	hardEnd := time.Now().Add(l.opts.FallbackMaxLifetime)
	_ = cli.SetDeadline(hardEnd)
	_ = donor.SetDeadline(hardEnd)

	isTLSFallback := len(peeked) > 0 && peeked[0] == 0x16
	firstReadDone := false

	if len(peeked) > 0 {
		_ = donor.SetWriteDeadline(time.Now().Add(5 * time.Second))
		werr := writeAll(donor, peeked)
		if werr == nil && fromWarm {
			// M-02 (Code-F-01): Catch pre-reaped warm-pool sockets (already FIN/RST'd by donor LB
			// while idle in pool) BEFORE entering splice, so we transparently retry once with a cold dial.
			probeBuf := make([]byte, 4096)
			_ = donor.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			rn, rerr := donor.Read(probeBuf)
			_ = donor.SetReadDeadline(hardEnd)
			if rn > 0 {
				firstReadDone = true
				l.reportDonorSuccess(donorAddr)
				if isTLSFallback {
					l.recordFallbackRTT(float64(time.Since(tStart).Microseconds()) / 1000.0)
				}
				if cwerr := writeAll(cli, probeBuf[:rn]); cwerr != nil {
					return
				}
			} else if rerr != nil {
				var ne net.Error
				if !(errors.As(rerr, &ne) && ne.Timeout()) {
					werr = rerr
				}
			}
		}
		if werr != nil {
			if fromWarm && !l.isClosing() {
				// 1 transparent cold-dial retry on stale warm-pool socket BEFORE blaming donor!
				l.untrackConn(donor)
				_ = donor.Close()
				donor = nil

				tStart = time.Now()
				cold, cerr := l.coldDialDonor(donorAddr)
				if cerr != nil {
					if !l.isClosing() {
						l.reportDonorFailure(donorAddr, cerr)
					}
					return
				}
				donor = cold
				if !l.trackConn(donor) {
					donor = nil
					return
				}
				_ = donor.SetDeadline(hardEnd)
				_ = donor.SetWriteDeadline(time.Now().Add(5 * time.Second))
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

	wCli := &idleDeadlineConn{Conn: cli, idleTimeout: l.opts.FallbackIdleTimeout, hardEnd: hardEnd}
	wDonor := &idleDeadlineConn{Conn: donor, idleTimeout: l.opts.FallbackIdleTimeout, hardEnd: hardEnd}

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
		firstRead := !firstReadDone
		for {
			n, rerr := wDonor.Read(buf)
			if n > 0 {
				if firstRead {
					firstRead = false
					l.reportDonorSuccess(donorAddr)
					if isTLSFallback {
						l.recordFallbackRTT(float64(time.Since(tStart).Microseconds()) / 1000.0)
					}
				}
				if werr := writeAll(wCli, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				// M-02 (Code-F-01): NEVER call reportDonorFailure on donor read EOF/net.ErrClosed
				// during splice teardown or malformed client 0x16 probes (eliminates 2-packet rotation DoS!).
				// Real cold-dial DialContext failures are reported strictly at dial time above.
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
	case c := <-l.acceptCh:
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
				_ = ac.Close()
			default:
				return
			}
		}
	})
	return l.rawLn.Close()
}

func (l *Listener) Addr() net.Addr { return l.rawLn.Addr() }
