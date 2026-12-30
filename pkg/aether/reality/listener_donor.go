package reality

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"proto-lab/pkg/aether/diag"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/fep"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// SERVER: Front-Door Reality Listener (Zero-Parse Fallback Splice + PQ/JA4S Parity)
// =============================================================================

// parityConn replays the already-sniffed ClientHello bytes into Go's tls.Server, defers Go's
// first NewSessionTicket 0x17 record (at ticketIndex() = 4 + certRecords, dynamically supporting
// >16 KiB multi-record PQC certificates, RL-05) post-ClientFinished when the donor sends tickets
// post-CF, supports emitting a matched 2nd RFC 8446 NewSessionTicket record in the same
// post-CF burst, and runs onClose (via sync.Once) in Close() to release connUsers metadata (RL-10).
type parityConn struct {
	net.Conn
	buf *bytes.Reader

	deferTicket       bool
	trackTickets      bool
	holdTicketForPair bool
	ticketRecIndex    int // 1-based 0x17 record index of NewSessionTicket #1 (default 5 for 1-record certs, 4+certRecs for multi-record PQC)

	closeOnce sync.Once
	onClose   func()

	wMu               sync.Mutex
	s2cAppDataSeen    int
	s2cPending        []byte
	deferredTicket    []byte
	deferredCaptured  bool
	deferredFlushed   bool
	replaceNextWrite  bool
	replacementRecord []byte
	replacePending    []byte

	// Tiny C2S framing state machine to detect completion of ClientFinished (0x17) post-ClientHello.
	c2sHdr       [5]byte
	c2sHdrLen    int
	c2sBodyRem   int
	c2sIsAppData bool
}

func (p *parityConn) ticketIndex() int {
	if p.ticketRecIndex >= 5 {
		return p.ticketRecIndex
	}
	return 5
}

func (p *parityConn) setOnClose(fn func()) {
	p.wMu.Lock()
	p.onClose = fn
	p.wMu.Unlock()
}

func (p *parityConn) Close() error {
	err := p.Conn.Close()
	p.closeOnce.Do(func() {
		p.wMu.Lock()
		fn := p.onClose
		p.onClose = nil
		p.wMu.Unlock()
		if fn != nil {
			fn()
		}
	})
	return err
}

func (p *parityConn) flushDeferredLocked() error {
	if p.deferredFlushed || len(p.deferredTicket) == 0 {
		p.deferredFlushed = true
		return nil
	}
	err := writeAll(p.Conn, p.deferredTicket)
	p.deferredTicket = nil
	p.deferredFlushed = true
	return err
}

func (p *parityConn) flushDeferred() error {
	p.wMu.Lock()
	defer p.wMu.Unlock()
	return p.flushDeferredLocked()
}

func (p *parityConn) hasSentFirstTicket() bool {
	p.wMu.Lock()
	defer p.wMu.Unlock()
	return p.s2cAppDataSeen >= p.ticketIndex()
}

func (p *parityConn) armSecondTicketReplacement(rec []byte) {
	p.wMu.Lock()
	p.replaceNextWrite = true
	p.replacementRecord = rec
	p.replacePending = nil
	p.wMu.Unlock()
}

func (p *parityConn) observeClientBytes(data []byte) {
	for i := 0; i < len(data); {
		if p.c2sBodyRem > 0 {
			take := len(data) - i
			if take > p.c2sBodyRem {
				take = p.c2sBodyRem
			}
			p.c2sBodyRem -= take
			i += take
			if p.c2sBodyRem == 0 && p.c2sIsAppData {
				p.wMu.Lock()
				_ = p.flushDeferredLocked()
				p.wMu.Unlock()
				return
			}
			continue
		}
		need := 5 - p.c2sHdrLen
		take := len(data) - i
		if take > need {
			take = need
		}
		copy(p.c2sHdr[p.c2sHdrLen:], data[i:i+take])
		p.c2sHdrLen += take
		i += take
		if p.c2sHdrLen == 5 {
			p.c2sHdrLen = 0
			p.c2sIsAppData = p.c2sHdr[0] == 0x17
			p.c2sBodyRem = int(binary.BigEndian.Uint16(p.c2sHdr[3:5]))
			if p.c2sBodyRem == 0 && p.c2sIsAppData {
				p.wMu.Lock()
				_ = p.flushDeferredLocked()
				p.wMu.Unlock()
				return
			}
		}
	}
}

func (p *parityConn) Read(b []byte) (int, error) {
	if p.buf.Len() > 0 {
		return p.buf.Read(b)
	}
	n, err := p.Conn.Read(b)
	if n > 0 && p.deferTicket && !p.holdTicketForPair {
		p.wMu.Lock()
		needObserve := p.deferredCaptured && !p.deferredFlushed
		p.wMu.Unlock()
		if needObserve {
			p.observeClientBytes(b[:n])
		}
	}
	return n, err
}

func (p *parityConn) Write(b []byte) (int, error) {
	if !p.deferTicket && !p.trackTickets {
		return p.Conn.Write(b)
	}
	p.wMu.Lock()
	defer p.wMu.Unlock()

	if p.replaceNextWrite {
		p.replacePending = append(p.replacePending, b...)
		if len(p.replacePending) < 5 {
			return len(b), nil
		}
		rlen := int(binary.BigEndian.Uint16(p.replacePending[3:5]))
		if len(p.replacePending) < 5+rlen {
			return len(b), nil
		}
		trailing := p.replacePending[5+rlen:]
		var out []byte
		if !p.deferredFlushed && len(p.deferredTicket) > 0 {
			out = append(out, p.deferredTicket...)
		}
		out = append(out, p.replacementRecord...)
		if len(trailing) > 0 {
			out = append(out, trailing...)
		}
		p.deferredTicket = nil
		p.deferredFlushed = true
		p.replacementRecord = nil
		p.replacePending = nil
		p.replaceNextWrite = false
		p.s2cAppDataSeen++
		if err := writeAll(p.Conn, out); err != nil {
			return 0, err
		}
		return len(b), nil
	}

	ticketIdx := p.ticketIndex()
	if p.deferredFlushed || (!p.deferTicket && p.s2cAppDataSeen >= ticketIdx) {
		return p.Conn.Write(b)
	}
	if p.deferredCaptured {
		// Safety belt: if application data is written before Read observed CF, flush ticket first
		// so TLS 1.3 record sequence numbers remain strictly ordered.
		if err := p.flushDeferredLocked(); err != nil {
			return 0, err
		}
		return p.Conn.Write(b)
	}

	p.s2cPending = append(p.s2cPending, b...)
	var emit []byte
	for len(p.s2cPending) >= 5 {
		rtype := p.s2cPending[0]
		rlen := int(binary.BigEndian.Uint16(p.s2cPending[3:5]))
		if len(p.s2cPending) < 5+rlen {
			break
		}
		rec := p.s2cPending[:5+rlen]
		if rtype == 0x17 {
			p.s2cAppDataSeen++
		}
		if rtype == 0x17 && p.s2cAppDataSeen == ticketIdx && p.deferTicket {
			p.deferredTicket = append(p.deferredTicket, rec...)
			p.deferredCaptured = true
		} else {
			emit = append(emit, rec...)
		}
		p.s2cPending = p.s2cPending[5+rlen:]
	}
	if len(p.s2cPending) == 0 {
		p.s2cPending = nil
	}
	if len(emit) > 0 {
		if err := writeAll(p.Conn, emit); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// emitSecondSessionTicket emits a 2nd RFC 8446-valid NewSessionTicket at TLS 1.3 server
// application sequence number 1 (advancing tconn's internal out.seq from 1 to 2 via a
// single intercepted placeholder write) and flushes Ticket #1 + Ticket #2 together when deferred.
func emitSecondSessionTicket(tconn *tls.Conn, pconn *parityConn, keyLog *tls13KeyLogCapture, targetRecLen int) error {
	var sec []byte
	if keyLog != nil {
		sec = keyLog.TakeSecret()
		defer clear(sec)
	}
	if !pconn.hasSentFirstTicket() || len(sec) < 32 {
		return pconn.flushDeferred()
	}
	cs := tconn.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		return pconn.flushDeferred()
	}
	rec2, err := buildTLS13NewSessionTicketRecord(cs.CipherSuite, sec, 1, []byte{0x01}, targetRecLen)
	if err != nil {
		return pconn.flushDeferred()
	}
	pconn.armSecondTicketReplacement(rec2)
	_, err = tconn.Write([]byte{0x00})
	return err
}

type warmDonorConn struct {
	conn      net.Conn
	donorAddr string
	createdAt time.Time
	expiresAt time.Time
}

type sniDonorWildcard struct {
	pattern string
	addr    string
}

type listenerState struct {
	donorAddr         string
	sni               string
	allowedSNIs       []string
	sniDonorMap       map[string]string
	sniDonorWildcards []sniDonorWildcard
	prof              *DonorProfile
	parityMat         *parityMaterial
	baseTLSCfg        *tls.Config
}

// donorParityBundle caches per-donor TLS 1.3 ServerHello/Cert/Ticket/RTT parity material for
// alternate DonorPool/DonorList SNIs so authenticated handshakes targeting non-active pool SNIs
// match that exact donor's parity profile instead of ActiveDonor() (R2-CR-02).
type donorParityBundle struct {
	donorAddr  string
	sni        string
	prof       *DonorProfile
	parityMat  *parityMaterial
	baseTLSCfg *tls.Config
	cachedAt   time.Time
}

type connUserMeta struct {
	userID     [8]byte
	userSecret string
}

type Listener struct {
	rawLn                net.Listener
	fallbackCert         tls.Certificate
	psk                  string
	bridgeRelayPSK       string // Optional dedicated Hop-2 bridge PSK (XV-CP-03 / RL-14)
	serverStaticPriv     *ecdh.PrivateKey
	prevServerStaticPriv *ecdh.PrivateKey // §7.6: previous static key accepted during rotation grace period
	allowedShortIDs      [][8]byte
	userLookup           func([8]byte) (string, bool)
	connUsers            sync.Map // *tls.Conn -> connUserMeta (for HTTP/2 http.Server without breaking *tls.Conn type check)
	userConnsMu          sync.Mutex
	userConns            map[[8]byte]map[net.Conn]struct{} // Active authenticated user conns for instant revocation (KickUserConns)
	opts                 ListenerOptions
	state                atomic.Pointer[listenerState]
	rc                   *fep.ReplayCache
	diagRec              *diag.Recorder

	ctx         context.Context
	cancel      context.CancelFunc
	activeMu    sync.Mutex
	closing     bool
	activeConns map[net.Conn]struct{}

	donors            *DonorPool
	rotateMu          sync.Mutex
	rotateCh          chan struct{}
	altParityMu       sync.RWMutex
	altParities       map[string]*donorParityBundle // lowercase donorAddr -> per-donor parity bundle (R2-CR-02)
	altProbeMu        sync.Mutex
	altProbing        map[string]chan struct{} // in-flight singleflight probes per alternate donorAddr
	donorPool         chan warmDonorConn
	refillCh          chan struct{}
	sniffSem          chan struct{}
	maxSniffsPerIP    int
	sniffIPMu         sync.Mutex
	sniffIPCounts     map[string]int
	fallbackSem       chan struct{}
	maxFallbacksPerIP int
	fallbackIPMu      sync.Mutex
	fallbackIPCounts  map[string]int
	fallbackDiagMu         sync.Mutex
	fallbackDiagTokens     float64
	fallbackDiagLast       time.Time
	fallbackDiagSuppressed atomic.Int64
	acceptCh          chan net.Conn
	onDirectMu        sync.RWMutex
	onDirect          func(net.Conn)
	closed            chan struct{}
	closeOnce         sync.Once
	fallbackRTTBits   atomic.Uint64 // float64 EWMA of server-initiated donor probe RTT in ms (never client-paced, RL-01)

	AuthedCount          atomic.Int64
	DirectCount          atomic.Int64
	FallbackCount        atomic.Int64
	FallbackDroppedCount atomic.Int64
	SniffDroppedCount    atomic.Int64
	DonorRotationCount   atomic.Int64
}

// SetDirectHandler registers the Helix-Direct raw TLS 1.3 handler (zero HTTP/2 overhead!).
func (l *Listener) SetDirectHandler(fn func(net.Conn)) {
	l.onDirectMu.Lock()
	l.onDirect = fn
	l.onDirectMu.Unlock()
}

// NewListener wraps a raw TCP listener with Aether-Reality v3 front-door demultiplexing.
func NewListener(rawLn net.Listener, cert tls.Certificate, psk, donorAddr string, rec *diag.Recorder) *Listener {
	return NewListenerWithOptions(rawLn, cert, psk, donorAddr, rec, ListenerOptions{})
}

// NewListenerWithOptions wraps a raw TCP listener with configurable ServerStaticSeed binding,
// rotating DonorPool selection, periodic 6-12h parity refresh, and Zero-Parse Fallback Splice DoS bounds.
func NewListenerWithOptions(rawLn net.Listener, cert tls.Certificate, psk, donorAddr string, rec *diag.Recorder, opts ListenerOptions) *Listener {
	pool := opts.DonorPool
	if donorAddr == "" {
		if pool != nil {
			donorAddr, _, _ = pool.Active()
		} else if len(opts.DonorList) > 0 {
			donorAddr = opts.DonorList[0]
		} else {
			donorAddr = DefaultDonor
		}
	}
	if pool == nil && (len(opts.DonorList) > 1 || opts.AutoScanDonor) {
		cands := make([]string, 0, 1+len(opts.DonorList)+len(DefaultDonors))
		if donorAddr != "" {
			cands = append(cands, donorAddr)
		}
		if len(opts.DonorList) > 0 {
			cands = append(cands, opts.DonorList...)
		} else if opts.AutoScanDonor {
			cands = append(cands, DefaultDonors...)
		}
		pool = NewDonorPool(cands, DonorPoolOptions{
			AllowPrivateForTest: opts.AllowPrivateDonorForTest,
		})
	}
	if opts.MaxConcurrentFallbacks <= 0 {
		opts.MaxConcurrentFallbacks = defaultMaxConcurrentFallbacks
	}
	if opts.MaxFallbacksPerIP <= 0 {
		opts.MaxFallbacksPerIP = defaultMaxFallbacksPerIP
	}
	if opts.MaxConcurrentSniffs <= 0 {
		opts.MaxConcurrentSniffs = defaultMaxConcurrentSniffs
	}
	if opts.MaxSniffsPerIP <= 0 {
		opts.MaxSniffsPerIP = defaultMaxSniffsPerIP
	}
	if opts.FallbackIdleTimeout <= 0 {
		opts.FallbackIdleTimeout = defaultFallbackIdleTimeout
	}
	if opts.FallbackMaxLifetime <= 0 {
		opts.FallbackMaxLifetime = defaultFallbackMaxLifetime
	}
	if opts.FirstByteSniffTimeout <= 0 {
		opts.FirstByteSniffTimeout = defaultFirstByteSniffTimeout
	}

	var srvStaticPriv *ecdh.PrivateKey
	if len(opts.ServerStaticSeed) >= 32 {
		if k, err := deriveServerStaticKeyFromSeed(opts.ServerStaticSeed); err == nil {
			srvStaticPriv = k
		}
	}
	var prevSrvStaticPriv *ecdh.PrivateKey
	if len(opts.PrevServerStaticSeed) >= 32 {
		if k, err := deriveServerStaticKeyFromSeed(opts.PrevServerStaticSeed); err == nil {
			prevSrvStaticPriv = k
		}
	}
	var allowedShortIDs [][8]byte
	if len(opts.AllowedShortIDs) == 0 {
		allowedShortIDs = [][8]byte{{}}
	} else {
		allowedShortIDs = append([][8]byte(nil), opts.AllowedShortIDs...)
	}

	lctx, lcancel := context.WithCancel(context.Background())
	l := &Listener{
		rawLn:                rawLn,
		fallbackCert:         cert,
		psk:                  psk,
		bridgeRelayPSK:       opts.BridgeRelayPSK,
		serverStaticPriv:     srvStaticPriv,
		prevServerStaticPriv: prevSrvStaticPriv,
		allowedShortIDs:      allowedShortIDs,
		userLookup:           opts.UserLookup,
		userConns:            make(map[[8]byte]map[net.Conn]struct{}),
		opts:                 opts,
		rc:                   fep.NewReplayCache(),
		diagRec:              rec,
		ctx:                  lctx,
		cancel:               lcancel,
		activeConns:          make(map[net.Conn]struct{}),
		donors:               pool,
		rotateCh:             make(chan struct{}, 1),
		altParities:          make(map[string]*donorParityBundle),
		altProbing:           make(map[string]chan struct{}),
		donorPool:            make(chan warmDonorConn, defaultWarmPoolSize),
		refillCh:             make(chan struct{}, 1),
		sniffSem:             make(chan struct{}, opts.MaxConcurrentSniffs),
		maxSniffsPerIP:       opts.MaxSniffsPerIP,
		sniffIPCounts:        make(map[string]int),
		fallbackSem:          make(chan struct{}, opts.MaxConcurrentFallbacks),
		maxFallbacksPerIP:    opts.MaxFallbacksPerIP,
		fallbackIPCounts:     make(map[string]int),
		fallbackDiagTokens:   defaultFallbackDiagBurst,
		fallbackDiagLast:     time.Now(),
		acceptCh:             make(chan net.Conn, 128),
		closed:               make(chan struct{}),
	}

	st := l.buildListenerState(donorAddr, !opts.SkipInitialProbe)
	l.state.Store(st)
	l.seedAltParitiesFromPool(st)

	if !opts.SkipInitialProbe && !opts.DisableTrafficProbe && st != nil && st.donorAddr != "" {
		l.triggerDonorTrafficProbe(st.donorAddr, st.sni)
	}
	go l.donorPoolLoop()
	go l.parityRefreshLoop()
	go l.dispatchLoop()
	return l
}

// triggerDonorTrafficProbe runs CenShaper per-donor HTTP/2 traffic profiling asynchronously
// under l.ctx so listener startup and fallback splices are never blocked, serializes all
// l.state updates under l.rotateMu, and verifies cur.donorAddr == donorAddr BEFORE publishing
// into morph.SetActiveDonorProfile (RL-09).
func (l *Listener) triggerDonorTrafficProbe(donorAddr, sni string) {
	if l.isClosing() || l.opts.DisableTrafficProbe || donorAddr == "" {
		return
	}
	go func() {
		pctx, cancel := context.WithTimeout(l.ctx, 5*time.Second)
		defer cancel()
		tp, err := probeDonorTrafficProfile(pctx, donorAddr, sni, DefaultTrafficProbeSamples, l.opts.AllowPrivateDonorForTest)
		if err != nil || !tp.Valid() || l.isClosing() {
			return
		}
		l.rotateMu.Lock()
		if l.isClosing() {
			l.rotateMu.Unlock()
			return
		}
		cur := l.state.Load()
		if cur == nil || cur.donorAddr != donorAddr {
			l.rotateMu.Unlock()
			return
		}
		if cur.prof != nil {
			profCopy := *cur.prof
			profCopy.TrafficProfile = tp
			next := *cur
			next.prof = &profCopy
			l.state.Store(&next)
		}
		morph.SetActiveDonorProfile(tp)
		l.rotateMu.Unlock()
		if l.opts.OnDonorTrafficProfile != nil {
			l.opts.OnDonorTrafficProfile(tp)
		}
		if l.diagRec != nil {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_donor_traffic_profiled",
				Detail: map[string]any{
					"donor":        donorAddr,
					"sni":          sni,
					"c2s_samples":  len(tp.C2SRecords),
					"s2c_samples":  len(tp.S2CRecords),
					"mean_iat_ms":  tp.MeanIATMs,
					"dir_ratio_50": tp.DirRatio50ms,
				},
			})
		}
	}()
}

func (l *Listener) resolveDonorSNI(donorAddr string) string {
	sni, _, err := net.SplitHostPort(donorAddr)
	if err == nil && sni != "" && net.ParseIP(sni) == nil {
		return sni
	}
	if l.fallbackCert.Leaf != nil && l.fallbackCert.Leaf.Subject.CommonName != "" {
		return l.fallbackCert.Leaf.Subject.CommonName
	}
	if len(l.fallbackCert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(l.fallbackCert.Certificate[0]); err == nil && parsed.Subject.CommonName != "" {
			return parsed.Subject.CommonName
		}
	}
	return defaultDonorSNI()
}

func (l *Listener) collectAllowedSNIs(primarySNI string, prof *DonorProfile) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || net.ParseIP(h) != nil {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	add(primarySNI)
	if l.fallbackCert.Leaf != nil {
		add(l.fallbackCert.Leaf.Subject.CommonName)
		for _, dn := range l.fallbackCert.Leaf.DNSNames {
			add(dn)
		}
	} else if len(l.fallbackCert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(l.fallbackCert.Certificate[0]); err == nil {
			add(parsed.Subject.CommonName)
			for _, dn := range parsed.DNSNames {
				add(dn)
			}
		}
	}
	if prof != nil {
		add(prof.SNI)
		add(prof.CertCN)
		for _, dn := range prof.CertDNSNames {
			add(dn)
		}
	}
	for _, d := range l.opts.DonorList {
		if h, _, err := net.SplitHostPort(d); err == nil {
			add(h)
		} else {
			add(d)
		}
	}
	if l.donors != nil {
		for _, h := range l.donors.SNIs() {
			add(h)
		}
	}
	for _, a := range l.opts.AllowedSNIs {
		add(a)
	}
	return out
}

func matchSNIPattern(sni, pattern string) bool {
	if sni == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(sni, suffix) {
			prefix := sni[:len(sni)-len(suffix)]
			return len(prefix) > 0 && !strings.Contains(prefix, ".")
		}
	}
	return false
}

func (l *Listener) isAllowedSNI(st *listenerState, cliSNI string) bool {
	if st == nil || cliSNI == "" {
		return false
	}
	cliSNI = strings.ToLower(strings.TrimSpace(cliSNI))
	for _, pat := range st.allowedSNIs {
		if matchSNIPattern(cliSNI, pat) {
			return true
		}
	}
	return false
}

func configureTicketParity(cfg *tls.Config, prof *DonorProfile) {
	count, len1, _ := desiredTicketParity(prof)
	if count == 0 {
		cfg.SessionTicketsDisabled = true
		cfg.WrapSession = nil
		return
	}
	cfg.SessionTicketsDisabled = false
	if len1 >= 36 {
		// Go TLS 1.3 NewSessionTicket 0x17 record overhead = 34B + len(label)
		// (4B hsHdr + 4B lifetime + 4B ageAdd + 1B nonceLen(0) + 2B labelLen + 2B extLen + 1B innerType + 16B AEAD tag).
		labelLen := len1 - 34
		if labelLen < 1 {
			labelLen = 1
		}
		if labelLen > 4096 {
			labelLen = 4096
		}
		cfg.WrapSession = func(_ tls.ConnectionState, _ *tls.SessionState) ([]byte, error) {
			lbl := make([]byte, labelLen)
			_, _ = rand.Read(lbl)
			return lbl, nil
		}
	} else {
		cfg.WrapSession = nil
	}
}

func (l *Listener) buildSNIDonorRoutes(activeAddr, activeSNI string, prof *DonorProfile) (map[string]string, []sniDonorWildcard) {
	exact := make(map[string]string)
	var wildcards []sniDonorWildcard
	seenWild := make(map[string]struct{})
	addRoute := func(rawSNI, targetAddr string) {
		h := strings.ToLower(strings.TrimSpace(rawSNI))
		targetAddr = strings.TrimSpace(targetAddr)
		if h == "" || targetAddr == "" || net.ParseIP(h) != nil {
			return
		}
		if strings.HasPrefix(h, "*.") {
			if _, ok := seenWild[h]; !ok {
				seenWild[h] = struct{}{}
				wildcards = append(wildcards, sniDonorWildcard{pattern: h, addr: targetAddr})
			}
			return
		}
		if _, exists := exact[h]; !exists {
			exact[h] = targetAddr
		}
	}

	// Active donor gets top priority for its own SNI and cert SANs.
	addRoute(activeSNI, activeAddr)
	if prof != nil {
		addRoute(prof.SNI, activeAddr)
		addRoute(prof.CertCN, activeAddr)
		for _, dn := range prof.CertDNSNames {
			addRoute(dn, activeAddr)
		}
	}
	// Configured DonorPool entries (strictly operator-configured host:port allowlist, RL-03).
	if l.donors != nil {
		for _, e := range l.donors.Snapshot() {
			addRoute(e.SNI, e.Addr)
			if e.Profile != nil {
				addRoute(e.Profile.SNI, e.Addr)
				addRoute(e.Profile.CertCN, e.Addr)
				for _, dn := range e.Profile.CertDNSNames {
					addRoute(dn, e.Addr)
				}
			}
		}
	}
	// Configured DonorList entries.
	for _, raw := range l.opts.DonorList {
		if addr, sni, ok := normalizeDonorCandidate(raw); ok && sni != "" {
			addRoute(sni, addr)
		}
	}
	return exact, wildcards
}

func (l *Listener) buildListenerState(donorAddr string, doProbe bool) *listenerState {
	activeDonor := donorAddr
	sni := l.resolveDonorSNI(activeDonor)

	var prof *DonorProfile
	if doProbe {
		if l.donors != nil {
			if pAddr, pSNI, pProf, ok := l.donors.ProbeAndSelectInitial(nil); ok && pProf != nil {
				activeDonor = pAddr
				if pSNI != "" {
					sni = pSNI
				} else {
					sni = l.resolveDonorSNI(activeDonor)
				}
				prof = pProf
			}
		} else {
			if p, err := probeDonorProfile(activeDonor, sni, l.opts.AllowPrivateDonorForTest); err == nil && p != nil {
				prof = p
			}
		}
		// If AutoScanDonor is enabled and primary/pool probe failed OR did not find a Go-parity match,
		// scan DonorList / DefaultDonors for a clean match.
		if l.opts.AutoScanDonor && (prof == nil || !prof.IsServerParityCompatible()) {
			cands := append([]string(nil), l.opts.DonorList...)
			if len(cands) == 0 && l.donors != nil {
				cands = l.donors.Candidates()
			}
			if len(cands) == 0 {
				cands = DefaultDonors
			}
			ctx, cancel := context.WithTimeout(l.ctx, 4*time.Second)
			found := ScanNearbyDonors(ctx, "", ScanOptions{
				Candidates:          cands,
				Timeout:             2 * time.Second,
				AllowPrivateForTest: l.opts.AllowPrivateDonorForTest,
			})
			cancel()
			if len(found) > 0 && (prof == nil || found[0].ParityCompatible) {
				candAddr := found[0].Addr
				candSNI := found[0].SNI
				if candSNI == "" {
					candSNI = l.resolveDonorSNI(candAddr)
				}
				if p2, err2 := probeDonorProfile(candAddr, candSNI, l.opts.AllowPrivateDonorForTest); err2 == nil && p2 != nil {
					activeDonor = candAddr
					sni = candSNI
					prof = p2
				}
			}
		}
	}

	var prevMat *parityMaterial
	if cur := l.state.Load(); cur != nil {
		prevMat = cur.parityMat
	}
	mat, err := newParityMaterialWithKeys(sni, prof, l.fallbackCert, l.opts.SigningKeyRSA, prevMat)
	if err != nil {
		// Guaranteed fallback material with ephemeral ECDSA key
		mat, _ = newParityMaterial(sni, nil, tls.Certificate{})
	}
	initialCert := l.fallbackCert
	if mat != nil {
		var zero32 [32]byte
		if c0, cerr := mat.mintBoundCert(zero32[:], zero32[:], nil, l.psk, l.serverStaticPriv); cerr == nil {
			initialCert = c0
		}
	}

	baseTLSCfg := &tls.Config{
		Certificates:                []tls.Certificate{initialCert},
		MinVersion:                  tls.VersionTLS13,
		CurvePreferences:            CurvePreferencesForProfile(prof),
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		NextProtos:                  []string{"h2", "http/1.1"},
	}
	configureTicketParity(baseTLSCfg, prof)

	if l.diagRec != nil && prof != nil {
		tcnt, _, _ := desiredTicketParity(prof)
		l.diagRec.SetExtra("system", "reality_parity_cert_len", int64(prof.TargetCertRecLen))
		l.diagRec.SetExtra("system", "reality_parity_sh_len", int64(prof.ServerHelloLen))
		l.diagRec.SetExtra("system", "reality_donor_tls_ms", int64(prof.DonorTLSms))
		l.diagRec.SetExtra("system", "reality_ticket_count", int64(tcnt))
		if prof.CertFormat != "" {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_cert_format",
				Detail: map[string]any{
					"donor":      activeDonor,
					"format":     prof.CertFormat,
					"cert_bytes": prof.CertFlightTotalBytes,
				},
			})
		}
	}
	sniMap, sniWilds := l.buildSNIDonorRoutes(activeDonor, sni, prof)
	return &listenerState{
		donorAddr:         activeDonor,
		sni:               sni,
		allowedSNIs:       l.collectAllowedSNIs(sni, prof),
		sniDonorMap:       sniMap,
		sniDonorWildcards: sniWilds,
		prof:              prof,
		parityMat:         mat,
		baseTLSCfg:        baseTLSCfg,
	}
}

// DonorPool returns the listener's rotating donor pool (or nil if single-donor mode).
func (l *Listener) DonorPool() *DonorPool {
	return l.donors
}

// DonorProfile returns the auto-calibrated TLS 1.3 donor profile (lock-free).
func (l *Listener) DonorProfile() *DonorProfile {
	st := l.state.Load()
	if st == nil {
		return nil
	}
	return st.prof
}

// ActiveDonor returns the currently active Reality fallback donor host:port.
func (l *Listener) ActiveDonor() string {
	st := l.state.Load()
	if st == nil {
		return DefaultDonor
	}
	return st.donorAddr
}

// CertPinSHA256 returns the hex-encoded SHA-256 SPKI pin of the listener's active certificate keypair,
// suitable for DialOptions.ServerCertPin / `aether://...?certpin=...`.
func (l *Listener) CertPinSHA256() string {
	st := l.state.Load()
	if st != nil && st.parityMat != nil {
		return st.parityMat.spkiPinHex
	}
	pin, _ := CertSPKIPinSHA256(l.fallbackCert)
	return pin
}

// RotateDonor synchronously rotates to the next healthy ParityCompatible donor in the pool
// while preserving the listener's exact signing keypair and SPKI certpin.
func (l *Listener) RotateDonor() (string, error) {
	if l.isClosing() {
		return "", net.ErrClosed
	}
	if l.donors == nil {
		return l.ActiveDonor(), errors.New("reality: donor pool not configured")
	}
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	if l.isClosing() {
		return "", net.ErrClosed
	}
	cur := l.state.Load()
	if cur == nil {
		return "", errors.New("reality: listener state unavailable")
	}
	var preferIsRSA *bool
	if cur.parityMat != nil {
		v := cur.parityMat.isRSA
		preferIsRSA = &v
	}
	nextAddr, nextSNI, newProf, ok := l.donors.Rotate(preferIsRSA)
	if !ok || newProf == nil {
		return cur.donorAddr, errors.New("reality: no healthy donor available for rotation")
	}
	l.applyDonorUpdateLocked(cur, nextAddr, nextSNI, newProf, "manual")
	return l.ActiveDonor(), nil
}

func (l *Listener) reportDonorSuccess(donorAddr string) {
	if l.donors != nil {
		l.donors.RecordSuccess(donorAddr)
	}
}

func (l *Listener) reportDonorFailure(donorAddr string, err error) {
	if l.donors == nil || l.isClosing() {
		return
	}
	if l.opts.OnDonorEvent != nil {
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		l.opts.OnDonorEvent("vps_donor_failure", donorAddr, errMsg)
	}
	if l.donors.RecordFailure(donorAddr, err) {
		select {
		case l.rotateCh <- struct{}{}:
		default:
		}
	}
}

func (l *Listener) applyDonorUpdateLocked(cur *listenerState, nextAddr, nextSNI string, newProf *DonorProfile, reason string) {
	if cur == nil || newProf == nil {
		return
	}
	if nextSNI == "" {
		nextSNI = l.resolveDonorSNI(nextAddr)
	}
	// CODE-P0-5 & certpin invariance: ALWAYS preserve the established signing keypair and
	// spkiPinHex across parity refreshes and donor pool rotations! Only recalibrate SNI and
	// certificate padding budget to hit ±0B TargetCertRecLen parity.
	mat := cur.parityMat
	if mat != nil {
		wantDERLen := targetCertDERLenForFlightBytes(newProf.EffectiveCertTargetLen())
		needRecal := mat.sni != nextSNI ||
			(wantDERLen > 0 && mat.targetDERLen != wantDERLen)
		if needRecal {
			mat = mat.recalibrate(nextSNI, newProf)
		}
	} else {
		if freshMat, merr := newParityMaterialWithKeys(nextSNI, newProf, l.fallbackCert, l.opts.SigningKeyRSA, nil); merr == nil {
			mat = freshMat
		}
	}
	newCfg := cur.baseTLSCfg.Clone()
	if mat != nil {
		var zero32 [32]byte
		if c0, cerr := mat.mintBoundCert(zero32[:], zero32[:], nil, l.psk, l.serverStaticPriv); cerr == nil {
			newCfg.Certificates = []tls.Certificate{c0}
		}
	}
	newCfg.CurvePreferences = CurvePreferencesForProfile(newProf)
	configureTicketParity(newCfg, newProf)
	sniMap, sniWilds := l.buildSNIDonorRoutes(nextAddr, nextSNI, newProf)
	nextState := &listenerState{
		donorAddr:         nextAddr,
		sni:               nextSNI,
		allowedSNIs:       l.collectAllowedSNIs(nextSNI, newProf),
		sniDonorMap:       sniMap,
		sniDonorWildcards: sniWilds,
		prof:              newProf,
		parityMat:         mat,
		baseTLSCfg:        newCfg,
	}
	l.state.Store(nextState)
	l.seedAltParitiesFromPool(nextState)
	if nextAddr != cur.donorAddr {
		l.DonorRotationCount.Add(1)
		// Reset live fallback EWMA so emulated handshake latency tracks the newly active donor immediately.
		l.fallbackRTTBits.Store(0)
		// R2-CR-13: Immediately evict stale old-donor sockets from donorPool before signaling refillCh
		// so refill() actually dials fresh sockets for nextAddr and emulated RTT does not bias warm!
		l.purgeStaleDonorPool(nextAddr)
		select {
		case l.refillCh <- struct{}{}:
		default:
		}
		if l.opts.OnDonorEvent != nil {
			l.opts.OnDonorEvent("vps_donor_rotate", nextAddr, reason+" from="+cur.donorAddr)
		}
		if l.diagRec != nil {
			l.diagRec.Record(diag.Event{
				Level:   "info",
				Carrier: "system",
				Kind:    "reality_donor_rotated",
				Detail: map[string]any{
					"from":              cur.donorAddr,
					"to":                nextAddr,
					"reason":            reason,
					"parity_compatible": newProf.IsServerParityCompatible(),
					"certpin_preserved": true,
				},
			})
		}
	}
	if l.diagRec != nil {
		tcnt, _, _ := desiredTicketParity(newProf)
		l.diagRec.SetExtra("system", "reality_parity_cert_len", int64(newProf.TargetCertRecLen))
		l.diagRec.SetExtra("system", "reality_parity_sh_len", int64(newProf.ServerHelloLen))
		l.diagRec.SetExtra("system", "reality_donor_tls_ms", int64(newProf.DonorTLSms))
		l.diagRec.SetExtra("system", "reality_ticket_count", int64(tcnt))
	}
	if !l.opts.SkipInitialProbe && !l.opts.DisableTrafficProbe {
		l.triggerDonorTrafficProbe(nextAddr, nextSNI)
	}
}

func (l *Listener) refreshOrRotate(reason string) {
	l.rotateMu.Lock()
	defer l.rotateMu.Unlock()
	if l.isClosing() {
		return
	}
	cur := l.state.Load()
	if cur == nil {
		return
	}
	if reason == "refresh" {
		l.altParityMu.Lock()
		clear(l.altParities)
		l.altParityMu.Unlock()
	}
	if l.donors != nil && l.donors.Len() > 1 {
		// M-02 (Code-F-01): Before rotating on failover, run a single lightweight health probe
		// against the currently active donor to prevent false rotations from transient glitches.
		if reason == "failover" {
			if healthyProf, ok := l.donors.ProbeActive(); ok && healthyProf != nil {
				l.applyDonorUpdateLocked(cur, cur.donorAddr, cur.sni, healthyProf, "failover_probe_ok")
				return
			}
		}
		var preferIsRSA *bool
		if cur.parityMat != nil {
			v := cur.parityMat.isRSA
			preferIsRSA = &v
		}
		nextAddr, nextSNI, newProf, ok := l.donors.Rotate(preferIsRSA)
		if !ok || newProf == nil {
			return
		}
		l.applyDonorUpdateLocked(cur, nextAddr, nextSNI, newProf, reason)
		return
	}
	var newProf *DonorProfile
	var err error
	if l.donors != nil {
		_, _, newProf, _ = l.donors.ProbeAndSelectInitial(nil)
	} else {
		newProf, err = probeDonorProfile(cur.donorAddr, cur.sni, l.opts.AllowPrivateDonorForTest)
	}
	if err != nil || newProf == nil {
		return
	}
	l.applyDonorUpdateLocked(cur, cur.donorAddr, cur.sni, newProf, reason)
}

func nextParityRefreshDuration(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	span := defaultParityRefreshMax - defaultParityRefreshMin
	jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % span
	return defaultParityRefreshMin + jitter
}

func (l *Listener) parityRefreshLoop() {
	for {
		wait := nextParityRefreshDuration(l.opts.ParityRefreshInterval)
		timer := time.NewTimer(wait)
		select {
		case <-l.closed:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-l.rotateCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			l.refreshOrRotate("failover")
		case <-timer.C:
			l.refreshOrRotate("refresh")
		}
	}
}

func randomWarmTTL(slot, total int) time.Duration {
	span := defaultWarmTTLMax - defaultWarmTTLMin
	if span <= 0 {
		return defaultWarmTTLMin
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	// Stagger sockets across distinct sub-windows when dialing multiple slots so sockets
	// NEVER expire in lockstep (M-02 / Code-F-01: eliminates 16-conn synchronized storms).
	if total >= 2 {
		bucketSpan := span / time.Duration(total)
		if bucketSpan > 0 {
			base := defaultWarmTTLMin + time.Duration(slot%total)*bucketSpan
			jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % bucketSpan
			return base + jitter
		}
	}
	jitter := time.Duration(binary.BigEndian.Uint32(rb[:])) % span
	return defaultWarmTTLMin + jitter
}

func (l *Listener) coldDialDonor(donorAddr string) (net.Conn, error) {
	dialer := netutil.NewSafeNoMPTCPDialer(4*time.Second, l.opts.AllowPrivateDonorForTest)
	return dialer.DialContext(l.ctx, "tcp", donorAddr)
}

func (l *Listener) donorPoolLoop() {
	if l.opts.SkipInitialProbe {
		// Still keep pool warm lazily on demand without hammering unreachable test endpoints at start.
		<-l.closed
		l.drainDonorPool()
		return
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	defer l.drainDonorPool()

	failStreak := 0
	lastDonorAddr := l.ActiveDonor()
	syncDonorChange := func(donorAddr string) {
		if donorAddr != lastDonorAddr {
			// M-02 (Code-F-01): Always reset failStreak when active donor changes!
			failStreak = 0
			lastDonorAddr = donorAddr
		}
	}

	refill := func() {
		donorAddr := l.ActiveDonor()
		syncDonorChange(donorAddr)
		// R2-CR-13: Evict expired and old-donor sockets BEFORE computing need so donor rotation
		// triggers immediate fresh refills instead of sitting with stale sockets for up to 5s.
		l.purgeStaleDonorPool(donorAddr)
		// M-02 (Code-F-01): Keep a lean warm pool (defaultWarmPoolSize=2) with staggered 15-25s TTL
		// (<=8 idle connects/min vs 80-120/min lockstep storm).
		need := defaultWarmPoolSize - len(l.donorPool)
		if need <= 0 {
			return
		}
		if need > 1 && failStreak > 0 {
			need = 1
		}
		var errCnt atomic.Int32
		var okCnt atomic.Int32
		dialer := netutil.NewSafeNoMPTCPDialer(2500*time.Millisecond, l.opts.AllowPrivateDonorForTest)
		for i := 0; i < need; i++ {
			select {
			case <-l.closed:
				return
			default:
			}
			tDial := time.Now()
			c, err := dialer.DialContext(l.ctx, "tcp", donorAddr)
			if err != nil {
				errCnt.Add(1)
				break
			}
			l.recordServerProbeTCPMs(float64(time.Since(tDial).Microseconds()) / 1000.0)
			okCnt.Add(1)
			now := time.Now()
			wc := warmDonorConn{
				conn:      c,
				donorAddr: donorAddr,
				createdAt: now,
				expiresAt: now.Add(randomWarmTTL(i, need)),
			}
			select {
			case l.donorPool <- wc:
			case <-l.closed:
				_ = c.Close()
				return
			default:
				_ = c.Close()
				return
			}
		}
		if okCnt.Load() > 0 {
			failStreak = 0
			l.reportDonorSuccess(donorAddr)
		} else if errCnt.Load() > 0 {
			failStreak++
			l.reportDonorFailure(donorAddr, errors.New("donor warm-pool dial failed"))
		}
	}
	refill()

	ticks := 0
	for {
		select {
		case <-l.closed:
			return
		case <-l.refillCh:
			syncDonorChange(l.ActiveDonor())
			if failStreak == 0 {
				refill()
			}
		case <-t.C:
			ticks++
			donorAddr := l.ActiveDonor()
			syncDonorChange(donorAddr)
			now := time.Now()
			n := len(l.donorPool)
			for i := 0; i < n; i++ {
				select {
				case wc := <-l.donorPool:
					if now.After(wc.expiresAt) || wc.donorAddr != donorAddr {
						_ = wc.conn.Close()
					} else {
						select {
						case l.donorPool <- wc:
						default:
							_ = wc.conn.Close()
						}
					}
				default:
				}
			}
			// Backoff when donor is unreachable so tests with dummy donor addresses don't spin.
			if failStreak == 0 || ticks%(1<<minInt(failStreak, 4)) == 0 {
				refill()
			}
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (l *Listener) drainDonorPool() {
	for {
		select {
		case wc := <-l.donorPool:
			_ = wc.conn.Close()
		default:
			return
		}
	}
}

// purgeStaleDonorPool evicts expired sockets and any socket belonging to a previous donor
// immediately (R2-CR-13).
func (l *Listener) purgeStaleDonorPool(activeAddr string) {
	now := time.Now()
	n := len(l.donorPool)
	for i := 0; i < n; i++ {
		select {
		case wc := <-l.donorPool:
			if now.After(wc.expiresAt) || wc.donorAddr != activeAddr {
				_ = wc.conn.Close()
			} else {
				select {
				case l.donorPool <- wc:
				default:
					_ = wc.conn.Close()
				}
			}
		default:
			return
		}
	}
}

func (l *Listener) hasPersistentKeyOfType(wantRSA bool) bool {
	if wantRSA {
		if isNonNilSigner(l.opts.SigningKeyRSA) {
			if _, ok := l.opts.SigningKeyRSA.Public().(*rsa.PublicKey); ok {
				return true
			}
		}
		if s, ok := l.fallbackCert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(s) {
			if _, ok := s.Public().(*rsa.PublicKey); ok {
				return true
			}
		}
		return false
	}
	if s, ok := l.fallbackCert.PrivateKey.(crypto.Signer); ok && isNonNilSigner(s) {
		if _, ok := s.Public().(*ecdsa.PublicKey); ok {
			return true
		}
	}
	return false
}

// buildAltParityBundle constructs a per-donor TLS 1.3 parity bundle matching prof's
// CurvePreferences, Certificate record length, Ticket parity, and SNI while strictly
// preserving the listener's pinned SPKI keypair(s) (R2-CR-02).
func (l *Listener) buildAltParityBundle(st *listenerState, donorAddr, sni string, prof *DonorProfile) *donorParityBundle {
	if st == nil || prof == nil {
		return nil
	}
	if sni == "" {
		sni = prof.SNI
	}
	if sni == "" {
		sni = l.resolveDonorSNI(donorAddr)
	}
	var mat *parityMaterial
	if st.parityMat != nil {
		if prof.IsRSA != st.parityMat.isRSA && l.hasPersistentKeyOfType(prof.IsRSA) {
			// Safe dual-pin key type match using listener's persistent ECDSA/RSA keypair!
			if m, err := newParityMaterialWithKeys(sni, prof, l.fallbackCert, l.opts.SigningKeyRSA, nil); err == nil {
				mat = m
			}
		}
		if mat == nil {
			// Preserve exact SPKI pin when no persistent alternate-algorithm key is configured.
			mat = st.parityMat.recalibrate(sni, prof)
		}
	} else {
		if m, err := newParityMaterialWithKeys(sni, prof, l.fallbackCert, l.opts.SigningKeyRSA, nil); err == nil {
			mat = m
		}
	}
	initialCert := l.fallbackCert
	if mat != nil {
		var zero32 [32]byte
		if c0, err := mat.mintBoundCert(zero32[:], zero32[:], nil, l.psk, l.serverStaticPriv); err == nil {
			initialCert = c0
		}
	}
	cfg := &tls.Config{
		Certificates:                []tls.Certificate{initialCert},
		MinVersion:                  tls.VersionTLS13,
		CurvePreferences:            CurvePreferencesForProfile(prof),
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		NextProtos:                  []string{"h2", "http/1.1"},
	}
	configureTicketParity(cfg, prof)
	return &donorParityBundle{
		donorAddr:  donorAddr,
		sni:        sni,
		prof:       prof,
		parityMat:  mat,
		baseTLSCfg: cfg,
		cachedAt:   time.Now(),
	}
}

func (l *Listener) seedAltParitiesFromPool(st *listenerState) {
	if st == nil || l.donors == nil {
		return
	}
	for _, e := range l.donors.Snapshot() {
		if e.Profile == nil || strings.EqualFold(e.Addr, st.donorAddr) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(e.Addr))
		if b := l.buildAltParityBundle(st, e.Addr, e.SNI, e.Profile); b != nil {
			l.altParityMu.Lock()
			l.altParities[key] = b
			l.altParityMu.Unlock()
		}
	}
}

func (l *Listener) altParityTTL() time.Duration {
	if l.opts.ParityRefreshInterval > 0 {
		return l.opts.ParityRefreshInterval
	}
	return defaultParityRefreshMin
}

// resolveParityBundle returns the donor-matched (DonorProfile, parityMaterial, baseTLSCfg, isActiveDonor)
// for fbDonor so authenticated handshakes targeting alternate pool SNIs match that exact donor's
// TLS 1.3 JA4S/CertLen/Ticket/RTT profile rather than leaking ActiveDonor() parity (R2-CR-02).
func (l *Listener) resolveParityBundle(st *listenerState, fbDonor, cliSNI string) (*DonorProfile, *parityMaterial, *tls.Config, bool) {
	if st == nil {
		return nil, nil, nil, true
	}
	if fbDonor == "" || strings.EqualFold(fbDonor, st.donorAddr) {
		return st.prof, st.parityMat, st.baseTLSCfg, true
	}
	key := strings.ToLower(strings.TrimSpace(fbDonor))
	ttl := l.altParityTTL()

	l.altParityMu.RLock()
	cached := l.altParities[key]
	l.altParityMu.RUnlock()
	if cached != nil && time.Since(cached.cachedAt) < ttl {
		return cached.prof, cached.parityMat, cached.baseTLSCfg, false
	}

	// Fast path: reuse already-probed DonorPool entry without network I/O.
	if l.donors != nil {
		if p, pSNI, ok := l.donors.ProfileForAddr(fbDonor); ok && p != nil {
			if b := l.buildAltParityBundle(st, fbDonor, pSNI, p); b != nil {
				l.altParityMu.Lock()
				l.altParities[key] = b
				l.altParityMu.Unlock()
				return b.prof, b.parityMat, b.baseTLSCfg, false
			}
		}
	}

	// On-demand singleflight probe of the alternate configured donor (skipped only when SkipInitialProbe=true).
	if !l.opts.SkipInitialProbe && !l.isClosing() {
		l.altProbeMu.Lock()
		waitCh, inFlight := l.altProbing[key]
		if !inFlight {
			waitCh = make(chan struct{})
			l.altProbing[key] = waitCh
		}
		l.altProbeMu.Unlock()

		if inFlight {
			select {
			case <-waitCh:
			case <-l.closed:
			}
		} else {
			var (
				p    *DonorProfile
				pSNI string
				err  error
			)
			if l.donors != nil {
				p, pSNI, err = l.donors.ProbeAddr(fbDonor)
			}
			if err != nil || p == nil {
				bSNI := cliSNI
				if bSNI == "" {
					bSNI = l.resolveDonorSNI(fbDonor)
				}
				p, err = probeDonorProfile(fbDonor, bSNI, l.opts.AllowPrivateDonorForTest)
				pSNI = bSNI
			}
			if err == nil && p != nil {
				if b := l.buildAltParityBundle(st, fbDonor, pSNI, p); b != nil {
					l.altParityMu.Lock()
					l.altParities[key] = b
					l.altParityMu.Unlock()
				}
			}
			l.altProbeMu.Lock()
			delete(l.altProbing, key)
			close(waitCh)
			l.altProbeMu.Unlock()
		}

		l.altParityMu.RLock()
		cached = l.altParities[key]
		l.altParityMu.RUnlock()
		if cached != nil {
			return cached.prof, cached.parityMat, cached.baseTLSCfg, false
		}
	}

	return st.prof, st.parityMat, st.baseTLSCfg, false
}

func (l *Listener) popWarmDonor(donorAddr string) (conn net.Conn, fromWarmPool bool, err error) {
	// RL-03: Only consult the active donor's warm pool when dialing ActiveDonor().
	// Alternate DonorPool SNIs cold-dial directly so they never evict ActiveDonor()'s warm sockets.
	if donorAddr != l.ActiveDonor() {
		c, cerr := l.coldDialDonor(donorAddr)
		return c, false, cerr
	}
	now := time.Now()
	for {
		select {
		case <-l.closed:
			return nil, false, net.ErrClosed
		case wc := <-l.donorPool:
			if len(l.donorPool) < defaultWarmPoolSize {
				select {
				case l.refillCh <- struct{}{}:
				default:
				}
			}
			if !now.After(wc.expiresAt) && wc.donorAddr == donorAddr && !isWarmConnStale(wc.conn) {
				return wc.conn, true, nil
			}
			_ = wc.conn.Close()
		default:
			select {
			case l.refillCh <- struct{}{}:
			default:
			}
			c, cerr := l.coldDialDonor(donorAddr)
			return c, false, cerr
		}
	}
}
