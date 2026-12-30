package mail_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"golang.org/x/net/proxy"

	"proto-lab/pkg/aether/netutil"
)

const (
	maxFetchBatchUIDs        = 48
	maxSearchUIDScan         = 8192
	maxListMailboxes         = 1024
	defaultIMAPCmdReadBudget = 8 << 20
	listIMAPReadBudget       = 2 << 20
	searchIMAPReadBudget     = 2 << 20
	fetchPerMsgReadBudget    = int64(maxMIMECodedBytes) + (512 << 10)
)

var errIMAPReadBudgetExceeded = errors.New("mail_carrier: imap response read budget exceeded")

// budgetedConn wraps an underlying IMAP net.Conn with a strict per-command/per-message
// read byte budget so a hostile server sending multi-hundred-MiB quoted BODY[] strings,
// LIST floods, or oversized untagged lines cannot OOM go-imap's parser (R2-NC-18).
type budgetedConn struct {
	net.Conn
	remaining atomic.Int64
	exceeded  atomic.Bool
}

func newBudgetedConn(c net.Conn, limit int64) *budgetedConn {
	bc := &budgetedConn{Conn: c}
	bc.remaining.Store(limit)
	return bc
}

func (b *budgetedConn) ResetBudget(limit int64) {
	if b == nil {
		return
	}
	b.remaining.Store(limit)
}

func (b *budgetedConn) Exceeded() bool {
	return b != nil && b.exceeded.Load()
}

func (b *budgetedConn) Read(p []byte) (int, error) {
	rem := b.remaining.Load()
	if rem <= 0 {
		b.exceeded.Store(true)
		_ = b.Conn.Close()
		return 0, errIMAPReadBudgetExceeded
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := b.Conn.Read(p)
	if n > 0 {
		b.remaining.Add(-int64(n))
	}
	return n, err
}

// runDeleteJanitor decouples UID STORE \Deleted + UID EXPUNGE onto a separate lazily-connected
// IMAP session so rxSess NEVER executes UID EXPUNGE on the selected receive mailbox.
// Running UID EXPUNGE on the active RX session both stalls downlink fetches by ~450-850ms AND
// triggers a Yandex IMAP frontend bug where a concurrent APPEND during UID EXPUNGE freezes the
// session's mailbox snapshot until the server eventually emits `* BYE problems with connection`.
func runDeleteJanitor(ctx context.Context, cfg Config, folder string, delCh <-chan imap.UID) {
	const (
		flushBatchSize = 32
		flushQuietWait = 4 * time.Second
		flushMaxAge    = 20 * time.Second
		idleCloseAfter = 45 * time.Second
	)
	var (
		sess    *imapSession
		batch   []imap.UID
		flushT  *time.Timer
		flushC  <-chan time.Time
		maxAgeT *time.Timer
		maxAgeC <-chan time.Time
		idleT   *time.Timer
		idleC   <-chan time.Time
	)
	stopTimers := func() {
		if flushT != nil {
			flushT.Stop()
			flushT = nil
			flushC = nil
		}
		if maxAgeT != nil {
			maxAgeT.Stop()
			maxAgeT = nil
			maxAgeC = nil
		}
	}
	closeSess := func() {
		if sess != nil {
			_ = sess.Close()
			sess = nil
		}
		if idleT != nil {
			idleT.Stop()
			idleT = nil
			idleC = nil
		}
	}
	defer func() {
		stopTimers()
		closeSess()
	}()

	flushWithCtx := func(fctx context.Context) {
		if len(batch) == 0 {
			return
		}
		stopTimers()
		uids := batch
		batch = batch[:0]
		if fctx.Err() != nil {
			return
		}
		for attempt := 0; attempt < 2; attempt++ {
			if fctx.Err() != nil {
				return
			}
			reused := sess != nil
			if sess == nil {
				ns, err := connectIMAPSession(fctx, cfg)
				if err != nil {
					return
				}
				if _, err := ns.selectMailbox(fctx, folder); err != nil {
					_ = ns.Close()
					return
				}
				sess = ns
			}
			// RFC 3501 §5.2: an already-selected IMAP session (Dovecot/Rambler, Yandex) cannot
			// address UIDs appended after its last SELECT/NOOP — UID STORE/EXPUNGE returns OK
			// while deleting 0 messages! Sync the mailbox snapshot via NOOP before deleting.
			if reused {
				// R2-NC-25: Capture curSess by value so context.AfterFunc never races with closeSess().
				curSess := sess
				curSess.resetReadBudget(defaultIMAPCmdReadBudget)
				nctx, ncancel := context.WithTimeout(fctx, 8*time.Second)
				stopN := context.AfterFunc(nctx, func() { _ = curSess.Close() })
				nerr := curSess.client.Noop().Wait()
				stopN()
				ncancel()
				if nerr != nil {
					closeSess()
					continue
				}
			}
			if err := sess.deleteDrafts(fctx, uids); err != nil {
				closeSess()
				continue
			}
			if idleT != nil {
				idleT.Stop()
			}
			idleT = time.NewTimer(idleCloseAfter)
			idleC = idleT.C
			return
		}
	}

	drainRemainingAndFinalFlush := func() {
		for {
			select {
			case uid, ok := <-delCh:
				if !ok {
					goto doFinal
				}
				batch = append(batch, uid)
				if len(batch) >= 128 {
					goto doFinal
				}
			default:
				goto doFinal
			}
		}
	doFinal:
		if len(batch) > 0 {
			fctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			flushWithCtx(fctx)
			cancel()
		}
	}

	for {
		select {
		case <-ctx.Done():
			drainRemainingAndFinalFlush()
			return
		case uid, ok := <-delCh:
			if !ok {
				drainRemainingAndFinalFlush()
				return
			}
			batch = append(batch, uid)
			if len(batch) >= flushBatchSize {
				flushWithCtx(ctx)
			} else {
				// Debounce deletes until active burst pauses (4s quiet) or max-age (20s) elapses
				// so Yandex's receive folder stays append-only during bursts without letting drafts pile up.
				if flushT == nil {
					flushT = time.NewTimer(flushQuietWait)
					flushC = flushT.C
				} else {
					if !flushT.Stop() {
						select {
						case <-flushT.C:
						default:
						}
					}
					flushT.Reset(flushQuietWait)
				}
				if maxAgeT == nil {
					maxAgeT = time.NewTimer(flushMaxAge)
					maxAgeC = maxAgeT.C
				}
			}
		case <-flushC:
			flushWithCtx(ctx)
		case <-maxAgeC:
			flushWithCtx(ctx)
		case <-idleC:
			closeSess()
		}
	}
}

type fetchedDraft struct {
	UID  imap.UID
	Body []byte
}

type imapSession struct {
	cfg         Config
	rawConn     net.Conn
	budget      *budgetedConn
	client      *imapclient.Client
	caps        imap.CapSet
	wakeCh      chan struct{}
	existsCount atomic.Uint32

	mu     sync.Mutex
	closed bool
}

func (s *imapSession) resetReadBudget(limit int64) {
	if s != nil && s.budget != nil {
		s.budget.ResetBudget(limit)
	}
}

// abortRawConn immediately closes the underlying TCP/TLS socket without waiting for
// go-imap/v2's background reader goroutine (R2-NC-17). Callers holding an open streaming
// command (FetchCommand/ListCommand) MUST call abortRawConn() -> cmd.Close() -> s.Close()
// so go-imap's literal/item channel handoff unblocks immediately without deadlocking!
func (s *imapSession) abortRawConn() {
	if s == nil {
		return
	}
	if s.rawConn != nil {
		_ = s.rawConn.Close()
	}
}

// hardClose immediately severs the underlying socket (unblocking any I/O wait) and
// asynchronously closes the IMAP client if called from a context.AfterFunc timer callback.
func (s *imapSession) hardClose() {
	if s == nil {
		return
	}
	s.abortRawConn()
	go func() { _ = s.Close() }()
}

// dialRawConn establishes the underlying TCP (or proxy-tunneled) + TLS connection to the IMAP server.
func dialRawConn(ctx context.Context, cfg Config) (net.Conn, error) {
	baseDial := cfg.DialContext
	if baseDial == nil {
		d := netutil.NewNoMPTCPDialer(cfg.DialTimeout)
		baseDial = d.DialContext
	}

	var raw net.Conn
	var err error
	if cfg.ProxyURL != "" {
		raw, err = dialViaProxy(ctx, cfg.ProxyURL, cfg.ServerAddr, baseDial)
	} else {
		raw, err = baseDial(ctx, "tcp", cfg.ServerAddr)
	}
	if err != nil {
		return nil, err
	}
	if cfg.UsePlainTCP {
		if !isLoopbackHost(cfg.ServerAddr) {
			_ = raw.Close()
			return nil, fmt.Errorf("mail_carrier: UsePlainTCP refused for non-loopback host %q", cfg.ServerAddr)
		}
		return raw, nil
	}

	host, _, _ := net.SplitHostPort(cfg.ServerAddr)
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
	} else {
		tlsCfg = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			RootCAs:    netutil.PlatformRootCAs(),
		}
	}
	if tlsCfg.RootCAs == nil {
		tlsCfg.RootCAs = netutil.PlatformRootCAs()
	}
	tlsConn := tls.Client(raw, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("imap tls handshake (%s): %w", cfg.ServerAddr, err)
	}
	return tlsConn, nil
}

type ctxDialerAdapter struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (a ctxDialerAdapter) Dial(network, addr string) (net.Conn, error) {
	return a.fn(context.Background(), network, addr)
}

func (a ctxDialerAdapter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return a.fn(ctx, network, addr)
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func redactURLString(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	rest := raw
	prefix := ""
	if schemeEnd >= 0 {
		prefix = raw[:schemeEnd+3]
		rest = raw[schemeEnd+3:]
	}
	// R2-NC-25: Locate '@' BEFORE splitting on '/' so passwords containing '/' are fully redacted!
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		return prefix + "[REDACTED]@" + rest[atIdx+1:]
	}
	return raw
}

func redactProxyErr(rawURL string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if rawURL != "" {
		redacted := redactURLString(rawURL)
		if redacted != rawURL {
			msg = strings.ReplaceAll(msg, rawURL, redacted)
		}
	}
	// Defensive: also mask any quoted URL containing user:pass@ inside url.Error.
	if strings.Contains(msg, "@") && strings.Contains(msg, "://") {
		parts := strings.Split(msg, "\"")
		for i := range parts {
			if strings.Contains(parts[i], "://") && strings.Contains(parts[i], "@") {
				parts[i] = redactURLString(parts[i])
			}
		}
		msg = strings.Join(parts, "\"")
	}
	return errors.New(msg)
}

func dialViaProxy(ctx context.Context, rawProxyURL, targetAddr string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
	u, err := url.Parse(rawProxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid mail proxy url: %w", redactProxyErr(rawProxyURL, err))
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		d, err := proxy.FromURL(u, ctxDialerAdapter{fn: baseDial})
		if err != nil {
			return nil, fmt.Errorf("socks5 proxy init: %w", redactProxyErr(rawProxyURL, err))
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", targetAddr)
		}
		return d.Dial("tcp", targetAddr)
	case "http", "https":
		proxyAddr := u.Host
		if !strings.Contains(proxyAddr, ":") {
			if strings.EqualFold(u.Scheme, "https") {
				proxyAddr += ":443"
			} else {
				proxyAddr += ":8080"
			}
		}
		conn, err := baseDial(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("http proxy dial %s: %w", proxyAddr, err)
		}
		if strings.EqualFold(u.Scheme, "https") {
			phost, _, _ := net.SplitHostPort(proxyAddr)
			tconn := tls.Client(conn, &tls.Config{
				ServerName: phost,
				MinVersion: tls.VersionTLS12,
				RootCAs:    netutil.PlatformRootCAs(),
			})
			if err := tconn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("https proxy tls %s: %w", proxyAddr, err)
			}
			conn = tconn
		}
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: targetAddr},
			Host:   targetAddr,
			Header: make(http.Header),
		}
		if u.User != nil {
			pwd, _ := u.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pwd))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
		// TR-15: Bind ctx deadline & cancellation around HTTP CONNECT exchange and preserve buffered bytes.
		stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(defaultDialTimeout))
		}
		if err := req.Write(conn); err != nil {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT write: %w", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		stopCancel()
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT read: %w", err)
		}
		_ = resp.Body.Close()
		_ = conn.SetDeadline(time.Time{})
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT rejected: %s", resp.Status)
		}
		if buffered := br.Buffered(); buffered > 0 {
			peeked, _ := br.Peek(buffered)
			bufCopy := append([]byte(nil), peeked...)
			return &bufferedConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bufCopy), conn)}, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported mail proxy scheme %q (use socks5:// or http://)", u.Scheme)
	}
}

func isIMAPAuthError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "authenticationfailed") ||
		strings.Contains(low, "invalid credentials") ||
		strings.Contains(low, "imap is disabled") ||
		strings.Contains(low, "bad username") ||
		strings.Contains(low, "login failed")
}

func connectIMAPSession(ctx context.Context, cfg Config) (*imapSession, error) {
	cfg = cfg.Normalized()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		sess, err := connectIMAPSessionOnce(ctx, cfg)
		if err == nil {
			return sess, nil
		}
		lastErr = err
		if isIMAPAuthError(err) || ctx.Err() != nil {
			return nil, err
		}
		if attempt < 2 {
			delay := time.Duration(attempt+1) * 300 * time.Millisecond
			if !sleepWithContext(ctx, delay) {
				return nil, ctx.Err()
			}
		}
	}
	return nil, lastErr
}

func connectIMAPSessionOnce(ctx context.Context, cfg Config) (*imapSession, error) {
	dctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()

	rawConn, err := dialRawConn(dctx, cfg)
	if err != nil {
		return nil, err
	}

	bConn := newBudgetedConn(rawConn, defaultIMAPCmdReadBudget)
	sess := &imapSession{
		cfg:     cfg,
		rawConn: rawConn,
		budget:  bConn,
		wakeCh:  make(chan struct{}, 1),
	}
	opts := &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(data *imapclient.UnilateralDataMailbox) {
				if data != nil && data.NumMessages != nil {
					sess.existsCount.Store(*data.NumMessages)
					select {
					case sess.wakeCh <- struct{}{}:
					default:
					}
				}
			},
		},
	}
	cli := imapclient.New(bConn, opts)
	sess.client = cli
	stopCancel := context.AfterFunc(dctx, func() { sess.hardClose() })
	defer stopCancel()

	if err := cli.WaitGreeting(); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("imap greeting (%s): %w", cfg.ServerAddr, err)
	}
	if err := cli.Login(cfg.Username, cfg.Password).Wait(); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("imap login (%s): %w", cfg.Username, err)
	}
	// Refresh post-auth capabilities because providers like Mail.ru advertise IDLE/LITERAL+ after LOGIN.
	caps, err := cli.Capability().Wait()
	if err != nil {
		caps = cli.Caps()
	}
	sess.caps = caps
	return sess, nil
}

func (s *imapSession) hasCap(capName imap.Cap) bool {
	if s == nil {
		return false
	}
	if s.caps != nil && s.caps.Has(capName) {
		return true
	}
	return s.client != nil && s.client.Caps().Has(capName)
}

func (s *imapSession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cli := s.client
	raw := s.rawConn
	s.mu.Unlock()
	if raw != nil {
		_ = raw.Close()
	}
	if cli != nil {
		return cli.Close()
	}
	return nil
}

// listMailboxesBounded streams LIST responses incrementally with a strict entry cap and
// wire read budget instead of unbounded List().Collect() (R2-NC-18).
func (s *imapSession) listMailboxesBounded(ref, pattern string, maxItems int) ([]*imap.ListData, error) {
	s.resetReadBudget(listIMAPReadBudget)
	cmd := s.client.List(ref, pattern, nil)
	var out []*imap.ListData
	for {
		mb := cmd.Next()
		if mb == nil {
			break
		}
		if len(out) >= maxItems {
			s.abortRawConn()
			_ = cmd.Close()
			_ = s.Close()
			return nil, fmt.Errorf("imap LIST exceeded limit %d mailboxes", maxItems)
		}
		out = append(out, mb)
	}
	if err := cmd.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// resolveFolders discovers or creates the TX and RX folders.
// In "auto" mode it attempts dedicated dual folders (Aether-C2S / Aether-S2C) to eliminate
// IDLE self-echo wakeups, falling back seamlessly to the mailbox's \Drafts folder if CREATE is denied.
func (s *imapSession) resolveFolders(ctx context.Context, isServer bool) (txFolder, rxFolder string, singleFolder bool, err error) {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(rctx, func() { s.hardClose() })
	defer stop()

	mboxes, err := s.listMailboxesBounded("", "*", maxListMailboxes)
	if err != nil {
		return "", "", false, fmt.Errorf("imap LIST: %w", err)
	}

	existing := make(map[string]string, len(mboxes))
	draftsFolder := ""
	for _, mb := range mboxes {
		existing[strings.ToLower(mb.Mailbox)] = mb.Mailbox
		for _, attr := range mb.Attrs {
			if attr == imap.MailboxAttrDrafts {
				draftsFolder = mb.Mailbox
				break
			}
		}
	}
	if draftsFolder == "" {
		for _, cand := range []string{"drafts", "черновики", "inbox.drafts", "inbox"} {
			if actual, ok := existing[cand]; ok {
				draftsFolder = actual
				break
			}
		}
	}
	if draftsFolder == "" {
		draftsFolder = "Drafts"
	}

	want := strings.TrimSpace(s.cfg.Mailbox)
	if !strings.EqualFold(want, "auto") && want != "" {
		if actual, ok := existing[strings.ToLower(want)]; ok {
			return actual, actual, true, nil
		}
		if strings.EqualFold(want, "drafts") || strings.EqualFold(want, "черновики") {
			return draftsFolder, draftsFolder, true, nil
		}
		// Try creating explicit custom folder if it does not exist yet.
		if cerr := s.client.Create(want, nil).Wait(); cerr == nil {
			return want, want, true, nil
		}
		return draftsFolder, draftsFolder, true, nil
	}

	c2sName, s2cName := dedicatedFolderNamesForConfig(s.cfg)
	ensureFolder := func(name string) (string, bool) {
		if actual, ok := existing[strings.ToLower(name)]; ok {
			return actual, true
		}
		if cerr := s.client.Create(name, nil).Wait(); cerr == nil {
			return name, true
		}
		// Re-check LIST in case peer created it concurrently.
		if mbs2, lerr := s.listMailboxesBounded("", name, 16); lerr == nil && len(mbs2) > 0 {
			return mbs2[0].Mailbox, true
		}
		return "", false
	}

	c2sActual, ok1 := ensureFolder(c2sName)
	s2cActual, ok2 := ensureFolder(s2cName)
	if ok1 && ok2 {
		if isServer {
			return s2cActual, c2sActual, false, nil
		}
		return c2sActual, s2cActual, false, nil
	}
	return draftsFolder, draftsFolder, true, nil
}

func (s *imapSession) selectMailbox(ctx context.Context, mailbox string) (*imap.SelectData, error) {
	s.resetReadBudget(defaultIMAPCmdReadBudget)
	sctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	stop := context.AfterFunc(sctx, func() { s.hardClose() })
	defer stop()
	data, err := s.client.Select(mailbox, nil).Wait()
	if err != nil {
		return nil, fmt.Errorf("imap SELECT %q: %w", mailbox, err)
	}
	if data != nil {
		s.existsCount.Store(data.NumMessages)
	}
	return data, nil
}

func (s *imapSession) drainWake() bool {
	select {
	case <-s.wakeCh:
		return true
	default:
		return false
	}
}

func (s *imapSession) appendDraft(ctx context.Context, mailbox string, mimeBody []byte, markDraft bool) (imap.UID, error) {
	s.resetReadBudget(defaultIMAPCmdReadBudget)
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(actx, func() { s.hardClose() })
	defer stop()

	opts := &imap.AppendOptions{
		Time: time.Now().UTC(),
	}
	if markDraft {
		opts.Flags = []imap.Flag{imap.FlagDraft}
	}
	cmd := s.client.Append(mailbox, int64(len(mimeBody)), opts)
	if _, err := cmd.Write(mimeBody); err != nil {
		_ = cmd.Close()
		return 0, fmt.Errorf("imap APPEND write: %w", err)
	}
	if err := cmd.Close(); err != nil {
		return 0, fmt.Errorf("imap APPEND close: %w", err)
	}
	data, err := cmd.Wait()
	if err != nil {
		return 0, fmt.Errorf("imap APPEND wait: %w", err)
	}
	if data != nil {
		return data.UID, nil
	}
	return 0, nil
}

func hasDeletedFlag(flags []imap.Flag) bool {
	for _, f := range flags {
		if f == imap.FlagDeleted {
			return true
		}
	}
	return false
}

// extractBoundedSearchUIDs safely expands a UID SEARCH NumSet without ever invoking
// go-imap/v2's panicking/unbounded SearchData.AllUIDs() (R2-NC-16).
// It rejects wildcard/zero bounds, reversed ranges (Stop < Start), guards uint32 wraparound
// at math.MaxUint32, and caps both total scanned UIDs and output count.
func extractBoundedSearchUIDs(all imap.NumSet, minUID imap.UID, skipUIDs map[imap.UID]struct{}, capCount int) []imap.UID {
	if all == nil || capCount <= 0 {
		return nil
	}
	var ranges []imap.UIDRange
	switch v := all.(type) {
	case imap.UIDSet:
		ranges = v
	case *imap.UIDSet:
		if v != nil {
			ranges = *v
		}
	default:
		return nil
	}
	if len(ranges) == 0 {
		return nil
	}
	valid := make([]imap.UIDRange, 0, len(ranges))
	for _, r := range ranges {
		if r.Start == 0 || r.Stop == 0 || r.Stop < r.Start {
			continue
		}
		start := r.Start
		if start < minUID {
			start = minUID
		}
		if start > r.Stop {
			continue
		}
		valid = append(valid, imap.UIDRange{Start: start, Stop: r.Stop})
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].Start != valid[j].Start {
			return valid[i].Start < valid[j].Start
		}
		return valid[i].Stop < valid[j].Stop
	})
	merged := valid[:0]
	for _, r := range valid {
		if len(merged) == 0 || uint64(r.Start) > uint64(merged[len(merged)-1].Stop)+1 {
			merged = append(merged, r)
		} else if r.Stop > merged[len(merged)-1].Stop {
			merged[len(merged)-1].Stop = r.Stop
		}
	}
	if capCount > maxSearchUIDScan {
		capCount = maxSearchUIDScan
	}
	out := make([]imap.UID, 0, capCount)
	scanned := 0
	for _, r := range merged {
		for u := uint64(r.Start); u <= uint64(r.Stop); u++ {
			if scanned >= maxSearchUIDScan || len(out) >= capCount {
				return out
			}
			scanned++
			uid := imap.UID(u)
			if _, seen := skipUIDs[uid]; seen {
				continue
			}
			out = append(out, uid)
		}
	}
	return out
}

// fetchDraftsStream streams unread drafts (UID >= minUID, excluding any UID in skipUIDs)
// directly from the IMAP socket to onDraft as each message completes, eliminating Collect()
// batch latency and reducing peak RAM.
// When directRange is true and subjectFilter is empty (dedicated folder after * EXISTS with no
// out-of-order UID gap), it skips UID SEARCH completely and runs a single pipelined
// `UID FETCH minUID:* (UID FLAGS BODY.PEEK[])`.
func (s *imapSession) fetchDraftsStream(
	ctx context.Context,
	minUID imap.UID,
	subjectFilter string,
	directRange bool,
	skipUIDs map[imap.UID]struct{},
	onDraft func(fetchedDraft) bool,
) (minFetchedUID imap.UID, maxSeenUID imap.UID, count int, err error) {
	fctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	stop := context.AfterFunc(fctx, func() { s.hardClose() })
	defer stop()

	bodySec := &imap.FetchItemBodySection{
		Peek:    true,
		Partial: &imap.SectionPartial{Offset: 0, Size: int64(maxMIMECodedBytes) + 1},
	}
	fetchOpts := &imap.FetchOptions{
		UID:         true,
		Flags:       true,
		BodySection: []*imap.FetchItemBodySection{bodySec},
	}

	streamSet := func(uidSet imap.UIDSet) (imap.UID, imap.UID, int, error) {
		var localMin, localMax imap.UID
		var localCount int
		s.resetReadBudget(fetchPerMsgReadBudget)
		fetchCmd := s.client.Fetch(uidSet, fetchOpts)
		for {
			s.resetReadBudget(fetchPerMsgReadBudget)
			msgData := fetchCmd.Next()
			if msgData == nil {
				break
			}
			// TR-06 + R2-NC-17: Stream items with msgData.Next() + io.LimitReader instead of unbounded
			// msgData.Collect(). If a compliant server honors Partial and returns maxMIMECodedBytes+1
			// bytes for a legitimate >4 MiB draft, drain & skip that UID cleanly (no poison-pill loop!).
			// If a hostile server ignores Partial and advertises >maxMIMECodedBytes+1, hardClose the
			// socket BEFORE fetchCmd.Close() so go-imap never drains multi-GiB literals.
			var (
				uid      imap.UID
				flags    []imap.Flag
				rawBody  []byte
				oversize bool
			)
			for {
				item := msgData.Next()
				if item == nil {
					break
				}
				switch it := item.(type) {
				case imapclient.FetchItemDataUID:
					uid = it.UID
				case imapclient.FetchItemDataFlags:
					flags = it.Flags
				case imapclient.FetchItemDataBodySection:
					if it.Literal == nil {
						continue
					}
					litSize := it.Literal.Size()
					if litSize > int64(maxMIMECodedBytes)+1 {
						if uid >= minUID && uid > 0 {
							if skipUIDs != nil {
								skipUIDs[uid] = struct{}{}
							}
							if localMin == 0 || uid < localMin {
								localMin = uid
							}
							if uid > localMax {
								localMax = uid
							}
						}
						s.abortRawConn()
						_ = fetchCmd.Close()
						_ = s.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body literal %d exceeds limit %d", litSize, maxMIMECodedBytes)
					}
					if litSize == int64(maxMIMECodedBytes)+1 {
						// Compliant server honored Partial<0.max+1> on an oversized (>4 MiB) draft:
						// discard the bounded prefix without heap allocation and mark this UID skipped.
						if _, derr := io.CopyN(io.Discard, it.Literal, litSize); derr != nil {
							s.abortRawConn()
							_ = fetchCmd.Close()
							_ = s.Close()
							return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH oversize discard: %w", derr)
						}
						oversize = true
						rawBody = nil
						continue
					}
					data, rerr := io.ReadAll(io.LimitReader(it.Literal, int64(maxMIMECodedBytes)+1))
					if rerr != nil {
						s.abortRawConn()
						_ = fetchCmd.Close()
						_ = s.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body read: %w", rerr)
					}
					if len(data) > maxMIMECodedBytes {
						if uid >= minUID && uid > 0 {
							if skipUIDs != nil {
								skipUIDs[uid] = struct{}{}
							}
							if localMin == 0 || uid < localMin {
								localMin = uid
							}
							if uid > localMax {
								localMax = uid
							}
						}
						s.abortRawConn()
						_ = fetchCmd.Close()
						_ = s.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body exceeds limit %d", maxMIMECodedBytes)
					}
					if !oversize && (len(rawBody) == 0 || it.MatchCommand(bodySec)) {
						rawBody = data
					}
				}
			}
			if uid == 0 || uid < minUID || hasDeletedFlag(flags) {
				continue
			}
			if _, seen := skipUIDs[uid]; seen {
				continue
			}
			if localMin == 0 || uid < localMin {
				localMin = uid
			}
			if uid > localMax {
				localMax = uid
			}
			if oversize {
				// R2-NC-17: Record oversized draft UID as skipped so we never re-fetch it in a loop!
				if skipUIDs != nil {
					skipUIDs[uid] = struct{}{}
				}
				continue
			}
			if len(rawBody) == 0 {
				continue
			}
			localCount++
			if onDraft != nil && !onDraft(fetchedDraft{UID: uid, Body: rawBody}) {
				s.resetReadBudget(fetchPerMsgReadBudget)
				_ = fetchCmd.Close()
				return localMin, localMax, localCount, nil
			}
		}
		if cerr := fetchCmd.Close(); cerr != nil {
			return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH: %w", cerr)
		}
		return localMin, localMax, localCount, nil
	}

	// Fast path: dedicated folder after * EXISTS with no open UID gap -> zero UID SEARCH RTT!
	// TR-06 + R2-NC-16: Cap directRange to maxFetchBatchUIDs=48 with uint32 MaxUint32 wraparound guard.
	if directRange && subjectFilter == "" {
		var uidRange imap.UIDSet
		startUID := minUID
		if startUID == 0 {
			startUID = 1
		}
		var endUID imap.UID
		if uint64(startUID)+uint64(maxFetchBatchUIDs)-1 > uint64(math.MaxUint32) {
			endUID = imap.UID(math.MaxUint32)
		} else {
			endUID = startUID + imap.UID(maxFetchBatchUIDs) - 1
		}
		uidRange.AddRange(startUID, endUID)
		lmin, lmax, lc, derr := streamSet(uidRange)
		if derr == nil && (lc > 0 || lmax > 0) {
			return lmin, lmax, lc, nil
		}
		if derr != nil {
			// Only fall back to UID SEARCH on an IMAP protocol NO/BAD error; hard socket errors return immediately.
			var imapErr *imap.Error
			if !errors.As(derr, &imapErr) {
				return lmin, lmax, lc, derr
			}
		}
	}

	criteria := &imap.SearchCriteria{
		NotFlag: []imap.Flag{imap.FlagDeleted},
	}
	if minUID > 1 {
		var uidRange imap.UIDSet
		uidRange.AddRange(minUID, 0) // RFC 3501 minUID:*
		criteria.UID = []imap.UIDSet{uidRange}
	}
	if subjectFilter != "" {
		criteria.Header = []imap.SearchCriteriaHeaderField{
			{Key: "Subject", Value: subjectFilter},
		}
	}

	s.resetReadBudget(searchIMAPReadBudget)
	searchData, err := s.client.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("imap UID SEARCH: %w", err)
	}
	if searchData == nil {
		return 0, 0, 0, nil
	}
	// R2-NC-16: NEVER call searchData.AllUIDs(); expand bounded valid ranges directly!
	filtered := extractBoundedSearchUIDs(searchData.All, minUID, skipUIDs, maxFetchBatchUIDs)
	if len(filtered) == 0 {
		return 0, 0, 0, nil
	}
	return streamSet(imap.UIDSetNum(filtered...))
}

func (s *imapSession) fetchDrafts(ctx context.Context, minUID imap.UID, subjectFilter string) ([]fetchedDraft, error) {
	var out []fetchedDraft
	_, _, _, err := s.fetchDraftsStream(ctx, minUID, subjectFilter, false, nil, func(d fetchedDraft) bool {
		out = append(out, d)
		return true
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func (s *imapSession) deleteDrafts(ctx context.Context, uids []imap.UID) error {
	if len(uids) == 0 {
		return nil
	}
	s.resetReadBudget(defaultIMAPCmdReadBudget)
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(dctx, func() { s.hardClose() })
	defer stop()

	uidSet := imap.UIDSetNum(uids...)
	storeFlags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagDeleted},
	}
	if err := s.client.Store(uidSet, storeFlags, nil).Close(); err != nil {
		return fmt.Errorf("imap UID STORE \\Deleted: %w", err)
	}
	if s.hasCap(imap.CapUIDPlus) {
		if err := s.client.UIDExpunge(uidSet).Close(); err != nil {
			// Fallback to EXPUNGE if server rejected UID EXPUNGE despite capability.
			if err2 := s.client.Expunge().Close(); err2 != nil {
				return fmt.Errorf("imap UID EXPUNGE: %w", err)
			}
		}
		return nil
	}
	if err := s.client.Expunge().Close(); err != nil {
		return fmt.Errorf("imap EXPUNGE: %w", err)
	}
	return nil
}

// waitForActivity waits for new peer drafts using a hybrid strategy:
//   - Active burst mode (activeMode == true): fast lightweight NOOP loop (~50ms gap) which detects
//     new Yandex/Rambler drafts in ~110-275ms (4-5x faster than IDLE push!) and returns immediately on * EXISTS.
//   - Quiet/idle mode (activeMode == false): zero-traffic RFC 2177 IDLE that wakes instantly on * EXISTS
//     OR on nudgeCh (local TX resumed -> switch immediately into fast active NOOP mode!).
func (s *imapSession) waitForActivity(ctx context.Context, activeMode bool, maxWait time.Duration, nudgeCh <-chan struct{}) (existsWoke bool, err error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	// Drain any pending * EXISTS signal that already arrived during the previous fetch.
	if s.drainWake() {
		return true, nil
	}

	if activeMode || !s.hasCap(imap.CapIdle) {
		poll := s.cfg.PollInterval
		if activeMode {
			poll = s.cfg.ActivePollInterval
			if poll <= 0 {
				poll = defaultActivePollInterval
			}
		}
		if maxWait <= 0 {
			maxWait = s.cfg.SafetyRescan
		}
		deadline := time.Now().Add(maxWait)
		for {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			prevExists := s.existsCount.Load()
			s.resetReadBudget(defaultIMAPCmdReadBudget)
			nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			stop := context.AfterFunc(nctx, func() { s.hardClose() })
			nerr := s.client.Noop().Wait()
			stop()
			cancel()
			if nerr != nil {
				return false, nerr
			}
			if s.drainWake() || s.existsCount.Load() > prevExists {
				return true, nil
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return false, nil
			}
			waitStep := poll
			if waitStep > rem {
				waitStep = rem
			}
			timer := time.NewTimer(waitStep)
			select {
			case <-s.wakeCh:
				timer.Stop()
				return true, nil
			case <-s.client.Closed():
				timer.Stop()
				return false, io.EOF
			case <-ctx.Done():
				timer.Stop()
				return false, ctx.Err()
			case <-timer.C:
			}
		}
	}

	if maxWait <= 0 {
		maxWait = s.cfg.SafetyRescan
	}

	// Strictly bound IDLE startup (+ idling continuation) so a half-open / dropped TCP flow
	// NEVER blocks rxLoop waiting 2+ minutes for OS TCP retransmission timeout!
	s.resetReadBudget(defaultIMAPCmdReadBudget)
	startCtx, startCancel := context.WithTimeout(ctx, 8*time.Second)
	stopStart := context.AfterFunc(startCtx, func() { s.hardClose() })
	idleCmd, err := s.client.Idle()
	stopStart()
	startCancel()
	if err != nil {
		return false, fmt.Errorf("imap IDLE start: %w", err)
	}

	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	select {
	case <-s.wakeCh:
		existsWoke = true
	case <-nudgeCh:
		// Local TX just started sending after an idle period: exit IDLE so rxLoop enters fast active NOOP mode.
	case <-timer.C:
	case <-s.client.Closed():
		return false, io.EOF
	case <-ctx.Done():
		_ = idleCmd.Close()
		_ = s.Close()
		return false, ctx.Err()
	}

	doneCtx, doneCancel := context.WithTimeout(ctx, 8*time.Second)
	stopDone := context.AfterFunc(doneCtx, func() { _ = s.Close() })
	closeErr := idleCmd.Close()
	waitErr := idleCmd.Wait()
	stopDone()
	doneCancel()

	if !existsWoke && s.drainWake() {
		existsWoke = true
	}
	if closeErr != nil {
		return existsWoke, closeErr
	}
	if waitErr != nil {
		return existsWoke, waitErr
	}
	return existsWoke, nil
}

// cleanupStaleDrafts deletes expired tunnel drafts (verified via BLAKE3 MAC) left over from prior runs.
// R2-NC-18: Streams drafts one-by-one via fetchDraftsStream instead of buffering 48x4 MiB = 192 MiB.
func (s *imapSession) cleanupStaleDrafts(ctx context.Context, subjectFilter string, macKey [32]byte, maxAge time.Duration) int {
	if maxAge <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-maxAge).Unix()
	var stale []imap.UID
	_, _, _, err := s.fetchDraftsStream(ctx, 1, subjectFilter, false, nil, func(d fetchedDraft) bool {
		envRaw, ok := decodeDraftMIME(d.Body)
		if !ok {
			return true
		}
		env, derr := decodeEnvelope(macKey, envRaw)
		if derr != nil {
			return true // Never touch drafts that fail our PSK MAC!
		}
		if env.Timestamp > 0 && env.Timestamp < cutoff {
			stale = append(stale, d.UID)
		}
		return true
	})
	if err != nil || len(stale) == 0 {
		return 0
	}
	if err := s.deleteDrafts(ctx, stale); err == nil {
		return len(stale)
	}
	return 0
}

func formatCapsSummary(caps imap.CapSet) string {
	if caps == nil {
		return ""
	}
	interesting := []imap.Cap{
		imap.CapIMAP4rev1,
		imap.CapIdle,
		imap.CapLiteralPlus,
		imap.CapUIDPlus,
		imap.CapMove,
		imap.CapUnselect,
	}
	var out []string
	for _, c := range interesting {
		if caps.Has(c) {
			out = append(out, string(c))
		}
	}
	return strings.Join(out, " ")
}

var errSessionDisconnected = errors.New("mail_carrier: imap session disconnected")
