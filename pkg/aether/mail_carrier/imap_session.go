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

const maxFetchBatchUIDs = 48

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
				nctx, ncancel := context.WithTimeout(fctx, 8*time.Second)
				stopN := context.AfterFunc(nctx, func() { _ = sess.Close() })
				nerr := sess.client.Noop().Wait()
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
	client      *imapclient.Client
	caps        imap.CapSet
	wakeCh      chan struct{}
	existsCount atomic.Uint32

	mu     sync.Mutex
	closed bool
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
	slashIdx := strings.IndexByte(rest, '/')
	authority := rest
	suffix := ""
	if slashIdx >= 0 {
		authority = rest[:slashIdx]
		suffix = rest[slashIdx:]
	}
	if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
		return prefix + "[REDACTED]@" + authority[atIdx+1:] + suffix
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

	sess := &imapSession{
		cfg:    cfg,
		wakeCh: make(chan struct{}, 1),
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
	cli := imapclient.New(rawConn, opts)
	sess.client = cli
	stopCancel := context.AfterFunc(dctx, func() { _ = cli.Close() })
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
	s.mu.Unlock()
	if cli != nil {
		return cli.Close()
	}
	return nil
}

// resolveFolders discovers or creates the TX and RX folders.
// In "auto" mode it attempts dedicated dual folders (Aether-C2S / Aether-S2C) to eliminate
// IDLE self-echo wakeups, falling back seamlessly to the mailbox's \Drafts folder if CREATE is denied.
func (s *imapSession) resolveFolders(ctx context.Context, isServer bool) (txFolder, rxFolder string, singleFolder bool, err error) {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(rctx, func() { _ = s.Close() })
	defer stop()

	mboxes, err := s.client.List("", "*", nil).Collect()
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
		if mbs2, lerr := s.client.List("", name, nil).Collect(); lerr == nil && len(mbs2) > 0 {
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
	sctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	stop := context.AfterFunc(sctx, func() { _ = s.Close() })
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
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(actx, func() { _ = s.Close() })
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
	stop := context.AfterFunc(fctx, func() { _ = s.Close() })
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
		fetchCmd := s.client.Fetch(uidSet, fetchOpts)
		for {
			msgData := fetchCmd.Next()
			if msgData == nil {
				break
			}
			// TR-06: Stream items with msgData.Next() + io.LimitReader instead of unbounded msgData.Collect(),
			// so a hostile IMAP server ignoring Partial cannot OOM the process.
			var (
				uid     imap.UID
				flags   []imap.Flag
				rawBody []byte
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
					if it.Literal.Size() > int64(maxMIMECodedBytes) {
						_ = fetchCmd.Close()
						_ = s.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body literal %d exceeds limit %d", it.Literal.Size(), maxMIMECodedBytes)
					}
					data, rerr := io.ReadAll(io.LimitReader(it.Literal, int64(maxMIMECodedBytes)+1))
					if rerr != nil {
						_ = fetchCmd.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body read: %w", rerr)
					}
					if len(data) > maxMIMECodedBytes {
						_ = fetchCmd.Close()
						_ = s.Close()
						return localMin, localMax, localCount, fmt.Errorf("imap UID FETCH body exceeds limit %d", maxMIMECodedBytes)
					}
					if len(rawBody) == 0 || it.MatchCommand(bodySec) {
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
			if len(rawBody) == 0 {
				continue
			}
			localCount++
			if onDraft != nil && !onDraft(fetchedDraft{UID: uid, Body: rawBody}) {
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
	// TR-06: Cap directRange to maxFetchBatchUIDs=48 so a mailbox burst never triggers an unbounded FETCH.
	if directRange && subjectFilter == "" {
		var uidRange imap.UIDSet
		startUID := minUID
		if startUID == 0 {
			startUID = 1
		}
		endUID := startUID + imap.UID(maxFetchBatchUIDs) - 1
		if endUID < startUID {
			endUID = 0
		}
		uidRange.AddRange(startUID, endUID)
		lmin, lmax, lc, derr := streamSet(uidRange)
		if derr == nil && lc > 0 {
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

	searchData, err := s.client.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("imap UID SEARCH: %w", err)
	}
	rawUIDs := searchData.AllUIDs()
	if len(rawUIDs) == 0 {
		return 0, 0, 0, nil
	}
	// RFC 3501 caveat: UID SEARCH minUID:* always returns the highest UID in mailbox even if < minUID!
	// Also exclude already-processed UIDs so out-of-order UID gap rescans NEVER re-download bodies!
	filtered := make([]imap.UID, 0, len(rawUIDs))
	for _, u := range rawUIDs {
		if u >= minUID {
			if _, seen := skipUIDs[u]; !seen {
				filtered = append(filtered, u)
			}
		}
	}
	if len(filtered) == 0 {
		return 0, 0, 0, nil
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i] < filtered[j] })
	if len(filtered) > maxFetchBatchUIDs {
		filtered = filtered[:maxFetchBatchUIDs]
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
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(dctx, func() { _ = s.Close() })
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
			nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			stop := context.AfterFunc(nctx, func() { _ = s.Close() })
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
	startCtx, startCancel := context.WithTimeout(ctx, 8*time.Second)
	stopStart := context.AfterFunc(startCtx, func() { _ = s.Close() })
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
func (s *imapSession) cleanupStaleDrafts(ctx context.Context, subjectFilter string, macKey [32]byte, maxAge time.Duration) int {
	if maxAge <= 0 {
		return 0
	}
	drafts, err := s.fetchDrafts(ctx, 1, subjectFilter)
	if err != nil || len(drafts) == 0 {
		return 0
	}
	cutoff := time.Now().Add(-maxAge).Unix()
	var stale []imap.UID
	for _, d := range drafts {
		envRaw, ok := decodeDraftMIME(d.Body)
		if !ok {
			continue
		}
		env, err := decodeEnvelope(macKey, envRaw)
		if err != nil {
			continue // Never touch drafts that fail our PSK MAC!
		}
		if env.Timestamp > 0 && env.Timestamp < cutoff {
			stale = append(stale, d.UID)
		}
	}
	if len(stale) > 0 {
		if err := s.deleteDrafts(ctx, stale); err == nil {
			return len(stale)
		}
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
